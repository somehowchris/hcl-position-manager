//! Live smoke of the pinned base-anvil node (design §11.1, §11.2; proofs-map risk R18).
//!
//! One scenario, run by `G-FORK(harness_node)` and the fork-proof workflow: the harness qualifies
//! the pinned base-anvil build (a private copy checked against the compiled-in digest, then its
//! version and commit; the node runs from that copy), refuses a fork whose head is
//! not the pin, and on the pinned Base block parses the head header and the receipts of real
//! signed transfers. A fresh key is funded by anvil dev account #0, the only funder, and then
//! signs a transfer of its own, so the parsed receipt is a proof party's.
//!
//! Zero impersonation or state cheats; the clock is not moved (ADR-003).
//!
//! Needs base-anvil installed by `scripts/base-anvil/install.sh` (resolved from
//! `BASE_ANVIL_BIN_DIR` or `BASE_ANVIL_HOME`) and `HPM_BASE_FORK_URL` (default
//! `https://mainnet.base.org`).

use alloy_primitives::{B256, Bytes, TxKind, U256};
use hpm_domain::Chain;
use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner};
use hpm_fork_proofs::{
    AnvilLaunchConfig, BASE_ANVIL_BUILD, EphemeralAnvilHarness, ForkProofError, ForkScenario,
    ForkSource, PinnedForkBlock, ProofRole, admit_account,
};
use hpm_rpc::SnapshotHeader;

/// Wei sent from the funded fresh key to a second fresh key.
const TRANSFER_WEI: u64 = 1_000_000_000_000;

/// Wei dev account #0 funds the fresh key with.
const FUNDING_WEI: u64 = 10_000_000_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn harness_node_base_anvil_serves_the_pin_and_parses_header_and_receipts() {
    let scenario = ForkScenario::HarnessNode;
    let pin = scenario.block();
    let cfg = scenario.launch_config().unwrap();
    println!(
        "base-anvil {} ({}) at {}",
        BASE_ANVIL_BUILD.version,
        BASE_ANVIL_BUILD.commit,
        cfg.node.program().display()
    );

    refuses_a_wrong_pin_hash(cfg.clone(), pin).await.unwrap();

    // Spawn qualifies the build first: a private copy, its digest, then version and commit.
    let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
    assert_eq!(harness.chain(), Chain::Base);
    let head = harness.latest_header().await.unwrap();
    assert_eq!(
        (head.block_number, head.block_hash),
        (pin.number, pin.hash),
        "the node serves the pinned block as head"
    );
    assert_eq!(
        harness.chain_time().now_unix_secs(),
        head.timestamp,
        "runtimes read the chain-head time"
    );
    println!(
        "pinned head {} {} at {}",
        head.block_number, head.block_hash, head.timestamp
    );

    let mined = transfer_between_fresh_keys(&harness, &head).await.unwrap();
    println!(
        "transfer receipt and header parsed at block {} ({})",
        mined.block_number, mined.block_hash
    );
    assert_eq!(mined.block_number, pin.number + 2, "two transfers mined");
    assert!(
        mined.timestamp >= head.timestamp,
        "time never runs backward"
    );
    // The node this proof started still runs, so it answered every call on its port.
    harness.finish().await.unwrap();
}

/// The scenario's node, pinned to its block number under another hash, is refused once it serves
/// its head.
async fn refuses_a_wrong_pin_hash(
    mut cfg: AnvilLaunchConfig,
    pin: PinnedForkBlock,
) -> Result<(), ForkProofError> {
    let wrong = PinnedForkBlock::new(pin.number, B256::repeat_byte(0x01));
    let ForkSource::Remote { block, .. } = &mut cfg.source else {
        return Err(ForkProofError::AssertionFailed {
            detail: format!(
                "the scenario's source is not a pinned fork: {:?}",
                cfg.source
            ),
        });
    };
    *block = wrong;
    match EphemeralAnvilHarness::spawn(cfg).await {
        Err(ForkProofError::ForkPin { expected, found }) if expected == wrong && found == pin => {
            Ok(())
        }
        Err(other) => Err(other),
        Ok(_) => Err(ForkProofError::AssertionFailed {
            detail: format!("a fork pinned to {wrong} was accepted"),
        }),
    }
}

/// Dev #0 funds a fresh key by a signed transfer (its receipt is parsed inside the harness); the
/// fresh key then signs a transfer to a second fresh key, whose receipt and block header must
/// parse field by field. Returns the header of the block holding that transfer.
async fn transfer_between_fresh_keys(
    harness: &EphemeralAnvilHarness,
    head: &SnapshotHeader,
) -> Result<SnapshotHeader, ForkProofError> {
    let holder = harness.create_funded_eoa(U256::from(FUNDING_WEI)).await?;
    admit_account(holder.address(), ProofRole::Holder)?;
    let funded = harness.latest_header().await?;
    assert_eq!(
        funded.parent_hash, head.block_hash,
        "funding mined on the head"
    );

    let payee =
        ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral()?).address();
    let receipt = harness
        .send_signed_eip1559_tx(
            &holder,
            TxKind::Call(payee),
            U256::from(TRANSFER_WEI),
            Bytes::new(),
            21_000,
        )
        .await?;
    assert!(receipt.status(), "the transfer succeeded");
    assert_eq!(receipt.from, holder.address(), "the fresh key sent it");
    assert_eq!(receipt.to, Some(payee), "to the second fresh key");
    assert_eq!(receipt.gas_used, 21_000, "a plain transfer");
    assert!(
        receipt.effective_gas_price > 0,
        "an EIP-1559 price was paid"
    );

    let mined = harness.latest_header().await?;
    assert_eq!(
        receipt.block_number,
        Some(mined.block_number),
        "the receipt names the head"
    );
    assert_eq!(
        receipt.block_hash,
        Some(mined.block_hash),
        "the receipt names the head"
    );
    assert_eq!(
        mined.parent_hash, funded.block_hash,
        "one block per transfer"
    );
    assert_eq!(
        harness.erpc().get_balance_pinned(&mined, payee).await?,
        U256::from(TRANSFER_WEI),
        "the payee holds exactly the transfer"
    );
    Ok(mined)
}
