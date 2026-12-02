//! Typed SSA IR value, operation, custody/resource/entitlement effect, and `ProgramIr` models.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, Availability, AvailabilityProvenance, BatchId, BoundaryId, CanonicalWriter, Chain,
    EffectSet, ExecutionTarget, ProgramId, ProtocolId, ReceiptStandard, SCHEMA_VERSION, SourceSpan,
    Stage,
};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::graph::{ActionGraph, NodeId, ValueId};

/// Semantic SSA value type preventing untyped `uint256` confusion (`SPEC-01 §5.3`).
#[expect(clippy::exhaustive_enums, reason = "closed semantic SSA type ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrType {
    /// Smallest-unit quantity of a specific `(Chain, Asset)`.
    Quantity {
        /// Typed asset identifier.
        asset: AssetId,
    },
    /// Protocol vault / LP / gauge shares.
    Shares {
        /// Vault or LP receipt asset identifier.
        vault: AssetId,
    },
    /// Lending liability debt balance.
    Debt {
        /// Borrowed underlying asset identifier.
        asset: AssetId,
    },
    /// Value denominated in `base_currency`.
    BaseValue {
        /// Base currency asset identifier.
        denom: AssetId,
    },
    /// Basis points (`u32`, `10_000 = 100%`).
    Bps,
    /// 20-byte EVM address.
    Address,
    /// Raw unsigned 256-bit integer.
    Uint256,
    /// Raw signed 256-bit integer.
    Int256,
    /// CLMM signed 24-bit tick index.
    Tick,
    /// CLMM Q64.96 square-root price (`uint160`).
    SqrtPriceX96,
    /// Boolean predicate.
    Bool,
    /// Arbitrary byte vector.
    Bytes,
    /// Fixed 32-byte word / hash.
    Bytes32,
    /// Non-fungible ERC-721 position token ID (e.g., Slipstream / `UniV3` NFPM).
    ReceiptNft {
        /// Chain where NFT contract lives.
        chain: Chain,
        /// ERC-721 collection address.
        collection: Address,
    },
}

/// Typed SSA value produced by an [`IrNode`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrValue {
    /// Dense value handle in `ActionGraph::values`.
    pub id: ValueId,
    /// Semantic type.
    pub ty: IrType,
    /// Optional canonical Solidity ABI type signature (e.g. `"uint8"`, `"uint256[2]"`,
    /// `"(address,uint96)"`) preserving exact width & aggregate shape across SSA wiring.
    #[serde(default)]
    pub abi_type: Option<String>,
    /// Coarse execution stage.
    pub stage: Stage,
    /// Primary availability epoch (`Const | Snapshot | InTx | AfterReceipt`).
    pub availability: Availability,
    /// Full order-independent union of required `SnapshotId`s, `BatchId`, and `BoundaryId`s.
    #[serde(default)]
    pub provenance: AvailabilityProvenance,
    /// Producing IR node handle.
    pub producer: NodeId,
    /// Zero-based ABI/SSA output slot on `producer`.
    pub output_index: u16,
}

/// Beneficial custody scope required for safe intra-portfolio netting (`SPEC-02 §2.2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CustodyDomain {
    /// Chain of custody.
    pub chain: Chain,
    /// Beneficial owner / account address.
    pub owner: Address,
    /// Explicit custody scope label (e.g., `"eoa"` or `"safe_treasury"`).
    pub scope_tag: String,
}

/// Resource lock key used by Pass 4 race-condition and resource-conflict serialization.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution resource-lock ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "resource", rename_all = "snake_case")]
pub enum ResourceKey {
    /// Wallet balance reservation `(chain, owner, asset)`.
    WalletBalance {
        /// Chain.
        chain: Chain,
        /// Owner address.
        owner: Address,
        /// Asset identifier.
        asset: AssetId,
    },
    /// ERC-20 allowance slot `(chain, owner, token, spender)`.
    Allowance {
        /// Chain.
        chain: Chain,
        /// Token owner.
        owner: Address,
        /// ERC-20 token contract.
        token: Address,
        /// Approved spender contract.
        spender: Address,
    },
    /// Shared lending risk account `(chain, owner, protocol, market)`.
    ProtocolRiskAccount {
        /// Chain.
        chain: Chain,
        /// Borrower/supplier account.
        owner: Address,
        /// Lending protocol.
        protocol: ProtocolId,
        /// Market identifier (`B256::ZERO` for pooled markets like Aave v3).
        market: B256,
    },
    /// Transaction sender nonce lane.
    NonceDomain {
        /// Chain.
        chain: Chain,
        /// Transaction sender EOA.
        sender: Address,
    },
    /// Specific ERC-721 CLMM position NFT.
    ClmmTokenId {
        /// Chain.
        chain: Chain,
        /// Position manager contract.
        nft_manager: Address,
        /// ERC-721 token ID.
        token_id: U256,
    },
}

/// Read vs. Write resource lock mode.
#[expect(clippy::exhaustive_enums, reason = "closed read/write lock mode")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Shared non-mutating read.
    Read,
    /// Exclusive state mutation requiring serialization against conflicting accesses.
    Write,
}

/// Single declared resource read/write access on an [`IrNode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceAccess {
    /// Locked resource key.
    pub key: ResourceKey,
    /// Access mode.
    pub mode: AccessMode,
}

/// Direction of a lending debt mutation.
#[expect(clippy::exhaustive_enums, reason = "closed debt delta direction")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebtDirection {
    /// Increases account debt (borrow).
    Increase,
    /// Decreases account debt (repay).
    Decrease,
}

/// Ownership and liability entitlement effect recorded on an [`IrNode`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed custody entitlement effect ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum EntitlementEffect {
    /// Acquires custody of an onchain claim root.
    Acquire {
        /// Unique custody root commitment hash.
        custody_root: B256,
        /// Acquired receipt asset.
        asset: AssetId,
        /// Token/receipt standard (`Erc20Fungible` vs `Erc721Nft`).
        standard: ReceiptStandard,
    },
    /// Disposes or burns an existing custody root.
    Dispose {
        /// Unique custody root commitment hash.
        custody_root: B256,
        /// Disposed asset.
        asset: AssetId,
    },
    /// Mutates a protocol debt liability.
    DebtDelta {
        /// Lending protocol.
        protocol: ProtocolId,
        /// Borrowed/repaid asset.
        asset: AssetId,
        /// Increase (borrow) or Decrease (repay).
        direction: DebtDirection,
    },
}

/// Closed SSA IR operation taxonomy covering every HCL expression & `DeFi` action verb.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed SSA operation ontology aligned 1:1 with SPEC-01 §6"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IrOp {
    /// Compile-time constant literal encoded canonically.
    ConstLiteral {
        /// Canonical constant encoding bytes.
        canonical_bytes: Vec<u8>,
    },
    /// Unbound input parameter slot.
    ParamHole {
        /// Parameter name.
        name: String,
    },
    /// Checked pure arithmetic builtin (`add`, `sub`, `mul_div_down`, `mul_div_up`, `apply_bps`).
    CheckedMath {
        /// Builtin opcode name.
        builtin: String,
    },
    /// Stage 2 offchain pinned `eth_call` / storage read.
    OffchainRead {
        /// Target contract address.
        target: Address,
        /// 4-byte Solidity function selector.
        selector: [u8; 4],
        /// Maximum tolerated block staleness.
        max_staleness_blocks: u64,
    },
    /// Create or increase a protocol position.
    Deposit {
        /// Target protocol.
        protocol: ProtocolId,
        /// Target market/vault address.
        target: Address,
        /// Optional bytes32 pool/market identifier (e.g., Uniswap v4 `PoolId`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<B256>,
    },
    /// Update an existing position in place (e.g., CLMM tick range rebalance).
    Update {
        /// Target protocol.
        protocol: ProtocolId,
        /// Target contract address.
        target: Address,
        /// Optional bytes32 pool/market identifier (e.g., Uniswap v4 `PoolId`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<B256>,
    },
    /// Partial or full exit from a protocol position.
    Withdraw {
        /// Target protocol.
        protocol: ProtocolId,
        /// Target contract address.
        target: Address,
    },
    /// Token exchange routed through local convex router or opt-in external quote.
    Swap {
        /// Input asset.
        asset_in: AssetId,
        /// Output asset.
        asset_out: AssetId,
        /// Maximum slippage in bps.
        max_slippage_bps: u32,
        /// Optional absolute minimum output amount in smallest units of `asset_out`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_amount_out: Option<U256>,
    },
    /// Harvest yield or protocol incentive emissions.
    Claim {
        /// Target protocol.
        protocol: ProtocolId,
        /// Gauge or distributor contract address.
        gauge: Address,
    },
    /// Draw protocol debt.
    Borrow {
        /// Lending protocol.
        protocol: ProtocolId,
        /// Lending pool / spoke address.
        market: Address,
        /// Borrowed asset.
        asset: AssetId,
    },
    /// Repay protocol debt.
    Repay {
        /// Lending protocol.
        protocol: ProtocolId,
        /// Lending pool / spoke address.
        market: Address,
        /// Repaid asset.
        asset: AssetId,
    },
    /// Cross-chain bridge emitting an `AsyncBoundary`.
    Bridge {
        /// Bridge protocol.
        protocol: ProtocolId,
        /// Destination chain.
        dest_chain: Chain,
        /// Source asset.
        asset_in: AssetId,
        /// Expected destination asset.
        asset_out: AssetId,
    },
    /// Low-level typed ABI call or policy-gated raw calldata call.
    ContractCall {
        /// Target contract address.
        target: Address,
        /// Optional 4-byte function selector (`None` only for raw calldata under mandate).
        selector: Option<[u8; 4]>,
    },
    /// Pre- or post-condition assertion node.
    Assert {
        /// Assertion label.
        label: String,
    },
}

/// Single flat-arena SSA node with typed effects, custody domain, and resource locks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrNode {
    /// Dense node handle in `ActionGraph::nodes`.
    pub id: NodeId,
    /// Human-readable semantic node label.
    pub label: String,
    /// Chain where this node executes or observes state.
    pub chain: Chain,
    /// Concrete operation variant.
    pub op: IrOp,
    /// Ordered SSA value inputs (inline up to 4).
    pub inputs: SmallVec<[ValueId; 4]>,
    /// Ordered SSA value outputs (inline up to 2).
    pub outputs: SmallVec<[ValueId; 2]>,
    /// Coarse stage.
    pub stage: Stage,
    /// Primary closed availability epoch.
    pub availability: Availability,
    /// Full order-independent union of required `SnapshotId`s, `BatchId`, and `BoundaryId`s.
    #[serde(default)]
    pub provenance: AvailabilityProvenance,
    /// Per-action execution backend target (committed into [`ProgramId`]).
    #[serde(default)]
    pub execution_target: Option<ExecutionTarget>,
    /// Explicit compiler-assigned atomic batch identifier (committed into [`ProgramId`]).
    #[serde(default)]
    pub batch_id: Option<BatchId>,
    /// Explicit async/receipt boundary ID produced by this node (e.g. `IrOp::Bridge`) so compiler
    /// and Pass 5 share 1:1 producer/consumer boundary identity (`FC-07`, committed into `ProgramId`).
    #[serde(default)]
    pub produced_boundary: Option<BoundaryId>,
    /// Closed 8-bit effect bitset.
    pub effects: EffectSet,
    /// Optional beneficial custody domain.
    pub custody: Option<CustodyDomain>,
    /// Declared read/write resource locks.
    pub resources: SmallVec<[ResourceAccess; 4]>,
    /// Declared ownership/liability entitlement effects.
    pub entitlements: SmallVec<[EntitlementEffect; 2]>,
    /// Cosmetic source span (EXPLICITLY excluded from canonical [`ProgramId`] hash!).
    pub source_span: Option<SourceSpan>,
}

/// Complete compiled Stage 1 program ready for canonical [`ProgramId`] hashing and Flow DAG
/// optimization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramIr {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Language dialect version (`"1.0.0"`).
    pub language_version: String,
    /// Arena-backed typed SSA action graph.
    pub graph: ActionGraph,
    /// Sorted map of contract alias -> pinned contract digest (ABI + codehash commitment).
    pub contract_digests: BTreeMap<String, B256>,
    /// Sorted map of module/template alias -> SHA-256 content digest.
    pub template_digests: BTreeMap<String, B256>,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
}

impl ProgramIr {
    /// Creates a new [`ProgramIr`] pinned to [`SCHEMA_VERSION`].
    #[must_use]
    pub fn new(graph: ActionGraph, mandate_hash: B256) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            language_version: SCHEMA_VERSION.to_owned(),
            graph,
            contract_digests: BTreeMap::new(),
            template_digests: BTreeMap::new(),
            mandate_hash,
        }
    }

    /// Computes the canonical domain-separated BLAKE3 [`ProgramId`]
    /// (`context = "hpm.dev/v1/compiled-program"`).
    ///
    /// Preserves semantic operation order, inputs, outputs, stages, effects, custody domains,
    /// pinned contract/template digests, and mandate hash while deliberately excluding cosmetic
    /// `source_span` byte offsets.
    #[must_use]
    pub fn compute_program_id(&self) -> ProgramId {
        let mut w = CanonicalWriter::new("hpm.dev/v1/compiled-program");
        w.write_str(&self.schema_version)
            .write_str(&self.language_version)
            .write_b256(self.mandate_hash);

        w.write_u32(u32::try_from(self.contract_digests.len()).unwrap_or(u32::MAX));
        for (alias, digest) in &self.contract_digests {
            w.write_str(alias).write_b256(*digest);
        }

        w.write_u32(u32::try_from(self.template_digests.len()).unwrap_or(u32::MAX));
        for (alias, digest) in &self.template_digests {
            w.write_str(alias).write_b256(*digest);
        }

        self.graph.write_canonical(&mut w);
        ProgramId(w.finalize())
    }
}
