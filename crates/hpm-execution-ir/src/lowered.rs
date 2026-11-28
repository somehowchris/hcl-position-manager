//! Concrete lowered payload envelopes ([`LoweredBundle`]) and canonical [`ExecutionId`]
//! commitment verifying byte-identity between simulation, operator approval, and broadcast
//! (`ADR-016` / `FC-01`).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use bytes::Bytes;
use hpm_domain::{
    BlockRef, BoundaryId, CanonicalWriter, Chain, ExecutionId, ExecutionTarget, MakinaDialect,
    ProgramId,
};
use serde::{Deserialize, Serialize};

use crate::graph::IrError;

/// Single immutable concrete EVM transaction sealed inside a [`LoweredBundle`] (`FC-01`).
///
/// Represents the exact `(to, value, nonce, data)` bytes executed in local REVM simulation
/// (`hpm-sim`), displayed for operator approval, and signed for broadcast (`hpm-exec`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SealedTxEnvelope {
    /// Concrete transaction destination (`to`) contract or recipient address.
    pub to: Address,
    /// Native ETH value forwarded in wei.
    pub value: U256,
    /// Exact sender transaction nonce for this transaction.
    pub nonce: u64,
    /// Exact concrete ABI-encoded EVM calldata bytes executed and broadcast onchain.
    pub data: Bytes,
}

impl SealedTxEnvelope {
    /// Writes the canonical byte commitment of this concrete transaction envelope into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.to)
            .write_u256(self.value)
            .write_u64(self.nonce)
            .write_bytes(&self.data);
    }

    /// Computes a domain-separated BLAKE3 digest for this single transaction envelope bound to
    /// `(chain, sender)`.
    #[must_use]
    pub fn tx_digest(&self, chain: Chain, sender: Address) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/sealed-tx-envelope");
        w.write_u64(chain.chain_id().0).write_address(sender);
        self.write_canonical(&mut w);
        w.finalize()
    }
}

/// Sealed EIP-2535 Diamond selector -> `(facet_address, facet_codehash)` expectation (`FC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SealedDiamondFacetPin {
    /// Invoked 4-byte function selector.
    pub selector: [u8; 4],
    /// Expected facet contract address returned by `facetAddress(bytes4)`.
    pub expected_facet_address: Address,
    /// Expected non-empty `keccak256` runtime bytecode hash of the facet.
    pub expected_facet_codehash: B256,
}

/// Closed sealed proxy expectation ontology committed inside [`LoweredBundle`] (`FC-02`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed sealed proxy expectation ontology covering all 6 proxy kinds plus EIP-7702"
)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "proxy_kind", rename_all = "snake_case")]
pub enum SealedProxyExpectation {
    /// Non-proxy contract verified directly by runtime codehash.
    None,
    /// EIP-1967 transparent / UUPS proxy.
    Eip1967 {
        /// Optional pinned implementation address (`Some` when manifest-pinned).
        expected_impl_address: Option<Address>,
        /// Pinned non-empty runtime codehash of the implementation contract.
        expected_impl_codehash: B256,
    },
    /// EIP-1967 beacon proxy.
    Eip1967Beacon {
        /// Pinned EIP-1967 beacon contract address (required for fail-closed sealing).
        expected_beacon_address: Option<Address>,
        /// Pinned non-empty `keccak256` runtime bytecode hash of `expected_beacon_address`.
        #[serde(default)]
        expected_beacon_codehash: Option<B256>,
        /// Optional pinned active implementation address.
        expected_impl_address: Option<Address>,
        /// Pinned non-empty runtime codehash of the active implementation.
        expected_impl_codehash: B256,
    },
    /// EIP-1167 minimal clone proxy.
    Eip1167Clone {
        /// Optional pinned clone target address embedded in 45-byte clone bytecode.
        expected_impl_address: Option<Address>,
        /// Pinned non-empty runtime codehash of the clone target.
        expected_impl_codehash: B256,
    },
    /// EIP-2535 Diamond proxy with per-selector facet expectations.
    Eip2535Diamond {
        /// Pinned `(selector, facet_address, facet_codehash)` expectations.
        selector_facets: Vec<SealedDiamondFacetPin>,
    },
    /// Compound / Moonwell `MErc20Delegator`.
    CompoundMTokenDelegator {
        /// Optional pinned delegate implementation address.
        expected_impl_address: Option<Address>,
        /// Pinned non-empty runtime codehash of the delegate implementation.
        expected_impl_codehash: B256,
    },
    /// Compound / Moonwell `Unitroller` (`comptrollerImplementation()` + slot 2 cross-check).
    CompoundUnitroller {
        /// Optional pinned Comptroller implementation address.
        expected_impl_address: Option<Address>,
        /// Pinned non-empty runtime codehash of the Comptroller implementation.
        expected_impl_codehash: B256,
    },
    /// Explicitly authorized EIP-7702 delegated EOA (`0xef0100 || 20-byte delegate`).
    Eip7702DelegatedEoa {
        /// Pinned non-zero 20-byte delegate address embedded in the `0xef0100` designator.
        expected_delegate_address: Address,
        /// Pinned non-empty runtime codehash of the delegate contract.
        expected_delegate_codehash: B256,
    },
}

impl SealedProxyExpectation {
    /// Writes canonical proxy expectation bytes into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::None => {
                w.write_u8(0);
            }
            Self::Eip1967 {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                w.write_u8(1);
                write_opt_address(w, *expected_impl_address);
                w.write_b256(*expected_impl_codehash);
            }
            Self::Eip1967Beacon {
                expected_beacon_address,
                expected_beacon_codehash,
                expected_impl_address,
                expected_impl_codehash,
            } => {
                w.write_u8(2);
                write_opt_address(w, *expected_beacon_address);
                write_opt_b256(w, *expected_beacon_codehash);
                write_opt_address(w, *expected_impl_address);
                w.write_b256(*expected_impl_codehash);
            }
            Self::Eip1167Clone {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                w.write_u8(3);
                write_opt_address(w, *expected_impl_address);
                w.write_b256(*expected_impl_codehash);
            }
            Self::Eip2535Diamond { selector_facets } => {
                w.write_u8(4);
                if selector_facets
                    .windows(2)
                    .all(|pair| matches!(pair, [a, b] if a < b))
                {
                    w.write_u32(u32::try_from(selector_facets.len()).unwrap_or(u32::MAX));
                    for pin in selector_facets {
                        w.write_bytes(&pin.selector)
                            .write_address(pin.expected_facet_address)
                            .write_b256(pin.expected_facet_codehash);
                    }
                } else {
                    let mut sorted: Vec<&SealedDiamondFacetPin> = selector_facets.iter().collect();
                    sorted.sort_unstable();
                    sorted.dedup();
                    w.write_u32(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
                    for pin in sorted {
                        w.write_bytes(&pin.selector)
                            .write_address(pin.expected_facet_address)
                            .write_b256(pin.expected_facet_codehash);
                    }
                }
            }
            Self::CompoundMTokenDelegator {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                w.write_u8(5);
                write_opt_address(w, *expected_impl_address);
                w.write_b256(*expected_impl_codehash);
            }
            Self::CompoundUnitroller {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                w.write_u8(6);
                write_opt_address(w, *expected_impl_address);
                w.write_b256(*expected_impl_codehash);
            }
            Self::Eip7702DelegatedEoa {
                expected_delegate_address,
                expected_delegate_codehash,
            } => {
                w.write_u8(7)
                    .write_address(*expected_delegate_address)
                    .write_b256(*expected_delegate_codehash);
            }
        }
    }
}

/// Complete immutable code-identity pin sealed inside [`LoweredBundle`] (`FC-02` / Blocker #3).
///
/// Binds `address`, invoked 4-byte `invoked_selectors`, `expected_runtime_codehash` (for EIP-7702
/// EOAs, the `keccak256` of the exact 23-byte `0xef0100 || delegate` designator), and the full
/// [`SealedProxyExpectation`] (implementation, beacon, delegate, or Diamond facet pins).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SealedCodePin {
    /// Target contract or EIP-7702 EOA address.
    pub address: Address,
    /// Expected non-empty runtime bytecode `keccak256` at `address`.
    pub expected_runtime_codehash: B256,
    /// Invoked 4-byte selectors pinned on this contract (sorted & deduplicated canonically).
    #[serde(default)]
    pub invoked_selectors: Vec<[u8; 4]>,
    /// Sealed proxy / EIP-7702 expectation preserving manifest constraints fail-closed.
    pub proxy: SealedProxyExpectation,
}

impl SealedCodePin {
    /// Writes canonical sorted commitment bytes of this code pin into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.address)
            .write_b256(self.expected_runtime_codehash);
        if self
            .invoked_selectors
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a < b))
        {
            w.write_u32(u32::try_from(self.invoked_selectors.len()).unwrap_or(u32::MAX));
            for sel in &self.invoked_selectors {
                w.write_bytes(sel);
            }
        } else {
            let mut selectors = Vec::with_capacity(self.invoked_selectors.len());
            selectors.extend_from_slice(&self.invoked_selectors);
            selectors.sort_unstable();
            selectors.dedup();
            w.write_u32(u32::try_from(selectors.len()).unwrap_or(u32::MAX));
            for sel in &selectors {
                w.write_bytes(sel);
            }
        }
        self.proxy.write_canonical(w);
    }
}

/// Sealed commitment to a mandatory terminal onchain post-condition guard call inside the same
/// atomic reverting transaction (`FC-10` / Blocker #4).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PostConditionCommitment {
    /// Onchain `HpmPostConditionGuard` (or equivalent reverting guard) contract address.
    pub guard_address: Address,
    /// Zero-based index of the mandatory terminal guard call inside the atomic bundle
    /// (`calls` index for `Multicall3`, `commands` index for `Weiroll`/`Makina`).
    pub mandatory_guard_call_index: u32,
    /// Canonical BLAKE3 digest committing the exact guard assertion parameters (minimum outputs,
    /// final health-factor band checkpoints, codehash pins, and deadline).
    pub checks_digest: B256,
    /// Count of enforced minimum output/balance assertions committed in `checks_digest`.
    pub min_output_check_count: u32,
    /// Count of enforced lending health-factor band assertions committed in `checks_digest`.
    pub health_check_count: u32,
    /// Count of enforced inclusion-time codehash pin checks committed in `checks_digest`.
    pub codehash_pin_count: u32,
}

impl PostConditionCommitment {
    /// Computes the single canonical domain-separated BLAKE3 digest over the exact encoded
    /// `HpmPostConditionGuard` calldata bytes (`FC-10` / Blocker #3).
    ///
    /// Shared by `hpm-lowering` (when sealing `PostConditionCommitment::checks_digest`) and
    /// `hpm-sim` (when verifying the committed REVM guard call frame's executed calldata).
    #[must_use]
    pub fn compute_checks_digest(guard_calldata: &[u8]) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/postcondition-checks");
        w.write_bytes(guard_calldata);
        w.finalize()
    }

    /// Writes canonical post-condition guard commitment bytes into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.guard_address)
            .write_u32(self.mandatory_guard_call_index)
            .write_b256(self.checks_digest)
            .write_u32(self.min_output_check_count)
            .write_u32(self.health_check_count)
            .write_u32(self.codehash_pin_count);
    }
}

fn write_opt_address(w: &mut CanonicalWriter, addr: Option<Address>) {
    match addr {
        None => {
            w.write_u8(0);
        }
        Some(a) => {
            w.write_u8(1).write_address(a);
        }
    }
}

fn write_opt_b256(w: &mut CanonicalWriter, hash: Option<B256>) {
    match hash {
        None => {
            w.write_u8(0);
        }
        Some(h) => {
            w.write_u8(1).write_b256(h);
        }
    }
}

fn is_empty_or_zero_hash(hash: B256) -> bool {
    hash.is_zero() || hash == KECCAK256_EMPTY
}

/// Single concrete call inside a `Multicall3.aggregate3Value` batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Multicall3Call {
    /// Target contract address.
    pub target: Address,
    /// `false` for all mandatory legs (`true` ONLY for explicitly optional reward claims).
    pub allow_failure: bool,
    /// Native ETH value forwarded with this sub-call.
    pub value: U256,
    /// Exact ABI-encoded calldata bytes.
    pub call_data: Bytes,
}

/// Single raw EIP-1559 transaction inside a sequential `RawCalldata` bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCallTx {
    /// Target contract or recipient address.
    pub to: Address,
    /// Native ETH value in wei.
    pub value: U256,
    /// Exact calldata bytes.
    pub call_data: Bytes,
}

/// Closed concrete backend executable payload emitted by `hpm-lowering` BEFORE local REVM
/// simulation and user approval.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lowered execution payload ontology matching ExecutionTarget 1:1"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum LoweredPayload {
    /// Enso/standard Weiroll atomic VM commands + state slots (selector-pinned, zero unchecked raw-data).
    Weiroll {
        /// 32-byte Weiroll command words.
        commands: Vec<B256>,
        /// Initial Weiroll state array (`len <= 127`).
        state: Vec<Bytes>,
    },
    /// Merkle-guarded Makina / Medici Weiroll instruction + proof.
    Makina {
        /// Concrete Makina verifier dialect.
        dialect: MakinaDialect,
        /// 32-byte Weiroll command words.
        commands: Vec<B256>,
        /// Initial Weiroll state array (`len <= 127`).
        state: Vec<Bytes>,
        /// MSB-first `uint128` slot-index commitment bitmap.
        checked_bitmap: u128,
        /// Computed Merkle leaf hash.
        merkle_leaf: B256,
        /// Sibling Merkle proof nodes.
        merkle_proof: Vec<B256>,
        /// Active onchain Merkle root verified at Stage 2.
        expected_root: B256,
    },
    /// Canonical `Multicall3` batch (`aggregate3` / `aggregate3Value`).
    Multicall3 {
        /// Ordered sub-calls.
        calls: Vec<Multicall3Call>,
    },
    /// Sequential raw EIP-1559 calldata transactions.
    RawCalldata {
        /// Ordered transactions.
        txs: Vec<RawCallTx>,
    },
}

impl LoweredPayload {
    /// Writes exact canonical payload bytes into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Weiroll { commands, state } => {
                w.write_u8(0);
                write_weiroll_body(w, commands, state);
            }
            Self::Makina {
                dialect,
                commands,
                state,
                checked_bitmap,
                merkle_leaf,
                merkle_proof,
                expected_root,
            } => {
                w.write_u8(1).write_u8(match dialect {
                    MakinaDialect::MediciV1 => 0,
                    MakinaDialect::MakinaCoreV2 => 1,
                    MakinaDialect::MakinaX => 2,
                });
                write_weiroll_body(w, commands, state);
                w.write_u128(*checked_bitmap)
                    .write_b256(*merkle_leaf)
                    .write_b256(*expected_root)
                    .write_u32(u32::try_from(merkle_proof.len()).unwrap_or(u32::MAX));
                for node in merkle_proof {
                    w.write_b256(*node);
                }
            }
            Self::Multicall3 { calls } => {
                w.write_u8(2)
                    .write_u32(u32::try_from(calls.len()).unwrap_or(u32::MAX));
                for call in calls {
                    w.write_address(call.target)
                        .write_u8(u8::from(call.allow_failure))
                        .write_u256(call.value)
                        .write_bytes(&call.call_data);
                }
            }
            Self::RawCalldata { txs } => {
                w.write_u8(3)
                    .write_u32(u32::try_from(txs.len()).unwrap_or(u32::MAX));
                for tx in txs {
                    w.write_address(tx.to)
                        .write_u256(tx.value)
                        .write_bytes(&tx.call_data);
                }
            }
        }
    }

    /// Computes a domain-separated BLAKE3 digest over the exact lowered calldata payload.
    #[must_use]
    pub fn calldata_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/lowered-payload");
        self.write_canonical(&mut w);
        w.finalize()
    }
}

fn write_weiroll_body(w: &mut CanonicalWriter, commands: &[B256], state: &[Bytes]) {
    w.write_u32(u32::try_from(commands.len()).unwrap_or(u32::MAX));
    for cmd in commands {
        w.write_b256(*cmd);
    }
    w.write_u32(u32::try_from(state.len()).unwrap_or(u32::MAX));
    for slot in state {
        w.write_bytes(slot);
    }
}

/// Complete lowered execution artifact bound to a unique [`ExecutionId`] (`SPEC-01 §8.4`).
///
/// Seals the immutable ordered list of concrete EVM transactions ([`Self::transactions`]),
/// required upstream receipt boundaries ([`Self::required_boundaries`]), complete proxy/code
/// identity pins ([`Self::sealed_code_pins`]), and mandatory terminal post-condition guard
/// commitment ([`Self::postcondition_commitment`]) directly inside [`Self::compute_execution_id`].
///
/// Any post-lowering mutation to ANY executable transaction byte, target, sender, executor, native
/// value, nonce, fee cap, pinned block, code pin, required boundary, post-condition guard, mandate
/// hash, or expiry alters [`Self::compute_execution_id`] and halts broadcast (`FC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweredBundle {
    /// Bundle ID within the owning plan.
    pub bundle_id: u32,
    /// Originating compiled [`ProgramId`].
    pub program_id: ProgramId,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Target EVM chain.
    pub chain: Chain,
    /// Lowered backend target.
    pub target: ExecutionTarget,
    /// Originating transaction sender EOA.
    pub sender: Address,
    /// Onchain executor/VM contract address (or EOA for `RawCalldata`).
    pub executor: Address,
    /// Primary transaction `to` address.
    pub target_address: Address,
    /// Top-level native ETH value forwarded in wei.
    pub native_value: U256,
    /// Bound starting sender transaction nonce.
    pub nonce: u64,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Pinned snapshot block reference.
    pub block_ref: BlockRef,
    /// Verified runtime codehashes of all touched contracts.
    pub verified_codehashes: BTreeMap<Address, B256>,
    /// Verified proxy implementation / Diamond facet codehashes.
    pub verified_impl_codehashes: BTreeMap<Address, B256>,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
    /// Approval expiration Unix timestamp in seconds.
    pub expires_at_unix_secs: u64,
    /// Immutable ordered concrete EVM transaction envelopes (`to`, `value`, `nonce`, `data`)
    /// executed by local REVM simulation, operator-approved, and signed for broadcast (`FC-01`).
    #[serde(default)]
    pub transactions: Vec<SealedTxEnvelope>,
    /// Explicit upstream async/receipt boundaries that MUST be finalized and reserved before
    /// approval or broadcast (`FC-07` / Blocker #2).
    #[serde(default)]
    pub required_boundaries: Vec<BoundaryId>,
    /// Complete sealed proxy mode, address, selector, runtime, implementation, and Diamond facet
    /// expectations (`FC-02` / Blocker #3).
    #[serde(default)]
    pub sealed_code_pins: Vec<SealedCodePin>,
    /// Mandatory terminal onchain post-condition guard commitment sealed inside the same atomic
    /// reverting transaction (`FC-10` / Blocker #4).
    #[serde(default)]
    pub postcondition_commitment: Option<PostConditionCommitment>,
    /// Concrete structured lowered payload corresponding to [`Self::transactions`].
    pub payload: LoweredPayload,
}

impl LoweredBundle {
    /// Returns the BLAKE3 digest of the structured lowered payload.
    #[must_use]
    pub fn calldata_hash(&self) -> B256 {
        self.payload.calldata_hash()
    }

    /// Computes a domain-separated BLAKE3 digest over `(chain, sender)` and the exact ordered
    /// [`Self::transactions`] envelope list (`FC-01`).
    #[must_use]
    pub fn transactions_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/sealed-tx-envelopes");
        w.write_u64(self.chain.chain_id().0)
            .write_address(self.sender)
            .write_u32(u32::try_from(self.transactions.len()).unwrap_or(u32::MAX));
        for tx in &self.transactions {
            tx.write_canonical(&mut w);
        }
        w.finalize()
    }

    /// Returns the mandatory terminal guard call index if a [`PostConditionCommitment`] is sealed.
    #[must_use]
    pub fn mandatory_guard_call_index(&self) -> Option<u32> {
        self.postcondition_commitment
            .as_ref()
            .map(|c| c.mandatory_guard_call_index)
    }

    /// Computes the canonical [`ExecutionId`] (`context = "hpm.dev/v1/execution-artifact"`),
    /// strictly distinct from [`ProgramId`].
    ///
    /// Commits EVERY concrete [`SealedTxEnvelope`] (`chain`, `sender`, `to`, `value`, `nonce`,
    /// `data`), sorted/deduplicated [`Self::required_boundaries`], canonically ordered
    /// [`Self::sealed_code_pins`], [`Self::postcondition_commitment`], verified codehashes,
    /// policy/mandate hash, expiration, and structured [`Self::payload`]. Two bundles with
    /// different executable transaction bytes can NEVER share an [`ExecutionId`] (`FC-01`).
    #[must_use]
    pub fn compute_execution_id(&self) -> ExecutionId {
        let mut w = CanonicalWriter::new("hpm.dev/v1/execution-artifact");
        w.write_u32(self.bundle_id)
            .write_b256(self.program_id.0)
            .write_u16(self.wave)
            .write_u64(self.chain.chain_id().0);

        match self.target {
            ExecutionTarget::Weiroll => {
                w.write_u8(0);
            }
            ExecutionTarget::Makina { dialect } => {
                w.write_u8(1).write_u8(match dialect {
                    MakinaDialect::MediciV1 => 0,
                    MakinaDialect::MakinaCoreV2 => 1,
                    MakinaDialect::MakinaX => 2,
                });
            }
            ExecutionTarget::Multicall3 => {
                w.write_u8(2);
            }
            ExecutionTarget::RawCalldata => {
                w.write_u8(3);
            }
        }

        w.write_address(self.sender)
            .write_address(self.executor)
            .write_address(self.target_address)
            .write_u256(self.native_value)
            .write_u64(self.nonce)
            .write_u128(self.max_fee_per_gas)
            .write_u128(self.max_priority_fee_per_gas)
            .write_u64(self.gas_limit)
            .write_u64(self.block_ref.chain.chain_id().0)
            .write_u64(self.block_ref.number)
            .write_b256(self.block_ref.hash)
            .write_b256(self.block_ref.parent_hash)
            .write_b256(self.block_ref.state_root)
            .write_u64(self.block_ref.timestamp)
            .write_b256(self.mandate_hash)
            .write_u64(self.expires_at_unix_secs);

        w.write_u32(u32::try_from(self.verified_codehashes.len()).unwrap_or(u32::MAX));
        for (&addr, &hash) in &self.verified_codehashes {
            w.write_address(addr).write_b256(hash);
        }

        w.write_u32(u32::try_from(self.verified_impl_codehashes.len()).unwrap_or(u32::MAX));
        for (&addr, &hash) in &self.verified_impl_codehashes {
            w.write_address(addr).write_b256(hash);
        }

        // Commit exact immutable ordered executable EVM transaction list (FC-01).
        w.write_u32(u32::try_from(self.transactions.len()).unwrap_or(u32::MAX));
        for tx in &self.transactions {
            tx.write_canonical(&mut w);
        }

        // Commit sorted & deduplicated required upstream receipt boundaries (FC-07).
        // Zero-allocation fast path when already strictly ascending (no duplicates).
        if self
            .required_boundaries
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a < b))
        {
            w.write_u32(u32::try_from(self.required_boundaries.len()).unwrap_or(u32::MAX));
            for &bid in &self.required_boundaries {
                w.write_u32(bid.0);
            }
        } else {
            let mut boundaries = Vec::with_capacity(self.required_boundaries.len());
            boundaries.extend_from_slice(&self.required_boundaries);
            boundaries.sort_unstable();
            boundaries.dedup();
            w.write_u32(u32::try_from(boundaries.len()).unwrap_or(u32::MAX));
            for &bid in &boundaries {
                w.write_u32(bid.0);
            }
        }

        // Commit canonically ordered sealed code/proxy/selector/facet pins (FC-02).
        // Zero-allocation fast path when already sorted; fallback sorts borrowed refs without
        // deep-cloning any `SealedCodePin`.
        if self
            .sealed_code_pins
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a <= b))
        {
            w.write_u32(u32::try_from(self.sealed_code_pins.len()).unwrap_or(u32::MAX));
            for pin in &self.sealed_code_pins {
                pin.write_canonical(&mut w);
            }
        } else {
            let mut pin_refs: Vec<&SealedCodePin> = self.sealed_code_pins.iter().collect();
            pin_refs.sort();
            w.write_u32(u32::try_from(pin_refs.len()).unwrap_or(u32::MAX));
            for pin in pin_refs {
                pin.write_canonical(&mut w);
            }
        }

        // Commit mandatory onchain post-condition guard commitment (FC-10).
        match &self.postcondition_commitment {
            None => {
                w.write_u8(0);
            }
            Some(pc) => {
                w.write_u8(1);
                pc.write_canonical(&mut w);
            }
        }

        self.payload.write_canonical(&mut w);
        ExecutionId(w.finalize())
    }

    /// Validates structural and cryptographic sealing invariants across [`Self::transactions`],
    /// [`Self::required_boundaries`], [`Self::sealed_code_pins`], and
    /// [`Self::postcondition_commitment`] fail-closed (`FC-01`/`FC-02`/`FC-07`/`FC-10`).
    ///
    /// # Errors
    ///
    /// Returns [`IrError::EmptySealedTransactions`] or [`IrError::InvalidSealedBundle`] on any
    /// invariant violation.
    pub fn validate_sealed_invariants(&self) -> Result<(), IrError> {
        if self.transactions.is_empty() {
            return Err(IrError::EmptySealedTransactions);
        }

        if self.wave > 0 && self.required_boundaries.is_empty() {
            return Err(IrError::InvalidSealedBundle(format!(
                "post-async wave {} bundle {} must declare at least one required_boundary",
                self.wave, self.bundle_id
            )));
        }

        // Verify strictly sequential nonces and exact native ETH value conservation.
        let mut total_value = U256::ZERO;
        for (idx, tx) in self.transactions.iter().enumerate() {
            let offset = u64::try_from(idx).map_err(|_| IrError::CapacityExceeded)?;
            let expected_nonce = self.nonce.checked_add(offset).ok_or_else(|| {
                IrError::InvalidSealedBundle("sealed transaction nonce overflow".to_owned())
            })?;
            if tx.nonce != expected_nonce {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed tx #{idx} nonce {} != expected sequential nonce {expected_nonce}",
                    tx.nonce
                )));
            }
            total_value = total_value.checked_add(tx.value).ok_or_else(|| {
                IrError::InvalidSealedBundle("sealed transaction value sum overflow".to_owned())
            })?;
        }
        if total_value != self.native_value {
            return Err(IrError::InvalidSealedBundle(format!(
                "sealed tx value sum {total_value} != bundle.native_value {}",
                self.native_value
            )));
        }

        // Verify backend-specific envelope consistency.
        self.validate_payload_tx_consistency()?;

        // Validate sealed code pins: non-zero/non-empty hashes & no contradictory duplicates.
        validate_sealed_code_pins(&self.sealed_code_pins)?;

        // Validate post-condition commitment structural bounds if present.
        if let Some(ref pc) = self.postcondition_commitment {
            validate_postcondition_commitment(pc, &self.payload)?;
        }

        Ok(())
    }

    fn validate_payload_tx_consistency(&self) -> Result<(), IrError> {
        match (&self.target, &self.payload) {
            (ExecutionTarget::Weiroll, LoweredPayload::Weiroll { .. })
            | (ExecutionTarget::Makina { .. }, LoweredPayload::Makina { .. })
            | (ExecutionTarget::Multicall3, LoweredPayload::Multicall3 { .. }) => {
                if self.transactions.len() != 1 {
                    return Err(IrError::InvalidSealedBundle(format!(
                        "atomic backend {:?} must seal exactly 1 transaction, found {}",
                        self.target,
                        self.transactions.len()
                    )));
                }
                if let Some(tx) = self.transactions.first() {
                    if tx.to != self.target_address {
                        return Err(IrError::InvalidSealedBundle(format!(
                            "sealed tx.to {} != bundle.target_address {}",
                            tx.to, self.target_address
                        )));
                    }
                    if tx.data.is_empty() {
                        return Err(IrError::InvalidSealedBundle(
                            "atomic backend sealed transaction has empty calldata".to_owned(),
                        ));
                    }
                }
            }
            (ExecutionTarget::RawCalldata, LoweredPayload::RawCalldata { txs }) => {
                if self.transactions.len() != txs.len() {
                    return Err(IrError::InvalidSealedBundle(format!(
                        "RawCalldata sealed tx count {} != payload tx count {}",
                        self.transactions.len(),
                        txs.len()
                    )));
                }
                for (idx, (sealed_tx, raw_tx)) in
                    self.transactions.iter().zip(txs.iter()).enumerate()
                {
                    let sealed_tuple = (sealed_tx.to, sealed_tx.value, sealed_tx.data.as_ref());
                    let raw_tuple = (raw_tx.to, raw_tx.value, raw_tx.call_data.as_ref());
                    if sealed_tuple != raw_tuple {
                        return Err(IrError::InvalidSealedBundle(format!(
                            "RawCalldata sealed tx #{idx} disagrees with LoweredPayload::RawCalldata"
                        )));
                    }
                }
            }
            _ => {
                return Err(IrError::InvalidSealedBundle(format!(
                    "bundle target {:?} does not match payload variant",
                    self.target
                )));
            }
        }
        Ok(())
    }

    /// Enforces byte-identity against an operator-approved [`ExecutionId`] (`FC-01`).
    ///
    /// # Errors
    ///
    /// Returns [`IrError::ExecutionIdMismatch`] if any single field or payload byte differs.
    pub fn verify_byte_identity(&self, approved: ExecutionId) -> Result<(), IrError> {
        let candidate = self.compute_execution_id();
        if candidate != approved {
            return Err(IrError::ExecutionIdMismatch {
                approved,
                candidate,
            });
        }
        Ok(())
    }
}

fn validate_sealed_code_pins(pins: &[SealedCodePin]) -> Result<(), IrError> {
    let mut seen_pins: BTreeMap<Address, &SealedCodePin> = BTreeMap::new();
    for pin in pins {
        if is_empty_or_zero_hash(pin.expected_runtime_codehash) {
            return Err(IrError::InvalidSealedBundle(format!(
                "sealed code pin for {} has zero or empty runtime codehash",
                pin.address
            )));
        }
        validate_sealed_proxy_expectation(pin.address, &pin.proxy)?;
        if let Some(prev) = seen_pins.insert(pin.address, pin)
            && *prev != *pin
        {
            return Err(IrError::InvalidSealedBundle(format!(
                "contradictory duplicate sealed_code_pins for {}",
                pin.address
            )));
        }
    }
    Ok(())
}

fn validate_sealed_proxy_expectation(
    address: Address,
    proxy: &SealedProxyExpectation,
) -> Result<(), IrError> {
    match proxy {
        SealedProxyExpectation::None => Ok(()),
        SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address,
            expected_beacon_codehash,
            expected_impl_codehash,
            ..
        } => {
            if is_empty_or_zero_hash(*expected_impl_codehash) {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Beacon proxy pin for {address} has zero or empty implementation codehash"
                )));
            }
            let Some(beacon_addr) = expected_beacon_address else {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Beacon proxy pin for {address} missing expected_beacon_address (FC-02)"
                )));
            };
            if beacon_addr.is_zero() {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Beacon proxy pin for {address} has zero expected_beacon_address"
                )));
            }
            let Some(beacon_hash) = expected_beacon_codehash else {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Beacon proxy pin for {address} missing expected_beacon_codehash (FC-02)"
                )));
            };
            if is_empty_or_zero_hash(*beacon_hash) {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Beacon proxy pin for {address} has zero or empty expected_beacon_codehash"
                )));
            }
            Ok(())
        }
        SealedProxyExpectation::Eip1967 {
            expected_impl_codehash,
            ..
        }
        | SealedProxyExpectation::Eip1167Clone {
            expected_impl_codehash,
            ..
        }
        | SealedProxyExpectation::CompoundMTokenDelegator {
            expected_impl_codehash,
            ..
        }
        | SealedProxyExpectation::CompoundUnitroller {
            expected_impl_codehash,
            ..
        } => {
            if is_empty_or_zero_hash(*expected_impl_codehash) {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed proxy pin for {address} has zero or empty implementation codehash"
                )));
            }
            Ok(())
        }
        SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
            if selector_facets.is_empty() {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed Diamond pin for {address} requires at least one selector facet"
                )));
            }
            for facet in selector_facets {
                if facet.expected_facet_address.is_zero()
                    || is_empty_or_zero_hash(facet.expected_facet_codehash)
                {
                    return Err(IrError::InvalidSealedBundle(format!(
                        "sealed Diamond pin for {address} has invalid facet address or codehash"
                    )));
                }
            }
            Ok(())
        }
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            expected_delegate_codehash,
        } => {
            if expected_delegate_address.is_zero()
                || is_empty_or_zero_hash(*expected_delegate_codehash)
            {
                return Err(IrError::InvalidSealedBundle(format!(
                    "sealed EIP-7702 pin for {address} has zero delegate or empty delegate codehash"
                )));
            }
            Ok(())
        }
    }
}

fn validate_postcondition_commitment(
    pc: &PostConditionCommitment,
    payload: &LoweredPayload,
) -> Result<(), IrError> {
    if pc.guard_address.is_zero() {
        return Err(IrError::InvalidSealedBundle(
            "postcondition_commitment guard_address must be non-zero".to_owned(),
        ));
    }
    if pc.checks_digest.is_zero() {
        return Err(IrError::InvalidSealedBundle(
            "postcondition_commitment checks_digest must be non-zero".to_owned(),
        ));
    }
    let idx =
        usize::try_from(pc.mandatory_guard_call_index).map_err(|_| IrError::CapacityExceeded)?;
    match payload {
        LoweredPayload::Weiroll { commands, .. } | LoweredPayload::Makina { commands, .. } => {
            if idx >= commands.len() {
                return Err(IrError::InvalidSealedBundle(format!(
                    "mandatory_guard_call_index {idx} out of bounds for {} Weiroll/Makina commands",
                    commands.len()
                )));
            }
        }
        LoweredPayload::Multicall3 { calls } => {
            let Some(call) = calls.get(idx) else {
                return Err(IrError::InvalidSealedBundle(format!(
                    "mandatory_guard_call_index {idx} out of bounds for {} Multicall3 calls",
                    calls.len()
                )));
            };
            if call.target != pc.guard_address {
                return Err(IrError::InvalidSealedBundle(format!(
                    "Multicall3 guard call #{idx} targets {} != guard_address {}",
                    call.target, pc.guard_address
                )));
            }
            if call.allow_failure {
                return Err(IrError::InvalidSealedBundle(format!(
                    "Multicall3 mandatory guard call #{idx} must have allow_failure = false"
                )));
            }
        }
        LoweredPayload::RawCalldata { txs } => {
            if txs.len() != 1 || idx != 0 {
                return Err(IrError::InvalidSealedBundle(
                    "RawCalldata cannot enforce an atomic same-tx postcondition guard across multiple transactions"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}
