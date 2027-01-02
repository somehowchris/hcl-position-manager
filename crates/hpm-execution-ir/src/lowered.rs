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
                write_canonical_diamond_facets(w, selector_facets);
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
        write_canonical_selectors(w, &self.invoked_selectors);
        self.proxy.write_canonical(w);
    }
}

/// Stack-sorted threshold for unsorted `invoked_selectors` / `selector_facets` lists.
const SMALL_SORT_STACK_CAP: usize = 16;

fn write_canonical_diamond_facets(
    w: &mut CanonicalWriter,
    selector_facets: &[SealedDiamondFacetPin],
) {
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
        return;
    }
    if let Some(first) = selector_facets.first()
        && selector_facets.len() <= SMALL_SORT_STACK_CAP
    {
        let mut stack = [first; SMALL_SORT_STACK_CAP];
        let len = selector_facets.len();
        if let Some(buf) = stack.get_mut(..len) {
            for (dst, src) in buf.iter_mut().zip(selector_facets.iter()) {
                *dst = src;
            }
            buf.sort_unstable();
            let unique = dedup_sorted_slice(buf);
            w.write_u32(u32::try_from(unique).unwrap_or(u32::MAX));
            if let Some(deduped) = buf.get(..unique) {
                for pin in deduped {
                    w.write_bytes(&pin.selector)
                        .write_address(pin.expected_facet_address)
                        .write_b256(pin.expected_facet_codehash);
                }
            }
            return;
        }
    }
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

fn write_canonical_selectors(w: &mut CanonicalWriter, invoked_selectors: &[[u8; 4]]) {
    if invoked_selectors
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a < b))
    {
        w.write_u32(u32::try_from(invoked_selectors.len()).unwrap_or(u32::MAX));
        for sel in invoked_selectors {
            w.write_bytes(sel);
        }
        return;
    }
    if invoked_selectors.len() <= SMALL_SORT_STACK_CAP {
        let mut stack = [[0u8; 4]; SMALL_SORT_STACK_CAP];
        let len = invoked_selectors.len();
        if let Some(buf) = stack.get_mut(..len) {
            buf.copy_from_slice(invoked_selectors);
            buf.sort_unstable();
            let unique = dedup_sorted_slice(buf);
            w.write_u32(u32::try_from(unique).unwrap_or(u32::MAX));
            if let Some(deduped) = buf.get(..unique) {
                for sel in deduped {
                    w.write_bytes(sel);
                }
            }
            return;
        }
    }
    let mut selectors = Vec::with_capacity(invoked_selectors.len());
    selectors.extend_from_slice(invoked_selectors);
    selectors.sort_unstable();
    selectors.dedup();
    w.write_u32(u32::try_from(selectors.len()).unwrap_or(u32::MAX));
    for sel in &selectors {
        w.write_bytes(sel);
    }
}

fn dedup_sorted_slice<T: Copy + Eq>(slice: &mut [T]) -> usize {
    if slice.len() <= 1 {
        return slice.len();
    }
    let mut write = 1usize;
    for read in 1..slice.len() {
        let Some(&curr) = slice.get(read) else {
            break;
        };
        let Some(&prev) = slice.get(write.saturating_sub(1)) else {
            break;
        };
        if curr != prev {
            if let Some(slot) = slice.get_mut(write) {
                *slot = curr;
            }
            write = write.saturating_add(1);
        }
    }
    write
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

#[inline]
fn is_empty_or_zero_hash(hash: B256) -> bool {
    const KECCAK_EMPTY_LO: u64 =
        u64::from_le_bytes([0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c]);
    let b = hash.0;
    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    if w0 == 0 {
        return hash.is_zero();
    }
    w0 == KECCAK_EMPTY_LO && hash == KECCAK256_EMPTY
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

/// Extra ABI arguments shared by `Caliber` and `MakinaXModule` instruction dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaCaliberDispatch {
    /// Position identifier of the primary instruction and any paired accounting instruction.
    pub position_id: U256,
    /// Whether the position represents a debt.
    pub is_debt: bool,
    /// Group identifier of the primary instruction.
    pub group_id: U256,
    /// Tokens whose balances the primary instruction affects.
    pub affected_tokens: Vec<Address>,
    /// Position tokens tracked by the primary instruction.
    pub position_tokens: Vec<Address>,
    /// Top-level entrypoint and its additional arguments.
    pub entrypoint: MakinaCaliberEntrypoint,
}

/// Top-level `Caliber` and `MakinaXModule` calls supported by the lowering pipeline.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of standalone Makina entrypoints"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MakinaCaliberEntrypoint {
    /// `managePosition(primary, accounting)`, using a default struct when accounting is absent.
    ManagePosition {
        /// Secondary accounting instruction verified under the same Merkle root.
        paired_accounting: Option<Box<MakinaAccountingDispatch>>,
    },
    /// `accountForPosition(primary)`.
    AccountForPosition,
    /// `harvest(primary, swapOrders)`.
    Harvest {
        /// Ordered swaps executed alongside the harvest instruction.
        swap_orders: Vec<MakinaDispatchSwapOrder>,
    },
}

impl MakinaCaliberEntrypoint {
    /// Returns the Solidity `uint8` instruction type corresponding to this entrypoint.
    #[must_use]
    pub const fn instruction_type(&self) -> u8 {
        match self {
            Self::ManagePosition { .. } => 0,
            Self::AccountForPosition => 1,
            Self::Harvest { .. } => 2,
        }
    }
}

/// Accounting instruction paired with a `managePosition` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaAccountingDispatch {
    /// Group identifier of the accounting instruction.
    pub group_id: U256,
    /// Tokens whose balances the accounting instruction affects.
    pub affected_tokens: Vec<Address>,
    /// Position tokens tracked by the accounting instruction.
    pub position_tokens: Vec<Address>,
    /// Weiroll command words for accounting.
    pub commands: Vec<B256>,
    /// Initial Weiroll state slots for accounting.
    pub state: Vec<Bytes>,
    /// Checked accounting state slots.
    pub state_bitmap: u128,
    /// Sibling nodes for the accounting instruction's Merkle proof.
    pub merkle_proof: Vec<B256>,
}

/// ABI fields of a `SwapOrder` passed to a Makina `harvest` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaDispatchSwapOrder {
    /// External swapper identifier.
    pub swapper_id: u16,
    /// Swapper calldata.
    pub data: Bytes,
    /// Input token address.
    pub input_token: Address,
    /// Output token address.
    pub output_token: Address,
    /// Exact input token amount.
    pub input_amount: U256,
    /// Minimum output token amount.
    pub min_output_amount: U256,
}

/// Top-level ABI dispatch derived from a [`LoweredPayload`].
#[expect(
    clippy::exhaustive_enums,
    reason = "dispatch for every supported lowered payload"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoweredDispatch<'a> {
    /// `Multicall3.aggregate3` when all calls forward zero ETH.
    Multicall3Aggregate3,
    /// `Multicall3.aggregate3Value` when any call forwards ETH.
    Multicall3Aggregate3Value,
    /// One transaction per raw calldata statement.
    RawCalldata,
    /// Enso Weiroll `execute(bytes32[],bytes[])`.
    WeirollExecute,
    /// Medici `executeAndReturnData11818653(bytes32[],bytes[],uint128,bytes32[])`.
    MediciV1,
    /// `Caliber` or `MakinaXModule`, with extra arguments on newly lowered payloads.
    MakinaCaliber {
        /// Verifier dialect of the call.
        dialect: MakinaDialect,
        /// `None` when reading a legacy payload that predates the dispatch commitment.
        dispatch: Option<&'a MakinaCaliberDispatch>,
    },
}

/// Closed concrete backend executable payload emitted by `hpm-lowering` BEFORE local REVM
/// simulation and user approval.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lowered execution payload ontology matching ExecutionTarget 1:1"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", try_from = "PayloadFields")]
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
        /// Additional calldata arguments for Core V2 and `MakinaX` dispatch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dispatch: Option<Box<MakinaCaliberDispatch>>,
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

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PayloadBackend {
    Weiroll,
    Makina,
    Multicall3,
    RawCalldata,
}

// Deserializing an internally tagged enum via Serde's buffered content loses support for
// JSON u128 values. Read the fields directly so legacy numeric Makina bitmaps round-trip.
#[derive(Deserialize)]
struct PayloadFields {
    backend: PayloadBackend,
    commands: Option<Vec<B256>>,
    state: Option<Vec<Bytes>>,
    dialect: Option<MakinaDialect>,
    checked_bitmap: Option<u128>,
    merkle_leaf: Option<B256>,
    merkle_proof: Option<Vec<B256>>,
    expected_root: Option<B256>,
    dispatch: Option<Box<MakinaCaliberDispatch>>,
    calls: Option<Vec<Multicall3Call>>,
    txs: Option<Vec<RawCallTx>>,
}

impl TryFrom<PayloadFields> for LoweredPayload {
    type Error = &'static str;

    fn try_from(fields: PayloadFields) -> Result<Self, Self::Error> {
        Ok(match fields.backend {
            PayloadBackend::Weiroll => Self::Weiroll {
                commands: fields.commands.ok_or("missing field commands")?,
                state: fields.state.ok_or("missing field state")?,
            },
            PayloadBackend::Makina => Self::Makina {
                dialect: fields.dialect.ok_or("missing field dialect")?,
                commands: fields.commands.ok_or("missing field commands")?,
                state: fields.state.ok_or("missing field state")?,
                checked_bitmap: fields
                    .checked_bitmap
                    .ok_or("missing field checked_bitmap")?,
                merkle_leaf: fields.merkle_leaf.ok_or("missing field merkle_leaf")?,
                merkle_proof: fields.merkle_proof.ok_or("missing field merkle_proof")?,
                expected_root: fields.expected_root.ok_or("missing field expected_root")?,
                dispatch: fields.dispatch,
            },
            PayloadBackend::Multicall3 => Self::Multicall3 {
                calls: fields.calls.ok_or("missing field calls")?,
            },
            PayloadBackend::RawCalldata => Self::RawCalldata {
                txs: fields.txs.ok_or("missing field txs")?,
            },
        })
    }
}

impl LoweredPayload {
    /// Identifies the exact top-level ABI dispatch represented by this payload.
    #[must_use]
    pub fn dispatch(&self) -> LoweredDispatch<'_> {
        match self {
            Self::Weiroll { .. } => LoweredDispatch::WeirollExecute,
            Self::Makina {
                dialect: MakinaDialect::MediciV1,
                ..
            } => LoweredDispatch::MediciV1,
            Self::Makina {
                dialect, dispatch, ..
            } => LoweredDispatch::MakinaCaliber {
                dialect: *dialect,
                dispatch: dispatch.as_deref(),
            },
            Self::Multicall3 { calls } => {
                if calls.iter().any(|call| !call.value.is_zero()) {
                    LoweredDispatch::Multicall3Aggregate3Value
                } else {
                    LoweredDispatch::Multicall3Aggregate3
                }
            }
            Self::RawCalldata { .. } => LoweredDispatch::RawCalldata,
        }
    }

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
                dispatch,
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
                // Preserve the v1 canonical bytes of legacy artifacts without dispatch metadata.
                if let Some(dispatch) = dispatch {
                    w.write_u8(1);
                    dispatch.write_canonical(w);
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

impl MakinaCaliberDispatch {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u256(self.position_id)
            .write_u8(u8::from(self.is_debt))
            .write_u256(self.group_id);
        write_addresses(w, &self.affected_tokens);
        write_addresses(w, &self.position_tokens);
        w.write_u8(self.entrypoint.instruction_type());
        match &self.entrypoint {
            MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
                if let Some(accounting) = paired_accounting {
                    w.write_u8(1).write_u256(accounting.group_id);
                    write_addresses(w, &accounting.affected_tokens);
                    write_addresses(w, &accounting.position_tokens);
                    write_weiroll_body(w, &accounting.commands, &accounting.state);
                    w.write_u128(accounting.state_bitmap).write_u32(
                        u32::try_from(accounting.merkle_proof.len()).unwrap_or(u32::MAX),
                    );
                    for node in &accounting.merkle_proof {
                        w.write_b256(*node);
                    }
                } else {
                    w.write_u8(0);
                }
            }
            MakinaCaliberEntrypoint::AccountForPosition => {}
            MakinaCaliberEntrypoint::Harvest { swap_orders } => {
                w.write_u32(u32::try_from(swap_orders.len()).unwrap_or(u32::MAX));
                for order in swap_orders {
                    w.write_u16(order.swapper_id)
                        .write_bytes(&order.data)
                        .write_address(order.input_token)
                        .write_address(order.output_token)
                        .write_u256(order.input_amount)
                        .write_u256(order.min_output_amount);
                }
            }
        }
    }
}

fn write_addresses(w: &mut CanonicalWriter, addresses: &[Address]) {
    w.write_u32(u32::try_from(addresses.len()).unwrap_or(u32::MAX));
    for address in addresses {
        w.write_address(*address);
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
        write_canonical_boundaries(&mut w, &self.required_boundaries);

        // Commit canonically ordered sealed code/proxy/selector/facet pins (FC-02).
        write_canonical_code_pins(&mut w, &self.sealed_code_pins);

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
        if let (
            ExecutionTarget::Makina {
                dialect: target_dialect,
            },
            LoweredPayload::Makina {
                dialect, dispatch, ..
            },
        ) = (&self.target, &self.payload)
            && (dialect != target_dialect
                || (*dialect == MakinaDialect::MediciV1 && dispatch.is_some()))
        {
            return Err(IrError::InvalidSealedBundle(
                "sealed Makina target, payload dialect, and dispatch metadata disagree".to_owned(),
            ));
        }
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

#[cold]
#[inline(never)]
fn validate_single_code_pin_slow(pin: &SealedCodePin) -> Result<(), IrError> {
    if is_empty_or_zero_hash(pin.expected_runtime_codehash) {
        return Err(IrError::InvalidSealedBundle(format!(
            "sealed code pin for {} has zero or empty runtime codehash",
            pin.address
        )));
    }
    validate_sealed_proxy_expectation(pin.address, &pin.proxy)
}

#[inline]
fn is_valid_single_code_pin(pin: &SealedCodePin) -> bool {
    if is_empty_or_zero_hash(pin.expected_runtime_codehash) {
        return false;
    }
    match &pin.proxy {
        SealedProxyExpectation::None => true,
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
        } => !is_empty_or_zero_hash(*expected_impl_codehash),
        SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address,
            expected_beacon_codehash,
            expected_impl_codehash,
            ..
        } => {
            !is_empty_or_zero_hash(*expected_impl_codehash)
                && expected_beacon_address.is_some_and(|a| !a.is_zero())
                && expected_beacon_codehash.is_some_and(|h| !is_empty_or_zero_hash(h))
        }
        SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
            !selector_facets.is_empty()
                && selector_facets.iter().all(|f| {
                    !f.expected_facet_address.is_zero()
                        && !is_empty_or_zero_hash(f.expected_facet_codehash)
                })
        }
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            expected_delegate_codehash,
        } => {
            !expected_delegate_address.is_zero()
                && !is_empty_or_zero_hash(*expected_delegate_codehash)
        }
    }
}

#[cold]
#[inline(never)]
fn contradictory_duplicate_err(address: Address) -> IrError {
    IrError::InvalidSealedBundle(format!(
        "contradictory duplicate sealed_code_pins for {address}"
    ))
}

#[inline]
fn hash_address_u64(addr: Address) -> u64 {
    let b = addr.0.0;
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let mid = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let hi = u64::from(u32::from_le_bytes([b[16], b[17], b[18], b[19]]));
    let mixed = (lo ^ mid.rotate_left(29) ^ hi.rotate_left(13)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed ^ (mixed >> 32)
}

#[inline]
fn hash_slot(hash: u64, mask: usize) -> usize {
    let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
    usize::try_from(hash & mask_u64).unwrap_or(0)
}

#[inline]
const fn hash_tag16(hash: u64) -> u16 {
    let bytes = hash.to_le_bytes();
    u16::from_le_bytes([bytes[4], bytes[5]])
}

#[inline]
const fn pack_tag16_idx16(tag: u16, idx_plus_one: u16) -> u32 {
    let [i0, i1] = idx_plus_one.to_le_bytes();
    let [t0, t1] = tag.to_le_bytes();
    u32::from_le_bytes([i0, i1, t0, t1])
}

#[inline]
const fn unpack_tag16_idx16(entry: u32) -> (u16, u16) {
    let [i0, i1, t0, t1] = entry.to_le_bytes();
    (u16::from_le_bytes([t0, t1]), u16::from_le_bytes([i0, i1]))
}

#[inline]
fn probe_insert_tagged(
    table: &mut [u32],
    mask: usize,
    pins: &[SealedCodePin],
    pin: &SealedCodePin,
    idx_plus_one: u16,
) -> bool {
    let h = hash_address_u64(pin.address);
    let tag = hash_tag16(h);
    let mut slot = hash_slot(h, mask);
    loop {
        let Some(cell) = table.get_mut(slot) else {
            return true;
        };
        let entry = *cell;
        if entry == 0 {
            *cell = pack_tag16_idx16(tag, idx_plus_one);
            return true;
        }
        let (entry_tag, existing_p1) = unpack_tag16_idx16(entry);
        if entry_tag == tag
            && let Some(existing) = pins.get(usize::from(existing_p1).saturating_sub(1))
            && existing.address == pin.address
        {
            return *existing == *pin;
        }
        slot = slot.wrapping_add(1) & mask;
    }
}

#[inline]
fn insert_prefix_tagged(table: &mut [u32], mask: usize, pins: &[SealedCodePin], prefix_len: usize) {
    let mut last_addr: Option<Address> = None;
    if let Some(prefix) = pins.get(..prefix_len) {
        for (i, pin) in prefix.iter().enumerate() {
            if last_addr == Some(pin.address) {
                continue;
            }
            last_addr = Some(pin.address);
            let Some(idx_p1) = u16::try_from(i.saturating_add(1)).ok() else {
                break;
            };
            let h = hash_address_u64(pin.address);
            let tag = hash_tag16(h);
            let mut slot = hash_slot(h, mask);
            while let Some(cell) = table.get_mut(slot) {
                if *cell == 0 {
                    *cell = pack_tag16_idx16(tag, idx_p1);
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
    }
}

fn validate_unsorted_with_tagged_table(
    table: &mut [u32],
    pins: &[SealedCodePin],
    first_unsorted: usize,
) -> Result<(), IrError> {
    let mask = table.len().saturating_sub(1);
    insert_prefix_tagged(table, mask, pins, first_unsorted);
    if let Some(pin) = pins.get(first_unsorted)
        && let Ok(idx_p1) = u16::try_from(first_unsorted.saturating_add(1))
        && !probe_insert_tagged(table, mask, pins, pin, idx_p1)
    {
        return Err(contradictory_duplicate_err(pin.address));
    }
    if let Some(rest) = pins.get(first_unsorted.saturating_add(1)..) {
        for (offset, pin) in rest.iter().enumerate() {
            if !is_valid_single_code_pin(pin) {
                return validate_single_code_pin_slow(pin);
            }
            let idx = first_unsorted.saturating_add(1).saturating_add(offset);
            if let Ok(idx_p1) = u16::try_from(idx.saturating_add(1))
                && !probe_insert_tagged(table, mask, pins, pin, idx_p1)
            {
                return Err(contradictory_duplicate_err(pin.address));
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn validate_sealed_code_pins_btree_fallback(
    pins: &[SealedCodePin],
    start_idx: usize,
) -> Result<(), IrError> {
    let mut seen_pins: BTreeMap<Address, &SealedCodePin> = BTreeMap::new();
    if let Some(prefix) = pins.get(..start_idx) {
        for prior in prefix {
            seen_pins.insert(prior.address, prior);
        }
    }
    if let Some(rest) = pins.get(start_idx..) {
        for (offset, later) in rest.iter().enumerate() {
            if offset > 0 && !is_valid_single_code_pin(later) {
                return validate_single_code_pin_slow(later);
            }
            if let Some(prev_pin) = seen_pins.insert(later.address, later)
                && *prev_pin != *later
            {
                return Err(contradictory_duplicate_err(later.address));
            }
        }
    }
    Ok(())
}

#[inline(never)]
fn validate_unsorted_stack_256(
    pins: &[SealedCodePin],
    first_unsorted: usize,
) -> Result<(), IrError> {
    let mut stack_table = [0u32; 256];
    validate_unsorted_with_tagged_table(&mut stack_table, pins, first_unsorted)
}

#[inline(never)]
fn validate_unsorted_stack_1024(
    pins: &[SealedCodePin],
    first_unsorted: usize,
) -> Result<(), IrError> {
    let mut stack_table = [0u32; 1024];
    validate_unsorted_with_tagged_table(&mut stack_table, pins, first_unsorted)
}

#[inline(never)]
fn validate_unsorted_stack_4096(
    pins: &[SealedCodePin],
    first_unsorted: usize,
) -> Result<(), IrError> {
    let mut stack_table = [0u32; 4096];
    validate_unsorted_with_tagged_table(&mut stack_table, pins, first_unsorted)
}

fn validate_sealed_code_pins_unsorted(
    pins: &[SealedCodePin],
    first_unsorted: usize,
) -> Result<(), IrError> {
    // Tiered stack tables avoid heap allocation completely up to 2,048 unsorted pins while
    // keeping small-N stack frames minimal (`1 KiB` / `4 KiB` / `16 KiB`).
    if pins.len() <= 128 {
        return validate_unsorted_stack_256(pins, first_unsorted);
    }
    if pins.len() <= 512 {
        return validate_unsorted_stack_1024(pins, first_unsorted);
    }
    if pins.len() <= 2048 {
        return validate_unsorted_stack_4096(pins, first_unsorted);
    }
    if pins.len() < usize::from(u16::MAX)
        && let Some(cap) = pins
            .len()
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
    {
        let mut heap_table = vec![0u32; cap];
        return validate_unsorted_with_tagged_table(&mut heap_table, pins, first_unsorted);
    }
    validate_sealed_code_pins_btree_fallback(pins, first_unsorted)
}

fn validate_sealed_code_pins(pins: &[SealedCodePin]) -> Result<(), IrError> {
    // Fast path: when pins are strictly ascending (or contain identical adjacent duplicates),
    // validity and consistency are proven in a single zero-alloc O(N) pass.
    let Some((first, tail)) = pins.split_first() else {
        return Ok(());
    };
    if !is_valid_single_code_pin(first) {
        return validate_single_code_pin_slow(first);
    }
    let mut prev_addr = first.address;
    for (offset, pin) in tail.iter().enumerate() {
        let idx = offset.saturating_add(1);
        if prev_addr >= pin.address {
            if prev_addr == pin.address {
                if let Some(prev_pin) = pins.get(offset)
                    && *prev_pin == *pin
                {
                    continue;
                }
                if !is_valid_single_code_pin(pin) {
                    return validate_single_code_pin_slow(pin);
                }
                return Err(contradictory_duplicate_err(pin.address));
            }
            if !is_valid_single_code_pin(pin) {
                return validate_single_code_pin_slow(pin);
            }
            return validate_sealed_code_pins_unsorted(pins, idx);
        }
        if !is_valid_single_code_pin(pin) {
            return validate_single_code_pin_slow(pin);
        }
        prev_addr = pin.address;
    }
    Ok(())
}

fn write_canonical_boundaries(w: &mut CanonicalWriter, required_boundaries: &[BoundaryId]) {
    if required_boundaries
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a < b))
    {
        w.write_u32(u32::try_from(required_boundaries.len()).unwrap_or(u32::MAX));
        for &bid in required_boundaries {
            w.write_u32(bid.0);
        }
        return;
    }
    if required_boundaries.len() <= 32 {
        let mut stack = [BoundaryId(0); 32];
        let len = required_boundaries.len();
        if let Some(buf) = stack.get_mut(..len) {
            buf.copy_from_slice(required_boundaries);
            buf.sort_unstable();
            let unique = dedup_sorted_slice(buf);
            w.write_u32(u32::try_from(unique).unwrap_or(u32::MAX));
            if let Some(deduped) = buf.get(..unique) {
                for &bid in deduped {
                    w.write_u32(bid.0);
                }
            }
            return;
        }
    }
    let mut boundaries = Vec::with_capacity(required_boundaries.len());
    boundaries.extend_from_slice(required_boundaries);
    boundaries.sort_unstable();
    boundaries.dedup();
    w.write_u32(u32::try_from(boundaries.len()).unwrap_or(u32::MAX));
    for bid in boundaries {
        w.write_u32(bid.0);
    }
}

#[derive(Clone, Copy)]
struct PinSortKey {
    key: u64,
    idx: u32,
}

#[inline]
fn addr_be_u64_at(addr: Address, start: usize) -> u64 {
    if let Some(slice) = addr.0.0.get(start..start.saturating_add(8))
        && let Ok(bytes) = <[u8; 8]>::try_from(slice)
    {
        return u64::from_be_bytes(bytes);
    }
    0
}

fn find_first_diff_address_byte(pins: &[SealedCodePin]) -> Option<usize> {
    let first = pins.first()?.address.0.0;
    let first_w0 = u64::from_be_bytes([
        first[0], first[1], first[2], first[3], first[4], first[5], first[6], first[7],
    ]);
    let first_w1 = u64::from_be_bytes([
        first[8], first[9], first[10], first[11], first[12], first[13], first[14], first[15],
    ]);
    let first_w2 = u32::from_be_bytes([first[16], first[17], first[18], first[19]]);
    let mut diff0 = 0u64;
    let mut diff1 = 0u64;
    let mut diff2 = 0u32;
    for pin in pins.get(1..).unwrap_or(&[]) {
        let b = pin.address.0.0;
        let w0 = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
        diff0 |= first_w0 ^ w0;
        diff1 |= first_w1 ^ w1;
        diff2 |= first_w2 ^ w2;
    }
    if diff0 != 0 {
        return Some(usize::try_from(diff0.leading_zeros() / 8).unwrap_or(0));
    }
    if diff1 != 0 {
        return Some(
            8usize.saturating_add(usize::try_from(diff1.leading_zeros() / 8).unwrap_or(0)),
        );
    }
    if diff2 != 0 {
        return Some(
            16usize.saturating_add(usize::try_from(diff2.leading_zeros() / 8).unwrap_or(0)),
        );
    }
    None
}

fn write_canonical_code_pins(w: &mut CanonicalWriter, pins: &[SealedCodePin]) {
    if pins.windows(2).all(|pair| matches!(pair, [a, b] if a <= b)) {
        w.write_u32(u32::try_from(pins.len()).unwrap_or(u32::MAX));
        for pin in pins {
            pin.write_canonical(w);
        }
        return;
    }
    let Some(first_diff) = u32::try_from(pins.len())
        .ok()
        .and_then(|_| find_first_diff_address_byte(pins))
    else {
        let mut pin_refs: Vec<&SealedCodePin> = pins.iter().collect();
        pin_refs.sort_unstable();
        w.write_u32(u32::try_from(pin_refs.len()).unwrap_or(u32::MAX));
        for pin in pin_refs {
            pin.write_canonical(w);
        }
        return;
    };

    let key_start = first_diff.min(12);
    let key_shift = 56u32.saturating_sub(
        u32::try_from(first_diff.saturating_sub(key_start))
            .unwrap_or(0)
            .saturating_mul(8),
    );
    let cmp_keys = |a: &PinSortKey, b: &PinSortKey| {
        a.key.cmp(&b.key).then_with(|| {
            let ai = usize::try_from(a.idx).unwrap_or(0);
            let bi = usize::try_from(b.idx).unwrap_or(0);
            match (pins.get(ai), pins.get(bi)) {
                (Some(pa), Some(pb)) => pa.cmp(pb),
                _ => core::cmp::Ordering::Equal,
            }
        })
    };

    if pins.len() < 128 {
        let mut keys: Vec<PinSortKey> = pins
            .iter()
            .enumerate()
            .map(|(i, pin)| PinSortKey {
                key: addr_be_u64_at(pin.address, key_start),
                idx: u32::try_from(i).unwrap_or(0),
            })
            .collect();
        keys.sort_unstable_by(cmp_keys);
        w.write_u32(u32::try_from(keys.len()).unwrap_or(u32::MAX));
        for entry in keys {
            if let Some(pin) = pins.get(usize::try_from(entry.idx).unwrap_or(0)) {
                pin.write_canonical(w);
            }
        }
        return;
    }

    let mut counts = [0usize; 256];
    let mut keys: Vec<PinSortKey> = Vec::with_capacity(pins.len());
    for (i, pin) in pins.iter().enumerate() {
        let key = addr_be_u64_at(pin.address, key_start);
        let bucket = usize::from(u8::try_from((key >> key_shift) & 0xFF).unwrap_or(0));
        if let Some(c) = counts.get_mut(bucket) {
            *c = c.saturating_add(1);
        }
        keys.push(PinSortKey {
            key,
            idx: u32::try_from(i).unwrap_or(0),
        });
    }
    let mut offsets = [0usize; 256];
    let mut total = 0usize;
    for (off, &c) in offsets.iter_mut().zip(counts.iter()) {
        *off = total;
        total = total.saturating_add(c);
    }
    let mut cursors = offsets;
    let mut sorted = vec![PinSortKey { key: 0, idx: 0 }; pins.len()];
    for entry in keys {
        let bucket = usize::from(u8::try_from((entry.key >> key_shift) & 0xFF).unwrap_or(0));
        if let Some(pos) = cursors.get_mut(bucket) {
            if let Some(slot) = sorted.get_mut(*pos) {
                *slot = entry;
            }
            *pos = pos.saturating_add(1);
        }
    }
    w.write_u32(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
    for (&start, &count) in offsets.iter().zip(counts.iter()) {
        if count == 0 {
            continue;
        }
        let end = start.saturating_add(count);
        if let Some(bucket_slice) = sorted.get_mut(start..end) {
            if bucket_slice.len() > 1 {
                bucket_slice.sort_unstable_by(cmp_keys);
            }
            for entry in bucket_slice.iter() {
                if let Some(pin) = pins.get(usize::try_from(entry.idx).unwrap_or(0)) {
                    pin.write_canonical(w);
                }
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256};

    use super::{SealedCodePin, SealedProxyExpectation, validate_sealed_code_pins};
    use crate::graph::IrError;

    fn plain_pin(byte: u8, hash_byte: u8) -> SealedCodePin {
        SealedCodePin {
            address: Address::repeat_byte(byte),
            expected_runtime_codehash: B256::repeat_byte(hash_byte),
            proxy: SealedProxyExpectation::None,
            invoked_selectors: Vec::new(),
        }
    }

    #[test]
    fn validate_sealed_code_pins_handles_sorted_fast_path_and_unsorted_fallback() {
        // Empty and strictly sorted slices pass via zero-alloc fast path.
        assert!(validate_sealed_code_pins(&[]).is_ok());
        assert!(
            validate_sealed_code_pins(&[
                plain_pin(0x01, 0xaa),
                plain_pin(0x02, 0xbb),
                plain_pin(0x03, 0xcc),
            ])
            .is_ok()
        );

        // Unsorted distinct pins pass via fallback.
        assert!(
            validate_sealed_code_pins(&[
                plain_pin(0x03, 0xcc),
                plain_pin(0x01, 0xaa),
                plain_pin(0x02, 0xbb),
            ])
            .is_ok()
        );

        // Identical duplicate pin is allowed.
        assert!(
            validate_sealed_code_pins(&[
                plain_pin(0x01, 0xaa),
                plain_pin(0x02, 0xbb),
                plain_pin(0x01, 0xaa),
            ])
            .is_ok()
        );

        // Contradictory duplicate (both adjacent and non-adjacent) fails closed.
        let adj_dup = validate_sealed_code_pins(&[plain_pin(0x01, 0xaa), plain_pin(0x01, 0xbb)]);
        assert!(matches!(adj_dup, Err(IrError::InvalidSealedBundle(_))));

        let far_dup = validate_sealed_code_pins(&[
            plain_pin(0x01, 0xaa),
            plain_pin(0x02, 0xcc),
            plain_pin(0x01, 0xbb),
        ]);
        assert!(matches!(far_dup, Err(IrError::InvalidSealedBundle(_))));

        // Zero codehash fails in both sorted fast path and unsorted tail.
        let bad_sorted = validate_sealed_code_pins(&[
            plain_pin(0x01, 0xaa),
            SealedCodePin {
                address: Address::repeat_byte(0x02),
                expected_runtime_codehash: B256::ZERO,
                proxy: SealedProxyExpectation::None,
                invoked_selectors: Vec::new(),
            },
        ]);
        assert!(matches!(bad_sorted, Err(IrError::InvalidSealedBundle(_))));

        let bad_unsorted = validate_sealed_code_pins(&[
            plain_pin(0x03, 0xaa),
            plain_pin(0x01, 0xbb),
            SealedCodePin {
                address: Address::repeat_byte(0x02),
                expected_runtime_codehash: B256::ZERO,
                proxy: SealedProxyExpectation::None,
                invoked_selectors: Vec::new(),
            },
        ]);
        assert!(matches!(bad_unsorted, Err(IrError::InvalidSealedBundle(_))));
    }

    #[test]
    fn validate_sealed_code_pins_preserves_unsorted_error_precedence() {
        // Exact error precedence: contradiction at idx=1 MUST precede an invalid pin at idx=2.
        let contradiction_before_invalid = validate_sealed_code_pins(&[
            plain_pin(0x02, 0xaa),
            plain_pin(0x02, 0xbb),
            SealedCodePin {
                address: Address::repeat_byte(0x03),
                expected_runtime_codehash: B256::ZERO,
                proxy: SealedProxyExpectation::None,
                invoked_selectors: Vec::new(),
            },
        ]);
        let err_msg = contradiction_before_invalid
            .expect_err("contradiction before invalid pin must fail")
            .to_string();
        assert!(
            err_msg.contains("contradictory duplicate sealed_code_pins"),
            "expected contradiction error first, got: {err_msg}"
        );

        // Exact error precedence: invalid pin at idx=2 MUST precede contradiction at idx=3.
        let invalid_before_contradiction = validate_sealed_code_pins(&[
            plain_pin(0x03, 0xaa),
            plain_pin(0x01, 0xbb),
            SealedCodePin {
                address: Address::repeat_byte(0x04),
                expected_runtime_codehash: B256::ZERO,
                proxy: SealedProxyExpectation::None,
                invoked_selectors: Vec::new(),
            },
            plain_pin(0x03, 0xcc),
        ]);
        let err_msg2 = invalid_before_contradiction
            .expect_err("invalid pin before contradiction must fail")
            .to_string();
        assert!(
            err_msg2.contains("zero or empty runtime codehash"),
            "expected invalid codehash error first, got: {err_msg2}"
        );

        // Large unsorted valid slice with identical duplicates passes cleanly.
        let mut large_unsorted = Vec::with_capacity(64);
        for i in (1..=32u8).rev() {
            large_unsorted.push(plain_pin(i, i));
            large_unsorted.push(plain_pin(i, i));
        }
        assert!(validate_sealed_code_pins(&large_unsorted).is_ok());

        // Earliest contradictory address in input order wins even when a smaller address
        // contradicts later in the slice.
        let multi_contradiction = validate_sealed_code_pins(&[
            plain_pin(0x09, 0xaa),
            plain_pin(0x09, 0xbb),
            plain_pin(0x01, 0xcc),
            plain_pin(0x01, 0xdd),
        ]);
        let err_msg3 = multi_contradiction
            .expect_err("multiple contradictions must fail")
            .to_string();
        assert!(
            err_msg3.contains(&Address::repeat_byte(0x09).to_string()),
            "expected earliest contradiction (0x09) to win, got: {err_msg3}"
        );
    }

    fn make_pin_with_id(tag: u8, id: usize, hash_tag: u8) -> SealedCodePin {
        let mut addr_bytes = [0u8; 20];
        addr_bytes[0] = tag;
        let id_u64 = u64::try_from(id).unwrap_or(0);
        addr_bytes[12..20].copy_from_slice(&id_u64.to_be_bytes());
        let mut hash_bytes = [hash_tag; 32];
        hash_bytes[24..32].copy_from_slice(&id_u64.to_be_bytes());
        SealedCodePin {
            address: Address::from(addr_bytes),
            expected_runtime_codehash: B256::from(hash_bytes),
            invoked_selectors: vec![[0xa9, 0x05, 0x9c, 0xbb]],
            proxy: SealedProxyExpectation::None,
        }
    }

    #[test]
    fn validate_sealed_code_pins_covers_stack_and_heap_table_boundaries() {
        // Test every tiered table transition: <=128, 129..=512, 513..=2048, and >2048 (heap).
        for &count in &[128usize, 129, 512, 513, 2048, 2060] {
            let mut pins = Vec::with_capacity(count);
            for i in (1..=count).rev() {
                pins.push(make_pin_with_id(0x10, i, 0xaa));
            }
            assert!(
                validate_sealed_code_pins(&pins).is_ok(),
                "reversed distinct pins failed at count={count}"
            );

            // Identical duplicate appended at end must pass.
            let mut with_dup = pins.clone();
            if let Some(first) = pins.first() {
                with_dup.push(first.clone());
            }
            assert!(
                validate_sealed_code_pins(&with_dup).is_ok(),
                "identical duplicate failed at count={count}"
            );

            // Contradictory duplicate at end must fail closed with the colliding address.
            let mut with_conflict = pins;
            if let Some(target) = with_conflict.first().cloned() {
                let mut bad = target.clone();
                bad.expected_runtime_codehash = B256::repeat_byte(0xfe);
                with_conflict.push(bad);
                let err = validate_sealed_code_pins(&with_conflict)
                    .expect_err("contradictory duplicate must fail")
                    .to_string();
                assert!(
                    err.contains(&target.address.to_string()),
                    "unexpected error at count={count}: {err}"
                );
            }
        }
    }

    fn make_test_bundle(
        pins: Vec<SealedCodePin>,
        boundaries: Vec<hpm_domain::BoundaryId>,
    ) -> super::LoweredBundle {
        use std::collections::BTreeMap;

        use alloy_primitives::U256;
        use bytes::Bytes;
        use hpm_domain::{BlockRef, Chain, ExecutionTarget, ProgramId};

        use super::{LoweredBundle, LoweredPayload, Multicall3Call, SealedTxEnvelope};

        let target = Address::repeat_byte(0x99);
        LoweredBundle {
            bundle_id: 42,
            program_id: ProgramId(B256::repeat_byte(0x11)),
            wave: 1,
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::Multicall3,
            sender: Address::repeat_byte(0x01),
            executor: target,
            target_address: target,
            native_value: U256::ZERO,
            nonce: 1,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            gas_limit: 500_000,
            block_ref: BlockRef {
                chain: Chain::EthereumMainnet,
                number: 100,
                hash: B256::repeat_byte(0x02),
                parent_hash: B256::repeat_byte(0x03),
                state_root: B256::repeat_byte(0x04),
                timestamp: 1_700_000_000,
            },
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: B256::repeat_byte(0x05),
            expires_at_unix_secs: 1_700_000_600,
            transactions: vec![SealedTxEnvelope {
                to: target,
                value: U256::ZERO,
                nonce: 1,
                data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            }],
            required_boundaries: boundaries,
            sealed_code_pins: pins,
            postcondition_commitment: None,
            payload: LoweredPayload::Multicall3 {
                calls: vec![Multicall3Call {
                    target: Address::repeat_byte(0x10),
                    allow_failure: false,
                    value: U256::ZERO,
                    call_data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                }],
            },
        }
    }

    #[test]
    fn canonical_execution_id_matches_sorted_across_selectors_facets_boundaries_and_pins() {
        use alloy_primitives::KECCAK256_EMPTY;
        use hpm_domain::BoundaryId;

        use super::SealedDiamondFacetPin;

        // Cover KECCAK256_EMPTY rejection explicitly under the fast prefix hash check.
        let empty_hash_pin = SealedCodePin {
            address: Address::repeat_byte(0x05),
            expected_runtime_codehash: KECCAK256_EMPTY,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        };
        assert!(matches!(
            validate_sealed_code_pins(&[empty_hash_pin]),
            Err(IrError::InvalidSealedBundle(_))
        ));

        // Build 160 unsorted pins (triggering the >=128 radix bucket path) with shared prefixes,
        // duplicate unsorted selectors (<=16 and >16), duplicate unsorted Diamond facets, and
        // duplicate unsorted required_boundaries (<=32 and >32).
        let mut sorted_pins = Vec::with_capacity(160);
        for i in 1..=160usize {
            let sel_count = if i % 20 == 0 { 20usize } else { 6usize };
            let mut sels: Vec<[u8; 4]> = (0..sel_count)
                .map(|j| [0xa1, 0x02, 0x00, u8::try_from(j).unwrap_or(0)])
                .collect();
            sels.sort_unstable();
            let mut facets: Vec<SealedDiamondFacetPin> = (0..4usize)
                .map(|j| SealedDiamondFacetPin {
                    selector: [0xb1, 0x03, 0x00, u8::try_from(j).unwrap_or(0)],
                    expected_facet_address: make_pin_with_id(0x40, j + 1, 0xbb).address,
                    expected_facet_codehash: B256::repeat_byte(u8::try_from(j + 1).unwrap_or(1)),
                })
                .collect();
            facets.sort_unstable();
            let mut pin = make_pin_with_id(0x20, i, 0xcc);
            pin.invoked_selectors = sels;
            pin.proxy = SealedProxyExpectation::Eip2535Diamond {
                selector_facets: facets,
            };
            sorted_pins.push(pin);
        }

        let mut unsorted_pins = Vec::with_capacity(160);
        for pin in sorted_pins.iter().rev() {
            let mut p = pin.clone();
            p.invoked_selectors.reverse();
            if let Some(&first_sel) = p.invoked_selectors.first() {
                p.invoked_selectors.push(first_sel);
            }
            if let SealedProxyExpectation::Eip2535Diamond {
                ref mut selector_facets,
            } = p.proxy
            {
                selector_facets.reverse();
                if let Some(&first_f) = selector_facets.first() {
                    selector_facets.push(first_f);
                }
            }
            unsorted_pins.push(p);
        }

        let sorted_b: Vec<BoundaryId> = (0..12u32).map(BoundaryId).collect();
        let mut unsorted_b: Vec<BoundaryId> = (0..12u32).rev().map(BoundaryId).collect();
        unsorted_b.push(BoundaryId(5));
        let b1 = make_test_bundle(sorted_pins, sorted_b);
        let b2 = make_test_bundle(unsorted_pins, unsorted_b);
        assert_eq!(
            b1.compute_execution_id(),
            b2.compute_execution_id(),
            "unsorted pins/selectors/facets/boundaries must produce identical ExecutionId"
        );
        assert!(b1.validate_sealed_invariants().is_ok());
        assert!(b2.validate_sealed_invariants().is_ok());

        // Also cover same-address ties (`find_first_diff_address_byte == None`) across pins.
        let mut tie_a = make_pin_with_id(0x30, 1, 0x11);
        let tie_b = make_pin_with_id(0x30, 1, 0x22);
        tie_a.invoked_selectors = vec![[0x01, 0x02, 0x03, 0x04]];
        let tie_sorted = make_test_bundle(vec![tie_a.clone(), tie_b.clone()], vec![BoundaryId(1)]);
        let tie_rev = make_test_bundle(vec![tie_b, tie_a], vec![BoundaryId(1)]);
        assert_eq!(
            tie_sorted.compute_execution_id(),
            tie_rev.compute_execution_id(),
            "same-address pin ties must canonicalize identically"
        );
    }
}
