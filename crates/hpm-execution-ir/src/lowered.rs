//! Concrete lowered payload envelopes ([`LoweredBundle`]) and canonical [`ExecutionId`]
//! commitment verifying byte-identity between simulation, operator approval, and broadcast
//! (`ADR-016` / `FC-01`).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use bytes::Bytes;
use hpm_domain::{
    BlockRef, CanonicalWriter, Chain, ExecutionId, ExecutionTarget, MakinaDialect, ProgramId,
};
use serde::{Deserialize, Serialize};

use crate::graph::IrError;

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
/// Any post-lowering mutation to calldata, target, sender, executor, native value, nonce, fee
/// caps, pinned block, verified proxy implementation codehash, mandate hash, or expiry alters
/// [`Self::compute_execution_id`] and halts broadcast in `hpm-exec`.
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
    /// Bound sender transaction nonce.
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
    /// Concrete executable payload bytes.
    pub payload: LoweredPayload,
}

impl LoweredBundle {
    /// Returns the BLAKE3 digest of the concrete lowered payload bytes.
    #[must_use]
    pub fn calldata_hash(&self) -> B256 {
        self.payload.calldata_hash()
    }

    /// Computes the canonical [`ExecutionId`] (`context = "hpm.dev/v1/execution-artifact"`),
    /// strictly distinct from [`ProgramId`].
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

        self.payload.write_canonical(&mut w);
        ExecutionId(w.finalize())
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
