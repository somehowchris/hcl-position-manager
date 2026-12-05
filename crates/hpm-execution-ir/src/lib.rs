#![doc = include_str!("../README.md")]

//! Typed SSA Execution IR, arena-backed [`ActionGraph`] with custody/entitlement/resource
//! effects, [`BackendCapFlags`] bitset, concrete [`LoweredBundle`] envelopes, and strictly
//! separated canonical `ProgramId` vs. `ExecutionId` BLAKE3 hashing.
//!
//! Zero first-party `dyn`, zero panics, zero unchecked slice indexing, and zero `Box` per node.

pub mod capabilities;
pub mod graph;
pub mod guard_artifact;
pub mod ir;
pub mod lowered;
pub mod model;

pub use capabilities::holder_capabilities;
pub use capabilities::{BackendCapFlags, BackendCapabilities, backend_capabilities};
pub use graph::{ActionGraph, IrEdge, IrError, NodeId, ValueId};
pub use ir::{
    AccessMode, CustodyDomain, DebtDirection, EntitlementEffect, IrNode, IrOp, IrType, IrValue,
    ProgramIr, ResourceAccess, ResourceKey,
};
pub use lowered::{
    LoweredBundle, LoweredDispatch, LoweredPayload, MakinaAccountingDispatch,
    MakinaCaliberDispatch, MakinaCaliberEntrypoint, MakinaDispatchSwapOrder, Multicall3Call,
    PostConditionCommitment, RawCallTx, SealedCodePin, SealedDiamondFacetPin,
    SealedProxyExpectation, SealedTxEnvelope,
};
