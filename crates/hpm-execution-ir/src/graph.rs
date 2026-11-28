//! Flat-arena [`ActionGraph`] with zero-panic lookups, zero-clone BFS/Kahn topological sort,
//! and canonical serialization into [`CanonicalWriter`].

use core::cmp::Reverse;
use std::collections::BinaryHeap;

use hpm_domain::{Availability, CanonicalWriter, DependencyKind, DomainError, Stage, StringPool};
use serde::{Deserialize, Serialize};

use crate::ir::{
    AccessMode, DebtDirection, EntitlementEffect, IrNode, IrOp, IrType, IrValue, ResourceKey,
};

/// Dense 4-byte handle into [`ActionGraph::nodes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub u32);

/// Dense 4-byte handle into [`ActionGraph::values`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValueId(pub u32);

/// Directed dependency edge inside [`ActionGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrEdge {
    /// Producer or prerequisite node.
    pub from: NodeId,
    /// Consumer or dependent node.
    pub to: NodeId,
    /// Dependency semantics.
    pub kind: DependencyKind,
}

/// Concrete error taxonomy for `hpm-execution-ir` arena & verification operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IrError {
    /// Arena or string-pool capacity exceeded `u32::MAX`.
    #[error("IR arena capacity exceeded u32::MAX")]
    CapacityExceeded,
    /// Invalid node handle.
    #[error("invalid IR node handle {0:?} (len {1})")]
    InvalidNode(NodeId, usize),
    /// Invalid value handle.
    #[error("invalid IR value handle {0:?} (len {1})")]
    InvalidValue(ValueId, usize),
    /// Dependency cycle detected during topological sort.
    #[error("dependency cycle detected involving {0} nodes")]
    CycleDetected(usize),
    /// Lowered bundle failed `ExecutionId` byte-identity verification against operator approval.
    #[error("execution id mismatch: approved {approved}, candidate {candidate}")]
    ExecutionIdMismatch {
        /// Operator-approved `ExecutionId`.
        approved: hpm_domain::ExecutionId,
        /// Computed candidate `ExecutionId`.
        candidate: hpm_domain::ExecutionId,
    },
    /// Underlying domain error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
}

/// Flat contiguous arena storing all SSA nodes, typed values, edges, and interned symbols
/// (zero `Box` per node, zero unchecked indexing, zero `.clone()` in traversal).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ActionGraph {
    nodes: Vec<IrNode>,
    values: Vec<IrValue>,
    edges: Vec<IrEdge>,
    strings: StringPool,
}

impl Clone for ActionGraph {
    fn clone(&self) -> Self {
        // StringPool is intentionally reconstructed only on explicit ActionGraph clone.
        let mut strings = StringPool::new();
        for idx in 0..self.strings.len() {
            if let Ok(sym_u32) = u32::try_from(idx)
                && let Some(s) = self.strings.resolve(hpm_domain::Sym(sym_u32))
            {
                let _ = strings.intern(s);
            }
        }
        Self {
            nodes: self.nodes.clone(),
            values: self.values.clone(),
            edges: self.edges.clone(),
            strings,
        }
    }
}

impl ActionGraph {
    /// Creates an empty [`ActionGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nodes in the arena.
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of SSA values in the arena.
    #[must_use]
    pub const fn value_count(&self) -> usize {
        self.values.len()
    }

    /// Borrows all nodes as a contiguous slice.
    #[must_use]
    pub fn nodes(&self) -> &[IrNode] {
        &self.nodes
    }

    /// Borrows all values as a contiguous slice.
    #[must_use]
    pub fn values(&self) -> &[IrValue] {
        &self.values
    }

    /// Borrows all edges as a contiguous slice.
    #[must_use]
    pub fn edges(&self) -> &[IrEdge] {
        &self.edges
    }

    /// Mutable access to the embedded [`StringPool`].
    pub const fn strings_mut(&mut self) -> &mut StringPool {
        &mut self.strings
    }

    /// Immutable access to the embedded [`StringPool`].
    #[must_use]
    pub const fn strings(&self) -> &StringPool {
        &self.strings
    }

    /// Checked O(1) node lookup.
    #[must_use]
    pub fn get_node(&self, id: NodeId) -> Option<&IrNode> {
        let idx = usize::try_from(id.0).ok()?;
        self.nodes.get(idx)
    }

    /// Checked O(1) value lookup.
    #[must_use]
    pub fn get_value(&self, id: ValueId) -> Option<&IrValue> {
        let idx = usize::try_from(id.0).ok()?;
        self.values.get(idx)
    }

    /// Appends a new [`IrNode`], assigning its dense [`NodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`IrError::CapacityExceeded`] if the arena already contains `u32::MAX` nodes.
    pub fn push_node(&mut self, mut node: IrNode) -> Result<NodeId, IrError> {
        let idx = u32::try_from(self.nodes.len()).map_err(|_| IrError::CapacityExceeded)?;
        let id = NodeId(idx);
        node.id = id;
        self.nodes.push(node);
        Ok(id)
    }

    /// Appends a new [`IrValue`] produced by `producer` and registers it in `producer.outputs`.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`] if `producer` does not exist, or
    /// [`IrError::CapacityExceeded`] if value count exceeds `u32::MAX`.
    pub fn push_value(
        &mut self,
        producer: NodeId,
        ty: IrType,
        stage: Stage,
        availability: Availability,
    ) -> Result<ValueId, IrError> {
        let nodes_len = self.nodes.len();
        let prod_idx =
            usize::try_from(producer.0).map_err(|_| IrError::InvalidNode(producer, nodes_len))?;
        let node = self
            .nodes
            .get_mut(prod_idx)
            .ok_or(IrError::InvalidNode(producer, nodes_len))?;
        let val_idx = u32::try_from(self.values.len()).map_err(|_| IrError::CapacityExceeded)?;
        let output_index =
            u16::try_from(node.outputs.len()).map_err(|_| IrError::CapacityExceeded)?;
        let id = ValueId(val_idx);
        node.outputs.push(id);
        self.values.push(IrValue {
            id,
            ty,
            stage,
            availability,
            producer,
            output_index,
        });
        Ok(id)
    }

    /// Adds a validated directed edge between two existing nodes.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`] if either endpoint does not exist.
    pub fn push_edge(
        &mut self,
        from: NodeId,
        to: NodeId,
        kind: DependencyKind,
    ) -> Result<(), IrError> {
        let len = self.nodes.len();
        if self.get_node(from).is_none() {
            return Err(IrError::InvalidNode(from, len));
        }
        if self.get_node(to).is_none() {
            return Err(IrError::InvalidNode(to, len));
        }
        self.edges.push(IrEdge { from, to, kind });
        Ok(())
    }

    /// Computes a deterministic topological order via Kahn's algorithm (smallest `NodeId`
    /// tie-breaking, zero panics, zero unchecked indexing, zero BFS vector clones).
    ///
    /// # Errors
    ///
    /// Returns [`IrError::CycleDetected`] if any directed cycle exists.
    pub fn topo_order(&self) -> Result<Vec<NodeId>, IrError> {
        let n = self.nodes.len();
        let mut indegree = vec![0u32; n];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

        for edge in &self.edges {
            let from =
                usize::try_from(edge.from.0).map_err(|_| IrError::InvalidNode(edge.from, n))?;
            let to = usize::try_from(edge.to.0).map_err(|_| IrError::InvalidNode(edge.to, n))?;
            let neighbors = adj
                .get_mut(from)
                .ok_or(IrError::InvalidNode(edge.from, n))?;
            neighbors.push(to);
            let deg = indegree
                .get_mut(to)
                .ok_or(IrError::InvalidNode(edge.to, n))?;
            *deg = deg.checked_add(1).ok_or(IrError::CapacityExceeded)?;
        }

        // Canonical determinism: sort adjacency lists and drain zero-indegree in ascending order.
        for neighbors in &mut adj {
            neighbors.sort_unstable();
        }

        let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push(Reverse(idx));
            }
        }

        let mut order = Vec::with_capacity(n);
        while let Some(Reverse(u)) = ready.pop() {
            let u_u32 = u32::try_from(u).map_err(|_| IrError::CapacityExceeded)?;
            order.push(NodeId(u_u32));
            if let Some(neighbors) = adj.get(u) {
                for &v in neighbors {
                    if let Some(deg) = indegree.get_mut(v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(Reverse(v));
                        }
                    }
                }
            }
        }

        if order.len() != n {
            return Err(IrError::CycleDetected(n.saturating_sub(order.len())));
        }
        Ok(order)
    }

    /// Writes the canonical semantic content of this graph (excluding cosmetic `source_span`)
    /// into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u32(u32::try_from(self.nodes.len()).unwrap_or(u32::MAX));
        for node in &self.nodes {
            w.write_u32(node.id.0)
                .write_str(&node.label)
                .write_u64(node.chain.chain_id().0)
                .write_u8(stage_tag(node.stage))
                .write_u8(node.effects.bits());
            write_availability(w, node.availability);
            write_op(w, &node.op);

            w.write_u32(u32::try_from(node.inputs.len()).unwrap_or(u32::MAX));
            for &inp in &node.inputs {
                w.write_u32(inp.0);
            }
            w.write_u32(u32::try_from(node.outputs.len()).unwrap_or(u32::MAX));
            for &out in &node.outputs {
                w.write_u32(out.0);
            }

            match &node.custody {
                None => {
                    w.write_u8(0);
                }
                Some(c) => {
                    w.write_u8(1)
                        .write_u64(c.chain.chain_id().0)
                        .write_address(c.owner)
                        .write_str(&c.scope_tag);
                }
            }

            w.write_u32(u32::try_from(node.resources.len()).unwrap_or(u32::MAX));
            for res in &node.resources {
                w.write_u8(match res.mode {
                    AccessMode::Read => 0,
                    AccessMode::Write => 1,
                });
                write_resource_key(w, res.key);
            }

            w.write_u32(u32::try_from(node.entitlements.len()).unwrap_or(u32::MAX));
            for ent in &node.entitlements {
                write_entitlement(w, *ent);
            }
        }

        w.write_u32(u32::try_from(self.values.len()).unwrap_or(u32::MAX));
        for val in &self.values {
            w.write_u32(val.id.0)
                .write_u32(val.producer.0)
                .write_u16(val.output_index)
                .write_u8(stage_tag(val.stage));
            write_availability(w, val.availability);
            write_ir_type(w, val.ty);
        }

        w.write_u32(u32::try_from(self.edges.len()).unwrap_or(u32::MAX));
        for edge in &self.edges {
            w.write_u32(edge.from.0)
                .write_u32(edge.to.0)
                .write_u8(dep_kind_tag(edge.kind));
        }
    }
}

const fn stage_tag(s: Stage) -> u8 {
    match s {
        Stage::Const => 0,
        Stage::Snapshot => 1,
        Stage::Transaction => 2,
    }
}

const fn dep_kind_tag(k: DependencyKind) -> u8 {
    match k {
        DependencyKind::TokenFlow => 0,
        DependencyKind::RuntimeBinding => 1,
        DependencyKind::ResourceOrder => 2,
        DependencyKind::AsyncBridgeArrival => 3,
        DependencyKind::SnapshotGuard => 4,
    }
}

fn write_availability(w: &mut CanonicalWriter, av: Availability) {
    match av {
        Availability::Const => {
            w.write_u8(0);
        }
        Availability::Snapshot(id) => {
            w.write_u8(1).write_b256(id.0);
        }
        Availability::InTx(batch) => {
            w.write_u8(2).write_u32(batch.0);
        }
        Availability::AfterReceipt(boundary) => {
            w.write_u8(3).write_u32(boundary.0);
        }
    }
}

fn write_ir_type(w: &mut CanonicalWriter, ty: IrType) {
    match ty {
        IrType::Quantity { asset } => {
            w.write_u8(0).write_str(&asset.to_string());
        }
        IrType::Shares { vault } => {
            w.write_u8(1).write_str(&vault.to_string());
        }
        IrType::Debt { asset } => {
            w.write_u8(2).write_str(&asset.to_string());
        }
        IrType::BaseValue { denom } => {
            w.write_u8(3).write_str(&denom.to_string());
        }
        IrType::Bps => {
            w.write_u8(4);
        }
        IrType::Address => {
            w.write_u8(5);
        }
        IrType::Uint256 => {
            w.write_u8(6);
        }
        IrType::Int256 => {
            w.write_u8(7);
        }
        IrType::Tick => {
            w.write_u8(8);
        }
        IrType::SqrtPriceX96 => {
            w.write_u8(9);
        }
        IrType::Bool => {
            w.write_u8(10);
        }
        IrType::Bytes => {
            w.write_u8(11);
        }
        IrType::Bytes32 => {
            w.write_u8(12);
        }
        IrType::ReceiptNft { chain, collection } => {
            w.write_u8(13)
                .write_u64(chain.chain_id().0)
                .write_address(collection);
        }
    }
}

fn write_op(w: &mut CanonicalWriter, op: &IrOp) {
    match op {
        IrOp::ConstLiteral { canonical_bytes } => {
            w.write_u8(0).write_bytes(canonical_bytes);
        }
        IrOp::ParamHole { name } => {
            w.write_u8(1).write_str(name);
        }
        IrOp::CheckedMath { builtin } => {
            w.write_u8(2).write_str(builtin);
        }
        IrOp::OffchainRead {
            target,
            selector,
            max_staleness_blocks,
        } => {
            w.write_u8(3)
                .write_address(*target)
                .write_bytes(selector)
                .write_u64(*max_staleness_blocks);
        }
        IrOp::Deposit { protocol, target } => {
            w.write_u8(4)
                .write_str(protocol.tag())
                .write_address(*target);
        }
        IrOp::Update { protocol, target } => {
            w.write_u8(5)
                .write_str(protocol.tag())
                .write_address(*target);
        }
        IrOp::Withdraw { protocol, target } => {
            w.write_u8(6)
                .write_str(protocol.tag())
                .write_address(*target);
        }
        IrOp::Swap {
            asset_in,
            asset_out,
            max_slippage_bps,
        } => {
            w.write_u8(7)
                .write_str(&asset_in.to_string())
                .write_str(&asset_out.to_string())
                .write_u32(*max_slippage_bps);
        }
        IrOp::Claim { protocol, gauge } => {
            w.write_u8(8)
                .write_str(protocol.tag())
                .write_address(*gauge);
        }
        IrOp::Borrow {
            protocol,
            market,
            asset,
        } => {
            w.write_u8(9)
                .write_str(protocol.tag())
                .write_address(*market)
                .write_str(&asset.to_string());
        }
        IrOp::Repay {
            protocol,
            market,
            asset,
        } => {
            w.write_u8(10)
                .write_str(protocol.tag())
                .write_address(*market)
                .write_str(&asset.to_string());
        }
        IrOp::Bridge {
            protocol,
            dest_chain,
            asset_in,
            asset_out,
        } => {
            w.write_u8(11)
                .write_str(protocol.tag())
                .write_u64(dest_chain.chain_id().0)
                .write_str(&asset_in.to_string())
                .write_str(&asset_out.to_string());
        }
        IrOp::ContractCall { target, selector } => {
            w.write_u8(12).write_address(*target);
            match selector {
                None => {
                    w.write_u8(0);
                }
                Some(sel) => {
                    w.write_u8(1).write_bytes(sel);
                }
            }
        }
        IrOp::Assert { label } => {
            w.write_u8(13).write_str(label);
        }
    }
}

fn write_resource_key(w: &mut CanonicalWriter, key: ResourceKey) {
    match key {
        ResourceKey::WalletBalance {
            chain,
            owner,
            asset,
        } => {
            w.write_u8(0)
                .write_u64(chain.chain_id().0)
                .write_address(owner)
                .write_str(&asset.to_string());
        }
        ResourceKey::Allowance {
            chain,
            owner,
            token,
            spender,
        } => {
            w.write_u8(1)
                .write_u64(chain.chain_id().0)
                .write_address(owner)
                .write_address(token)
                .write_address(spender);
        }
        ResourceKey::ProtocolRiskAccount {
            chain,
            owner,
            protocol,
            market,
        } => {
            w.write_u8(2)
                .write_u64(chain.chain_id().0)
                .write_address(owner)
                .write_str(protocol.tag())
                .write_b256(market);
        }
        ResourceKey::NonceDomain { chain, sender } => {
            w.write_u8(3)
                .write_u64(chain.chain_id().0)
                .write_address(sender);
        }
        ResourceKey::ClmmTokenId {
            chain,
            nft_manager,
            token_id,
        } => {
            w.write_u8(4)
                .write_u64(chain.chain_id().0)
                .write_address(nft_manager)
                .write_u256(token_id);
        }
    }
}

fn write_entitlement(w: &mut CanonicalWriter, ent: EntitlementEffect) {
    match ent {
        EntitlementEffect::Acquire {
            custody_root,
            asset,
            standard,
        } => {
            w.write_u8(0)
                .write_b256(custody_root)
                .write_str(&asset.to_string())
                .write_u8(standard_tag(standard));
        }
        EntitlementEffect::Dispose {
            custody_root,
            asset,
        } => {
            w.write_u8(1)
                .write_b256(custody_root)
                .write_str(&asset.to_string());
        }
        EntitlementEffect::DebtDelta {
            protocol,
            asset,
            direction,
        } => {
            w.write_u8(2)
                .write_str(protocol.tag())
                .write_str(&asset.to_string())
                .write_u8(match direction {
                    DebtDirection::Increase => 0,
                    DebtDirection::Decrease => 1,
                });
        }
    }
}

const fn standard_tag(s: hpm_domain::ReceiptStandard) -> u8 {
    match s {
        hpm_domain::ReceiptStandard::Native => 0,
        hpm_domain::ReceiptStandard::Erc20Fungible => 1,
        hpm_domain::ReceiptStandard::Erc4626Share => 2,
        hpm_domain::ReceiptStandard::Erc721Nft => 3,
        hpm_domain::ReceiptStandard::Erc6909 => 4,
        hpm_domain::ReceiptStandard::RebasingToken => 5,
        hpm_domain::ReceiptStandard::DebtToken => 6,
        hpm_domain::ReceiptStandard::BridgeIntent => 7,
    }
}
