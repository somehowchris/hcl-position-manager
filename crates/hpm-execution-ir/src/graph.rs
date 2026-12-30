//! Flat-arena [`ActionGraph`] with zero-panic lookups, zero-clone BFS/Kahn topological sort,
//! and canonical serialization into [`CanonicalWriter`].

use core::cmp::{Ordering, Reverse};
use core::ops::Bound;
use std::collections::{BTreeMap, BinaryHeap};

use hpm_domain::{
    Availability, AvailabilityJoinError, AvailabilityProvenance, CanonicalWriter, DependencyKind,
    DomainError, ExecutionTarget, MakinaDialect, Stage, StringPool,
};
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
    /// Conflicting `InTx` availability batch bindings on an IR node or value.
    #[error("availability provenance conflict: {0}")]
    AvailabilityConflict(#[from] AvailabilityJoinError),
    /// Conflicting type, stage, or provenance for an existing ABI output slot.
    #[error("conflicting ABI output slot {output_index} on node {producer:?}")]
    ConflictingOutputSlot {
        /// Producing node handle.
        producer: NodeId,
        /// Zero-based ABI output slot index.
        output_index: u16,
    },
    /// Conflicting alias binding on a node's output handle.
    #[error("conflicting output alias '{alias}' on node {producer:?}")]
    ConflictingOutputAlias {
        /// Producing node handle.
        producer: NodeId,
        /// Conflicting alias name.
        alias: String,
    },
    /// Sealed bundle contains no concrete executable transactions (`FC-01`).
    #[error("lowered bundle must seal at least one concrete transaction envelope")]
    EmptySealedTransactions,
    /// Sealed bundle failed structural/security invariant validation (`FC-01`/`FC-02`/`FC-07`/`FC-10`).
    #[error("invalid sealed bundle invariant: {0}")]
    InvalidSealedBundle(String),
    /// Underlying domain error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
}

/// Flat contiguous arena storing all SSA nodes, typed values, edges, ABI output aliases, and
/// interned symbols (zero `Box` per node, zero unchecked indexing, zero `.clone()` in traversal).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionGraph {
    nodes: Vec<IrNode>,
    values: Vec<IrValue>,
    edges: Vec<IrEdge>,
    output_aliases: BTreeMap<(NodeId, String), ValueId>,
    strings: StringPool,
}

impl ActionGraph {
    /// Creates an empty [`ActionGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reduce spare node, value and edge capacity without changing handles or graph order.
    pub fn shrink_arena_to_fit(&mut self) {
        self.nodes.shrink_to_fit();
        self.values.shrink_to_fit();
        self.edges.shrink_to_fit();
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

    /// Borrows the `(producer, alias) -> ValueId` ABI output alias table.
    #[must_use]
    pub const fn output_aliases(&self) -> &BTreeMap<(NodeId, String), ValueId> {
        &self.output_aliases
    }

    /// Resolves a numeric (`"0"`, `"1"`) or named (`"x"`, `"y"`) ABI output handle on `producer`
    /// to its single canonical [`ValueId`] with zero heap allocation.
    #[must_use]
    pub fn resolve_output_alias(&self, producer: NodeId, alias: &str) -> Option<ValueId> {
        // `String::new()` performs zero heap allocation; ranging from `(producer, "")` locates the
        // first alias for `producer` in O(log N) and exits immediately past `producer` or `alias`.
        for ((node_id, name), &value_id) in self
            .output_aliases
            .range((Bound::Included((producer, String::new())), Bound::Unbounded))
        {
            if *node_id != producer {
                break;
            }
            match name.as_str().cmp(alias) {
                Ordering::Less => {}
                Ordering::Equal => return Some(value_id),
                Ordering::Greater => break,
            }
        }
        None
    }

    /// Looks up the single [`ValueId`] assigned to ABI output slot `abi_slot` on `producer`.
    #[must_use]
    pub fn output_at_slot(&self, producer: NodeId, abi_slot: u16) -> Option<ValueId> {
        let node = self.get_node(producer)?;
        for &vid in &node.outputs {
            if let Some(val) = self.get_value(vid)
                && val.output_index == abi_slot
            {
                return Some(vid);
            }
        }
        None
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

    /// Appends a new [`IrNode`], assigning its dense [`NodeId`] and normalizing its
    /// [`AvailabilityProvenance`] (merging `node.availability` fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`IrError::CapacityExceeded`] if the arena already contains `u32::MAX` nodes, or
    /// [`IrError::AvailabilityConflict`] if `node.availability` and `node.provenance` carry
    /// conflicting `InTx` batches.
    pub fn push_node(&mut self, mut node: IrNode) -> Result<NodeId, IrError> {
        let idx = u32::try_from(self.nodes.len()).map_err(|_| IrError::CapacityExceeded)?;
        let avail_prov = AvailabilityProvenance::from_availability(node.availability);
        node.provenance.merge_from(&avail_prov)?;
        node.provenance.normalize();
        let id = NodeId(idx);
        node.id = id;
        self.nodes.push(node);
        Ok(id)
    }

    /// Appends a new [`IrValue`] produced by `producer` with full order-independent
    /// [`AvailabilityProvenance`] and registers it in `producer.outputs` (plus its numeric alias).
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`] if `producer` does not exist, or
    /// [`IrError::CapacityExceeded`] if value or output count exceeds bounds.
    pub fn push_value_with_provenance(
        &mut self,
        producer: NodeId,
        ty: IrType,
        stage: Stage,
        mut provenance: AvailabilityProvenance,
    ) -> Result<ValueId, IrError> {
        provenance.normalize();
        let availability = provenance.primary_availability();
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
            abi_type: None,
            stage,
            availability,
            provenance,
            producer,
            output_index,
        });
        self.output_aliases
            .insert((producer, output_index.to_string()), id);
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
        self.push_value_with_provenance(
            producer,
            ty,
            stage,
            AvailabilityProvenance::from_availability(availability),
        )
    }

    /// Allocates AT MOST ONE [`ValueId`] for ABI output slot `abi_slot` on `producer` and binds
    /// BOTH the numeric handle (`abi_slot.to_string()`) AND optional named handle (`alias`) to
    /// that exact same [`ValueId`].
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`], [`IrError::ConflictingOutputSlot`],
    /// [`IrError::ConflictingOutputAlias`], or [`IrError::CapacityExceeded`].
    pub fn push_abi_output(
        &mut self,
        producer: NodeId,
        abi_slot: u16,
        alias: Option<&str>,
        ty: IrType,
        stage: Stage,
        provenance: AvailabilityProvenance,
    ) -> Result<ValueId, IrError> {
        self.push_abi_output_typed(producer, abi_slot, alias, ty, None, stage, provenance)
    }

    /// Allocates AT MOST ONE [`ValueId`] for ABI output slot `abi_slot` on `producer` while
    /// retaining its canonical Solidity ABI type string (`abi_type`, e.g. `"uint8"` or
    /// `"(address,uint96)"`) and binding both numeric and optional named handles to that same
    /// [`ValueId`].
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`] if `producer` does not exist,
    /// [`IrError::ConflictingOutputSlot`] if `abi_slot` already exists with a different type,
    /// ABI type, stage, or provenance, [`IrError::ConflictingOutputAlias`] if `alias` is already
    /// bound to a different [`ValueId`], or [`IrError::CapacityExceeded`] on capacity overflow.
    #[expect(
        clippy::too_many_arguments,
        reason = "flat typed ABI output constructor matching push_abi_output plus canonical abi_type"
    )]
    pub fn push_abi_output_typed(
        &mut self,
        producer: NodeId,
        abi_slot: u16,
        alias: Option<&str>,
        ty: IrType,
        abi_type: Option<&str>,
        stage: Stage,
        mut provenance: AvailabilityProvenance,
    ) -> Result<ValueId, IrError> {
        provenance.normalize();
        let abi_type_owned = abi_type.map(ToOwned::to_owned);
        let nodes_len = self.nodes.len();
        if self.get_node(producer).is_none() {
            return Err(IrError::InvalidNode(producer, nodes_len));
        }

        let value_id = if let Some(existing_id) = self.output_at_slot(producer, abi_slot) {
            let Some(existing) = self.get_value(existing_id) else {
                return Err(IrError::InvalidValue(existing_id, self.values.len()));
            };
            if existing.ty != ty
                || existing.abi_type != abi_type_owned
                || existing.stage != stage
                || existing.provenance != provenance
            {
                return Err(IrError::ConflictingOutputSlot {
                    producer,
                    output_index: abi_slot,
                });
            }
            existing_id
        } else {
            let availability = provenance.primary_availability();
            let val_idx =
                u32::try_from(self.values.len()).map_err(|_| IrError::CapacityExceeded)?;
            let id = ValueId(val_idx);
            let prod_idx = usize::try_from(producer.0)
                .map_err(|_| IrError::InvalidNode(producer, nodes_len))?;
            let node = self
                .nodes
                .get_mut(prod_idx)
                .ok_or(IrError::InvalidNode(producer, nodes_len))?;
            node.outputs.push(id);
            self.values.push(IrValue {
                id,
                ty,
                abi_type: abi_type_owned,
                stage,
                availability,
                provenance,
                producer,
                output_index: abi_slot,
            });
            id
        };

        self.alias_output(producer, abi_slot.to_string(), value_id)?;
        if let Some(name) = alias
            && !name.is_empty()
        {
            self.alias_output(producer, name, value_id)?;
        }
        Ok(value_id)
    }

    /// Attaches a canonical Solidity ABI type signature string (`abi_type`) onto an existing
    /// [`IrValue`], failing closed if a different `abi_type` was already recorded.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidValue`] if `value_id` does not exist or
    /// [`IrError::ConflictingOutputSlot`] if an incompatible `abi_type` is already attached.
    pub fn set_value_abi_type(
        &mut self,
        value_id: ValueId,
        abi_type: impl Into<String>,
    ) -> Result<(), IrError> {
        let len = self.values.len();
        let idx = usize::try_from(value_id.0).map_err(|_| IrError::InvalidValue(value_id, len))?;
        let val = self
            .values
            .get_mut(idx)
            .ok_or(IrError::InvalidValue(value_id, len))?;
        let incoming = abi_type.into();
        if let Some(ref existing) = val.abi_type
            && existing != &incoming
        {
            return Err(IrError::ConflictingOutputSlot {
                producer: val.producer,
                output_index: val.output_index,
            });
        }
        val.abi_type = Some(incoming);
        Ok(())
    }

    /// Registers a named or numeric alias pointing to an existing [`ValueId`] produced by
    /// `producer` without allocating a new SSA value.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::InvalidNode`], [`IrError::InvalidValue`], or
    /// [`IrError::ConflictingOutputAlias`] if `alias` already points to a different [`ValueId`].
    pub fn alias_output(
        &mut self,
        producer: NodeId,
        alias: impl Into<String>,
        value_id: ValueId,
    ) -> Result<(), IrError> {
        let nodes_len = self.nodes.len();
        if self.get_node(producer).is_none() {
            return Err(IrError::InvalidNode(producer, nodes_len));
        }
        let values_len = self.values.len();
        let Some(val) = self.get_value(value_id) else {
            return Err(IrError::InvalidValue(value_id, values_len));
        };
        if val.producer != producer {
            return Err(IrError::InvalidValue(value_id, values_len));
        }
        let key = (producer, alias.into());
        if let Some(&existing_id) = self.output_aliases.get(&key) {
            if existing_id != value_id {
                return Err(IrError::ConflictingOutputAlias {
                    producer,
                    alias: key.1,
                });
            }
        } else {
            self.output_aliases.insert(key, value_id);
        }
        Ok(())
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

    /// Computes a topological order choosing the smallest ready `NodeId` first. Uses arena
    /// order for forward edges and Kahn's algorithm over flat CSR adjacency otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`IrError::CycleDetected`] for a cycle, [`IrError::InvalidNode`] for a corrupted
    /// endpoint, or [`IrError::CapacityExceeded`] on counter overflow.
    pub fn topo_order(&self) -> Result<Vec<NodeId>, IrError> {
        // With from < to < n, after 0..i every predecessor of i has been emitted,
        // so i is the smallest ready node. Bound the edge count so parallel edges
        // cannot overflow Kahn's u32 indegree counters.
        if let Ok(n) = u32::try_from(self.nodes.len())
            && u32::try_from(self.edges.len()).is_ok()
            && self
                .edges
                .iter()
                .all(|edge| edge.from < edge.to && edge.to.0 < n)
        {
            return Ok((0..n).map(NodeId).collect());
        }

        let n = self.nodes.len();
        if n == 0 {
            if let Some(edge) = self.edges.first() {
                return Err(IrError::InvalidNode(edge.from, 0));
            }
            return Ok(Vec::new());
        }
        if u32::try_from(n.saturating_sub(1)).is_err() {
            return Err(IrError::CapacityExceeded);
        }

        let mut indegree = vec![0u32; n];
        let offsets_len = n.checked_add(1).ok_or(IrError::CapacityExceeded)?;
        let mut offsets = vec![0usize; offsets_len];

        for edge in &self.edges {
            let from =
                usize::try_from(edge.from.0).map_err(|_| IrError::InvalidNode(edge.from, n))?;
            let to = usize::try_from(edge.to.0).map_err(|_| IrError::InvalidNode(edge.to, n))?;
            if from >= n {
                return Err(IrError::InvalidNode(edge.from, n));
            }
            let deg = indegree
                .get_mut(to)
                .ok_or(IrError::InvalidNode(edge.to, n))?;
            *deg = deg.checked_add(1).ok_or(IrError::CapacityExceeded)?;
            let out_slot = from
                .checked_add(1)
                .and_then(|idx| offsets.get_mut(idx))
                .ok_or(IrError::InvalidNode(edge.from, n))?;
            *out_slot = out_slot.checked_add(1).ok_or(IrError::CapacityExceeded)?;
        }

        // Prefix sum out-degrees into CSR row starts.
        let mut total_edges: usize = 0;
        for slot in &mut offsets {
            total_edges = total_edges
                .checked_add(*slot)
                .ok_or(IrError::CapacityExceeded)?;
            *slot = total_edges;
        }

        // Scatter compact 4-byte `u32` targets into flat CSR buffer using `offsets[from]` as write
        // cursors, then restore row starts with a single 1-element right rotation.
        // Per-node adjacency sorting is intentionally omitted: Kahn's min-heap applies every
        // neighbor decrement of a popped vertex before the next `pop()`, making the output
        // mathematically invariant to neighbor permutation (including duplicate/parallel edges).
        let mut targets = vec![0u32; total_edges];
        for edge in &self.edges {
            let from =
                usize::try_from(edge.from.0).map_err(|_| IrError::InvalidNode(edge.from, n))?;
            let cursor = offsets
                .get_mut(from)
                .ok_or(IrError::InvalidNode(edge.from, n))?;
            let pos = *cursor;
            *cursor = cursor.checked_add(1).ok_or(IrError::CapacityExceeded)?;
            if let Some(slot) = targets.get_mut(pos) {
                *slot = edge.to.0;
            }
        }
        offsets.rotate_right(1);
        if let Some(first) = offsets.first_mut() {
            *first = 0;
        }

        let mut initial_ready: Vec<Reverse<u32>> = Vec::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                let idx_u32 = u32::try_from(idx).map_err(|_| IrError::CapacityExceeded)?;
                initial_ready.push(Reverse(idx_u32));
            }
        }
        if initial_ready.is_empty() {
            return Err(IrError::CycleDetected(n));
        }

        let mut ready: BinaryHeap<Reverse<u32>> = BinaryHeap::from(initial_ready);
        let mut order = Vec::with_capacity(n);
        while let Some(Reverse(u_u32)) = ready.pop() {
            order.push(NodeId(u_u32));
            let u = usize::try_from(u_u32).map_err(|_| IrError::CapacityExceeded)?;
            if let Some(&start) = offsets.get(u)
                && let Some(&end) = offsets.get(u.saturating_add(1))
                && let Some(neighbors) = targets.get(start..end)
            {
                for &v_u32 in neighbors {
                    let v = usize::try_from(v_u32).map_err(|_| IrError::CapacityExceeded)?;
                    if let Some(deg) = indegree.get_mut(v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(Reverse(v_u32));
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
            node.provenance.write_canonical(w);
            write_opt_execution_target(w, node.execution_target);
            match node.batch_id {
                None => {
                    w.write_u8(0);
                }
                Some(batch) => {
                    w.write_u8(1).write_u32(batch.0);
                }
            }
            match node.produced_boundary {
                None => {
                    w.write_u8(0);
                }
                Some(boundary) => {
                    w.write_u8(1).write_u32(boundary.0);
                }
            }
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
            val.provenance.write_canonical(w);
            write_ir_type(w, val.ty);
            match &val.abi_type {
                None => {
                    w.write_u8(0);
                }
                Some(sol_ty) => {
                    w.write_u8(1).write_str(sol_ty);
                }
            }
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

fn write_opt_execution_target(w: &mut CanonicalWriter, target: Option<ExecutionTarget>) {
    match target {
        None => {
            w.write_u8(0);
        }
        Some(t) => {
            w.write_u8(1);
            match t {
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
        }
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
            w.write_u8(0).write_asset_id(asset);
        }
        IrType::Shares { vault } => {
            w.write_u8(1).write_asset_id(vault);
        }
        IrType::Debt { asset } => {
            w.write_u8(2).write_asset_id(asset);
        }
        IrType::BaseValue { denom } => {
            w.write_u8(3).write_asset_id(denom);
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

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive single-dispatch canonical encoding across all IrOp variants"
)]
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
        IrOp::Deposit {
            protocol,
            target,
            pool_id,
        } => {
            w.write_u8(4)
                .write_str(protocol.tag())
                .write_address(*target);
            if let Some(pid) = pool_id {
                w.write_str("pool_id").write_bytes(pid.as_slice());
            }
        }
        IrOp::Update {
            protocol,
            target,
            pool_id,
        } => {
            w.write_u8(5)
                .write_str(protocol.tag())
                .write_address(*target);
            if let Some(pid) = pool_id {
                w.write_str("pool_id").write_bytes(pid.as_slice());
            }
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
            min_amount_out,
        } => {
            w.write_u8(7)
                .write_asset_id(*asset_in)
                .write_asset_id(*asset_out)
                .write_u32(*max_slippage_bps);
            if let Some(min_out) = min_amount_out {
                w.write_str("min_amount_out").write_u256(*min_out);
            }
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
                .write_asset_id(*asset);
        }
        IrOp::Repay {
            protocol,
            market,
            asset,
        } => {
            w.write_u8(10)
                .write_str(protocol.tag())
                .write_address(*market)
                .write_asset_id(*asset);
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
                .write_asset_id(*asset_in)
                .write_asset_id(*asset_out);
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
                .write_asset_id(asset);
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
                .write_asset_id(asset)
                .write_u8(standard_tag(standard));
        }
        EntitlementEffect::Dispose {
            custody_root,
            asset,
        } => {
            w.write_u8(1).write_b256(custody_root).write_asset_id(asset);
        }
        EntitlementEffect::DebtDelta {
            protocol,
            asset,
            direction,
        } => {
            w.write_u8(2)
                .write_str(protocol.tag())
                .write_asset_id(asset)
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

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, address};
    use hpm_domain::{
        AssetId, Availability, AvailabilityProvenance, CanonicalWriter, Chain, DependencyKind,
        EffectSet, ProtocolId, ReceiptStandard, Stage,
    };
    use smallvec::smallvec;

    use super::{
        ActionGraph, IrError, NodeId, write_entitlement, write_ir_type, write_op,
        write_resource_key,
    };
    use crate::ir::{DebtDirection, EntitlementEffect, IrNode, IrOp, IrType, ResourceKey};

    fn dummy_node(label: &str) -> IrNode {
        IrNode {
            id: NodeId(0),
            label: label.to_owned(),
            chain: Chain::Base,
            op: IrOp::Assert {
                label: label.to_owned(),
            },
            inputs: smallvec![],
            outputs: smallvec![],
            stage: Stage::Const,
            availability: Availability::Const,
            provenance: AvailabilityProvenance::default(),
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::PURE),
            custody: None,
            resources: smallvec![],
            entitlements: smallvec![],
            source_span: None,
        }
    }

    #[test]
    fn trimming_arena_preserves_graph_and_program_id() {
        let mut graph = ActionGraph::new();
        let last = graph.push_node(dummy_node("last")).expect("last");
        let first = graph.push_node(dummy_node("first")).expect("first");
        let value = graph
            .push_value(first, IrType::Bool, Stage::Const, Availability::Const)
            .expect("value");
        graph.alias_output(first, "flag", value).expect("alias");
        graph
            .push_edge(first, last, DependencyKind::TokenFlow)
            .expect("edge");
        graph.nodes.reserve(128);
        graph.values.reserve(128);
        graph.edges.reserve(128);
        let capacities = (
            graph.nodes.capacity(),
            graph.values.capacity(),
            graph.edges.capacity(),
        );
        let mut program = crate::ir::ProgramIr::new(graph, B256::ZERO);
        let before = program.graph.clone();
        let id = program.compute_program_id();
        program.graph.shrink_arena_to_fit();
        assert_eq!(program.graph, before);
        assert_eq!(program.compute_program_id(), id);
        assert_eq!(
            program.graph.resolve_output_alias(first, "flag"),
            Some(value)
        );
        assert_eq!(program.graph.topo_order().expect("order"), [first, last]);
        assert!(program.graph.nodes.capacity() < capacities.0);
        assert!(program.graph.values.capacity() < capacities.1);
        assert!(program.graph.edges.capacity() < capacities.2);
    }

    #[test]
    fn csr_topo_order_handles_empty_diamond_duplicate_edges_and_cycles() {
        // Empty graph.
        let empty = ActionGraph::new();
        assert_eq!(empty.topo_order().expect("empty ok"), vec![]);

        // Diamond + disconnected node + duplicate edge with deterministic smallest-NodeId tie-break.
        let mut g = ActionGraph::new();
        let n0 = g.push_node(dummy_node("n0")).expect("n0");
        let n1 = g.push_node(dummy_node("n1")).expect("n1");
        let n2 = g.push_node(dummy_node("n2")).expect("n2");
        let n3 = g.push_node(dummy_node("n3")).expect("n3");
        let n4 = g.push_node(dummy_node("n4")).expect("n4");
        // n2 -> n0, n2 -> n1, n0 -> n3, n1 -> n3 (duplicate), n4 disconnected.
        g.push_edge(n2, n0, DependencyKind::TokenFlow).expect("e1");
        g.push_edge(n2, n1, DependencyKind::TokenFlow).expect("e2");
        g.push_edge(n0, n3, DependencyKind::TokenFlow).expect("e3");
        g.push_edge(n1, n3, DependencyKind::TokenFlow).expect("e4");
        g.push_edge(n1, n3, DependencyKind::ResourceOrder)
            .expect("dup e5");

        // Ready initially: {n2, n4} -> pops n2 -> unlocks n0, n1 -> ready {n0, n1, n4} -> n0, n1 -> n3 -> n4.
        assert_eq!(
            g.topo_order().expect("diamond ok"),
            vec![n2, n0, n1, n3, n4]
        );

        // Adding n3 -> n2 creates a 4-node cycle (n4 remains acyclic).
        g.push_edge(n3, n2, DependencyKind::ResourceOrder)
            .expect("cycle edge");
        assert_eq!(g.topo_order(), Err(IrError::CycleDetected(4)));
    }

    fn reference_sorted_topo_order(graph: &ActionGraph) -> Result<Vec<NodeId>, IrError> {
        let n = graph.nodes().len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut indegree = vec![0usize; n];
        for edge in graph.edges() {
            let from = usize::try_from(edge.from.0).map_err(|_| IrError::CapacityExceeded)?;
            let to = usize::try_from(edge.to.0).map_err(|_| IrError::CapacityExceeded)?;
            if let Some(list) = adj.get_mut(from) {
                list.push(to);
            }
            if let Some(deg) = indegree.get_mut(to) {
                *deg = deg.saturating_add(1);
            }
        }
        for list in &mut adj {
            list.sort_unstable();
        }
        let mut ready = std::collections::BinaryHeap::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push(core::cmp::Reverse(idx));
            }
        }
        let mut order = Vec::with_capacity(n);
        while let Some(core::cmp::Reverse(u)) = ready.pop() {
            let u_u32 = u32::try_from(u).map_err(|_| IrError::CapacityExceeded)?;
            order.push(NodeId(u_u32));
            if let Some(neighbors) = adj.get(u) {
                for &v in neighbors {
                    if let Some(deg) = indegree.get_mut(v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(core::cmp::Reverse(v));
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

    #[test]
    fn topo_order_forward_fan_in_matches_sorted_reference() {
        // Three inputs per call, as in a compiled sweep. Reverse edge insertion
        // and add parallel dependencies without changing the ready order.
        for n in [0, 1, 4, 64, 4000] {
            let mut graph = ActionGraph::new();
            for _ in 0..n {
                graph.push_node(dummy_node("node")).expect("node");
            }
            for to in (3..n).step_by(4).rev() {
                for from in (to - 3..to).rev() {
                    graph
                        .push_edge(NodeId(from), NodeId(to), DependencyKind::TokenFlow)
                        .expect("input");
                }
                graph
                    .push_edge(NodeId(to - 1), NodeId(to), DependencyKind::ResourceOrder)
                    .expect("parallel");
            }
            assert_eq!(
                graph.topo_order(),
                reference_sorted_topo_order(&graph),
                "n={n}"
            );
        }
    }

    #[test]
    fn topo_order_rejects_corrupt_forward_endpoints_in_input_order() {
        let mut graph = ActionGraph::new();
        let edge = |from, to| super::IrEdge {
            from: NodeId(from),
            to: NodeId(to),
            kind: DependencyKind::TokenFlow,
        };
        graph.edges = vec![edge(0, 1), edge(1, 3), edge(4, 5)];
        assert_eq!(graph.topo_order(), Err(IrError::InvalidNode(NodeId(0), 0)));
        for _ in 0..2 {
            graph.push_node(dummy_node("node")).expect("node");
        }
        assert_eq!(graph.topo_order(), Err(IrError::InvalidNode(NodeId(3), 2)));
        graph.edges.reverse();
        assert_eq!(graph.topo_order(), Err(IrError::InvalidNode(NodeId(4), 2)));
    }

    #[test]
    fn topo_order_duplicate_and_parallel_edges_invariant_to_insertion_order() {
        let edges_spec: &[(u32, u32, DependencyKind)] = &[
            (5, 2, DependencyKind::TokenFlow),
            (5, 2, DependencyKind::ResourceOrder),
            (5, 0, DependencyKind::TokenFlow),
            (5, 0, DependencyKind::ResourceOrder),
            (5, 0, DependencyKind::TokenFlow),
            (4, 0, DependencyKind::TokenFlow),
            (4, 1, DependencyKind::ResourceOrder),
            (4, 1, DependencyKind::TokenFlow),
            (2, 3, DependencyKind::TokenFlow),
            (2, 3, DependencyKind::ResourceOrder),
            (3, 1, DependencyKind::TokenFlow),
            (3, 1, DependencyKind::ResourceOrder),
            (6, 5, DependencyKind::TokenFlow),
            (6, 4, DependencyKind::ResourceOrder),
            (6, 1, DependencyKind::TokenFlow),
        ];

        let build = |spec: &[(u32, u32, DependencyKind)]| {
            let mut g = ActionGraph::new();
            for i in 0u32..8u32 {
                g.push_node(dummy_node(&format!("n{i}")))
                    .expect("push node");
            }
            for &(u, v, kind) in spec {
                g.push_edge(NodeId(u), NodeId(v), kind).expect("push edge");
            }
            g
        };

        let fwd = build(edges_spec);
        let mut rev_spec = edges_spec.to_vec();
        rev_spec.reverse();
        let rev = build(&rev_spec);
        let mut interleaved = Vec::with_capacity(edges_spec.len());
        for step in [0usize, 1, 2] {
            for (idx, &item) in edges_spec.iter().enumerate() {
                if idx % 3 == step {
                    interleaved.push(item);
                }
            }
        }
        let shuf = build(&interleaved);

        let expected = reference_sorted_topo_order(&fwd).expect("reference ok");
        assert_eq!(
            fwd.topo_order().expect("fwd ok"),
            expected,
            "forward edge order must match sorted-adjacency reference"
        );
        assert_eq!(
            rev.topo_order().expect("rev ok"),
            expected,
            "reversed parallel-edge order must match sorted-adjacency reference"
        );
        assert_eq!(
            shuf.topo_order().expect("shuf ok"),
            expected,
            "interleaved parallel-edge order must match sorted-adjacency reference"
        );
    }

    #[test]
    fn topo_order_complex_dags_match_sorted_reference_deterministically() {
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            rng
        };

        for (node_count, edge_count) in [
            (16usize, 64usize),
            (96usize, 640usize),
            (256usize, 2048usize),
        ] {
            // Permute topological layers so edges point in both ascending and descending NodeId order.
            let mut perm: Vec<u32> = (0..node_count)
                .map(|i| u32::try_from(i).expect("node_count fits u32"))
                .collect();
            for i in (1..node_count).rev() {
                let bound = u64::try_from(i.saturating_add(1)).expect("bound fits u64");
                let j = usize::try_from(next_u64() % bound).expect("j fits usize");
                perm.swap(i, j);
            }

            let mut g = ActionGraph::new();
            for i in 0..node_count {
                g.push_node(dummy_node(&format!("v{i}")))
                    .expect("push node");
            }
            for _ in 0..edge_count {
                let n_u64 = u64::try_from(node_count).expect("n fits u64");
                let a = usize::try_from(next_u64() % n_u64).expect("a fits usize");
                let b = usize::try_from(next_u64() % n_u64).expect("b fits usize");
                if a == b {
                    continue;
                }
                let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                if let (Some(&from), Some(&to)) = (perm.get(lo), perm.get(hi)) {
                    let kind = if next_u64() & 1 == 0 {
                        DependencyKind::TokenFlow
                    } else {
                        DependencyKind::ResourceOrder
                    };
                    g.push_edge(NodeId(from), NodeId(to), kind)
                        .expect("push dag edge");
                }
            }

            let actual = g.topo_order().expect("acyclic DAG topo_order");
            let expected = reference_sorted_topo_order(&g).expect("reference DAG topo_order");
            assert_eq!(
                actual, expected,
                "complex DAG ({node_count} nodes, {edge_count} edges) must match sorted reference bit-for-bit"
            );
        }
    }

    #[test]
    fn topo_order_all_cycle_early_error_and_partial_cycle_counts() {
        // 1. Single-node self-loop: zero ready nodes -> early CycleDetected(1).
        let mut self_loop = ActionGraph::new();
        let s0 = self_loop.push_node(dummy_node("s0")).expect("s0");
        self_loop
            .push_edge(s0, s0, DependencyKind::ResourceOrder)
            .expect("self edge");
        assert_eq!(
            self_loop.topo_order(),
            Err(IrError::CycleDetected(1)),
            "single self-loop must return CycleDetected(1)"
        );

        // 2. Disjoint all-cycle components (0->1->0 and 2->3->4->2) with duplicate edges.
        let mut all_cycle = ActionGraph::new();
        let nodes: Vec<NodeId> = (0u32..5u32)
            .map(|i| {
                all_cycle
                    .push_node(dummy_node(&format!("c{i}")))
                    .expect("c")
            })
            .collect();
        for &(u, v) in &[(0usize, 1usize), (1, 0), (1, 0), (2, 3), (3, 4), (4, 2)] {
            let from = *nodes.get(u).expect("from");
            let to = *nodes.get(v).expect("to");
            all_cycle
                .push_edge(from, to, DependencyKind::TokenFlow)
                .expect("cycle edge");
        }
        assert_eq!(
            all_cycle.topo_order(),
            Err(IrError::CycleDetected(5)),
            "all-cycle graph with zero initial ready nodes must return CycleDetected(5)"
        );

        // 3. Acyclic prefix (0 -> 1) feeding into a 2-node cycle (1 -> 2 -> 3 -> 2).
        let mut partial = ActionGraph::new();
        let p0 = partial.push_node(dummy_node("p0")).expect("p0");
        let p1 = partial.push_node(dummy_node("p1")).expect("p1");
        let p2 = partial.push_node(dummy_node("p2")).expect("p2");
        let p3 = partial.push_node(dummy_node("p3")).expect("p3");
        for &(from, to) in &[(p0, p1), (p1, p2), (p2, p3), (p3, p2)] {
            partial
                .push_edge(from, to, DependencyKind::TokenFlow)
                .expect("partial edge");
        }
        assert_eq!(
            partial.topo_order(),
            Err(IrError::CycleDetected(2)),
            "partial cycle after 2 acyclic nodes must report exactly 2 remaining nodes"
        );
    }

    #[test]
    fn write_canonical_ir_type_and_op_asset_ids_match_to_string() {
        let native_eth = AssetId::native(Chain::EthereumMainnet);
        let usdc_base = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        let market = address!("0x1111111111111111111111111111111111111111");

        for (tag, ty, asset) in [
            (0u8, IrType::Quantity { asset: usdc_base }, usdc_base),
            (1u8, IrType::Shares { vault: native_eth }, native_eth),
            (2u8, IrType::Debt { asset: usdc_base }, usdc_base),
            (3u8, IrType::BaseValue { denom: usdc_base }, usdc_base),
        ] {
            let mut actual = CanonicalWriter::new("test/ir_type");
            write_ir_type(&mut actual, ty);
            let mut expected = CanonicalWriter::new("test/ir_type");
            expected.write_u8(tag).write_str(&asset.to_string());
            assert_eq!(actual.finalize(), expected.finalize());
        }

        let mut actual_swap = CanonicalWriter::new("test/op");
        write_op(
            &mut actual_swap,
            &IrOp::Swap {
                asset_in: native_eth,
                asset_out: usdc_base,
                max_slippage_bps: 50,
                min_amount_out: None,
            },
        );
        let mut expected_swap = CanonicalWriter::new("test/op");
        expected_swap
            .write_u8(7)
            .write_str(&native_eth.to_string())
            .write_str(&usdc_base.to_string())
            .write_u32(50);
        assert_eq!(actual_swap.finalize(), expected_swap.finalize());

        let mut actual_lending = CanonicalWriter::new("test/op");
        write_op(
            &mut actual_lending,
            &IrOp::Borrow {
                protocol: ProtocolId::AaveV3,
                market,
                asset: usdc_base,
            },
        );
        write_op(
            &mut actual_lending,
            &IrOp::Repay {
                protocol: ProtocolId::MorphoBlue,
                market,
                asset: native_eth,
            },
        );
        write_op(
            &mut actual_lending,
            &IrOp::Bridge {
                protocol: ProtocolId::AcrossV3,
                dest_chain: Chain::Base,
                asset_in: native_eth,
                asset_out: usdc_base,
            },
        );
        let mut expected_lending = CanonicalWriter::new("test/op");
        expected_lending
            .write_u8(9)
            .write_str(ProtocolId::AaveV3.tag())
            .write_address(market)
            .write_str(&usdc_base.to_string())
            .write_u8(10)
            .write_str(ProtocolId::MorphoBlue.tag())
            .write_address(market)
            .write_str(&native_eth.to_string())
            .write_u8(11)
            .write_str(ProtocolId::AcrossV3.tag())
            .write_u64(Chain::Base.chain_id().0)
            .write_str(&native_eth.to_string())
            .write_str(&usdc_base.to_string());
        assert_eq!(actual_lending.finalize(), expected_lending.finalize());
    }

    #[test]
    fn write_canonical_resource_and_entitlement_asset_ids_match_to_string() {
        let native_eth = AssetId::native(Chain::EthereumMainnet);
        let usdc_base = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        let root = B256::repeat_byte(0xab);

        let mut actual_res = CanonicalWriter::new("test/res");
        write_resource_key(
            &mut actual_res,
            ResourceKey::WalletBalance {
                chain: Chain::Base,
                owner: Address::repeat_byte(0x22),
                asset: usdc_base,
            },
        );
        let mut expected_res = CanonicalWriter::new("test/res");
        expected_res
            .write_u8(0)
            .write_u64(Chain::Base.chain_id().0)
            .write_address(Address::repeat_byte(0x22))
            .write_str(&usdc_base.to_string());
        assert_eq!(actual_res.finalize(), expected_res.finalize());

        let mut actual_ent = CanonicalWriter::new("test/ent");
        write_entitlement(
            &mut actual_ent,
            EntitlementEffect::Acquire {
                custody_root: root,
                asset: usdc_base,
                standard: ReceiptStandard::Erc20Fungible,
            },
        );
        write_entitlement(
            &mut actual_ent,
            EntitlementEffect::Dispose {
                custody_root: root,
                asset: native_eth,
            },
        );
        write_entitlement(
            &mut actual_ent,
            EntitlementEffect::DebtDelta {
                protocol: ProtocolId::AaveV3,
                asset: usdc_base,
                direction: DebtDirection::Increase,
            },
        );
        let mut expected_ent = CanonicalWriter::new("test/ent");
        expected_ent
            .write_u8(0)
            .write_b256(root)
            .write_str(&usdc_base.to_string())
            .write_u8(1)
            .write_u8(1)
            .write_b256(root)
            .write_str(&native_eth.to_string())
            .write_u8(2)
            .write_str(ProtocolId::AaveV3.tag())
            .write_str(&usdc_base.to_string())
            .write_u8(0);
        assert_eq!(actual_ent.finalize(), expected_ent.finalize());
    }

    #[test]
    fn action_graph_clone_preserves_bit_exact_strings_and_isolates_mutations() {
        let mut graph = ActionGraph::new();
        let mut expected_syms = Vec::with_capacity(2_048);
        for i in 0_u32..2_048 {
            let label = format!("base.pool_{i:04}.op_{}", i % 23);
            let sym = graph.strings_mut().intern(&label).expect("intern");
            expected_syms.push((label, sym));
        }

        let mut cloned = graph.clone();
        assert_eq!(
            cloned, graph,
            "derived ActionGraph::clone must produce an equal graph"
        );
        for (label, sym) in &expected_syms {
            assert_eq!(cloned.strings().resolve(*sym), Some(label.as_str()));
            assert_eq!(
                cloned.strings_mut().intern(label).expect("re-intern"),
                *sym,
                "cloned ActionGraph StringPool must keep identical Sym lookup table"
            );
        }

        // Mutating the clone must never corrupt the original graph or its string pool.
        let extra = cloned
            .strings_mut()
            .intern("only_in_cloned_graph")
            .expect("intern extra");
        assert_eq!(
            cloned.strings().resolve(extra),
            Some("only_in_cloned_graph")
        );
        assert_eq!(
            graph.strings().resolve(extra),
            None,
            "original ActionGraph must remain untouched after clone mutation"
        );
        assert_ne!(cloned, graph);
    }
}
