use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;

use hcl_edit::{
    expr::{Expression, FuncArgs, TraversalOperator},
    structure::{Block, Body, Structure},
};

use crate::{Error, Result};

pub(crate) const BPS: u64 = 10_000;
const ASSET_LINEAR_LIMIT: usize = 8;
const LEG_LINEAR_LIMIT: usize = 4;
const DUP_LINEAR_LIMIT: usize = 8;

#[rustfmt::skip]
const POW10: [u64; 19] = [
    1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000,
    10_000_000_000, 100_000_000_000, 1_000_000_000_000, 10_000_000_000_000, 100_000_000_000_000,
    1_000_000_000_000_000, 10_000_000_000_000_000, 100_000_000_000_000_000,
    1_000_000_000_000_000_000,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Asset<'a> {
    pub name: &'a str,
    pub chain: u64,
    decimals: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Collateral,
    Yield,
    Debt,
    Reserve,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Leg<'a> {
    pub name: &'a str,
    pub asset: Asset<'a>,
    pub role: Role,
    pub funded_by: Option<&'a str>,
}

#[derive(Debug)]
pub(crate) enum Trigger {
    Any(Vec<Trigger>),
    All(Vec<Trigger>),
    Proceeds(u64),
    Elapsed(u64),
    Piggyback,
}

#[derive(Debug)]
pub(crate) struct Allocation<'a> {
    pub name: &'a str,
    pub source: Leg<'a>,
    pub target: Leg<'a>,
    pub weight: u64,
}

#[derive(Debug)]
pub(crate) struct Finance<'a> {
    pub collateral: Leg<'a>,
    pub debt: Leg<'a>,
    pub deploy: Leg<'a>,
    pub max_borrow: u64,
    pub target_ltv: u64,
    pub min_health: u64,
    pub min_advantage: u64,
}

#[derive(Debug)]
pub(crate) struct Strategy<'a> {
    pub base: Asset<'a>,
    pub legs: BTreeMap<&'a str, Leg<'a>>,
    pub assets: BTreeMap<&'a str, Asset<'a>>,
    pub trigger: Trigger,
    pub cooldown: u64,
    pub horizon: u64,
    pub min_advantage: u64,
    pub max_cost: u64,
    pub allocations: Vec<Allocation<'a>>,
    pub finance: Option<Finance<'a>>,
}

const EMPTY_ASSET: Asset<'static> = Asset {
    name: "",
    chain: 0,
    decimals: 0,
};
const EMPTY_LEG: Leg<'static> = Leg {
    name: "",
    asset: EMPTY_ASSET,
    role: Role::Reserve,
    funded_by: None,
};

#[inline]
fn fold_mix64(x: u64) -> u64 {
    let prod = u128::from(x).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let lo = u64::try_from(prod & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(prod >> 64).unwrap_or(0);
    lo ^ hi
}

/// Safe word-level string hash with full 64-bit avalanche.
#[inline]
fn fast_hash_str(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut hash = u64::try_from(len)
        .unwrap_or(0)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    if len <= 8 {
        if let (Some(h), Some(t)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
            hash ^= u64::from(u32::from_le_bytes(*h)) | (u64::from(u32::from_le_bytes(*t)) << 32);
        } else if let Some(&b0) = bytes.first() {
            let b1 = bytes.get(1).copied().unwrap_or(0);
            let b2 = bytes.get(2).copied().unwrap_or(0);
            hash ^= u64::from(b0) | (u64::from(b1) << 8) | (u64::from(b2) << 16);
        }
    } else {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            hash = fold_mix64(hash ^ u64::from_le_bytes(*chunk));
        }
        if !rem.is_empty()
            && let Some(t) = bytes.last_chunk::<8>()
        {
            hash ^= u64::from_le_bytes(*t);
        }
    }
    fold_mix64(hash)
}

#[derive(Clone, Copy, Default)]
struct HashSlot {
    generation: u32,
    entry: u32,
    hash: u64,
}

/// Reusable generation-stamped open-addressed index table (`16` bytes/slot, O(1) clear).
#[derive(Default)]
struct GenTable {
    slots: Vec<HashSlot>,
    mask: usize,
    generation: u32,
}

impl GenTable {
    fn reset(&mut self, expected: usize, load_factor_mul: usize) {
        let needed = expected
            .saturating_mul(load_factor_mul)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(16);
        self.mask = needed.saturating_sub(1);
        if self.slots.len() < needed {
            self.slots.clear();
            self.slots.resize(needed, HashSlot::default());
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
            if self.generation == 0 {
                self.slots.fill(HashSlot::default());
                self.generation = 1;
            }
        }
    }

    #[inline]
    fn slot_index(&self, hash: u64) -> usize {
        usize::try_from(hash & u64::try_from(self.mask).unwrap_or(u64::MAX)).unwrap_or(0)
    }

    #[inline]
    fn insert_unique<'a>(
        &mut self,
        name: &str,
        entry: u32,
        mut key_of: impl FnMut(u32) -> &'a str,
    ) -> bool {
        let (hash, cur_gen, mask) = (fast_hash_str(name), self.generation, self.mask);
        let mut idx = self.slot_index(hash);
        while let Some(slot) = self.slots.get_mut(idx) {
            if slot.generation != cur_gen {
                *slot = HashSlot {
                    generation: cur_gen,
                    entry,
                    hash,
                };
                return true;
            }
            if slot.hash == hash && key_of(slot.entry) == name {
                return false;
            }
            idx = idx.wrapping_add(1) & mask;
        }
        false
    }

    #[inline]
    fn get<'a>(&self, name: &str, mut key_of: impl FnMut(u32) -> &'a str) -> Option<u32> {
        let (hash, cur_gen, mask) = (fast_hash_str(name), self.generation, self.mask);
        let mut idx = self.slot_index(hash);
        while let Some(slot) = self.slots.get(idx) {
            if slot.generation != cur_gen {
                return None;
            }
            if slot.hash == hash && key_of(slot.entry) == name {
                return Some(slot.entry);
            }
            idx = idx.wrapping_add(1) & mask;
        }
        None
    }
}

#[derive(Default)]
struct CompileScratch {
    asset_indices: Vec<usize>,
    strategy_indices: Vec<usize>,
    leg_indices: Vec<usize>,
    alloc_indices: Vec<usize>,
    finance_indices: Vec<usize>,
    asset_table: GenTable,
    leg_table: GenTable,
    dup_table: GenTable,
    weights: Vec<u64>,
    debt_bits: Vec<u64>,
}

thread_local! {
    static COMPILE_SCRATCH: RefCell<CompileScratch> = RefCell::new(CompileScratch::default());
}

enum SmallSlice<T: Copy, const N: usize> {
    Inline { buf: [T; N], len: usize },
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> SmallSlice<T, N> {
    #[inline]
    fn new(count: usize, default_val: T) -> Self {
        if count <= N {
            Self::Inline {
                buf: [default_val; N],
                len: 0,
            }
        } else {
            Self::Heap(Vec::with_capacity(count))
        }
    }

    #[inline]
    fn push(&mut self, value: T) {
        match self {
            Self::Inline { buf, len } => {
                if let Some(slot) = buf.get_mut(*len) {
                    *slot = value;
                    *len = len.saturating_add(1);
                }
            }
            Self::Heap(vec) => vec.push(value),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[T] {
        match self {
            Self::Inline { buf, len } => buf.get(..*len).unwrap_or_default(),
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

#[derive(Clone, Copy)]
struct IndexedView<'b, T> {
    slice: &'b [T],
    table: &'b GenTable,
    use_table: bool,
}

impl<'b, T> IndexedView<'b, T> {
    #[inline]
    const fn new(slice: &'b [T], table: &'b GenTable, use_table: bool) -> Self {
        Self {
            slice,
            table,
            use_table,
        }
    }

    #[inline]
    fn lookup<'a>(
        &self,
        name: &str,
        kind: &str,
        key: impl Fn(&T) -> &'a str,
    ) -> Result<(usize, &'b T)> {
        if !self.use_table {
            return self
                .slice
                .iter()
                .enumerate()
                .find(|(_, item)| key(item) == name)
                .ok_or_else(|| Error::Definition(format!("unknown {kind}.{name}")));
        }
        let Some(ord) = self.table.get(name, |prev| {
            self.slice
                .get(usize::try_from(prev).unwrap_or(0))
                .map_or("", &key)
        }) else {
            return err_fmt(format_args!("unknown {kind}.{name}"));
        };
        let idx = usize::try_from(ord).map_err(|_| Error::Overflow)?;
        self.slice
            .get(idx)
            .map(|item| (idx, item))
            .ok_or_else(|| Error::Definition(format!("unknown {kind}.{name}")))
    }
}

#[inline]
fn set_first<'a>(slot: &mut Option<&'a Expression>, value: &'a Expression) -> Result<()> {
    if slot.is_none() {
        *slot = Some(value);
    }
    Ok(())
}

#[inline(always)]
fn for_each_attr<'a>(
    body: &'a Body,
    mut on_attr: impl FnMut(&'a str, &'a Expression) -> Result<()>,
) -> Result<()> {
    for idx in 0..body.len() {
        let Some(item) = body.get(idx) else { break };
        match item {
            Structure::Attribute(attr) => on_attr(attr.key.as_str(), &attr.value)?,
            Structure::Block(block) => {
                return err_fmt(format_args!("unexpected block {}", block.ident));
            }
        }
    }
    Ok(())
}

#[inline]
fn block_at(body: &Body, idx: usize) -> Option<&Block> {
    body.get(idx).and_then(Structure::as_block)
}

#[inline]
fn single_label<'a>(block: &'a Block, kind: &str) -> Result<&'a str> {
    match block.labels.as_slice() {
        [label] => Ok(label.as_str()),
        _ => err_fmt(format_args!("{kind} requires one name")),
    }
}

#[inline]
fn register_unique<'a, T>(
    name: &str,
    ord: usize,
    existing: &[T],
    use_table: bool,
    table: &mut GenTable,
    kind: &str,
    key: impl Fn(&T) -> &'a str,
) -> Result<()> {
    let fresh = if use_table {
        let ord_u32 = u32::try_from(ord).map_err(|_| Error::Overflow)?;
        table.insert_unique(name, ord_u32, |prev| {
            existing
                .get(usize::try_from(prev).unwrap_or(0))
                .map_or("", &key)
        })
    } else {
        !existing.iter().any(|prev| key(prev) == name)
    };
    if !fresh {
        return err_fmt(format_args!("duplicate {kind}.{name}"));
    }
    Ok(())
}

/// Cold error-precedence check preserving two-pass label/duplicate error priority on invalid HCL.
#[cold]
#[inline(never)]
fn verify_block_names_on_error(body: &Body, indices: &[usize], kind: &str, err: Error) -> Error {
    let mut table = GenTable::default();
    table.reset(indices.len(), 2);
    for &idx in indices {
        let Some(block) = block_at(body, idx) else {
            return Error::Definition(format!("{kind} requires one name"));
        };
        let name = match single_label(block, kind) {
            Ok(name) => name,
            Err(label_err) => return label_err,
        };
        let Ok(idx_u32) = u32::try_from(idx) else {
            return Error::Overflow;
        };
        let fresh = table.insert_unique(name, idx_u32, |prev| {
            block_at(body, usize::try_from(prev).unwrap_or(0))
                .and_then(|b| b.labels.first())
                .map_or("", |l| l.as_str())
        });
        if !fresh {
            return Error::Definition(format!("duplicate {kind}.{name}"));
        }
    }
    err
}

pub(crate) fn parse(source: &str) -> Result<Body> {
    hcl_edit::parser::parse_body(source).map_err(|error| Error::Definition(error.to_string()))
}

pub(crate) fn compile(body: &Body) -> Result<BTreeMap<&str, Strategy<'_>>> {
    COMPILE_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            compile_with_scratch(body, &mut scratch)
        } else {
            let mut local = CompileScratch::default();
            compile_with_scratch(body, &mut local)
        }
    })
}

fn compile_with_scratch<'a>(
    body: &'a Body,
    scratch: &mut CompileScratch,
) -> Result<BTreeMap<&'a str, Strategy<'a>>> {
    scratch.asset_indices.clear();
    scratch.strategy_indices.clear();
    for idx in 0..body.len() {
        let Some(item) = body.get(idx) else { break };
        match item {
            Structure::Attribute(attr) => {
                return err_fmt(format_args!("unexpected attribute {}", attr.key));
            }
            Structure::Block(block) => match block.ident.as_str() {
                "asset" => scratch.asset_indices.push(idx),
                "strategy" => scratch.strategy_indices.push(idx),
                _ => return err_fmt(format_args!("unexpected block {}", block.ident)),
            },
        }
    }

    let asset_count = scratch.asset_indices.len();
    let use_asset_table = asset_count > ASSET_LINEAR_LIMIT;
    if use_asset_table {
        scratch.asset_table.reset(asset_count, 4);
    }
    let mut assets = BTreeMap::new();
    let mut asset_list: SmallSlice<Asset<'a>, ASSET_LINEAR_LIMIT> =
        SmallSlice::new(asset_count, EMPTY_ASSET);

    for (ord, &struct_idx) in scratch.asset_indices.iter().enumerate() {
        let Some(block) = block_at(body, struct_idx) else {
            continue;
        };
        let name = single_label(block, "asset")?;
        register_unique(
            name,
            ord,
            asset_list.as_slice(),
            use_asset_table,
            &mut scratch.asset_table,
            "asset",
            |a| a.name,
        )?;
        let compiled = compile_asset_body(name, &block.body)
            .map_err(|e| verify_block_names_on_error(body, &scratch.asset_indices, "asset", e))?;
        asset_list.push(compiled);
        assets.insert(name, compiled);
    }

    let strategy_count = scratch.strategy_indices.len();
    if strategy_count == 0 {
        return invalid("define at least one strategy");
    }

    let asset_slice = asset_list.as_slice();
    let mut assets_slot = Some(assets);
    let mut out = BTreeMap::new();
    for pos in 0..strategy_count {
        let Some(&struct_idx) = scratch.strategy_indices.get(pos) else {
            break;
        };
        let Some(block) = block_at(body, struct_idx) else {
            continue;
        };
        let name = single_label(block, "strategy")?;
        if pos > 0 && out.contains_key(name) {
            return err_fmt(format_args!("duplicate strategy.{name}"));
        }
        let strat_assets = if pos.saturating_add(1) == strategy_count {
            assets_slot.take().unwrap_or_default()
        } else {
            assets_slot.as_ref().cloned().unwrap_or_default()
        };
        let strategy = compile_strategy(
            &block.body,
            strat_assets,
            asset_slice,
            use_asset_table,
            scratch,
        )
        .map_err(|error| {
            let wrapped = Error::Definition(format!("strategy.{name}: {error}"));
            verify_block_names_on_error(body, &scratch.strategy_indices, "strategy", wrapped)
        })?;
        out.insert(name, strategy);
    }
    Ok(out)
}

#[inline]
fn compile_asset_body<'a>(name: &'a str, body: &'a Body) -> Result<Asset<'a>> {
    let (mut chain_id_expr, mut decimals_expr) = (None, None);
    for_each_attr(body, |key, val| match key {
        "chain_id" => set_first(&mut chain_id_expr, val),
        "decimals" => set_first(&mut decimals_expr, val),
        _ => err_fmt(format_args!("unexpected attribute {key}")),
    })?;
    let decimals = integer(require_attr(decimals_expr, "decimals")?)?;
    if decimals > 18 {
        return err_fmt(format_args!("asset.{name}: decimals must be at most 18"));
    }
    let chain = positive(
        integer(require_attr(chain_id_expr, "chain_id")?)?,
        "asset chain",
    )?;
    Ok(Asset {
        name,
        chain,
        decimals: u32::try_from(decimals).map_err(|_| Error::Overflow)?,
    })
}

fn compile_strategy<'a>(
    body: &'a Body,
    assets: BTreeMap<&'a str, Asset<'a>>,
    asset_slice: &[Asset<'a>],
    use_asset_table: bool,
    scratch: &mut CompileScratch,
) -> Result<Strategy<'a>> {
    let mut attrs: [Option<&'a Expression>; 6] = [None; 6];
    scratch.leg_indices.clear();
    scratch.alloc_indices.clear();
    scratch.finance_indices.clear();

    for idx in 0..body.len() {
        let Some(item) = body.get(idx) else { break };
        match item {
            Structure::Attribute(attr) => {
                let slot_idx = match attr.key.as_str() {
                    "denomination" => 0,
                    "trigger" => 1,
                    "cooldown_seconds" => 2,
                    "horizon_seconds" => 3,
                    "min_advantage" => 4,
                    "max_cost" => 5,
                    _ => return err_fmt(format_args!("unexpected attribute {}", attr.key)),
                };
                if let Some(slot) = attrs.get_mut(slot_idx) {
                    let _ = set_first(slot, &attr.value);
                }
            }
            Structure::Block(block) => match block.ident.as_str() {
                "leg" => scratch.leg_indices.push(idx),
                "allocate" => scratch.alloc_indices.push(idx),
                "finance" => scratch.finance_indices.push(idx),
                _ => return err_fmt(format_args!("unexpected block {}", block.ident)),
            },
        }
    }

    let [denom_e, trig_e, cool_e, hor_e, adv_e, cost_e] = attrs;
    let base_name = reference(require_attr(denom_e, "denomination")?, "asset")?;
    let base = *IndexedView::new(asset_slice, &scratch.asset_table, use_asset_table)
        .lookup(base_name, "asset", |a| a.name)?
        .1;

    let leg_count = scratch.leg_indices.len();
    let use_leg_table = leg_count > LEG_LINEAR_LIMIT;
    if use_leg_table {
        scratch.leg_table.reset(leg_count, 4);
    }
    let mut legs = BTreeMap::new();
    let mut leg_list: SmallSlice<Leg<'a>, LEG_LINEAR_LIMIT> = SmallSlice::new(leg_count, EMPTY_LEG);
    let mut any_funded_by = false;

    for (ord, &struct_idx) in scratch.leg_indices.iter().enumerate() {
        let Some(block) = block_at(body, struct_idx) else {
            continue;
        };
        let name = single_label(block, "leg")?;
        register_unique(
            name,
            ord,
            leg_list.as_slice(),
            use_leg_table,
            &mut scratch.leg_table,
            "leg",
            |l| l.name,
        )?;
        let av = IndexedView::new(asset_slice, &scratch.asset_table, use_asset_table);
        let compiled = compile_leg_body(name, &block.body, av)
            .map_err(|e| verify_block_names_on_error(body, &scratch.leg_indices, "leg", e))?;
        any_funded_by |= compiled.funded_by.is_some();
        leg_list.push(compiled);
        legs.insert(name, compiled);
    }

    let leg_slice = leg_list.as_slice();
    if any_funded_by {
        let lv = IndexedView::new(leg_slice, &scratch.leg_table, use_leg_table);
        let mut debt_inline: u128 = 0;
        let use_heap_bits = leg_count > 128;
        if use_heap_bits {
            scratch.debt_bits.clear();
            scratch.debt_bits.resize(leg_count.div_ceil(64), 0);
        }
        for leg in legs.values() {
            let Some(debt_name) = leg.funded_by else {
                continue;
            };
            let (debt_idx, debt) = lv.lookup(debt_name, "leg", |l| l.name)?;
            let unique = if !use_heap_bits {
                let mask = 1_u128
                    .checked_shl(u32::try_from(debt_idx).unwrap_or(128))
                    .unwrap_or(0);
                let fresh = (debt_inline & mask) == 0;
                debt_inline |= mask;
                fresh
            } else if let Some(word) = scratch.debt_bits.get_mut(debt_idx >> 6) {
                let bit = 1_u64 << (debt_idx & 63);
                let fresh = (*word & bit) == 0;
                *word |= bit;
                fresh
            } else {
                false
            };
            if leg.role != Role::Yield
                || debt.role != Role::Debt
                || leg.asset != debt.asset
                || !unique
            {
                return err_fmt(format_args!(
                    "leg.{}: funded_by requires a unique same-asset debt leg",
                    leg.name
                ));
            }
        }
    }

    let alloc_count = scratch.alloc_indices.len();
    let use_alloc_dup_table = alloc_count > DUP_LINEAR_LIMIT;
    if use_alloc_dup_table {
        scratch.dup_table.reset(alloc_count, 2);
    }
    scratch.weights.clear();
    scratch.weights.resize(leg_count, 0);
    let mut allocations: Vec<Allocation<'a>> = Vec::with_capacity(alloc_count);
    let mut last_from: Option<(&'a str, usize)> = None;

    for (ord, &struct_idx) in scratch.alloc_indices.iter().enumerate() {
        let Some(block) = block_at(body, struct_idx) else {
            continue;
        };
        let name = single_label(block, "allocate")?;
        register_unique(
            name,
            ord,
            &allocations,
            use_alloc_dup_table,
            &mut scratch.dup_table,
            "allocate",
            |a| a.name,
        )?;
        let lv = IndexedView::new(leg_slice, &scratch.leg_table, use_leg_table);
        let alloc = compile_alloc_body(name, &block.body, lv, &mut scratch.weights, &mut last_from)
            .map_err(|e| {
                verify_block_names_on_error(body, &scratch.alloc_indices, "allocate", e)
            })?;
        allocations.push(alloc);
    }
    if allocations.is_empty() {
        return invalid("define at least one allocation");
    }

    let lv = IndexedView::new(leg_slice, &scratch.leg_table, use_leg_table);
    let finance = match scratch.finance_indices.as_slice() {
        [] => None,
        &[struct_idx] => {
            let block = block_at(body, struct_idx)
                .ok_or_else(|| Error::Definition("define at most one financing rule".into()))?;
            let _ = single_label(block, "finance")?;
            Some(compile_finance(&block.body, lv, base)?)
        }
        indices => {
            return Err(verify_block_names_on_error(
                body,
                indices,
                "finance",
                Error::Definition("define at most one financing rule".into()),
            ));
        }
    };

    Ok(Strategy {
        base,
        legs,
        assets,
        trigger: trigger(require_attr(trig_e, "trigger")?, base, 0)?,
        cooldown: integer(require_attr(cool_e, "cooldown_seconds")?)?,
        horizon: positive(integer(require_attr(hor_e, "horizon_seconds")?)?, "horizon")?,
        min_advantage: positive(
            units(require_attr(adv_e, "min_advantage")?, base)?,
            "minimum advantage",
        )?,
        max_cost: units(require_attr(cost_e, "max_cost")?, base)?,
        allocations,
        finance,
    })
}

#[inline]
fn compile_leg_body<'a>(
    name: &'a str,
    body: &'a Body,
    asset_view: IndexedView<'_, Asset<'a>>,
) -> Result<Leg<'a>> {
    let (mut asset_expr, mut role_expr, mut funded_by_expr) = (None, None, None);
    for_each_attr(body, |key, val| match key {
        "asset" => set_first(&mut asset_expr, val),
        "role" => set_first(&mut role_expr, val),
        "funded_by" => set_first(&mut funded_by_expr, val),
        _ => err_fmt(format_args!("unexpected attribute {key}")),
    })?;
    let role = match string(require_attr(role_expr, "role")?)? {
        "collateral" => Role::Collateral,
        "yield" => Role::Yield,
        "debt" => Role::Debt,
        "reserve" => Role::Reserve,
        role => return err_fmt(format_args!("leg.{name}: unknown role {role}")),
    };
    let funded_by = funded_by_expr
        .map(|expr| reference(expr, "leg"))
        .transpose()?;
    let leg_asset = *asset_view
        .lookup(
            reference(require_attr(asset_expr, "asset")?, "asset")?,
            "asset",
            |a| a.name,
        )?
        .1;
    Ok(Leg {
        name,
        asset: leg_asset,
        role,
        funded_by,
    })
}

#[inline]
fn compile_alloc_body<'a>(
    name: &'a str,
    body: &'a Body,
    leg_view: IndexedView<'_, Leg<'a>>,
    weights: &mut [u64],
    last_from: &mut Option<(&'a str, usize)>,
) -> Result<Allocation<'a>> {
    let (mut from_expr, mut to_expr, mut weight_expr) = (None, None, None);
    for_each_attr(body, |key, val| match key {
        "from" => set_first(&mut from_expr, val),
        "to" => set_first(&mut to_expr, val),
        "weight_bps" => set_first(&mut weight_expr, val),
        _ => err_fmt(format_args!("unexpected attribute {key}")),
    })?;
    let from_name = reference(require_attr(from_expr, "from")?, "leg")?;
    let (source_idx, source_ref) = match *last_from {
        Some((cached_name, cached_idx)) if cached_name == from_name => {
            match leg_view.slice.get(cached_idx) {
                Some(leg) => (cached_idx, leg),
                None => return err_fmt(format_args!("unknown leg.{from_name}")),
            }
        }
        _ => {
            let (idx, found) = leg_view.lookup(from_name, "leg", |l| l.name)?;
            *last_from = Some((from_name, idx));
            (idx, found)
        }
    };
    let source = *source_ref;
    let target = *leg_view
        .lookup(
            reference(require_attr(to_expr, "to")?, "leg")?,
            "leg",
            |l| l.name,
        )?
        .1;
    let weight = positive(
        integer(require_attr(weight_expr, "weight_bps")?)?,
        "allocation weight",
    )?;
    let slot = weights.get_mut(source_idx).ok_or(Error::Overflow)?;
    let total = slot.checked_add(weight).ok_or(Error::Overflow)?;
    *slot = total;
    if total > BPS || source.asset.chain != target.asset.chain {
        return err_fmt(format_args!(
            "allocate.{name}: weights exceed 100% or require cross-chain settlement"
        ));
    }
    Ok(Allocation {
        name,
        source,
        target,
        weight,
    })
}

fn compile_finance<'a>(
    body: &'a Body,
    leg_view: IndexedView<'_, Leg<'a>>,
    base: Asset<'a>,
) -> Result<Finance<'a>> {
    let (mut col_e, mut debt_e, mut dep_e, mut bor_e, mut ltv_e, mut hlth_e, mut adv_e) =
        (None, None, None, None, None, None, None);
    for_each_attr(body, |key, val| match key {
        "collateral" => set_first(&mut col_e, val),
        "debt" => set_first(&mut debt_e, val),
        "deploy" => set_first(&mut dep_e, val),
        "max_borrow" => set_first(&mut bor_e, val),
        "target_ltv_bps" => set_first(&mut ltv_e, val),
        "min_health_bps" => set_first(&mut hlth_e, val),
        "min_advantage" => set_first(&mut adv_e, val),
        _ => err_fmt(format_args!("unexpected attribute {key}")),
    })?;
    let leg_ref = |expr: Option<&'a Expression>, attr_name: &str| -> Result<Leg<'a>> {
        let name = reference(require_attr(expr, attr_name)?, "leg")?;
        Ok(*leg_view.lookup(name, "leg", |l| l.name)?.1)
    };
    let (collateral, debt, deploy) = (
        leg_ref(col_e, "collateral")?,
        leg_ref(debt_e, "debt")?,
        leg_ref(dep_e, "deploy")?,
    );
    if collateral.role != Role::Collateral
        || debt.role != Role::Debt
        || deploy.role != Role::Yield
        || deploy.funded_by != Some(debt.name)
        || collateral.asset.chain != debt.asset.chain
    {
        return invalid("finance requires collateral, debt, and its funded yield leg on one chain");
    }
    let target_ltv = integer(require_attr(ltv_e, "target_ltv_bps")?)?;
    let min_health = integer(require_attr(hlth_e, "min_health_bps")?)?;
    if target_ltv == 0 || target_ltv >= BPS || min_health <= BPS {
        return invalid("finance requires 0 < target LTV < 100% and minimum health > 1");
    }
    Ok(Finance {
        collateral,
        debt,
        deploy,
        max_borrow: positive(
            units(require_attr(bor_e, "max_borrow")?, debt.asset)?,
            "maximum borrow",
        )?,
        target_ltv,
        min_health,
        min_advantage: positive(
            units(require_attr(adv_e, "min_advantage")?, base)?,
            "financing advantage",
        )?,
    })
}

fn trigger(expression: &Expression, base: Asset<'_>, depth: u8) -> Result<Trigger> {
    if depth >= 8 {
        return invalid("trigger nesting exceeds eight levels");
    }
    let (name, args) = call(expression)?;
    match (name, args.len()) {
        ("any" | "all", len) if len > 0 => {
            let mut children = Vec::with_capacity(len);
            for arg_idx in 0..len {
                let Some(arg) = args.get(arg_idx) else { break };
                children.push(trigger(arg, base, depth.saturating_add(1))?);
            }
            Ok(if name == "any" {
                Trigger::Any(children)
            } else {
                Trigger::All(children)
            })
        }
        ("proceeds_at_least", 1) => {
            let amount = args.get(0).ok_or_else(|| {
                Error::Definition(format!("unknown trigger or wrong argument count: {name}"))
            })?;
            Ok(Trigger::Proceeds(positive(
                units(amount, base)?,
                "trigger proceeds",
            )?))
        }
        ("elapsed_since_settlement", 1) => {
            let seconds = args.get(0).ok_or_else(|| {
                Error::Definition(format!("unknown trigger or wrong argument count: {name}"))
            })?;
            Ok(Trigger::Elapsed(positive(
                integer(seconds)?,
                "trigger interval",
            )?))
        }
        ("piggyback", 0) => Ok(Trigger::Piggyback),
        _ => err_fmt(format_args!(
            "unknown trigger or wrong argument count: {name}"
        )),
    }
}

fn units(expr: &Expression, expected: Asset<'_>) -> Result<u64> {
    let (name, args) = call(expr)?;
    let ("units", 2, Some(value), Some(unit)) = (name, args.len(), args.get(0), args.get(1)) else {
        return invalid("expected units(\"decimal\", asset.name)");
    };
    if reference(unit, "asset")? != expected.name {
        return err_fmt(format_args!("expected quantity in asset.{}", expected.name));
    }
    let value = string(value)?;
    let (mut whole, mut whole_len, mut whole_overflow) = (0u64, 0usize, false);
    let (mut frac, mut frac_len) = (0u64, 0usize);
    let (mut saw_dot, mut second_dot, mut has_bad_byte) = (false, false, false);

    for &byte in value.as_bytes() {
        if byte.is_ascii_digit() {
            let digit = u64::from(byte.wrapping_sub(b'0'));
            if saw_dot {
                frac_len = frac_len.saturating_add(1);
                if !second_dot {
                    frac = frac.saturating_mul(10).saturating_add(digit);
                }
            } else {
                whole_len = whole_len.saturating_add(1);
                if !whole_overflow {
                    match whole.checked_mul(10).and_then(|v| v.checked_add(digit)) {
                        Some(next) => whole = next,
                        None => whole_overflow = true,
                    }
                }
            }
        } else if byte == b'.' {
            if saw_dot {
                second_dot = true;
                frac_len = frac_len.saturating_add(1);
            } else {
                saw_dot = true;
            }
        } else {
            has_bad_byte = true;
            frac_len = frac_len.saturating_add(usize::from(saw_dot));
        }
    }

    if saw_dot && frac_len == 0 {
        return err_fmt(format_args!("invalid fixed-point amount {value}"));
    }
    let places = u32::try_from(frac_len).map_err(|_| Error::Overflow)?;
    if whole_len == 0 || has_bad_byte || places > expected.decimals {
        return err_fmt(format_args!(
            "invalid fixed-point amount {value} for {}",
            expected.name
        ));
    }
    if whole_overflow {
        return Err(Error::Overflow);
    }
    if second_dot {
        return err_fmt(format_args!("invalid amount {value}"));
    }
    let dec = usize::try_from(expected.decimals).map_err(|_| Error::Overflow)?;
    let shift =
        usize::try_from(expected.decimals.saturating_sub(places)).map_err(|_| Error::Overflow)?;
    let scale = POW10.get(dec).copied().ok_or(Error::Overflow)?;
    let frac_scale = POW10.get(shift).copied().ok_or(Error::Overflow)?;
    let scaled_frac = frac.checked_mul(frac_scale).ok_or(Error::Overflow)?;
    whole
        .checked_mul(scale)
        .and_then(|raw| raw.checked_add(scaled_frac))
        .ok_or(Error::Overflow)
}

#[inline]
fn require_attr<'a>(expr: Option<&'a Expression>, name: &str) -> Result<&'a Expression> {
    match expr {
        Some(value) => Ok(value),
        None => err_fmt(format_args!("missing attribute {name}")),
    }
}

#[inline]
fn reference<'a>(expression: &'a Expression, namespace: &str) -> Result<&'a str> {
    if let Expression::Traversal(path) = expression
        && let Expression::Variable(root) = &path.expr
        && root.as_str() == namespace
        && let [operator] = path.operators.as_slice()
        && let TraversalOperator::GetAttr(name) = operator.value()
    {
        return Ok(name.as_str());
    }
    err_fmt(format_args!("expected {namespace}.name reference"))
}

#[inline]
fn call(expr: &Expression) -> Result<(&str, &FuncArgs)> {
    match expr {
        Expression::FuncCall(call) if !call.name.is_namespaced() && !call.args.expand_final() => {
            Ok((call.name.name.as_str(), &call.args))
        }
        _ => invalid("expected a non-namespaced function call"),
    }
}

#[inline]
fn string(expression: &Expression) -> Result<&str> {
    match expression {
        Expression::String(value) => Ok(value.as_str()),
        _ => invalid("expected a literal string"),
    }
}

#[inline]
fn integer(expression: &Expression) -> Result<u64> {
    match expression {
        Expression::Number(value) => match value.as_u64() {
            Some(n) => Ok(n),
            None => invalid("expected a nonnegative integer"),
        },
        _ => invalid("expected a nonnegative integer"),
    }
}

#[inline]
fn positive(value: u64, label: &str) -> Result<u64> {
    if value == 0 {
        err_fmt(format_args!("{label} must be positive"))
    } else {
        Ok(value)
    }
}

#[cold]
#[inline(never)]
fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Definition(message.into()))
}

#[cold]
#[inline(never)]
fn err_fmt<T>(args: fmt::Arguments<'_>) -> Result<T> {
    Err(Error::Definition(args.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_err(hcl: &str) -> String {
        let body = match parse(hcl) {
            Ok(body) => body,
            Err(err) => return err.to_string(),
        };
        match compile(&body) {
            Ok(_) => String::from("<unexpected ok>"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn large_indexed_and_bitset_paths_compile_cleanly() -> Result<()> {
        let mut hcl = String::new();
        for a in 0..16 {
            hcl.push_str(&format!(
                "asset \"asset_long_name_{a:02}\" {{\n  chain_id = 8453\n  decimals = 6\n}}\n"
            ));
        }
        hcl.push_str(concat!(
            "strategy \"large_debt_and_alloc\" {\n",
            "  denomination = asset.asset_long_name_00\n",
            "  horizon_seconds = 2592000\n",
            "  cooldown_seconds = 3600\n",
            "  min_advantage = units(\"0.005\", asset.asset_long_name_00)\n",
            "  max_cost = units(\"0.04\", asset.asset_long_name_00)\n",
            "  trigger = all(proceeds_at_least(units(\"1.25\", asset.asset_long_name_00)), piggyback())\n",
        ));
        // 70 debt legs + 70 funded yield legs = 140 legs (> 128 heap debt_bits threshold).
        for i in 0..70 {
            let a = i % 16;
            hcl.push_str(&format!(
                concat!(
                    "  leg \"d_{i:03}\" {{\n    role = \"debt\"\n    asset = asset.asset_long_name_{a:02}\n  }}\n",
                    "  leg \"y_{i:03}\" {{\n    role = \"yield\"\n    asset = asset.asset_long_name_{a:02}\n    funded_by = leg.d_{i:03}\n  }}\n",
                ),
                i = i,
                a = a,
            ));
        }
        hcl.push_str(
            "  leg \"col_0\" {\n    role = \"collateral\"\n    asset = asset.asset_long_name_00\n  }\n",
        );
        for i in 0..70 {
            hcl.push_str(&format!(
                "  allocate \"al_long_name_{i:03}\" {{\n    from = leg.y_{i:03}\n    to = leg.col_0\n    weight_bps = 10000\n  }}\n"
            ));
        }
        hcl.push_str(concat!(
            "  finance \"fin\" {\n",
            "    collateral = leg.col_0\n",
            "    debt = leg.d_000\n",
            "    deploy = leg.y_000\n",
            "    target_ltv_bps = 5000\n",
            "    min_health_bps = 15000\n",
            "    max_borrow = units(\"100\", asset.asset_long_name_00)\n",
            "    min_advantage = units(\"0.1\", asset.asset_long_name_00)\n",
            "  }\n}\n",
        ));
        let body = parse(&hcl)?;
        let compiled = compile(&body)?;
        let strat = compiled
            .get("large_debt_and_alloc")
            .ok_or_else(|| Error::Definition("missing strategy".into()))?;
        assert_eq!(strat.assets.len(), 16);
        assert_eq!(strat.legs.len(), 141);
        assert_eq!(strat.allocations.len(), 70);
        assert!(strat.finance.is_some());
        Ok(())
    }

    #[test]
    fn preserves_error_precedence_and_units_edge_cases() {
        // Duplicate block label wins over invalid body of an earlier block.
        let dup_asset = r#"
asset "a" {
  chain_id = 0
  decimals = 6
}
asset "a" {
  chain_id = 1
  decimals = 6
}
"#;
        assert_eq!(compile_err(dup_asset), "duplicate asset.a");

        let dup_strat = r#"
asset "a" {
  chain_id = 1
  decimals = 6
}
strategy "s" {
  denomination = asset.missing
}
strategy "s" {
  denomination = asset.a
}
"#;
        assert_eq!(compile_err(dup_strat), "duplicate strategy.s");

        let dup_leg = r#"
asset "a" {
  chain_id = 1
  decimals = 6
}
strategy "s" {
  denomination = asset.a
  trigger = piggyback()
  cooldown_seconds = 0
  horizon_seconds = 1
  min_advantage = units("1", asset.a)
  max_cost = units("0", asset.a)
  leg "l1" {
    role = "bogus"
    asset = asset.a
  }
  leg "l1" {
    role = "yield"
    asset = asset.a
  }
  allocate "a1" {
    from = leg.l1
    to = leg.l1
    weight_bps = 10000
  }
}
"#;
        assert_eq!(compile_err(dup_leg), "strategy.s: duplicate leg.l1");

        let dup_alloc = r#"
asset "a" {
  chain_id = 1
  decimals = 6
}
strategy "s" {
  denomination = asset.a
  trigger = piggyback()
  cooldown_seconds = 0
  horizon_seconds = 1
  min_advantage = units("1", asset.a)
  max_cost = units("0", asset.a)
  leg "l1" {
    role = "yield"
    asset = asset.a
  }
  allocate "x" {
    from = leg.missing
    to = leg.l1
    weight_bps = 10000
  }
  allocate "x" {
    from = leg.l1
    to = leg.l1
    weight_bps = 10000
  }
}
"#;
        assert_eq!(compile_err(dup_alloc), "strategy.s: duplicate allocate.x");

        // Fixed-point units edge cases matching split_once + parse precedence.
        for (raw, expected) in [
            ("a.", "strategy.s: invalid fixed-point amount a."),
            (".", "strategy.s: invalid fixed-point amount ."),
            ("1.2.", "strategy.s: invalid amount 1.2."),
            ("1.2.3", "strategy.s: invalid amount 1.2.3"),
            (
                "1.2.3a",
                "strategy.s: invalid fixed-point amount 1.2.3a for a",
            ),
            (".5", "strategy.s: invalid fixed-point amount .5 for a"),
            (
                "1.1234567",
                "strategy.s: invalid fixed-point amount 1.1234567 for a",
            ),
            ("99999999999999999999999", "strategy.s: amount overflow"),
        ] {
            let hcl = format!(
                concat!(
                    "asset \"a\" {{\n  chain_id = 1\n  decimals = 6\n}}\n",
                    "strategy \"s\" {{\n",
                    "  denomination = asset.a\n",
                    "  trigger = piggyback()\n",
                    "  cooldown_seconds = 0\n",
                    "  horizon_seconds = 1\n",
                    "  min_advantage = units(\"{raw}\", asset.a)\n",
                    "  max_cost = units(\"0\", asset.a)\n",
                    "  leg \"l1\" {{\n    role = \"yield\"\n    asset = asset.a\n  }}\n",
                    "  allocate \"a1\" {{\n    from = leg.l1\n    to = leg.l1\n    weight_bps = 10000\n  }}\n",
                    "}}\n",
                ),
                raw = raw,
            );
            assert_eq!(compile_err(&hcl), expected, "units({raw})");
        }
    }
}
