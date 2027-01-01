//! Recover storage hints for tracked views on gateways lacking access-list support.
//! Use the pinned cache only, stopping at the first missing word of each view.
//! Never supply invented state or reuse view results for the real simulation.

use std::cell::RefCell;
use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, TxKind, U256};
use alloy_rpc_types_eth::TransactionRequest;

use super::{ErpcForkDb, SimAccountInfo, SimBytecode, SimError, SimStateRead, SimulationRequest};
use crate::{ChainSimulator, DEFAULT_VIEW_CALLER, Evm2ReplaySession};

// Bound speculative CPU and memory even for nonstandard getters.
const MAX_VIEWS: usize = 128;
const VIEW_GAS: u64 = 50_000;
const VIEW_MEMORY_BYTES: u64 = 256 * 1024;

struct CachedState<'a> {
    db: &'a ErpcForkDb,
    misses: RefCell<&'a mut BTreeSet<(Address, U256)>>,
}

const fn missing() -> SimError {
    SimError::MissingWitness { key: String::new() }
}

impl SimStateRead for CachedState<'_> {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.db
            .inner
            .cache
            .accounts
            .get_with(&address, |account| {
                account.as_ref().map(SimAccountInfo::without_code)
            })
            .ok_or_else(missing)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.db.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        let key = (address, slot);
        self.db.inner.cache.storage.get_copied(&key).ok_or_else(|| {
            self.misses.borrow_mut().insert(key);
            missing()
        })
    }

    fn block_hash(&self, _number: u64) -> Result<B256, SimError> {
        Err(missing())
    }
}

pub(super) fn collect(
    db: &ErpcForkDb,
    req: &SimulationRequest<'_>,
    mut probes: Vec<TransactionRequest>,
    slots: &mut BTreeSet<(Address, U256)>,
) {
    // The collector sets a sender and a gas limit on all transaction probes.
    probes.retain(|tx| tx.from.is_none() && tx.gas.is_none() && tx.value.is_none());
    if probes.len() < 2 {
        return;
    }
    let Ok(chain) = ChainSimulator::for_header(
        req.header,
        req.block_mode,
        req.beneficiary,
        req.base_l1_fee_config.share(),
    ) else {
        return;
    };
    let chain = chain
        .with_prevrandao(req.prevrandao)
        .with_memory_limit_bytes(VIEW_MEMORY_BYTES);
    let cache = CachedState {
        db,
        misses: RefCell::new(slots),
    };
    let mut session = Evm2ReplaySession::new(chain, &cache);
    for probe in probes.into_iter().take(MAX_VIEWS) {
        if let (Some(TxKind::Call(to)), Some(input)) = (probe.to, probe.input.input) {
            let _ = session.static_view_call_with_caller(DEFAULT_VIEW_CALLER, to, input, VIEW_GAS);
        }
    }
}
