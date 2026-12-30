//! Opaque `UniFFI` handle wrapping `hpm_app_core::AppCore` under `parking_lot::Mutex`.

use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hpm_app_core::{
    AppCommand, AppCore, ContrastMode, CvdMode, DirtySlices, DynamicTypeSize, Locale, MotionMode,
    PauseCapabilityKey, PolicyPauseVerifier, SliceRevisions, TestHarnessConfig, ThemeMode,
    ViewModelSnapshot, WATCH_SNAPSHOT_MAX_BYTES,
};
use parking_lot::Mutex;
use serde::Deserialize;

use crate::error::{HpmFfiError, usize_to_u64};
use crate::types::{FfiDispatchResult, FfiRevisionEvent, RevisionListener};

const SLICE_COUNT: usize = 10;
const MAX_CACHED_HCL_SOURCE_BYTES: usize = 256 * 1024;
const MAX_CACHED_HCL_JSON_BYTES: usize = 2 * 1024 * 1024;

const SLICE_SPECS: [(u16, &str); SLICE_COUNT] = [
    (DirtySlices::REVIEW, "review"),
    (DirtySlices::RAIL_MAP, "rail_map"),
    (DirtySlices::STRATA, "strata"),
    (DirtySlices::FLEET, "fleet"),
    (DirtySlices::HISTORY, "history"),
    (DirtySlices::SCORE, "score"),
    (DirtySlices::SENTINEL, "sentinel"),
    (DirtySlices::SAGA, "saga"),
    (DirtySlices::SIGNING_HANDOFF, "signing_handoff"),
    (DirtySlices::SHELL, "shell"),
];

#[derive(Default)]
struct SubscriberRegistry {
    next_id: u64,
    listeners: Vec<(u64, Arc<dyn RevisionListener>)>,
}

struct HclAdHocCacheEntry {
    file_path: String,
    document_version: u64,
    source: String,
    json: String,
}

const LIVE_ROWS_SUFFIX: &str = r#"],"sagas":[]}"#;

// Only the compact layout emitted by Android. Decode the complete header through
// AppCommand on both misses and hits. Supplying both arrays here also rejects
// duplicate fields and ensures the delimiter is at the top object level.
fn split_live_snapshot(command: &str) -> Option<(Box<hpm_app_core::LiveSnapshotPayload>, &str)> {
    if command.len() < 16 * 1024 || !command.starts_with(r#"{"cmd":"hydrate_live_snapshot","#) {
        return None;
    }
    let (prefix, rows) = command.split_once(r#","fleet_rows":"#)?;
    if prefix.len() > 1024 || !rows.starts_with("[{") || !rows.ends_with(LIVE_ROWS_SUFFIX) {
        return None;
    }
    let small = format!(r#"{prefix},"fleet_rows":[],"sagas":[]}}"#);
    let AppCommand::HydrateLiveSnapshot(header) = serde_json::from_str(&small).ok()? else {
        return None;
    };
    Some((header, rows))
}

#[derive(Default)]
struct CoreJsonCache {
    // At most one bounded, fully validated Android row list per handle.
    live_rows: Option<String>,
    sign_gate: Option<(u64, String)>,
    export_auth: Option<(u64, String)>,
    slices: [Option<(u64, String)>; SLICE_COUNT],
    hcl_ad_hoc: Option<HclAdHocCacheEntry>,
}

impl CoreJsonCache {
    fn clear_all(&mut self) {
        self.live_rows = None;
        self.sign_gate = None;
        self.export_auth = None;
        self.slices.fill(None);
        self.hcl_ad_hoc = None;
    }

    fn invalidate_after_dispatch(&mut self, dirty: DirtySlices, new_revs: &SliceRevisions) {
        self.sign_gate = None;
        self.export_auth = None;
        for (idx, &(bit, _)) in SLICE_SPECS.iter().enumerate() {
            let new_rev = slice_rev_by_index(new_revs, idx);
            if let Some(slot) = self.slices.get_mut(idx) {
                let stale = dirty.contains(bit)
                    || slot
                        .as_ref()
                        .is_some_and(|(cached_rev, _)| *cached_rev != new_rev);
                if stale {
                    *slot = None;
                }
            }
        }
        if dirty.contains(DirtySlices::FLEET) {
            self.live_rows = None;
        }
        if dirty.contains(DirtySlices::SCORE) {
            self.hcl_ad_hoc = None;
        }
    }
}

struct CoreState {
    core: AppCore,
    cache: CoreJsonCache,
}

/// Partial JSON overlay for ergonomic fixture initialization while preserving fail-closed parsing.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FixtureConfigOverlay {
    frozen_clock_ms: Option<u64>,
    motion: Option<MotionMode>,
    motion_phase_bps: Option<u16>,
    theme: Option<ThemeMode>,
    cvd: Option<CvdMode>,
    contrast: Option<ContrastMode>,
    dynamic_type: Option<DynamicTypeSize>,
    locale: Option<Locale>,
    fixture_mode: Option<bool>,
}

fn parse_fixture_config(config_json: &str) -> Result<TestHarnessConfig, HpmFfiError> {
    let trimmed = config_json.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(TestHarnessConfig::fixture_default());
    }
    if let Ok(full) = serde_json::from_str::<TestHarnessConfig>(trimmed) {
        return Ok(full);
    }
    let overlay: FixtureConfigOverlay =
        serde_json::from_str(trimmed).map_err(|err| HpmFfiError::InvalidConfig {
            detail: err.to_string(),
        })?;
    let mut cfg = TestHarnessConfig::fixture_default();
    if let Some(ms) = overlay.frozen_clock_ms {
        cfg.frozen_clock_ms = Some(ms);
    }
    if let Some(motion) = overlay.motion {
        cfg.motion = motion;
    }
    if let Some(bps) = overlay.motion_phase_bps {
        cfg.motion_phase_bps = Some(bps);
    }
    if let Some(theme) = overlay.theme {
        cfg.theme = Some(theme);
    }
    if let Some(cvd) = overlay.cvd {
        cfg.cvd = Some(cvd);
    }
    if let Some(contrast) = overlay.contrast {
        cfg.contrast = Some(contrast);
    }
    if let Some(dynamic_type) = overlay.dynamic_type {
        cfg.dynamic_type = Some(dynamic_type);
    }
    if let Some(locale) = overlay.locale {
        cfg.locale = Some(locale);
    }
    if let Some(fixture_mode) = overlay.fixture_mode {
        cfg.fixture_mode = fixture_mode;
    }
    Ok(cfg)
}

fn slice_index_by_name(name: &str) -> Option<usize> {
    match name {
        "review" => Some(0),
        "rail_map" => Some(1),
        "strata" => Some(2),
        "fleet" => Some(3),
        "history" => Some(4),
        "score" => Some(5),
        "sentinel" => Some(6),
        "saga" => Some(7),
        "signing_handoff" => Some(8),
        "shell" => Some(9),
        _ => None,
    }
}

const fn slice_rev_by_index(revs: &SliceRevisions, idx: usize) -> u64 {
    match idx {
        0 => revs.review_rev,
        1 => revs.rail_map_rev,
        2 => revs.strata_rev,
        3 => revs.fleet_rev,
        4 => revs.history_rev,
        5 => revs.score_rev,
        6 => revs.sentinel_rev,
        7 => revs.saga_rev,
        8 => revs.handoff_rev,
        9 => revs.shell_rev,
        _ => 0,
    }
}

fn serialize_slice_by_index(snap: &ViewModelSnapshot, idx: usize) -> Result<String, HpmFfiError> {
    let res = match idx {
        0 => serde_json::to_string(&snap.review),
        1 => serde_json::to_string(&snap.rail_map),
        2 => serde_json::to_string(&snap.strata),
        3 => serde_json::to_string(&snap.fleet),
        4 => serde_json::to_string(&snap.history),
        5 => serde_json::to_string(&snap.score),
        6 => serde_json::to_string(&snap.sentinel),
        7 => serde_json::to_string(&snap.saga),
        8 => serde_json::to_string(&snap.signing_handoff),
        9 => serde_json::to_string(&snap.shell),
        _ => {
            return Err(HpmFfiError::UnknownSlice {
                slice_name: format!("slice#{idx}"),
            });
        }
    };
    res.map_err(|err| HpmFfiError::from_serde(&err))
}

fn ensure_slice_cached<'a>(
    snap: &ViewModelSnapshot,
    idx: usize,
    cache: &'a mut CoreJsonCache,
) -> Result<&'a str, HpmFfiError> {
    let rev = slice_rev_by_index(&snap.slice_revs, idx);
    let slot = cache
        .slices
        .get_mut(idx)
        .ok_or_else(|| HpmFfiError::UnknownSlice {
            slice_name: format!("slice#{idx}"),
        })?;
    let is_hit = slot
        .as_ref()
        .is_some_and(|(cached_rev, _)| *cached_rev == rev);
    if !is_hit {
        let json = serialize_slice_by_index(snap, idx)?;
        *slot = Some((rev, json));
    }
    Ok(slot.as_ref().map_or("", |(_, json)| json.as_str()))
}

fn write_slice_revisions_json(out: &mut String, revs: &SliceRevisions) {
    let SliceRevisions {
        review_rev,
        rail_map_rev,
        strata_rev,
        fleet_rev,
        history_rev,
        score_rev,
        sentinel_rev,
        saga_rev,
        handoff_rev,
        shell_rev,
    } = *revs;
    let _ = write!(
        out,
        "{{\"review_rev\":{review_rev},\"rail_map_rev\":{rail_map_rev},\"strata_rev\":{strata_rev},\"fleet_rev\":{fleet_rev},\"history_rev\":{history_rev},\"score_rev\":{score_rev},\"sentinel_rev\":{sentinel_rev},\"saga_rev\":{saga_rev},\"handoff_rev\":{handoff_rev},\"shell_rev\":{shell_rev}}}",
    );
}

fn serialize_snapshot_cached(
    snap: &ViewModelSnapshot,
    cache: &mut CoreJsonCache,
) -> Result<String, HpmFfiError> {
    // Compile-time exhaustive field check: fails to compile if ViewModelSnapshot changes shape.
    let ViewModelSnapshot {
        revision,
        slice_revs,
        review: _,
        rail_map: _,
        strata: _,
        fleet: _,
        history: _,
        score: _,
        sentinel: _,
        saga: _,
        signing_handoff: _,
        shell: _,
    } = snap;

    let mut total_slice_bytes = 0usize;
    for (idx, &(_, name)) in SLICE_SPECS.iter().enumerate() {
        let slice_json = ensure_slice_cached(snap, idx, cache)?;
        total_slice_bytes = total_slice_bytes
            .saturating_add(name.len())
            .saturating_add(slice_json.len())
            .saturating_add(4);
    }

    let mut out = String::with_capacity(total_slice_bytes.saturating_add(320));
    let _ = write!(out, "{{\"revision\":{revision},\"slice_revs\":");
    write_slice_revisions_json(&mut out, slice_revs);
    for (idx, &(_, name)) in SLICE_SPECS.iter().enumerate() {
        out.push_str(",\"");
        out.push_str(name);
        out.push_str("\":");
        if let Some(Some((_, slice_json))) = cache.slices.get(idx) {
            out.push_str(slice_json.as_str());
        }
    }
    out.push('}');
    Ok(out)
}

fn format_dirty_slices_json(dirty: DirtySlices) -> String {
    if dirty.is_empty() {
        return String::from("[]");
    }
    let mut out = String::with_capacity(128);
    out.push('[');
    let mut first = true;
    for &(bit, name) in &SLICE_SPECS {
        if dirty.contains(bit) {
            if !first {
                out.push(',');
            }
            first = false;
            out.push('"');
            out.push_str(name);
            out.push('"');
        }
    }
    out.push(']');
    out
}

fn serialize_dirty_slices_payload_cached(
    snap: &ViewModelSnapshot,
    dirty: DirtySlices,
    cache: &mut CoreJsonCache,
) -> Result<String, HpmFfiError> {
    let mut total_slice_bytes = 0usize;
    for (idx, &(bit, name)) in SLICE_SPECS.iter().enumerate() {
        if dirty.contains(bit) {
            let slice_json = ensure_slice_cached(snap, idx, cache)?;
            total_slice_bytes = total_slice_bytes
                .saturating_add(name.len())
                .saturating_add(slice_json.len())
                .saturating_add(4);
        }
    }

    let mut out = String::with_capacity(total_slice_bytes.saturating_add(320));
    let _ = write!(out, "{{\"revision\":{},\"slice_revs\":", snap.revision);
    write_slice_revisions_json(&mut out, &snap.slice_revs);
    out.push_str(",\"slices\":{");

    let mut first = true;
    for (idx, &(bit, name)) in SLICE_SPECS.iter().enumerate() {
        if !dirty.contains(bit) {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        out.push_str(name);
        out.push_str("\":");
        if let Some(Some((_, slice_json))) = cache.slices.get(idx) {
            out.push_str(slice_json.as_str());
        }
    }
    out.push_str("}}");
    Ok(out)
}

fn diff_slice_revisions_mask(prev: &SliceRevisions, curr: &SliceRevisions) -> DirtySlices {
    let pairs: [(u64, u64, u16); SLICE_COUNT] = [
        (prev.review_rev, curr.review_rev, DirtySlices::REVIEW),
        (prev.rail_map_rev, curr.rail_map_rev, DirtySlices::RAIL_MAP),
        (prev.strata_rev, curr.strata_rev, DirtySlices::STRATA),
        (prev.fleet_rev, curr.fleet_rev, DirtySlices::FLEET),
        (prev.history_rev, curr.history_rev, DirtySlices::HISTORY),
        (prev.score_rev, curr.score_rev, DirtySlices::SCORE),
        (prev.sentinel_rev, curr.sentinel_rev, DirtySlices::SENTINEL),
        (prev.saga_rev, curr.saga_rev, DirtySlices::SAGA),
        (
            prev.handoff_rev,
            curr.handoff_rev,
            DirtySlices::SIGNING_HANDOFF,
        ),
        (prev.shell_rev, curr.shell_rev, DirtySlices::SHELL),
    ];
    let mut dirty = DirtySlices::empty();
    for (old_rev, new_rev, bit) in pairs {
        if new_rev < old_rev {
            return DirtySlices {
                mask: DirtySlices::ALL,
            };
        }
        if new_rev != old_rev {
            dirty.mark(bit);
        }
    }
    dirty
}

/// Thread-safe opaque `UniFFI` handle owning a single sans-IO `hpm_app_core::AppCore` instance.
///
/// Uses `parking_lot::Mutex` exclusively (never poisonable `std::sync::Mutex`) and releases all
/// locks prior to notifying registered [`RevisionListener`] observers.
#[derive(uniffi::Object)]
pub struct HpmCoreHandle {
    state: Mutex<CoreState>,
    subscribers: Mutex<SubscriberRegistry>,
    has_subscribers: AtomicBool,
}

impl fmt::Debug for HpmCoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let revision = self.state.lock().core.revision();
        let subscriber_count = if self.has_subscribers.load(Ordering::Relaxed) {
            self.subscribers.lock().listeners.len()
        } else {
            0
        };
        f.debug_struct("HpmCoreHandle")
            .field("revision", &revision)
            .field("subscriber_count", &subscriber_count)
            .finish()
    }
}

impl HpmCoreHandle {
    fn from_core(core: AppCore) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CoreState {
                core,
                cache: CoreJsonCache::default(),
            }),
            subscribers: Mutex::new(SubscriberRegistry {
                next_id: 1,
                listeners: Vec::new(),
            }),
            has_subscribers: AtomicBool::new(false),
        })
    }

    fn notify_subscribers(&self, event: &FfiRevisionEvent) {
        let targets: Vec<Arc<dyn RevisionListener>> = {
            let guard = self.subscribers.lock();
            if guard.listeners.is_empty() {
                return;
            }
            guard
                .listeners
                .iter()
                .map(|(_, listener)| Arc::clone(listener))
                .collect()
        };
        for listener in targets {
            listener.on_revision(event.clone());
        }
    }
}

#[uniffi::export]
impl HpmCoreHandle {
    /// Constructs a new core instance reading the 9 canonical `HPM_TEST_*` environment variables.
    ///
    /// # Errors
    ///
    /// Infallible in the current sans-IO core; returns `Result` to preserve the stable FFI contract.
    #[uniffi::constructor]
    pub fn new_from_env() -> Result<Arc<Self>, HpmFfiError> {
        Ok(Self::from_core(AppCore::from_env()))
    }

    /// Constructs a production [`HpmCoreHandle`] bound to a live self-hosted `hpm-api` backend
    /// (`OperatingMode::Live`, `fixture_mode = false`, zero synthetic demo state).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::InvalidConfig`] if `config_json` is malformed or `api_base_url` is empty.
    #[uniffi::constructor]
    pub fn new_live(config_json: String, api_base_url: String) -> Result<Arc<Self>, HpmFfiError> {
        let trimmed_url = api_base_url.trim();
        if trimmed_url.is_empty() {
            return Err(HpmFfiError::InvalidConfig {
                detail: String::from("api_base_url must not be empty"),
            });
        }
        let mut cfg = if config_json.trim().is_empty() || config_json.trim() == "{}" {
            TestHarnessConfig::default()
        } else {
            parse_fixture_config(&config_json)?
        };
        cfg.fixture_mode = false;
        Ok(Self::from_core(AppCore::with_live_backend(
            cfg,
            String::from(trimmed_url),
        )))
    }

    /// Constructs a deterministic Glacier Ledger demo/fixture core instance (`OperatingMode::DemoLocked`).
    ///
    /// Accepts `""`, `"{}"`, a partial `TestHarnessConfig` JSON object (merged onto
    /// `TestHarnessConfig::fixture_default()`), or a full serialized `TestHarnessConfig`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::InvalidConfig`] if `config_json` is malformed or contains unknown fields.
    #[uniffi::constructor]
    pub fn new_fixture_demo(config_json: String) -> Result<Arc<Self>, HpmFfiError> {
        let cfg = parse_fixture_config(&config_json)?;
        Ok(Self::from_core(AppCore::with_fixture_demo(cfg)))
    }

    /// Installs the 32-byte non-EVM HMAC session key used to authenticate Watch pause capabilities.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::InvalidArgument`] if `key_bytes.len() != 32`.
    pub fn configure_pause_verifier_key(&self, key_bytes: Vec<u8>) -> Result<(), HpmFfiError> {
        let key_arr: [u8; 32] =
            key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| HpmFfiError::InvalidArgument {
                    detail: format!(
                        "pause verifier key must be 32 bytes, got {}",
                        key_bytes.len()
                    ),
                })?;
        let verifier = PolicyPauseVerifier::new(PauseCapabilityKey::from_bytes(key_arr));
        let mut guard = self.state.lock();
        guard.core.configure_pause_verifier(verifier);
        guard.cache.clear_all();
        Ok(())
    }

    /// Parses and dispatches a tagged `AppCommand` JSON payload (`{"cmd":"...", ...}`).
    ///
    /// Notifies registered [`RevisionListener`] observers after dropping all internal locks whenever
    /// the global revision advances or any coarse slice is marked dirty.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::InvalidCommand`] if `command_json` fails `AppCommand` deserialization,
    /// or [`HpmFfiError::Serialization`] if encoding emitted effects or dirty slices fails.
    pub fn dispatch_json(&self, command_json: String) -> Result<FfiDispatchResult, HpmFfiError> {
        let parts = (command_json.capacity() <= 4 * 1024 * 1024)
            .then(|| split_live_snapshot(&command_json))
            .flatten();
        let row_offset = parts
            .as_ref()
            .map(|(_, rows)| command_json.len().saturating_sub(rows.len()));
        let reused = parts.and_then(|(header, rows)| {
            let mut guard = self.state.lock();
            let state = &mut *guard;
            if state.cache.live_rows.as_deref() != Some(rows) {
                return None;
            }
            let prev = state.core.revision();
            let out = state.core.dispatch_unchanged_live_fleet(header)?;
            state
                .cache
                .invalidate_after_dispatch(out.dirty, &state.core.snapshot().slice_revs);
            Some((prev, out))
        });

        let (prev_revision, output) = if let Some(hit) = reused {
            hit
        } else {
            let cmd: AppCommand =
                serde_json::from_str(&command_json).map_err(|err| HpmFfiError::InvalidCommand {
                    detail: err.to_string(),
                })?;
            // A valid command can have ignored fields between fleet_rows and sagas.
            // Never keep those bytes. Check only on a miss, outside the lock. A
            // literal "]," inside a label conservatively skips caching as well.
            let row_offset = row_offset.filter(|&offset| {
                command_json
                    .get(offset..)
                    .and_then(|tail| tail.strip_suffix(LIVE_ROWS_SUFFIX))
                    .is_some_and(|rows| {
                        !rows
                            .split(']')
                            .skip(1)
                            .any(|s| s.trim_start().starts_with(','))
                    })
            });
            let clear_rows = matches!(
                cmd,
                AppCommand::ConnectLiveBackend { .. }
                    | AppCommand::DisconnectBackend { .. }
                    | AppCommand::SetWatchOnlyAddress { .. }
            );
            let mut guard = self.state.lock();
            let state = &mut *guard;
            let prev = state.core.revision();
            let out = state.core.dispatch(cmd);
            if out.revision != prev || !out.dirty.is_empty() {
                state
                    .cache
                    .invalidate_after_dispatch(out.dirty, &state.core.snapshot().slice_revs);
            }
            if clear_rows {
                state.cache.live_rows = None;
            } else if let Some(offset) = row_offset
                && out.dirty.contains(DirtySlices::SHELL)
            {
                // Only keep an accepted hydration. Demo mode ignores this command.
                let mut rows = command_json;
                rows.replace_range(..offset, "");
                rows.shrink_to_fit();
                state.cache.live_rows = Some(rows);
            }
            (prev, out)
        };

        let dirty_slices_json = format_dirty_slices_json(output.dirty);
        let effects_json = if output.effects.is_empty() {
            String::from("[]")
        } else {
            serde_json::to_string(&output.effects).map_err(|err| HpmFfiError::from_serde(&err))?
        };

        let result = FfiDispatchResult {
            revision: output.revision,
            dirty_mask: output.dirty.mask,
            dirty_slices_json,
            effects_json,
        };

        if (output.revision != prev_revision || !output.dirty.is_empty())
            && self.has_subscribers.load(Ordering::Acquire)
        {
            let event = FfiRevisionEvent {
                revision: result.revision,
                dirty_mask: result.dirty_mask,
                dirty_slices_json: String::from(result.dirty_slices_json.as_str()),
            };
            self.notify_subscribers(&event);
        }

        Ok(result)
    }

    /// Returns the current monotonic global `ViewModelSnapshot.revision` for lightweight polling.
    pub fn current_revision(&self) -> u64 {
        self.state.lock().core.revision()
    }

    /// Returns the full `ViewModelSnapshot` serialized as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn snapshot_json(&self) -> Result<String, HpmFfiError> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        serialize_snapshot_cached(state.core.snapshot(), &mut state.cache)
    }

    /// Pull-by-revision read returning `Some(snapshot_json)` only if `revision > since_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn snapshot_if_changed_json(
        &self,
        since_revision: u64,
    ) -> Result<Option<String>, HpmFfiError> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let snap = state.core.snapshot();
        if snap.revision <= since_revision {
            return Ok(None);
        }
        serialize_snapshot_cached(snap, &mut state.cache).map(Some)
    }

    /// Returns the 10-slice `SliceRevisions` counter map serialized as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn slice_revisions_json(&self) -> Result<String, HpmFfiError> {
        let guard = self.state.lock();
        let mut out = String::with_capacity(240);
        write_slice_revisions_json(&mut out, &guard.core.snapshot().slice_revs);
        Ok(out)
    }

    /// Serializes a single canonical `snake_case` coarse slice as compact JSON.
    ///
    /// Valid names: `review`, `rail_map`, `strata`, `fleet`, `history`, `score`, `sentinel`,
    /// `saga`, `signing_handoff`, `shell`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::UnknownSlice`] for any unrecognized name, or
    /// [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn slice_json(&self, slice_name: String) -> Result<String, HpmFfiError> {
        let Some(idx) = slice_index_by_name(&slice_name) else {
            return Err(HpmFfiError::UnknownSlice { slice_name });
        };
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let cached = ensure_slice_cached(state.core.snapshot(), idx, &mut state.cache)?;
        Ok(String::from(cached))
    }

    /// Atomically serializes `revision`, `slice_revs`, and ONLY the coarse slices selected by
    /// `dirty_mask` in a single lock acquisition and single FFI round-trip, avoiding full-snapshot
    /// serialization of unchanged slices (such as large `fleet` tables) on high-frequency ticks.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn dirty_slices_payload_json(&self, dirty_mask: u16) -> Result<String, HpmFfiError> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let dirty = DirtySlices {
            mask: dirty_mask & DirtySlices::ALL,
        };
        serialize_dirty_slices_payload_cached(state.core.snapshot(), dirty, &mut state.cache)
    }

    /// Pull-by-revision incremental sync returning `None` when `revision == since_revision`, or
    /// `Some(json)` containing `revision`, `slice_revs`, and ONLY slices whose per-slice revision
    /// advanced since `since_slice_revs_json` (falling back to all 10 slices on revision reset).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::InvalidArgument`] if `since_slice_revs_json` fails `SliceRevisions`
    /// deserialization, or [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn dirty_slices_if_changed_json(
        &self,
        since_revision: u64,
        since_slice_revs_json: String,
    ) -> Result<Option<String>, HpmFfiError> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let snap = state.core.snapshot();
        if snap.revision == since_revision {
            return Ok(None);
        }
        if snap.revision < since_revision {
            return serialize_dirty_slices_payload_cached(
                snap,
                DirtySlices {
                    mask: DirtySlices::ALL,
                },
                &mut state.cache,
            )
            .map(Some);
        }
        let known: SliceRevisions =
            serde_json::from_str(&since_slice_revs_json).map_err(|err| {
                HpmFfiError::InvalidArgument {
                    detail: format!("invalid since_slice_revs_json: {err}"),
                }
            })?;
        let dirty = diff_slice_revisions_mask(&known, &snap.slice_revs);
        serialize_dirty_slices_payload_cached(snap, dirty, &mut state.cache).map(Some)
    }

    /// Serializes the single authoritative fail-closed `SignGateState` as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn sign_gate_json(&self) -> Result<String, HpmFfiError> {
        let mut guard = self.state.lock();
        let rev = guard.core.revision();
        if let Some((cached_rev, ref cached)) = guard.cache.sign_gate
            && cached_rev == rev
        {
            return Ok(String::from(cached.as_str()));
        }
        let json = serde_json::to_string(guard.core.sign_gate())
            .map_err(|err| HpmFfiError::from_serde(&err))?;
        let out = String::from(json.as_str());
        guard.cache.sign_gate = Some((rev, json));
        Ok(out)
    }

    /// Serializes the single authoritative `ExportAuthorization` predicate as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn export_authorization_json(&self) -> Result<String, HpmFfiError> {
        let mut guard = self.state.lock();
        let rev = guard.core.revision();
        if let Some((cached_rev, ref cached)) = guard.cache.export_auth
            && cached_rev == rev
        {
            return Ok(String::from(cached.as_str()));
        }
        let json = serde_json::to_string(&guard.core.snapshot().review.export_authorization)
            .map_err(|err| HpmFfiError::from_serde(&err))?;
        let out = String::from(json.as_str());
        guard.cache.export_auth = Some((rev, json));
        Ok(out)
    }

    /// Runs synchronous `< 5 ms` offline HCL language analysis using the core's BLAKE3 cache
    /// without mutating `ScoreSlice`, returning serialized `HclAnalysis` JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn analyze_hcl_json(&self, source: String) -> Result<String, HpmFfiError> {
        let mut guard = self.state.lock();
        let doc_version = guard.core.snapshot().score.document_version;
        let file_path = guard.core.snapshot().score.file_path.as_str();
        if let Some(ref entry) = guard.cache.hcl_ad_hoc
            && entry.document_version == doc_version
            && entry.file_path == file_path
            && entry.source == source
        {
            return Ok(String::from(entry.json.as_str()));
        }
        let file_path_owned = String::from(file_path);
        let analysis = guard.core.analyze_hcl_ad_hoc(&source);
        let json = serde_json::to_string(&analysis).map_err(|err| HpmFfiError::from_serde(&err))?;
        if source.len() <= MAX_CACHED_HCL_SOURCE_BYTES && json.len() <= MAX_CACHED_HCL_JSON_BYTES {
            let out = String::from(json.as_str());
            guard.cache.hcl_ad_hoc = Some(HclAdHocCacheEntry {
                file_path: file_path_owned,
                document_version: doc_version,
                source,
                json,
            });
            return Ok(out);
        }
        Ok(json)
    }

    /// Projects and exports bounded `WatchSnapshotV1` bytes (`<= 16,384` bytes, `NAT-007`).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::WatchSnapshotTooLarge`] if the encoded snapshot exceeds `16,384` bytes,
    /// or [`HpmFfiError::WatchError`] on codec failure.
    pub fn export_watch_snapshot_v1(&self) -> Result<Vec<u8>, HpmFfiError> {
        let bytes = self.state.lock().core.export_watch_snapshot_v1()?;
        if bytes.len() > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(HpmFfiError::WatchSnapshotTooLarge {
                actual_bytes: usize_to_u64(bytes.len()),
                max_bytes: usize_to_u64(WATCH_SNAPSHOT_MAX_BYTES),
            });
        }
        Ok(bytes)
    }

    /// Registers a [`RevisionListener`] wakeup observer and returns its unique subscription ID.
    pub fn subscribe_revisions(&self, listener: Box<dyn RevisionListener>) -> u64 {
        let mut guard = self.subscribers.lock();
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        guard.listeners.push((id, Arc::from(listener)));
        self.has_subscribers.store(true, Ordering::Release);
        id
    }

    /// Removes a previously registered [`RevisionListener`]; returns `true` if removed.
    pub fn unsubscribe_revisions(&self, subscription_id: u64) -> bool {
        let mut guard = self.subscribers.lock();
        let before = guard.listeners.len();
        guard.listeners.retain(|(id, _)| *id != subscription_id);
        self.has_subscribers
            .store(!guard.listeners.is_empty(), Ordering::Release);
        guard.listeners.len() < before
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use hpm_app_core::{
        DirtySlices, FleetSlice, HistorySlice, RailMapSlice, ReviewSlice, SagaSlice, ScoreSlice,
        SentinelSlice, ShellSlice, SigningHandoffSlice, SliceRevisions, StrataSlice,
        ViewModelSnapshot,
    };
    use serde::Serialize;

    use super::{HpmCoreHandle, SLICE_SPECS, format_dirty_slices_json};
    use crate::types::{FfiRevisionEvent, RevisionListener};

    #[derive(Serialize)]
    struct RefDirtyMap<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        review: Option<&'a ReviewSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        rail_map: Option<&'a RailMapSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strata: Option<&'a StrataSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fleet: Option<&'a FleetSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        history: Option<&'a HistorySlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        score: Option<&'a ScoreSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sentinel: Option<&'a SentinelSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        saga: Option<&'a SagaSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signing_handoff: Option<&'a SigningHandoffSlice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shell: Option<&'a ShellSlice>,
    }

    #[derive(Serialize)]
    struct RefDirtyPayload<'a> {
        revision: u64,
        slice_revs: &'a SliceRevisions,
        slices: RefDirtyMap<'a>,
    }

    fn reference_dirty_payload(
        snap: &ViewModelSnapshot,
        dirty: DirtySlices,
    ) -> Result<String, String> {
        let payload = RefDirtyPayload {
            revision: snap.revision,
            slice_revs: &snap.slice_revs,
            slices: RefDirtyMap {
                review: dirty.contains(DirtySlices::REVIEW).then_some(&snap.review),
                rail_map: dirty
                    .contains(DirtySlices::RAIL_MAP)
                    .then_some(&snap.rail_map),
                strata: dirty.contains(DirtySlices::STRATA).then_some(&snap.strata),
                fleet: dirty.contains(DirtySlices::FLEET).then_some(&snap.fleet),
                history: dirty
                    .contains(DirtySlices::HISTORY)
                    .then_some(&snap.history),
                score: dirty.contains(DirtySlices::SCORE).then_some(&snap.score),
                sentinel: dirty
                    .contains(DirtySlices::SENTINEL)
                    .then_some(&snap.sentinel),
                saga: dirty.contains(DirtySlices::SAGA).then_some(&snap.saga),
                signing_handoff: dirty
                    .contains(DirtySlices::SIGNING_HANDOFF)
                    .then_some(&snap.signing_handoff),
                shell: dirty.contains(DirtySlices::SHELL).then_some(&snap.shell),
            },
        };
        serde_json::to_string(&payload).map_err(|e| format!("ref encode: {e}"))
    }

    fn verify_slice_views(h: &HpmCoreHandle, label: &str) -> Result<(), String> {
        for &(_, name) in &SLICE_SPECS {
            let s1 = h
                .slice_json(String::from(name))
                .map_err(|e| format!("{label} slice1 {name}: {e}"))?;
            let s2 = h
                .slice_json(String::from(name))
                .map_err(|e| format!("{label} slice2 {name}: {e}"))?;
            let ref_s = {
                let guard = h.state.lock();
                guard
                    .core
                    .slice_json(name)
                    .ok_or_else(|| format!("missing slice {name}"))?
                    .map_err(|e| format!("ref slice {name}: {e}"))?
            };
            if s1 != ref_s || s2 != ref_s {
                return Err(format!("{label}: slice_json({name}) mismatch"));
            }
        }
        let (ref_all_dirty, ref_empty_dirty) = {
            let guard = h.state.lock();
            let snap = guard.core.snapshot();
            (
                reference_dirty_payload(
                    snap,
                    DirtySlices {
                        mask: DirtySlices::ALL,
                    },
                )?,
                reference_dirty_payload(snap, DirtySlices::empty())?,
            )
        };
        let all_dirty = h
            .dirty_slices_payload_json(DirtySlices::ALL)
            .map_err(|e| format!("{label} all_dirty: {e}"))?;
        let empty_dirty = h
            .dirty_slices_payload_json(0)
            .map_err(|e| format!("{label} empty_dirty: {e}"))?;
        if all_dirty != ref_all_dirty {
            return Err(format!("{label}: dirty_slices_payload_json(ALL) mismatch"));
        }
        if empty_dirty != ref_empty_dirty {
            return Err(format!("{label}: dirty_slices_payload_json(0) mismatch"));
        }
        Ok(())
    }

    fn verify_all_views(h: &HpmCoreHandle, label: &str) -> Result<(), String> {
        let snap_cold = h
            .snapshot_json()
            .map_err(|e| format!("{label} snap1: {e}"))?;
        let snap_warm = h
            .snapshot_json()
            .map_err(|e| format!("{label} snap2: {e}"))?;
        let rev = h.current_revision();
        let snap_if = h
            .snapshot_if_changed_json(rev.saturating_sub(1))
            .map_err(|e| format!("{label} snap_if: {e}"))?;
        if h.snapshot_if_changed_json(rev)
            .map_err(|e| format!("{label} snap_same: {e}"))?
            .is_some()
        {
            return Err(format!(
                "{label}: snapshot_if_changed_json(rev) must be None"
            ));
        }

        let revs_json = h
            .slice_revisions_json()
            .map_err(|e| format!("{label} revs: {e}"))?;
        let gate_cold = h
            .sign_gate_json()
            .map_err(|e| format!("{label} gate1: {e}"))?;
        let gate_warm = h
            .sign_gate_json()
            .map_err(|e| format!("{label} gate2: {e}"))?;
        let auth_cold = h
            .export_authorization_json()
            .map_err(|e| format!("{label} auth1: {e}"))?;
        let auth_warm = h
            .export_authorization_json()
            .map_err(|e| format!("{label} auth2: {e}"))?;

        let (ref_snap_json, ref_revs_json, ref_gate_json, ref_auth_json) = {
            let guard = h.state.lock();
            let snap = guard.core.snapshot();
            (
                guard
                    .core
                    .snapshot_json()
                    .map_err(|e| format!("{label} ref_snap: {e}"))?,
                serde_json::to_string(&snap.slice_revs)
                    .map_err(|e| format!("{label} ref_revs: {e}"))?,
                serde_json::to_string(guard.core.sign_gate())
                    .map_err(|e| format!("{label} ref_gate: {e}"))?,
                serde_json::to_string(&snap.review.export_authorization)
                    .map_err(|e| format!("{label} ref_auth: {e}"))?,
            )
        };

        if snap_cold != ref_snap_json || snap_warm != ref_snap_json {
            return Err(format!("{label}: snapshot_json mismatch"));
        }
        if rev > 0 && snap_if.as_deref() != Some(ref_snap_json.as_str()) {
            return Err(format!("{label}: snapshot_if_changed_json mismatch"));
        }
        if revs_json != ref_revs_json {
            return Err(format!("{label}: slice_revisions_json mismatch"));
        }
        if gate_cold != ref_gate_json || gate_warm != ref_gate_json {
            return Err(format!("{label}: sign_gate_json mismatch"));
        }
        if auth_cold != ref_auth_json || auth_warm != ref_auth_json {
            return Err(format!("{label}: export_authorization_json mismatch"));
        }
        verify_slice_views(h, label)
    }

    #[test]
    fn cached_ffi_json_reads_match_fresh_serde_byte_for_byte_across_mutations() -> Result<(), String>
    {
        let handle = HpmCoreHandle::new_fixture_demo(String::from("{}"))
            .map_err(|e| format!("new_fixture_demo: {e}"))?;

        verify_all_views(&handle, "initial")?;

        let prev_revs = handle
            .slice_revisions_json()
            .map_err(|e| format!("prev_revs: {e}"))?;
        let prev_rev = handle.current_revision();
        let dispatch_res = handle
            .dispatch_json(String::from(
                r#"{"cmd":"tick","now_unix_ms":1795876205000}"#,
            ))
            .map_err(|e| format!("tick: {e}"))?;
        let expected_names = serde_json::to_string(
            &DirtySlices {
                mask: dispatch_res.dirty_mask,
            }
            .slice_names(),
        )
        .map_err(|e| format!("ref names: {e}"))?;
        if dispatch_res.dirty_slices_json != expected_names {
            return Err(format!(
                "dirty_slices_json mismatch: got={} exp={}",
                dispatch_res.dirty_slices_json, expected_names
            ));
        }

        let delta = handle
            .dirty_slices_if_changed_json(prev_rev, prev_revs)
            .map_err(|e| format!("delta: {e}"))?
            .ok_or_else(|| String::from("expected Some delta after tick_clock"))?;
        let reset = handle
            .dirty_slices_if_changed_json(u64::MAX, String::from("{}"))
            .map_err(|e| format!("reset: {e}"))?
            .ok_or_else(|| String::from("expected Some full payload on revision reset"))?;
        let all_now = handle
            .dirty_slices_payload_json(DirtySlices::ALL)
            .map_err(|e| format!("all_now: {e}"))?;
        if reset != all_now {
            return Err(String::from(
                "revision reset must match dirty_slices_payload_json(ALL)",
            ));
        }
        let ref_delta = {
            let guard = handle.state.lock();
            reference_dirty_payload(
                guard.core.snapshot(),
                DirtySlices {
                    mask: dispatch_res.dirty_mask,
                },
            )?
        };
        if delta != ref_delta {
            return Err(format!(
                "dirty_slices_if_changed_json mismatch:\n  got={delta}\n  exp={ref_delta}"
            ));
        }

        verify_all_views(&handle, "after_tick")?;

        let src_a = String::from("workspace \"w\" {\n  schema_version = \"1.0.0\"\n}\n");
        let hcl_a1 = handle
            .analyze_hcl_json(String::from(src_a.as_str()))
            .map_err(|e| format!("hcl_a1: {e}"))?;
        let hcl_a2 = handle
            .analyze_hcl_json(String::from(src_a.as_str()))
            .map_err(|e| format!("hcl_a2: {e}"))?;
        if hcl_a1 != hcl_a2 {
            return Err(String::from("analyze_hcl_json warm cache mismatch"));
        }
        let _ = handle
            .dispatch_json(String::from(
                r#"{"cmd":"edit_hcl_buffer","buffer":"workspace \"w2\" {}\n","cursor_utf16":0}"#,
            ))
            .map_err(|e| format!("edit_hcl_buffer: {e}"))?;
        let hcl_a3 = handle
            .analyze_hcl_json(String::from(src_a.as_str()))
            .map_err(|e| format!("hcl_a3: {e}"))?;
        let ref_hcl_a3 = {
            let mut guard = handle.state.lock();
            serde_json::to_string(&guard.core.analyze_hcl_ad_hoc(&src_a))
                .map_err(|e| format!("ref hcl_a3: {e}"))?
        };
        if hcl_a3 != ref_hcl_a3 || hcl_a3 == hcl_a1 {
            return Err(String::from(
                "analyze_hcl_json must reflect updated document_version after edit_hcl_buffer",
            ));
        }

        Ok(())
    }

    #[test]
    fn reused_live_rows_match_full_dispatch_and_clear_on_reset() -> Result<(), String> {
        let open = || {
            HpmCoreHandle::new_live(String::new(), String::from("http://127.0.0.1:8787"))
                .map_err(|err| err.to_string())
        };
        let cached = open()?;
        let reference = open()?;
        let wire = |block: u64, mark: i64| {
            serde_json::to_string(&hpm_app_core::AppCommand::HydrateLiveSnapshot(Box::new(
                hpm_app_core::LiveSnapshotPayload {
                    server_now_unix_ms: block,
                    chain_id: 8453,
                    chain_label: String::from("Base"),
                    block_number: block,
                    block_hash: format!("0x{block:064x}"),
                    fleet_rows: (0..90)
                        .map(|id| hpm_app_core::LiveFleetRowInput {
                            id: id.to_string(),
                            label: format!(r#"Position {id} "fleet_rows":"#),
                            protocol: String::from("Aave"),
                            chain: String::from("base"),
                            firn_mark_raw: i128::from(mark),
                            ice_realizable_raw: 500,
                            delta_24h_raw: -1,
                            exit_gap_bps: 10,
                            health_factor_bps: None,
                            needs_attention: false,
                            attention_reason: None,
                            tone: hpm_app_core::StatusTone::Active,
                        })
                        .collect(),
                    sagas: Vec::new(),
                },
            )))
            .map_err(|err| err.to_string())
        };
        // Serde accepts extensions after the array. Their bytes do not belong
        // in the row cache, even if the extension is itself a list of objects.
        let extended =
            wire(0, 599)?.replacen(r#"],"sagas":[]}"#, r#"] , "ignored":[{}],"sagas":[]}"#, 1);
        let full = reference.dispatch_json(format!("{extended} "));
        assert!(full.is_ok());
        assert_eq!(cached.dispatch_json(extended), full);
        assert!(cached.state.lock().cache.live_rows.is_none());
        assert_eq!(cached.snapshot_json(), reference.snapshot_json());
        for (block, mark) in [(1, 600), (2, 600), (3, 601), (4, 601)] {
            let cmd = wire(block, mark)?;
            // Legal trailing whitespace forces the full decode in the second handle.
            let full = reference.dispatch_json(format!("{cmd} "));
            let fast = cached.dispatch_json(cmd);
            assert_eq!(fast, full);
            assert!(cached.state.lock().cache.live_rows.is_some());
            assert!(reference.state.lock().cache.live_rows.is_none());
            assert_eq!(cached.snapshot_json(), reference.snapshot_json());
        }
        let duplicate =
            wire(5, 601)?.replacen(r#","fleet_rows":"#, r#","sagas":[],"fleet_rows":"#, 1);
        let prev = cached.current_revision();
        assert!(cached.dispatch_json(duplicate).is_err());
        assert_eq!(cached.current_revision(), prev);
        for switch in [
            String::from(r#"{"cmd":"disconnect_backend","reason":"offline"}"#),
            String::from(
                r#"{"cmd":"connect_live_backend","api_base_url":"http://127.0.0.1:9876"}"#,
            ),
            format!(
                r#"{{"cmd":"set_watch_only_address","address":"0x{:040x}"}}"#,
                11
            ),
        ] {
            let _ = cached
                .dispatch_json(switch)
                .map_err(|err| err.to_string())?;
            assert!(cached.state.lock().cache.live_rows.is_none());
            let _ = cached
                .dispatch_json(wire(5, 601)?)
                .map_err(|err| err.to_string())?;
            assert!(cached.state.lock().cache.live_rows.is_some());
        }
        let _ = cached
            .dispatch_json(String::from(r#"{"cmd":"enter_demo_mode"}"#))
            .map_err(|err| err.to_string())?;
        assert!(cached.state.lock().cache.live_rows.is_none());
        let _ = cached
            .dispatch_json(wire(6, 601)?)
            .map_err(|err| err.to_string())?;
        assert!(cached.state.lock().cache.live_rows.is_none());
        Ok(())
    }

    #[test]
    fn format_dirty_slices_json_matches_serde_for_all_1024_bitmasks() -> Result<(), String> {
        for mask in 0..=DirtySlices::ALL {
            let dirty = DirtySlices { mask };
            let fast = format_dirty_slices_json(dirty);
            let reference = serde_json::to_string(&dirty.slice_names())
                .map_err(|e| format!("ref slice_names: {e}"))?;
            if fast != reference {
                return Err(format!("format_dirty_slices_json mismatch for mask={mask}"));
            }
        }
        Ok(())
    }

    struct CountingListener {
        calls: Arc<AtomicUsize>,
    }

    impl RevisionListener for CountingListener {
        fn on_revision(&self, _event: FfiRevisionEvent) {
            let _ = self.calls.fetch_add(1, AtomicOrdering::SeqCst);
        }
    }

    #[test]
    fn configure_pause_verifier_invalidates_cache_and_subscriber_flag_tracks_count()
    -> Result<(), String> {
        let handle = HpmCoreHandle::new_fixture_demo(String::from("{}"))
            .map_err(|e| format!("new_fixture_demo: {e}"))?;
        let _ = handle
            .snapshot_json()
            .map_err(|e| format!("warm snap: {e}"))?;
        handle
            .configure_pause_verifier_key(vec![0x42u8; 32])
            .map_err(|e| format!("configure_pause_verifier_key: {e}"))?;
        if handle.state.lock().cache.slices.iter().any(Option::is_some) {
            return Err(String::from(
                "configure_pause_verifier_key must invalidate all cached slices",
            ));
        }

        let c1 = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::new(AtomicUsize::new(0));
        let id1 = handle.subscribe_revisions(Box::new(CountingListener {
            calls: Arc::clone(&c1),
        }));
        let id2 = handle.subscribe_revisions(Box::new(CountingListener {
            calls: Arc::clone(&c2),
        }));
        let _ = handle
            .dispatch_json(String::from(
                r#"{"cmd":"tick","now_unix_ms":1795876206000}"#,
            ))
            .map_err(|e| format!("tick1: {e}"))?;
        if c1.load(AtomicOrdering::SeqCst) != 1 || c2.load(AtomicOrdering::SeqCst) != 1 {
            return Err(String::from("both listeners must be notified"));
        }

        if !handle.unsubscribe_revisions(id1) {
            return Err(String::from("unsubscribe id1 must return true"));
        }
        let _ = handle
            .dispatch_json(String::from(
                r#"{"cmd":"tick","now_unix_ms":1795876207000}"#,
            ))
            .map_err(|e| format!("tick2: {e}"))?;
        if c1.load(AtomicOrdering::SeqCst) != 1 || c2.load(AtomicOrdering::SeqCst) != 2 {
            return Err(String::from(
                "only second listener must fire after id1 removed",
            ));
        }

        if !handle.unsubscribe_revisions(id2) {
            return Err(String::from("unsubscribe id2 must return true"));
        }
        if handle.has_subscribers.load(AtomicOrdering::Acquire) {
            return Err(String::from(
                "has_subscribers must clear when last listener removed",
            ));
        }
        Ok(())
    }
}
