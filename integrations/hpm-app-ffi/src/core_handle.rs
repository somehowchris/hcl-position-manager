//! Opaque `UniFFI` handle wrapping `hpm_app_core::AppCore` under `parking_lot::Mutex`.

use std::fmt;
use std::sync::Arc;

use hpm_app_core::{
    AppCommand, AppCore, ContrastMode, CvdMode, DynamicTypeSize, Locale, MotionMode,
    PauseCapabilityKey, PolicyPauseVerifier, TestHarnessConfig, ThemeMode,
    WATCH_SNAPSHOT_MAX_BYTES,
};
use parking_lot::Mutex;
use serde::Deserialize;

use crate::error::{HpmFfiError, usize_to_u64};
use crate::types::{FfiDispatchResult, FfiRevisionEvent, RevisionListener};

#[derive(Default)]
struct SubscriberRegistry {
    next_id: u64,
    listeners: Vec<(u64, Arc<dyn RevisionListener>)>,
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

/// Thread-safe opaque `UniFFI` handle owning a single sans-IO `hpm_app_core::AppCore` instance.
///
/// Uses `parking_lot::Mutex` exclusively (never poisonable `std::sync::Mutex`) and releases all
/// locks prior to notifying registered [`RevisionListener`] observers.
#[derive(uniffi::Object)]
pub struct HpmCoreHandle {
    core: Mutex<AppCore>,
    subscribers: Mutex<SubscriberRegistry>,
}

impl fmt::Debug for HpmCoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let revision = self.core.lock().revision();
        let subscriber_count = self.subscribers.lock().listeners.len();
        f.debug_struct("HpmCoreHandle")
            .field("revision", &revision)
            .field("subscriber_count", &subscriber_count)
            .finish()
    }
}

impl HpmCoreHandle {
    fn from_core(core: AppCore) -> Arc<Self> {
        Arc::new(Self {
            core: Mutex::new(core),
            subscribers: Mutex::new(SubscriberRegistry {
                next_id: 1,
                listeners: Vec::new(),
            }),
        })
    }

    fn notify_subscribers(&self, event: &FfiRevisionEvent) {
        let targets: Vec<Arc<dyn RevisionListener>> = {
            let guard = self.subscribers.lock();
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
        self.core.lock().configure_pause_verifier(verifier);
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
        let cmd: AppCommand =
            serde_json::from_str(&command_json).map_err(|err| HpmFfiError::InvalidCommand {
                detail: err.to_string(),
            })?;

        let (prev_revision, output) = {
            let mut guard = self.core.lock();
            let prev = guard.revision();
            let out = guard.dispatch(cmd);
            (prev, out)
        };

        let dirty_names = output.dirty.slice_names();
        let dirty_slices_json =
            serde_json::to_string(&dirty_names).map_err(|err| HpmFfiError::from_serde(&err))?;
        let effects_json =
            serde_json::to_string(&output.effects).map_err(|err| HpmFfiError::from_serde(&err))?;

        let result = FfiDispatchResult {
            revision: output.revision,
            dirty_mask: output.dirty.mask,
            dirty_slices_json,
            effects_json,
        };

        if output.revision != prev_revision || !output.dirty.is_empty() {
            let event = FfiRevisionEvent {
                revision: result.revision,
                dirty_mask: result.dirty_mask,
                dirty_slices_json: result.dirty_slices_json.clone(),
            };
            self.notify_subscribers(&event);
        }

        Ok(result)
    }

    /// Returns the current monotonic global `ViewModelSnapshot.revision` for lightweight polling.
    pub fn current_revision(&self) -> u64 {
        self.core.lock().revision()
    }

    /// Returns the full `ViewModelSnapshot` serialized as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn snapshot_json(&self) -> Result<String, HpmFfiError> {
        self.core
            .lock()
            .snapshot_json()
            .map_err(|err| HpmFfiError::from_serde(&err))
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
        let guard = self.core.lock();
        if guard.revision() <= since_revision {
            return Ok(None);
        }
        guard
            .snapshot_json()
            .map(Some)
            .map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Returns the 10-slice `SliceRevisions` counter map serialized as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
    pub fn slice_revisions_json(&self) -> Result<String, HpmFfiError> {
        let guard = self.core.lock();
        serde_json::to_string(&guard.snapshot().slice_revs)
            .map_err(|err| HpmFfiError::from_serde(&err))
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
        let guard = self.core.lock();
        match guard.slice_json(&slice_name) {
            Some(Ok(json)) => Ok(json),
            Some(Err(err)) => Err(HpmFfiError::from_serde(&err)),
            None => Err(HpmFfiError::UnknownSlice { slice_name }),
        }
    }

    /// Serializes the single authoritative fail-closed `SignGateState` as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn sign_gate_json(&self) -> Result<String, HpmFfiError> {
        let guard = self.core.lock();
        serde_json::to_string(guard.sign_gate()).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Serializes the single authoritative `ExportAuthorization` predicate as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn export_authorization_json(&self) -> Result<String, HpmFfiError> {
        let guard = self.core.lock();
        serde_json::to_string(&guard.snapshot().review.export_authorization)
            .map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Runs synchronous `< 5 ms` offline HCL language analysis using the core's BLAKE3 cache
    /// without mutating `ScoreSlice`, returning serialized `HclAnalysis` JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`] on JSON encoding failure.
    pub fn analyze_hcl_json(&self, source: String) -> Result<String, HpmFfiError> {
        let analysis = self.core.lock().analyze_hcl_ad_hoc(&source);
        serde_json::to_string(&analysis).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Projects and exports bounded `WatchSnapshotV1` bytes (`<= 16,384` bytes, `NAT-007`).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::WatchSnapshotTooLarge`] if the encoded snapshot exceeds `16,384` bytes,
    /// or [`HpmFfiError::WatchError`] on codec failure.
    pub fn export_watch_snapshot_v1(&self) -> Result<Vec<u8>, HpmFfiError> {
        let bytes = self.core.lock().export_watch_snapshot_v1()?;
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
        id
    }

    /// Removes a previously registered [`RevisionListener`]; returns `true` if removed.
    pub fn unsubscribe_revisions(&self, subscription_id: u64) -> bool {
        let mut guard = self.subscribers.lock();
        let before = guard.listeners.len();
        guard.listeners.retain(|(id, _)| *id != subscription_id);
        guard.listeners.len() < before
    }
}
