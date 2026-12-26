# ADR-031: Native Multi-Device Application Stack, Shared Sans-IO Core & Isolated FFI Architecture

- **Status:** Accepted (`2026-12-05`). Target implementation milestones tracked in [SPEC-16](../specs/16-native-apple-glacier-design-system.md), [SPEC-17](../specs/17-native-apps-architecture-and-user-journeys.md), and [SPEC-18](../specs/18-native-test-harness-and-visual-ci.md).
- **Date:** `2026-12-05`
- **Deciders:** HPM Architecture (`@stack-researcher`, `@design-architect`, `@journey-architect`, `@harness-builder`, `@ci-architect`, `@verifier`)
- **Refines:** `ADR-001` (extends strictly RPC-only, zero-third-party-indexer, zero-CDN posture to all native desktop, mobile, and wearable clients), `ADR-002` (preserves zero `dyn` / zero `unsafe` / zero monetary floats across root workspace business logic in `crates/hpm-app-core`), `ADR-009` & `ADR-013` & `ADR-030` (extends isolated standalone workspaces to `integrations/hpm-app-ffi` and `apps/desktop` so UniFFI `extern "C"` macros and GPUI UI trait objects never contaminate root `Cargo.toml`), `ADR-026` (translates the 66-token OKLCH "Firn & Ice" identity onto native OS materials and `120 Hz` GPU primitives without weakening safety or CVD invariants).
- **Related:** [Native Stack Evaluation Research](../research/native-apps/01-rust-desktop-and-mobile-stack-evaluation.md), [Apple HIG Translation Map](../research/native-apps/02-apple-hig-glacier-translation-map.md), [ADR-003](003-real-eoa-ephemeral-fork-proofs.md), [ADR-026](026-firn-and-ice-brand-identity.md), [ADR-029](029-accounts-enforcement-approval-and-state.md), [ADR-030](030-reth-exex-live-simulation-and-state-indexing.md), [SPEC-09](../specs/09-cli-and-api.md), [SPEC-10](../specs/10-ui-ux-design-system.md), [SPEC-11](../specs/11-ux-validation-framework.md), [SPEC-14](../specs/14-reth-exex-live-protection-and-onnx.md), [SPEC-15](../specs/15-reth-exex-state-discovery-and-indexer.md), [SPEC-16](../specs/16-native-apple-glacier-design-system.md), [SPEC-17](../specs/17-native-apps-architecture-and-user-journeys.md), [SPEC-18](../specs/18-native-test-harness-and-visual-ci.md)

---

## Context

HCL Position Manager (`hpm`) currently ships a local workstation Next.js web workbench (`apps/web`) backed by `hpm-api` (`crates/hpm-api`) and `hpm-wasm` (`crates/hpm-wasm`), plus the interactive CLI (`bins/hpm-cli`). Extending Glacier Ledger into a full multi-device native suite — **Desktop (macOS, Linux, Windows)**, **Mobile (iOS, iPadOS, Android)**, and **Companion Wearable (watchOS)** — introduces five hard architectural constraints verified in [01-rust-desktop-and-mobile-stack-evaluation.md](../research/native-apps/01-rust-desktop-and-mobile-stack-evaluation.md):

1. **Hard Zero-WebView / Zero-JS-Shell Mandate:** **Electron, React Native, and Tauri are permanently banned.** Native HPM apps MUST NOT embed Chromium, WebKit, WKWebView, WebView2, or JavaScript runtimes.
2. **Seven-Target OS Heterogeneity & Apple/Android Ambient Surfaces:** `ActivityKit` (iOS Dynamic Island & Live Activities), `WidgetKit` (Home/Lock Screen, StandBy, macOS Desktop Widgets, watchOS Smart Stack & Complications with a `30 MiB` extension RAM ceiling), `watchOS 26` (Digital Crown, Double Tap), and `macOS 26 Tahoe` / `iOS 26` Liquid Glass (`.glassEffect()`, `NSVisualEffectView`, `NSUserActivity` Handoff, `MenuBarExtra`) are strictly SwiftUI-mandated OS APIs; Android requires Jetpack Compose + Material 3 Expressive + Jetpack Glance for native widgets, `uiautomator`/TalkBack semantics, and wallet intent handoff. No single cross-platform Rust GUI toolkit can render all seven targets natively.
3. **`120 Hz` Institutional Workbench Craft & Live HCL IDE:** Operators require `<= 8.33 ms` frame budgets during `200 ms` Base Denim / Optimism Flashblocks ticks and `520+` row virtualized Ledger Wall scrolling, OpenType tabular lining numerals (`tnum` + `lnum`, explicit `+` / Unicode `−` `U+2212`, `de-CH` `U+2019`), `< 5 ms` offline HCL autocomplete/diagnostics (`Strategy Score`), and GPU-accelerated Firn stipple vs. Ice solid dual-valuation graphics and pan/zoom Rail Map DAGs.
4. **Native Accessibility Trees for WCAG 2.2 AA/AAA & E2E Visual CI:** Every native target MUST expose a complete, deterministic native OS accessibility tree (`NSAccessibility`/`AXUIElement`, Linux `AT-SPI2`, Windows `UIA`, iOS/watchOS `UIAccessibility`/`XCUITest`, Android `AccessibilityNodeInfo`/`uiautomator`) consumable by screen readers and by our standalone native E2E harness (`tools/native-harness` / `cua-driver`, `SPEC-18`).
5. **Non-Negotiable `AGENTS.md` Core Invariants:** All core application state, fail-closed signing gates, HCL intelligence, and financial formatting MUST uphold `#![forbid(unsafe_code)]`, `xtask no-dyn` (`0` `dyn`/`Any`/downcasts), `INV-CLI-06` (`0` key custody / `0` `hpm-exec` reachability), `ADR-001` (RPC-only, zero third-party indexers/CDNs), `ADR-010` (zero hardcoded held-out addresses), and strict `xtask alloc-budget` discipline — even though FFI proc-macros (`UniFFI`) and GPU UI frameworks (`GPUI`) inherently require `unsafe` or trait-object scaffolding at the outermost shell boundary.

---

## Decision

### 1. Hybrid Multi-Platform Stack & Isolated Workspace Topology

We adopt a **Hybrid Shared Sans-IO Rust Core + Native Platform Shells** architecture. Every line of client business logic, state reduction, fail-closed signing gating, HCL language intelligence, and localized zero-float formatting lives once in **`crates/hpm-app-core`**, while each OS family renders through its highest-craft native GPU UI stack:

| Platform Target(s) | Repository Directory | Workspace Membership | UI & Rendering Stack | Text Shaping (`tnum`/`lnum`) | Accessibility Bridge (`SPEC-18`) | Core Integration Path |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Shared Client Core (All Platforms)** | `crates/hpm-app-core` | **Root `Cargo.toml` member** | Headless sans-IO Rust (`#![forbid(unsafe_code)]`, `0` `dyn`) | Emits pre-formatted `FormattedAmount` (`en-US` / `de-CH`) | Emits canonical `hpm.<surface>.<element>` (optional `.<id>`) IDs & semantics | Native Rust library crate |
| **Mobile & Apple FFI Bridge** | `integrations/hpm-app-ffi` | **Standalone excluded workspace** (`Cargo.lock`) | Thin **`UniFFI 0.31`** (`u64` handles, proc-macro-only, Tokio effect driver) | Pass-through | Pass-through | Wraps `crates/hpm-app-core` -> `.xcframework` + `.aar` |
| **macOS 26 Tahoe, iOS 26, iPadOS 26** (+ `WidgetKit`, `ActivityKit`) | `apps/apple/` | Xcode / SwiftPM project | **SwiftUI 6 + AppKit/UIKit + Metal** (`Canvas`, `Swift Charts`, `ShaderLibrary` MSL, `.glassEffect()`) | CoreText (`.monospacedDigit()`, `.numericText()`, SF Pro / SF Mono / Instrument Serif) | Native `NSAccessibility` / `AXUIElement` (`cua-driver`) & `UIAccessibility` / `XCUITest` | Links `HpmAppFfi.xcframework` behind Swift `actor` + `@MainActor @Observable` |
| **watchOS 26** (+ Smart Stack & Complications) | `apps/apple/Watch/` | Xcode target inside `apps/apple/` | **Pure SwiftUI 6** (Digital Crown, Double Tap, WatchKit Haptics) | CoreText (`.monospacedDigit()`) | Native `UIAccessibility` / `XCUITest` | **Zero Rust watchOS build** — consumes `WatchSnapshotV1` via `WatchConnectivity` / App Group |
| **Linux (Wayland/X11) & Windows (10/11)** | `apps/desktop/` | **Standalone excluded workspace** (`Cargo.lock`) | **GPUI** (`gpui-ce = "0.3"` / upstream `zed-industries/gpui` + `gpui-component` `0.12` behind `hpm-desktop-ui` facade): **Vulkan/`wgpu`** (Linux + Mesa Lavapipe CI), **DirectX 11** (Windows + WARP CI) | Native **`cosmic-text`** (Linux) & **DirectWrite** (Windows) with OpenType `font_features` (`tnum`, `lnum`) | Native **AccessKit**: `accesskit_unix` (**AT-SPI2**) & `accesskit_windows` (**UIA**) -> `cua-driver` | **Direct in-process Rust linkage** to `crates/hpm-app-core` (zero FFI overhead) |
| **Android (14–16+)** (+ Home Widgets) | `apps/android/` | Gradle / Kotlin project | **Jetpack Compose + Material 3 Expressive + Jetpack Glance + AGSL `RuntimeShader`** | Skia / HarfBuzz (`fontFeatureSettings = "tnum, lnum"`) | Native `Modifier.semantics` -> `AccessibilityNodeInfo` / `uiautomator` / TalkBack | Links `hpm-app-ffi.aar` (JNI/JNA) -> Coroutines `StateFlow` (`collectAsStateWithLifecycle`) |

- **Workspace Isolation Law (Extending `ADR-030`):**
  - `crates/hpm-app-core` MUST be a root `Cargo.toml` member so every PR runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo nextest run --workspace --locked`, `xtask no-dyn`, `xtask check-signer-isolation`, `xtask check-heldout`, and `xtask alloc-budget --fail-on-regression` against 100% of native app logic.
  - `integrations/hpm-app-ffi` and `apps/desktop` MUST stay excluded from root `Cargo.toml` (with independent `Cargo.lock` files), confining `UniFFI` `unsafe` `extern "C"` macro expansions, GPUI's `AnyElement` UI trait objects, and OS graphics SDK crates strictly outside root `crates/` and keeping `hpm-cli`/`hpm-api` compile times unaffected.
  - **`hpm-desktop-ui` Facade Law:** Inside `apps/desktop/`, all GPUI primitives (`Window`, `Context`, `Entity`, `canvas`, `PathBuilder`, `gpui-component` tables/editor) MUST sit behind an internal `hpm-desktop-ui` module facade consuming `GlacierTheme` and `ViewModelSnapshot`. No domain logic may import `gpui::*`, enabling clean tracking of `zed-industries/gpui` vs. `gpui-ce` (or fallback to `Iced` if its trigger fires) without touching `crates/hpm-app-core`.

```mermaid
flowchart TD
    subgraph Root["Root Workspace (forbid unsafe, 0 dyn, 0 custody)"]
        Domain["hpm-domain / hpm-kernel / hpm-registry"]
        Intel["hpm-hcl::intel / hpm-flow / hpm-execution-ir"]
        Wire["hpm-rpc / hpm-api wire DTOs"]
        Core["crates/hpm-app-core"]
        Domain --> Core
        Intel --> Core
        Wire --> Core
    end

    subgraph Excluded["Isolated Workspaces (Separate Cargo.lock, 0 Custody)"]
        Desktop["apps/desktop (GPUI + AccessKit — Linux & Windows)"]
        FFI["integrations/hpm-app-ffi (UniFFI 0.31 — u64 handles)"]
    end

    subgraph NativeProjects["Platform-Native App Projects (0 Custody)"]
        Apple["apps/apple (SwiftUI 6 + Metal — macOS, iOS, iPadOS)"]
        Watch["apps/apple/Watch (Pure SwiftUI — watchOS)"]
        Android["apps/android (Jetpack Compose + Glance — Android)"]
    end

    Core -->|"Direct Rust Link"| Desktop
    Core -->|"Safe Rust API"| FFI
    FFI -->|"Swift 6 XCFramework"| Apple
    Apple -->|"WatchSnapshotV1 over WatchConnectivity"| Watch
    FFI -->|"Kotlin/JNI AAR"| Android
```

---

### 2. Shared Sans-IO Core (`crates/hpm-app-core`) Crate & Module Boundaries

#### 2.1 Strict Dependency Allowlist & Bans
- **Permitted Workspace Dependencies:** `hpm-domain`, `hpm-kernel`, `hpm-registry`, `hpm-execution-ir`, `hpm-hcl`, `hpm-flow`, `hpm-rpc`, plus canonical wire DTOs/event types shared with `hpm-api` (either via a zero-HTTP `hpm-api-types` extraction or `hpm-api` DTO module without pulling Axum server listeners into mobile builds), `alloy-primitives`, `blake3`, `sha2`, `hex`, `serde`, `serde_json`, `thiserror`, `tracing`, `url`, and optional `redb` behind a `local-journal` feature flag for durable local intent/cache persistence.
- **Permanently Forbidden Dependencies (`INV-CLI-06` & `ADR-001`):**
  - NEVER depend directly or transitively on `hpm-exec`, `hpm-runtime` (with `execution`), `alloy-signer-local`, `eth-keystore`, or any crate in `PERMANENTLY_BANNED` (`secp256k1`, `alloy-signer-{ledger,trezor,aws,gcp}`, `coins-bip32`, `coins-bip39`, `yubihsm`, `ethers`, `op-revm`, `rhai`, `alloy`).
  - NEVER depend on any UI framework (`gpui`, `iced`, `slint`, `winit`, `wgpu`), FFI crate (`uniffi`, `jni`), or third-party telemetry/analytics SDK.
  - ZERO `f32`/`f64` in monetary, basis-point, TTL, or threshold arithmetic; ZERO non-test `unwrap`/`expect`/`panic!`/`as` casts.
- **Allocation Budget (`xtask/alloc-budget.toml`):** `crates/hpm-app-core` SHALL declare an explicit `max_clones` entry (target `<= 4`, mirroring `hpm-api = 0` and `hpm-wasm = 0`) by storing snapshots as `Arc<ViewModelSnapshot>` and immutable strings as `Arc<str>` (refcount bumps exempt in `xtask/src/alloc_budget.rs`).

#### 2.2 Canonical Module Layout inside `crates/hpm-app-core/src/`

| Module | Responsibility |
| :--- | :--- |
| `command.rs` | Closed static enum `AppCommand` covering every user gesture, editor edit, stream event, clock tick, signing handoff callback, OS lifecycle transition (`Backgrounded`, `Foregrounded`), and effect result. |
| `effect.rs` | Closed static enum `AppEffect` describing side effects to execute outside the pure reducer (`ApiRequest`, `OpenSseStream { last_event_id }`, `OpenWsStream`, `RpcRead`, `PersistIntentJournal`, `LaunchExternalWalletHandoff`, `PushLiveActivityUpdate`, `PushWidgetSnapshot`, `PushWatchSnapshot`, `EmitNotification`, `CopyToClipboard`, `ExportFile`). |
| `state.rs` & `reducer.rs` | Pure deterministic sans-IO state machine `AppCore::reduce(&mut self, cmd: AppCommand) -> DispatchBatch` with zero I/O, zero `SystemTime::now()` calls (explicit `now_unix_ms: u64` clock injection for deterministic replay & `hpm-native-harness` frozen-clock testing). |
| `viewmodel.rs` | Versioned `ViewModelSnapshot { revision: u64, slice_revs: SliceRevisions, ... }` projecting 10 coarse immutable slices: `ReviewSlice`, `RailMapSlice`, `StrataSlice`, `FleetSlice`, `HistorySlice`, `ScoreSlice`, `SentinelSlice`, `SagaSlice`, `SigningHandoffSlice`, `ShellSlice` — plus pre-formatted `FormattedAmount` (`en-US` and authentic `de-CH` with `U+2019` grouping and explicit `+` / Unicode `−` `U+2212`). |
| `sign_gate.rs` | Single authoritative fail-closed signing predicate `SignGateState` (`LockedOffline` \| `LockedHazard { reasons }` \| `LockedExpired` \| `LockedMissingDigest` \| `LockedDemoMode` \| `Armed { execution_id, approval_digest, expires_at_unix_ms, ttl_band }`) shared by Export, Copy, Download, and External Wallet Handoff across every shell. Shells MUST NEVER recompute signing eligibility! |
| `intel.rs` | Synchronous `< 5 ms` offline HCL language engine directly wrapping `hpm-hcl::intel` + `hpm-flow` + `hpm-registry` with BLAKE3 document caching (zero-WASM native evolution of `crates/hpm-wasm/src/analyzer.rs`). |
| `signing_handoff.rs` | Zero-custody Tier-3 external-wallet handoff state machine (Safe Mobile, Rabby, MetaMask, Rainbow, Coinbase Wallet, WalletConnect v2, ERC-4527 Keystone QR, hardware bridge): anti-phishing `approval_digest` + `SimulationCertificate` binding check, nonce/deadline countdown, rejection/abandonment/replacement recovery, and zero-double-broadcast guard. |
| `journal.rs` | Durable crash-safe local intent & session journal schema (strictly unsigned intents, watchlists, workspace drafts, `Last-Event-ID` cursor — **ZERO secrets or keys**). |
| `privacy.rs` | Deterministic `PrivacyMode` redaction transform (`Redacted` replaces monetary amounts with `••••` at view-model projection time before rendering to Widgets, Dynamic Island, Watch, or Lock Screen). |
| `watch_sync.rs` | Projects bounded, versioned `WatchSnapshotV1` (strictly `<= 16 KiB` serialized JSON/CBOR) for Apple `WatchConnectivity` / App Group extensions. |
| `test_hooks.rs` | Unified `TestHarnessConfig` parsing `HPM_TEST_FROZEN_CLOCK_MS`, `HPM_TEST_DISABLE_MOTION`, `HPM_TEST_MOTION_PHASE`, `HPM_TEST_THEME`, `HPM_TEST_CONTRAST`, `HPM_TEST_CVD`, `HPM_TEST_LOCALE`, `HPM_TEST_DYNAMIC_TYPE`, and `HPM_TEST_FIXTURE_MODE`, and emitting deterministic `hpm.<surface>.<element>` (optional `.<id>`) accessibility metadata. |

---

### 3. FFI & Platform Bridge Contract (`integrations/hpm-app-ffi`)

1. **Tooling & Pin:** **Mozilla `UniFFI 0.31`** in **proc-macro-only mode** (`#[derive(uniffi::Record, uniffi::Enum, uniffi::Object)]`, `#[uniffi::export]`, zero legacy `.udl` files). Uses explicit **`u64` opaque object handles** (introduced in `UniFFI 0.30`, replacing raw pointer handles) and compile-time FFI API checksum verification so mismatched Rust/Swift/Kotlin artifacts fail fast at load time.
2. **Exported FFI Interface (`HpmAppCoreHandle`):**
   - `new(config: AppInitConfig) -> Result<Arc<HpmAppCoreHandle>, FfiInitError>` — initializes verified protocol catalog, `TestHarnessConfig`, and local Tokio effect runtime (`reqwest` w/ `rustls`, SSE/WS streaming with `X-HPM-Session` + `Last-Event-ID`, `hpm-rpc`).
   - `dispatch(cmd: AppCommandFfi) -> DispatchAck { revision: u64, dirty_slices: SliceMask }` — non-blocking dispatch into the core actor.
   - `snapshot_if_changed(since_revision: u64) -> Option<ViewModelSnapshotFfi>` — pull-by-revision immutable snapshot read (eliminating callback re-entrancy races!).
   - `subscribe_revisions(listener: Box<dyn RevisionListener>)` — minimal single-method revision wakeup (`on_revision(revision: u64, dirty_slices: SliceMask)`) confined strictly inside `integrations/hpm-app-ffi`; payloads are pulled by revision rather than pushed across complex async foreign-trait closures!
   - `analyze_hcl_sync(req: HclAnalyzeRequestFfi) -> HclAnalyzeResponseFfi` — zero-hop synchronous `< 5 ms` fast path for Strategy Score typing on macOS/iPadOS.
   - `export_watch_snapshot() -> WatchSnapshotV1Ffi` — returns the bounded `<= 16 KiB` Watch/Widget payload.
   - `verify_approval_digest(execution_id: String, typed_tail_hex: String) -> DigestCheckResult` — Tier-2 confirmation check without ever returning the answer string to UI storage.
3. **Swift 6 Strict Concurrency Contract (`apps/apple/`):**
   - Because `UniFFI` raw `RustBuffer` internals are non-`Sendable`, all calls into `HpmAppCoreHandle` are strictly encapsulated inside a dedicated Swift `actor HpmCoreBridge`.
   - On `on_revision(revision, dirty_slices)`, `HpmCoreBridge` fetches the updated slice(s) off the main thread and hops via `await MainActor.run` to update a `@MainActor @Observable final class HpmAppStore` exposing per-slice properties (`review`, `railMap`, `strata`, `fleet`, `history`, `score`, `sentinel`, `sagas`, `handoff`, `shell`).
   - `WidgetKit` and `ActivityKit` extensions read pre-projected JSON snapshots written atomically to the shared App Group container (`group.org.hpm.glacier`), staying strictly under Apple's `30 MiB` extension memory limit without loading the Rust `.xcframework` inside widget processes.
   - `apps/apple/Watch/` receives `WatchSnapshotV1` over `WatchConnectivity` (`WCSession`) and sends narrow zero-custody triage intents back to the paired iPhone — requiring **zero Nightly Rust `-Zbuild-std`** in CI.
4. **Kotlin / Jetpack Compose Contract (`apps/android/`):**
   - `HpmCoreRepository` executes `HpmAppCoreHandle` calls on `Dispatchers.Default` and publishes per-slice immutable Kotlin data classes over `MutableStateFlow<T>` exposed as read-only `StateFlow<T>`.
   - Composables observe strictly the slice they render via `collectAsStateWithLifecycle()`, paired with Compose strong-skipping stability so `200 ms` Sentinel ticks never trigger unrelated screen recompositions (preserving the `8.33 ms` `120 Hz` budget).
   - `Jetpack Glance` widgets read pre-projected widget JSON from `DataStore` updated by `HpmCoreRepository` / `WorkManager`.
5. **Direct In-Process Rust Contract (`apps/desktop/` — GPUI):**
   - `apps/desktop/` depends directly on `hpm-app-core = { path = "../../crates/hpm-app-core" }` with **zero FFI, zero UniFFI, zero JSON/C-ABI boundary**.
   - A root GPUI `Entity<HpmAppStore>` owns `AppCore` plus the Tokio effect driver (`async` tasks posting `AppCommand` results back via GPUI `cx.spawn`), emitting targeted `cx.notify()` strictly on sub-entities whose `SliceRevisions` counter incremented.

---

### 4. Unidirectional State-Subscription & Effect Execution Model

```mermaid
sequenceDiagram
    participant Shell as Native Shell (SwiftUI / GPUI / Compose)
    participant Core as crates/hpm-app-core (Pure Sans-IO Reducer)
    participant Effects as Effect Executor (Tokio / OS Native)
    participant Api as Local hpm-api / eRPC / ExEx (ADR-001)

    Shell->>Core: dispatch(AppCommand::SimulateStrategy, now_unix_ms)
    Core->>Core: Pure state transition and SignGateState recompute
    Core-->>Shell: DispatchBatch (revision N+1, dirty_slices, effects)
    Shell->>Shell: Re-render ONLY dirty slices (max 8.33 ms, 120 Hz)
    Core->>Effects: AppEffect::ApiRequest(POST /v1/simulate)
    Effects->>Api: HTTP POST + X-HPM-Session (zero custody)
    Api-->>Effects: SimulationCertificate + DualValuation + Guards
    Effects->>Core: dispatch(AppCommand::SimulationCompleted, now_unix_ms)
    Core->>Core: Bind cert expiry and update SignGateState to Armed
    Core-->>Shell: DispatchBatch (revision N+2, ReviewSlice dirty)
    Core->>Effects: AppEffect::PushLiveActivityUpdate + PushWatchSnapshot
```

- **Coarse Slice Isolation for `120 Hz` Zero-Jank:** `ViewModelSnapshot` tracks 10 monotonic `u64` slice revision counters (`review_rev`, `rail_map_rev`, `strata_rev`, `fleet_rev`, `history_rev`, `score_rev`, `sentinel_rev`, `saga_rev`, `handoff_rev`, `shell_rev`). A `1 s` certificate TTL tick bumps ONLY `review_rev`; a `200 ms` Base Denim Sentinel tick bumps ONLY `sentinel_rev` (and `shell_rev` only if severity escalates); typing in Strategy Score calls `intel.rs` synchronously in `< 5 ms` bumping ONLY `score_rev`.
- **Fail-Closed Connectivity & Resumable Streaming:**
  - `hpm-api` SSE `/v1/events` subscriptions persist `Last-Event-ID`; upon `stream.resync_required` (`SPEC-09 §4.5`), `AppCore` invalidates stale cached queries and transitions `SignGateState` to `LockedOffline` until fresh certified state arrives.
  - Missing/errored simulation responses, expired server-clock-anchored certificates, `HTTP 503` offline backends, or `HPM_DEMO=1` preview fixtures unconditionally force `SignGateState != Armed` and supply an explicit recovery sentence rendered on disabled controls.

---

### 5. Accessibility Bridge & Deterministic E2E Test Contract (`SPEC-18` Alignment)

Every native shell MUST expose full semantic accessibility trees consumable by assistive technology (VoiceOver, Orca, NVDA, TalkBack) and by `tools/native-harness` (`hpm-native-harness` / `cua-driver`):

| Platform | Native A11y Tree API | Harness Driver (`SPEC-18`) | Binding Implementation Rules |
| :--- | :--- | :--- | :--- |
| **macOS** | `NSAccessibility` / `AXUIElement` | `MacOsDriver` (`cua-driver`) | SwiftUI `.accessibilityIdentifier("hpm.<surface>.<element>")` (optional `.<id>` suffix), `.accessibilityLabel`, `.accessibilityValue`, `.accessibilityHint` (describing disabled lock & recovery). |
| **Linux** | **AT-SPI2** via GPUI `accesskit_unix` | `LinuxDriver` (`cua-driver` + Xvfb/Wayland + Mesa Lavapipe) | Primary CI runs Wayland + AT-SPI2 bus (`setup-linux-display.sh`). Pin X11 window-origin bounds fix (`#67304`) for X11 users. **FORBIDDEN:** wrapping interactive controls or financial amounts inside GPUI paint caches that drop AccessKit nodes (`#66690`). |
| **Windows** | **UI Automation (UIA)** via GPUI `accesskit_windows` | `WindowsDriver` (`cua-driver` + DX11 / WARP) | Every `hpm-desktop-ui` interactive primitive sets AccessKit `Role`, `label`, `value`, `disabled`, `live`, and `author_id` matching `hpm.<surface>.<element>` (optional `.<id>` suffix). |
| **iOS / iPadOS / watchOS** | `UIAccessibility` / `XCUITest` | `IosSimulatorDriver` (`xcrun simctl`) | Deterministic `simctl status_bar override`, `Dynamic Type` (`xSmall`–`AX5`), minimum `44 pt` hit targets, `accessibilityIdentifier` parity. |
| **Android** | `AccessibilityNodeInfo` / `uiautomator` | `AndroidEmulatorDriver` (`adb` demo mode) | Compose `Modifier.semantics { testTag = "hpm...."; contentDescription = ... }` with `testTagsAsResourceId = true`, minimum `48 dp` touch targets. |

- **Canonical Cross-Platform Accessibility ID Grammar:** 3-segment kebab-case `hpm.<surface>.<element>` with an optional `.<id>` suffix for dynamic items across `{shell, review, railmap, strata, fleet, history, score, sentinel, saga, signing, island, widget, watch}`, matching `SPEC-16 §7.2` verbatim (e.g., `hpm.review.verdict-band`, `hpm.review.export-cta`, `hpm.review.ttl-meter`, `hpm.railmap.node.<step_id>`, `hpm.strata.row.<pos_id>`, `hpm.score.editor`, `hpm.sentinel.threat-alert`).
- **Deterministic Snapshot Hooks (`hpm-app-core::test_hooks::TestHarnessConfig`):** Every native shell reads the exact same startup env/launch overrides (aligned 1:1 with `SPEC-16 §7.1`):
  - `HPM_TEST_FROZEN_CLOCK_MS=<unix_ms>` (freezes certificate countdowns, timestamps, and relative times)
  - `HPM_TEST_DISABLE_MOTION=0|1` (when `1`, snaps springs and "The Seal" animation to deterministic settled phase)
  - `HPM_TEST_MOTION_PHASE=<0.0..1.0>` (optional normalized phase override for deterministic multi-frame sequence assertions)
  - `HPM_TEST_THEME=light|dark`
  - `HPM_TEST_CONTRAST=standard|more` (forces Increase Contrast mode & opaque Layer A chrome collapse)
  - `HPM_TEST_CVD=off|plus` (matches canonical `CvdMode` in `apps/web/src/styles/tokens.ts` & `SPEC-16 §7.1`)
  - `HPM_TEST_LOCALE=en-US|de-CH|pseudo`
  - `HPM_TEST_DYNAMIC_TYPE=default|xSmall|AX3|AX5` (sets SwiftUI `dynamicTypeSize`, GPUI zoom scale, or Android `font_scale`)
  - `HPM_TEST_FIXTURE_MODE=1` (routes `AppEffect::ApiRequest` strictly to deterministic golden fixtures with `SignGateState::LockedDemoMode` permanently locked).

---

### 6. Canonical Token Compilation Contract (`SPEC-16` Alignment)

All native surfaces consume one single source of truth — **`design-tokens/tokens.native.json`** (`SPEC-16`), mechanically validated against the 66 in-gamut OKLCH tokens in `DESIGN.md` / `apps/web/src/styles/tokens.css` / `scripts/verify-palette.sh` and generated via `cargo run --locked -p xtask -- tokens generate` — compiled at build time into three strongly typed platform outputs:

1. **Apple (`apps/apple/Packages/GlacierTokens/`):** `Colors.xcassets` (`Color` sets with Display P3 + sRGB fallback across Light / Dark / Increased Contrast / `CVD+`), `GlacierTokens.swift` (Liquid Glass `Material` tokens `.glassEffect()` / `NSVisualEffectView`, Three-Voice typography `Instrument Serif`, `SF Pro` `.monospacedDigit()`, `SF Mono`, spring & haptic tokens), and `GlacierShaderUniforms.metal` (Metal MSL shader uniforms for Firn stipple & Gap Lens).
2. **Linux & Windows GPUI (`apps/desktop/crates/hpm-desktop-theme/`):** Generated `apps/desktop/crates/hpm-desktop-theme/src/glacier_theme.rs` exposing `GlacierTheme` (`gpui::Hsla` pre-verified colors, `FontFeatures` enabling `tnum` + `lnum`, `GlowArbitrator`, Windows 11 Mica/DWM backdrop + Linux Wayland blur with opaque high-contrast fallback, and tiled `RenderImage` Firn stipple assets — zero external CDN fetches).
3. **Android (`apps/android/core-design/`):** Generated `GlacierColorScheme.kt` (Material 3 Expressive mapping), `GlacierTypography.kt` (`fontFeatureSettings = "tnum, lnum"`), `GlanceTheme.kt`, and AGSL `RuntimeShader` uniforms.

---

### 7. Security & Policy Invariant Enforcement (`AGENTS.md`)

1. **`INV-CLI-06` Zero Custody Across All Native Crates & Apps:**
   - `crates/hpm-app-core` SHALL NEVER be added to `WORKSPACE_SIGNER_REACHABLE_ALLOWLIST` in `xtask/src/signer_isolation.rs` — guaranteeing CI fails closed if any PR adds a transitive path to `hpm-exec`, `alloy-signer-local`, or `eth-keystore`.
   - Dedicated CI checks in `.github/workflows/native-apps.yml` SHALL run `cargo tree --all-features --target all -e all --locked` on `integrations/hpm-app-ffi` and `apps/desktop` asserting **zero** occurrences of `hpm-exec`, `alloy-signer-local`, `eth-keystore`, and all 12 `PERMANENTLY_BANNED` crates (`secp256k1`, `alloy-signer-{ledger,trezor,aws,gcp}`, `coins-bip32`, `coins-bip39`, `yubihsm`, `ethers`, `op-revm`, `rhai`, `alloy`).
   - Apple (`apps/apple/`) and Android (`apps/android/`) projects SHALL NEVER embed wallet SDKs that generate, import, or store seed phrases/private keys; external signing happens strictly in the user's chosen external wallet app or hardware device via unsigned EIP-1559 payloads, WalletConnect v2 session requests, OS deep links, or ERC-4527 air-gap QR codes.
2. **`ADR-001` RPC-Only & Zero Telemetry/CDN:** Native apps bundle all fonts and artwork offline, make zero outbound requests to third-party indexers, price feeds, crash reporters, or analytics endpoints, and communicate strictly with user-configured local/self-hosted `hpm-api`, `erpc`, or Reth/Nitro nodes.
3. **`ADR-010` General Arbitrary-Wallet Analytics:** `xtask check-heldout` SHALL scan `crates/hpm-app-core`, `integrations/hpm-app-ffi`, and `apps/{desktop,apple,android}` to enforce zero hardcoded held-out benchmark addresses.
4. **Public Docs Isolation (`AGENTS.md` Rule 6):** Internal specs and ADRs remain strictly under `docs/`; `apps/docs/` never imports internal research paths.

---

### 8. CI Build Matrix & Artifact Targets (`.github/workflows/native-apps.yml` Alignment)

| Job / Target | Runner | Rust / Platform Targets | Headless Graphics & A11y Setup | Outputs / Release Packaging |
| :--- | :--- | :--- | :--- | :--- |
| **Root Core Gates** (`ci.yml`) | `ubuntu-latest` | `x86_64-unknown-linux-gnu` (`crates/hpm-app-core`) | Pure unit/proptest sans-IO tests (`< 1 s`) | `no-dyn`, `check-signer-isolation`, `alloc-budget`, `check-heldout`, `nextest` |
| **Linux Desktop (`apps/desktop`)** | `ubuntu-latest` | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | `setup-linux-display.sh` (Wayland/`Xvfb` + `AT-SPI2` + **Mesa Lavapipe** `lvp_icd.x86_64.json`) | Visual/a11y `report.json` + HTML trace; release `.AppImage` / `.deb` |
| **Windows Desktop (`apps/desktop`)** | `windows-latest` | `x86_64-pc-windows-msvc` | **DirectX 11 WARP** software adapter + **UIA** (`cua-driver`) | Visual/a11y `report.json` + HTML trace; release `.msix` / signed `.exe` |
| **Apple FFI + Suite (`integrations/hpm-app-ffi` + `apps/apple`)** | `macos-15` | `aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim` (`XCFramework`); pure SwiftUI `watchOS` target | `setup-apple-simulators.sh` (`xcrun simctl` deterministic iOS + watchOS simulators, `AXUIElement` macOS, `XCUITest`) | Visual/a11y `report.json` + HTML trace; release universal `.app`/`.dmg` (notarized) + `.ipa` |
| **Android FFI + App (`integrations/hpm-app-ffi` + `apps/android`)** | `ubuntu-latest` (KVM) | `aarch64-linux-android`, `x86_64-linux-android` (`cargo-ndk` -> `.aar`) | `setup-android-emulator.sh` (`adb` demo mode, animation scale `0`, `uiautomator`) | Visual/a11y `report.json` + HTML trace; release signed `.aab` |
| **Cross-Platform Harness & PR Diff Aggregator** | `ubuntu-latest`, `macos-15`, `windows-latest` | `tools/native-harness` (`hpm-native-harness`) | `SyntheticDriver` + platform drivers | Unified sticky PR comment (`<!-- hpm-native-visual-diff -->`) with fork-safe diff PNG previews & offline HTML trace |

---

### 9. Rejected Alternatives & Explicit Re-Evaluation Triggers

| Rejected Alternative | Binding Rationale | Re-Evaluation Trigger |
| :--- | :--- | :--- |
| **Electron / Tauri / React Native** | Permanently banned by project policy and incompatible with `120 Hz` ProMotion, `WidgetKit` (`30 MiB`), `ActivityKit`, `watchOS`, native OS a11y trees, and minimal institutional attack surface. | **None (permanently banned).** |
| **Iced (`0.14`/`0.15`) for `apps/desktop`** | Upstream `iced-rs/iced` Issue `#552` (AccessKit) remains unmerged in `0.14`/`0.15` (breaking WCAG 2.2 AA & `cua-driver` AT-SPI2/UIA E2E tests without adopting COSMIC-coupled `libcosmic`); weaker high-level `FontFeatures` (`tnum`) & IDE code-editor ergonomics than GPUI. | **Designated Fallback:** Re-evaluate ONLY if mainline `iced` ships merged AccessKit across Linux AT-SPI2 + Windows UIA and exposes first-class `FontFeatures` before Desktop GA. |
| **Slint (`1.13–1.17+`)** | GPLv3 open-source license conflicts with HPM's `MIT OR Apache-2.0` permissive distribution; Royalty-Free license is proprietary-only with mandatory `"Made with Slint"` attribution; `.slint` DSL creates friction for live HCL code editing & custom `120 Hz` financial DAGs. | None unless Slint re-licenses permissively under `MIT OR Apache-2.0` (unlikely). |
| **Xilem / Masonry / Vello (`Linebender`)** | Architecturally compelling (`AccessKit` + `Vello` + `Parley`, Apache-2.0), but Xilem & Masonry remain alpha-to-beta in 2026 without production virtualized data grids or IDE-grade code-editor primitives. | Re-evaluate once `masonry >= 0.6` and `xilem >= 0.4` ship stable virtualized table & rich text editor widgets. |
| **Dioxus Native / Blitz (`Dioxus 0.7+`)** | Non-WebView `Taffy`+`Stylo`+`Parley`+`Vello` renderer is promising, but remains early-beta with incomplete editing widgets, Vello GPU driver edge cases, and web-DOM abstractions ill-suited to native desktop/Apple ambient surfaces. | Re-evaluate post-`1.0` if Blitz stabilizes cross-GPU drivers and desktop widget primitives. |
| **Makepad / egui / Floem / GTK4-rs (Relm4)** | Makepad: immature AccessKit + non-native look + small bus factor. egui: immediate-mode CPU burn, unstable a11y IDs, debug-tool look violating `ADR-026`. Floem: smaller ecosystem & incomplete Windows/Wayland polish. Relm4/GTK4: foreign Windows look + heavy LGPL DLL runtime. | None for cross-desktop Linux+Windows. |
| **`swift-bridge` / `Diplomat` / Manual JNI** | `swift-bridge` is Swift-only (forces a separate Android JNI stack); `Diplomat` lacks ergonomic async streaming; hand-rolled C-ABI/JNI carries high memory-safety audit cost vs. `UniFFI 0.31`'s `u64`-handle proc-macro bridge. | None while `UniFFI` remains standard across Swift 6 & Kotlin. |
| **Linking Rust directly into `watchOS`** | `aarch64-apple-watchos` requires Nightly Rust `-Zbuild-std` and duplicates state already synced from iPhone `hpm-app-core`, violating Watch extension size/battery budgets. | Only if Apple Watch requires standalone offline HCL compilation AND `aarch64-apple-watchos` reaches Tier 2 with prebuilt stable `std`. |

---

## Consequences

- **Positive:**
  - Delivers **zero-WebView, `120 Hz` native applications** across all 7 target OSes (macOS, Linux, Windows, iOS, iPadOS, Android, watchOS) including first-class Dynamic Island (`ActivityKit`), `WidgetKit`, macOS `MenuBarExtra`, Liquid Glass, Android `Glance`, and Apple Watch Smart Stack.
  - Centralizes `~75–85%` of application complexity (sans-IO state machines, fail-closed `SignGateState`, `< 5 ms` offline `hpm-hcl::intel` + `hpm-flow` live DAG, localized zero-float formatting, `hpm-api`/SSE/RPC orchestration, external-wallet handoff journal, and deterministic test hooks) inside one root-workspace crate (`crates/hpm-app-core`) guarded by `xtask no-dyn`, `unsafe_code = "forbid"`, `xtask check-signer-isolation`, `xtask alloc-budget`, and `xtask check-heldout`.
  - Guarantees native OS accessibility trees (`AXUIElement`, `AT-SPI2`, `UIA`, `XCUITest`, `uiautomator`) across every platform so WCAG 2.2 AA/AAA and `tools/native-harness` (`SPEC-18`) run with real semantic element tokens rather than fragile pixel heuristics.
  - Protects root workspace build speed and dependency hygiene via `ADR-030`-style standalone workspaces for `integrations/hpm-app-ffi` and `apps/desktop`.
- **Trade-offs:**
  - Maintaining three native view shells (`apps/apple/` SwiftUI, `apps/desktop/` GPUI, `apps/android/` Jetpack Compose) requires Swift, Rust, and Kotlin UI engineering discipline — accepted because `crates/hpm-app-core` + `tokens.native.json` eliminate duplicated business logic and visual drift while unlocking true OS-native ergonomics and Apple/Android ambient surfaces impossible in any single cross-platform toolkit.
  - Tracking GPUI during the 2026 `zed-industries/gpui` vs. `gpui-ce` transition adds dependency-pinning vigilance in `apps/desktop/Cargo.lock`, mitigated by isolating GPUI strictly behind the thin `hpm-desktop-ui` facade and retaining `Iced` as a documented fallback.
  - Running SwiftUI/iOS/watchOS builds and simulators requires `macos-15` CI runners, while Linux GPUI visual tests require Mesa Lavapipe software Vulkan and perceptual SSIM/anti-aliasing tolerances in `hpm-native-harness`.
- **Follow-ups:**
  1. **Milestone N-0 (Foundations):** Land `crates/hpm-app-core` (root workspace + `xtask/alloc-budget.toml` entry + `xtask check-signer-isolation` verification), `tokens.native.json` compiler (`SPEC-16`), and `tools/native-harness` + `.github/workflows/native-apps.yml` (`SPEC-18`).
  2. **Milestone N-1 (FFI & Desktop Alpha):** Land `integrations/hpm-app-ffi` (`UniFFI 0.31` `.xcframework` + `.aar` generation) and `apps/desktop/` (GPUI Linux + Windows shell with AccessKit AT-SPI2/UIA verification in CI).
  3. **Milestone N-2 (Apple Multiplatform Suite):** Land `apps/apple/` (macOS 26 Tahoe, iOS 26, iPadOS 26, `WidgetKit`, `ActivityKit` Dynamic Island, and pure-SwiftUI `watchOS 26` companion over `WatchConnectivity`).
  4. **Milestone N-3 (Android Suite & Cross-Device Continuity):** Land `apps/android/` (Jetpack Compose + Material 3 Expressive + Jetpack Glance) and E2EE cross-device signing handoff (`SPEC-17`).
