# SPEC-17: Native Multi-Device Applications Architecture, Async Signing Orchestration, Ambient Surfaces & User Journeys

- **Spec ID:** `SPEC-17`
- **Status:** `DRAFT-READY` (`2026-12-06` — Normative Multi-Device Architecture & UX Specification; synced 1:1 with Claude Fable 5.2 UX & anti-nagging upgrades in `hpm-app-core` + `hpm-app-ffi`)
- **Owner:** `@journey-architect`
- **Established by:** [ADR-031](../adr/031-native-app-stack-and-architecture.md) (Hybrid Shared Sans-IO Rust Core + Native Platform Shells; ZERO Electron, ZERO React Native, ZERO Tauri)
- **Aligned Specifications & ADRs:**
  - [AGENTS.md](../../AGENTS.md) (`INV-CLI-06` strict signer custody isolation, `ADR-001` RPC-only data plane, `ADR-010` zero hardcoded held-out addresses, public docs isolation)
  - [PRODUCT.md](../../PRODUCT.md) · [DESIGN.md](../../DESIGN.md) · [ADR-026](../adr/026-firn-and-ice-brand-identity.md) · [ADR-027](../adr/027-versioned-offchain-policy-protocol.md) · [ADR-028](../adr/028-declarative-desired-state-model.md) · [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) · [ADR-030](../adr/030-reth-exex-live-simulation-and-state-indexing.md)
  - [SPEC-07](./07-cross-chain-bridging.md) (Durable cross-chain settlement saga, RPC-only `ArrivalVerifier`, `ParallelPreAsync` vs `SequentialSourceFirst`)
  - [SPEC-09](./09-cli-and-api.md) (`hpm-api` REST/SSE/WS contract, RFC 9457 `ProblemDetails`, `Last-Event-ID`, `X-HPM-Session`)
  - [SPEC-12](./12-versioned-policy-and-autocompounding.md) (Versioned off-chain policies, threshold compounding, distribution legs)
  - [SPEC-13](./13-desired-state-engine.md) (Enforcement matrix, `PlanApproval`, fresh-simulation gate, `Pending` state machine, crash recovery & reorgs)
  - [SPEC-14](./14-reth-exex-live-protection-and-onnx.md) (ExEx #1 Sentinel, `HpmPostConditionGuardV2`, two-tier ONNX sidecar, 4-layer anti-bait, zero-custody guardian IPC)
  - [SPEC-16](./16-native-apple-glacier-design-system.md) (66-token `tokens.native.json`, Two-Layer Liquid Glass boundary, Three-Voice typography, 16 custom SF Symbols, physics springs, haptics, `hpm.<surface>.<element>` test IDs)
  - [SPEC-18](./18-native-test-harness-and-visual-ci.md) (`tools/native-harness` CLI, cross-platform drivers, perceptual visual/a11y/motion diffing, `.github/workflows/native-apps.yml`)

---

## 0. Non-Negotiable Architecture & Security Invariants (`INV-NAT-01`–`INV-NAT-08`)

Every desktop, mobile, tablet, wearable, widget, and background extension defined in this specification strictly upholds HPM's repository invariants:

| Invariant | Binding Rule | Enforcement Mechanism |
| :--- | :--- | :--- |
| **`INV-NAT-01`** | **Zero Embedded WebView / JS Shells:** **Electron, React Native, and Tauri are permanently banned.** All 7 targets render natively (`SwiftUI 6 + AppKit/UIKit + Metal` on Apple; `GPUI` `gpui-ce = "0.3"` + `gpui-component` `0.12` on Linux/Windows; `Jetpack Compose + Material 3 Expressive + Glance` on Android). | `ADR-031`, `.github/workflows/native-apps.yml` dependency audit |
| **`INV-NAT-02`** | **Strict Zero Signer Custody (`INV-CLI-06`):** `crates/hpm-app-core`, `integrations/hpm-app-ffi`, `apps/desktop/`, `apps/apple/`, `apps/apple/Watch/`, and `apps/android/` NEVER generate, import, persist, log, or transmit EVM private keys, seed phrases, mnemonics, or keystore passphrases. Signing stops strictly at verified unsigned EIP-1559 payloads, Safe EIP-712 `SafeTx` requests, or external wallet / hardware / ERC-4527 air-gap handoff. | `xtask check-signer-isolation` (root) + `cargo tree` ban checks on `integrations/hpm-app-ffi` & `apps/desktop` |
| **`INV-NAT-03`** | **Zero `unsafe`, Zero `dyn`, Zero Monetary Floats in Core Logic:** `crates/hpm-app-core` lives in root `Cargo.toml` with `#![forbid(unsafe_code)]`, zero `dyn`/`Any`/downcasts, zero non-test `unwrap`/`expect`/`panic!`/`as` casts, zero `f32`/`f64` in financial/TTL/threshold math, and an explicit `xtask/alloc-budget.toml` clone ceiling (`0` non-test clones). `UniFFI` `extern "C"` macros and desktop UI trait objects remain isolated in excluded standalone workspaces (`integrations/hpm-app-ffi`, `apps/desktop`). | `xtask no-dyn`, `cargo clippy --workspace --all-targets -- -D warnings`, `xtask alloc-budget --fail-on-regression` |
| **`INV-NAT-04`** | **Strictly RPC-Only / Self-Hosted Data Plane (`ADR-001`):** Zero third-party indexers, analytics APIs, external simulation services (no Tenderly/Blowfish/Blocknative/Safe Transaction Service), external font CDNs, or third-party crash/telemetry SDKs. All chain state flows exclusively from user-configured local/self-hosted `hpm-api`, `erpc`, and Reth/Nitro ExEx hosts. | `hpm-rpc` endpoint allowlist, offline bundled assets, E2EE self-hosted push relay |
| **`INV-NAT-05`** | **Single Authoritative Fail-Closed Signing Gate:** Every shell renders Export, Copy, Download, and External Wallet Handoff strictly from `hpm-app-core::sign_gate::SignGateState`. Offline backend (`HTTP 503`), expired server-clock-anchored `SimulationCertificate`, `blocks_approval == true` hazard, missing digest, or `HPM_DEMO=1` fixture mode unconditionally locks signing and surfaces an explicit recovery sentence. | `hpm-app-core::sign_gate`, `hpm-native-harness` negative security suites |
| **`INV-NAT-06`** | **Zero Double-Broadcast Across Crashes, Suspension & Reorgs (`SPEC-13` `DSE-006`):** Every external signing handoff writes a durable `redb` (`Durability::Immediate`) `SigningIntentJournal` record BEFORE launching an external wallet or displaying a QR code, and reconciles on-chain nonces / Safe `ExecutionSuccess` logs via `erpc` before permitting any retry. | `hpm-app-core::journal`, `hpm-app-core::signing_handoff`, deterministic failpoint tests |
| **`INV-NAT-07`** | **Zero Hardcoded Held-Out Addresses (`ADR-010`) & Public Docs Isolation:** All portfolio/history journeys work identically for any arbitrary EVM address; zero held-out benchmark addresses appear in code, tests, fixtures, or specs; internal specs stay strictly under `docs/` and never leak into `apps/docs/`. | `xtask check-heldout`, `xtask docs check` |
| **`INV-NAT-08`** | **Zero-PII Ambient & Push Privacy:** APNs/FCM push payloads, iCloud/BLE Handoff metadata, Watch snapshots under wrist-down `.privacySensitive()`, and redacted Widgets NEVER expose raw wallet addresses, USD balances, or strategy details to Apple/Google push relays or shoulder-surfers. | `hpm-app-core::privacy`, E2EE push payload schema, Watch `WatchSnapshotV1` contract |

---

## 1. Complete App Portfolio & Shared Architecture (`hpm-app-core`)

### 1.1 Multi-Device System Topology (`ADR-031` Alignment)

All seven native targets share one headless sans-IO Rust engine (**`crates/hpm-app-core`**) while rendering exclusively through platform-native GPU stacks (`SPEC-16`). Business logic, HCL compiler intelligence (`< 5 ms`), localized zero-float formatting (`en-US` and authentic `de-CH` with `U+2019` grouping and Unicode minus `−` `U+2212`), `SignGateState`, durable unsigned signing journals, and deterministic test hooks are written **once** in Rust.

```mermaid
flowchart TD
    subgraph DataPlane["Local / Self-Hosted RPC-Only Data Plane (ADR-001)"]
        API["crates/hpm-api (Axum HTTP + SSE /v1/events + WS /v1/ws)"]
        ERPC["Local eRPC Gateway (127.0.0.1:4000)"]
        EXEX["Reth / Nitro ExEx Hosts (Sentinel SPEC-14 + Indexer SPEC-15)"]
        EXEC["Isolated hpm-exec Guardian Daemon (INV-CLI-06 Custody Boundary)"]
        ERPC --> API
        EXEX --> API
        EXEX -.->|"UDS ProtectionTriggerIntent (0 Keys)"| EXEC
    end

    subgraph Core["Root Workspace: crates/hpm-app-core (forbid unsafe, 0 dyn, 0 custody)"]
        REDUCER["Pure Sans-IO Reducer: dispatch(AppCommand) -> DispatchBatch"]
        INTEL["intel.rs: Local hpm-hcl::intel + hpm-flow + hpm-registry (< 5 ms)"]
        GATE["sign_gate.rs: Single Fail-Closed SignGateState"]
        HANDOFF["signing_handoff.rs + journal.rs: Durable redb Unsigned Intent Journal"]
        SLICES["ViewModelSnapshot (10 Coarse Slices + SliceRevisions u64)"]
        WATCHPROJ["watch_sync.rs (WatchSnapshotV1 <= 16 KiB) + privacy.rs"]
        REDUCER --> GATE
        REDUCER --> HANDOFF
        REDUCER --> SLICES
        INTEL --> REDUCER
        SLICES --> WATCHPROJ
    end

    subgraph DesktopShell["Isolated Workspace: apps/desktop (Direct Rust Link, 0 FFI)"]
        GPUI["Linux (Wayland/X11 Vulkan) & Windows (DX11): GPUI + gpui-component + AccessKit"]
    end

    subgraph FfiLayer["Isolated Workspace: integrations/hpm-app-ffi (UniFFI 0.31 u64 Handles)"]
        UNIFFI["HpmAppCoreHandle + Tokio Effect Driver + pull-by-revision"]
    end

    subgraph AppleSuite["apps/apple (SwiftUI 6 + AppKit/UIKit + Metal)"]
        MAC["macOS 26 Tahoe (3-Col SplitView + Inspector + MenuBarExtra)"]
        IPAD["iPadOS 26 (Adaptive Stage Manager + Keyboard)"]
        IOS["iOS 26 (Floating TabView + Detent Sheets + ActivityKit + WidgetKit)"]
        WATCH["apps/apple/Watch (Pure SwiftUI watchOS 26, WatchConnectivity)"]
        IOS -->|"WatchSnapshotV1 <= 16 KiB (0 Keys)"| WATCH
    end

    subgraph AndroidSuite["apps/android (Jetpack Compose + M3 Expressive)"]
        DROID["Android 14-16+ (Compose + Glance Widgets + ProgressStyle Live Updates)"]
    end

    subgraph ExternalSigners["External Zero-Custody Signing Boundaries (INV-CLI-06)"]
        WALLETS["Safe Mobile / Rabby / MetaMask / Rainbow / Coinbase / WalletConnect v2"]
        AIRGAP["ERC-4527 Air-Gap QR (Keystone) / Hardware Companion / Passkey Safe Co-Signer"]
    end

    API <-->|"HTTP + SSE Last-Event-ID + WS"| GPUI
    API <-->|"HTTP + SSE Last-Event-ID + WS"| UNIFFI
    Core -->|"In-Process Rust"| GPUI
    Core -->|"Safe Rust API"| UNIFFI
    UNIFFI -->|"Swift 6 XCFramework"| MAC
    UNIFFI -->|"Swift 6 XCFramework"| IPAD
    UNIFFI -->|"Swift 6 XCFramework"| IOS
    UNIFFI -->|"Kotlin/JNI AAR"| DROID
    GPUI -.->|"Unsigned EIP-1559 / SafeTx / HPM-LINK/1"| WALLETS
    IOS -.->|"Universal Link / WC v2 / ERC-4527 QR"| WALLETS
    DROID -.->|"Android Intent / WC v2 / ERC-4527 QR"| WALLETS
    IOS -.->|"ERC-4527 QR / Passkey P-256 Co-Sign"| AIRGAP
    GPUI -.->|"ERC-4527 QR / EIP-6963 Bridge"| AIRGAP
```

### 1.2 Ten Coarse Immutable ViewModel Slices (`hpm-app-core::viewmodel`)

To maintain **`120 Hz` (`<= 8.33 ms` frame budget)** across `200 ms` Base Denim / Optimism Flashblocks ticks and `1,000`-row Fleet scrolling, `ViewModelSnapshot` partitions UI state into **10 independently revisioned slices** (`SliceRevisions` monotonic `u64` counters). A `1 s` TTL tick dirties ONLY `review_rev`; a `200 ms` Sentinel tick dirties ONLY `sentinel_rev`; HCL typing dirties ONLY `score_rev`.

| Slice (`ViewModelSnapshot`) | Dirty Counter | Primary Native Consumers | Key State Fields (Strictly Zero Floats, Zero Keys) |
| :--- | :--- | :--- | :--- |
| **`ReviewSlice`** | `review_rev` | Review Desk, Mobile Review Tab, Export Bar | `verdict` (7-priority `derive_verdict`), `SignGateState`, `SimulationCertificate` TTL (`remaining_secs`, `ttl_band`), Solo & Joint `DualValuation`, `FrictionBreakdown`, Proceeds Bridge waterfall, GuardV2 checks, `UnsignedTxPayload` receipt |
| **`RailMapSlice`** | `rail_map_rev` | Desktop/iPadOS Rail Map, Mobile Steps List | Content-addressed `ExecutionDag` layout hash (`0px` shift on status tick), chain swimlanes, `AtomicBundle` brackets, `AsyncBoundary` diamonds, selected step lowered ABI inspector |
| **`StrataSlice`** | `strata_rev` | Strata Explorer, Inspector Sheet | Recursive `PositionNode` tree (`is_look_through_only` separated from owned `∑`), 4-layer decomposition, 3-segment fixed-zero `StrataMicrobar` (`cost_bps` \| `earned_bps` \| `incentive_bps`, omitting slivers `< 167 bps` / `< 2 px` at `120 px`), `YieldComponentKind` attribution bridge |
| **`FleetSlice`** | `fleet_rev` | Ledger Wall (`520–1,000+` rows), Mobile Positions Tab | Virtualized row index, sort/filter/search query, `"Needs You"` exception queue, shared 4-decade integer log Exit-Gap Ruler (`log_exit_gap_position_bps`: `1bp \| 10bp \| 1% \| 10% \| 100%`), fleet `DualValuation` KPI strip, transparent `in_transit_usdc_display` & `awaiting_wave1_usdc_display` so active bridges never drop Net Realizable visually |
| **`HistorySlice`** | `history_rev` | Historical Analytics (Positions sub-bar) | Arbitrary-address query state, determinate `history.backfill_progress`, dashed mark vs solid realizable series with explicit `Unpriced` gap breaks, aligned bps Exit-Gap strip, pinned `{chain_id -> block_hash}` snapshot, RFC 4180 CSV/JSON export gate |
| **`ScoreSlice`** | `score_rev` | Desktop/iPadOS Strategy Score IDE, Mobile Diff View | Active HCL buffer, `< 5 ms` `hpm-hcl::intel` diagnostics (`E0xxx`–`E9xxx`), machine-applicable quick-fix edits, SHA-256 `ADR-025` protocol catalog (`40` modules / `60` protocols / `150` bindings), unified HCL diff for mobile review |
| **`SentinelSlice`** | `sentinel_rev` | Sentinel Shield Console, Mobile Protection Tab, Watch | Per-chain ExEx liveness (`ETH 12s`, `Base Denim 200ms`, `OP Flashblocks 200ms`, `Arb Nitro 125ms`), `OverlayPin`, active `SentinelAlertView` with 3:14 AM verdict fields (`plain_verdict`, `at_risk_display`, `who_must_act`, `outcome_label`), ONNX Tier A/B verdict + `top_frame_indices`, `ProtectionDecision` (`ΔL` vs `C_total`), 24h griefing budget meter, single-position `PolicyStatusView` (`position_id`, `1h` auto-resume) |
| **`SagaSlice`** | `saga_rev` | Cross-Chain Saga Tracker, Dynamic Island, Watch | Active & historical `BridgeSagaRecord`s (`Wave 0 -> Bridge Transit -> Finality -> Wave 1 Re-Sim/Approval -> Settled`), `ArrivalVerifier` confirmation depth (`k/N`), ETA bounds (`p50`/`p95`), optional `op_stack_phase` (3-sig `Initiate -> Prove -> Finalize` + `ProofInvalidated`), `in_transit_usdc_display` / `awaiting_wave1_usdc_display`, `RecoverableCustodyHold` resume actions |
| **`SigningHandoffSlice`** | `handoff_rev` | External-Wallet Handoff Sheet, Dynamic Island, Desktop Pairing | Active `SigningIntentJournal` record (incl. `CollectingSignatures` multi-sig & plain-English ambiguous states), target transport, internal `plan_id` (`approval_digest`), authentic `wallet_verification: WalletVerificationView` (`Safe`/`Eoa`/`Eip712`/`Passkey`), `co_signer_brief`, `signer_chips`, nonce lease, `expires_at` countdown |
| **`ShellSlice`** | `shell_rev` | Global Shell, Menu Bar / Tray, Widgets, Continuity | Connectivity state (`Online` / `Degraded` / `Offline503`), `onboarding_stage: OnboardingStage` (`< 60 s` first-run flow), `SnapshotPin`, `PrivacyMode`, `Theme`, `Contrast`, `CVD+`, `Locale` (`en-US` / `de-CH`), `GlowArbitrator` token (at most 1 armed element), active paired companion devices, unread notification badge counts |

---

### 1.3 Complete Device Portfolio & Surface Capability Matrix

#### A. Desktop & Laptop Workstations (`macOS 26 Tahoe`, `Linux Wayland/X11`, `Windows 10/11`)

Desktop apps (`apps/apple/` macOS target in SwiftUI 6 + AppKit + Metal; `apps/desktop/` Linux & Windows target in GPUI `gpui-ce = "0.3"` + `gpui-component` `0.12` + AccessKit) are the **full authoring, simulation, fleet-analytics, and institutional command workstations**:

| Capability | Architectural & UX Specification |
| :--- | :--- |
| **1. Strategy Score Studio (Full HCL IDE)** | Native GPU-accelerated code buffer (macOS NSTextView/Metal gutter + syntax overlay; Linux/Windows Zed-grade GPUI buffer) wired directly to `hpm-app-core::intel` (`< 5 ms` synchronous `hpm-hcl::intel` + `hpm-flow` + `hpm-registry`). Monochrome-by-weight Glacier Ink syntax palette (`SPEC-16` §4.4), inline `miette`-parity diagnostic squiggles (`E0xxx`–`E9xxx`), 1-click quick-fix diff preview, side-by-side SHA-256 `ADR-025` Protocol Module Catalog drawer, and `Cmd/Ctrl+Shift+Enter` Compile -> Plan -> Local REVM Simulate pipeline. |
| **2. Live Portfolio, Strata & Fleet Explorer** | 3-column `NavigationSplitView` + collapsible Inspector (`320–440 pt`, Layer A translucent glass over opaque Layer B `surface` cards). Virtualized Ledger Wall scales to `1,000+` positions at `120 Hz` (`<= 8.33 ms`) with log-scale Exit Friction Gap Map; Strata renders continuous 4-layer claim-graph trees (`WETH -> wstETH -> Aerodrome/Beefy -> Pendle`) strictly separating owned `∑` from `is_look_through_only` `"≈ exposure"`. Historical Analytics reconstructs any arbitrary EVM address (`ADR-010`) strictly via `erpc` with honest `Unpriced` gap breaks and deterministic RFC 4180 CSV/JSON audit export. |
| **3. Plan / Simulate / Approve / Execute Cockpit** | Review Desk centers ONE elevated `SignRail` (`SPEC-16` §5.4) below the 7-priority Verdict Hero Band (`glacierField` Clean / Saffron-ruled Caution / 4-sided Garnet Hazard Slab replacing the band on `blocks_approval == true`). Synchronized Lonser Rail Map renders `120 Hz` pan/zoom DAGs with atomic brackets (`⟦ ATOMIC · WEIROLL ⟧`), bridge diamonds, and lowered ABI inspector. Export, Copy, Download JSON, and External Wallet / Phone Handoff share ONE `SignGateState` predicate and verified `POST /v1/execute` (`hpm apply --unsigned-out` for schema 2.0.0). |
| **4. Cross-Chain Saga Tracker** | Dedicated live `PearlChain` view per `RunId`/`SagaId` tracking `ParallelPreAsync` (default) vs `SequentialSourceFirst` waves, RPC-only `ArrivalVerifier` receipts, confirmation depth bars (`Base >= 6` / `ETH >= 2 epochs` or `settle_confirmations`), reorg rollback indicators, and 1-click Wave-1 Fresh REVM Re-Simulation & Re-Approval gate. |
| **5. ExEx Sentinel Shield Console** | Live telemetry across all 4 honest late-2026 chain feeds (`ETH L1 12s mempool`, `Base Denim 200ms canonical`, `OP 200ms Flashblocks`, `Arbitrum One 125ms Nitro PGA`). Displays 7 deterministic triggers, `hpm-kernel::protection_math` integer inequality breakdown (`ΔL` vs `C_total`, `M_tier`, `C_bribe_max`), ONNX Tier A/B class probability bars (`[u16; 8]` bps) + highlighted `top_frame_indices` inside the `HpmInspector` call tree, `HpmPostConditionGuardV2` precondition selectors, rolling 24h griefing budget gauge, and non-custodial **Pause / Resume Policy** controls (authenticated to local `hpm-exec` guardian daemon without holding EVM keys). |
| **6. Menu Bar (`macOS`) & System Tray (`Linux` / `Windows`) Popover** | `340 pt` translucent popover (`MenuBarExtra` `.window` on macOS; StatusNotifierItem D-Bus / Windows `Shell_NotifyIcon` + borderless GPUI popover on Linux/Windows) anchored to `hpm.brand.alpine-peak` template icon (neutral monochrome at rest, `saffron` caution dot, `garnet` octagon badge on critical Sentinel alert). Shows live Sentinel shield status, active Saga ETA, Net Realizable (`tnum` `ink` with 1-click Privacy Redaction), active External Signing countdown, and 1-click **"Open Review Desk"** or **"Hand Off to Phone"**. |
| **7. Offline Read-Only Cache** | Local `redb` read-only cache persists last verified `PortfolioSnapshot`, `Strata` trees, `History` series, `Score` HCL drafts, and `Saga` history. When `hpm-api` or `erpc` disconnects (`HTTP 503` / `HPM-API-OFFLINE`), the app stays 100% browsable offline for auditing and HCL authoring (`intel.rs` runs locally in `< 5 ms`), displays a crisp `Offline · Read-only cache` Snapshot Pin pill, and **unconditionally locks signing** (`SignGateState::LockedOffline`: *"Backend offline — nothing to sign."*). |
| **8. Multi-Window & Workspace Support** | Native multi-window architecture (`WindowGroup` on macOS/iPadOS; multi-window `App::open_window` on GPUI): operators can detach **Strategy Score**, **Review Desk**, **Rail Map**, and **Sentinel Shield** onto separate monitors, all observing one shared `AppCore` instance with synchronized selected-step highlighting and single-glow arbitration (`<= 1` armed `[data-glow]` globally). |

#### B. Mobile & Tablet Apps (`iOS 26`, `iPadOS 26`, `Android 14–16+`)

Mobile apps (`apps/apple/` iOS & iPadOS targets; `apps/android/` Jetpack Compose + Material 3 Expressive) are engineered for **high-trust monitoring, sub-10-second threat triage, cross-device review, and frictionless external-wallet signing**:

| Capability | Phone (`iOS` / `Android` Compact) | Tablet (`iPadOS` Regular / Android Unfolded Foldable) |
| :--- | :--- | :--- |
| **Navigation Shell** | **4 unified primary destinations + Search** (`Review`, `Positions` [Fleet/Strata/History], `Score` [HCL/Rail Map], `Protection` [Sentinel/Sagas] — eliminating the `More` dumping ground!). Single bottom dock inside active Review/Export (never stack a floating export pill above `TabView`); M3 Expressive `NavigationBar` with Predictive Back on Android. | Adaptive `NavigationSplitView` + `.inspector` (Desktop/tablet width classes: `>= 1440 pt` sidebar + inline inspector; `1180–1439 pt` auto-hide sidebar when inspector opens; `< 1180 pt` overlay inspector dismissed via `Esc`); Android `NavigationRail` / `PermanentNavigationDrawer`. |
| **Glanceable Fleet & Position Health** | Editorial Net Realizable (`Ice`) + Firn spread header, `"Needs You"` exception cards, horizontal Health Factor threshold strips, swipe actions (`Pin`, `Strata`, `Silence 1h`, `Hand Off` — NEVER swipe-to-sign!), pull-to-refresh bounded Tier-2 sync. | Multi-column Ledger Wall + side-by-side Strata Inspector + Gap Lens comparator. |
| **Sentinel Live Threat Triage** | Priority alert card showing threat chain/block pin, counterfactual `evm2` `ΔL` vs `C_total`, GuardV2 precondition digest, ONNX Tier B top frame summary, and explicit actions: **Verify & Sign Unwind Externally** (Tier 0), **Monitor Guardian Unwind** (Tier 1/2), **Pause Policy**, or **Hand Off to Mac**. | Full Sentinel Shield console with live call-frame trace inspector and multi-chain ExEx health strip. |
| **Policy Approval & External-Wallet Signing Handoff** | Native detent sheet (`hpm.signing.handoff-sheet`) with pre-flight decoded fields, Tier-2 6-hex `approval_digest` input (clipboard paste enabled per WCAG 3.3.8), 1-tap launch into Safe Mobile / Rabby / MetaMask / Rainbow / Coinbase / Ledger Live / ERC-4527 QR / Passkey Safe co-sign, plus persistent Dynamic Island / Android Live Update countdown while inside the wallet app. | Same zero-custody signing sheet + side-by-side unsigned EIP-1559 JSON ledger view and hardware keyboard shortcuts (`Cmd+Enter`, `Cmd+Shift+C`). |
| **Cross-Chain Saga Monitoring** | Vertical `PearlChain` progress feed with RPC confirmation counters, bridge ETA progress bar, and 1-tap **Re-Simulate & Approve Wave 1** gate upon `SettledReserved`. | Split view showing live Saga timeline beside destination Rail Map DAG. |
| **Read-Only HCL Diff & Simulation Review** | Clean unified HCL strategy diff (changed resources `+` / `~` / `-` / `-/+`, provider SHA-256 pins, enforcement modes, reversibility labels) + full Simulation Report & Firn-vs-Ice Comparator — **read-only authoring by default on phones** to prevent fat-finger strategy typos, with 1-tap Handoff to Mac/Desktop for editing. | Read-only review by default; opt-in full Strategy Score editing unlocked when hardware keyboard is attached (`iPadOS` + `Cmd+1..5` shortcuts). |

#### C. Complementary Wearable (`watchOS 26` — `apps/apple/Watch/`)

Built in **100% pure SwiftUI 6** (zero Rust watchOS nightly toolchain, zero key storage, fed via `WatchSnapshotV1` `<= 16 KiB` over `WatchConnectivity` / App Group):

- **Glanceable Portfolio & Sentinel Shield:** True `#000000` edge-to-edge bezel housing crisp `glacierSurface` (`#21151e`) cards for Sentinel Shield status, Active Saga ETA, and Net Realizable / Min Health Factor (automatically redacted to `••••` when wrist is lowered via `.privacySensitive()`).
- **Smart Stack & Watch Face Complications:** Live relevance-scored Smart Stack widgets (auto-elevating active bridges, signing countdowns, and Sentinel alerts) plus all 4 Watch Face complication families (`accessoryCircular`, `accessoryCorner`, `accessoryRectangular`, `accessoryInline`).
- **Digital Crown Navigation & Double Tap Safety:** Digital Crown scrolls cards and scrubs timeline checkpoints with crisp `haptic.tick` (`.click`) detents. **Double Tap** (`.handGestureShortcut(.primaryAction)`) **ALWAYS** means **"advance / open detail / 1-tap Handoff"** — it is **NEVER** bound to `SilencePassiveAlert`, and enforces a **`1,000 ms` lockout guard** after any alert arrives. Silencing requires an explicit tap + 6-second undo.
- **Haptic Severity Escalation:** Strictly tiered `WKInterfaceDevice` textures (`haptic.tick` `.click` -> `haptic.sentinel_warning` `.notification` -> `haptic.urgent_threat` `.failure` + exponential action-required repeat backoff `[15, 45, 120, 300] s`, cancelled immediately on cross-device ack `< 2 s` and **empty** when Guardian is handling the event -> `haptic.settlement_complete` `.success`).
- **Strict Zero-Custody Guardrails (`INV-CLI-06`):**
  1. Watch **NEVER** holds EVM private keys, seeds, passkey signing credentials for fund movement, or raw unsigned broadcast capabilities.
  2. Watch **NEVER** signs, approves, or broadcasts any value-moving transaction (`SignGateState` on Watch is strictly `ReadOnlyCompanion`).
  3. **Closed Enum of Permitted Watch Actions (`WatchActionIntent`):**
     - `SilencePassiveAlert { alert_id, duration_secs }` (explicit tap + 6s undo only; NEVER Double Tap)
     - `AcknowledgeSentinelEvent { event_id }` (marks operator awareness, silences repeat wrist backoff immediately via `< 2 s` cross-device sync; note `Acknowledge != Handled` for action-required `Critical`!)
     - `PauseAutomationPolicy { policy_id, pause_ttl_secs, capability }` — **fail-safe disarm ONLY!** Uses a narrow, revocable, HMAC-SHA256 `PolicyPauseCapability` strictly scoped to **one single `position_id`** (wildcards `"*"`/`"all"` and comma lists rejected fail-closed!), defaulting to **`DEFAULT_PAUSE_DURATION_SECS = 3_600` (`1 h` auto-resume, cap `24 h`)**, and guaranteeing **`cancels_in_flight_tx() == false`** (never cancels an already-sent rescue transaction; recall is a separate action!). Mathematically incapable of resuming, modifying recipients, weakening mandates, or signing any transaction.
     - `HandoffToCompanion { activity_type, entity_id }` — triggers `NSUserActivity` to open the full Review Desk / Sentinel Triage screen on paired iPhone or Mac.

---

## 2. Distinct Taxonomy Namespaces & Sync/Async Action Architecture

To eliminate the colliding `"Tier N"` numbering schemes across latency, notifications, confirmation strength, and custody, `hpm-app-core` defines **four distinct, non-overlapping enum namespaces**:

| Namespace (`hpm-app-core`) | Replaces Legacy Label | Canonical Variants |
| :--- | :--- | :--- |
| **`LatencyClass`** | Action "Tier 1–4" | `InstantSync` (`< 16 ms`) · `BoundedShortAsync` (`100 ms–3 s`) · `ExternalSigningAsync` (`5 s–24 h`) · `LongRunningCrossChainAsync` (`1 m–7 d`) |
| **`AlertLevel`** *(alias of `NotificationTier`)* | Push "Tier 0–4" | `Silent` · `Passive` · `Active` · `TimeSensitive` · `CriticalShield` |
| **`ConfirmationGate`** | Approval "Tier" | `SingleTap` · `HoldToArm` (`720 ms` press; accessible button for AT) · `ExternalWalletSignature` · `MultiSigThreshold` (`k`-of-`n`) |
| **`CustodyMode`** | Sentinel "Tier 0–2" | `ManualExternalOnly` · `ScopedSessionVault` · `IsolatedGuardianDaemon` |

Every user action and system event in HPM native apps belongs to **exactly one [`LatencyClass`]**. Misclassifying an action (e.g., putting a spinner on an `InstantSync` edit, or allowing optimistic UI on an `ExternalSigningAsync` monetary sign) is a specification violation.

| Tier | Latency Envelope | Representative HPM Operations | Thread / Runtime Boundary | Loading & Feedback Pattern | Failure & Cancellation Contract |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Instant Sync** | **`< 16 ms`** (target `<= 8.33 ms`, `120 Hz`) | HCL parse/lint/autocomplete (`intel.rs` `< 5 ms`), cached Fleet sort/filter (`1,000+` rows), local HCL diff, `PrivacyMode` / `CVD+` / `Theme` / `Locale` toggle, Strata expand, Rail Map pan/zoom | Synchronous pure `AppCore::reduce` (off-UI actor hop `< 1 ms` on FFI, direct in-process on GPUI) | **Zero spinners, zero flashes, zero layout shift (`<= 1 px`)**; immediate `motion.snappy` or `0ms` swap | Pure deterministic; cannot fail with network error; **monetary state NEVER mutates optimistically** |
| **Tier 2: Bounded Short Async** | **`100 ms – 3 s`** | Pinned block snapshot refresh (`erpc` Multicall3), local `evm2` REVM simulation (`POST /v1/simulate`), convex route solve (`POST /v1/plan`), GuardV2 pre/post-condition check, History checkpoint pin | Tokio `AppEffect` worker pool with monotonic `request_seq` + structured cancellation | Stale-while-revalidate (read views ONLY) + **Block-Pin Freshness Pill** + calm tonal shimmer (`well` -> `surface`) + inline determinate fraction bar | Structured cancel on supersede/back-nav; stale responses dropped; inline RFC 9457 `ProblemDetails` retry; **stale data NEVER arms `SignGateState`** |
| **Tier 3: External-App & Hardware Signing Async** | **`5 s – 5 m`** (up to `24 h` Safe multi-sig) | WalletConnect v2 / Safe Mobile / Rabby / MetaMask / Rainbow / Coinbase / Ledger Live / ERC-4527 Keystone QR / Passkey Safe co-signer / `HPM-LINK/1` Desktop-to-Phone handoff | Durable `redb` `SigningIntentJournal` (`Durability::Immediate`) + OS background survival + `ActivityKit` / Android Live Update | Pre-flight clear-signing sheet -> persistent **Dynamic Island / Status Chip countdown + 6-hex `approval_digest`** visible over wallet app -> `motion.seal` upon verified receipt | Survives iOS suspension/Jetsam & Android process kill; **reconciles on-chain nonce / Safe logs via `erpc` before ANY retry -> zero double-broadcast!** |
| **Tier 4: Long-Running Multi-Block & Cross-Chain Async** | **`1 m – 24 h+`** (up to `7 d` canonical L2->L1) | Cross-chain Bridge Saga (`Wave 0 -> Bridge -> Finality -> Wave 1 Re-Sim & Re-Approval`), Makina `finalizationDelay` / timelocks, autonomous Sentinel Guardian unwinds, chain reorgs | Durable `hpm-api` / `state.redb` saga + resumable SSE `Last-Event-ID` + E2EE silent/tiered push + `BGAppRefreshTask` / `WorkManager` | Persistent `PearlChain` tracker + Dynamic Island / Android `ProgressStyle` + Watch Smart Stack + **5-tier non-bothering notifications** | Reorg rollback reverts `DestObservedUnfinalized -> SourceConfirmed` cleanly; Wave 1 ALWAYS pauses for fresh `evm2` re-sim & explicit re-approval (`SPEC-07 §6.2`) |

### 2.1 Tier 1 — Instant Sync (`< 16 ms`, `120 Hz` Zero-Jank Rules)

- **Zero Main-Thread I/O:** Neither SwiftUI `@MainActor`, GPUI UI thread, nor Android Main Looper ever executes disk fsync, JSON-RPC calls, or HCL compilation blocking `> 5 ms`. `analyze_hcl_sync` runs against cached BLAKE3 AST/module tables (`hpm-app-core::intel`) in `1–4 ms` p99 (`< 16 ms` ceiling even on 1,000-line HCL strategies).
- **Coarse Slice Isolation:** Each `AppCommand` increments only the affected `SliceRevisions` counter(s). Filtering 1,000 positions in `FleetSlice` never re-evaluates `ReviewSlice`, `RailMapSlice`, or `SentinelSlice`.
- **Zero Optimistic Financial Lying & `SPEC-16` Spring Parity:** UI chrome controls (sidebar collapse, filter chip, privacy redaction `••••`, tab switch) update instantaneously via `motion.snappy` (`Spring(duration: 0.24, bounce: 0.05)`, `ζ = 0.95` per `SPEC-16 §6.1`). Spatial sheet/inspector reveals use `motion.smooth` (`Spring(duration: 0.36, bounce: 0.0)`, `ζ = 1.00`), and `motion.bouncy` (`Spring(duration: 0.42, bounce: 0.22)`, `ζ = 0.78`) is rationed strictly to Dynamic Island morphs and freshly settled Saga arrival. Financial balances, allowances, health factors, and transaction statuses NEVER fake optimistic success — they render strictly observed pinned-block state or explicit `"Pending inclusion"` badges (`hpm.status.live`).

### 2.2 Tier 2 — Bounded Short Async (`100 ms–3 s` Architecture)

1. **Structured Cancellation & Superseding:** Every Tier-2 `AppEffect::ApiRequest` carries a monotonically increasing `(slot_key, request_seq: u64)` tuple. If the operator edits HCL or switches base currency while a previous `POST /v1/simulate` is in flight, `AppCore` emits `AppEffect::CancelRequest(prev_seq)` and drops any late-arriving response with `resp.seq < latest_seq[slot_key]`.
2. **Stale-While-Revalidate (SWR) vs Signing Safety Split:**
- **Review Desk (`ReviewSlice`):** The instant any HCL input, block pin, or simulation changes, `SignGateState` immediately transitions to `LockedMissingDigest` (pending fresh simulation) or `LockedExpired` (if pin age exceeds `MAX_GATE_AGE_SECS = 120 s` or `now > expires_at`) until the fresh local `evm2` REVM simulation completes and issues a new `SimulationCertificate` (triggering `motion.seal` + `haptic.approval_sealed`).
- **Stale-While-Revalidate (SWR) on Read Surfaces (`Fleet`, `Strata`, `History`):** Keep rendering the last verified pinned snapshot during refresh while updating the toolbar **Block-Pin Freshness Pill** (`#54,218,400 · Base · Refreshing…`). Zero white-screen flash, zero jarring spinner modal.
- **Exact 6-State `SignGateState` Contract (`ADR-031 §2.2`):** `LockedOffline` | `LockedHazard { reasons }` | `LockedExpired` | `LockedMissingDigest` | `LockedDemoMode` | `Armed { execution_id, approval_digest, expires_at_unix_ms, ttl_band }`. Every shell reads this single enum without adding divergent local predicates.
3. **Block-Pin Freshness & Progressive Shimmer:**
   - Every view pins its exact `(chain_id, block_number, block_hash, observed_at_unix_ms)`.
   - Freshness pill tone: neutral `ink-2` (`< 30s`), quiet `ink-3` (`30s–119s`), `saffronInk` + `hpm.status.caution` (`>= 120s`, matching `MAX_GATE_AGE_SECS` in `SPEC-13 §3.3`), `garnetInk` (`Offline503` or `E7103` unsupported upgrade).
   - Empty initial loads use calm tonal skeleton rows (`well` -> `surface` 1.2s opacity breath, disabled under Reduce Motion); bounded multi-step loads (e.g., History archive backfill) render the determinate Fraction Progress Bar (`completed / total checkpoints · ETA`).
4. **Inline RFC 9457 Retry:** Transient failures (`503`, `E5xxx` RPC timeout, `E6020` bridge corridor) surface inline inside the affected editorial section with the exact `DiagCode`, human-readable cause, and a 1-tap `Retry` ghost button — never an alert modal blocking navigation.

### 2.3 Tier 3 — External-App & Hardware Signing Async (`5 s–5 m`)

Because `INV-CLI-06` forbids key custody inside HPM native apps, Tier-3 signing orchestration is a **first-class distributed systems protocol** spanning HPM, the mobile/desktop OS lifecycle, external wallet applications, hardware devices, and on-chain nonce truth.

#### 2.3.1 Supported Zero-Custody Signer Transports

| Transport (`ExternalSignerTransport`) | Supported Wallets / Devices | Payload Format | Primary Platforms | Verification & Custody Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **`WalletConnectV2`** | **Safe{Mobile}, Rabby, MetaMask, Rainbow, Coinbase Wallet, Ledger Live** | Encrypted JSON-RPC over WC v2 Relay with **Mailbox buffering** (`eth_signTransaction` preferred when supported; `eth_sendTransaction` with post-broadcast byte check; `eth_signTypedData_v4` for Safe EIP-712 `SafeTx`; EIP-5792 `wallet_sendCalls` where verified) | iOS, iPadOS, Android, macOS, Linux, Windows | Extended session request `expiry` (up to `1,800 s` EOA / `86,400 s` Safe matching `SPEC-13 §3.2`); universal-link deep switch passes only session topic/request ID (never huge calldata in URL query strings). |
| **`DesktopEip6963Bridge`** | Browser extensions (**Rabby, MetaMask, Frame**) on workstation | Localhost loopback (`127.0.0.1`, ephemeral CSRF token + `approval_digest` verification) opening minimal local handoff trigger or Frame native IPC (`127.0.0.1:1248`) | macOS, Linux, Windows | Zero embedded WebView inside HPM; extension signs and returns signed raw tx or tx hash verified byte-for-byte against `ExecutionId`. |
| **`Erc4527AirGapQr`** | **Keystone**, AirGap Vault, offline hardware signers | **ERC-4527** animated Fountain-code BC-UR `ur:eth-sign-request` (`CBOR` with `sign-data-bytes`, `data-type` = typed EIP-1559 tx `4` or EIP-712 `2`, `chain-id`, `request-id`) -> camera scan of `ur:eth-signature` | iOS, iPadOS, Android, macOS, Linux, Windows | **100% air-gapped!** Signed bytes returned to HPM are verified via `simulate_signed` before broadcast (`SPEC-13 §3.3 step 6`). Zero network exposure of keys. |
| **`ExternalHardwareBridge`** | **Ledger** (via Ledger Live deep link / BLE companion), **Trezor** (via Trezor Suite bridge), **HSM / Web3Signer** (local UDS/mTLS) | Unsigned EIP-1559 RLP / EIP-712 SafeTx + clear-signing metadata | macOS, Linux, Windows, iOS, Android | **Zero banned crates** (`alloy-signer-ledger`, `alloy-signer-trezor`, `yubihsm` remain permanently banned in `Cargo.toml` / `deny.toml` per `SPEC-09 §3.2` & `ADR-031`). |
| **`PasskeySafeCosigner`** | **Apple Secure Enclave / Android StrongBox** (`ASAuthorizationController` / `CredentialManager`) strictly as **1 of M Safe contract co-signers** (`RIP-7212` `P-256` / `SafeWebAuthnSharedSigner`) | WebAuthn assertion over `challenge = safeTxHash` (EIP-712 domain-separated Safe transaction hash) | macOS, iOS, iPadOS, Android | HPM NEVER sees or exports any private key; OS biometric hardware signs ONLY the `safeTxHash` challenge; signature joins M-of-N `SafeSigningRequest` (`SPEC-13 §3.4`) and executes ONLY inside a `HpmPostConditionGuardV2`-guarded Safe batch. |
| **`CrossDeviceHpmLink`** | Linux/Windows GPUI Desktop -> iPhone/Android Mobile Wallet (`HPM-LINK/1`, §4.2) | E2EE `XChaCha20-Poly1305` `SigningHandoffEnvelope` over local mDNS LAN or operator self-hosted relay | Linux/Windows Desktop <-> iOS/Android | Moves the verified unsigned payload to the operator's phone so they can sign in Safe Mobile / Rabby while Desktop mirrors live status. |

#### 2.3.2 Exact OS Lifecycle Implications & Crash-Proof Journal Protocol

1. **Write-Ahead Durable Intent Journal BEFORE Context Switch (`SPEC-13 §4.2` Parity):**
   - Prior to calling `UIApplication.shared.open(...)` (iOS), `startActivity(...)` (Android), rendering an ERC-4527 QR, or pushing over `HPM-LINK/1`, `hpm-app-core` commits a `SigningIntentJournal` record to local `redb` (`Durability::Immediate`):
     - `intent_id: B256`, `run_id: B256` (= `PlanApproval` digest), `execution_id: B256`, `approval_digest: B256`, `chain_id: u64`, `holder: Address`, `submitter: Address`, `nonce: u64`, `safe_tx_hash: Option<B256>`, `expected_raw_calldata_keccak: B256`, `max_fee_ceiling_wei: u128`, `gas_ceiling: u64`, `expires_at_unix_ms: u64`, `transport: ExternalSignerTransport`, `wc_topic_and_req_id: Option<(String, u64)>`, `exported_at_block: u64`, `status: ExportedAwaitingExternalSign`.
   - Simultaneously, `hpm-api` records `Pending::Exported { nonce, exported_at_block }` in `state.redb` (`SPEC-13 §4.3`).
2. **iOS Suspension, `BGTaskScheduler` & Jetsam Survival:**
   - Switching to Safe/Rabby/MetaMask puts HPM into iOS background suspension within `5–30 s`. Calling `UIApplication.beginBackgroundTask` protects only the initial WC v2 relay publish handshake (`~25 s` max).
   - **Never rely on an in-memory WebSocket surviving app switch!** Instead:
     1. Start the **External-Wallet Signing Handoff Live Activity** (`HpmSigningHandoffActivityAttributes`, §3.1.3) while still in the foreground, displaying the 6-hex `approval_digest`, target wallet, and `Text(timerInterval:)` hardware countdown right in the Dynamic Island *above* Safe/Rabby/MetaMask.
     2. Register a `BGAppRefreshTask` (`org.hpm.glacier.signing-reconcile`) and rely on **WalletConnect v2 Relay Mailboxes** + silent E2EE APNs wakeup from operator `hpm-api` (if the tx lands on-chain directly via wallet broadcast!).
     3. If iOS Jetsam terminates HPM during a 3-minute Safe Mobile review, returning via Universal Link (`hpm://sign-return?intent=<id>`) or tapping the Dynamic Island cold-boots `AppCore`, loads `SigningIntentJournal` from `redb`, reconnects the WC v2 mailbox, AND queries `erpc` for nonce/receipt state before rendering the sheet!
3. **Android Activity Lifecycle & OEM Process-Killer Survival:**
   - Commit `SigningIntentJournal` to `redb` + store `active_intent_id` in `SavedStateHandle` before launching the wallet `Intent`.
   - During the bounded active handoff window (`<= 5 min` EOA, bounded while awaiting callback), promote an Android 16 **`Notification.ProgressStyle` Live Update** paired with a short-lived `FOREGROUND_SERVICE_DATA_SYNC` / `CONNECTED_DEVICE` notification displaying the 6-hex `approval_digest` + TTL countdown chip in the status bar. On process death/recreation, `HpmCoreRepository` hydrates `redb` and reconciles mailbox + `erpc` identically to iOS.
4. **Pre-Flight Wallet-Visible Verification (`WalletVerificationView`) & Honest TTL Expiry:**
   - **External wallets NEVER compute or display HPM's internal BLAKE3 `approval_digest`!** Inside HPM, `approval_digest` is demoted to **`Plan ID`** (`plan_id`) for internal audit binding. `"What your wallet will show"` renders strictly authentic wallet-visible fields via `WalletVerificationView`:
     - `Safe { safe_tx_hash, to_short, nonce, operation_label }` (matches Safe Mobile / Safe Web / Ledger clear-signing verbatim with fixed proposed nonce)
     - `Eoa { to_short, nonce, value_display, method_label }` (matches Rabby / MetaMask / Rainbow / Frame)
     - `Eip712 { domain_hash, message_hash }`
     - `Passkey { rp_id, challenge_short }`
   - When the user enters Safe/Rabby/MetaMask, the Dynamic Island / Android status-bar chip pins the compact wallet-visible token (`<= 5` chars in compact slots — zero ellipsized hex!) + live TTL clock, while **Apple Watch acts as a physical second screen** displaying the large grouped `safeTxHash` / `to + nonce` side-by-side so zero app switching is required.
   - **Honest HPM-Side TTL Caveat:** Expiring an intent in HPM does **NOT** void a pending signature request still open inside an external wallet app (e.g., Rabby at minute 40). On-chain safety relies on transaction `deadline` / `HpmPostConditionGuardV2`, and expired UI copy explicitly instructs operators to dismiss any open prompt inside their wallet before creating a fresh quote.

#### 2.3.3 Tier-3 External Signing & Zero Double-Broadcast State Machine

```mermaid
stateDiagram-v2
    [*] --> PreflightCertified: SignGateState == Armed (fresh evm2 cert)
    PreflightCertified --> DigestConfirmed: User verifies 6-hex approval_digest
    DigestConfirmed --> JournaledExported: ACID redb write + state.redb Pending Exported + Start Live Activity
    JournaledExported --> InExternalWallet: Deep link / WC v2 / ERC-4527 QR / HPM-LINK/1

    InExternalWallet --> SignedBytesReturned: Wallet returns raw signed tx or Safe OwnerSignature
    InExternalWallet --> WalletBroadcastTxHash: Wallet broadcasts directly and returns tx_hash
    InExternalWallet --> ReconcilingOnChain: User returns early / Process killed / WC timeout / Rejected
    InExternalWallet --> ExpiredLocked: Clock or gate block passes expires_at (E8101)

    SignedBytesReturned --> GateSimSigned: Fresh gate block G + simulate_signed + fee/gas ceiling check (E8104)
    GateSimSigned --> BroadcastTracked: Match verified -> journal Reserved + broadcast ONCE
    GateSimSigned --> AbortedGateFailed: Drift or ceiling breach (E8102 / E8104) -> NEVER broadcast

    WalletBroadcastTxHash --> VerifyBroadcastBytes: erpc eth_getTransactionByHash matches ExecutionId
    VerifyBroadcastBytes --> BroadcastTracked: Exact byte match -> track inclusion (0 re-broadcast!)
    VerifyBroadcastBytes --> DroppedMismatch: Bytes differ -> Abort run fail-closed

    ReconcilingOnChain --> BroadcastTracked: find_tx_by_nonce or Safe log finds matching tx
    ReconcilingOnChain --> DroppedNonceConsumed: Nonce consumed by different tx -> Abort + Re-plan
    ReconcilingOnChain --> RejectedClean: On-chain nonce STILL unused AND wallet rejected / abandoned
    ReconcilingOnChain --> ExpiredLocked: Nonce unused AND now > expires_at

    RejectedClean --> PreflightCertified: Cert still fresh -> Retry cleanly (0 double-broadcast)
    RejectedClean --> RepriceOrResim: Fee/market drifted -> Fresh Tier-2 re-sim required

    ExpiredLocked --> CancelNonceOffered: EOA unconfirmed tx at nonce -> 0-value self-send cancel option
    ExpiredLocked --> SafeLeaseTracked: Safe GuardV2 deadline reverts on-chain / offer reject-safe-nonce

    BroadcastTracked --> IncludedConfirmed: Canonical receipt status=1 + depth >= settle_confirmations
    BroadcastTracked --> RevertedAborted: Canonical receipt status=0 -> Abort + Re-plan
    IncludedConfirmed --> SettledSealed: haptic.settlement_complete + End Live Activity
```

**Ironclad Zero Double-Broadcast Law:** HPM **NEVER** re-opens a signing prompt or re-broadcasts for an `Exported` intent until `ReconcilingOnChain` confirms via `erpc` that:
- *(EOA)* `eth_getTransactionCount(submitter, pending) == leased_nonce` AND `eth_getTransactionByHash` is null for any previously seen hash AND `find_tx_by_nonce` finds no mined tx at `leased_nonce`;
- *(Safe)* `safe.nonce() == leased_safe_nonce` AND no `ExecutionSuccess`/`ExecutionFailure` event for `safeTxHash` exists since `exported_at_block`.
If a tx with identical bytes was already broadcast by the wallet (even if the user killed the wallet app immediately after tapping Confirm!), HPM seamlessly attaches to that live transaction (`BroadcastTracked`) instead of prompting a second signature!

#### 2.3.4 Multi-Sig `CollectingSignatures` & Plain-English Ambiguous States (`hpm-app-core::signing_journal`)

Single-sitting execution assumptions fail for `M-of-N` Safe treasuries. `SigningIntentStatus` extends the core 7 states with explicit multi-sig and plain-English reconciliation variants (remaining strictly `Copy` via 32-byte hex-serialized `B256`):

| Variant (`SigningIntentStatus`) | Blocks Retry? | Plain-English UI Copy (`plain_english_label()`) | Notes |
| :--- | :---: | :--- | :--- |
| `SignatureObserved { signed_count, threshold }` | Yes | `"Signature recorded (k of n)"` | Intermediate Safe owner confirmation |
| `CollectingSignatures { signed_count, threshold, shelf_life_unix_ms }` | Yes | `"Waiting for co-signers (k of n signed)"` | Paired with `CoSignerBrief` (`safe_url`, `plain_summary`, `safe_tx_hash`, `domain_hash`, `message_hash`, `fixed_nonce`, `shelf_life_unix_ms`) + `SignerSignatureChip` (`●○` pips); allows explicit same-nonce replacement |
| `ThresholdMet { signed_count, threshold }` | Yes | `"Ready to submit (k of n signed)"` | All required signatures collected |
| `ShelfLifeExpired` | No | `"Co-signing window expired — create a fresh proposal"` | Allows same-nonce replacement/rejection |
| `SupersededAtNonce` | No | `"Replaced by a newer transaction at this nonce"` | Terminal; re-plan at next nonce |
| `RejectedOnChain` | No | `"Rejected on-chain at this nonce"` | Terminal Safe on-chain rejection tx |
| `OutcomeUnknownPendingRpc` | Yes | `"Can't tell yet — waiting on node"` | Fail-closed during RPC uncertainty; zero jargon |
| `NonceConsumedByExternalTx { observed_tx_hash: B256 }` | No | `"A different transaction used this nonce"` | Preserves exact 32-byte conflicting tx hash |
| `BroadcastStuckInMempool { is_still_safe }` | Yes | `"Waiting in mempool — funds remain safe"` / `"Delayed in mempool — check deadline or speed up"` | Offers explicit same-nonce speed-up/cancel |

### 2.4 Tier 4 — Long-Running Multi-Block & Cross-Chain Async (`1 m–24 h+`)

1. **Cross-Chain Wave Lifecycle (`SPEC-07` Parity):**
   - **Wave 0:** Executes Chain A atomic bundle + bridge deposit (plus independent Pre-Async Chain B bundles under `ParallelPreAsync` default when all 5 GPT-6.2 isolation preconditions pass).
   - **Async Bridge Transit (`AsyncBoundary`):** `hpm-bridge::ArrivalVerifier` tracks destination chain strictly via `erpc` (`AcrossV3` `4–45s`, `Relay` `3–45s`, `SuperchainERC20` `2–6s`, `CctpV2` Fast `10–90s` / Standard `13–19m`, `StargateV2` `30s–10m`, `ChainlinkCcip` `15–35m`, `Everclear` `5–45m`, `NativeOpStack` L1->L2 `2–3m` / L2->L1 `7d` challenge window). Native apps NEVER poll bridge explorer REST APIs (`ADR-001`).
   - **Reorg Guard:** `DestObservedUnfinalized` records `(dst_block_number, dst_block_hash)` and waits for adapter finality (`Base >= 6` blocks / `ETH >= 2` epochs / `settle_confirmations`). If reorged, the saga cleanly reverts to `SourceConfirmed` (surfacing a calm `saffron` pill `"Destination reorg detected — awaiting canonical fill"` without scaring the user into double-bridging).
   - **Wave 1 Mandatory Re-Simulation & Re-Approval Gate:** Upon `SettledReserved { actual_delivered_amount, dst_block_hash }`, `hpm-api` refreshes destination pool state, re-sizes downstream swaps from `actual_delivered_amount`, simulates locally in `evm2`, and sends an `AlertLevel::Active` notification (`"Base USDC arrived — review & approve Wave 1"`). Wave 1 NEVER auto-executes! If declined or expired, funds rest safely in `RecoverableCustodyHold`.
   - **Transparent In-Transit Balance Accounting:** `FleetSlice` and `SagaSlice` both publish `in_transit_usdc_display` (`Wave0Pending` / `SourceConfirmed` / `DestObservedUnfinalized`) and `awaiting_wave1_usdc_display` (`SettledReserved` / `Wave1ResimRequired` / `Wave1Approved` / `RecoverableCustodyHold`), respecting `Locale` and `PrivacyMode` (`•••• USDC`), so Net Realizable **never** appears to drop by `−$50,000` mid-bridge!
   - **Long-Horizon `> 8 h` Live Activity Self-Parking (`ACTIVITY_KIT_SELF_PARK_SECS = 27_000`):** Apple terminates ActivityKit Live Activities at `8 h`. `classify_live_activity_horizon(started_at_unix_ms, now_unix_ms, remaining_eta_secs)` (re-exported via UniFFI `classify_saga_horizon_json`) partitions sagas deterministically:
     - `ActiveIsland`: total elapsed + ETA `<= 27,000 s` (`7h30m`).
     - `ParkBeforeCutoff { park_at_unix_ms, park_reason }`: `> 7h30m` and `<= 24 h` (or elapsed `>= 7h30m`) — self-parks gracefully at `7h30m` into Widget + local offline milestone notification before OS termination!
     - `MultiDayWidget { milestone_unix_ms }`: `> 86,400 s` (`24 h`, e.g., 7-day canonical withdrawals) — skips Live Activity completely and renders Widget day-ring + scheduled offline reminder.
   - **OP Stack 3-Signature Canonical Withdrawal (`OpStackWithdrawalPhase`):** Canonical L2 -> L1 withdrawals (`604,800 s` / 7-day challenge window) are modeled as **three distinct signatures** rather than a single bridge wait: `Initiate` (L2 Sig 1) -> `Prove` (L1 Sig 2) -> `Finalize` (L1 Sig 3), with explicit fault-dispute recovery `Prove -> ProofInvalidated -> Prove`.
2. **Timelocks & Autonomous Sentinel Unwinds:**
   - Makina `requestRedeem` -> `finalizationDelay` -> `claimAssets` schedules a local silent calendar/reminder milestone and transitions to `AlertLevel::Active` only when `claimAssets` becomes executable.
   - Autonomous Sentinel Guardian unwinds (`CustodyMode::ScopedSessionVault` / `IsolatedGuardianDaemon`) stream live state (`ThreatDetected -> Evm2Verified -> IntentDispatched -> Included -> Settled`) directly from `hpm-api` SSE to Desktop, Mobile Dynamic Island / Live Update, and Apple Watch.
3. **Privacy-Preserving Push & ActivityKit Zero-PII Rule:**
   - Operated strictly via the operator's own self-hosted `hpm-api` push relay (APNs HTTP/2 / FCM / UnifiedPush on de-Googled Android).
   - **ActivityKit Remote Push Caveat:** iOS **Live Activity APNs pushes bypass `UNNotificationServiceExtension` E2EE decryption** and are delivered directly to the OS. Therefore Live Activity push payloads MUST carry **strictly zero-PII opaque codes/status enums** (zero addresses, zero fiat/token amounts, zero strategy names) without relying on notification-service-extension decryption!
   - **Zero-PII Cleartext Envelope:** Every remote push carries ONLY:
     - `notification_id` (UUIDv7), `topic_kind` (`silent_sync` | `saga` | `signing` | `sentinel`), `tier` (`0..=4`), `collapse_id` (for OS notification replacement/coalescing), and `ciphertext_b64` (`XChaCha20-Poly1305` encrypted under the device-paired key stored in Secure Enclave / StrongBox).
   - On iOS, `UNNotificationServiceExtension` (`<= 24 MiB` memory, pure Swift CryptoKit — zero Rust FFI!) decrypts `ciphertext_b64` locally into the localized human-readable notification (respecting `PrivacyMode` — hiding amounts on Lock Screen when locked!). On Android, `HpmPushService` decrypts locally with Android Keystore before calling `NotificationManager.notify()`. Apple APNs and Google FCM servers **never observe** wallet addresses, token balances, protocols, or tx hashes.
4. **Multi-Device Live Synchronization of Saga State:**
   - All signed-in operator devices connect to the same self-hosted `hpm-api` (`GET /v1/sagas`, SSE `/v1/events` with `Last-Event-ID`). Every state transition (`Wave 0 Confirmed`, `Bridge Attested`, `Wave 1 Approved`, `Settled`) fans out to all active SSE clients within `< 250 ms` and triggers silent push wakeups (`content-available: 1`) for backgrounded mobile/watch devices so Live Activities and Watch complications stay unified across every screen.
5. **Non-Bothering 5-Tier Notification Hierarchy:**

| Tier | Name | iOS Interruption / Android Channel | Sound & Haptic | Respects Quiet Hours / Focus? | Exact Permitted HPM Triggers |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **0** | **Silent** | `content-available: 1` / Data-only push | None | Always silent | Widget cache refresh, background Live Activity milestone sync, Watch `WatchSnapshotV1` sync, passive block pin updates |
| **1** | **Passive** | `.passive` (Notification Summary) / `IMPORTANCE_MIN` | None | Yes (batched) | `threshold_optimal` compound policy ready, Sentinel `shadow` daily summary, routine non-urgent bridge transit checkpoints |
| **2** | **Active** | `.active` / `IMPORTANCE_DEFAULT` | Subtle single tone + `haptic.confirm` / `haptic.settlement_complete` | Yes (deferred during Focus/Quiet Hours) | **Wave 1 ready for fresh re-sim approval**, Safe M-of-N co-signer signature requested, Cross-chain Saga `Settled`, Makina `claimAssets` unlocked |
| **3** | **Time-Sensitive** | `.timeSensitive` / `IMPORTANCE_HIGH` | Crisp alert + `haptic.sentinel_warning` | Breaks standard Focus (if user enabled) | Active External Signing Handoff TTL `<= 20 s`, Lending HF crosses `trigger_hf_bps`, Sentinel `Warning`/`High` `AlertOnly` event, Bridge `fillDeadline` approaching |
| **4** | **Critical-Shield** | Opt-in Apple Critical Alert / Android Bypass-DND `CATEGORY_ALARM` | Unmistakable emergency tone + `haptic.urgent_threat` | **Bypasses DND/Mute ONLY when explicitly opted in per policy** | **Active exploit detected (`SPEC-14`)**, `blocks_approval` / catastrophic `ΔL >= catastrophic_loss_bps`, unexpected proxy upgrade / EIP-7702 delegation on watched custody, Guardian autonomous emergency unwind fired (or failed!) |

---

## 3. Apple & Android Ambient Surfaces (Layouts, Data Contracts & Refresh Budgets)

All ambient surfaces strictly honor `SPEC-16` visual law: **zero stipple behind numbers**, tabular lining numerals (`tnum`/`lnum`), explicit `+` / Unicode `−` (`U+2212`), `16` custom SF Symbols (`hpm.status.*`), **One-Glance Privacy Redaction**, and **zero Rust FFI loaded inside `< 30 MiB` extension processes** (extensions read atomic pre-projected JSON snapshots from App Group `group.org.hpm.glacier` or Android `DataStore`).

### 3.1 iOS Dynamic Island & Live Activities (`ActivityKit`) + Android 16 Live Updates

All 4 Live Activities adopt `.supplementalActivityFamilies([.small])` so they automatically render purpose-built layouts inside the **watchOS 26 Smart Stack** without raw Dynamic Island cropping, and mirror on **Android 16+** via Promoted **`Notification.ProgressStyle`** (`POST_PROMOTED_NOTIFICATIONS`, `EXTRA_REQUEST_PROMOTED_ONGOING`).

#### Shared Swift `ActivityKit` Contracts (Zero Floats, Privacy-Safe, `<= 4 KiB` APNs Payload)

```swift
import ActivityKit
import Foundation

/// Shared zero-float, zero-PII tone enum mapped 1:1 to SPEC-16 GlacierPalette tokens.
public enum HpmActivityTone: String, Codable, Hashable, Sendable {
    case neutral   // glacier / ink
    case active    // signalInk / signalCore
    case sealed    // lagoonInk / lagoonMark
    case caution   // saffronInk / saffronMark (strictly <= 20s TTL or warning)
    case critical  // garnetInk / garnetMark (strictly hazard / expiry / active threat)
}

/// 1. Cross-Chain Bridge Saga Progress
public struct HpmSagaActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var phaseIndex: Int              // 0: Wave0, 1: Transit, 2: Finality, 3: Wave1Ready, 4: Settled
        public var totalPhases: Int             // 4 (or 5 with Pre-Async)
        public var statusGlyphId: String        // "hpm.status.bridge-pending" | "bridge-attested" | "awaiting-approval" | "final-sealed"
        public var phaseLabel: String           // e.g., "Across v3 Transit" / "Approve Wave 1"
        public var confirmationsText: String    // e.g., "4/6 Base"
        public var etaRange: ClosedRange<Date>? // Drives zero-push local Text(timerInterval:) countdown
        public var tone: HpmActivityTone
        public var redacted: Bool               // Privacy mode active
    }
    public let sagaIdShort: String              // 6-hex tail e.g. "9f3a8c"
    public let routeLabel: String               // e.g., "ETH -> Base · USDC" (no wallet addr!)
    public let bridgeProtocol: String           // e.g., "Across v3"
}

/// 2. Pending Transaction Inclusion & Confirmation Tracker
public struct HpmTxInclusionActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var stage: String                // "Broadcast" | "Included" | "Confirming" | "Final Sealed" | "Reorged"
        public var statusGlyphId: String        // "hpm.status.live" | "succeeded" | "final-sealed" | "caution"
        public var currentConfirmations: Int
        public var targetConfirmations: Int     // e.g., 10 Base / 3 ETH (SPEC-13 settle_confirmations)
        public var pinnedBlockDisplay: String   // e.g., "#54,218,402"
        public var tone: HpmActivityTone
    }
    public let chainLabel: String               // "Ethereum" | "Base" | "Optimism" | "Arbitrum"
    public let txHashShort: String              // "0x7c4e…39b4"
    public let nonceDisplay: String             // "#142"
}

/// 3. External-Wallet Signing Handoff Countdown (VISIBLE OVER SAFE / RABBY / METAMASK!)
public struct HpmSigningHandoffActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var statusLabel: String          // "Match digest in Safe" | "Expiring soon" | "Expired — Do not sign"
        public var statusGlyphId: String        // "hpm.status.awaiting-approval" | "caution" | "critical"
        public var expiresAt: Date              // Hardware-clock local countdown (0 push cost/sec!)
        public var cautionThresholdAt: Date     // expiresAt - 20s (triggers Saffron Clock Rule)
        public var tone: HpmActivityTone
    }
    public let executionIdShort: String         // "exec_8a12"
    public let approvalDigestHex6: String       // 6-hex anti-phishing fingerprint (prefix v2.0 / tail v1.x) e.g. "39b4f2"
    public let targetWalletName: String         // "Safe Mobile" | "Rabby" | "MetaMask" | "Keystone"
    public let chainLabel: String               // "Base"
}

/// 4. Sentinel Active Threat / Protection Unwind Status
public struct HpmSentinelActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var stageLabel: String           // "Threat Detected" | "GuardV2 Verified" | "Unwind Submitted" | "Protected"
        public var statusGlyphId: String        // "hpm.status.critical" | "caution" | "live" | "final-sealed"
        public var triggerKind: String          // e.g., "Pool Reserve Drain" | "Proxy Impl Changed"
        public var avoidedLossBpsText: String   // e.g., "ΔL 1,420 bps" (redacted to "High Impact" if PrivacyMode)
        public var custodyModeLabel: String     // "Action Needed" (Tier 0) | "Guardian Active" (Tier 1/2)
        public var tone: HpmActivityTone
        public var redacted: Bool
    }
    public let chainLabel: String               // "Base · 200ms"
    public let policyName: String               // "base_clmm_shield" (no raw addr!)
    public let eventIdShort: String
}
```

#### Concrete Dynamic Island, Lock Screen & Android 16 `ProgressStyle` Blueprints

| Live Activity | Compact Leading (`hpm.island.compact-leading`) | Compact Trailing (`hpm.island.compact-trailing`) | Minimal | Expanded (`hpm.island.expanded`) | Lock Screen / StandBy Banner & Android 16 `ProgressStyle` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Cross-Chain Bridge Saga** | `hpm.status.bridge-pending` / `bridge-attested` (`signalInk`) + `"ETH→BASE"` | `Text(timerInterval:)` `tnum` ETA (e.g., `"0:42"`) or `"Wave 1"` (`saffronInk`) | Diamond progress arc (`phaseIndex / totalPhases`) | **Leading:** Brand mark + `"Across v3 · ETH → Base"` · **Trailing:** `confirmationsText` (`"4/6 Base"`) · **Center:** 4-node horizontal `PearlChain` (`W0 ●──◆──○ W1`) · **Bottom:** Phase label + deep-link `"Review Wave 1"` pill (strictly when `Wave1Ready`) | Full-width `glacierSurface` (`#21151e` Dark / `#fefbf8` Light) hairline banner with `PearlChain`, ETA, and 1-tap Open. **Android 16:** `ProgressStyle` with 4 colored segments (`lagoon` settled, `signal` active transit, `well` pending) + diamond tracker icon! |
| **2. Pending Tx Inclusion** | `hpm.status.live` (`signalCore` dot) + chain pill `"Base"` | `"7/10"` `tnum` depth or `"Sealed"` (`lagoonInk`) | Circular confirmation ring | **Leading:** Chain + `"Nonce #142"` · **Trailing:** `txHashShort` (`SF Mono`) · **Center:** Segmented confirmation meter (`7 / 10 Base blocks`, `#54,218,402`) · **Bottom:** `"Finalizing settlement — safe to close app"` | Compact 2-row banner showing block pin, confirmation meter, and `final-sealed` badge on completion (`motion.bouncy` settle). **Android 16:** Segmented `ProgressStyle` tracking `0..settle_confirmations`. |
| **3. External-Wallet Signing Handoff** | `hpm.status.awaiting-approval` + **`"39b4f2"`** (`SF Mono` bold!) | Live `Text(timerInterval:)` (`"01:42"` in `ink`, **`saffron` at `<= 20s`**, **`garnet` at `00:00`**) | TTL countdown arc (`glacier` -> `saffron` -> `garnet`) | **Leading:** `"Verify in Safe Mobile"` · **Trailing:** Live TTL clock (`tnum`) · **Center:** Large `SF Mono` anti-phishing fingerprint **`Digest …39b4f2`** + `"Base · exec_8a12"` · **Bottom:** Recessed TTL meter (`glacier` / `saffron <= 20s` / `garnet expired`) + `"Return to Glacier"` button | High-contrast verification card pinning `Digest …39b4f2` and live TTL bar (`"Expired — Do not sign in wallet"` in 2pt `garnetInk` border at `0s`). **Android 16:** Promoted status-bar chip `"39b4f2 · 1:42"` visible above Rabby/MetaMask! |
| **4. Sentinel Active Threat / Unwind** | `hpm.status.critical` (true `garnet` octagon) + `"Base"` | `"Unwind"` (`signalCore`) or `"Triage"` (`garnetInk`) | `garnet` octagon badge | **Leading:** `hpm.status.critical` + `"Sentinel · Base"` · **Trailing:** `avoidedLossBpsText` (`"ΔL 1,420 bps"`) · **Center:** Trigger (`"Pool Reserve Drain · GuardV2 OK"`) + status (`"Guardian Tx Submitted"` or `"Action Needed"`) · **Bottom:** 1-tap **"Open Triage"** pill (zero direct signing!) | 2pt `garnetInk` bordered alert card (mirrors Hazard Slab DNA, `SPEC-16` §5.4) transitioning to `lagoonInk` `"Position Protected · Final Sealed"` upon confirmed exit. **Android 16:** High-priority promoted `ProgressStyle` (`Threat -> GuardV2 -> Exit -> Protected`). |

#### Live Activity Push & Refresh Budget Governance
- **Zero Per-Second Pushes:** Countdown clocks (`expiresAt`, bridge `etaRange`) ALWAYS use OS-native local rendering (`SwiftUI Text(timerInterval:countsDown:)` / `ProgressView(timerInterval:)`; Android `Chronometer` / `setWhen`). APNs/FCM pushes fire **strictly on state-machine transitions** (typically `3–6` pushes over an entire Saga or Signing Handoff — well inside Apple's standard budget without abusing `NSSupportsLiveActivitiesFrequentUpdates`).
- **Push-to-Start (`iOS 17.2+` / `iOS 26`):** Used ONLY for (1) **Sentinel Active Threat** (`Tier 4`) and (2) **Desktop-initiated Cross-Device Saga / Handoff** when iPhone HPM is closed. Tokens rotate via `Activity<T>.pushToStartTokenUpdates` and sync encrypted to operator's self-hosted `hpm-api`.
- **Automatic Stale-Date Fail-Closed:** Every `ActivityContent` sets an explicit `staleDate` (`expiresAt` for signing handoffs; `now + 180s` for active sagas) so an orphaned Live Activity with lost connectivity never displays falsely fresh status.

---

### 3.2 Widgets & Lock Screen Complications (`WidgetKit`, StandBy, macOS Desktop, Android Glance)

All widgets read pre-projected `WidgetSnapshotV1` JSON (`<= 32 KiB`) written atomically by `hpm-app-core` into the shared App Group (`group.org.hpm.glacier`) or Android `Proto DataStore`. Extension processes **never** load `HpmAppFfi.xcframework` or Rust runtime state, keeping RAM strictly `< 18 MiB` (comfortably under Apple's `30 MiB` hard ceiling).

| Widget Family & Test ID | Platforms | Exact Information Architecture & Visual Grammar (`SPEC-16`) | Privacy & Interactive `AppIntent` / Glance Controls |
| :--- | :--- | :--- | :--- |
| **Small (`2×2`) — Shield & Health** (`hpm.widget.shield`) | iOS, iPadOS, macOS Desktop, StandBy, Android Glance (`2×2`) | Top: `hpm.brand.alpine-peak` + Shield status glyph (`lagoon` `"Shield OK"` / `saffron` `"1 Caution"` / `garnet` octagon `"Threat"`). Middle: Min Health Factor horizontal gauge (`tnum` `ink` e.g. `2.14`, liquidation floor `1.00`, policy floor tick). Bottom: Pinned block age (`"Base · 12s"`). | Tap opens Sentinel / Fleet; **Zero monetary amounts shown** by default (safe on shared macOS desktops & StandBy!). |
| **Medium (`4×2`) — Glacier Net Realizable & Sagas** (`hpm.widget.fleet-nav`) | iOS, iPadOS, macOS Desktop, Android Glance (`4×2`) | Left half: `"Realizable Exit"` label, large `tnum` `ink` amount (e.g., `428,910.40 USDC` or `••••` redacted), 24h delta with explicit `+`/`−` (`U+2212`), and mini **Firn-vs-Ice** stipple/solid comparator bar (`gap 34 bps`). Right half: Active Sagas count + next ETA pill + Sentinel Shield badge. | Interactive top-right eye icon (`TogglePrivacyRedactionIntent`) toggles `••••` in-place via local App Group flag (`< 16 ms`); refresh button triggers bounded Tier-2 sync (`RefreshSnapshotIntent`). |
| **Large (`4×4`) — Institutional Desk Digest** (`hpm.widget.desk-digest`, additive `SPEC-17` ID extending `SPEC-16 §7.2` `hpm.<surface>.<element>` taxonomy) | iOS, iPadOS, macOS Desktop, Android Glance (`4×4`) | Header: Net Realizable + 24h delta + Privacy toggle + Base Currency toggle (`SwitchBaseCurrencyIntent`: `USDC` / `ETH` / `cbBTC`). Middle: Top 3 `"Needs You"` exceptions or Active Sagas with `hpm.status.*` glyphs and inline Exit-Gap bps. Footer: 4-chain Sentinel strip (`ETH · Base · OP · Arb`) + Snapshot Pin (`#54,218,400`). | Interactive toggles (`TogglePrivacyRedactionIntent`, `SwitchBaseCurrencyIntent`, `SilencePassiveAlertIntent` on passive row) + deep links to exact Review/Strata/Saga item. **NEVER exposes a Sign or Broadcast button.** |
| **StandBy Night Mode** | iOS StandBy (Docked Landscape) | Ultra-high-contrast nocturnal layout (`#000000` ground, large `tnum` Min Health Factor or Net Realizable if unlocked, `lagoon`/`saffron`/`garnet` Shield status, zero stipple/dot fields, `.privacySensitive()` enforced when FaceID locked). | Automatically redacts all monetary figures until FaceID unlock; swaps to critical Threat or Active Saga ETA when relevant. |
| **Lock Screen (`Circular`, `Rectangular`, `Inline`)** | iOS Lock Screen, iPadOS Lock Screen, Android Lock Screen | **Circular:** Min HF `Gauge(.accessoryCircularCapacity)` or Saga progress arc. **Rectangular:** 2-line Shield status + Net Realizable (`.privacySensitive()` redacted when locked!) + Firn/Ice friction bps. **Inline:** `"Glacier · Shield OK · HF 2.14"` or `"Glacier · 1 Saga · 0:42"`. | Zero interactive signing actions; tap unlocks directly into target deep link. |

#### Widget & Glance Refresh Budgets
- **Apple `WidgetKit`:** Respects Apple's `40–70` timeline reloads/24h budget by generating a `4`-entry timeline spaced every `15 min` (covering 1h ahead with honest staleness indicator if refresh is deferred), plus targeted `WidgetCenter.shared.reloadTimelines(ofKind:)` **strictly** on material events (Saga state transition, Sentinel severity change, user-triggered `RefreshSnapshotIntent`, or foreground return).
- **Android `Jetpack Glance`:** Respects Glance `SessionWorker` `45–50 s` session lock by coalescing `GlanceAppWidget.update()` calls through a `60 s` minimum debounce gate (bypassed ONLY for Tier-4 `Critical-Shield` Sentinel alerts) and driving background refreshes via periodic `WorkManager` (`>= 15 min` constrained to `CONNECTED` network).

---

### 3.3 watchOS 26 App, Smart Stack & Complications (`apps/apple/Watch/`)

#### Bounded `WatchSnapshotV1` Wire Contract (`<= 16 KiB` JSON / CBOR)
```rust
/// Emitted by `crates/hpm-app-core/src/watch_sync.rs` (zero floats, zero keys, <= 16 KiB).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WatchSnapshotV1 {
    pub schema_version: u16,               // = 1
    pub generated_at_unix_ms: u64,
    pub stale_after_unix_ms: u64,
    pub privacy_redacted: bool,
    pub base_currency: String,             // "USDC" | "ETH" | "cbBTC"
    pub net_realizable_display: String,    // Pre-formatted en-US / de-CH e.g. "428,910 USDC" or "••••"
    pub delta_24h_display: String,         // "+1,240 USDC (+29 bps)"
    pub exit_gap_bps: u32,                 // Integer bps
    pub min_health_factor_bps: Option<u32>,// e.g. 21400 (= 2.14)
    pub sentinel_severity: u8,             // 0=Nominal, 1=Caution, 2=High, 3=Critical
    pub sentinel_summary: String,          // Bounded <= 64 chars
    pub active_alerts: Vec<WatchAlertSummary>,     // Capped <= 4 items
    pub active_sagas: Vec<WatchSagaSummary>,       // Capped <= 3 items
    pub active_signing_digest_tail: Option<String>,// 6-hex tail during active phone/desktop handoff
    pub pause_capability_nonce: Option<u64>,       // Nonce for revocable non-custodial policy pause ONLY
}
```

#### Smart Stack Live Relevance & Watch Face Complications

| Watch Surface (`hpm.watch.*`) | Layout & Visual Grammar (`SPEC-16` §5.2.4) | Relevance / Refresh Policy |
| :--- | :--- | :--- |
| **Watch Glance & Smart Stack Live Cards** (`hpm.watch.shield-glance`, `RelevantContext` / `TimelineEntryRelevance`) | Full-bleed dark card (`#21151e`, `14pt` radius on `#000000` bezel): shows Sentinel Shield card, Active Bridge Saga progress bar, or Signing Handoff `Digest 39b4f2` mirror (via `.supplementalActivityFamilies([.small])`). | Dynamic relevance score: Nominal Portfolio = `10`, Active Saga = `70`, Active Signing Handoff = `85`, Sentinel Caution/High = `90`, Sentinel Critical Threat = `100` (pins immediately to top of Smart Stack!). |
| **`accessoryCorner`** (`hpm.watch.complication`) | Corner icon = `hpm.status.*` Shield glyph (`lagoon`/`saffron`/`garnet`); curved outer text = `"HF 2.14"` or `"Gap 34bp"`. | `WCSession.transferCurrentComplicationUserInfo` strictly rationed (`<= 24` urgent pushes/day against Apple's `50`/day hard cap); routine updates ride `updateApplicationContext`. |
| **`accessoryCircular`** | Circular `Gauge(.accessoryCircularCapacity)` showing Min Health Factor margin (`lagoon`/`saffron`/`garnet` tint) OR active Saga completion ring (`2/4`). | Same as above; gracefully shows `"—"` (`incomplete`) if snapshot passes `stale_after_unix_ms`. |
| **`accessoryRectangular`** | Row 1: `hpm.status.*` + `"Glacier · Shield OK"`. Row 2: `tnum` Net Realizable (`.privacySensitive()` auto-redacted on wrist-down!). Row 3: Compact Firn-vs-Ice gap bar (`34 bps`). | Same as above. |
| **`accessoryInline`** | Single crisp status view: `Label("Shield OK · HF 2.14", image: "hpm.status.succeeded")`, `Label("Bridge 0:42", image: "hpm.status.bridge-pending")`, or `Label("Base Drain", image: "hpm.status.critical")` (native `WidgetKit` SF Symbol template + text; zero Unicode pictographs per `SPEC-16 §5.1`). | Same as above. |

#### Digital Crown, Double Tap & Haptic Escalation
- **Digital Crown:** Vertical paging across `[1. Sentinel Shield -> 2. Active Sagas -> 3. Portfolio Health -> 4. Quick Policy Pause]` with `.sensoryFeedback(.selection)` (`WKInterfaceDevice.current().play(.click)` = `haptic.tick`). On Saga/Threat detail screens, Crown scrubs chronological checkpoints.
- **Double Tap (`.handGestureShortcut(.primaryAction)` — SAFETY RULE):**
  - **NEVER** bound to `SilencePassiveAlert`! Always means **"advance / open detail / 1-tap Handoff"**, protected by a **`1,000 ms` lockout guard** after any alert arrives so startled wrist motion never dismisses a live threat.
  - On a **Sentinel Alert**: triggers **1-tap `NSUserActivity` Handoff to iPhone/Mac** (`"Continue Triage on iPhone"`) — never executes or silences!
  - On **Nominal Home**: advances smoothly to the next card. Silencing any alert requires an explicit tap + 6-second undo.
- **Watch Haptic Escalation Ladder (`SPEC-16` §6.3):**
  1. Crown detent / card snap -> `haptic.tick` (`.click`)
  2. Alert silenced / Handoff sent / Policy paused -> `haptic.confirm` (`.directionUp`)
  3. Caution / TTL `<= 20s` / Sentinel Warning -> `haptic.sentinel_warning` (`.notification`)
  4. Active Exploit / Critical Hazard (**action-required only!**) -> `haptic.urgent_threat` (`.failure`, followed by exponential backoff `WATCH_REPEAT_BACKOFF_SECS = [15, 45, 120, 300] s`, cancelled immediately on cross-device ack `< 2 s`; **empty** whenever Guardian is handling the event!)
  5. Cross-Chain Saga Settled -> `haptic.settlement_complete` (`.success`)

---

## 4. Seamless Cross-Device Continuity ("Moves Between Devices")

Institutional operators constantly move across devices: drafting HCL on a 32-inch Linux/macOS monitor, signing inside Safe Mobile or Keystone QR on a phone, and monitoring settlement from an iPad or Apple Watch. HPM makes cross-device continuity native, instantaneous, and **mathematically zero-custody**.

### 4.1 Apple Ecosystem Continuity (`NSUserActivity` Handoff + Universal Links + WatchConnectivity)

| Activity Type (`NSUserActivity.activityType`) | Eligible Source -> Target | Exact Opaque `userInfo` Payload (Zero Secrets / Zero PII) | Receiving Device Behavior |
| :--- | :--- | :--- | :--- |
| `org.hpm.glacier.activity.review-plan` | Mac <-> iPad <-> iPhone | `{ plan_id, execution_id, approval_digest_tail, block_pin_hash, solo_or_joint }` | Opens Review Desk directly at exact `plan_id`, fetches full `SimulationReport` from operator's `hpm-api`, verifies recomputed `approval_digest` matches `approval_digest_tail`, arms `SignGateState` if unexpired! |
| `org.hpm.glacier.activity.sign-handoff` | Mac / iPad -> iPhone | `{ intent_id, run_id, execution_id, approval_digest_tail, preferred_wallet }` | Opens iPhone `hpm.signing.handoff-sheet` immediately, shows matching 6-hex `approval_digest` verification, starts Dynamic Island countdown, and launches Safe Mobile / Rabby / MetaMask in 1 tap. |
| `org.hpm.glacier.activity.triage-sentinel` | Watch / iPhone <-> Mac / iPad | `{ sentinel_event_id, chain_id, block_hash, policy_id }` | Opens Sentinel Shield Triage view at exact threat event, pre-expanded to `evm2` `ΔL` vs `C_total`, GuardV2 precondition status, and ONNX Tier B `top_frame_indices`. |
| `org.hpm.glacier.activity.track-saga` | Any Apple device <-> Any | `{ saga_id, run_id, focused_wave }` | Opens Saga `PearlChain` tracker; on iPhone offers 1-tap Start Live Activity if not already pinned. |
| `org.hpm.glacier.activity.inspect-strata` | Mac <-> iPad <-> iPhone | `{ position_id, chain_id, block_pin_hash }` | Opens Strata tree scrolled directly to `position_id` with Inspector expanded at identical pinned block. |
| `org.hpm.glacier.activity.edit-score` | iPhone / iPad -> Mac / iPad | `{ workspace_id, file_rel_path, line, col, draft_blake3 }` | Opens Strategy Score IDE at exact cursor span (syncing unsaved draft strictly via operator's local `hpm-api` workspace endpoint, NEVER raw HCL over Apple BLE Handoff!). |

- **Universal Links & Callback Hardening:** Custom scheme `hpm://` and self-hosted Universal Links (`https://<operator-host>/hpm/v1/open/...`) validate strict allowlisted route shapes and never execute side effects on open — every deep link lands strictly on a read/verify surface (`INV-NAT-05`).

### 4.2 Cross-Ecosystem Continuity (`HPM-LINK/1`: Linux/Windows Desktop <-> iOS/Android Mobile)

Apple Handoff does not span Linux or Windows workstations. **`HPM-LINK/1`** provides an equally seamless, **end-to-end encrypted, zero-cloud-dependency** bridge between `apps/desktop/` (Linux/Windows GPUI) and `apps/apple/` (iOS/iPadOS) or `apps/android/` (Android):

1. **One-Time Device Pairing (Zero Centralized Accounts):**
   - Desktop displays a pairing QR containing `{ proto: "hpm-link/1", device_ephemeral_x25519_pk, sas_salt, lan_mdns_service: "_hpm-link._tcp.local", self_hosted_relay_url: Option<Url> }`.
   - Phone scans QR, executes a **Noise `XX` mutual authenticated handshake** binding each device's hardware-backed identity key (Secure Enclave / Android StrongBox / Linux Secret Service / Windows DPAPI — strictly transport-auth keys, **NEVER EVM keys!**), and displays a 6-character **Short Authentication String (SAS)** (`BLAKE3(handshake_hash)[0..3]` hex) on BOTH screens for visual confirmation.
2. **Transport Priority (`ADR-001` Compliant):**
   - **Primary (LAN Zero-Latency, `< 15 ms`):** Local mDNS (`_hpm-link._tcp.local`) TLS/Noise direct TCP/WebSocket connection on the user's local network (works 100% offline from the public internet!).
   - **Secondary (Remote / Cellular):** Operator's own self-hosted `hpm-api` WebSocket relay (`/v1/link/relay`) routing opaque `XChaCha20-Poly1305` frames (relay sees zero plaintext payloads!). Zero mandatory third-party cloud relay.
3. **Desktop-to-Mobile Signing & Live Mirror Protocol:**
   - User drafts, routes, and REVM-simulates on Linux/Windows GPUI -> clicks **"Hand Off Signing to Phone"** (`Ctrl+Shift+H`).
   - Desktop writes `SigningIntentJournal` (`redb`), pushes E2EE `SigningHandoffEnvelope` (`execution_id`, `approval_digest`, `unsigned_eip1559` or `safe_tx_request`, `simulation_certificate`, `expires_at`) over `HPM-LINK/1`, and starts a live signing countdown in Desktop's `SignRail` & System Tray.
   - Phone wakes (foreground or E2EE silent push -> notification), verifies `approval_digest` independently against the payload bytes inside `hpm-app-core`, launches Dynamic Island / Android Live Update + Safe Mobile / Rabby, and streams status transitions (`OpenedInWallet -> SignedBytesReturned / WalletBroadcastTxHash -> Included -> Settled`) back over `HPM-LINK/1` in real time so BOTH Linux/Windows Desktop AND Phone Dynamic Island / Watch stay 100% synchronized!

### 4.3 Zero-Secret State Sync Boundary

| Data Category | Sync Mechanism (Opt-In) | Encryption & Privacy | Strictly Synced? |
| :--- | :--- | :--- | :---: |
| Watched public EVM addresses, workspace HCL drafts, saved filter views | Operator self-hosted `hpm-api` workspace store (or E2EE iCloud/LAN sync) | E2EE (`XChaCha20-Poly1305`) in transit & at rest | **Yes (Opt-In)** |
| Display preferences (`theme`, `cvd`, `locale`, `base_currency`, `privacy_mode`, quiet hours) | Local + E2EE profile sync | Encrypted preference blob | **Yes** |
| Active unsigned `RunId` / `SagaId` cursors & `Last-Event-ID` | Canonical `hpm-api` SSE `/v1/events` + `state.redb` | Authenticated via `X-HPM-Session` | **Yes** |
| **EVM private keys, mnemonics, keystores, passphrases, HSM creds, `hpm-exec` guardian HMAC secrets** | **FORBIDDEN** (`INV-CLI-06` / `INV-NAT-02`) | **Never enters any GUI/mobile/watch app memory or sync store** | **NEVER** |

---

## 5. End-to-End Concrete User Journeys & Non-Bothering UX Budget

### 5.1 Journey A: Draft HCL Rebalance on Mac -> Simulate -> Handoff to iPhone -> Sign in Safe Mobile -> Dynamic Island Tracks Bridge Saga Wave 0 -> Wave 1 -> Settles on Watch & Mac

**Scenario:** A treasury operator on **macOS 26 Tahoe** (`apps/apple/`) rebalances `50,000 USDC` from an Ethereum Mainnet Aave v3 position into a Base Aerodrome Slipstream CLMM position managed by a `2-of-3` Safe (`AcrossV3` bridge corridor, `ParallelPreAsync` default).

1. **Tier 1 — Instant HCL Authoring (Mac, `< 5 ms`):** Operator edits `positions/rebalance.hcl` in **Strategy Score** (`hpm.score.editor`). `hpm-app-core::intel` validates the `ADR-025` SHA-256 module pins, `risk_mandate` ceilings, and `aero.cl_position` schema synchronously in `2.8 ms` (`0` spinners, `score_rev` only).
2. **Tier 2 — Plan & Local `evm2` Simulation (Mac, `1.4 s`):** Operator presses `Cmd+Shift+Enter`. Structured async `AppEffect` runs `POST /v1/plan` (convex route solve + `HpmPostConditionGuardV2` batch lowering) and `POST /v1/simulate` (local `evm2` REVM simulation at pinned `Mainnet #21,402,881 · Base #24,891,104`).
   - Review Desk transitions smoothly (`motion.smooth`) to the full-bleed `glacierField` Clean Verdict Band (**`"Ready to export."`**), draws **The Seal** (`motion.seal` 480ms clockwise ring) synced with macOS `haptic.approval_sealed` (`.levelChange`), shows Solo Realizable Exit (`Ice`) vs Accounting Mark (`Firn`, `38 bps` Gap Lens), and arms `SignGateState::Armed` (`approval_digest` tail `39b4f2`, TTL `24:00:00` Safe validity).
3. **Cross-Device Handoff (Mac -> iPhone, `< 200 ms`):** Operator clicks **"Hand Off to iPhone"** (or taps the Glacier Handoff icon in iPhone's App Switcher). `NSUserActivity(org.hpm.glacier.activity.sign-handoff)` transfers `{ intent_id, execution_id, approval_digest_tail: "39b4f2" }` (zero secrets!).
4. **Tier 3 — External Signing in Safe{Mobile} (iPhone, `~45 s`):**
   - iPhone opens `hpm.signing.handoff-sheet`, fetches exact `SafeSigningRequest` + `SimulationCertificate` from operator's `hpm-api`, independently recomputes `approval_digest` (`39b4f2` verified), and prompts Tier-2 6-hex tail confirmation (`haptic.confirm`).
   - Before switching apps, `hpm-app-core` commits `SigningIntentJournal` (`ExportedAwaitingExternalSign`) to local `redb` AND starts **`HpmSigningHandoffActivityAttributes`** in the Dynamic Island (`39b4f2` + live `Text(timerInterval:)`).
   - Operator taps **"Open in Safe{Mobile}"** -> iOS switches to Safe{Mobile} (suspending Glacier cleanly). While reviewing the MultiSend + `HpmPostConditionGuardV2` batch inside Safe{Mobile}, the Dynamic Island stays pinned above Safe showing **`39b4f2 · 23:59:14`** for instant anti-phishing verification!
   - Operator signs & submits in Safe{Mobile} (meeting 2-of-3 threshold). Safe broadcasts Wave 0 (`AcrossV3.depositV3` on Mainnet).
5. **Tier 4 — Bridge Saga Live Tracking (Dynamic Island + Mac + Watch, `~35 s`):**
   - Operator returns to Glacier (or `hpm-api` observes `V3FundsDeposited` via `erpc` and wakes iPhone via silent E2EE push). `hpm-app-core` verifies on-chain bytes match `ExecutionId` (zero double-broadcast!), ends the Signing Live Activity, and starts **`HpmSagaActivityAttributes`** (automatically mirrored to **watchOS Smart Stack** via `.supplementalActivityFamilies([.small])`).
   - Dynamic Island Compact Leading shows `hpm.status.bridge-pending` `"ETH→BASE"`, Trailing counts down `"0:28"` locally. Mac Rail Map and Watch Smart Stack update in lockstep via SSE `/v1/events`.
   - `ArrivalVerifier` verifies `FilledV3Relay` + `dst_token.balanceOf(safe)` at `Base safe` (`>= 6` blocks) -> commits `SettledReserved { actual_delivered_amount }`.
6. **Mandatory Wave-1 Re-Simulation & Final Settlement (iPhone -> Watch & Mac):**
   - `hpm-api` automatically refreshes Base pool state and runs fresh local `evm2` simulation for Wave 1 (`aero.cl_position` mint + `HpmPostConditionGuardV2`).
   - Dynamic Island morphs (`motion.bouncy`) to `"Approve Wave 1"` (`saffronInk`); iPhone receives ONE Tier-2 Active notification (`"Base USDC arrived — review Wave 1"`).
   - Operator reviews `0.4 bps` market drift, signs Wave 1 in Safe{Mobile}, and once `settle_confirmations` (`10` Base blocks) completes, Dynamic Island, Mac Menu Bar, and Apple Watch fire `haptic.settlement_complete` (`final-sealed`), then cleanly auto-dismiss the Live Activity after `30 s`!

```mermaid
sequenceDiagram
    autonumber
    participant Mac as "macOS Glacier (SwiftUI + Core)"
    participant Api as "Self-Hosted hpm-api + erpc (ADR-001)"
    participant iPhone as "iOS Glacier + Dynamic Island"
    participant Safe as "Safe Mobile (External Custody)"
    participant Watch as "watchOS Companion (0 Keys)"

    Mac->>Mac: Tier 1 HCL edit -> intel.rs (< 5 ms, score_rev)
    Mac->>Api: Tier 2 POST /v1/plan + /v1/simulate (local evm2)
    Api-->>Mac: SimulationCertificate (digest ...39b4f2) + DualValuation
    Mac->>Mac: Draw motion.seal + SignGateState = Armed
    Mac-->>iPhone: NSUserActivity (sign-handoff: intent_id + digest tail 39b4f2)
    iPhone->>Api: Fetch unsigned SafeTx + verify digest == 39b4f2
    iPhone->>iPhone: ACID redb write (Exported) + Start Signing Live Activity
    iPhone->>Safe: Universal Link + WC v2 Mailbox (iOS suspends Glacier)
    Note over iPhone,Safe: Dynamic Island stays visible over Safe Mobile showing "39b4f2" + TTL
    Safe-->>Api: Broadcasts Wave 0 (AcrossV3 depositV3 on ETH)
    Api-->>iPhone: E2EE Silent Push (Wave 0 Broadcasted + verified byte match)
    iPhone->>iPhone: Swap to Saga Live Activity (ETH -> Base ETA)
    iPhone-->>Watch: Smart Stack auto-mirror + WatchSnapshotV1 (relevance 70)
    Api->>Api: ArrivalVerifier (erpc only) -> FilledV3Relay + 6 Base blocks -> SettledReserved
    Api->>Api: Fresh Base evm2 re-simulation for Wave 1 (actual_delivered_amount)
    Api-->>iPhone: Tier-2 Active Push ("Base USDC arrived — Approve Wave 1")
    Api-->>Mac: SSE /v1/events (SagaSlice dirty)
    iPhone->>Safe: Wave 1 Verified Sign Handoff -> Base Aero CL Mint + GuardV2
    Safe-->>Api: Wave 1 Included -> 10 Base settle_confirmations -> Final Sealed
    Api-->>Mac: SSE Settled -> Review/Saga final-sealed
    Api-->>iPhone: End Live Activity (Sealed) + haptic.settlement_complete
    iPhone-->>Watch: WatchSnapshotV1 Settled + haptic.settlement_complete (.success)
```

---

### 5.2 Journey B: Sentinel Detects Exploit Threat on Base -> Watch Tap + Dynamic Island Urgent Alert -> 1-Tap Handoff to iPhone -> Verify Guardian Precondition Digest -> Confirm/Monitor Autonomous Unwind

**Scenario:** On a **Base `200 ms` Denim canonical block**, `hpm-exex-sentinel` (`SPEC-14`) intercepts a thin unverified wrapper contract executing an internal depth-3 flashloan reserve drain (`28%` pool reserve drop) threatening a watched Base CLMM + lending vault position (`policy "protect" "base_clmm_and_vault_shield"`).

1. **Detection & Formal Proof (`< 35 ms` on Local Base ExEx Host):**
   - Stage 1 unknown-wrapper gate invokes isolated `integrations/hpm-onnx-sidecar` Tier A (`63 µs`) -> promotes to Stage 2 `Evm2ReplaySession` counterfactual (`< 6 ms`) -> Tier B classifies `flashloan_drain = 9,450 bps`, `top_frame_indices = [3]` (`120 µs`).
   - `hpm-kernel::protection_math` proves `ΔL = 1,420 bps > C_total = 48 bps` (`Tier 2 Canonical M_tier = 11,500`, `LHS >> RHS`).
   - `hpm-exex-sentinel` constructs the `HpmPostConditionGuardV2` precondition bundle (`assertStaticCallUintLe` `0xa439a450` confirming pool reserve drain still holds on-chain) and emits a zero-custody `ProtectionTriggerIntent`.
2. **Tier-4 Critical-Shield Alert -> Watch Tap + Dynamic Island Push-to-Start (`< 400 ms`):**
   - Self-hosted `hpm-api` dispatches an E2EE Tier-4 `Critical-Shield` push + `ActivityKit` Push-to-Start (**`HpmSentinelActivityAttributes`**) to iPhone and mirrors to Apple Watch (`relevance = 100`, auto-pinned to top of Smart Stack!).
   - **Apple Watch** taps the operator's wrist with unmistakable **`haptic.urgent_threat`** (`.failure` — never confused with routine alerts), showing `hpm.status.critical` (`garnet` octagon), `"Base · Reserve Drain"`, `"ΔL 1,420 bps · GuardV2 OK"`, and `"Double Tap: Open iPhone"`.
3. **1-Tap Double Tap Handoff (Watch -> iPhone, Zero Custody on Watch):**
   - Operator performs **Double Tap** (`.handGestureShortcut(.primaryAction)`). Watch fires `WatchActionIntent::HandoffToCompanion(triage-sentinel)` via `NSUserActivity` (and marks alert acknowledged so the 15s `.retry` repeat stops).
4. **iPhone 3:14 AM Sentinel Triage (`<= 4` Chunks Above the Fold):**
   - Waking at 3:14 AM requires calm clarity before forensic detail. `SentinelAlertView` (aliased as `SentinelAlert`) leads with **at most 4 scannable chunks above the fold**:
     1. **`plain_verdict`:** Single plain-English verdict sentence (*"Are funds safe or at risk now?"*).
     2. **`at_risk_display`:** Currency amount at risk **before** basis points or hashes (respecting `PrivacyMode` -> `•••• USDC`).
     3. **`who_must_act` + `outcome_label`:** Unambiguous responsibility pill (`GuardianHandled` = `"Guardian protected"`, `GuardianInFlight` = `"Guardian rescue in flight"`, `UserActionRequired` = `"Your action needed"`, `MultiSigCoSignNeeded` = `"Co-signers needed"`).
     4. **Single calm primary action** (NEVER present `"Pause Guardian"` as the sole primary button while a rescue is in flight!). Secondary `"Pause automation (1 position · 1h auto-resume)"` explicitly notes **`"Does not cancel sent transactions"`** (`cancels_in_flight_tx() == false`).
   - Forensic evidence (`evm2` `ΔL` vs `C_total`, `HpmPostConditionGuardV2` precondition selector `0xa439a450`, collapsible ONNX Tier B frame trace) lives strictly below the fold.
   - **Path B1 (`CustodyMode::IsolatedGuardianDaemon` Enabled):** Screen shows live status (`"Guardian rescue in flight · Base Block #N+1 PGA"`) with real-time confirmation tracker; secondary fail-safe pause halts *future* automated legs on that single `position_id` for `1 h` without cancelling the active exit. Overnight successes with `wake_on_handled_guardian = false` batch silently into ONE calm morning `OvernightSummary`.
   - **Path B2 (`CustodyMode::ManualExternalOnly` Default):** Screen arms the pre-computed `HotExitPlan` (`SignGateState::Ready`) with 1-tap Safe/Rabby signing handoff (reusing Journey A's external signing protocol!).

```mermaid
sequenceDiagram
    autonumber
    participant ExEx as "Base Denim ExEx Sentinel (SPEC-14, 0 Keys)"
    participant Exec as "Isolated hpm-exec Guardian (Custody Boundary)"
    participant Api as "Self-Hosted hpm-api + E2EE Push"
    participant Watch as "Apple Watch (watchOS 26, 0 Keys)"
    participant iPhone as "iOS Glacier + Dynamic Island"

    ExEx->>ExEx: Base 200ms block -> ONNX Tier A/B + evm2 counterfactual + protection_math (< 15 ms)
    ExEx->>Api: SentinelThreatEvent (delta_L 1420 bps, GuardV2 0xa439a450, frame 3)
    opt Tier 1/2 Autonomous Policy Enabled
        ExEx->>Exec: UDS ProtectionTriggerIntent (HMAC + SO_PEERCRED, expires <= 12s)
        Exec->>Exec: Independent evm2 re-sim + verify_executable_gate + redb WAL + sign
        Exec->>Api: GuardianTxBroadcasted (Base Block N+1 PGA)
    end
    Api-->>iPhone: E2EE Tier-4 Critical-Shield Push + Live Activity Push-to-Start
    iPhone-->>Watch: Smart Stack Pin (relevance 100) + haptic.urgent_threat (.failure)
    Watch->>iPhone: Double Tap -> NSUserActivity (triage-sentinel, 0 keys)
    iPhone->>iPhone: Open Triage Sheet: verify GuardV2 digest + evm2 delta_L vs C_total + Tier B trace
    alt Tier 1/2 Autonomous Guardian Active
        Api-->>iPhone: SSE Included (Base Block N+1) -> Dynamic Island "Position Protected"
        iPhone-->>Watch: WatchSnapshotV1 Protected + haptic.settlement_complete
    else Tier 0 Zero-Custody Default
        iPhone->>iPhone: User confirms 6-hex digest -> Tier-3 External Wallet Sign Handoff
    end
```

---

### 5.3 Journey C: Linux Desktop Power User (GPUI) -> Score IDE + Route Split -> QR/LAN Handoff to Android/iOS Wallet App -> Interrupted/Rejected Signing Recovery -> Clean Re-Price & Retry

**Scenario:** A quant engineer on **Linux Wayland (`apps/desktop/` GPUI + AccessKit)** crafts a multi-hop convex route split (`WETH -> USDC` across Aerodrome Slipstream + Uniswap v4 + Curve on Base) and hands off signing over local LAN (`HPM-LINK/1`) to their **Android 16** phone running **Rabby Mobile**. Halfway through, they accidentally swipe away Rabby (and Android kills the backgrounded Glacier process), then later reject a stale gas quote before cleanly re-pricing and completing.

1. **Tier 1 & Tier 2 — Linux GPUI Score IDE + Convex Route Split (`120 Hz`):**
   - Operator edits HCL in GPUI **Strategy Score** (`< 4 ms` local `intel.rs` completion) and triggers `Ctrl+Shift+Enter`.
   - `hpm-routing` computes a 3-pool convex split (`58%` Aero CL / `29%` Uni v4 / `13%` Curve), lowers exact bytes, simulates locally in `evm2` (`11 bps` exit friction), and renders the Lonser Rail Map + `SignRail` (`SignGateState::Armed`, `approval_digest` tail `a7c910`, TTL `30:00` EOA validity).
2. **Cross-Ecosystem Handoff (`HPM-LINK/1`, `< 15 ms` LAN):**
   - Operator presses `Ctrl+Shift+H` (**"Hand Off to Paired Android"**). Linux GPUI writes `SigningIntentJournal` (`redb`, `nonce = 84`, `ExportedAwaitingExternalSign`) and sends an E2EE `SigningHandoffEnvelope` over mDNS `_hpm-link._tcp.local` (or shows an ERC-4527 QR fallback if offline from LAN).
   - Android 16 phone receives the envelope, independently verifies `approval_digest == a7c910`, promotes Android 16 **`Notification.ProgressStyle`** status-bar chip (`"a7c910 · 29:54"`), and opens Rabby Mobile via WalletConnect v2 intent.
3. **Failure Injection #1 — Wallet Abandonment & Android Process Kill:**
   - Operator receives a phone call, swipes Rabby closed without signing, and Android OOM-kills backgrounded Glacier.
   - When the operator taps the status-bar chip (or clicks **"Check Status"** on Linux GPUI), Android cold-recreates `HpmCoreRepository`, hydrates `SigningIntentJournal` from `redb`, AND runs **`ReconcilingOnChain`** via `erpc`:
     - Checks `eth_getTransactionCount(holder, pending) == 84` (unused!) AND `find_tx_by_nonce(84) == None` AND WC v2 relay mailbox shows `no response`.
     - Result: transitions cleanly to `RejectedClean` (**100% proof zero tx was broadcast** — zero double-broadcast risk!).
4. **Failure Injection #2 — User Rejects in Rabby Due to Base Priority-Fee Spike -> Clean Re-Price & Retry:**
   - Operator retries, sees gas jumped inside Rabby, and taps **Reject** (`WC 4001`).
   - Both Android and Linux GPUI immediately receive `WC 4001`, verify `nonce == 84` still unused via `erpc`, and display an inline calm `saffron` notice: **`"Signing rejected in Rabby (nonce #84 unused). Re-price within approved fee ceiling or re-simulate."`**
   - Because `executable_id` excludes fee fields (`SPEC-13 §3.1`, DD-05) and the new priority fee fits inside the approved `max_fee_ceiling_wei` while `expires_at` is still valid, operator clicks **"Re-Price & Retry"** (or **"Re-Simulate"** if market moved > tolerance). Fresh gate block `G` passes `simulate_suffix`, operator signs in Rabby, `erpc` confirms Base inclusion -> `10` blocks `settle_confirmations` -> BOTH Linux GPUI System Tray and Android Live Update settle with `haptic.settlement_complete`!

```mermaid
sequenceDiagram
    autonumber
    participant Linux as "Linux GPUI Desktop (hpm-app-core)"
    participant Link as "HPM-LINK/1 E2EE LAN (mDNS Noise XX)"
    participant Android as "Android 16 Compose + Live Update"
    participant Rabby as "Rabby Mobile (External Wallet)"
    participant Erpc as "Local hpm-api + erpc (ADR-001)"

    Linux->>Linux: Score IDE edit (< 5 ms) + Ctrl+Shift+Enter -> Plan & evm2 Sim (digest ...a7c910)
    Linux->>Linux: ACID redb write (Exported, nonce 84)
    Linux->>Link: E2EE SigningHandoffEnvelope (exec_id, digest a7c910, nonce 84)
    Link->>Android: Deliver (< 15 ms) -> Verify digest == a7c910 + Start ProgressStyle Chip
    Android->>Rabby: Launch WC v2 Intent (Android kills Glacier in background)
    Note over Android,Rabby: User abandons Rabby without signing (process killed!)
    Android->>Android: Cold restart -> Hydrate SigningIntentJournal from redb
    Android->>Erpc: ReconcilingOnChain: eth_getTransactionCount == 84 and find_tx_by_nonce == None
    Erpc-->>Android: Nonce 84 strictly unused (0 double-broadcast proven!)
    Android-->>Link: State = RejectedClean -> Retry offered safely
    Android->>Rabby: Retry -> User taps Reject (WC 4001) on gas spike
    Rabby-->>Android: Error 4001 -> Verify nonce 84 still unused -> Surface inline Re-Price
    Linux->>Erpc: Fresh gate block G + re-price within fee ceiling (same executable_id)
    Linux->>Link: Updated fee envelope -> Android -> Rabby Sign & Broadcast
    Rabby-->>Erpc: Tx Broadcast (nonce 84) -> Byte-match verified -> 10 Base blocks Settled
    Erpc-->>Linux: SSE Final Sealed -> GPUI Review & Tray updated
    Erpc-->>Android: ProgressStyle "Final Sealed" + haptic.settlement_complete
```

---

### 5.4 Journey D: Offline, High-Latency, Reorg & Background-Kill Resilience

High-stakes institutional tools prove their quality when networks degrade, blocks reorg, or mobile OSes terminate processes mid-flight. Every degraded condition follows strict **fail-closed honesty**:

```mermaid
stateDiagram-v2
    [*] --> HealthyPinned: erpc + hpm-api online (pin age < 120s)

    HealthyPinned --> HighLatencyDegraded: RPC latency > 3s or SSE heartbeat missed (15s)
    HighLatencyDegraded --> HealthyPinned: Fresh block pin + SSE Last-Event-ID caught up
    HighLatencyDegraded --> OfflineReadOnly: HTTP 503 / Socket dead > 10s (HPM-API-OFFLINE)

    HealthyPinned --> OfflineReadOnly: Airplane mode / Local daemon stopped
    OfflineReadOnly --> Resyncing: Connectivity restored
    Resyncing --> HealthyPinned: Full snapshot reload after stream.resync_required

    HealthyPinned --> ReorgSuspended: ChainReorged / ChainReverted detected (SPEC-14 / SPEC-07)
    ReorgSuspended --> HealthyPinned: Replacement canonical block hash pinned + Saga/Watchlist synced

    note right of OfflineReadOnly
        SignGateState = LockedOffline
        Browse cached redb Fleet/Strata/Score OK
        Zero fabricated numbers or optimistic signs
    end note

    note right of ReorgSuspended
        DestObservedUnfinalized -> SourceConfirmed
        Settled (< safe) -> drop_reorged
        Sentinel triggers suspended until hash match
    end note
```

| Resilience Scenario | Exact Native App Behavior (`hpm-app-core` Driven) | Visual & Haptic Cue (`SPEC-16`) |
| :--- | :--- | :--- |
| **1. `hpm-api` / `erpc` Offline (`HTTP 503`)** | Read views stay browsable from local `redb` cache; Strategy Score offline HCL compiler (`intel.rs`) stays 100% functional (`< 5 ms`). `SignGateState` immediately locks to `LockedOffline`; Export, Copy, Download, and Wallet Handoff disable with `aria-describedby` / `.accessibilityHint`: **`"Backend offline — nothing to sign. Start hpm serve or check eRPC."`** | Snapshot Pin switches to `Offline · Cached #54,218,400` (`saffronInk` / `incomplete` glyph); zero modal dialogs blocking inspection. |
| **2. High Latency (`3–15 s` Archive/RPC Lag)** | Tier-2 requests stay cancellable; read views keep SWR stale data with explicit `"Refreshing…"` pin; Review Desk locks signing (`SignGateState::LockedExpired`) once pin age exceeds `120 s` (`MAX_GATE_AGE_SECS`). | Freshness pin transitions smoothly to `saffronInk` at `120 s`; zero main-thread stutter (`120 Hz` preserved). |
| **3. Chain Reorg (`1–64` Blocks)** | On `ChainReorged`/`ChainReverted`: (a) `DestObservedUnfinalized` saga rolls back to `SourceConfirmed` awaiting canonical fill; (b) `Settled` records younger than `safe` head run `drop_reorged` (`SPEC-13 §4.3`); (c) Sentinel suspends triggers & cancels unmined bundles (`SPEC-14 §2.4`). | Dynamic Island & `PearlChain` show calm `saffron` `"Chain reorg — re-verifying canonical block"` (`haptic.sentinel_warning`), resuming silently once canonical hash confirms. |
| **4. iOS Jetsam / Android OOM Kill Mid-Signing or Mid-Saga** | On relaunch, `AppCore` runs deterministic `recover()` BEFORE accepting any new command (`SPEC-13` `DSE-007`): hydrates `SigningIntentJournal` from `redb`, drains WC v2 mailbox, queries `erpc` nonce/receipt/Safe logs, and restores exact `PearlChain` & `SignRail` state idempotently. | Seamless resume to exact step; if `stream.resync_required` fired while dead, invalidates stale cached slices cleanly. |

---

### 5.5 27-Rule Anti-Nagging Policy & Operator Ergonomics (`hpm-app-core::notify`)

Glacier Ledger is a **calm institutional desk**, never a noisy retail trading app:

1. **27-Rule Anti-Nagging Policy Matrix (`NAT-010`):**
   - **Dwell & Re-Arm Hysteresis (`HealthHysteresisTracker`):** Fire only after health stays below `trigger_hf_bps` for **`3` consecutive readings spanning `>= 60 s`** (skip dwell immediately if projected time-to-liquidation `< 900 s` / `15 min`). Re-arm ONLY after holding at `trigger + max(300 bps, 25% of trigger-to-liquidation gap)` for **`15` continuous minutes (`900 s`)**. Recovery is **silent** (`BackInRange`, banner removed after `600 s`).
   - **Root-Cause Incident Grouping (`IncidentKey` + `OpenIncident`):** Group correlated alerts sharing driver (`chain` / `asset` / `protocol`) into ONE open incident (`"ETH is down 12%. Six positions near limits. Closest: 1.04."`) rather than `N` separate pings.
   - **Rolling Cross-Device Caps on ALL Alert Levels (Coalesce, Never Drop!):**
     - `Active`: **`<= 2/hr`**, **`<= 6/day`**
     - `TimeSensitive`: **`<= 1/incident/30m`**, **`<= 2/hr`**, **`<= 4/day`** (`+1` allowed per severity step when distance-to-liquidation halves or `TTL < 15 m`)
     - `CriticalShield`: **`<= 1/incident`** (re-fires ONLY when `required_action` changes!)
     - Over-cap alerts ALWAYS fold into `OpenIncident` with visible `suppressed_over_cap_count`; **`LossImminence::LossImminent` alerts are NEVER suppressed!**
   - **Watch Exponential Repeat Backoff:** `WATCH_REPEAT_BACKOFF_SECS = [15, 45, 120, 300]` — **action-required alerts ONLY** (empty `&[]` whenever Guardian is handling it!). Cancelled immediately on acknowledgment from any paired device (`< 2 s` sync target).
   - **Acknowledge != Handled:** Action-required `CriticalShield` re-alerts at **`180 s`** and **`480 s`** if no exit transaction has started (`exit_started_at_unix_ms.is_none()`), then stays silently pinned.
   - **Snooze Defaults:** `Active = 4 h (14,400 s)`, `TimeSensitive = 1 h (3,600 s)`, `CriticalShield = None` (cannot be snoozed). Snoozes auto-expire and **break immediately on the next severity step**.
   - **Quiet Hours (`22:00–07:00`) + Overnight Morning Summary (`OvernightSummary`):** Default `wake_on_handled_guardian = false`; overnight Guardian-handled successes batch silently into ONE calm morning digest (`"Overnight: N events, all handled."`, exported via UniFFI `overnight_summary_json`).
   - **Auto-Quieting Signals (`AutoQuietSuggestion`):** `>= 3` dismissals of one non-Critical alert class in `7 d` -> `SuggestDemote` (**never** auto-demote `CriticalShield`!); `> 3` root-cause incidents in `24 h` -> `SuggestWidenLimitOrGuardian`.
   - **Alert-Pipeline Heartbeat (`PipelineHeartbeat`):** Emits **`"Not being watched"`** strictly **once** at **`600 s` (`10 min`)** of node silence, and **once more** at **`86,400 s` (`24 h`)** (exported via UniFFI `evaluate_pipeline_heartbeat_json`), so silence never masquerades as safety.
   - **Mandatory CI Worst-Day Replay Test:** Replays a volatile 24-hour ETH `−12%` flash crash across 6 oscillating positions + bridges + TTLs + overnight Guardian rescues (`app_core_suite::worst_day_volatile_eth_flash_crash_replay_27_rule_policy`) asserting **`<= 8` pushes/day**, **`<= 2` critical**, and **`0` suppressed loss-imminent alerts**.
   - **Zero Promotional / Price-Ticker / Vanity Spam:** HPM NEVER sends token price-pump notifications, APY marketing alerts, or "you haven't opened the app" nudges.
2. **Progressive Disclosure Ladder & Shared Integer Visualization Math:**
   - *Layer 0 (Ambient Glance — Watch / Dynamic Island / Widget):* Status glyph + 1 primary metric (`Net Realizable` or compact wallet-visible code or `ETA`) — zero jargon.
   - *Layer 1 (Verdict — Review Desk / Sentinel Card):* 1 focal Verdict Band + 1 seated `Unsigned export` focal card (`One-Card Ceiling`, `DESIGN.md`).
   - *Layer 2 (Open Evidence):* Hairline editorial sections using the shared **4-decade integer Log Exit-Gap Ruler** (`log_exit_gap_position_bps`: `1bp -> 0`, `10bp -> 2,500`, `100bp -> 5,000`, `1,000bp -> 7,500`, `10,000bp -> 10,000`, zero floats, exported via UniFFI) replacing the broken-axis Gap Lens, plus the **3-segment fixed-zero `StrataMicrobar`** (`costs | earned | incentives`, omitting slivers `< 2 px` / `< 167 bps` on `120 px`).
   - *Layer 3 (Forensic Inspector):* Collapsible single opaque `surface` plate right Inspector (desktop/iPadOS) or detent sheet (mobile) revealing lowered hex calldata, `keccak256` signing hashes, ONNX 32-frame traces, and archive per-chain block hashes.

### 5.6 Calm `< 60 s` First-Run Onboarding (`OnboardingStage`)

Native apps **NEVER** open cold onto a dead-end `HPM-API-OFFLINE` error wall. `ShellSlice.onboarding_stage` (mutated via `AppCommand::SetOnboardingStage`) guides first-run operators in under 60 seconds:
1. **`Welcome`:** Calm editorial welcome presenting all 4 zero-custody entry paths side-by-side.
2. **`DemoPortfolio`:** Explore realistic offline Glacier Ledger dual-valuation fixtures immediately (`0` setup, `0` network, `0` keys).
3. **`WatchOnlyAddress`:** Enter any arbitrary public EVM address (`ADR-010`) for read-only portfolio & history inspection.
4. **`DiscoveringLocalNode`:** Auto-discover local `hpm-api` / `erpc` via loopback / LAN mDNS (Bonjour on Apple, NSD on Android).
5. **`PairedReady`:** Single-QR companion pairing via `HPM-LINK/1` (`_hpm-link._tcp.local`, 6-char BLAKE3 visual SAS) complete.
3. **Keyboard-First Desktop Ergonomics (`macOS` `Cmd` / `Linux & Windows` `Ctrl`):**

| Shortcut | Scope | Action (Strictly Zero 1-Keystroke Blind Execution!) |
| :--- | :--- | :--- |
| `Cmd/Ctrl + K` | Global | Open floating Command Palette (fuzzy search positions, protocols, routes, HCL modules, safe actions) |
| `Cmd/Ctrl + 1..6` | Global | Jump directly to `1` Review Desk, `2` Rail Map, `3` Score, `4` Ledger Wall, `5` Strata, `6` History (`7` Sentinel, `8` Sagas) |
| `Cmd/Ctrl + I` | Global | Toggle right Inspector pane |
| `Cmd/Ctrl + Shift + P` | Global | Toggle `PrivacyMode` (`••••` instant redaction across all windows, Menu Bar/Tray & paired Watch) |
| `Cmd/Ctrl + Enter` | Strategy Score | Run Stage-1 HCL Compile & Quick-Fix check (`< 5 ms`) |
| `Cmd/Ctrl + Shift + Enter` | Strategy Score | Run Compile -> Plan -> Local `evm2` REVM Simulation and focus Review Desk |
| `Cmd/Ctrl + Shift + H` | Review Desk (Armed only) | Open External Signing / Cross-Device Handoff sheet (requires explicit confirmation before export) |
| `Cmd/Ctrl + Shift + C` | Review Desk (Armed only) | Copy verified unsigned EIP-1559 JSON (disabled & announces lock reason whenever `SignGateState != Armed`) |
| `↑ / ↓ / Enter / Esc` | Fleet, Strata, Rail Map | Roving keyboard navigation across virtualized rows/DAG nodes, open Inspector, dismiss popovers & restore focus |

---

## 6. Phased Engineering Roadmap (`N-0` -> `N-5`)

Every phase lands as self-contained, CI-verified PRs aligned 1:1 with `ADR-031` follow-ups, `SPEC-16` token generation, `SPEC-18` `hpm-native-harness`, and `.github/workflows/native-apps.yml`.

| Milestone | Scope & Owned Artifacts | Concrete Testable Exit Gates |
| :---: | :--- | :--- |
| **`N-0` Foundations** *(Core, Tokens, Harness)* | - Add `crates/hpm-app-core` to root `Cargo.toml` (sans-IO reducer, 10 `ViewModelSnapshot` slices, 6-state `SignGateState`, `intel.rs`, `signing_handoff.rs`, `journal.rs`, `privacy.rs`, `watch_sync.rs`, 9-var `TestHarnessConfig`: `HPM_TEST_{FROZEN_CLOCK_MS,DISABLE_MOTION,MOTION_PHASE,THEME,CONTRAST,CVD,LOCALE,DYNAMIC_TYPE,FIXTURE_MODE}` with `HPM_TEST_CVD=off|plus`, `HPM_TEST_LOCALE=en-US|de-CH|pseudo`) + `xtask/alloc-budget.toml` entry (`max_clones <= 4`).<br>- Land `design-tokens/tokens.native.json` + `xtask tokens generate` compiling Apple `GlacierTokens`, GPUI `apps/desktop/crates/hpm-desktop-theme/src/glacier_theme.rs`, and Android `core-design` (`SPEC-16`).<br>- Land `tools/native-harness` (`hpm-native-harness`) + `.github/workflows/native-apps.yml` + `scripts/native-ci/` (`setup-{linux-display,apple-simulators,android-emulator}.sh`, `check-golden-baselines.sh`, `publish-visual-diffs.sh`, `upsert-pr-comment.mjs`, `SPEC-18`). | - `cargo nextest run --workspace --locked` PASS (`100%` sans-IO reducer + signing state-machine proptests)<br>- `xtask no-dyn`, `xtask check-signer-isolation`, `xtask check-heldout`, `xtask alloc-budget --fail-on-regression` PASS<br>- `./scripts/verify-palette.sh` PASS (`66/66`)<br>- `hpm-native-harness run --suite tools/native-harness/fixtures/suites/glacier-core.toml --driver synthetic` PASS + `--inject-fault all` exit code `2` |
| **`N-1` FFI Bridge & Linux/Windows Desktop Alpha** | - Land standalone `integrations/hpm-app-ffi` (`UniFFI 0.31` `u64` handles, `HpmAppCoreHandle`, Tokio effect driver, `.xcframework` + `.aar` build scripts).<br>- Land standalone `apps/desktop/` (`GPUI` `gpui-ce = "0.3"` + `gpui-component` `0.12` behind `hpm-desktop-ui` facade + AccessKit AT-SPI2/UIA + Windows Mica / Linux blur) implementing Shell, Review Desk, Strategy Score IDE (`< 5 ms`), Strata, and 1,000-row virtualized Fleet. | - `cargo tree` custody-isolation gate on `integrations/hpm-app-ffi` & `apps/desktop` (`0` banned / `hpm-exec` crates)<br>- Linux (`ubuntu-latest` Wayland + Mesa Lavapipe + AT-SPI2) & Windows (`windows-latest` DX11 WARP + UIA) `hpm-native-harness run` 5-variant matrix (Light/Dark/CVD+/IncreaseContrast/de-CH) PASS with `SSIM >= 0.995` and `0` a11y regressions |
| **`N-2` Apple Core Suite (macOS, iPadOS, iOS)** | - Land `apps/apple/` SwiftUI 6 + AppKit/UIKit + Metal project linking `HpmAppFfi.xcframework` behind Swift `actor HpmCoreBridge` + `@MainActor @Observable HpmAppStore`.<br>- Implement macOS 26 Tahoe 3-column `NavigationSplitView`, `.inspector`, `Cmd+K`, `MenuBarExtra`; iOS 26 Floating `TabView`, Detent Sheets, Mobile Export Bar; iPadOS 26 adaptive Stage Manager + keyboard shortcuts; Metal 120Hz Firn-vs-Ice, Rail Map, Strata, History charts. | - `macos-15` CI builds universal macOS `.app` + iOS Simulator app cleanly<br>- `hpm-native-harness run --driver macos` and `--driver ios` (with `xcrun simctl status_bar override` + `AX3` Dynamic Type + `CVD+` + Reduce Transparency opaque collapse) PASS<br>- `0` frame drops (`<= 8.33 ms`) in `motion.seal` & 520-row scroll pacing tests |
| **`N-3` Tier-3 Signing, Dynamic Island, Widgets & watchOS** | - Implement full Tier-3 External Signing Orchestrator (WalletConnect v2 + Relay Mailboxes, Safe{Mobile}/Rabby/MetaMask deep links, ERC-4527 Keystone QR, Passkey Safe `P-256` co-signer, durable `redb` `SigningIntentJournal` + `erpc` nonce reconciliation).<br>- Land all 4 `ActivityKit` Live Activities (`.supplementalActivityFamilies([.small])`), `WidgetKit` Small/Medium/Large/StandBy/Lock Screen widgets + `AppIntent` privacy/refresh toggles, Apple `NSUserActivity` Handoff, and pure-SwiftUI `apps/apple/Watch/` (`watchOS 26` Smart Stack, 4 complications, Digital Crown, Double Tap, zero-custody `WatchActionIntent`). | - Simulator & chaos E2E suite proving: (1) process kill mid-signing -> zero double-broadcast, (2) expired TTL locks wallet submission + Garnet Dynamic Island, (3) Widget extension peak RAM `< 20 MiB` (`< 30 MiB` cap), (4) `WatchSnapshotV1 <= 16 KiB` & zero custody calls<br>- `hpm-native-harness run --driver watchos` & `--driver ios` capturing Dynamic Island + Widgets + Watch complications PASS |
| **`N-4` Android Suite & `HPM-LINK/1` Cross-Device Continuity** | - Land `apps/android/` (Jetpack Compose + Material 3 Expressive + Predictive Back + AGSL Firn shader + Jetpack Glance widgets + Android 16 `Notification.ProgressStyle` Promoted Live Updates) over `hpm-app-ffi.aar`.<br>- Implement `HPM-LINK/1` Noise `XX` / `XChaCha20-Poly1305` mDNS LAN + self-hosted relay continuity between Linux/Windows GPUI Desktop and iOS/Android Mobile + E2EE zero-PII push relay (`UNNotificationServiceExtension` + Android Keystore decryption). | - `ubuntu-latest` KVM Android emulator CI (`setup-android-emulator.sh`, `adb` demo mode, `uiautomator`) `hpm-native-harness run --driver android` PASS (including `48 dp` touch-target audit & `font_scale=1.3`)<br>- Automated cross-process `HPM-LINK/1` test proving Linux GPUI -> Android signing handoff, rejection recovery, and zero plaintext leak on relay |
| **`N-5` Sentinel Shield Console, Chaos Proofs & Signed Packaging** | - Complete ExEx Sentinel Shield Console across macOS, Linux/Windows GPUI, iOS/iPadOS, Android, and Watch (200 ms Base Denim / OP Flashblocks / 125 ms Arb PGA live stream, ONNX Tier A/B call-frame viewer, GuardV2 precondition verifier, revocable `PolicyPauseCapability`, Tier-4 Critical-Shield escalation).<br>- Wire full chaos/reorg/background-kill E2E tests and signed release packaging in `.github/workflows/native-apps.yml` (`.AppImage`/`.deb`, notarized `.dmg`, `.msix`, `.ipa`, `.aab`). | - Deterministic reorg (`1..10` blocks), `HTTP 503` offline, ONNX sidecar `SIGKILL` (`W9151`), and notification-fatigue-cap E2E tests PASS across all 7 targets<br>- Unified `hpm-native-harness pr-summary` sticky PR comment verified green with `0` visual/a11y/motion regressions |

---

## 7. Normative Requirements & Acceptance Matrix (`NAT-001`–`NAT-010`)

#### Requirement: `NAT-001` Zero-WebView & Zero-Custody Across All 7 Targets (`INV-NAT-01`, `INV-NAT-02`)
All native binaries and extensions (`apps/desktop/`, `apps/apple/`, `apps/apple/Watch/`, `apps/android/`, `crates/hpm-app-core`, `integrations/hpm-app-ffi`) SHALL contain zero embedded WebViews (no Electron, React Native, Tauri, WKWebView, or WebView2 shells) and zero private-key custody dependencies (`hpm-exec`, `alloy-signer-local`, `eth-keystore`, `secp256k1`, `alloy-signer-{ledger,trezor}`).
- **Verification:** `xtask check-signer-isolation` + `cargo tree` CI gates on isolated workspaces + static binary link inspection.

#### Requirement: `NAT-002` Single Authoritative Fail-Closed Signing Gate (`INV-NAT-05`)
Every native shell SHALL enable Export, Copy, Download, and External Wallet Handoff if and only if `hpm-app-core::sign_gate::SignGateState == Armed`, and SHALL describe the exact lock cause and recovery step on every disabled control when `LockedOffline`, `LockedHazard`, `LockedExpired`, `LockedMissingDigest`, or `LockedDemoMode`.
- **Verification:** `hpm-app-core` unit/proptest matrix + `hpm-native-harness` a11y semantic checks across all 7 targets.

#### Requirement: `NAT-003` Tier-1 `120 Hz` Responsiveness & Slice Isolation
Synchronous Tier-1 actions (HCL edit diagnostics via `intel.rs`, `1,000`-row Fleet filter, Privacy toggle, theme/CVD switch) SHALL complete within `<= 16 ms` (`<= 8.33 ms` target on hardware), emit zero spinners, dirty strictly the affected `SliceRevisions` counter(s), and produce `<= 1.0 px` layout shift on financial numerals.
- **Verification:** `hpm-app-core` Criterion latency benchmarks (`< 5 ms` `intel.rs`) + `hpm-native-harness` frame-pacing & `--max-layout-shift-px` assertions.

#### Requirement: `NAT-004` Zero Double-Broadcast Across Wallet Abandonment, Rejection & Process Kill (`INV-NAT-06`)
Before switching to any external wallet or emitting an ERC-4527 QR / `HPM-LINK/1` handoff, `hpm-app-core` SHALL commit a durable `SigningIntentJournal` (`redb`, `Durability::Immediate`) and SHALL reconcile on-chain nonce / `find_tx_by_nonce` / Safe `ExecutionSuccess` logs via `erpc` upon return or crash restart before permitting any retry or re-export.
- **Verification:** Deterministic failpoint crash tests (kill after journal write, kill during wallet switch, wallet direct broadcast + immediate app kill, wallet rejection `4001`) proving at-most-once broadcast.

#### Requirement: `NAT-005` Anti-Phishing Digest Continuity Over External Wallets
During an active Tier-3 mobile signing handoff, iOS (`ActivityKit` Dynamic Island) and Android 16 (`Notification.ProgressStyle` chip) SHALL display the verified 6-hex `approval_digest` tail and local hardware-clock TTL countdown continuously while the external wallet app is foregrounded, shifting to `saffron` strictly at `<= 20 s` and `garnet` (`"Expired — Do not sign"`) at `0 s` without per-second push spam.
- **Verification:** `IosSimulatorDriver` & `AndroidEmulatorDriver` frozen-clock snapshots at `T−120s`, `T−18s`, and `T+0s`.

#### Requirement: `NAT-006` Mandatory Wave-1 Post-Bridge Re-Simulation & Explicit Re-Approval (`SPEC-07`)
Cross-chain Bridge Sagas SHALL verify destination arrival strictly via `erpc` (`ArrivalVerifier`), SHALL roll back `DestObservedUnfinalized -> SourceConfirmed` cleanly on destination reorg, and SHALL pause at `SettledReserved` for fresh local `evm2` re-simulation (sized to `actual_delivered_amount`) and explicit operator re-approval before Wave 1 signing.
- **Verification:** Reorg-injected cross-chain integration test + mobile/desktop `SagaSlice` state-machine tests.

#### Requirement: `NAT-007` Watch Zero-Custody & Revocable Policy-Pause Guardrail
`apps/apple/Watch/` SHALL hold zero keys, SHALL NEVER present any transaction-signing or broadcast action, SHALL consume strictly `WatchSnapshotV1 <= 16 KiB`, SHALL redact monetary figures when wrist is lowered (`.privacySensitive()`), and SHALL restrict interactive wrist mutations exclusively to `WatchActionIntent::{SilencePassiveAlert, AcknowledgeSentinelEvent, PauseAutomationPolicy, HandoffToCompanion}` where `PauseAutomationPolicy` is strictly disarm-only via a revocable non-EVM `PolicyPauseCapability`.
- **Verification:** Static Swift target audit + `WatchSnapshotV1` serialization size cap test (`<= 16,384 B`) + negative capability test confirming pause token cannot resume or authorize execution.

#### Requirement: `NAT-008` Zero-PII Ambient & Push Privacy (`INV-NAT-08`)
All APNs/FCM push payloads and Apple BLE `NSUserActivity` metadata SHALL contain zero cleartext wallet addresses, USD/token amounts, or strategy internals; remote notification text SHALL decrypt strictly on-device (`UNNotificationServiceExtension` / Android Keystore) using E2EE device keys, and Widgets/StandBy SHALL obey `PrivacyMode` (`••••`).
- **Verification:** Push envelope wire-inspector test asserting zero address/amount substrings in serialized APNs/FCM JSON + widget privacy-toggle snapshot test.

#### Requirement: `NAT-009` `HPM-LINK/1` Cross-Ecosystem Zero-Trust Continuity
Desktop-to-mobile handoff between Linux/Windows GPUI and iOS/Android SHALL authenticate mutually via Noise `XX` + visual 6-char SAS, encrypt all envelopes with `XChaCha20-Poly1305`, prefer zero-cloud local mDNS LAN transport (`_hpm-link._tcp.local`), and verify `approval_digest` independently on the receiving device before displaying the signing sheet.
- **Verification:** End-to-end `HPM-LINK/1` loopback + tampered-envelope rejection test (`E8100` fail-closed on 1-byte mutation).

#### Requirement: `NAT-010` Non-Bothering Notification Fatigue & Accessibility Compliance
The notification dispatcher SHALL enforce `<= 2` Tier-2 Active pushes per rolling hour (coalescing excess via `collapse_id`), `90 s` multi-position correlation coalescing, Focus/Quiet Hours compliance (with Tier-4 `Critical-Shield` strictly opt-in for active exploits/catastrophic hazards), and 100% WCAG 2.2 AA/AAA + `CVD+` + Increase Contrast opaque-chrome collapse across all 7 platforms.
- **Verification:** Notification rate-limiter unit tests + `hpm-native-harness` 5-variant visual/a11y/CVD matrix (`--max-diff-ratio 0.001`, `--min-ssim 0.995`, `--yiq-threshold 0.08`).
