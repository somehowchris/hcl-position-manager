# Rust Desktop, Mobile & Wearable Native Application Stack Evaluation

> **Status:** Research Synthesis & Technical Decision Basis (`2026-12-05`)
>
> **Binding Architectural Decision:** [ADR-031 — Native Multi-Device Application Stack & Shared Sans-IO Core Architecture](../../adr/031-native-app-stack-and-architecture.md)
>
> **Companion Specifications:** [SPEC-16 — Native Apple-Glacier Design System](../../specs/16-native-apple-glacier-design-system.md) · [SPEC-17 — Native Apps Architecture & User Journeys](../../specs/17-native-apps-architecture-and-user-journeys.md) · [SPEC-18 — Native Test Harness & Visual CI](../../specs/18-native-test-harness-and-visual-ci.md)
>
> **Scope:** Rigorously evaluates nine pure-Rust GUI frameworks (`GPUI`, `Iced`, `Slint`, `Xilem/Masonry/Vello`, `Dioxus Native/Blitz`, `Makepad`, `egui`, `Floem`, `GTK4-rs/Relm4`), cross-language Rust FFI bridges (`UniFFI`, `swift-bridge`, `Diplomat`, `Crux` pattern, manual C-ABI/JNI), and hybrid native-shell architectures across all seven target operating systems (**macOS, Linux, Windows, iOS, iPadOS, Android, watchOS**) under HPM's zero-WebView ban and non-negotiable `AGENTS.md` security invariants.

---

## Executive Synthesis: Five Architectural Laws

1. **Zero-WebView Is Both a Hard Policy Mandate and an Engineering Requirement:** Electron, React Native, and Tauri are **permanently banned** (zero embedded Chromium, WebKit, WKWebView, or WebView2 shells; zero JavaScript bridge runtimes). Beyond eliminating `150–400 MiB` browser-process bloat and GC jank under `120 Hz` ProMotion (`8.33 ms` frame budget), browser shells cannot inhabit Apple's `WidgetKit` (`30 MiB` hard extension RAM cap), `ActivityKit` (Dynamic Island / Live Activities), `watchOS`, or Android's `Jetpack Glance` widgets, nor can they deliver authentic platform vibrancy, haptics, or direct in-process Rust execution.
2. **No Single Cross-Platform Rust UI Framework Can Cover All Seven Targets:** `ActivityKit` (Dynamic Island), `WidgetKit` (iOS/iPadOS/StandBy/macOS Desktop Widgets/watchOS Smart Stack), `watchOS 26` (Digital Crown, Double Tap), and `macOS 26 Tahoe` / `iOS 26` Liquid Glass (`.glassEffect()`, `NSVisualEffectView`, `NSUserActivity` Handoff, `MenuBarExtra`) are **SwiftUI-mandated OS APIs** with no cross-platform Rust equivalent. Likewise, Android requires **Jetpack Compose + Material 3 Expressive + Jetpack Glance** for native `120 Hz` composition stability, `uiautomator`/TalkBack semantics, wallet intent/deep-link handoff, and home-screen widgets. Attempting to draw all seven surfaces with one custom Rust renderer produces foreign-feeling apps that forfeit Apple and Android ambient surfaces entirely.
3. **Hybrid Shared Sans-IO Rust Core + Native Platform Shells Is the Unique Pareto Optimum:** Extracting 100% of client business logic, state machines, fail-closed signing gates, offline `< 5 ms` HCL language intelligence (`hpm-hcl::intel` + `hpm-flow`), `hpm-api`/SSE/WS/RPC orchestration, cross-chain saga tracking, ExEx Sentinel alert triage, and zero-float localized formatting into a pure-Rust sans-IO crate (**`crates/hpm-app-core`**) while rendering thin native shells — **SwiftUI 6 + AppKit/UIKit + Metal (`apps/apple/`)** for macOS/iOS/iPadOS/watchOS, **GPUI (`apps/desktop/`)** for Linux & Windows, and **Jetpack Compose + Material 3 Expressive + Glance (`apps/android/`)** for Android — maximizes code reuse (`~75–85%` of non-trivial logic) while achieving 100% native feel, `120 Hz` smoothness, and native OS accessibility trees across every device class.
4. **GPUI Wins Linux & Windows Desktop (`apps/desktop/`) Over Iced, Slint, and Every Emerging Rust Toolkit:** Verified 2025/2026 ecosystem facts produce a decisive separation:
   - **GPUI** (`gpui-ce = "0.3"` / upstream `zed-industries/gpui` spin-out + `longbridge/gpui-kit` `gpui-component` `0.12`, Apache-2.0 / MIT) is the **only** permissive-licensed, production-proven `120 Hz` GPU-accelerated Rust desktop framework that ships **all four** hard HPM requirements today: (i) **native AccessKit integration** (`accesskit_unix` AT-SPI2 on Linux + `accesskit_windows` UIA on Windows for `cua-driver` / `hpm-native-harness`), (ii) **native DirectX 11 on Windows + Vulkan/`wgpu` on Linux** (runnable headlessly in CI via Mesa Lavapipe), (iii) **first-class OpenType `font_features` (`tnum`/`lnum`) via DirectWrite (Windows) & `cosmic-text` (Linux)** plus Zed-grade multi-cursor code editing and virtualized data tables (`gpui-component`), and (iv) **direct in-process Rust linkage to `hpm-app-core`** with zero FFI boundary.
   - **Iced (`0.14`/`0.15`)** is our designated runner-up/fallback, disqualified as primary strictly because upstream `iced-rs/iced` still has **Issue `#552` (AccessKit accessibility) open/unmerged** (blocking WCAG 2.2 AA and `cua-driver` AT-SPI2/UIA testing without adopting System76's GNOME/COSMIC-coupled `libcosmic` fork) and lacks ergonomic high-level OpenType `tnum` exposure.
   - **Slint (`1.13–1.17+`)** is rejected because its open-source license is **GPLv3** (conflicting with HPM's `MIT OR Apache-2.0` permissive binary distribution) while its Royalty-Free license is proprietary-only with mandatory `"Made with Slint"` badge/widget attribution, and its `.slint` DSL creates heavy friction for an HCL code editor and custom `120 Hz` financial DAG/waterfall visualizations.
   - **Xilem/Masonry/Vello** and **Dioxus Native/Blitz** remain **alpha-to-beta** in 2026 (missing production virtualized tables, complex code-editor widgets, and API stability); **Makepad**, **egui**, **Floem**, and **GTK4-rs/Relm4** fail accessibility, native aesthetic (`ADR-026`), Windows parity, or bus-factor gates.
5. **Root-vs-Isolated Workspace Splitting (Extending `ADR-030`) Preserves 100% of `AGENTS.md` Invariants:** `UniFFI 0.31` proc-macros inject `unsafe` `extern "C"` FFI scaffolding and `Arc<dyn Trait>` callback glue that directly conflict with root `#![forbid(unsafe_code)]` and `xtask no-dyn`. Keeping **`crates/hpm-app-core`** inside root `Cargo.toml` (100% `#![forbid(unsafe_code)]`, `0` `dyn`/`Any`, `0` `hpm-exec`/`alloy-signer-local`/`eth-keystore`, `0` monetary floats) while isolating **`integrations/hpm-app-ffi`** (`UniFFI 0.31`, `u64` handles) and **`apps/desktop`** (GPUI) as standalone excluded workspaces mirrors `ADR-030`'s proven `integrations/hpm-reth-*` and `integrations/hpm-onnx-sidecar` topology — and keeping **`apps/apple/Watch/`** pure SwiftUI over `WatchConnectivity` (`WatchSnapshotV1`) avoids Nightly Rust `-Zbuild-std` on Tier-2 `aarch64-apple-watchos`.

---

## 1. HPM Codebase Baseline & Native Workload Decomposition

### 1.1 Existing Repository Architecture & Hard Gates

Inspection of `Cargo.toml`, `AGENTS.md`, `PRODUCT.md`, `DESIGN.md`, `crates/hpm-wasm/`, `crates/hpm-api/`, `crates/hpm-runtime/`, `xtask/src/no_dyn.rs`, `xtask/src/signer_isolation.rs`, `xtask/alloc-budget.toml`, and [ADR-030](../../adr/030-reth-exex-live-simulation-and-state-indexing.md) establishes the exact engineering constraints any native app architecture MUST satisfy without relaxing a single gate:

| Repository Surface / Gate | Verified Ground Truth (Dec 2026) | Implication for Native Apps |
| :--- | :--- | :--- |
| **Root Workspace (`Cargo.toml`)** | Rust `1.100`, Edition `2024`, `MIT OR Apache-2.0`, `26` crates + `bins/hpm-cli` + `examples/rust` + `xtask`. Workspace lints: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `indexing_slicing = "deny"`, `as_conversions = "deny"`, `float_cmp = "deny"`. | Core native app state/logic crate (`crates/hpm-app-core`) MUST live in root workspace and inherit 100% of workspace lints, zero `unsafe`, zero panics, zero `as` casts, zero monetary floats. |
| **Isolated Integrations (`ADR-030`)** | `exclude = ["integrations/*"]` isolates `hpm-reth-{mainnet,base}`, `hpm-op-reth`, and `hpm-onnx-sidecar` (and standalone `tools/native-harness`) with independent `Cargo.lock` files so upstream `dyn` / C FFI never contaminates root crates. | Same proven isolation boundary applies cleanly to `integrations/hpm-app-ffi` (UniFFI `unsafe` C-ABI proc-macros) and `apps/desktop` (GPUI UI trait objects & GPU SDK crates). |
| **Law 1 (`xtask no-dyn`)** | `syn` AST + macro token-stream check enforcing **0 `dyn Trait`**, **0 `std::any::Any`**, **0 downcasts**, **0 `include!`**, **0 `#[path]`** across all root workspace members (`409` files / `26` packages PASS). | `crates/hpm-app-core` MUST use closed static enums (`AppCommand`, `AppEffect`, `SurfaceRoute`, `SignGateState`) — zero `Box<dyn ...>` or type erasure. |
| **`INV-CLI-06` (`xtask check-signer-isolation`)** | Closed 7-crate `WORKSPACE_SIGNER_REACHABLE_ALLOWLIST`; `alloy-signer-local` & `eth-keystore` allowed ONLY in `hpm-exec` (normal) and `hpm-fork-proofs` (dev); `hpm-api` depends on `hpm-runtime` with `default-features = false` (`0` custody deps). Permanent ban on `secp256k1`, `alloy-signer-{ledger,trezor,aws,gcp}`, `coins-bip32`, `coins-bip39`, `yubihsm`, `ethers`, `op-revm`, `rhai`, `alloy`. | Native core, FFI bridge, desktop, mobile, and watch apps MUST NEVER enter the custody allowlist, NEVER link `hpm-exec` or any hardware-wallet/signing crate, and NEVER accept/store private keys or mnemonics. Execution terminates strictly at certificate-bound unsigned EIP-1559 payloads & external wallet handoff. |
| **Sans-IO Precedent (`crates/hpm-wasm`)** | Zero-clone (`max_clones = 0`) sans-IO bridge exposing `hpm-hcl::intel` + `hpm-flow` + `hpm-registry` (`init_catalog`, `analyze`, `complete`, `hover`, `definition`) with BLAKE3 document caching and UTF-16 diagnostic spans. | `crates/hpm-app-core` reuses `hpm-hcl::intel`, `hpm-flow`, `hpm-registry`, and `hpm-domain` directly in native Rust — delivering `< 5 ms` offline HCL autocomplete, hover, diagnostics, and live 5-pass DAG solving on Desktop & Mobile without any server round-trip or WebAssembly runtime! |
| **Backend API (`crates/hpm-api`)** | Axum `0.8` + `utoipa 5` OpenAPI 3.1 (`max_clones = 0`), `X-HPM-Session` auth, global recursive `INV-CLI-06` JSON POST scanner, bounded ring-buffer `EventBus` (`GET /v1/events` SSE w/ `Last-Event-ID` replay & `stream.resync_required`, `GET /v1/ws` WebSocket). | Native apps talk over loopback/LAN/mTLS to local `hpm-api` (or direct local `erpc` via `hpm-rpc` in zero-daemon mode) with `Last-Event-ID` resumable streaming and zero third-party indexers (`ADR-001`). |
| **Allocation Budget (`xtask alloc-budget`)** | Strict per-crate non-test clone ceilings (`hpm-api = 0`, `hpm-wasm = 0`, `hpm-exex-core = 0`, `hpm-kernel = 0`); `Arc`/`Bytes` refcount bumps exempt. | `crates/hpm-app-core` publishes immutable `Arc<ViewModelSnapshot>` slices and `Arc<str>` formatted fields to stay near `0` non-test deep clones. |
| **Visual & Accessibility Truth (`DESIGN.md` / `ADR-026` / `SPEC-10`)** | 66 OKLCH tokens (33 Light + 33 Dark, 100% sRGB in-gamut, Machado-2009 CVD+ validated), Three-Voice typography (`Instrument Serif` / `Geist` tabular lining `tnum`+`lnum` / `Geist Mono`), Firn stipple vs. Ice solid dual valuation, Gap Lens broken axis, 13-shape status glyph grammar, WCAG 2.2 AA/AAA (`>= 14:1` on amounts, `>= 7:1` brand), `en-US` + authentic `de-CH` (`U+2019`), `prefers-reduced-motion`, zero external CDN assets. | Native apps MUST translate (not discard) Firn & Ice onto native materials, guarantee OpenType `tnum`/`lnum` on every figure, preserve density-based Firn-vs-Ice CVD safety, ship 100% self-hosted/OS fonts, and expose full native accessibility trees to `hpm-native-harness`. |

### 1.2 Operational Workload Requirements Across 7 Targets

A native UI stack for `hpm` is **not** a marketing form app — it is a real-time institutional DeFi pre-execution workbench and position-protection console spanning eight demanding interactive workloads:

1. **Review Desk:** Sculptural Verdict Hero Band (`Clean` Glacier field `--glacier-field` / `Caution` Saffron rule / `Critical` 4-sided Garnet Hazard Slab), real-time server-clock-anchored `SimulationCertificate` TTL countdown (Saffron at `<= 20 s`, Garnet on expiry), Firn stipple vs. Ice solid dual-valuation comparator with Gap Lens axis break, signed floating proceeds waterfall, gas & L1 DA breakdown, and single-predicate fail-closed unsigned EIP-1559 Export Rail.
2. **Rail Map:** Pan/zoom multi-wave cross-chain execution DAG with whisper-tinted chain lanes, `1 px` orthogonal/45° edges, circular port dots, corner-tick atomic bundle brackets, async bridge boundaries, and synchronized ABI call inspector.
3. **Strata:** Recursive claim-graph tree (ERC-4626, CLM, Pendle, lending wrappers) with shared composition scale, owned vs. look-through separation, and sticky compact row controls.
4. **Ledger Wall (Fleet):** `500+` position virtualized ledger scrolling at `120 Hz` (`<= 8.33 ms`/frame) with zero dropped frames, exception triage queue, and log-scale exit-friction scatter plot linked bidirectionally to ledger rows.
5. **Historical Analytics:** Arbitrary EVM wallet (`ADR-010`) archive-RPC equity curve with explicit breaks at unpriced checkpoints, attribution waterfall, FIFO/LIFO/HIFO tax-lot table, and RFC 4180 CSV/JSON export.
6. **Strategy Score (HCL IDE):** Multi-line declarative HCL editor with syntax highlighting, inline error squiggles, hover docs, go-to-definition, `ADR-025` SHA-256 module catalog, live side-by-side solved DAG preview, and `< 5 ms` local typing latency.
7. **ExEx Sentinel Shield & Cross-Chain Saga Console (`ADR-030`):** Sub-second Base Denim (`200 ms`) / Optimism Flashblocks (`200 ms`) / Arbitrum (`125 ms` PGA) threat telemetry, 4-layer anti-bait digest verification, and durable multi-wave bridge saga state monitoring.
8. **Ambient & Companion Surfaces:** macOS `MenuBarExtra` & Desktop Widgets; iOS `ActivityKit` Dynamic Island & Live Activities (bridge transit, pending tx, external-wallet signing deadline, Sentinel alert) & `WidgetKit` (Home/Lock/StandBy); Android `Jetpack Glance` widgets & Foreground Service; `watchOS 26` Smart Stack, complications, Digital Crown, Double Tap, and haptic severity escalation.

---

## 2. Exhaustive 2025/2026 Framework Dossiers

Every framework below was verified against its late-2025/2026 release state, crates.io availability, rendering backend architecture, AccessKit / OS accessibility implementation, text shaping, licensing terms, and production track record.

### 2.1 GPUI (`zed-industries/gpui`, `gpui-ce v0.3`, `longbridge/gpui-kit` / `gpui-component v0.12`)

- **Paradigm & Architecture:** Hybrid immediate/retained GPU-accelerated Rust UI framework originated by Zed Industries for the Zed code editor. Uses a typed entity/context model (`Entity<T>`, `cx.notify()`), Flexbox/Grid layout via `taffy`, and a batched 2D GPU scene graph (`quad`, `shadow`, `underline`, `path`, `monochrome_sprite`, `polychrome_sprite`, `surface`).
- **2025/2026 Maturity & Governance Reality:**
  - Historically coupled inside `zed-industries/zed`, GPUI underwent a pivotal 2025/2026 decoupling: (1) Zed Industries spun out an official standalone **`zed-industries/gpui`** repository alongside crates.io snapshots, (2) community maintainers established **`gpui-ce`** (GPUI Community Edition, `gpui-ce = "0.3"` on crates.io under open RFC governance), and (3) Longbridge built **`longbridge/gpui-kit` / `gpui-component`** (reaching `v0.11`–`v0.12` in late 2026, shipping virtualized tables, dockable workspaces, charts, command palettes, and code editors on top of pinned `gpui-pre` / GPUI snapshots).
  - **Production Track Record:** Powers Zed across macOS, Linux, and Windows at `120 Hz` with millions of lines of real-world code-editing usage, plus Longbridge's institutional financial trading desktop applications (`gpui-kit` originates from a securities brokerage!).
- **Licensing:** Upstream GPUI & `gpui-kit` are **Apache-2.0** (even though the Zed editor application itself is GPL-3.0); `gpui-ce` is **`MIT OR Apache-2.0`**. 100% compatible with HPM's `MIT OR Apache-2.0` license with zero copyleft contamination and zero attribution-badge requirements.
- **Rendering Backends & Headless CI:**
  - **macOS:** Native Metal (MSL shaders).
  - **Linux:** Native **Vulkan** (via `wgpu` / `blade-graphics`) supporting both **Wayland and X11**. Runs reliably in headless Linux GitHub Actions CI via **Mesa Lavapipe** (`VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.x86_64.json` + `Xvfb`) plus GPUI's built-in `TestApp` offscreen capture.
  - **Windows:** Native **DirectX 11** (HLSL shaders) — explicitly migrated away from Vulkan/Blade by Zed to guarantee stability across Windows 10/11 GPUs and headless CI VMs (DirectX WARP software adapter fallback).
  - **Mobile/Watch:** **None** (desktop-only).
- **Accessibility (AccessKit / AT-SPI2 / UIA / NSAccessibility):**
  - **Native AccessKit integrated directly in GPUI** (`accesskit`, `accesskit_macos`, `accesskit_unix`, `accesskit_windows` in `crates/gpui/src/window/a11y.rs` + `examples/a11y.rs`), with active `gpui-kit` ARIA role/state builders (`disabled`, `read_only`, `aria_current`, `aria_live`). Exposes genuine **AT-SPI2** nodes on Linux and **UI Automation (UIA)** nodes on Windows directly to `cua-driver`, Orca, and NVDA.
  - **Known Late-2026 Caveats (Verified & Mitigable):** Upstream Zed issues track Linux/X11 window-origin bounds synchronization (`#67304`, `#66729`) and cached-view accessibility node drops (`#66690`). Both are cleanly mitigated in `apps/desktop`: prefer Wayland + AT-SPI2 on Linux (with X11 bounds patch pinned in `apps/desktop/Cargo.lock`) and prohibit wrapping interactive controls or financial amounts inside GPUI paint caches that bypass a11y node emission.
- **Text Shaping (`tnum`/`lnum`) & HCL Code Editor:**
  - Delegates shaping to **CoreText** (macOS), **DirectWrite** (Windows), and **`cosmic-text`** (Linux), exposing OpenType `font_features` (`"tnum": true`, `"lnum": true`) first-class on both UI and buffer text styles.
  - Unmatched in Rust for IDE-grade HCL editing (`Strategy Score`): sub-millisecond incremental text layout, multi-cursor selection, IME, inline diagnostic squiggles, hover popovers, and `gpui-component` virtualized tables (`520+` Ledger Wall rows at `120 Hz`).
- **Custom Graphics & Animation (`Firn & Ice`):**
  - GPUI does not expose arbitrary raw WGSL fragment passes inline inside elements without backend extensions, **but** its `canvas(prepaint, paint)` element + `PathBuilder::{fill, stroke}` + `Window::paint_path` + `Window::paint_quad` + `RenderImage` (compositing pre-rasterized or offscreen-`wgpu` stipple/contour textures) covers 100% of Glacier Ledger's visual vocabulary (Firn stipple fills, solid Ice bars, hatched waterfalls, Gap Lens broken axes, Lonser Rail Map `1 px` orthogonal edges & corner-tick brackets, log-scale scatter plots) cleanly within the `8.33 ms` `120 Hz` budget.
- **`AGENTS.md` Compatibility:** GPUI uses `AnyElement` / trait-object elements internally, so `apps/desktop/` MUST live as a standalone workspace excluded from root `Cargo.toml` while linking `crates/hpm-app-core` directly in-process with zero FFI overhead.
- **Verdict:** **ADOPT for Linux & Windows Desktop (`apps/desktop/`).**

---

### 2.2 Iced (`0.13` / `0.14` / `0.15` + System76 `COSMIC` / `libcosmic`)

- **Paradigm & Architecture:** Pure-Rust Elm Architecture (`State`, `Message`, `update`, `view`, `subscription`). Cleanly aligns conceptually with HPM's sans-IO reducer model.
- **2025/2026 Maturity & Production Track Record:** Very strong momentum driven by System76's **COSMIC desktop environment**. `Iced 0.14` (late 2025) and `0.15` progression added reactive rendering, headless simulator testing, improved IME, concurrent image decoding, and Rust 2024 readiness.
- **Licensing:** **MIT** — 100% compatible with HPM.
- **Rendering Backends & Headless CI:**
  - `iced_wgpu` (Vulkan / Metal / DX12 / WebGPU) with first-class custom **WGSL `widget::Shader`** (ideal for procedural Firn stipple shaders!) and `widget::Canvas` (`lyon` vector tessellation).
  - **`iced_tiny_skia` pure-CPU software fallback** — zero-GPU headless CI rasterization out of the box (an advantage over GPUI's Lavapipe requirement).
  - **Mobile/Watch:** Experimental/unproven on iOS & Android; zero `ActivityKit`/`WidgetKit`/`watchOS`.
- **Accessibility (THE DECISIVE BLOCKER):**
  - Mainline upstream `iced-rs/iced` **STILL HAS Issue `#552` ("Implement accessibility support") OPEN / NOT MERGED** in `0.14` and `0.15`!
  - Functional AccessKit trees exist ONLY in downstream forks — primarily System76's **`pop-os/libcosmic`** (`a11y` feature, coupled to COSMIC/Linux desktop conventions and weaker on Windows) or small community forks (`plushie-iced`).
  - Shipping `apps/desktop` on mainline Iced today would leave Linux AT-SPI2 and Windows UIA trees empty — violating **WCAG 2.2 AA** (`PRODUCT.md`) AND breaking **`cua-driver` / `hpm-native-harness`** element-token E2E testing on both Linux and Windows!
- **Text Shaping (`tnum`) & Code Editor:**
  - Powered internally by **`cosmic-text`**, which supports `Attrs::font_features` (`tnum`/`lnum`) at the low-level crate API, **but** high-level Iced widgets (`text()`, button labels) abstract away `cosmic-text::Attrs`, requiring custom widget overrides to guarantee `tnum` across every financial figure.
  - `widget::text_editor` + `iced_highlighter` handles basic multi-line syntax highlighting, but lacks Zed/GPUI-grade inline diagnostic overlays, virtualized 500+ row institutional tables, and dockable inspector splits out of the box.
- **Verdict:** **REJECT as Primary; DESIGNATED FALLBACK for `apps/desktop/`** if mainline `iced` merges AccessKit (`#552`) cleanly across Linux AT-SPI2 + Windows UIA and exposes first-class `FontFeatures` before Desktop GA.

---

### 2.3 Slint (`1.13–1.17+`)

- **Paradigm & Architecture:** Compiled declarative `.slint` markup DSL paired with Rust (or C++) backend logic, featuring property bindings, built-in animations, and an ultra-small runtime (`< 300 KiB` RAM on MCUs).
- **2025/2026 Maturity & Production Track Record:** Highly polished and production-proven across Linux, Windows, macOS, Android, iOS, and embedded hardware. `1.13–1.17+` added system tray icons, drag-and-drop, global shortcuts, native tooltips, and rich text/Markdown support.
- **Rendering & Accessibility:** **Always-on AccessKit** (excellent AT-SPI2 / UIA / NSAccessibility trees) and flexible `Skia`, `FemtoVG`, `wgpu`, and software backends.
- **Why Slint Is Rejected for HPM (Three Hard Disqualifiers):**
  1. **License Conflict With HPM's `MIT OR Apache-2.0` Open-Source Posture:** Slint is triple-licensed under **(a) GNU GPLv3**, **(b) Royalty-Free License** (strictly for proprietary desktop/mobile/web apps with mandatory `"Made with Slint"` `AboutSlint` widget or download-page attribution; excludes embedded), or **(c) Paid Commercial License**. Because HPM is a public `MIT OR Apache-2.0` open-source repository (`Cargo.toml`), linking Slint under GPLv3 forces the distributed desktop binary under **GPLv3 copyleft** (blocking permissive downstream/institutional forks unless every fork separately registers under Slint's proprietary Royalty-Free attribution terms or buys a commercial license).
  2. **DSL Friction on IDE & Custom Financial Canvas Workloads:** Writing a live HCL code editor (`Strategy Score` with inline diagnostics, autocomplete popup positioning, semantic hover, and go-to-definition) plus an interactive pan/zoom Lonser Rail Map DAG and broken-axis Gap Lens waterfall inside `.slint` markup requires escaping the DSL into raw pixel buffers / custom Skia callbacks — negating Slint's ergonomic advantage.
  3. **Cannot Replace Native Apple/Android Ambient Surfaces:** Cannot build `ActivityKit` Dynamic Island, `WidgetKit` (`30 MiB`), `watchOS` apps/complications, macOS Liquid Glass vibrancy, or Android `Glance` widgets.
- **Verdict:** **REJECT.**

---

### 2.4 Xilem / Masonry / Vello / Parley (Linebender Stack)

- **Paradigm & Architecture:** Next-generation pure-Rust reactive UI (`Xilem`) layered over a retained widget tree (`Masonry`), GPU-compute 2D vector renderer (`Vello` GPU + `Vello Hybrid` + `Vello CPU`), pure-Rust text layout (`Parley` + `Glifo`), and first-class `AccessKit`.
- **2025/2026 Maturity:** Foundational crates (`Parley`, `AccessKit`, `Vello Hybrid`/`CPU`) achieved notable external adoption (Bevy, Blitz, Gosub), and Masonry added multi-window support and core styling. However, **Xilem and Masonry themselves remain alpha-to-beta** with frequent breaking API changes and significant widget gaps (no production virtualized multi-column data grid, immature rich code-editor/selection/IME widgets, no native desktop dock/menu/tray polish).
- **Licensing:** `Apache-2.0` / `MIT OR Apache-2.0` — ideal long-term license.
- **Verdict:** **REJECT for 2026 Production; MONITOR.** Our thin `hpm-desktop-ui` facade keeps a future migration to Xilem/Masonry low-cost once Masonry reaches `>= 0.6` and Xilem `>= 0.4` with stable virtualized tables and text editing.

---

### 2.5 Dioxus Native / Blitz (`Dioxus 0.7+`)

- **Paradigm & Architecture:** Non-WebView pure-Rust HTML/CSS rendering engine (`Blitz`: `Stylo` CSS cascade + `Taffy` Flexbox/Grid + `Parley` text + `Vello`/`WGPU` GPU renderer + `AccessKit`) driven directly by Dioxus's Rust virtual DOM (~12 MB binary, zero JavaScript engine, zero Chromium/WebKit).
- **2025/2026 Maturity:** Transitioned from closed R&D to public alpha/beta in `Dioxus 0.7+`. Renders clean static/reactive UIs and avoids OS WebViews, **but** explicitly remains bleeding-edge: incomplete complex form/editing controls, no CodeMirror-equivalent native HCL editor, Vello compute-shader driver edge cases across fragmented Windows/Linux GPUs, and web-DOM abstractions that fight true desktop-native windowing, menus, and macOS/iOS/watchOS ecosystem APIs.
- **Licensing:** `MIT OR Apache-2.0`.
- **Verdict:** **REJECT for Production; MONITOR.**

---

### 2.6 Makepad

- **Paradigm & Architecture:** Custom retained Rust UI framework + live-reloading `live_design!` DSL with custom GPU shaders (Metal, Vulkan, DX11, OpenGL, WebGL) targeting desktop, mobile, and WASM.
- **2025/2026 Maturity & Gaps:** Impressive custom shader velocity and smooth animations, **but**: (1) **immature/partial AccessKit coverage** (hard blocker for WCAG 2.2 AA and `cua-driver` AT-SPI2/UIA E2E automation), (2) uniform custom-drawn look that feels visibly non-native on macOS, Windows, Linux, iOS, and Android, (3) idiosyncratic macro DSL with a very small core maintainer bus factor, and (4) zero `ActivityKit` / `WidgetKit` / `watchOS` / Android `Glance` capability.
- **Licensing:** `MIT OR Apache-2.0`.
- **Verdict:** **REJECT.**

---

### 2.7 egui

- **Paradigm & Architecture:** Pure-Rust immediate-mode GUI (`MIT OR Apache-2.0`) over `wgpu`/`glow` with optional `AccessKit` integration.
- **Why Rejected:** Immediate-mode full-tree rebuilds make `120 Hz` idle battery/CPU efficiency poor on long-running operator workstations, unstable per-frame widget identities create friction for AccessKit screen-reader focus & `cua-driver` element-token stability on large virtualized tables, complex text shaping/IME/editorial typography (`Instrument Serif` + `Geist` `tnum`) lags native shapers, and its aesthetic defaults to an unmistakable "game-engine debug overlay" antithetical to `ADR-026` ("Firn & Ice").
- **Verdict:** **REJECT.**

---

### 2.8 Floem

- **Paradigm & Architecture:** Fine-grained reactive (Leptos/Solid-inspired signals) retained Rust desktop UI (`MIT`) using `taffy`, `cosmic-text`, `vello`/`wgpu`/`tiny-skia`, and `AccessKit` (originated for the Lapce editor).
- **Why Rejected:** Smaller contributor base and slower release cadence in 2025/2026 than both GPUI and Iced; weaker Windows/Wayland IME and native window-chrome polish; lacks a production-hardened institutional component ecosystem comparable to `gpui-component` or COSMIC.
- **Verdict:** **REJECT.**

---

### 2.9 GTK4-rs / Relm4

- **Paradigm & Architecture:** Idiomatic Elm-architecture Rust wrapper (`Relm4`, `MIT/Apache-2.0`) over `gtk4-rs` / GTK4 (`LGPL-2.1`) and `libadwaita`.
- **Strengths:** **Gold-standard native Linux/GNOME accessibility (AT-SPI2)**, native IME, native scrolling, and rock-solid Wayland integration.
- **Why Rejected for Cross-Desktop Linux + Windows:** On **Windows**, GTK4 looks unmistakably foreign (GNOME chrome rather than Windows 11 Mica/Fluent conventions), bundles a heavy C/GLib/Pango/Cairo/HarfBuzz/GTK4 DLL tree with LGPL dynamic-linking packaging overhead, lacks native DirectX 11 integration, and offers inferior ergonomics for custom `120 Hz` GPU-accelerated financial graphs compared to GPUI. Splitting Linux (Relm4) and Windows (WinUI 3 / Rust-WinRT) would add a fourth UI codebase for zero user-facing benefit over a single GPU-accelerated GPUI Linux+Windows codebase.
- **Verdict:** **REJECT.**

---

### 2.10 Explicitly Banned WebView / JS-Bridge Shells (Baseline Disqualification)

| Banned Stack | Hard Disqualification |
| :--- | :--- |
| **Electron** | **Permanently banned.** Embeds Chromium + Node.js (`150–400 MiB` RAM floor, multi-process IPC jank, non-native macOS/Windows chrome, zero mobile/watch/widget support). |
| **Tauri** | **Permanently banned.** Embeds OS WebView (`WKWebView` / `WebKitGTK` / `WebView2`): WebKitGTK on Linux suffers severe Wayland/NVIDIA rendering bugs, inconsistent CSS/font rendering across 3 engines, no `120 Hz` ProMotion native animations, no `ActivityKit`/`WidgetKit`/`watchOS`, and WebView DOM accessibility bridges degrade `cua-driver` native element fidelity. |
| **React Native** | **Permanently banned.** Ships a JavaScript engine (Hermes/JSC) + serialization bridge, cannot natively author `WidgetKit` (`30 MiB` SwiftUI-only) / `ActivityKit` / `watchOS` without dropping back to pure Swift, poor desktop maturity (especially Linux), and introduces a large npm supply-chain attack surface inappropriate for an institutional zero-custody signing workbench. |

---

### 2.11 Hybrid Shared-Core + Native-Shell Architecture (The Winner)

- **Shared Core (`crates/hpm-app-core`, root workspace):** Pure Rust, `#![forbid(unsafe_code)]`, `0` `dyn`, `0` custody crates, `0` monetary floats, Crux/Elm sans-IO state reducer + deterministic view-model projection + direct `hpm-hcl::intel` & `hpm-flow` reuse.
- **FFI Boundary (`integrations/hpm-app-ffi`, standalone workspace):** Thin `UniFFI 0.31` (`u64` handles, proc-macro-only, zero business logic) emitting Swift 6 `.xcframework` and Kotlin/JNI `.aar`.
- **Apple Suite (`apps/apple/` — 4 of 7 targets):** One multiplatform **SwiftUI 6 + AppKit/UIKit + Metal (`Canvas` / `Swift Charts` / `ShaderLibrary` MSL)** codebase covering **macOS 26 Tahoe**, **iOS 26**, **iPadOS 26**, **watchOS 26**, plus native **`WidgetKit`** and **`ActivityKit`** (Dynamic Island / Live Activities).
  - Unlocks authentic Apple HIG (`NavigationSplitView`, `MenuBarExtra`, Liquid Glass `.glassEffect()`/`NSVisualEffectView`, `NSUserActivity` Handoff, `CoreHaptics`/`.sensoryFeedback`, `Dynamic Type` `xSmall`–`AX5`, `VoiceOver` `NSAccessibility`/`UIAccessibility`, `XCUITest`, Display P3 wide gamut, and `120 Hz` ProMotion Metal rendering).
  - **`apps/apple/Watch/`** runs pure SwiftUI fed by versioned `WatchSnapshotV1` payloads over `WatchConnectivity` / App Group (zero Nightly Rust `-Zbuild-std`, zero key custody).
- **Linux & Windows Desktop (`apps/desktop/` — 2 of 7 targets):** Standalone Rust **GPUI** workspace (`gpui-ce = "0.3"` / upstream `zed-industries/gpui` + `gpui-component` `0.12` behind thin `hpm-desktop-ui` facade) linking `crates/hpm-app-core` **directly in-process with zero FFI**. Native DirectX 11 (Windows) + Vulkan/`wgpu` (Linux Wayland/X11 + Lavapipe CI), native AccessKit (`AT-SPI2` + `UIA`), native DirectWrite/`cosmic-text` (`tnum`/`lnum`), Zed-grade HCL Score editor and virtualized Ledger Wall.
- **Android (`apps/android/` — 1 of 7 targets):** Pure native **Jetpack Compose + Material 3 Expressive + Jetpack Glance** (Widgets) + AGSL `RuntimeShader` + Kotlin Coroutines/`StateFlow` consuming `hpm-app-ffi` `.aar`, native `Modifier.semantics` -> `uiautomator`/TalkBack, and native Android wallet intent/deep-link handoff.

---

## 3. Master Architectural Evaluation Matrix

Scoring scale per technical axis: **5** = Best-in-class production-ready · **4** = Strong with minor mitigable gaps · **3** = Workable with notable engineering friction · **2** = Major gap / alpha · **1** = Hard blocker / unsupported.

| Candidate | License vs. `MIT/Apache-2.0` | 7-Target Coverage | 120Hz Smoothness & Shaders | GPU Backend & Headless CI | Native A11y Tree (`cua-driver`) | Text (`tnum`) & HCL IDE | Apple Ambient (`Island`/`Watch`) | Native OS Feel (`ADR-026`) | Core Zero-`dyn`/Zero-`unsafe` | Governance & Maintainability | Disposition |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Hybrid: `hpm-app-core` + SwiftUI/Metal + GPUI + Compose** | **5** (`MIT/Apache-2.0`) | **5** (All 7 + Widgets/Island) | **5** (Metal / DX11 / Vulkan / AGSL) | **5** (Simulators + Lavapipe + WARP) | **5** (AX + UIA + AT-SPI2 + XCUITest + uiautomator) | **5** (CoreText / DirectWrite / cosmic-text / Skia) | **5** (First-class SwiftUI) | **5** (True OS-native everywhere) | **5** (Isolated FFI/UI per `ADR-030`) | **5** (Zero single-vendor trap) | **ADOPT (`ADR-031`)** |
| **GPUI alone** (`gpui-ce` / `zed-industries/gpui`) | **5** (`Apache-2.0` / `MIT`) | **2** (Desktop only; 0 mobile/watch) | **5** (120Hz scene graph + `canvas`) | **4** (Metal/DX11/Vulkan + Lavapipe) | **4** (AccessKit native; X11 bounds caveat) | **5** (Native shapers + `tnum` + Zed editor) | **1** (Impossible) | **4** (Custom GPU; crisp desktop) | **4** (Isolated workspace) | **3** (Zed vs `gpui-ce` split) | **ADOPT for Linux & Windows only** |
| **Iced (`0.14`/`0.15`)** | **5** (`MIT`) | **2** (Desktop-first; 0 Apple ambient) | **5** (`wgpu` + WGSL `widget::Shader`) | **5** (`wgpu` + `tiny-skia` CPU) | **1** (Upstream `#552` AccessKit OPEN!) | **3** (`cosmic-text`; weak `tnum` widget API) | **1** (Impossible) | **3** (Custom Elm; COSMIC-tinted) | **4** (Isolated workspace) | **4** (System76 COSMIC backed) | **FALLBACK for Linux/Windows** |
| **Slint (`1.13–1.17+`)** | **1** (GPLv3 or proprietary badge!) | **3** (Desktop + iOS/Android; 0 Watch/Island) | **4** (Skia/`wgpu`/FemtoVG) | **5** (Software + GPU) | **5** (Always-on AccessKit) | **2** (`.slint` DSL fights HCL IDE) | **1** (Impossible) | **3** (Custom styled controls) | **4** (Isolated workspace) | **4** (SixtyFPS GmbH) | **REJECT** |
| **Xilem / Masonry / Vello** | **5** (`Apache-2.0`) | **2** (Desktop-first; alpha) | **5** (Vello GPU/Hybrid/CPU) | **4** (Vello CPU fallback) | **4** (First-class AccessKit) | **3** (`Parley`; editor widgets missing) | **1** (Impossible) | **3** (Early custom widgets) | **4** (Isolated workspace) | **3** (Pre-1.0 churn) | **MONITOR** (Masonry `>= 0.6`) |
| **Dioxus Native / Blitz** | **5** (`MIT/Apache-2.0`) | **3** (Desktop + mobile alpha) | **4** (Vello/`wgpu`, driver edge cases) | **3** (Vello alpha) | **3** (AccessKit alpha) | **2** (Immature code editor) | **1** (Impossible) | **2** (Web CSS paradigm) | **4** (Isolated workspace) | **3** (Early beta) | **MONITOR** |
| **Makepad** | **5** (`MIT/Apache-2.0`) | **3** (Desktop + mobile; 0 Watch/Island) | **5** (Custom GPU shaders) | **3** (Custom GL/Vulkan/DX11) | **1** (Partial/immature a11y) | **4** (Built-in IDE) | **1** (Impossible) | **2** (Non-native uniform chrome) | **3** (Heavy DSL macros) | **2** (Small bus factor) | **REJECT** |
| **egui** | **5** (`MIT/Apache-2.0`) | **2** (Desktop/WASM) | **2** (IMGUI per-frame CPU burn) | **4** (`wgpu`/`glow`) | **2** (Unstable IMGUI node IDs) | **2** (Basic text; poor `tnum` polish) | **1** (Impossible) | **1** (Debug-tool look; violates `ADR-026`) | **4** (Isolated workspace) | **4** (Active community) | **REJECT** |
| **Floem** | **5** (`MIT`) | **2** (Desktop only) | **4** (`wgpu`/`vello`/`tiny-skia`) | **4** (`tiny-skia` fallback) | **3** (AccessKit integrated) | **3** (`cosmic-text`; Lapce heritage) | **1** (Impossible) | **3** (Custom reactive) | **4** (Isolated workspace) | **2** (Small team) | **REJECT** |
| **GTK4-rs / Relm4** | **3** (`MIT` wrapper + `LGPL-2.1` GTK4) | **1** (Linux-native; poor Windows) | **3** (GSK Vulkan/GL; weaker shaders) | **4** (Linux native; heavy Win DLLs) | **5** (Linux AT-SPI2 native) | **4** (Pango/GtkSourceView) | **1** (Impossible) | **5** Linux / **1** Windows | **3** (GObject C FFI) | **4** (GNOME ecosystem) | **REJECT** |
| **Electron / Tauri / React Native** | N/A | **1–3** (Zero Watch/Island native) | **1–2** (Browser/JS bridge jank) | **2** (WebView divergence) | **2** (DOM bridge quirks) | **3** (CodeMirror WebView) | **1** (Cannot build SwiftUI extensions) | **1–2** (WebView uncanny valley) | **1** (JS runtime surface) | N/A | **HARD BANNED** |

---

## 4. Deep-Dive: Linux & Windows Desktop (`GPUI` vs. `Iced` vs. `Slint`)

Because **macOS** joins iOS, iPadOS, and watchOS in the unified SwiftUI 6 + AppKit/UIKit + Metal codebase (`apps/apple/`), the Rust UI framework choice is sharply scoped to **Linux (Wayland/X11) and Windows (Win10/11)** under `apps/desktop/`.

### 4.1 Decisive Advantages of GPUI on Linux & Windows

1. **Accessibility Tree Readiness (`cua-driver` & WCAG 2.2 AA):**
   - `hpm-native-harness` drives Linux via **AT-SPI2** and Windows via **UI Automation (UIA)** through `cua-driver` element tokens (`<snapshot_id>:N`).
   - **GPUI** natively embeds `accesskit`, `accesskit_unix` (AT-SPI2), and `accesskit_windows` (UIA) in its core window/element loop (`crates/gpui/src/window/a11y.rs`), and `gpui-component` builds semantic ARIA attributes (`disabled`, `read_only`, `aria_current`, `aria_live`) directly into buttons, tabs, tables, dialogs, and text inputs.
   - **Iced**'s mainline Issue `#552` remains open in `0.14`/`0.15`; adopting Iced today would force either zero screen-reader/a11y tree support (unacceptable) or maintaining a hard fork of `pop-os/libcosmic` across Windows (high maintenance risk).
2. **Institutional Financial Table & HCL IDE Craft:**
   - HPM's two heaviest desktop surfaces are **Strategy Score** (HCL editor with `< 5 ms` live diagnostics, autocomplete, hover, and live DAG from `hpm-hcl::intel`) and **Ledger Wall** (`520+` position virtualized ledger).
   - GPUI was engineered specifically for Zed's `120 Hz` multi-cursor code editor, and `longbridge/gpui-kit` (`gpui-component v0.12`) was built by a brokerage specifically for high-density financial desktop apps — giving us battle-tested virtualized tables, dockable inspector panels, command palettes (`Ctrl+K`), and code-editor primitives out of the box.
3. **Typography Fidelity (`DESIGN.md` Ink Amount Rule):**
   - GPUI's native text backends (**DirectWrite** on Windows, **`cosmic-text`** on Linux) expose OpenType `font_features` (`"tnum": true`, `"lnum": true`) per element style without bypassing the widget API, ensuring zero horizontal digit jitter on live `200 ms` Base Denim ticks and countdown timers.
4. **Windows Stability & Linux Headless CI:**
   - Zed's production migration of GPUI's Windows backend from Vulkan/Blade to **native DirectX 11** eliminated Windows Vulkan driver crashes and enables deterministic software rendering on Windows CI VMs via DirectX WARP.
   - On Linux CI (`ubuntu-latest` without GPU), GPUI's Vulkan/`wgpu` backend runs cleanly on **Mesa Lavapipe** (`VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.x86_64.json`) inside `Xvfb` / headless Wayland, alongside GPUI's native `TestApp` offscreen testing mode.

### 4.2 GPUI Risk Register & Mandatory Mitigations

| Risk | Verified 2026 Evidence | Binding Mitigation (`ADR-031`) |
| :--- | :--- | :--- |
| **Upstream Governance Split (`zed-industries/gpui` vs. `gpui-ce` / `gpui-pre`)** | Zed Industries spun out `zed-industries/gpui` in 2026 while `gpui-ce = "0.3"` and `longbridge/gpui-kit` (`gpui-pre`) emerged independently. | Isolate `apps/desktop/` as a standalone Cargo workspace with pinned `Cargo.lock`; wrap all GPUI primitives behind an internal `hpm-desktop-ui` widget facade; keep **0% business logic** in GPUI (100% lives in `crates/hpm-app-core`). Track `gpui-ce` / `gpui-kit` until `zed-industries/gpui` stabilizes semver releases. |
| **Linux X11 AccessKit Bounds & Cached-View A11y Nodes** | Upstream Zed `area:accessibility` tracked X11 missing bounds (`#67304`/`#66729`) and cached views dropping a11y nodes (`#66690`). | Primary Linux CI & runtime target is **Wayland + AT-SPI2** (with X11 bounds fix verified in `hpm-native-harness` smoke suite); lint/code-review rule prohibits GPUI paint caching over interactive controls or financial amounts that must remain in the AccessKit tree. |
| **No Raw Inline WGSL Fragment Pass Inside GPUI Elements** | GPUI `canvas()` paints built-in GPU primitives (`quad`, `path`, `image`, `text`) rather than exposing raw `wgpu::RenderPass`. | Implement Firn stipple patterns & terrain contours via deterministic high-DPI **`RenderImage` tiled stipple textures** (or isolated offscreen `wgpu` texture upload into `RenderImage`), while drawing Ice bars, waterfalls, Gap Lens ticks, sparklines, and Rail Map `1 px` orthogonal edges & corner-tick brackets via `canvas()` + `PathBuilder` + `Window::paint_path`. |
| **Lavapipe Sub-Pixel Variance vs. Hardware GPUs** | Software Vulkan rasterizers can differ by `1–2` LSB on anti-aliased glyph edges vs. NVIDIA/AMD hardware. | Pin exact Mesa Lavapipe version in Linux CI container and enforce `hpm-native-harness` anti-aliasing neighbor tolerance (`yiq_threshold`, `min_ssim >= 0.995`) rather than brittle byte-exact pixel comparison. |
| **Fallback Trigger (`Iced`)** | If GPUI governance fragments severely or Windows/Linux AccessKit regresses irreconcilably before Desktop GA. | Switch `apps/desktop/` view shell ONLY to `Iced` **if and only if** upstream `iced` merges AccessKit (`#552`) across AT-SPI2 + UIA and exposes first-class `FontFeatures`. `crates/hpm-app-core` remains 100% untouched. |

---

## 5. Deep-Dive: Rust-to-Native FFI & Bridge Evaluation

Because Apple (`apps/apple/`) and Android (`apps/android/`) render in SwiftUI 6 and Jetpack Compose while sharing `crates/hpm-app-core`, the FFI layer is a critical security and ergonomics surface.

### 5.1 Bridge Comparison Matrix

| Bridge Technology | Target Languages | Async & Streaming | Swift 6 `Sendable` Safety | Memory / Handle Safety | `unsafe_code = "forbid"` Compatibility | Maintenance & Adoption (2026) | Disposition |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Mozilla `UniFFI 0.31`** (Proc-Macro mode) | **Swift 6 + Kotlin/JNI** (+ Python) | Native `async fn` -> Swift `async` & Kotlin `suspend`; typed callback traits | Good (`0.31+` patches foreign-trait concurrency; isolate behind Swift `actor`/`@MainActor`) | **Explicit `u64` handles** (`0.30+` replaced raw `RustArcPtr` pointers); `u64` `RustBuffer` lengths | **Conflicts with crate-level `#![forbid(unsafe_code)]`** — MUST live in dedicated `integrations/hpm-app-ffi` crate! | **Industry standard** (Mozilla, Proton, 1Password, Signal ecosystem, Red Badger Crux) | **ADOPT (Isolated in `integrations/hpm-app-ffi`)** |
| **Red Badger `Crux` Pattern** (Sans-IO Core + `UniFFI`) | Swift, Kotlin, Rust, TS | Sans-IO Effect/Resolve loop; deterministic millisecond unit tests | Inherited from `UniFFI` | Pure serialized `Effect`/`Event` boundary | Core crate 100% `#![forbid(unsafe_code)]`; FFI wrapper isolated | Proven at Proton & enterprise Rust-core apps | **ADOPT Architectural Pattern** (implement natively without `crux_core`'s `dyn` capability traits so root `xtask no-dyn` stays 100% clean!) |
| **`swift-bridge`** | Swift only (no Kotlin!) | Partial | Manual wrappers needed | Opaque Rust pointers | Requires `unsafe` macro expansion | Smaller ecosystem; forces maintaining a separate Android JNI bridge (`jni-rs`) | **REJECT** (doubles FFI maintenance surface across iOS & Android) |
| **`Diplomat`** | C, C++, JS, Dart, Kotlin (experimental Swift) | Sync-oriented (limited `async`) | Limited | Zero-copy borrowed views | Generates `unsafe` `extern "C"` | Strong for ICU4X sync libraries; poor fit for async SSE/RPC app core | **REJECT** |
| **Hand-Rolled C-ABI (`cbindgen`) + Manual `jni-rs`** | Any | Manual callback state machines | High risk of UB / data races | Manual pointer lifetime management | Heavy handwritten `unsafe` | High security audit burden on financial signing software | **REJECT** |

> **Critical `AGENTS.md` Finding (Why `Crux` Pattern Without `crux_core` Crate, and Why `UniFFI 0.31` Lives in `integrations/hpm-app-ffi`):**
> 1. **No `dyn` in Root Crates:** Implementing HPM's sans-IO `dispatch(AppCommand) -> Vec<AppEffect>` reducer directly in `crates/hpm-app-core` using closed static Rust enums eliminates every `Box<dyn ...>` capability trait, keeps `xtask no-dyn` at `0` violations, and eliminates external framework coupling.
> 2. **Zero `unsafe` in Root Crates:** Verified compiler behavior confirms that `#[uniffi::export]` and `uniffi::setup_scaffolding!()` expand `unsafe` blocks inside the annotated crate, which fails compilation under `#![forbid(unsafe_code)]`. Placing all `UniFFI 0.31` annotations strictly inside **`integrations/hpm-app-ffi`** (a thin, zero-business-logic standalone workspace excluded from root `Cargo.toml`, identical to `ADR-030`'s `integrations/hpm-reth-*` and `integrations/hpm-onnx-sidecar`) guarantees 100% `#![forbid(unsafe_code)]` and `xtask no-dyn` compliance across every line of HPM core logic.

### 5.2 Why `watchOS` Uses a Pure-SwiftUI Companion (`WatchSnapshotV1`) Instead of Linking Rust

Verified 2025/2026 Rust target support confirms that `aarch64-apple-watchos` and `aarch64-apple-watchos-sim` are **Tier 2 without prebuilt `std`**, requiring a **Nightly Rust toolchain + `-Zbuild-std=std,panic_abort`** and macOS Xcode SDK coupling. Meanwhile, `watchOS 26` apps and `WidgetKit` Smart Stack complications:
- Operate under strict wrist memory/battery budgets (`~30 MiB` for widget extensions),
- Never author HCL strategies, run local REVM simulations, or hold private keys (`INV-CLI-06`), and
- Receive bounded, glanceable summaries (Portfolio NAV/24h delta with Privacy redaction, Position Health/LTV gauges, Active Cross-Chain Sagas, ExEx Sentinel alerts) and emit narrow zero-custody triage actions (`SilenceAlert`, `PausePolicyViaSignedSession`, `HandoffToPhoneOrMac`).

Therefore, **`apps/apple/Watch/`** is a **100% pure SwiftUI 6 companion** synchronized from the paired iPhone's `hpm-app-core` via Apple's **`WatchConnectivity` (`WCSession`)** and App Group shared containers using a canonical versioned schema (**`WatchSnapshotV1`**) generated by `hpm-app-core::watch_sync`. This eliminates Nightly Rust from CI completely, keeps Watch binary size minimal, and guarantees 100% single-source-of-truth math from `hpm-app-core`.

---

## 6. Target-by-Target System Architecture Blueprint

```mermaid
flowchart TD
    subgraph RootWorkspace["Root Cargo Workspace (100% forbid unsafe, 0 dyn, 0 custody)"]
        HpmDomain["hpm-domain / hpm-kernel / hpm-registry"]
        HpmIntel["hpm-hcl::intel / hpm-flow / hpm-execution-ir"]
        HpmNet["hpm-rpc / hpm-api wire DTOs & EventBus types"]
        AppCore["crates/hpm-app-core (Sans-IO Reducer, ViewModelSnapshot, SignGateState, TestHooks)"]
        HpmDomain --> AppCore
        HpmIntel --> AppCore
        HpmNet --> AppCore
    end

    subgraph DataPlane["Local Self-Hosted Data Plane (ADR-001, Zero 3rd-Party Indexers)"]
        HpmApi["hpm-api (127.0.0.1:8787 HTTP / SSE / WS)"]
        ErpcNode["Local eRPC / Self-Hosted Reth ExEx / Nitro"]
    end

    subgraph DesktopShell["apps/desktop (Standalone Workspace — Linux & Windows)"]
        GpuiApp["GPUI + gpui-component (hpm-desktop-ui facade)"]
        GpuiA11y["AccessKit (Linux AT-SPI2 / Windows UIA)"]
        GpuiGpu["Vulkan / wgpu (Linux + Lavapipe CI) & DirectX 11 (Windows)"]
        GpuiApp --> GpuiA11y
        GpuiApp --> GpuiGpu
    end

    subgraph FfiBoundary["integrations/hpm-app-ffi (Standalone UniFFI 0.31 Workspace)"]
        UniFFI["Thin u64-handle UniFFI Bridge + Tokio Effect Driver"]
    end

    subgraph AppleSuite["apps/apple (SwiftUI 6 + AppKit/UIKit + Metal)"]
        MacApp["macOS 26 Tahoe (NavigationSplitView, MenuBarExtra, AXUIElement)"]
        IosApp["iOS 26 & iPadOS 26 (SwiftUI, Metal, UIAccessibility / XCUITest)"]
        AppleExt["WidgetKit (max 30 MiB) & ActivityKit Dynamic Island"]
        WatchApp["watchOS 26 Pure-SwiftUI Companion (WatchConnectivity)"]
        IosApp --> AppleExt
        IosApp --> WatchApp
        MacApp --> AppleExt
    end

    subgraph AndroidSuite["apps/android (Kotlin + Jetpack Compose)"]
        DroidApp["Jetpack Compose + Material 3 Expressive + AGSL (uiautomator)"]
        DroidGlance["Jetpack Glance App Widgets"]
        DroidApp --> DroidGlance
    end

    AppCore -->|"Direct Rust In-Process (Zero FFI)"| GpuiApp
    AppCore -->|"Safe Rust API"| UniFFI
    UniFFI -->|"Swift 6 XCFramework (@MainActor @Observable)"| MacApp
    UniFFI -->|"Swift 6 XCFramework (@MainActor @Observable)"| IosApp
    UniFFI -->|"Kotlin/JNI AAR (Coroutines StateFlow)"| DroidApp

    GpuiApp -->|"Local HTTP/SSE/WS & RPC"| HpmApi
    GpuiApp -->|"Direct RPC fallback"| ErpcNode
    UniFFI -->|"Local/mTLS HTTP/SSE/WS & RPC"| HpmApi
    UniFFI -->|"Direct RPC fallback"| ErpcNode
```

### 6.1 Surface Parity & Device Ergonomics Map

| Surface / Capability | macOS (`apps/apple/`) | Linux & Windows (`apps/desktop/` — GPUI) | iOS & iPadOS (`apps/apple/`) | Android (`apps/android/`) | watchOS (`apps/apple/Watch/`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Review Desk & Export Rail** | Full 3-col + Inspector + Metal Firn/Ice | Full split workspace + GPUI `canvas()` Firn/Ice | Adaptive sheet + external wallet handoff | Adaptive Compose + wallet intent handoff | Verdict summary + Handoff trigger |
| **Rail Map (Cross-Chain DAG)** | Metal `Canvas` 120Hz pan/zoom | GPUI `canvas()` + `PathBuilder` 120Hz | Interactive steps-first + Metal graph | Steps-first + Compose `Canvas` graph | Active wave progress only |
| **Strata (Claim Graph)** | Virtualized outline + Inspector | `gpui-component` virtualized tree | Drill-down NavigationStack | LazyColumn tree + bottom sheet | Top-level owned NAV (redacted optional) |
| **Ledger Wall (520+ Rows)** | Virtualized Table + Swift Charts | `gpui-component` Table + log-scale canvas | Exception queue + virtualized list | LazyColumn + Compose scatter plot | Exception count badge |
| **Historical Analytics** | Swift Charts w/ gap breaks + CSV | GPUI `canvas()` w/ gap breaks + CSV | Interactive scrub + share sheet | Compose Canvas scrub + SAF export | 24h delta sparkline |
| **Strategy Score (HCL IDE)** | Native editor + `< 5 ms` `hpm-hcl::intel` | Zed-grade GPUI editor + `< 5 ms` `hpm-hcl::intel` | Read-only HCL diff & sim review (iPad full edit) | Read-only HCL diff & sim review | None (Handoff to iPhone/Mac) |
| **ExEx Sentinel & Sagas** | Full console + `MenuBarExtra` popover | Full console + System Tray popover | Alert triage + Dynamic Island Live Activity | Alert triage + Persistent Notification / Glance | Smart Stack + Complications + Haptics |
| **External Signing (`INV-CLI-06`)** | Unsigned EIP-1559 export / QR / Handoff | Unsigned EIP-1559 export / ERC-4527 QR / LAN Handoff | WalletConnect / Deep-link (Safe, Rabby, MetaMask) / QR | WalletConnect / Android Intent / ERC-4527 QR | **Zero signing** (triage / pause / Handoff only) |

---

## 7. `AGENTS.md` Invariant Audit & Cross-Spec Handoff Contracts

1. **Rule 1 (Zero `dyn` & Zero `unsafe` in Core Logic):** `crates/hpm-app-core` passes `xtask no-dyn`, `unsafe_code = "forbid"`, zero `unwrap`/`expect`/`panic!`/`as` casts, and zero monetary floats. All UniFFI `extern "C"` macros and GPUI UI trait objects are isolated in `integrations/hpm-app-ffi` and `apps/desktop` (excluded from root `Cargo.toml`, matching `ADR-030`).
2. **Rule 2 (`INV-CLI-06` Strict Signer Custody Isolation):** `hpm-app-core`, `hpm-app-ffi`, `apps/desktop`, `apps/apple`, and `apps/android` are strictly excluded from `WORKSPACE_SIGNER_REACHABLE_ALLOWLIST`. Zero dependency reachability to `hpm-exec`, `alloy-signer-local`, `eth-keystore`, or any hardware-wallet/signing crate (`secp256k1`, `alloy-signer-{ledger,trezor,aws,gcp}`, `coins-bip32`, `coins-bip39`, `yubihsm`).
3. **Rule 3 (`ADR-001` Strictly RPC-Only Data Plane):** Zero third-party indexers, pricing APIs, analytics/crash-reporting SaaS, or external CDN fonts. All live data arrives exclusively from self-hosted `hpm-api`, `erpc` (`hpm-rpc`), or self-hosted Reth ExEx / Arbitrum Nitro nodes.
4. **Rule 4 (`ADR-003` Zero State Cheats):** Native E2E and visual-regression suites run against deterministic golden fixtures (`fixtures/ui/*.json`), `SyntheticDriver`, or `ADR-003`-pure ephemeral Anvil harnesses — zero impersonation or state cheats.
5. **Rule 5 (`ADR-010` Zero Hardcoded Held-Out Addresses):** `xtask check-heldout` covers `crates/hpm-app-core`, `integrations/hpm-app-ffi`, and `apps/{desktop,apple,android}` with zero hardcoded benchmark addresses.
6. **Rule 6 (Public Docs Isolation):** Internal research and ADRs stay strictly under `docs/research/native-apps/` and `docs/adr/`, never leaking into public Vocs docs (`apps/docs/`).

### Cross-Spec Alignment Summary
- **To `SPEC-16` (`@design-architect`):** Canonical `design-tokens/tokens.native.json` (generated from `apps/web/src/styles/tokens.css` via `xtask tokens generate`) compiles to (1) Apple `apps/apple/Packages/GlacierTokens/` (`Colors.xcassets` Display P3 + sRGB, `GlacierTokens.swift`, `GlacierShaderUniforms.metal`), (2) GPUI `apps/desktop/crates/hpm-desktop-theme/src/glacier_theme.rs` (`gpui::Hsla`, `FontFeatures` `tnum`/`lnum`, `GlowArbitrator`), and (3) Android `apps/android/core-design/` (`GlacierColorScheme.kt`, `GlacierTypography.kt`, `GlanceTheme.kt`, AGSL shader uniforms).
- **To `SPEC-17` (`@journey-architect`):** All 4 async tiers, `ViewModelSnapshot` slices, `AppEffect` execution, durable intent journal, `WatchSnapshotV1`, and cross-device E2EE continuity map 1:1 onto `crates/hpm-app-core` + `integrations/hpm-app-ffi`.
- **To `SPEC-18` (`@harness-builder`) & `.github/workflows/native-apps.yml` (`@ci-architect`):** All 7 targets expose native OS accessibility trees (`AXUIElement`, `AT-SPI2`, `UIA`, `XCUITest`, `uiautomator`) with uniform `hpm.<surface>.<element>` (optional `.<id>` suffix) IDs matching `SPEC-16 §7.2` and `hpm-app-core::test_hooks::TestHarnessConfig` deterministic environment hooks.
