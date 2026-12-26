# 18 — Cross-Platform Native UI Test Harness & Visual CI Specification

- **Spec ID**: `SPEC-18`
- **Status**: `FINAL`
- **Owner**: `@harness-builder`
- **Implementation**: `tools/native-harness/` (`hpm-native-harness` standalone Rust crate)
- **Aligned With**:
  - [ADR-031 — Native App Stack & Architecture](../adr/031-native-app-stack-and-architecture.md)
  - [SPEC-11 — Web UX/UI Validation Framework](11-ux-validation-framework.md)
  - [SPEC-16 — Native Apple-Glacier Design System](16-native-apple-glacier-design-system.md)
  - [SPEC-17 — Native Apps Architecture & User Journeys](17-native-apps-architecture-and-user-journeys.md)
  - `.github/workflows/native-apps.yml` and `scripts/native-ci/`

---

## 1. Mission & Why Native Verification Must Surpass Cypress

`SPEC-11` established the web rule: *"It should be impossible for an AI coding subagent to ship a broken, generic, inaccessible, or off-brand UI."* Extending HCL Position Manager (`hpm`) across seven native targets — **macOS**, **Linux**, **Windows**, **iOS**, **iPadOS**, **watchOS**, and **Android** (with zero Electron, zero React Native, and zero Tauri per `ADR-031`) — requires a native-first verification harness that surpasses browser tools like Cypress and Playwright on every axis relevant to financial-grade native interfaces:

| Capability Axis | Cypress / Web-Only Runners | `hpm-native-harness` (`SPEC-18`) |
| :--- | :--- | :--- |
| **Target Surface Scope** | Single Chromium/WebKit DOM tab | 6 native OS drivers (**Linux GPUI/Wayland/X11**, **macOS SwiftUI/AppKit**, **Windows GPUI/UIA**, **iOS/iPadOS Simulator**, **watchOS Companion Simulator**, **Android Emulator/Glance**) + headless **`SyntheticDriver`** |
| **Action & Observation Protocol** | CSS selectors inside DOM | Native accessibility trees via **`cua-driver`** (`<snapshot_id>:N` element tokens, bounded `get_window_state`, incremental `since:"latest"` diffs), **`XCUITest`**, and **`uiautomator`** using canonical `hpm.<surface>.<element>` IDs (`SPEC-16` §7.2) |
| **Visual Regression Engine** | Raw pixel threshold or external SaaS | Pure-Rust **perceptual YIQ delta** + **3x3 anti-aliasing neighbor tolerance** + **ignore-mask rectangles** + **windowed 8x8 SSIM** + **connected-component bounding-box clustering**, emitting **4 real PNG artifacts** per step (`baseline.png`, `actual.png`, `diff-heatmap.png`, `side-by-side.png`) |
| **Semantic & Layout Diffing** | Manual per-test DOM assertions | Automatic structural A11y tree diff (`+`/`~`/`-`), sub-threshold jitter vs real **layout-shift** detection, platform **minimum touch-target audits** (`44pt` iOS/watchOS, `48dp` Android, `24px` desktop), **WCAG 2.2 contrast checks**, and **duplicate interactive label** detection |
| **Motion & 120Hz Pacing** | Binary `animations: disabled` only | Multi-frame animation capture verifying monotonic progress, **settle latency**, **max/p95 frame-time budgets** (60Hz `16.7ms` / 120Hz ProMotion `8.33ms`), dropped-frame caps, and live pixel delta |
| **Time-Travel Trace Viewer** | Cloud dashboard or heavy Electron GUI | **Single-file, zero-CDN offline HTML5 `trace.html`** with step scrubber, interactive **Swipe Slider**, **Onion-Skin Opacity**, **Heatmap + Cluster Overlay**, **A11y Diff Table**, and **inline SVG frame-pacing chart** |
| **PR Visual Evidence** | Paid Percy/Chromatic SaaS | Zero-SaaS, fork-safe GitHub PR visual-diff comments (`<!-- hpm-native-visual-diff -->`) backed by SHA-256 `attachments-manifest.json`, bounded orphan-branch preview publishing, and zero-noise clean summaries |

### 1.1 Non-Negotiable Engineering & Security Invariants

`tools/native-harness/` is a **standalone Rust package** (`[workspace]` root) intentionally excluded from the root `Cargo.toml` workspace so root `hpm-api`, `alloc-budget`, and `check-signer-isolation` remain untouched while enforcing identical rigor:

1. **Zero `unsafe` (`#![forbid(unsafe_code)]`)** across library, binary, and integration tests.
2. **Zero `dyn` trait objects:** All platform drivers dispatch through the closed static enum `PlatformDriver`, and all error paths return the concrete `HarnessError` enum.
3. **Zero non-test panics or unchecked casts:** Enforced via `[lints.clippy]` (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `indexing_slicing = "deny"`, `as_conversions = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`).
4. **Zero custody or RPC/Anvil coupling (`INV-CLI-06` / `ADR-001` / `ADR-003`):** `tools/native-harness` depends exclusively on offline image/serialization/CLI crates (`clap`, `serde`, `serde_json`, `toml`, `png`, `sha2`, `hex`, `base64`, `thiserror`) — verified in CI via `cargo tree` against `hpm-exec`, `alloy-signer-local`, `eth-keystore`, and all 12 permanently banned crates.
5. **Zero hardcoded held-out addresses (`ADR-010`):** Scenarios and fixtures never embed benchmark wallet addresses.

---

## 2. System & Driver Architecture

```mermaid
flowchart TD
    Suite["TOML / JSON Scenario Suite"] --> Runner["Runner Orchestrator (src/runner.rs)"]
    Runner --> Driver["Static Enum PlatformDriver (zero dyn)"]

    Driver --> Syn["SyntheticDriver (Pure-Rust Glacier Renderer)"]
    Driver --> Lin["LinuxDriver (Wayland/X11/Xvfb + cua-driver + AT-SPI2)"]
    Driver --> Mac["MacOsDriver (cua-driver + AXUIElement + screencapture)"]
    Driver --> Win["WindowsDriver (cua-driver + UIA + WGC)"]
    Driver --> Ios["IosSimulatorDriver (xcrun simctl + XCUITest + watchOS)"]
    Driver --> And["AndroidEmulatorDriver (adb Demo Mode + uiautomator + screencap)"]

    Driver --> Obs["DriverObservation (RGBA PNG + A11yTree + since Diff + MotionFrames)"]
    Obs --> VDiff["Perceptual Visual Diff (YIQ + AA + SSIM + Clusters)"]
    Obs --> ADiff["Semantic A11y & Layout Audit (44pt / 48dp / 24px + Contrast)"]
    Obs --> MDiff["Motion Timeline Evaluator (p95 / Max Frame Budget / Settle)"]

    VDiff --> Out["Artifacts: baseline, actual, diff-heatmap, side-by-side PNGs"]
    VDiff --> Rep["report.json (schema v1.0.0)"]
    ADiff --> Rep
    MDiff --> Rep
    Rep --> Trace["Offline Single-File trace.html (zero CDN)"]
    Rep --> PR["pr-summary -> PR Markdown + attachments-manifest.json"]
```

### 2.1 Alignment With `cua-driver` Protocol & `ADR-031` Native Shells

Desktop drivers (`LinuxDriver`, `MacOsDriver`, `WindowsDriver`) integrate directly with the `cua-driver` CLI / JSON-RPC protocol (`src/driver/cua.rs`):

- **Named CLI Sessions:** Every scenario binds an explicit non-default session label (`hpm-linux-ci`, `hpm-macos-ci`, `hpm-windows-ci`) established via `start_session` and closed cleanly via `end_session` (never calling `cua-driver stop` on a shared daemon).
- **Bounded Snapshot Reads (`tree_format: "elements"`):** Observations cap element walks (`max_elements: 250`) and ground screenshots via `screenshot_out_file` in run-scoped directories.
- **Snapshot-Bound Element Tokens (`<snapshot_id>:N`):** Actions (`click`, `set_value`) resolve targets from the latest snapshot by `hpm.<surface>.<element>` accessibility identifier or semantic query and dispatch via `run_steps` with `delivery_mode: "background"` and `observe: { "since": "latest" }`.
- **Incremental `since` Diffs:** Both `cua-driver` and `A11yTree::since_diff` produce `+ added`, `~ changed`, and `- removed` deltas across consecutive steps so tests catch silent accessibility regressions immediately.

### 2.2 Platform Driver Matrix & Determinism Hooks

Every platform driver configures the canonical `TestHarnessConfig` environment variables locked in `ADR-031` §5 and `SPEC-16` §7.1 before launching or capturing:

| Env Variable | Allowed Values | Purpose |
| :--- | :--- | :--- |
| `HPM_TEST_FIXTURE_MODE` | `0` / `1` | Switches `hpm-app-core` into offline deterministic fixture snapshots (zero live RPC jitter) |
| `HPM_TEST_FROZEN_CLOCK_MS` / `HPM_TEST_FROZEN_CLOCK` | Epoch ms / `"09:41"` | Pins relative timestamps, certificate expiry countdowns, and status-bar time |
| `HPM_TEST_THEME` | `light` / `dark` | Selects Firn parchment light mode or Velvet Obsidian-Plum dark mode |
| `HPM_TEST_CVD` | `off` / `plus` | Activates `CVD+` high-lightness-separation marks (`apps/web/src/styles/tokens.ts` parity) |
| `HPM_TEST_CONTRAST` | `standard` / `more` | Triggers opaque high-contrast surface collapse (`SPEC-16` Layer A collapse rule) |
| `HPM_TEST_DISABLE_MOTION` | `0` / `1` | Enforces `motion.reduced` (`120ms` opacity cross-fade) and disables pulsing halos |
| `HPM_TEST_DYNAMIC_TYPE` | `default` / `xSmall` / `AX3` / `AX5` | Verifies Dynamic Type reflow and editorial serif escalation to `New York` |
| `HPM_TEST_LOCALE` | BCP-47 (`en-US`, `de-CH`, `fr-CH`, `ja`) | Pins numeric formatting and locale assertions |
| `HPM_TEST_MOTION_PHASE` | `0.0..1.0` | Pins spring animation interpolation phase for mid-flight visual snapshots |

| Driver Variant | Native Target Stack (`ADR-031`) | Accessibility Backend | Screenshot & Capture Backend | Determinism Controls |
| :--- | :--- | :--- | :--- | :--- |
| `LinuxDriver` | `apps/desktop/` (GPUI Vulkan/`wgpu` + Mesa Lavapipe CI) | `cua-driver` + AccessKit (`accesskit_unix` / AT-SPI2 D-Bus) | `cua-driver` + `grim` (Wayland) / `import` (X11/Xvfb) | `GTK_THEME`, `GDK_SCALE`, `ACCESSIBILITY_ENABLED=1`, `CUA_DRIVER_RS_ENABLE_WAYLAND=1`, `HPM_TEST_*` |
| `MacOsDriver` | `apps/apple/` macOS 26 (SwiftUI 6 / AppKit / Metal) | `cua-driver` + `AXUIElement` (`NSAccessibility`) | `cua-driver` + `screencapture -x -o` | `osascript` dark mode toggle, `defaults write com.apple.universalaccess reduceMotion` |
| `WindowsDriver` | `apps/desktop/` Windows (GPUI DirectX 11 + WARP CI) | `cua-driver` + AccessKit (`accesskit_windows` / UIA) | `cua-driver` + Windows Graphics Capture (WGC) | HKCU `AppsUseLightTheme`, `MinAnimate` registry settings |
| `IosSimulatorDriver` (`ios` / `watchos`) | `apps/apple/` iOS 26, iPadOS 26, `WidgetKit`, `ActivityKit`, watchOS 26 companion | `XCUITest` `XCUIApplication` JSON dump bridge (`HPM_IOS_XCTESTRUN`) | `xcrun simctl io screenshot --type=png` (App, Dynamic Island, Widgets, Watch) | `xcrun simctl status_bar override` (`09:41`, `5g`, Wi-Fi 3 bars, 100% charged), `ui appearance`, `ui content_size`, `ReduceMotionEnabled`, `simctl push`, `simctl openurl` |
| `AndroidEmulatorDriver` | `apps/android/` (Jetpack Compose + M3 Expressive + Glance Widgets) | `adb shell uiautomator dump` (pure-Rust XML parser converting px bounds to `dp`) | `adb exec-out screencap -p` | System UI Demo Mode (`0941`, 100% battery, Wi-Fi 4 bars, hidden notifications), `cmd uimode night`, `font_scale`, `window`/`transition`/`animator_duration_scale=0.0`, `am start` deep links |
| `SyntheticDriver` | Pure-Rust in-process Glacier Ledger renderer (headless CI self-test) | Deterministic `hpm.<surface>.<element>` `A11yTree` with WCAG contrast samples | Pure-Rust 2D RGBA surface renderer (`Review Desk`, `Dynamic Island Saga`, `watchOS Sentinel`) | Frozen clock, Light/Dark exact `tokens.css` hexes, 6-frame 120Hz motion, controlled `--inject-fault` regression modes |

---

## 3. Diffing & Assertion Algorithms

### 3.1 Perceptual Visual Diff Engine (`src/visual_diff.rs`)

1. **RGBA Normalization:** Any input PNG (RGB, RGBA, Grayscale, Grayscale+Alpha, Indexed, 16-bit) is decoded through the `png` crate with `EXPAND | STRIP_16 | ALPHA` into canonical 8-bit RGBA. Missing baselines render an explicit `"NEW SURFACE / NO GOLDEN YET"` placeholder so all 4 PNG outputs remain structurally valid.
2. **Ignore-Mask Rectangles:** Pixels inside any configured `PixelRect { x, y, width, height }` are excluded from diff ratio and SSIM scoring and rendered with cyan diagonal hatching on `diff-heatmap.png` for reviewer auditability.
3. **Perceptual YIQ Color Distance (Kotsarenko & Ramos, 2010):** Alpha-composited pixel pairs are transformed into NTSC YIQ deltas:
   - $\Delta Y = 0.29889531\,\Delta R + 0.58662247\,\Delta G + 0.11448223\,\Delta B$
   - $\Delta I = 0.59597799\,\Delta R - 0.27417610\,\Delta G - 0.32180189\,\Delta B$
   - $\Delta Q = 0.21147017\,\Delta R - 0.52261711\,\Delta G + 0.31114694\,\Delta B$
   - $\delta^2 = 0.5053\,\Delta Y^2 + 0.299\,\Delta I^2 + 0.1957\,\Delta Q^2$ normalized against $\delta_{\max}^2 = 35215.0$.
4. **Anti-Aliasing Neighbor Tolerance (Vysniauskas, 2009):** Pixels exceeding `yiq_threshold` (`0.08` default) are inspected in a 3x3 luminance neighborhood across both images to distinguish single-pixel subpixel glyph/edge anti-aliasing (tolerated and shaded muted gold on the heatmap) from genuine layout, color, or content regressions.
5. **Windowed Structural Similarity Index (SSIM):** Computed over `8x8` luminance windows with $C_1 = (0.01 \times 255)^2 = 6.5025$ and $C_2 = (0.03 \times 255)^2 = 58.5225$ across all non-ignored pixels. Default pass gate: `diff_ratio <= 0.001` (`0.1%`) AND `ssim >= 0.995` AND matching image dimensions.
6. **Connected-Component Bounding-Box Change Clustering:** Differing pixels are projected onto an `8x8` coarse occupancy grid and grouped via 8-connected BFS into `ChangeCluster { x, y, width, height, pixel_count, max_yiq_delta }` regions sorted by pixel area and drawn as crisp crimson frames on `diff-heatmap.png`.
7. **Four Canonical PNG Outputs Per Step:**
   - `baseline.png` — golden reference (or explicit new-surface placeholder)
   - `actual.png` — freshly captured surface
   - `diff-heatmap.png` — desaturated dimmed actual image overlaid with amber-to-crimson perceptual delta heat, hatched ignore zones, and crimson cluster outlines
   - `side-by-side.png` — annotated tri-panel **`BASELINE | ACTUAL | DIFF HEATMAP`** composite with Glacier dark header strip, pass/fail accent bar, diff percentage, and SSIM readout

### 3.2 Semantic Accessibility & Layout Bounds Engine (`src/a11y.rs`)

For every captured step, `diff_and_audit_a11y` runs both **baseline comparison** and **standalone accessibility policy enforcement**:

1. **Structural Diff:** Matches nodes by stable key (`id:<identifier>` when present, else `<role>::<label>`) and detects added nodes, removed nodes, and mutations to `role`, `label`, `value`, `enabled`, or `focused`.
2. **Layout Shift vs Jitter Separation:** Measures $\max(|\Delta x|, |\Delta y|, |\Delta w|, |\Delta h|)$ in logical coordinates. Displacements $\le 1.0\text{px}$ count as tolerated subpixel jitter; displacements $> \text{max\_layout\_shift\_px}$ (`2.0px` default) fail the step with exact before/after frames.
3. **Platform Minimum Touch-Target Audit:** Every enabled interactive node must meet its platform floor:
   - **iOS / iPadOS / watchOS:** `>= 44.0 pt` (Apple HIG)
   - **Android:** `>= 48.0 dp` (Material 3 / Android Accessibility Scanner)
   - **Linux / macOS / Windows Desktop:** `>= 24.0 px` (WCAG 2.2 SC 2.5.8)
4. **WCAG 2.2 Contrast Audit:** Computes exact linearized sRGB relative luminance contrast ratio for nodes exposing foreground/background hex samples (`>= 4.5:1` standard text, `>= 3.0:1` large text and non-text glyphs).
5. **Duplicate Interactive Label Audit:** Flags colliding `(role, normalized_label)` pairs among enabled interactive elements that create VoiceOver/TalkBack/Orca ambiguity.
6. **Declarative Step Assertions:** Scenarios can additionally assert `expect_present` (required `hpm.<surface>.<element>` IDs) and `expect_enabled` (e.g., proving `hpm.review.handoff-wallet-btn` switches to `enabled = false` when the 4-sided Garnet Hazard Slab activates).

### 3.3 Frame-Pacing & Motion Timeline Engine (`src/motion.rs`)

Steps using `action.kind = "capture-motion"` record an ordered sequence of `CapturedMotionFrame` samples and verify:

- Frame count `>= budget.min_frames`
- Every frame duration vs `budget.max_frame_time_ms` (`16.7ms` 60Hz / `8.33ms` 120Hz ProMotion), tracking `dropped_frames <= budget.max_dropped_frames`
- Nearest-rank 95th percentile `p95_frame_time_ms <= budget.p95_frame_time_ms`
- End-to-end settle latency `<= budget.max_settle_ms`
- Final animation progress `>= budget.min_end_progress` and monotonic non-regression (validated against `SPEC-16` springs `motion.snappy` `Spring(duration: 0.24, bounce: 0.05)`, `motion.smooth` `Spring(duration: 0.36, bounce: 0.0)`, and `motion.bouncy` `Spring(duration: 0.42, bounce: 0.22)`)
- Non-zero inter-frame pixel diff proving real rendered motion (preventing silently frozen transitions)

---

## 4. CLI Contract & Machine-Readable Schemas

### 4.1 Deterministic Exit Codes

| Exit Code | Enum Variant | Meaning |
| :---: | :--- | :--- |
| `0` | `Pass` | All scenarios, visual diffs, a11y/layout audits, and motion budgets passed |
| `1` | `RuntimeError` | IO error, invalid scenario/CLI input, or missing prerequisite in `doctor --strict` |
| `2` | `Regression` | Unapproved visual regression, a11y/layout/touch-target/contrast violation, or motion jank |
| `3` | `MissingGolden` | Required golden baseline absent while `--update-goldens` was not set (still writes artifacts & `report.json`) |

### 4.2 Subcommands & Exact Flags

```bash
# 1. Host capability & platform readiness probe
hpm-native-harness doctor \
  [--format human|json] \
  [--platform auto|linux|macos|windows|ios|watchos|android|synthetic] \
  [--strict]

# 2. Execute scenario suite, diff against goldens, emit report.json + 4 PNGs/step + offline trace.html
hpm-native-harness run \
  --suite <PATH_TO_TOML_JSON_OR_DIR> \
  [--driver synthetic|linux|macos|windows|ios|watchos|android] \
  [--platform-label <STR>] \
  [--goldens <DIR>] \
  --out <DIR> \
  [--update-goldens] \
  [--inject-fault none|visual-shift|color-drift|a11y-label|a11y-target-size|frame-jank|all] \
  [--git-sha <STR>] \
  [--fail-fast] \
  [--format human|json]

# 3. Standalone two-image (+ optional two-a11y-JSON) perceptual & semantic diff
hpm-native-harness diff \
  --baseline <PNG> --actual <PNG> --out <DIR> \
  [--baseline-a11y <JSON>] [--actual-a11y <JSON>] \
  [--platform synthetic|linux|macos|windows|ios|watchos|android] \
  [--max-diff-ratio 0.001] [--min-ssim 0.995] [--yiq-threshold 0.08] \
  [--ignore-rect X,Y,W,H]... [--max-layout-shift-px 2.0] \
  [--format human|json]

# 4. Approve reviewed actual captures into committed goldens & manifest.json SHA-256
hpm-native-harness approve \
  --report <REPORT_JSON> --goldens <DIR> \
  [--scenario <ID>]... [--step <ID>]... \
  [--dry-run] [--format human|json]

# 5. Aggregate multi-platform report.json files into unified PR comment + attachments-manifest.json
hpm-native-harness pr-summary \
  --reports <REPORT_JSON>... \
  --out-md <PATH> --out-manifest <PATH> \
  [--image-base-url <URL>] [--run-url <URL>] \
  [--comment-marker "<!-- hpm-native-visual-diff -->"] \
  [--max-inline-diffs 12] [--fail-on-diff]
```

### 4.3 `report.json` Schema (`schema_version = "1.0.0"`)

```json
{
  "schema_version": "1.0.0",
  "harness_version": "0.1.0",
  "platform": "linux-desktop",
  "driver": "synthetic",
  "git_sha": "abc1234",
  "generated_at_utc": "2026-12-05T23:55:00Z",
  "suite_name": "glacier-native-core",
  "passed": true,
  "visual_changes_detected": false,
  "a11y_regressions_detected": false,
  "motion_regressions_detected": false,
  "summary": {
    "scenarios_total": 3,
    "scenarios_passed": 3,
    "scenarios_failed": 0,
    "steps_total": 6,
    "steps_passed": 6,
    "steps_failed": 0,
    "visual_diffs_count": 0,
    "a11y_issues_count": 0,
    "motion_issues_count": 0,
    "min_ssim": 1.0,
    "max_diff_ratio": 0.0
  },
  "html_report_path": "trace.html",
  "scenarios": [
    {
      "id": "review-desk-verdict",
      "steps": [
        {
          "id": "clean-verdict-light",
          "status": "passed",
          "visual_changed": false,
          "a11y_regressed": false,
          "motion_regressed": false,
          "visual": { "diff_ratio": 0.0, "ssim": 1.0, "change_clusters": [] },
          "a11y": { "snapshot_id": "s00000001", "passed": true, "layout_shifts": [] },
          "motion": null,
          "artifacts": {
            "baseline_png": "artifacts/review-desk-verdict/00-clean-verdict-light/baseline.png",
            "actual_png": "artifacts/review-desk-verdict/00-clean-verdict-light/actual.png",
            "diff_heatmap_png": "artifacts/review-desk-verdict/00-clean-verdict-light/diff-heatmap.png",
            "side_by_side_png": "artifacts/review-desk-verdict/00-clean-verdict-light/side-by-side.png",
            "baseline_a11y_json": "artifacts/review-desk-verdict/00-clean-verdict-light/a11y-baseline.json",
            "actual_a11y_json": "artifacts/review-desk-verdict/00-clean-verdict-light/a11y-actual.json",
            "actual_sha256": "<64-hex>",
            "baseline_sha256": "<64-hex>"
          }
        }
      ]
    }
  ]
}
```

### 4.4 Golden Baseline Manifest (`fixtures/goldens/manifest.json`)

Every committed golden directory maintains a SHA-256 manifest verified in CI by `scripts/native-ci/check-golden-baselines.sh`:

```json
{
  "schema_version": "1.0.0",
  "updated_at_utc": "2026-12-05T23:55:00Z",
  "entries": {
    "review-desk-verdict/clean-verdict-light": {
      "png_path": "review-desk-verdict/clean-verdict-light/baseline.png",
      "png_sha256": "<64-hex>",
      "a11y_path": "review-desk-verdict/clean-verdict-light/a11y.json",
      "a11y_sha256": "<64-hex>"
    }
  }
}
```

---

## 5. Offline Time-Travel Trace Viewer & Fork-Safe Visual CI Pipeline

### 5.1 Self-Contained Offline `trace.html`

`src/html_report.rs` writes a single standalone HTML5 file with **zero external script, font, or stylesheet URLs**:

- Embeds `baseline.png`, `actual.png`, `diff-heatmap.png`, and `side-by-side.png` directly as base64 PNG data URIs.
- Provides a step timeline sidebar with Play/Pause replay and `ArrowLeft`/`ArrowRight` keyboard scrubbing.
- Exposes four interactive inspection modes: **Swipe Slider** (`clip-path` curtain), **Onion Skin** (`opacity` 0–100%), **Diff Heatmap** (toggleable crimson change-cluster bounding boxes), and **Side-by-Side** composite.
- Renders structured **A11y Tree Diff**, **Layout Shift**, **Touch-Target**, **Contrast**, and **Inline SVG Frame-Pacing** panels alongside a copyable `hpm-native-harness approve` command.

### 5.2 Multi-Platform CI & Fork-Safe PR Visual Attachment Flow

`.github/workflows/native-apps.yml` executes the harness across Linux, macOS, Windows, iOS/watchOS Simulators, and Android Emulators, then aggregates visual evidence safely for both same-repo and fork PRs:

```mermaid
sequenceDiagram
    participant Matrix as "Platform Matrix Jobs (Linux / macOS / Windows / iOS / Android)"
    participant Agg as "Visual Diff Aggregator Job"
    participant Pub as "publish-visual-diffs.sh (Orphan Branch)"
    participant PR as "GitHub PR Sticky Comment"

    Matrix->>Matrix: "Run hpm-native-harness run + check-golden-baselines.sh"
    Matrix-->>Agg: "Upload native-report-* (report.json, 4 PNGs/step, trace.html)"
    Agg->>Agg: "Pass 1: hpm-native-harness pr-summary (generate attachments-manifest.json)"
    alt "visual_changes_detected == true AND same-repo PR token available"
        Agg->>Pub: "Validate PNG magic + SHA-256 + publish to orphan hpm-visual-diffs branch"
        Pub-->>Agg: "Return image_base_url (pruned to 14d / 50 PRs)"
        Agg->>Agg: "Pass 2: hpm-native-harness pr-summary with image_base_url"
        Agg->>PR: "Upsert sticky comment with inline diff image previews + trace.html run link"
    else "visual_changes_detected == true AND fork PR (no write token)"
        Agg->>PR: "Upsert sticky comment in fork-safe artifact-link mode (zero broken images)"
    else "Zero visual/a11y/motion regressions"
        Agg->>PR: "Zero spam (only updates prior sticky comment to All Checks Clean)"
    end
    Agg->>Agg: "Fail job if any platform reported visual/a11y/motion regression"
```

---

## 6. Local Verification & Self-Test Playbook

```bash
# 1. Lint, format, unit + integration tests (standalone crate, locked)
cargo fmt --manifest-path tools/native-harness/Cargo.toml --check
cargo clippy --manifest-path tools/native-harness/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path tools/native-harness/Cargo.toml --locked

# 2. Verify committed golden SHA-256 manifest
./scripts/native-ci/check-golden-baselines.sh --goldens tools/native-harness/fixtures/goldens --check

# 3. Host capability probe
cargo run --manifest-path tools/native-harness/Cargo.toml -- doctor

# 4. Passing baseline run (exit 0)
cargo run --manifest-path tools/native-harness/Cargo.toml -- \
  run --suite tools/native-harness/fixtures/suites/glacier-core.toml \
  --driver synthetic --platform-label linux-desktop \
  --goldens tools/native-harness/fixtures/goldens \
  --out /tmp/hpm-smoke-pass

# 5. Injected visual + a11y + motion regression run (exits 2)
cargo run --manifest-path tools/native-harness/Cargo.toml -- \
  run --suite tools/native-harness/fixtures/suites/glacier-core.toml \
  --driver synthetic --platform-label linux-desktop \
  --goldens tools/native-harness/fixtures/goldens \
  --inject-fault all --out /tmp/hpm-smoke-fail

# 6. Unified PR summary + attachment manifest generation
cargo run --manifest-path tools/native-harness/Cargo.toml -- \
  pr-summary --reports /tmp/hpm-smoke-fail/report.json \
  --out-md /tmp/hpm-smoke-fail/pr-summary.md \
  --out-manifest /tmp/hpm-smoke-fail/attachments-manifest.json \
  --image-base-url https://raw.githubusercontent.com/example/hpm/hpm-visual-diffs/pr-1
```
