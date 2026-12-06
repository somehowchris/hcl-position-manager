# SPEC-16: Native Apple-Glacier Design System ("Firn & Ice" for macOS, iOS, iPadOS, watchOS, Linux, Windows & Android)

- **Spec ID:** `SPEC-16`
- **Status:** `DRAFT (Normative Native Design System Specification)`
- **Owner:** `@design-architect`
- **Established By:** [ADR-026](../adr/026-firn-and-ice-brand-identity.md) ("Firn & Ice" Brand Identity), [ADR-031](../adr/031-native-app-stack-and-architecture.md) (Hybrid Sans-IO Rust Core + Native Platform Shells — ZERO Electron, ZERO React Native, ZERO Tauri)
- **Visual Identity Lineage:** **Glacier Ledger — "Firn & Ice"** (*Sunlit Cream Parchment, Velvet Dusk Plum & Glacial Ice Signal Light · Velvet Obsidian-Plum Night, Non-Interactive Poppy-Vermilion Brand Ink, Parchment Action CTAs & Cherenkov Cerulean Signal Dark*) compiled directly from the CI-enforced 66-token OKLCH source in [apps/web/src/styles/tokens.css](../../apps/web/src/styles/tokens.css) and verified fail-closed by [scripts/verify-palette.sh](../../scripts/verify-palette.sh)
- **Aligned With:**
  - [02-apple-hig-glacier-translation-map.md](../research/native-apps/02-apple-hig-glacier-translation-map.md) (Forensic audit, preservation/elevation/ban lists)
  - [01-rust-desktop-and-mobile-stack-evaluation.md](../research/native-apps/01-rust-desktop-and-mobile-stack-evaluation.md) & [ADR-031](../adr/031-native-app-stack-and-architecture.md) (`crates/hpm-app-core`, `integrations/hpm-app-ffi` UniFFI `0.31`, `apps/apple/` SwiftUI 6 + AppKit/UIKit + Metal + pure-SwiftUI `Watch/`, `apps/desktop/` GPUI `gpui-ce = "0.3"` + `gpui-component` `0.12`, `apps/android/` Jetpack Compose + Material 3 Expressive + Jetpack Glance + AGSL)
  - [10-ui-ux-design-system.md](./10-ui-ux-design-system.md) (Incumbent web design system & 66-token OKLCH palette)
  - [11-ux-validation-framework.md](./11-ux-validation-framework.md) (Web UX gates `A`–`J` elevated natively)
  - [17-native-apps-architecture-and-user-journeys.md](./17-native-apps-architecture-and-user-journeys.md) (Downstream consumer of every component, motion, haptic, Widget, Dynamic Island & watchOS contract below)
  - [18-native-test-harness-and-visual-ci.md](./18-native-test-harness-and-visual-ci.md) (`tools/native-harness` `hpm-native-harness` visual/a11y/motion verification harness)

---

## 1. Governance, Platform Targets & Non-Negotiable Invariants

### 1.1 Seven Native Targets, Zero WebView Shells

`SPEC-16` governs the visual tokens, materials, typography, components, 120Hz financial visualizations, motion/haptic choreography, and visual-regression contracts across all seven native client targets defined in `ADR-031`:

| Platform Family | Directory & Stack (`ADR-031`) | State Binding | Rendering & Shader Engine | Accessibility Bridge |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 26 Tahoe** | `apps/apple/` — SwiftUI 6 + AppKit | `hpm-app-ffi` (UniFFI `0.31` `.xcframework` -> `@MainActor @Observable`) | Metal (`SwiftUI Canvas` / `Swift Charts` / `ShaderLibrary` MSL) | `NSAccessibility` (`AXUIElement`) |
| **iOS 26 & iPadOS 26** | `apps/apple/` — SwiftUI 6 + UIKit + `ActivityKit` + `WidgetKit` | `hpm-app-ffi` (UniFFI `0.31` `.xcframework` -> `@MainActor @Observable`) | Metal (`Canvas` / `Swift Charts` / MSL) at 120Hz ProMotion | `UIAccessibility` (`XCUITest`) |
| **watchOS 26** | `apps/apple/Watch/` — Pure SwiftUI + `WidgetKit` Complications | Versioned `WatchSnapshotV1` via `WatchConnectivity` / App Group (zero Rust toolchain in watch CI) | SwiftUI + Watch Metal `Canvas` | `UIAccessibility` (watchOS) |
| **Linux Desktop** | `apps/desktop/` — Standalone Rust workspace on **GPUI** (`gpui-ce = "0.3"` + `gpui-component` `0.12` via `hpm-desktop-ui`) | In-process `crates/hpm-app-core` (zero FFI) | Vulkan / `wgpu` (Mesa Lavapipe headless CI) + `cosmic-text` | AccessKit (`accesskit_unix` -> `AT-SPI2`) |
| **Windows Desktop** | `apps/desktop/` — Same GPUI workspace (`hpm-desktop-ui`) | In-process `crates/hpm-app-core` (zero FFI) | DirectX 11 + DirectWrite (`tnum`/`lnum`) + Win11 DWM Mica/Acrylic | AccessKit (`accesskit_windows` -> `UIA`) |
| **Android 16+** | `apps/android/` — Jetpack Compose + Material 3 Expressive + Jetpack Glance | `hpm-app-ffi` (UniFFI `0.31` JNI `.aar` -> `StateFlow` + `collectAsStateWithLifecycle()`) | Skia/Impeller Compose `Canvas` (120Hz) + AGSL `RuntimeShader` | Android `Modifier.semantics` (`uiautomator` / TalkBack) |

> **Hard Architectural Ban (`ADR-031`):** Electron, Tauri, React Native, Flutter, and embedded `WKWebView` / `WebView2` UI shells are **strictly forbidden**.

### 1.2 Non-Negotiable Repository Invariants (`AGENTS.md`)

1. **Strict Signer Custody Isolation (`INV-CLI-06`):** No native UI target (`apps/apple/`, `apps/apple/Watch/`, `apps/desktop/`, `apps/android/`), `crates/hpm-app-core`, or `integrations/hpm-app-ffi` may ever link `alloy-signer-local`, `eth-keystore`, or `hpm-exec`, or display private-key / mnemonic / keystore inputs. Every signing control strictly exports an unsigned EIP-1559 payload or hands off to an external signer / hardware wallet (`Safe Mobile`, `Rabby`, `Ledger`, `Keystone ERC-4527`, or isolated out-of-process `hpm-exec`).
2. **Strictly RPC-Only Data Plane (`ADR-001`):** Every visual state, price mark, realizable unwind, gas/L1 DA estimate, historical checkpoint, and Sentinel alert originates strictly from local `hpm serve` / eRPC / Reth ExEx IPC via `crates/hpm-app-core`. Zero third-party indexers or external simulation APIs.
3. **Zero Hardcoded Held-Out Addresses (`ADR-010`):** Zero held-out benchmark addresses in token files, component previews, SwiftUI `#Preview` blocks, Compose `@Preview` functions, GPUI fixtures, or design documentation. Use strictly synthetic placeholders (`0x7c4e…b4f2`, `0xA1b2…9f0E`).
4. **Zero `unsafe` / `dyn` / Monetary Floats in Core:** `crates/hpm-app-core` enforces `#![forbid(unsafe_code)]`, zero `dyn`, zero non-test `unwrap`/`expect`/`panic!`, and zero floating-point monetary arithmetic. Presentation-layer color/animation `f32`/`CGFloat` values live strictly inside the platform shells (`apps/apple/`, `apps/desktop/`, `apps/android/`) and generated token files — NEVER in `crates/hpm-app-core`.
5. **Public Docs Isolation:** This specification lives under internal `docs/specs/` and never modifies or leaks internal paths into `apps/docs/`.

---

## 2. Token Architecture: Single Canonical `tokens.native.json` Pipeline

### 2.1 Zero-Drift Compilation Topology

All 66 OKLCH color tokens (33 Light + 33 Dark), motion spring definitions, haptic identifiers, spacing/radius ladders, and typography scales flow from **one canonical machine-readable artifact**: `design-tokens/tokens.native.json`, compiled deterministically from `apps/web/src/styles/tokens.css` (after passing `docs/reviews/palette-validator.py --check --check-parity`) via `cargo run --locked -p xtask -- tokens generate` (and gated in CI via `--check`).

```mermaid
flowchart TD
    CSS["apps/web/src/styles/tokens.css (66 OKLCH Tokens, CI-Locked)"] --> VAL["docs/reviews/palette-validator.py (--check --check-parity)"]
    VAL -->|"0 Violations, 66/66 sRGB In-Gamut"| JSON["design-tokens/tokens.native.json (Canonical Schema v1.0.0)"]

    JSON --> APPLE_GEN["Apple Compiler -> apps/apple/Packages/GlacierTokens/"]
    JSON --> GPUI_GEN["GPUI Compiler -> apps/desktop/crates/hpm-desktop-theme/"]
    JSON --> AND_GEN["Android Compiler -> apps/android/core-design/"]

    APPLE_GEN --> XCA["Colors.xcassets (Display P3 + sRGB, Light/Dark/HighContrast)"]
    APPLE_GEN --> SW["GlacierTokens.swift (SwiftUI Color + Material + Spring + Haptic)"]
    APPLE_GEN --> MSL["GlacierShaderUniforms.metal (120Hz Firn/Ice + Gap Lens MSL)"]

    GPUI_GEN --> RS["glacier_theme.rs (gpui::Hsla + FontFeatures + GlowArbitrator)"]
    AND_GEN --> KT["GlacierColorScheme.kt + GlacierTypography.kt + GlanceTheme.kt + AGSL"]
```

### 2.2 Canonical `tokens.native.json` Schema (v1.0.0)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "schema_version": "1.0.0",
  "source_palette": "apps/web/src/styles/tokens.css",
  "source_sha256": "<sha256-of-tokens-css-verified-by-xtask>",
  "invariants": {
    "srgb_in_gamut_count": 66,
    "tokens_per_scheme": 33,
    "allow_list_count": 0,
    "garnet_authority_restricted_to": ["hazard_slab", "certificate_expired"],
    "mandatory_light_outlines": {
      "signal-core": { "stroke_token": "signal-ink", "stroke_pt": 1.5 },
      "saffron-mark": { "stroke_token": "saffron-ink", "stroke_pt": 1.5 }
    },
    "max_glow_claimants_per_viewport": 1,
    "lagoon_ember_min_de_ok": 0.23,
    "signal_ember_min_de_ok": 0.10,
    "action_ember_min_de_ok": 0.10
  },
  "color": {
    "light": {
      "canvas": {
        "oklch": [0.952, 0.016, 76.0],
        "srgb_hex": "#f5eee4",
        "argb_u32": "0xFFF5EEE4",
        "display_p3": [0.9575, 0.9341, 0.8968],
        "gpui_hsla": [0.0963, 0.4847, 0.9276, 1.0],
        "role": "Editorial paper ground (Sunlit Cream Parchment)"
      },
      "signal-core": {
        "oklch": [0.800, 0.090, 222.0],
        "oklch_p3_boost": [0.800, 0.115, 222.0],
        "srgb_hex": "#78cbe7",
        "argb_u32": "0xFF78CBE7",
        "display_p3": [0.5482, 0.7885, 0.8945],
        "display_p3_boost": [0.4805, 0.7986, 0.9357],
        "gpui_hsla": [0.5423, 0.7012, 0.6894, 1.0],
        "mandatory_outline_light": "signal-ink",
        "mandatory_outline_light_pt": 1.5,
        "role": "Glacial Ice rationed live wire (<=1 glowing element per viewport)"
      }
    },
    "dark": {
      "canvas": {
        "oklch": [0.170, 0.022, 334.0],
        "srgb_hex": "#150c13",
        "argb_u32": "0xFF150C13",
        "display_p3": [0.0780, 0.0476, 0.0742],
        "gpui_hsla": [0.8674, 0.2894, 0.0648, 1.0],
        "role": "Velvet Obsidian-Plum Night editorial ground"
      },
      "signal-core": {
        "oklch": [0.840, 0.115, 218.0],
        "oklch_p3_boost": [0.840, 0.125, 218.0],
        "srgb_hex": "#66ddfc",
        "argb_u32": "0xFF66DDFC",
        "display_p3": [0.5232, 0.8547, 0.9745],
        "display_p3_boost": [0.4926, 0.8591, 0.9900],
        "gpui_hsla": [0.5350, 0.9652, 0.6938, 1.0],
        "role": "Cherenkov Cerulean live wire (Dark)"
      }
    },
    "overrides": {
      "increased_contrast": {
        "ink-3": "ink-2",
        "line-hair": "line-control",
        "ring-hair": "line-control",
        "chrome_translucency": "opaque_surface",
        "control_border_pt": 1.5
      },
      "cvd_plus": {
        "lagoon-mark": "cvd-gain-mark",
        "ember-mark": "cvd-loss-mark",
        "ink-3": "ink-2",
        "line-hair": "line-control",
        "ttl_fill_rest_and_warn": "ink",
        "caution_border": "saffron-ink",
        "status_glyph_size_pt": 20,
        "force_categorical_patterns": true
      }
    }
  },
  "spacing_pt": { "unit": 4, "xs": 8, "sm": 12, "md": 16, "lg": 24, "xl": 32, "section": 40, "section_lg": 48 },
  "radius_pt": { "sheet": 0, "chip": 4, "badge": 6, "input": 8, "card": 12, "panel": 16, "pill": 9999 },
  "motion": {
    "springs": {
      "snappy": { "duration_s": 0.24, "bounce": 0.05, "response": 0.24, "damping_fraction": 0.95, "mass": 1.0, "stiffness": 685.4, "damping": 49.7 },
      "smooth": { "duration_s": 0.36, "bounce": 0.0, "response": 0.36, "damping_fraction": 1.0, "mass": 1.0, "stiffness": 304.6, "damping": 34.9 },
      "bouncy": { "duration_s": 0.42, "bounce": 0.22, "response": 0.42, "damping_fraction": 0.78, "mass": 1.0, "stiffness": 223.8, "damping": 23.3 }
    },
    "seal": { "draw_ms": 480, "settle_delay_ms": 1400, "settle_fade_ms": 640, "bezier_enter": [0.22, 1.0, 0.36, 1.0] },
    "reduced_motion_fade_ms": 120
  },
  "haptics": ["tick", "confirm", "approval_sealed", "sentinel_warning", "urgent_threat", "settlement_complete"]
}
```

### 2.3 Complete Verified 66-Token Multi-Target Matrix (Mathematically Derived from `tokens.css`)

Every coordinate below is 100% sRGB in-gamut (`in_gamut == true`, `0` violations under `scripts/verify-palette.sh`), with exact CSS Color 4 linear-sRGB -> Display P3 conversion, Android ARGB `u32`, and GPUI `Hsla`:

#### A. Light Scheme — "Sunlit Cream Parchment & Velvet Dusk Plum" (33 Tokens)

| Token | OKLCH (`L C H`) | sRGB Hex / Android ARGB | Apple Display P3 `(r, g, b)` | GPUI `hsla(h, s, l, a)` | Verified Contrast & Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `canvas` | `0.952 0.016 76.0` | `#f5eee4` / `0xFFF5EEE4` | `(0.9575, 0.9341, 0.8968)` | `(0.0963, 0.4847, 0.9276, 1.0)` | Editorial paper ground |
| `surface` | `0.990 0.005 76.0` | `#fefbf8` / `0xFFFEFBF8` | `(0.9933, 0.9859, 0.9742)` | `(0.0962, 0.6867, 0.9839, 1.0)` | Alabaster sheet / single elevated card |
| `raised` | `0.997 0.002 76.0` | `#fffefd` / `0xFFFFFEFD` | `(0.9986, 0.9957, 0.9910)` | `(0.0962, 0.8649, 0.9949, 1.0)` | Warm ivory popovers & command palette ground |
| `well` | `0.926 0.018 70.0` | `#efe5da` / `0xFFEFE5DA` | `(0.9290, 0.8984, 0.8595)` | `(0.0869, 0.3862, 0.8953, 1.0)` | Recessed code well, chips, TTL track |
| `ink` | `0.185 0.024 332.0` | `#190f17` / `0xFF190F17` | `(0.0921, 0.0593, 0.0899)` | `(0.8591, 0.2608, 0.0779, 1.0)` | **16.27:1 AAA** canvas · ALL `<Amount>` |
| `ink-2` | `0.410 0.024 336.0` | `#53464f` / `0xFF53464F` | `(0.3173, 0.2749, 0.3089)` | `(0.8797, 0.0885, 0.2994, 1.0)` | **7.76:1 AAA** canvas · secondary prose |
| `ink-3` | `0.498 0.020 340.0` | `#6b5e66` / `0xFF6B5E66` | `(0.4112, 0.3720, 0.3991)` | `(0.8960, 0.0623, 0.3948, 1.0)` | **5.31:1 AA+** canvas · meta & comments |
| `line-hair` | `0.855 0.016 62.0` | `#d7cdc5` / `0xFFD7CDC5` | `(0.8377, 0.8063, 0.7762)` | `(0.0751, 0.1882, 0.8086, 1.0)` | `1px` editorial section hairlines |
| `line-control` | `0.562 0.024 338.0` | `#7f707a` / `0xFF7F707A` | `(0.4880, 0.4408, 0.4759)` | `(0.8885, 0.0632, 0.4683, 1.0)` | **4.06:1** canvas · inputs & ticks |
| `glacier` | `0.310 0.082 338.0` | `#4a1d3e` / `0xFF4A1D3E` | `(0.2668, 0.1247, 0.2391)` | `(0.8750, 0.4309, 0.2016, 1.0)` | **11.87:1 AAA** · Brand ink & Light `action` CTA |
| `glacier-field` | `0.208 0.038 329.0` | `#211120` / `0xFF211120` | `(0.1217, 0.0702, 0.1235)` | `(0.8435, 0.3203, 0.0990, 1.0)` | Clean Verdict Band field (16.96:1 w/ `on-glacier-field`) |
| `on-glacier` | `0.980 0.009 76.0` | `#fcf8f2` / `0xFFFCF8F2` | `(0.9853, 0.9720, 0.9509)` | `(0.0962, 0.6284, 0.9684, 1.0)` | **12.89:1 AAA** on `action` (`glacier`) CTA |
| `signal-core` | `0.800 0.090 222.0` | `#78cbe7` / `0xFF78CBE7` | `(0.5482, 0.7885, 0.8945)` *(P3 boost `0.800 0.115 222`: `0.4805, 0.7986, 0.9357`)* | `(0.5423, 0.7012, 0.6894, 1.0)` | Glacial Ice live wire (mandatory `1.5pt` `signal-ink` stroke) |
| `signal-ink` | `0.465 0.110 244.0` | `#0b5e92` / `0xFF0B5E92` | `(0.1634, 0.3638, 0.5559)` | `(0.5640, 0.8554, 0.3083, 1.0)` | **6.00:1 AA+** canvas (`5.55:1` well, `5.75:1` wash; `ΔE=0.253` vs `ember-ink`) |
| `signal-wash` | `0.935 0.032 232.0` | `#d5eefc` / `0xFFD5EEFC` | `(0.8545, 0.9300, 0.9807)` | `(0.5595, 0.8505, 0.9115, 1.0)` | Glacial Ice selection, active line & `focus-line-wash` (`ΔE=0.060` vs `ember-wash`) |
| `lagoon-ink` | `0.450 0.078 180.0` | `#0c6357` / `0xFF0C6357` | `(0.1733, 0.3828, 0.3417)` | `(0.4763, 0.7762, 0.2189, 1.0)` | **6.20:1** · Ice stroke, sealed, HCL strings |
| `lagoon-mark` | `0.588 0.104 178.0` | `#15907d` / `0xFF15907D` | `(0.2625, 0.5581, 0.4912)` | `(0.4732, 0.7465, 0.3244, 1.0)` | **3.41:1** · Solid Ice realizable exit |
| `lagoon-wash` | `0.942 0.028 178.0` | `#d9f2ec` / `0xFFD9F2EC` | `(0.8700, 0.9475, 0.9250)` | `(0.4558, 0.5012, 0.9009, 1.0)` | Verified/sealed badge tint |
| `ember-ink` | `0.475 0.150 36.0` | `#9f3211` / `0xFF9F3211` | `(0.5741, 0.2266, 0.1201)` | `(0.0382, 0.8024, 0.3450, 1.0)` | **6.23:1** · Fees, failed, destructive role |
| `ember-mark` | `0.600 0.172 36.0` | `#d2502c` / `0xFFD2502C` | `(0.7642, 0.3472, 0.2203)` | `(0.0360, 0.6535, 0.4983, 1.0)` | **3.70:1** · Waterfall cost hatch (`ΔE≥0.24` vs Ice) |
| `ember-wash` | `0.942 0.028 40.0` | `#fee6de` / `0xFFFEE6DE` | `(0.9788, 0.9056, 0.8754)` | `(0.0427, 0.9148, 0.9325, 1.0)` | Cost & HCL error underline wash |
| `saffron-ink` | `0.458 0.095 74.0` | `#764e05` / `0xFF764E05` | `(0.4415, 0.3129, 0.0995)` | `(0.1074, 0.9229, 0.2416, 1.0)` | **6.36:1** · Caution & TTL `<= 20s` text |
| `saffron-mark` | `0.785 0.142 82.0` | `#e6af3b` / `0xFFE6AF3B` | `(0.8685, 0.6943, 0.3209)` | `(0.1130, 0.7736, 0.5662, 1.0)` | Caution rule & TTL bar `<= 20s` (mandatory `1.5pt` `saffron-ink` stroke in Light) |
| `saffron-wash` | `0.950 0.042 86.0` | `#fbedcf` / `0xFFFBEDCF` | `(0.9754, 0.9320, 0.8253)` | `(0.1137, 0.8498, 0.8988, 1.0)` | Caution notice & HCL warning diagnostic wash |
| `garnet-ink` | `0.435 0.170 10.0` | `#97073b` / `0xFF97073B` | `(0.5417, 0.1138, 0.2364)` | `(0.9394, 0.9125, 0.3095, 1.0)` | **7.57:1 AAA** · Hazard Slab border/text ONLY |
| `garnet-mark` | `0.480 0.190 10.0` | `#ad0445` / `0xFFAD0445` | `(0.6227, 0.1292, 0.2733)` | `(0.9366, 0.9531, 0.3481, 1.0)` | **5.96:1** · Hazard hatch & expired TTL ONLY |
| `garnet-wash` | `0.936 0.028 12.0` | `#fce3e5` / `0xFFFCE3E5` | `(0.9717, 0.8925, 0.8982)` | `(0.9863, 0.8105, 0.9386, 1.0)` | Hazard Slab field ONLY |
| `lilac-ink` | `0.455 0.122 318.0` | `#723d82` / `0xFF723D82` | `(0.4194, 0.2500, 0.4948)` | `(0.7950, 0.3602, 0.3745, 1.0)` | **6.73:1** · Incentive stroke |
| `lilac-mark` | `0.595 0.124 320.0` | `#9f64ac` / `0xFF9F64AC` | `(0.5907, 0.4042, 0.6594)` | `(0.8024, 0.3028, 0.5348, 1.0)` | **3.66:1** · Incentive 45° stripes |
| `lilac-wash` | `0.942 0.026 320.0` | `#f4e7f7` / `0xFFF4E7F7` | `(0.9476, 0.9060, 0.9638)` | `(0.8027, 0.5043, 0.9363, 1.0)` | Incentive stripe ground |
| `slate-mark` | `0.518 0.032 336.0` | `#75626f` / `0xFF75626F` | `(0.4456, 0.3856, 0.4337)` | `(0.8795, 0.0891, 0.4203, 1.0)` | **4.98:1** · Principal / Net Contributions |
| `cvd-gain-mark` | `0.382 0.064 215.0` | `#094b58` / `0xFF094B58` | `(0.1271, 0.2903, 0.3393)` | `(0.5270, 0.8198, 0.1899, 1.0)` | `CVD+` Gain (`ΔL=0.228`, lum CR `2.46:1`) |
| `cvd-loss-mark` | `0.610 0.142 58.0` | `#c06a0e` / `0xFFC06A0E` | `(0.7090, 0.4312, 0.1655)` | `(0.0856, 0.8656, 0.4044, 1.0)` | `CVD+` Loss (min Machado `ΔE_OK ≥ 0.21`) |

#### B. Dark Scheme — "Velvet Obsidian-Plum Night & Cherenkov Signal" (33 Tokens)

| Token | OKLCH (`L C H`) | sRGB Hex / Android ARGB | Apple Display P3 `(r, g, b)` | GPUI `hsla(h, s, l, a)` | Verified Contrast & Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `canvas` | `0.170 0.022 334.0` | `#150c13` / `0xFF150C13` | `(0.0780, 0.0476, 0.0742)` | `(0.8674, 0.2894, 0.0648, 1.0)` | Deep night ground (watchOS uses `#000000` outer bezel) |
| `surface` | `0.214 0.026 334.0` | `#21151e` / `0xFF21151E` | `(0.1210, 0.0830, 0.1162)` | `(0.8679, 0.2247, 0.1046, 1.0)` | Dark editorial sheet & single focal card |
| `raised` | `0.256 0.028 334.0` | `#2c1e29` / `0xFF2C1E29` | `(0.1625, 0.1198, 0.1570)` | `(0.8685, 0.1838, 0.1441, 1.0)` | Elevated popover / command palette |
| `well` | `0.138 0.020 334.0` | `#0e060c` / `0xFF0E060C` | `(0.0490, 0.0247, 0.0458)` | `(0.8692, 0.3881, 0.0387, 1.0)` | Recessed code well & TTL track |
| `ink` | `0.962 0.010 74.0` | `#f7f2eb` / `0xFFF7F2EB` | `(0.9635, 0.9480, 0.9252)` | `(0.0930, 0.4022, 0.9448, 1.0)` | **17.18:1 AAA** canvas · ALL `<Amount>` |
| `ink-2` | `0.794 0.018 355.0` | `#c6b7bc` / `0xFFC6B7BC` | `(0.7666, 0.7207, 0.7374)` | `(0.9438, 0.1142, 0.7475, 1.0)` | **9.99:1 AAA** canvas · secondary prose |
| `ink-3` | `0.668 0.018 352.0` | `#9e9096` / `0xFF9E9096` | `(0.6107, 0.5678, 0.5859)` | `(0.9351, 0.0662, 0.5928, 1.0)` | **6.31:1 AA+** canvas · meta & comments |
| `line-hair` | `0.315 0.026 336.0` | `#3a2d37` / `0xFF3A2D37` | `(0.2201, 0.1772, 0.2119)` | `(0.8781, 0.1325, 0.2019, 1.0)` | `1px` dark editorial hairline |
| `line-control` | `0.568 0.026 342.0` | `#82717b` / `0xFF82717B` | `(0.4995, 0.4457, 0.4804)` | `(0.9026, 0.0707, 0.4770, 1.0)` | **4.21:1** canvas · inputs & ticks |
| `glacier` | `0.760 0.135 36.0` | `#fa9073` / `0xFFFA9073` | `(0.9236, 0.5851, 0.4775)` | `(0.0355, 0.9293, 0.7163, 1.0)` | **8.50:1 AAA** · **Non-interactive poppy brand ink ONLY** (wordmark, alpine-peak, horizon rule — never CTAs!) |
| `glacier-field` | `0.278 0.050 338.0` | `#381e31` / `0xFF381E31` | `(0.2059, 0.1233, 0.1880)` | `(0.8798, 0.2999, 0.1693, 1.0)` | Lifted velvet plum Verdict Band field (**14.06:1 AAA** w/ `on-glacier-field`; `ΔE=0.068` over `surface`) |
| `on-glacier` | `0.978 0.008 76.0` | `#fbf7f2` / `0xFFFBF7F2` | `(0.9814, 0.9696, 0.9509)` | `(0.0962, 0.5245, 0.9664, 1.0)` | **14.06:1 AAA** on lifted `glacier-field` |
| `signal-core` | `0.840 0.115 218.0` | `#66ddfc` / `0xFF66DDFC` | `(0.5232, 0.8547, 0.9745)` *(P3 boost: `0.4926, 0.8591, 0.9900`)* | `(0.5350, 0.9652, 0.6938, 1.0)` | **12.14:1 AAA** · Cherenkov Cerulean live wire |
| `signal-ink` | `0.742 0.095 240.0` | `#71b4e2` / `0xFF71B4E2` | `(0.5034, 0.6977, 0.8677)` | `(0.5682, 0.6558, 0.6644, 1.0)` | **8.50:1 AAA** · Cerulean focus rings, strokes & Dark `accent-system` |
| `signal-wash` | `0.285 0.045 225.0` | `#0c2f3b` / `0xFF0C2F3B` | `(0.0852, 0.1800, 0.2257)` | `(0.5430, 0.6708, 0.1381, 1.0)` | Glacial ice selection & `focus-line-wash` (`6.29:1` w/ `signal-ink`; `ΔE=0.067` vs `raised`) |
| `lagoon-ink` | `0.775 0.110 174.0` | `#5fcdb0` / `0xFF5FCDB0` | `(0.4860, 0.7932, 0.6967)` | `(0.4572, 0.5229, 0.5868, 1.0)` | **9.89:1 AAA** · Ice stroke, sealed, HCL strings |
| `lagoon-mark` | `0.725 0.110 178.0` | `#47bda6` / `0xFF47BDA6` | `(0.4133, 0.7299, 0.6541)` | `(0.4680, 0.4687, 0.5099, 1.0)` | **8.29:1** · Solid Ice realizable exit |
| `lagoon-wash` | `0.272 0.040 185.0` | `#0a2d29` / `0xFF0A2D29` | `(0.0809, 0.1745, 0.1622)` | `(0.4818, 0.6252, 0.1091, 1.0)` | Verified/sealed badge tint |
| `ember-ink` | `0.805 0.115 42.0` | `#fea684` / `0xFFFEA684` | `(0.9476, 0.6667, 0.5409)` | `(0.0467, 0.9881, 0.7569, 1.0)` | **10.07:1 AAA** · Fees, failed, destructive role |
| `ember-mark` | `0.725 0.145 38.0` | `#f28360` / `0xFFF28360` | `(0.8906, 0.5344, 0.4072)` | `(0.0395, 0.8466, 0.6624, 1.0)` | **7.46:1** · Waterfall cost hatch (`ΔE=0.240` vs Ice) |
| `ember-wash` | `0.272 0.048 36.0` | `#3b1e16` / `0xFF3B1E16` | `(0.2155, 0.1224, 0.0928)` | `(0.0355, 0.4574, 0.1585, 1.0)` | Cost & HCL error underline wash |
| `saffron-ink` | `0.862 0.120 85.0` | `#f6cc70` / `0xFFF6CC70` | `(0.9371, 0.8044, 0.4927)` | `(0.1140, 0.8784, 0.7019, 1.0)` | **12.56:1 AAA** · Caution & TTL `<= 20s` text |
| `saffron-mark` | `0.822 0.140 82.0` | `#f2bb4c` / `0xFFF2BB4C` | `(0.9146, 0.7417, 0.3762)` | `(0.1116, 0.8620, 0.6229, 1.0)` | **10.95:1** · Caution rule & TTL bar `<= 20s` |
| `saffron-wash` | `0.272 0.040 80.0` | `#31250e` / `0xFF31250E` | `(0.1851, 0.1455, 0.0701)` | `(0.1064, 0.5460, 0.1247, 1.0)` | Caution notice & HCL warning diagnostic wash |
| `garnet-ink` | `0.770 0.132 12.0` | `#fc8f9e` / `0xFFFC8F9E` | `(0.9303, 0.5820, 0.6236)` | `(0.9775, 0.9461, 0.7744, 1.0)` | **8.74:1 AAA** · Hazard Slab border/text ONLY |
| `garnet-mark` | `0.630 0.200 10.0` | `#e7436d` / `0xFFE7436D` | `(0.8350, 0.3153, 0.4331)` | `(0.9573, 0.7702, 0.5840, 1.0)` | **4.95:1** · Hazard hatch & expired TTL ONLY |
| `garnet-wash` | `0.272 0.072 12.0` | `#43151d` / `0xFF43151D` | `(0.2420, 0.0932, 0.1172)` | `(0.9691, 0.5282, 0.1724, 1.0)` | Hazard Slab field ONLY |
| `lilac-ink` | `0.804 0.100 318.0` | `#daabe9` / `0xFFDAABE9` | `(0.8267, 0.6769, 0.8983)` | `(0.7936, 0.5875, 0.7919, 1.0)` | **10.03:1 AAA** · Incentive stroke |
| `lilac-mark` | `0.725 0.120 318.0` | `#c68dd7` / `0xFFC68DD7` | `(0.7416, 0.5636, 0.8251)` | `(0.7939, 0.4784, 0.6987, 1.0)` | **7.50:1** · Incentive 45° stripes |
| `lilac-wash` | `0.272 0.052 318.0` | `#311e37` / `0xFF311E37` | `(0.1828, 0.1218, 0.2111)` | `(0.7941, 0.2933, 0.1678, 1.0)` | Incentive stripe ground |
| `slate-mark` | `0.632 0.030 338.0` | `#968390` / `0xFF968390` | `(0.5776, 0.5168, 0.5621)` | `(0.8882, 0.0850, 0.5521, 1.0)` | **5.45:1** · Principal / Net Contributions |
| `cvd-gain-mark` | `0.605 0.095 200.0` | `#229398` / `0xFF229398` | `(0.2816, 0.5663, 0.5903)` | `(0.5078, 0.6362, 0.3644, 1.0)` | `CVD+` Gain (`ΔL=0.257`, lum CR `2.41:1`) |
| `cvd-loss-mark` | `0.862 0.115 75.0` | `#fec778` / `0xFFFEC778` | `(0.9621, 0.7880, 0.5169)` | `(0.0979, 0.9844, 0.7338, 1.0)` | `CVD+` Loss (min Machado `ΔE_OK = 0.232`) |

#### C. Semantic Interactive & Editor Role Aliases (Anti-Collision Layer — Fable 5.2)

To keep the 66 core tokens intact while eliminating the triple-booked coral (`~36°`) collision between Dark brand ink, primary CTAs, focus rings, HCL keywords, and `ember` error marks, `tokens.css` and `tokens.native.json` export six mandatory role aliases (verified fail-closed by `palette-validator.py` §10 collision gates):

| Alias (`tokens.css` / `tokens.native.json`) | Light Target & Hex | Dark Target & Hex | Swift / Kotlin / Rust Field | Role & Collision Gate |
| :--- | :--- | :--- | :--- | :--- |
| `--action` *(alias `--cta-bg`)* | `var(--glacier)` `#4a1d3e` | `var(--ink)` `#f7f2eb` | `action` / `action` / `action` | Primary interactive CTA fill (`ΔE_OK` vs `ember-mark`: **`0.325`** Light / **`0.274`** Dark `>= 0.10`) |
| `--on-action` *(alias `--cta-fg`)* | `var(--on-glacier)` `#fcf8f2` | `var(--canvas)` `#150c13` | `onAction` / `onAction` / `on_action` | Primary CTA foreground (**`12.89:1` AAA** Light / **`17.18:1` AAA** Dark `>= 7.00:1`) |
| `--on-glacier-field` | `var(--on-glacier)` `#fcf8f2` | `var(--on-glacier)` `#fbf7f2` | `onGlacierField` / `onGlacierField` / `on_glacier_field` | Explicit Verdict Band foreground (**`16.96:1` AAA** Light / **`14.06:1` AAA** Dark `>= 7.00:1`) |
| `--hcl-keyword` | `var(--glacier)` `#4a1d3e` | `oklch(0.880 0.045 338.0)` **`#eccde2`** *(P3 `0.9061, 0.8071, 0.8809`)* | `hclKeyword` / `hclKeyword` / `hcl_keyword` | HCL block & control keyword ink (**`13.28:1`** Light / **`12.10:1` AAA** Dark on `surface`; `ΔE=0.128` vs `ember-ink`) |
| `--accent-system` | `var(--glacier)` `#4a1d3e` | `var(--signal-ink)` `#71b4e2` | `accentSystem` / `accentSystem` / `accent_system` | Native OS `AccentColor` for toggles, switches & prominent controls (never coral!) |
| `--focus-line-wash` | `var(--signal-wash)` `#d5eefc` | `var(--signal-wash)` `#0c2f3b` | `focusLineWash` / `focusLineWash` / `focus_line_wash` | Deep-linked HCL `focusLine` highlight (replaces `saffron-wash` leak) |

- **Mandatory Light `1.5pt` Stroke Rule:** Both `signal-core` (`#78cbe7`, `1.58:1` on `canvas`) and `saffron-mark` (`#e6af3b`, `1.73:1` on `canvas`) MUST carry a `1.5pt` outline in `signal-ink` (`>= 5.55:1`) and `saffron-ink` (`>= 5.87:1`), respectively, exported under `invariants.mandatory_light_outlines` in `tokens.native.json`.
- **CI Collision Gates (`docs/reviews/palette-validator.py`):** `signal-ink` vs `ember-ink` `ΔE_OK >= 0.10` (`0.253` Light / `0.217` Dark), `signal-ink` vs `lagoon-ink` & `cvd-gain-mark` `ΔE_OK >= 0.10`, `action` vs `ember-mark` `ΔE_OK >= 0.10`, `on-action` on `action` `>= 7.00:1` AAA, `on-glacier` on `glacier-field` `>= 7.00:1` AAA, Light `signal-wash` vs `ember-wash` `ΔE_OK >= 0.05` (`0.060`), Dark `signal-wash` vs `raised` `ΔE_OK >= 0.04` (`0.067`), and Dark `hcl-keyword` in-gamut + `>= 7.00:1` AAA + `ΔE_OK >= 0.10` vs `ember-ink`.

### 2.4 Compiled Target Contracts

#### 2.4.1 Apple (`apps/apple/Packages/GlacierTokens/` — SwiftUI 6 / AppKit / UIKit / Metal)
Each of the 33 semantic color tokens emits an `.xcassets` Color Set (`display-p3` primary + `srgb` fallback for `any`, `dark`, `any + high`, `dark + high`) PLUS a generated `GlacierPalette` Swift struct resolving `colorSchemeContrast` and `accessibilityDifferentiateWithoutColor` (`CVD+`) automatically:

```swift
// Generated by `cargo run --locked -p xtask -- tokens generate` — DO NOT EDIT
import SwiftUI

public struct GlacierPalette: Sendable, Equatable {
    public let canvas: Color
    public let surface: Color
    public let raised: Color
    public let well: Color
    public let ink: Color
    public let ink2: Color
    public let ink3: Color           // Remapped to ink2 under Increase Contrast or CVD+
    public let lineHair: Color       // Remapped to lineControl under Increase Contrast or CVD+
    public let lineControl: Color
    public let glacier: Color
    public let glacierField: Color
    public let onGlacier: Color
    public let action: Color          // Light: glacier (#4a1d3e); Dark: ink (#f7f2eb)
    public let onAction: Color        // Light: onGlacier (#fcf8f2); Dark: canvas (#150c13)
    public let onGlacierField: Color  // Explicit alias of onGlacier (16.96:1 Light / 14.06:1 Dark)
    public let hclKeyword: Color      // Light: glacier (#4a1d3e); Dark: luminous mauve (#eccde2)
    public let accentSystem: Color    // Light: glacier (#4a1d3e); Dark: signalInk (#71b4e2)
    public let focusLineWash: Color   // Alias of signalWash (ice wash for editor focusLine)
    public let ctaForeground: Color   // Retained alias matching onAction
    public let signalCore: Color
    public let signalInk: Color
    public let signalWash: Color
    public let lagoonMark: Color     // Remapped to cvdGainMark under CVD+
    public let emberMark: Color      // Remapped to cvdLossMark under CVD+
    public let garnetWash: Color     // HazardSlab & Expired ONLY
    public let garnetInk: Color      // HazardSlab & Expired ONLY
    public let garnetMark: Color     // HazardSlab & Expired ONLY
    public let isCvdPlus: Bool
    public let isIncreasedContrast: Bool
    public let prefersOpaqueChrome: Bool // reduceTransparency || isIncreasedContrast || isCvdPlus
}
```

#### 2.4.2 Linux & Windows Desktop (`apps/desktop/crates/hpm-desktop-theme/` — GPUI `gpui-ce = "0.3"`)
Generated zero-`dyn`, `#![forbid(unsafe_code)]` Rust module providing `GlacierTheme` over `gpui::Hsla`, deterministic `FontFeatures` (`tnum`, `lnum`, `cv02`, `cv03`, `cv04`, `cv11`), and `GlowArbitrator` (closed enum, zero dynamic dispatch):

```rust
// Generated in `apps/desktop/crates/hpm-desktop-theme/src/glacier_theme.rs`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlacierAppearance { Light, Dark }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlowClaimant { ArmedSign, LiveNode, NowMarker, ActiveSelection }

#[derive(Clone, Copy, Debug)]
pub struct GlacierTheme {
    pub canvas: gpui::Hsla,
    pub surface: gpui::Hsla,
    pub raised: gpui::Hsla,
    pub well: gpui::Hsla,
    pub ink: gpui::Hsla,
    pub ink_2: gpui::Hsla,
    pub ink_3: gpui::Hsla,
    pub line_hair: gpui::Hsla,
    pub line_control: gpui::Hsla,
    pub glacier: gpui::Hsla,
    pub glacier_field: gpui::Hsla,
    pub on_glacier: gpui::Hsla,
    pub action: gpui::Hsla,
    pub on_action: gpui::Hsla,
    pub on_glacier_field: gpui::Hsla,
    pub hcl_keyword: gpui::Hsla,
    pub accent_system: gpui::Hsla,
    pub focus_line_wash: gpui::Hsla,
    pub cta_fg: gpui::Hsla,
    pub signal_core: gpui::Hsla,
    pub signal_ink: gpui::Hsla,
    pub signal_wash: gpui::Hsla,
    pub lagoon_ink: gpui::Hsla,
    pub lagoon_mark: gpui::Hsla,
    pub lagoon_wash: gpui::Hsla,
    pub ember_ink: gpui::Hsla,
    pub ember_mark: gpui::Hsla,
    pub ember_wash: gpui::Hsla,
    pub saffron_ink: gpui::Hsla,
    pub saffron_mark: gpui::Hsla,
    pub saffron_wash: gpui::Hsla,
    pub garnet_ink: gpui::Hsla,
    pub garnet_mark: gpui::Hsla,
    pub garnet_wash: gpui::Hsla,
    pub lilac_ink: gpui::Hsla,
    pub lilac_mark: gpui::Hsla,
    pub lilac_wash: gpui::Hsla,
    pub slate_mark: gpui::Hsla,
    pub cvd_plus: bool,
    pub high_contrast: bool,
    pub opaque_chrome: bool,
}
```

#### 2.4.3 Android (`apps/android/core-design/` — Jetpack Compose + Material 3 Expressive + Glance)
Standard Material 3 `ColorScheme` maps Glacier neutrals & interactive action roles (`primary = action` [Light `#4a1d3e` / Dark `#f7f2eb`], `onPrimary = onAction` [Light `#fcf8f2` / Dark `#150c13`], `primaryContainer = glacierField` [`#211120` / `#381e31`], `onPrimaryContainer = onGlacierField`, `secondary = accentSystem`, `surface = canvas`, `surfaceContainerLowest = surface`, `surfaceContainerLow = well`, `surfaceContainerHigh = raised`, `outlineVariant = lineHair`, `outline = lineControl`, `error = emberInk` — NEVER Garnet!), while `LocalGlacierColors` (`CompositionLocalProvider`) supplies the full 6 semantic ramps, non-interactive `glacier` poppy brand ink, `hclKeyword`, `focusLineWash`, `CVD+` remaps, `hazardWash`/`hazardInk`/`hazardMark` (Garnet Authority isolated from generic `error`), and Glance `ColorProviders` for Home Screen widgets.

---

## 3. Materials, Elevation & Depth

### 3.1 The Strict Two-Layer Material Boundary

Every native screen enforces an unambiguous physical split between **Functional Chrome** and **Editorial Financial Data**:

| Layer | Permitted Surfaces | macOS 26 | iOS 26 / iPadOS 26 | watchOS 26 | Windows 11 (GPUI) | Linux (GPUI) | Android 16 (Compose) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Layer A — Functional Chrome** | Navigation sidebar, Unified Toolbar, Floating Tab Bar, Popover, Command Palette (`Cmd+K`), Detent Sheet header, `MenuBarExtra`, Dynamic Island *(note: `.inspector` flattens to one opaque `surface` plate with hairline sections — zero card-inside-glass nesting!)* | System-native sidebar/toolbar/sheet glass (do **NOT** double-apply `.glassEffect`!); reserve `.glassEffect(.regular)` inside `GlassEffectContainer` for custom overlays like `Cmd+K`. **ZERO fixed `8%` cream tint film** (`canvas_warmth_tint_alpha = 0.0` — let the underlying canvas refract naturally!). | System-native `TabView`/toolbar/sheet glass; reserve `.glassEffect(.regular)` inside `GlassEffectContainer` for custom overlays; **zero fixed tint**; Dynamic Island takes **zero material** (opaque `#000000` + Dark tokens unconditionally). | True `#000000` full-screen bezel + `.regularMaterial` Smart Stack cards | `DWMSBT_TABBEDWINDOW` (**Mica Alt**) for main window/sidebar; `DWMSBT_TRANSIENTWINDOW` (**Acrylic**) for Command Palette & popovers | Wayland `ext-background-effect-v1` / KDE blur (`sigma = 14px`) over `canvas` @ `88%` alpha; automatic opaque `--well` fallback when compositor lacks blur | M3 Tonal Elevation (`surfaceContainer` / `surfaceContainerHigh`) on `NavigationBar` / `NavigationRail` / `ModalBottomSheet` |
| **Layer B — Editorial Data Layer** | Review Desk workspace, Sign Rail certificate body, Firn & Ice Comparator, Proceeds Bridge, Rail Map canvas, Strata `treegrid`, Fleet virtualized table, History charts, HCL Score editor, Hazard Slab | **100% Opaque** `glacierCanvas` (`#f5eee4` / `#150c13`) & `glacierSurface` (`#fefbf8` / `#21151e`), separated by `1px` (`0.5pt` Retina) `lineHair` | **100% Opaque** `glacierCanvas` & `glacierSurface`, inset grouped list rows on `glacierSurface`, zero blur behind text/figures | **100% Opaque** `#000000` ground + `#21151e` glance rows | **100% Opaque** `canvas` & `surface` + `1px` `line_hair` | **100% Opaque** `canvas` & `surface` + `1px` `line_hair` | **100% Opaque** M3 `surface` & `surfaceContainerLowest` + `1dp` `outlineVariant` |

### 3.2 Mandatory Opaque High-Contrast & Accessibility Collapse

Whenever ANY of the following holds — `accessibilityReduceTransparency == true`, `colorSchemeContrast == .increased`, `CVD+` enabled, Windows High Contrast, Linux `prefers-contrast: more`, or Android High Contrast Text — **Layer A collapses deterministically**:
- All `.glassEffect()` / `NSVisualEffectView` / Mica / Acrylic / Wayland blur effects switch to **100% opaque `surface`** (or `well` for sidebars).
- All `lineHair` dividers promote to `lineControl` (`>= 4.06:1` Light / `>= 4.21:1` Dark).
- All interactive borders & focus strokes step up to `1.5pt` (`2pt` focus ring in `signalInk` with `3pt` offset).
- All decorative contour artwork (`review-contour-field.webp`, `AlpineHorizonVignette`) is omitted.

### 3.3 Elevation Ladder (`e0`–`e3`), One-Card Ceiling & Single-Glow Arbitration

1. **`e0` (Flat Editorial — Default):** Open paper/canvas sections bounded strictly by `1px` top `lineHair` (radius `0pt`). Zero shadow, zero nested card frames.
2. **`e1` (Seated Focal Surface — Max ONE per View):** Strictly reserved for the Review Desk **Sign Rail / Export Sheet** or the right **Inspector** (`12pt` corner radius, `1px` `lineHair` stroke, soft offset shadow `0 1px 2px @ 5%, 0 10px 26px -14px @ 14%` Light; Dark uses `surface -> raised` tonal step + `inset 0 1px 0` `ink @ 7%`).
3. **`e2` (Floating Interactive Controls):** iOS Floating Liquid Glass `TabView`, sticky mobile Review Export bar, and Lonser Rail Map selected node.
4. **`e3` (Escaping Overlays):** Popovers (`ProvenancePopover`), `Cmd+K` Command Palette, `MenuBarExtra` popover (`12–16pt` radius, `1px` `lineControl`, crisp elevation shadow).
5. **Single-Glow Arbitration (`GlowArbitrator`) & Per-Scheme Ice Halo:** Deterministic strict priority order: `ArmedSign > LiveNode > NowMarker > ActiveSelection`. At most **1** luminous element per window, strictly using **per-scheme Ice primitives** (zero coral/ember halo smudge!):
   - **Light:** `1.5pt` `signalInk` (`#0b5e92`) stroke + crisp flat **`3pt` `signalWash` (`#d5eefc`) outer ring** (`0 0 0 3px var(--signal-wash)`, zero blur smudge on warm paper!).
   - **Dark:** `1.5pt` `signalCore` (`#66ddfc`) stroke + **Cherenkov cerulean halo** (`0 4px 20px -4px oklch(0.840 0.115 218 / 0.42)`).
   - All lower claimants render a calm static `1.5pt` `signalInk` stroke. Stripping all glow MUST leave every state unmistakable by stroke + label.

---

## 4. Typography, Numeric Craft & HCL Editor Syntax Palette

### 4.1 Cross-Platform Three-Voice Font Governance (100% Self-Hosted / OS-Native, Zero External CDNs)

| Voice | Strictly Permitted Usage | macOS / iOS / iPadOS | watchOS | Linux (GPUI) | Windows (GPUI) | Android (Compose M3) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Voice 1 — Display Serif** | Brand Wordmark (`Glacier`), Review Verdict Lead, top-level Editorial Title (`h1`) **ONLY**. Zero italics! | Bundled **`Instrument Serif`** (400, **`.kerning(...)` — NEVER `.tracking`, which kills `fi`/`fl` ligatures!**, tapered `-0.03em` ≥40pt, `-0.015em` at 34pt, `0` at AX; `ViewThatFits` `48/50` → `44/50` on Verdict Lead) -> escalates automatically to Apple **`New York`** (`.system(..., design: .serif)`) on **`legibilityWeight == .bold`** (Bold Text), Increase Contrast, Dynamic Type `AX3`–`AX5`, or uncovered scripts | **Omitted** (uses `SF Compact` Semibold for wrist clarity) | Bundled **`Instrument Serif`** (400, upright) | Bundled **`Instrument Serif`** (400, upright) | Bundled **`Instrument Serif`** (400) on `displayLarge` / `displayMedium` only |
| **Voice 2 — UI & Financial Sans** | ALL financial `<Amount>` figures (`tnum` + `lnum`), buttons, tabs, sentence-case table headers, prose (`<= 68ch`) | **`SF Pro`** (`Display` ≥ 20pt / `Text` < 20pt) + `.monospacedDigit()`, weights `.regular` (400) / `.medium` (500) (`.semibold` 600 permitted at `<= 15pt` & OS nav/alerts) | **`SF Compact`** + `.monospacedDigit()`, `.regular` / `.medium` / `.semibold` | Bundled **`Geist` Sans** (`400`/`500`, `tnum`+`lnum` via `cosmic-text`) | **`Segoe UI Variable`** (`tnum`+`lnum` via DirectWrite; bundled `Geist` Sans in CI snapshot mode) | Bundled **`Geist` Sans** (`sp`, `fontFeatureSettings = "tnum, lnum"`) via M3 `Typography`, fallback `Roboto` |
| **Voice 3 — Technical Monospace** | HCL source, EIP-55 addresses, `0x` hashes, `approval_digest` tails, block pins (`#54,218,400`), chart axis ticks. **ZERO uppercase mono eyebrows!** | **`SF Mono`** (`.system(..., design: .monospaced)`) | **`SF Mono`** (compact block/digest tails only) | Bundled **`Geist Mono`** | **`Cascadia Mono`** (bundled `Geist Mono` in CI snapshot mode) | Bundled **`Geist Mono`** (`sp`, fallback `Roboto Mono`) |

### 4.2 Dynamic Type Ladder (`xSmall`–`AX5`) & Cross-Platform Role Scale

| Semantic Role | macOS Base (`pt`) | iOS Default (`Large`, `pt`) | iOS `AX3` (`pt`) | iOS `AX5` (`pt`) | watchOS (`pt`) | GPUI Desktop (`px`) | Android M3 Role (`sp`) | Weight & Tracking |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `glacier.verdict` | `48 / 50` | `38 / 40` | `52 / 56` *(New York)* | `60 / 64` *(New York)* | `22 / 24` *(SF Compact)* | `48 / 50` | `displayLarge` (`40 / 44`) | `400`, `-0.03em` |
| `glacier.pageTitle` | `34 / 38` | `34 / 38` *(Large Title)* | `44 / 48` *(New York)* | `52 / 56` *(New York)* | `20 / 22` | `34 / 38` | `displayMedium` (`32 / 36`) | `400`, `-0.025em` |
| `glacier.figure` | `28 / 34` | `28 / 34` | `36 / 42` | `44 / 50` | `24 / 28` | `28 / 36` | `headlineLarge` (`28 / 34`) | `500`, `-0.02em`, `tnum` |
| `glacier.title` | `17 / 24` | `17 / 22` | `23 / 28` | `28 / 34` | `16 / 19` | `17 / 24` | `titleLarge` (`18 / 24`) | `500`, `-0.01em` |
| `glacier.bodyLg` | `15 / 22` | `17 / 24` | `24 / 31` | `32 / 40` | `15 / 19` | `16 / 24` | `bodyLarge` (`16 / 24`) | `400`, `0` (`max 68ch`) |
| `glacier.body` | `13 / 19` | `15 / 20` | `21 / 27` | `28 / 35` | `14 / 17` | `14 / 20` | `bodyMedium` (`14 / 20`) | `400` / `500`, `0` |
| `glacier.label` | `12 / 16` | `13 / 18` | `19 / 24` | `24 / 30` | `12 / 15` | `12 / 16` | `labelLarge` (`12 / 16`) | `500` sentence case |
| `glacier.code` | `13 / 20` | `13 / 19` | `17 / 24` | `21 / 28` | `11 / 14` | `13 / 20` | `bodySmall` Mono (`13 / 20`) | `400`, `0`, `tnum` |
| `glacier.hash` | `11.5 / 16` | `12 / 16` | `16 / 21` | `19 / 25` | `11 / 13` | `12 / 16` | `labelSmall` Mono (`12 / 16`) | `400`, `0`, `tnum` |
| `glacier.axisTick` | `11 / 14` *(floor)* | `11 / 14` *(floor)* | `13 / 16` | `15 / 18` | `10 / 12` *(gauge)* | `11 / 15` | `labelSmall` Mono (`11 / 14`) | `400`, `0`, `tnum` |

- **AX1–AX5 Reflow Contract:** Above `AX1`, horizontal 2-column label/value rows automatically stack vertically (`ViewThatFits` / `AnyLayout` on SwiftUI, container-width breakpoint on GPUI, `FlowRow` on Compose) so zero financial amounts clip or truncate.

### 4.3 Financial Numeric Craft & Zero Layout Shift Contract

1. **Frame-0 Truth (No Count-Up Animations):** Certified financial amounts in Review Desk, Tier-2 Approval, Hazard Slab, and Strata render their exact value at frame 0 (`SPEC-10` Trope #19). Never animate `0 -> $4,210,000` on appear.
2. **Scoped `.numericText()` Rolling Counters (`>= 1,000 ms` Roll Gate):** Only values whose update cadence is **`>= 1,000 ms` (`<= 1 Hz`)** — (a) depleting `SimulationCertificate` TTL countdown (`countsDown: true`), (b) `>= 1s` block heights, and (c) throttled portfolio mark updates in Menu Bar Extra / Fleet ticker / Dynamic Island / Watch complications — apply `.monospacedDigit()` + `.contentTransition(.numericText(countsDown: ...))` with `.animation(.spring(duration: 0.24, bounce: 0.05), value: ...)` (`motion.snappy`). **Sub-second feeds (`< 1,000 ms`, e.g. 200ms Flashblocks/sub-blocks) MUST hard-cut** monospaced digits (and step a 10-segment sub-block indicator without interpolation) so displays never stay pinned at 120Hz or flicker. Under `accessibilityReduceMotion` or `HPM_TEST_DISABLE_MOTION=1`, `.contentTransition(.identity)` swaps instantaneously.
3. **Zero Layout Shift (`stableBounds <= 1.0px`) & Wash Budget:** All numeric columns are right-aligned with monospaced lining digits (`tnum` + `lnum`); live cell updates flash a quiet `600ms` `signalWash` tint (`<= 1` flash per cell per `10s`, **`<= 3` concurrent / `<= 2` new/s** across Fleet, gated by **`>= 0.25%` materiality** or risk-band crossing — never red/green flash) without altering cell width.
4. **Canonical Formatting Parity (`hpm-app-core`):** All platforms consume exact formatted string parts emitted by `hpm-app-core`'s zero-float formatter (matching `SPEC-11` `C9` golden parity across `en-US` and `de-CH` with `U+2019` grouping):
   - Always rendered in **`ink`** (`>= 14:1` AAA); polarity via explicit `+` / true Unicode minus **`−` (`U+2212`)**, NEVER color alone.
   - Isolated left-to-right (`.environment(\.layoutDirection, .leftToRight)` / Unicode LRI-PDI) inside RTL locales.
   - `ValuationOutcome::Unpriced` renders `—` + `unpriced` badge (NEVER `0`); partial totals prefix `≥` + `incomplete` glyph.
   - Zero `K`/`M` compact notation inside Review Desk, Plan Inspector, or External-Signing Handoff views.

### 4.4 HCL Editor Syntax Palette ("The Score" — Monochrome-by-Weight Glacier Ink)

Mirrors `apps/web/src/features/score/HclCodeMirror.tsx` 1:1 so HCL strategies look calm, authoritative, and identical across macOS, iPadOS, Linux/Windows GPUI, and Android read-only diffs:

| HCL Syntax / Editor Element | Canonical Glacier Token | Weight / Style | Contrast Floor | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Editor Surface / Gutter** | `surface` / `canvas` (`lineHair` divider) | — | Opaque always | Zero translucency behind code! |
| **Line Numbers / Active Line No.** | `ink-3` / `ink` on `signal-wash` | `400` / `500` `tnum` | `>= 5.31:1` / `>= 16:1` | Right-aligned tabular gutter |
| **Active Line & Text Selection** | `signal-wash` (`ink` text) | — | `>= 12.71:1` AAA | Caret: **`signal-ink`** (editor & inputs — zero coral caret in Dark!) |
| **HCL Block & Control Keywords** (`workspace`, `module`, `provider`, `strategy`, `recipe`, `intent`, `guard`, `protect`, `return_allocation`, `for_each`, `invariants`, `locals`, `policy`, `position`, `action`, `read`, `use`, `discovery`, `true`/`false`/`null`) | **`hcl-keyword`** *(Light `glacier` `#4a1d3e`; Dark mauve `#eccde2`)* | **`500` (Medium)** | **`>= 12.10:1` AAA** | Primary structural anchor (never coral-on-coral with `ember-ink` error squiggles; `ΔE=0.128` vs `ember-ink`!) |
| **String Literals & Verified Pins** | **`lagoon-ink`** | `400` | `>= 6.20:1` AA+ | Reserve `lagoon-ink` for strings and *verified* module pins |
| **Unverified SHA-256 Pin Literals** (`"sha256:..."` in editor buffer) | **`ink-2`** | `400`, `tnum` | `>= 7.76:1` AAA | Unverified pins never impersonate verified `lagoon-ink`! |
| **Numeric Literals & Basis Points** (`10_000`, `50`, `0.25`) | **`ink`** | `400`, `tnum` | `>= 16.27:1` AAA | Exact Ink Amount Rule continuity |
| **Identifiers, Attribute Keys, Punctuation** | **`ink`** / **`ink-2`** | `400` | `>= 7.76:1` AAA | Zero rainbow syntax clutter |
| **Comments** (`# ...`, `// ...`) | **`ink-3`** | `400` *(upright, ZERO italics)* | `>= 5.31:1` AA+ | Promotes to `ink-2` in High Contrast / `CVD+` |
| **Diagnostic: Error (`E1xxx`–`E9xxx`)** | Wavy underline **`ember-ink`** + **`ember-wash`** span | `1.5pt` wave | `>= 6.23:1` | Inline `miette`-style diagnostic popover |
| **Diagnostic: Warning (`Wxxxx`)** | Dotted underline **`saffron-ink`** + **`saffron-wash`** span | `1.5pt` dot | `>= 6.36:1` | Non-blocking caution |
| **Deep-Linked Step Line (`focusLine` from HazardSlab)** | Full-line **`focus-line-wash`** (`signal-wash`) highlight + leading **`signal-ink`** gutter tick | — | `>= 5.75:1` AA+ | Ice wash replaces legacy `saffron-wash` leak; auto-scrolled centered on jump |

---

## 5. Component & Pattern Library

### 5.1 Custom SF Symbols & Canonical Geometric Glyph Grammar (16 States + Brand Mark)

Every operational status renders through one shared geometric vector manifest — compiled into **custom SF Symbols templates** (`hpm.status.*`) on Apple, **`gpui::PathBuilder` / SVG icons** on Desktop GPUI, and **`ImageVector` assets** on Android. Zero Unicode pictographs or emojis in GUI trees; IBM Carbon's 3-of-4 rule (`shape + color + label`) and single-variant discipline (`GlacierGlyphVariant.outlined` vs `.filled`, never mixed in one view) are enforced uniformly:

| State (`hpm-app-core::GlyphState`) | Custom SF Symbol ID | Exact Geometric Silhouette (`20×20` grid, `1.5pt` stroke) | Semantic Color Token |
| :--- | :--- | :--- | :--- |
| `not-started` | `hpm.status.not-started` | Hollow circle (`r = 6.5`) | `ink-3` |
| `simulated` | `hpm.status.simulated` | Hollow circle (`r = 6.8`) + crisp inner diamond | `ink-2` |
| `queued` | `hpm.status.queued` | Dashed circle (`dash 2.8 / 2.4`) | `ink-2` |
| `live` | `hpm.status.live` | Outer ring (`r = 7`) + solid `signalCore` core (`r = 3.4`) | `signalInk` / `signalCore` |
| `awaiting-approval` | `hpm.status.awaiting-approval` | Circle (`r = 7`) + two vertical pause bars | `signalInk` |
| `succeeded` | `hpm.status.succeeded` | Circle (`r = 7`) + crisp checkmark | `lagoonInk` |
| `final-sealed` | `hpm.status.final-sealed` | Outer seal ring (`r = 8`) + solid core (`r = 4.8`) + `surface` checkmark | `lagoonInk` |
| `caution` | `hpm.status.caution` | Equilateral triangle (`saffronMark` fill, `saffronInk` stroke) + `!` (`ink`) | `saffronInk` / `saffronMark` |
| `failed` | `hpm.status.failed` | Rounded square (`r = 2.5`) + diagonal `×` | `emberInk` |
| `critical` | `hpm.status.critical` | **True regular 8-vertex octagon** (`garnetWash` fill, `garnetInk` `1.6pt` stroke + `!`; **at `<= 14pt`, solid-filled `garnetInk` octagon with knocked-out `!`** for compact legibility!) | **`garnetInk` ONLY** |
| `incomplete` | `hpm.status.incomplete` | Half-filled circle (left semicircle solid) | `ink-3` |
| `skipped` | `hpm.status.skipped` | Circle + 45° slash | `ink-3` |
| `bridge-pending` | `hpm.status.bridge-pending` | Hollow 45° diamond | `ink-2` |
| `bridge-attested` | `hpm.status.bridge-attested` | Hollow 45° diamond + solid inner diamond *(disambiguated from `incomplete` half-circle; variable Ultralight/Regular/Black SF Symbol masters follow Bold Text)* | `signalInk` |
| `bridge-finalized` | `hpm.status.bridge-finalized` | Solid 45° diamond | `lagoonInk` |
| `atomic-bundle` | `hpm.status.atomic-bundle` | Double lock brackets `⟦ ⟧` (`1.4pt` stroke) | `ink-2` |
| **Brand Mark** | `hpm.brand.alpine-peak` | Faceted glacier peak (`glacier`) over 3 compressed firn strata bars (`ink` / `glacier` / `ink-3`) | Zero collision w/ status shapes |

### 5.2 Platform-Native Shell & Pattern Specifications

#### 5.2.1 macOS 26 Tahoe (`apps/apple/` — SwiftUI 6 + AppKit)
- **3-Column `NavigationSplitView`:**
  - *Sidebar (`220–260 pt`, translucent `.glassEffect(.regular)` / `NSVisualEffectView.sidebar`):* Grouped into three collapsible HIG sections — **Execution** (`Review Desk`, `Rail Map`, `Score`), **Portfolio** (`Ledger Wall`, `Strata`, `History`), and **Protection** (`Sentinel Shield`, `Active Sagas`). Active row uses native macOS selection highlight tinted subtly with `glacier` (zero web pill clutter).
  - *Primary Editorial Canvas (opaque `glacierCanvas`):* Open hairline-divided sections; maximum ONE elevated focal surface (`SignRail` or `Inspector`).
  - *Inspector (`.inspector(isPresented:)`, `320–440 pt`, **flattened opaque `glacierSurface` plate** with `1px` `lineHair` section dividers — zero card-inside-glass double framing!):* Displays selected Rail Map lowered ABI calldata, Strata Attribution Bridge, History pinned per-chain block checkpoints, or Sentinel ONNX Tier A/B frame trace. **13" Responsive Width Classes:** `>= 1440pt` sidebar + inline inspector; `1180–1439pt` auto-hide sidebar when inspector opens (`~920pt` canvas at `1280pt`); `< 1180pt` overlay inspector (`Esc` dismisses).
- **Unified Toolbar (`ToolbarItemGroup` — strictly 4 calm items, zero pill spam):** Leading title, non-overflowable **Snapshot Pin** (`#54,218,400 · Base · 12s` + depleting `ink-3` hairline), `Cmd+K` search trigger, and Inspector toggle. `CVD+` / Appearance live in the View menu; chain filters sit directly above the table they filter.
- **Command Palette (`Cmd+K`):** Floating non-activating `NSPanel` (`.glassEffect(.regular, in: .roundedRectangle(cornerRadius: 16))`), fuzzy-searching positions (`protocol:pendle gap>1%`), routes, HCL modules, and safe read-only actions (signing actions appear strictly as navigation jumps to Review Desk — NEVER 1-keystroke blind execution!).
- **Menu Bar Extra (`MenuBarExtra` `.window` style, `340 pt` wide):** Shows `hpm.brand.alpine-peak` monochrome template icon (shifts to `saffron` dot on caution, `garnet` octagon badge on critical Sentinel alert), live Sentinel shield status, active cross-chain Saga `PearlChain` summary, pinned portfolio Net Realizable (`tnum` `ink`), and 1-click **"Open Review Desk"** or **"Hand Off to iPhone"**.

#### 5.2.2 iOS 26 (`apps/apple/` — SwiftUI 6 + UIKit)
- **Liquid Glass Floating `TabView` (`<= 5` top-level sections, `.tabBarMinimizeBehavior(.onScrollDown)`):**
  1. `Review` (Pre-execution safety gate & pending approvals),
  2. `Fleet` (Portfolio Ledger Wall & Strata drill-in),
  3. `Sagas` (Live cross-chain Wave 0 -> Bridge -> Wave 1 progress),
  4. `Sentinel` (ExEx #1 protection shield & threat triage),
  5. `More` (Read-only Score diffs, Historical Analytics, Settings/Preferences).
- **Navigation & Detent Sheets:** Native `NavigationStack` with collapsing Large Titles and unblocked left-edge swipe back. Drill-in inspectors, Provenance Popovers, and External-Wallet Handoff flows open in native detent sheets (`.presentationDetents([.height(220), .medium, .large])`, `.presentationDragIndicator(.visible)`, `.presentationBackground(.regularMaterial)` header over opaque `glacierSurface` body).
- **Swipe Actions & Pull-to-Refresh:** Ledger/Sentinel rows expose `.swipeActions` strictly for safe non-custodial ergonomics (`Pin Checkpoint`, `Inspect Strata`, `Silence Alert 1h`, `Hand Off to Mac` — NEVER swipe-to-sign!). `.refreshable` triggers a bounded Tier-2 pinned-block snapshot refresh with inline freshness update (no spinning modal).
- **Contextual Peek (`.contextMenu`):** Long-pressing any position or pending plan displays an instant `GlacierPeekPreview` showing Firn-vs-Ice gap bar, health factor gauge, and provenance block pin plus quick actions (`Copy EIP-55 Address`, `Open Strata`, `Hand Off`).
- **Mobile Review Export Bar (Single Bottom Layer):** Never stack a floating `56pt` Review Export pill bar above the floating Liquid Glass `TabView`. Hide the tab bar inside active Review/Export flows so the Review Export dock (`minHeight: 56 pt`, `safeAreaInset`) is the **sole** bottom layer keeping certified Solo Net Exit + primary `Export / Hand Off` CTA (`action` / `onAction`) within thumb reach without occluding focused inputs.

#### 5.2.3 iPadOS 26 (`apps/apple/` — Adaptive Stage Manager)
- **Size-Class-Driven Structural Adaptation:** `horizontalSizeClass == .regular` renders macOS-style `NavigationSplitView` + `.inspector`; resizing in **Stage Manager** or **Split View** to `.compact` switches cleanly to the iOS Floating `TabView` + detent sheets with zero state loss (`@SceneStorage` preserves selected route, inspector target, and HCL draft).
- **Hardware Keyboard Shortcuts (Discoverable via Hold `Cmd`):** `Cmd+1..5` top-level destinations, `Cmd+K` Command Palette, `Cmd+I` Inspector toggle, `Cmd+Enter` Compile HCL, `Cmd+Shift+Enter` Local REVM Simulate, `Cmd+Shift+C` Copy unsigned payload (only when certified & gate passed), `Esc` dismiss sheet/popover.
- **Pointer Craft:** Trackpad `.hoverEffect(.highlight)` strictly on toolbar buttons and list rows; never scales or shifts adjacent financial rows.

#### 5.2.4 watchOS 26 (`apps/apple/Watch/` — Pure SwiftUI fed by `WatchSnapshotV1`)
- **Glance-First Wrist Architecture:** True `#000000` background fading seamlessly into the display bezel; cards on `glacierSurface` (`#21151e`, `14pt` radius).
- **Digital Crown Scrollable List & Navigation:** Primary vertical stack (`NavigationStack`) scrolled via Digital Crown with subtle `.sensoryFeedback(.selection)` detent ticks:
  1. *Sentinel Shield Status* (Safe `lagoon` / Caution `saffron` / Urgent Threat `garnet` octagon),
  2. *Active Saga / Bridge Countdown* (`Wave 0 -> Across -> Wave 1`, progress gauge),
  3. *Net Realizable & Minimum Health Factor* (`.monospacedDigit()`, privacy-redactable when wrist lowered via `.privacySensitive()`).
- **Smart Stack Live Relevance Cards & Watch Face Complications (`WidgetKit`):**
  - `accessoryCircular`: Min Health Factor `Gauge(.accessoryCircularCapacity)` or Saga completion arc.
  - `accessoryCorner`: Live Sentinel Shield status + curved exit-gap bps label.
  - `accessoryRectangular`: Two-line Net Realizable (`tnum`) + Firn/Ice spread bar + Sentinel status.
  - `accessoryInline`: `"Shield OK · HF 2.14"` or `"Bridge 2m left"`.
- **Double Tap & Zero-Custody Guardrail:** Double Tap **strictly** advances / opens detail or triggers **1-tap Handoff to iPhone/Mac** (`NSUserActivity`) with a mandatory **`1,000 ms` post-alert lockout guard** — **NEVER** bind Double Tap to `SilencePassiveAlert` (silencing requires an explicit tap + 6s undo). The Watch app **NEVER** holds keys and **NEVER** submits transactions directly (`INV-CLI-06`).

#### 5.2.5 Cross-Platform Desktop (`apps/desktop/` GPUI) & Android (`apps/android/` Compose)
- **GPUI Desktop (Linux & Windows):** Mirrors macOS's 3-pane `NavigationSplitView` + Inspector + `Ctrl+K` Command Palette + System Tray popover using `gpui-component` (`0.12`) virtualized tables (`1,000+` Fleet rows at 120Hz), `gpui` code editor (Zed-grade buffer with §4.4 monochrome-by-weight HCL palette), native OS window chrome (Win11 Mica Alt titlebar / Linux CSD/SSD), and full keyboard navigation (`Ctrl+1..6`, `Ctrl+K`, `Ctrl+Enter`, `Ctrl+Shift+Enter`).
- **Android 16+ (Jetpack Compose + M3 Expressive + Glance):** Adaptive `NavigationSuiteScaffold` (`NavigationBar` compact phone, `NavigationRail` tablet/unfolded foldable, `PermanentNavigationDrawer` expanded), Predictive Back gesture support on every stack/sheet, `ModalBottomSheet` for Inspector & External-Wallet Handoff, `Snackbar` for transient non-monetary feedback (never for money errors!), and **Jetpack Glance** Home Screen widgets (`2×2` Shield & Health Gauge, `4×2` Net Realizable + Active Saga tracker with `PrivacyRedaction` toggle).

### 5.3 120Hz Native Financial Data Visualizations

All six core visualizations render directly on the GPU at **120Hz (`<= 8.33 ms` frame budget)** via Metal (`SwiftUI Canvas` / `ShaderLibrary` MSL), GPUI `canvas()` + `PathBuilder`, or Compose `Canvas` + AGSL `RuntimeShader`, sharing **identical mathematical layout rules** derived from `hpm-app-core` (zero duplicated chart math in Swift/Kotlin!):

| Visualization | Core Visual Grammar & 120Hz GPU Primitive | Strict Honesty & CVD+ Rules |
| :--- | :--- | :--- |
| **1. Firn & Ice Comparator + Shared Log Exit-Gap Ruler (`1bp–100%`)** | Shared percentage coordinate track: **Firn** (`onchain_mark_base`, bar-local pixel-snapped `6×6 pt` stipple shader; degrades to solid/hollow below `14pt`) vs **Ice** (`swap_realizable_base`, solid `lagoonMark` bar). For exit friction, replaces broken-axis Gap Lens inflation with **one shared logarithmic Exit-Gap Ruler** (`1bp \| 10bp \| 1% \| 10% \| 100%`, computed via pure-integer zero-float `hpm_app_core::format::log_exit_gap_position_bps`: `1bp -> 0`, `10bp -> 2_500`, `100bp -> 5_000`, `1_000bp -> 7_500`, `10_000bp -> 10_000`) plotting `●` exit gap + `╎` `risk_mandate` policy cap tick so every row compares on one honest scale. | `Locked` / `NoExecutableRoute` renders `"Exit unavailable"` — NEVER substitutes mark! Survives 100% achromatopsia by stipple-vs-solid density + aligned tick geometry. |
| **2. Health-Factor & LTV Gauges** | Crisp horizontal threshold bar (desktop/mobile) or circular `Gauge` (watchOS / Widgets) showing liquidation boundary (`1.00`), policy floor (`risk_mandate`), and current simulated HF (`tnum` `ink` figure + `lagoon` / `saffron` / `garnet` threshold zone tick). | Zero decorative radial dials or speedometers on desktop/mobile; always pairs numeric HF + liquidation distance (`%`). |
| **3. Liquidity Strata & 3-Segment Return Microbar** | Replaces unreadable 6-texture `120px` bars with a crisp **3-segment fixed-zero return microbar**: left of zero = **costs** (`emberMark` `▓` horizontal hatch); right of zero = **earned** (`lagoonMark` `█` solid) + **incentives** (`lilacMark` `░` hollow/45° stripe). **Omit any sliver `< 2px` (`< 2pt`)** instead of rendering 1px moiré; full `Principal` (`slateMark`) breakdown sits inside the Strata Attribution Inspector. | Owned outermost claims render in `ink` and sum into `∑`; `is_look_through_only` rows render in `ink-3` with dotted depth rails + `"≈ exposure"` — zero double-counting. |
| **4. Proceeds & Attribution Bridges** | Signed floating waterfall on `1px` `lineHair` rows flowing left-to-right from `0` baseline (`Gross -> −repay -> −protocol fees -> −price impact -> −gas [exec / L1 DA / operator / blob] -> Net`). Attribution separates `Net Contributions` in `slateMark` via whitespace. | Every row shows predicted vs simulated tick; residual row emitted whenever components do not reconcile exactly. |
| **5. Route Split & Lonser Rail Map** | Hardware-accelerated DAG (`MTKView`/Metal on Apple, GPUI `canvas()` on Desktop, Compose `Canvas` on Android): whisper-tinted chain swimlanes (`laneTintA`/`B`), `12pt`-radius pill nodes (`220–240pt`), `1px` 90°/45° edges with circular port dots, corner-tick atomic bundle brackets (`⟦ ATOMIC · WEIROLL ⟧`), bridge diamonds (`parallel_pre_async` vs `sequential_source_first`). | 3-tier semantic zoom floor (`>= 11pt` text; `< 0.5x` hides labels rather than shrinking below `11pt`); DAG-hash layout cache guarantees `0px` node movement on live status ticks; synchronized accessible Steps Table (`grid`). |
| **6. Equity Curve, Aligned Exit-Gap Strip & Sparklines** | Top panel: Value (`onchain_mark_base` dashed vs `swap_realizable_base` solid) or TWR Index (`base = 100`). Directly aligned bottom panel: dedicated `bps` Exit-Gap strip (NEVER dual y-axis!). Inline sparklines are permitted **strictly** inside Watch/Widget/Fleet summary rows ONLY when data-anchored with explicit time window (`24h`/`7d`) and real min/max baseline — NEVER decorative squiggles! | **No-Interpolation Gap Rule:** Unpriced/Incomplete checkpoints break both lines cleanly with `incomplete` glyph and `≥` totals; crosshair hover performs zero network fetches (`0 CLS`); explicit click/Enter pins per-chain `{chain_id -> block_hash}`. |

### 5.4 Verdict Surfaces & Zero-Custody Signing Controls

Driven exhaustively by `hpm-app-core`'s 7-priority `derive_verdict(report, now)` state machine (`SPEC-10` §6.1):
1. **Clean Verdict (`"Ready to export."` / `"Ready to sign externally."`):** Full-bleed `glacierField` (`#211120` Light / lifted **`#381e31` Dark** with subtle `1px` `glacier` poppy top/bottom accent rules) band rendering its subtree in Dark color scheme (`.environment(\.colorScheme, .dark)` so semantic inks pass AAA in both schemes!), with `onGlacierField` Display Serif headline (`ViewThatFits` `48/50` → `44/50`), seamless horizon artwork clipped above all data, and single primary pill CTA (**`action` fill / `onAction` text**: `#4a1d3e`/`#fcf8f2` Light, crisp parchment **`#f7f2eb`/`#150c13`** Dark — zero coral CTA collision!; armed glow via `GlowArbitrator` per-scheme Ice ring/halo).
2. **Caution Verdict (`"Review N cautions..."` / `"Exit value incomplete."`):** Opaque `surface` band framed by full 4-sided `1.5pt` `saffronInk`-stroked `saffronMark` border, leading `caution` triangle glyph, inline 1–3 triggering reasons, and **Hold-to-Arm (`720 ms`)** confirmation gate paired with wallet-visible fields (`safeTxHash` / `to` + `nonce` + value) alongside HPM `Plan ID`.
3. **Critical Hazard (`"Do not sign."` — `blocks_approval == true`):** **Replaces the verdict band at top level** (never nested inside a card!) with the 4-sided `2pt` `garnetInk` **Hazard Slab** (`garnetWash` field, top `6pt` 45° `garnetMark` hazard band, true regular octagon `hpm.status.critical`, decoded call + counterfactual `"If signed, you lose:"`, disabled export button with explicit lock description, and single `"Open step in Score"` action).
4. **Certificate TTL Meter:** Recessed `well` track (`6pt` height, `1px` `lineHair` stroke); fills with `glacier` (Light) / `signalInk` (Dark) at rest, `saffronMark` (with `1.5pt` `saffronInk` stroke in Light) strictly at `<= 20s`, `garnetMark` on expiry (`ink` in `CVD+`). Omitted when no certificate applies.

---

## 6. Motion & Haptic Choreography

### 6.1 Physics Spring Vocabulary (120Hz ProMotion & Cross-Platform Parity)

All routine spatial transitions use physics-based springs (never linear or raw web `ease`), ensuring interruptibility at 120Hz. Opacity/color effects NEVER use underdamped springs (preventing alpha overshoot flicker):

| Token Name | SwiftUI (`Spring`) | Physics Parameters `(mass, stiffness, damping)` / `(response, dampingFraction)` | GPUI Analytic Spring (`apps/desktop/`) | Android M3 Expressive (`MotionScheme`) | Semantic Usage |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`motion.snappy`** | `Spring(duration: 0.24, bounce: 0.05)` *(equiv. `.snappy(duration: 0.24, extraBounce: -0.10)`)* | `response = 0.24s`, `ζ = 0.95` · `(m=1.0, k=685.4, c=49.7)` | `SpringSpec::snappy()` (`k=685.4, c=49.7`) | Explicit `spring(0.95f, 685.4f)` | Button press feedback, tab/toggle selection, chip expansion, `>= 1,000ms` `.numericText()` tick |
| **`motion.smooth`** | `Spring(duration: 0.36, bounce: 0.0)` *(equiv. `.smooth(duration: 0.36, extraBounce: 0.0)`)* | `response = 0.36s`, `ζ = 1.00` (critically damped) · `(m=1.0, k=304.6, c=34.9)` | `SpringSpec::smooth()` (`k=304.6, c=34.9`) | Explicit `spring(1.00f, 304.6f)` / tween for alpha | Sidebar/Inspector reveal, Detent Sheet presentation, Still Water settle, Rail Map path dim |
| **`motion.bouncy`** | `Spring(duration: 0.42, bounce: 0.22)` *(equiv. `.bouncy(duration: 0.42, extraBounce: -0.08)`)* | `response = 0.42s`, `ζ = 0.78` · `(m=1.0, k=223.8, c=23.3)` | `SpringSpec::bouncy()` (`k=223.8, c=23.3`) | Explicit `spring(0.78f, 223.8f)` | **Strictly rationed** to freshly settled Saga badge arrival — NEVER on monetary tables, Hazard Slabs, or OS-owned Dynamic Island morphs! |
| **`motion.seal`** | Custom cubic-bezier `(0.22, 1.0, 0.36, 1.0)` `480ms` | Draw `480ms` -> Hold `1400ms` -> Settle fade `640ms` `(0.55, 0, 1, 0.45)` | `SealCurve::draw_480ms()` | `CubicBezierEasing(0.22f, 1f, 0.36f, 1f)` `480ms` | **The One Authored Moment ("The Seal"):** Clockwise certificate ring draw upon fresh REVM `SimulationCertificate` issuance (persists on Sealed receipt) |
| **`motion.reduced`** | `.easeOut(duration: 0.12)` (opacity only) | `120ms` opacity crossfade, `0pt` translation | `LinearFade(120ms)` | `tween(120)` opacity only | Universal fallback when `accessibilityReduceMotion` / `prefers-reduced-motion` / `ANIMATOR_DURATION_SCALE == 0` |

### 6.2 Continuity Transitions, Shimmer Anti-Flash & Stream Budgets

- **Review Verdict -> Export Receipt Sheet:** Use **real native transition APIs** — `.navigationTransition(.zoom(sourceID: "review.cert", in: ns))` for full-height receipt presentation on iOS (never impossible cross-`.sheet` `matchedGeometryEffect`!) and header persistence across macOS/Desktop split views.
- **Fleet Row -> Strata Inspector:** Persistent inspector header on macOS/iPadOS/GPUI; `sharedBounds` on Android Compose.
- **Dynamic Island Compact <-> Expanded:** OS-owned capsule morph (do **not** assign a custom `motion.bouncy` spring to ActivityKit's system transition!); preserve exact `hpm.status.*` glyph identity from Compact Leading into Expanded Header.
- **Shimmer Anti-Flash Gate (`250 ms` delay):** Local REVM simulations often finish in `< 150 ms`. Never render a skeleton shimmer until loading exceeds **`250 ms`**, then fade shimmer in over **`180 ms`**, and hard-cut instantaneously when verified data arrives (zero shimmer exit lag).
- **Numeric Roll Gate (`>= 1,000 ms`) & Wash Budget:** Never roll `.numericText()` on sub-second streams (`< 1,000 ms` hard-cuts cleanly). Cap live Fleet `signalWash` cell highlights to **`<= 3` concurrent / `<= 2` new/s**, only when delta is **`>= 0.25%`** or crosses a risk band.
- **Reduce Motion Rule:** Under Reduce Motion, every zoom transition, spring slide, and `.numericText()` roll collapses cleanly to a `<= 120ms` opacity crossfade (or instant state swap), The Seal / The Latch renders instantaneously in its settled ring state, pulsing live rings render as crisp static double rings, and the Snapshot Pin freshness hairline steps discretely every `5s`.

### 6.3 Signature Interaction Blueprints ("The Latch", "Hold to Arm", "Still Water")

1. **The Latch (Seal → TTL Continuity):** When local REVM issues a fresh `SimulationCertificate`, the **`340 ms` clockwise Seal ring** closes into the **counterclockwise TTL countdown track** (`120 ms` latch stroke pulse synchronized to `haptic.approval_sealed` — legacy `480 ms` full Seal timing remains supported for persistent Sealed receipts). Re-simulating closes *only the open gap*: `duration_ms = 120 + round(220 * gap_fraction)`.
2. **Hold to Arm (`720 ms` Deliberate Gate):** For elevated caution / export handoff confirmations, pressing and holding the primary `action` CTA illuminates the **6 wallet-visible fingerprint characters sequentially (`120 ms` each)** paired with a subtle rising continuous haptic (`intensity: 0.15 → 0.50`). Early release springs back silently with zero error state. Under VoiceOver / TalkBack / Switch Control / Reduce Motion, exposes a standard single-activation accessible button with full consequence announcement.
3. **Still Water (Stable Fleet Inspection):** On pointer-down or touch-down inside the Fleet table, row reorders and `signalWash` flashes **freeze immediately** while displaying a quiet `"N moves pending"` pill; numeric values continue hard-cutting in place so figures never lie. After release, rows settle **`800 ms` later** in a single `motion.smooth` move. After **`20 s` (`20,000 ms`)** of user idle, ambient live-wire animations fade quietly to rest.

### 6.4 Haptic Choreography & Throttling (`sensoryFeedback`, `CoreHaptics`, `WKInterfaceDevice`, Android `VibrationEffect`)

Every haptic event is semantic, calm, and respects OS Haptics/Silent settings — never buzzing on routine scrolls or passive background polling. **`haptic.tick` throttling is mandatory:** fire at most once per **`45 ms`**, minimum **`6 pt`** pointer/drag travel between detents, and **suppressed completely above `800 pt/s`** fast flick velocity (preventing continuous buzzing while scrubbing History charts or Fleet lists).

| Haptic Token | Trigger Event | iOS / iPadOS (`sensoryFeedback` / `CoreHaptics`) | watchOS (`WKInterfaceDevice`) | macOS (`NSHapticFeedbackManager`) | Android (`VibrationEffect`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`haptic.tick`** | Digital Crown scrub, chart crosshair checkpoint snap, segmented filter change | `.sensoryFeedback(.selection, trigger:)` (`CoreHaptics` transient `intensity: 0.35, sharpness: 0.85`) | `.click` (Crown detent) | `.alignment` (Force Touch trackpad) | `HapticFeedbackType.TextHandleMove` / `PRIMITIVE_TICK` (`scale: 0.4`) |
| **`haptic.confirm`** | Tier-2 6-hex `approval_digest` verified, unsigned payload copied, pin locked | `.sensoryFeedback(.impact(weight: .medium, intensity: 0.7), trigger:)` | `.directionUp` | `.generic` | `HapticFeedbackType.Confirm` / `PRIMITIVE_CLICK` (`scale: 0.7`) |
| **`haptic.approval_sealed`** | Local REVM issues verified `SimulationCertificate` (**synchronized with "The Seal" 480ms ring**) | Custom **`CHHapticPattern`**: crisp transient (`t=0ms, I=0.55, S=0.6`) + resonant crisp seal snap (`t=420ms, I=0.85, S=0.9`) | `.success` | `.levelChange` | `Composition`: `PRIMITIVE_LOW_TICK (0ms)` -> `PRIMITIVE_CLICK (420ms, scale: 0.9)` |
| **`haptic.sentinel_warning`** | Caution verdict surfaced, TTL crosses `T−20s`, Sentinel Tier-A elevated risk alert | `.sensoryFeedback(.warning, trigger:)` (`CoreHaptics`: double soft tap `t=0ms, 140ms`, `I=0.65, S=0.5`) | `.notification` | `.generic` (single detent) | `PRIMITIVE_THUD (0ms)` + `PRIMITIVE_TICK (140ms)` |
| **`haptic.urgent_threat`** | **Critical Hazard Slab (`blocks_approval == true`)** or Sentinel active exploit threat (`SPEC-14`) | Custom **`CHHapticPattern`**: urgent triple crisp burst (`t=0, 110, 220ms`, `I=1.0, S=0.95`) — distinct unmistakable emergency texture | `.failure` (followed by `.retry` if unacknowledged on wrist) | `.generic` (double detent) | `EFFECT_DOUBLE_CLICK` + heavy `PRIMITIVE_THUD` (`scale: 1.0`) |
| **`haptic.settlement_complete`** | Cross-chain Saga Wave 1 / final onchain inclusion confirmed (`final-sealed`) | `.sensoryFeedback(.success, trigger:)` (`CoreHaptics`: warm rising swell `t=0..180ms` -> crisp finalize tap `t=200ms, I=0.8, S=0.75`) | `.success` | `.levelChange` | `PRIMITIVE_QUICK_RISE` -> `PRIMITIVE_CLICK` (`scale: 0.85`) |

---

## 7. Visual-Regression Test Hooks & `hpm-native-harness` Contract

Aligned 100% with `tools/native-harness` (`hpm-native-harness`, `SPEC-18`) and `hpm-app-core::test_hooks::TestHarnessConfig` (`ADR-031`), every native component and ambient surface MUST implement the following deterministic testing contracts so headless CI catches visual, contrast, layout-shift, motion, and accessibility regressions automatically across all 7 platforms.

### 7.1 Deterministic Runtime Environment (`TestHarnessConfig`)

When launched by `hpm-native-harness run` (never active in signed production release builds without an explicit launch flag in test schemes), every native shell binds `hpm-app-core::test_hooks::TestHarnessConfig` from environment variables / launch arguments:

| Env / Launch Arg | Valid Values | Deterministic Behavior Across All 7 Targets |
| :--- | :--- | :--- |
| `HPM_TEST_FROZEN_CLOCK_MS` | Unix epoch ms (e.g. `1795789800000` = `2026-11-28T14:30:00Z`) | Freezes `hpm-app-core` clock, certificate TTL countdown, Snapshot Pin relative ages, and History "now" markers. Paired with `xcrun simctl status_bar override --time 09:41` (iOS/watchOS) and `adb` Demo Mode (Android). |
| `HPM_TEST_DISABLE_MOTION` | `0` / `1` | When `1`, collapses all springs to instantaneous completion, disables `.numericText()` roll, hides text carets, and locks The Seal at its terminal frame (`phase = 1.0`). |
| `HPM_TEST_MOTION_PHASE` | Float `0.0`..`1.0` (optional) | When set alongside a motion scenario, steps the active transition (e.g. `motion.seal`, `matchedGeometryEffect`, Dynamic Island expand) deterministically to the exact normalized phase for multi-frame sequence assertions in `hpm-native-harness`. |
| `HPM_TEST_THEME` | `light` / `dark` | Forces exact appearance before first frame (zero launch flash). |
| `HPM_TEST_CONTRAST` | `standard` / `more` | Forces Increase Contrast mode & Layer A opaque chrome collapse. |
| `HPM_TEST_CVD` | `off` / `plus` | Forces `CVD+` palette remap, mandatory chart patterns, and `20pt` status glyphs. |
| `HPM_TEST_LOCALE` | `en-US` / `de-CH` / `pseudo` | Selects exact formatting & `+40%` pseudo-locale overflow check. |
| `HPM_TEST_DYNAMIC_TYPE` | `default` / `xSmall` / `AX3` / `AX5` | Sets SwiftUI `dynamicTypeSize`, GPUI zoom scale, or Android `font_scale` (`1.0` / `1.3` / `2.0`). |
| `HPM_TEST_FIXTURE_MODE` | `0` / `1` | When `1`, routes `AppEffect::ApiRequest` strictly to deterministic golden fixtures with `SignGateState::LockedDemoMode` permanently locked (matching `ADR-031` §5). |

### 7.2 Canonical Accessibility Identifier Taxonomy (`hpm.<surface>.<element>`)

Every native platform exposes identical stable identifiers (`accessibilityIdentifier` on Apple, AccessKit `NodeId`/test-tag on GPUI, `Modifier.testTag` on Android Compose) so one cross-platform `hpm-native-harness` suite (e.g., `glacier-core.toml`) drives and diffs every OS identically:

| Surface | Canonical Identifier | Required Role / Semantic Contract | Hit-Target Floor (iOS / Android / Desktop) |
| :--- | :--- | :--- | :--- |
| **Shell** | `hpm.shell.nav-sidebar`, `hpm.shell.tab-bar`, `hpm.shell.snapshot-pin`, `hpm.shell.command-palette`, `hpm.shell.menubar-popover` | Navigation landmark / tablist / status / dialog | `44pt` / `48dp` / `28pt` (`24px` floor) |
| **Review Desk** | `hpm.review.verdict-band`, `hpm.review.hazard-slab`, `hpm.review.sign-rail`, `hpm.review.ttl-meter`, `hpm.review.digest-input`, `hpm.review.export-cta`, `hpm.review.firn-ice-comparator`, `hpm.review.gap-lens`, `hpm.review.proceeds-bridge` | Region / Alert (`hazard-slab` `role="alert"`) / Button (carries consequence hint) / Progress (`ttl-meter`) | Primary CTA `>= 44pt` / `48dp` / `36px` |
| **Rail Map** | `hpm.railmap.canvas`, `hpm.railmap.node.<step_id>`, `hpm.railmap.bundle.<bundle_id>`, `hpm.railmap.steps-grid`, `hpm.railmap.inspector` | Interactive buttons (roving focus) + synchronized `grid` | Node/control `>= 44pt` / `48dp` / `28px` |
| **Strata** | `hpm.strata.treegrid`, `hpm.strata.row.<pos_id>`, `hpm.strata.owned-total`, `hpm.strata.lookthrough-badge`, `hpm.strata.attribution-bridge` | `treegrid` / row / amount (`ink` AAA) | Row height `>= 44pt` / `48dp` / `36px` (`Dense 28px`) |
| **Fleet** | `hpm.fleet.kpi-strip`, `hpm.fleet.needs-you-queue`, `hpm.fleet.table`, `hpm.fleet.gap-map` | Virtualized table / interactive queue items | Row height `>= 44pt` / `48dp` / `36px` |
| **History** | `hpm.history.address-bar`, `hpm.history.fraction-progress`, `hpm.history.equity-chart`, `hpm.history.exit-gap-strip`, `hpm.history.reconcile-tab` | Input / Progress / Chart (`aria-label` summary + pinned readout) | Controls `>= 44pt` / `48dp` / `32px` |
| **Score (HCL)** | `hpm.score.editor`, `hpm.score.diagnostics-list`, `hpm.score.module-catalog`, `hpm.score.compile-btn`, `hpm.score.simulate-btn` | TextEditor (`region` + `textbox`) / List / Buttons | Buttons `>= 44pt` / `48dp` / `36px` |
| **Sentinel Shield** | `hpm.sentinel.shield-card`, `hpm.sentinel.threat-alert`, `hpm.sentinel.onnx-trace`, `hpm.sentinel.pause-policy-btn` | Status / Alert / Button (non-custodial policy pause) | `>= 44pt` / `48dp` / `36px` |
| **Sagas & Signing** | `hpm.saga.pearl-chain`, `hpm.saga.bridge-checkpoint`, `hpm.signing.handoff-sheet`, `hpm.signing.digest-fingerprint`, `hpm.signing.qr-code` | Timeline (`aria-current="step"`) / Sheet / Static text | `>= 44pt` / `48dp` / `36px` |
| **Ambient Surfaces** | `hpm.island.compact-leading`, `hpm.island.compact-trailing`, `hpm.island.expanded`, `hpm.widget.shield`, `hpm.widget.fleet-nav`, `hpm.watch.shield-glance`, `hpm.watch.complication` | Static glanceable / AppIntent control (zero custody) | Watch targets `>= 44pt` full-width |

### 7.3 Perceptual Diff Thresholds, Ignore Masks & CVD Verification Matrix

Aligned verbatim with `hpm-native-harness` (`tools/native-harness` CLI defaults):

1. **Perceptual Visual Thresholds:**
   - `--max-diff-ratio 0.001` (`<= 0.1%` differing pixels after anti-aliasing neighbor tolerance)
   - `--min-ssim 0.995` (structural similarity floor)
   - `--yiq-threshold 0.08` (perceptual color delta gate — catches subtle palette drift like Cobalt/Plum or Lagoon/Ember swaps immediately!)
   - `--max-layout-shift-px 2.0` globally (`<= 1.0px` `stableBounds` on live `<Amount>` and TTL ticks!)
2. **Ignore-Rect Discipline (`--ignore-rect X,Y,W,H`):**
   - Strictly forbidden on financial amounts, verdict headlines, Hazard Slabs, Firn & Ice comparators, and signing controls!
   - Permitted **ONLY** for non-deterministic OS host regions that cannot be frozen by the driver (e.g., macOS live desktop wallpaper bleed behind an unbacked sidebar edge when `HPM_TEST_THEME` cannot set solid wallpaper; in CI, Linux/macOS/Windows/iOS/Android runners set deterministic solid backdrops + frozen status bars so ignore masks default to **empty**!).
3. **Required Snapshot & CVD Matrix per Primary Screen (`hpm-native-harness run`):**
   - **Baseline PR Gate (5 deterministic captures per screen):**
     1. `Light` · `contrast=standard` · `cvd=off` · `en-US` · `default` type
     2. `Dark` · `contrast=standard` · `cvd=off` · `en-US` · `default` type
     3. `Light` · `contrast=standard` · **`cvd=plus` (`CVD+`)** · `en-US` · `default` type *(verifies `cvd-gain-mark`/`cvd-loss-mark`, mandatory patterns, `20pt` glyphs, `ink` TTL fill)*
     4. `Dark` · **`contrast=more` (Increase Contrast / Opaque Chrome)** · `cvd=off` · `en-US` · `default` type *(verifies Liquid Glass/Mica/blur collapse to opaque `surface` + `1.5pt` `lineControl`)*
     5. `Light` · `contrast=standard` · `cvd=off` · **`de-CH`** (or **`AX3` Dynamic Type** on iOS/Android `font_scale=1.3`) *(verifies `U+2019` grouping, Swiss terminology, and zero text clipping under scaling)*
   - **Nightly Extended Matrix:** `AX5` Dynamic Type / `font_scale=2.0`, `+40%` `pseudo` locale, `HPM_TEST_DISABLE_MOTION=0` multi-frame motion-pacing assertions (`8.33ms` 120Hz budget on Apple/GPUI hardware, `16.67ms` on headless Lavapipe), and automated Machado-2009 post-processing (`protan`, `deutan`, `tritan`, `achromatopsia`) verifying zero semantic collapse across all 16 `<StatusGlyph>` states and Firn-vs-Ice bars.
