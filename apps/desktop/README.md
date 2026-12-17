# `apps/desktop` — Glacier Ledger Native Desktop App (`hpm-desktop`)

Standalone excluded Rust `[workspace]` delivering the native **Linux (Wayland/X11)** and **Windows (10/11)** Glacier Ledger desktop workbench per [ADR-031](../../docs/adr/031-native-app-stack-and-architecture.md), [SPEC-16](../../docs/specs/16-native-apple-glacier-design-system.md), [SPEC-17](../../docs/specs/17-native-apps-architecture-and-user-journeys.md), and [SPEC-18](../../docs/specs/18-native-test-harness-and-visual-ci.md).

**Zero Electron · Zero React Native · Zero Tauri · Zero WebViews · Zero Key Custody (`INV-CLI-06`).**

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| `crates/hpm-desktop-theme` | Generated `glacier_theme.rs` (all 66 verified OKLCH tokens across Light / Dark / High-Contrast / `CVD+`), two-layer material opacity collapse (Linux compositor blur / Win11 Mica Alt), offline bundled Geist Sans/Mono fonts (`tnum`/`lnum`), `SPEC-16` analytic springs (`snappy`, `smooth`, `bouncy`, `seal`), and `GlowArbitrator`. |
| `crates/hpm-desktop-ui` | Thin Glacier Ledger component facade isolating all GUI framework types behind `VerdictBand`, `HazardSlab`, `TtlMeter`, `SignGateButton`, `FirnIceBar`, `RailMapCanvas`, `StatusBadge`, `StatusGlyph` (16 geometric vectors + `hpm.brand.alpine-peak`), `CommandPalette`, `HpmLinkHandoffSheet` (SAS + scannable QR), `TrayStatusModel`, HCL monochrome-by-weight syntax tokenizer, and canonical `AccessKit` + `hpm-native-harness` `A11yTree` builder (`hpm.<surface>.<element>`). |
| `crates/hpm-desktop-app` | `hpm-desktop` native binary linking `crates/hpm-app-core` directly in-process (zero FFI): 3-column shell (Sidebar + Main Canvas + Collapsible Inspector + Unified Header Bar + `Ctrl/Cmd+K` Command Palette + System Tray popover), all 6 Glacier Ledger routes (`Review`, `Rail Map`, `Strata`, `Fleet` virtualized table, `History`, `Strategy Score` live HCL editor `<5ms` diagnostics), **Sentinel Shield**, **Cross-Chain Sagas**, **`HPM-LINK/1`** Desktop→Mobile Signing Handoff, all 9 `HPM_TEST_*` deterministic hooks, and `--headless-snapshot <OUT_DIR>` real software PNG + accessibility JSON capture. |

## Stack Selection & System-Library Note (`ADR-031 §9`)

- **Host probe result:** `gpui-ce 0.3.0` + `gpui_ce_platform 0.3.0` (`gpui_ce_linux 0.3.0`) requires OS C-development packages (`libfontconfig1-dev` for `yeslogic-fontconfig-sys 6.0.2` and `libxkbcommon-dev` / `libxkbcommon-x11-dev` for `xkbcommon 0.8.0` `#[link(name = "xkbcommon")]`) which are not installed on headless Linux environments without root `apt` installation (and `RUST_FONTCONFIG_DLOPEN=1` breaks `fontique 0.11.1` with `E0432`).
- **Active backend:** `iced 0.14.0` — the **ADR-031 §9 designated fallback** — compiled with native GPU `wgpu` (Vulkan / DX12 / DX11), CPU `tiny-skia` software renderer (deterministic headless snapshots with zero GPU flakiness), vector `canvas`, `qr_code`, `cosmic-text`, and Wayland/X11 loaded via pure-Rust `dlopen` (`ldd` depends strictly on `libc`, `libm`, `libgcc_s`), paired with `accesskit 0.25` for canonical `TreeUpdate` / `AT-SPI2` / `UIA` semantics.
- Because all framework primitives sit strictly behind the `hpm-desktop-ui` facade (`ADR-031 §1`), switching to `gpui-ce` when `libfontconfig1-dev` and `libxkbcommon-dev` are provisioned requires zero changes to `crates/hpm-app-core` or `hpm-desktop-theme`.

## Commands

```bash
# Regenerate exact 66-token glacier_theme.rs from design-tokens/tokens.native.json
python3 scripts/native-tokens/generate-native-tokens.py \
  --out-desktop apps/desktop/crates/hpm-desktop-theme/src

# Format, lint, and test (standalone workspace)
cargo fmt --manifest-path apps/desktop/Cargo.toml --check
cargo clippy --manifest-path apps/desktop/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/desktop/Cargo.toml

# Launch interactive native desktop window (fixture demo mode)
HPM_TEST_FIXTURE_MODE=1 cargo run --manifest-path apps/desktop/Cargo.toml --bin hpm-desktop

# Deterministic headless PNG + AccessKit / hpm-native-harness A11y JSON snapshots
HPM_TEST_FIXTURE_MODE=1 cargo run --manifest-path apps/desktop/Cargo.toml --bin hpm-desktop -- \
  --headless-snapshot /tmp/hpm-desktop-smoke

# Capture all 8 routes in Light / Dark / CVD+ / High-Contrast matrix
HPM_TEST_FIXTURE_MODE=1 cargo run --manifest-path apps/desktop/Cargo.toml --bin hpm-desktop -- \
  --headless-snapshot /tmp/hpm-desktop-matrix --all-routes

# Verify INV-CLI-06 zero custody & zero WebView/Tauri/banned crates
cargo tree --manifest-path apps/desktop/Cargo.toml --all-features --target all -e all --locked \
  --prefix none --format '{p}' | awk '{print $1}' | sort -u \
  | grep -E '^(hpm-exec$|alloy-signer-|alloy-network$|alloy-provider$|alloy$|eth-keystore|secp256k1|k256$|coins-bip|yubihsm|ethers|op-revm|rhai|anvil|tauri|wry|tao|webkit2gtk)'
```

## Security & Design Invariants

- **`#![forbid(unsafe_code)]`** in all three crates (`hpm-desktop-theme`, `hpm-desktop-ui`, `hpm-desktop-app`).
- **Zero `std::sync::{Mutex, RwLock}`** — synchronization uses `parking_lot`.
- **Zero monetary floats** — all balances, bps, and TTL math stay in `crates/hpm-app-core`; presentation `f32`/`f64` values exist strictly for layout, geometry, color, and spring curves.
- **Zero custody (`INV-CLI-06`)** — no private-key, seed, or keystore inputs; signing stops strictly at unsigned payload verification and `HPM-LINK/1` / external-wallet handoff governed by the single authoritative `SignGateState` predicate.
- **Garnet Authority (`SPEC-16 §2.2`)** — Garnet tokens render strictly for `HazardSlab` (`blocks_approval == true`) and expired certificates (`0s`); Saffron TTL warning activates strictly at `<= 20s`.
- **Zero held-out benchmark addresses (`ADR-010`)** and **RPC-only / zero CDN (`ADR-001`)**.

## Bundled Fonts

`crates/hpm-desktop-theme/src/fonts/` embeds offline subsets of **Geist Sans** (`400`, `500`) and **Geist Mono** (`400`) licensed under the **SIL Open Font License, Version 1.1** (see `crates/hpm-desktop-theme/src/fonts/OFL-GEIST.txt`).
