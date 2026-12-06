# Glacier Ledger — Native Android App (`apps/android/`)

Native Android client for **HCL Position Manager (`hpm`)**, built strictly with **Jetpack Compose**, **Material 3 Expressive**, **Jetpack Glance**, **AGSL `RuntimeShader`**, and **UniFFI** bindings to the shared sans-IO Rust core (`crates/hpm-app-core`).

> Architecture references: `docs/adr/031-native-app-stack-and-architecture.md` (ADR-031), `docs/specs/16-native-apple-glacier-design-system.md` (SPEC-16), `docs/specs/17-native-apps-architecture-and-user-journeys.md` (SPEC-17), and `docs/specs/18-native-test-harness-and-visual-ci.md` (SPEC-18).

## Security & Engineering Invariants

- **Zero Browser Shells / Zero JS Runtimes (`INV-NAT-01`):** Pure native Compose + Canvas + AGSL. Zero embedded browser components, zero React Native, zero Capacitor/Cordova/Electron.
- **Zero Private-Key Custody (`INV-CLI-06` / `INV-NAT-02`):** Never generates, imports, stores, or transmits EVM private keys, mnemonics, or keystores. Signing executes strictly in external wallets (Safe Mobile, Rabby, MetaMask, Rainbow, Coinbase Wallet, Ledger Live, WalletConnect v2, ERC-4527 Keystone air-gap QR, or Android Credential Manager P-256 Safe co-signer).
- **Single Authoritative Fail-Closed Signing Gate (`NAT-002`):** All Export, Copy, and External Wallet Handoff actions consume one `SignGateState` predicate emitted by `hpm-app-core`.
- **Zero Double-Broadcast (`NAT-004`):** Writes a durable `SigningIntentJournal` record before switching apps, persists the active `intentId` in `SavedStateHandle`, and reconciles on-chain nonces / Safe logs via user-configured `erpc` on `ON_RESUME` before permitting any retry.
- **RPC-Only Data Plane (`ADR-001`):** Zero third-party indexers, price feeds, font CDNs, or crash/analytics SDKs.
- **Zero-PII Push (`NAT-008`):** `ZeroPiiPushReceiver` rejects cleartext 40-hex EVM addresses and currency amounts in remote push envelopes and decrypts E2EE payloads strictly on-device with Android Keystore AEAD.
- **Zero Hardcoded Held-Out Addresses (`ADR-010`):** Fixtures and tests use synthetic placeholder addresses only.

## Module Layout

| Module | Role |
| :--- | :--- |
| `:core:glacier-design` | Generated 66-token ARGB palette (`GlacierTokens.generated.kt`), adaptive `GlacierTheme` + `LocalGlacierColors` (Light / Dark / High Contrast / `CVD+` opaque-chrome collapse), `GlacierTypography` (`tnum, lnum`, Unicode minus `U+2212`, `de-CH` `U+2019`), `GlacierMotion` (`SPEC-16` springs & `VibrationEffect` haptics), `GlacierShaders` (API 33+ AGSL Firn stipple + Canvas fallback), `GlacierIcons` (16 geometric `hpm.status.*` vectors + `hpm.brand.alpine-peak`), and core Glacier components. |
| `:core:bridge` | `@Serializable` 10-slice `ViewModelSnapshot` models, `SliceRevisions`, 6-state `SignGateState`, `TestHarnessConfig` (9 `HPM_TEST_*` flags via Intent extras / system properties), `HpmCoreClient` interface (`UniFfiHpmCoreClient` + deterministic `FixtureHpmCoreClient`), and `HpmCoreRepository` (`StateFlow` + `SharedFlow<AppEffect>`). |
| `:widgets` | Jetpack Glance Home Screen widgets (`GlacierNavWidget` `4x2` with `••••` privacy toggle, `GlacierHealthWidget` `2x2`, `GlacierSentinelWidget` `2x2`/`4x2`), DataStore snapshot cache with 60s Glance debounce gate, and `WorkManager` periodic refresh. Loads zero Rust FFI inside widget sessions. |
| `:app` | Adaptive `NavigationBar` / `NavigationRail` / `PermanentNavigationDrawer` shell with `testTagsAsResourceId = true`, Predictive Back, all 6 Glacier Ledger screens (`Review`, `RailMap`, `Strata`, `Fleet`, `History`, `Score` read-only HCL viewer), `SentinelShieldScreen`, `SagaTrackerScreen`, Tier-3 `SigningHandoffSheet`, Android 16 `Notification.ProgressStyle` `LiveProgressNotifier`, `HPM-LINK/1` LAN NSD continuity (`HpmLinkSheet`), and `ZeroPiiPushReceiver`. |

## Prerequisites

- JDK 17+
- Android SDK Platform 36 (`compileSdk = 36`, `targetSdk = 36`, `minSdk = 28`) & Build Tools 35/36
- Gradle 8.13 (run `gradle wrapper` once to materialize `gradlew` and `gradle/wrapper/gradle-wrapper.jar` if not present)
- Optional (for live Rust FFI linkage): Rust stable toolchain + `cargo-ndk` + Android NDK r27+

## Regenerate Canonical 66-Token Palette

```bash
python3 scripts/native-tokens/generate-native-tokens.py \
  --out-android apps/android/core/glacier-design/src/main/kotlin/dev/hpm/glacier/tokens
```

Verify zero drift against `apps/web/src/styles/tokens.css`:

```bash
python3 scripts/native-tokens/generate-native-tokens.py --check
```

## Optional Self-Hosted Font Bundling (Zero CDN)

By default, `:core:glacier-design` falls back cleanly to system Serif / Sans / Monospace with `fontFeatureSettings = "tnum, lnum"`. To bundle exact editorial faces offline, copy `instrument_serif_regular.ttf`, `geist_sans_regular.ttf`, `geist_sans_medium.ttf`, and `geist_mono_regular.ttf` into `core/glacier-design/src/main/res/font/` and pass them to `GlacierTheme(fontFamilies = ...)`.

## Build the Native Rust UniFFI AAR (`hpm-app-ffi.aar`)

From the repository root:

```bash
bash integrations/hpm-app-ffi/scripts/build-android-aar.sh
cp integrations/hpm-app-ffi/target/android/hpm-app-ffi.aar apps/android/core/bridge/libs/
```

Then build with `-Phpm.enableUniFfiNative=true` (or set `hpm.enableUniFfiNative=true` in `apps/android/gradle.properties`). Without the native AAR staged, the app compiles and runs against `FixtureHpmCoreClient` for deterministic offline UI previews and harness snapshots.

## Build & Test Commands

```bash
cd apps/android

# Initialize Gradle wrapper (first time on a fresh checkout)
gradle wrapper --gradle-version 8.13

# Policy gate (zero embedded browser views, zero JS runtime, zero custody SDKs)
./gradlew verifyZeroCustodyAndNativeOnly

# Debug APK assembly
./gradlew assembleDebug

# Debug APK linked against real UniFFI AAR
./gradlew assembleDebug -Phpm.enableUniFfiNative=true

# JVM unit tests (SignGateState, zero-PII push guard, NAT-004 signing reconciliation, formatting)
./gradlew testDebugUnitTest

# Instrumented Compose UI + UIAutomator tests (requires running AVD / device)
./gradlew connectedDebugAndroidTest
```

## Deterministic Visual & A11y Harness (`SPEC-18`)

Configure the emulator in deterministic Demo Mode (`09:41`, 100% battery, zero animation scale):

```bash
bash scripts/native-ci/setup-android-emulator.sh --api-level 35 --theme light --font-scale 1.0
```

Launch with any of the 9 canonical `HPM_TEST_*` overrides via `adb shell am start`:

```bash
adb shell am start -n dev.hpm.glacier.debug/dev.hpm.glacier.MainActivity \
  --es HPM_TEST_FIXTURE_MODE 1 \
  --es HPM_TEST_FROZEN_CLOCK_MS 1795876200000 \
  --es HPM_TEST_DISABLE_MOTION 1 \
  --es HPM_TEST_THEME dark \
  --es HPM_TEST_CONTRAST more \
  --es HPM_TEST_CVD plus \
  --es HPM_TEST_LOCALE de-CH \
  --es HPM_TEST_DYNAMIC_TYPE AX3
```

Every interactive control enforces a `>= 48.dp` minimum touch target and emits its canonical `hpm.<surface>.<element>` resource ID via `Modifier.semantics { testTagsAsResourceId = true; testTag = ... }` for `uiautomator` and `AndroidEmulatorDriver`.
