# Glacier Ledger — Native Apple Application Suite (`apps/apple/`)

Native **SwiftUI 6 + AppKit / UIKit + Metal** multi-platform suite for **macOS**, **iOS**, **iPadOS**, **watchOS**, **WidgetKit**, **ActivityKit Dynamic Island**, and **on-device E2EE Push (`UNNotificationServiceExtension`)**.

Built strictly per:
- `docs/adr/031-native-app-stack-and-architecture.md` (**ADR-031**)
- `docs/specs/16-native-apple-glacier-design-system.md` (**SPEC-16**)
- `docs/specs/17-native-apps-architecture-and-user-journeys.md` (**SPEC-17**)
- `AGENTS.md` (**INV-CLI-06** zero raw EVM key custody, **ADR-001** RPC-only data plane, **ADR-010** zero held-out addresses, zero embedded browser/JS shells).

## Targets (`project.yml`)

| Target | Platform | Description | Rust FFI Linked? |
| :--- | :--- | :--- | :---: |
| `HpmMacOS` | macOS 15+ (Liquid Glass on macOS 26 Tahoe) | 3-col `NavigationSplitView`, `.inspector`, `Cmd+K` palette, multi-window scenes, `MenuBarExtra` (`340pt`), 8 workbenches | Optional (`#if canImport(HpmAppFfi)`) |
| `HpmMacWidgetsExtension` | macOS 15+ | Desktop Small/Medium/Large Glacier widgets (`group.org.hpm.glacier`) | **No** (`< 18 MiB`) |
| `HpmIOS` | iOS / iPadOS 18+ (Liquid Glass on iOS 26) | Adaptive Stage Manager + floating 5-tab bar, Tier-3 external wallet handoff, `HPM-LINK/1` QR pairing, `BGTaskScheduler` | Optional (`#if canImport(HpmAppFfi)`) |
| `HpmWidgetsExtension` | iOS / iPadOS 18+ | Home, StandBy, Lock Screen widgets + all **4 `ActivityKit` Live Activities** | **No** (`< 18 MiB`) |
| `HpmNotificationServiceExtension` | iOS 18+ | On-device E2EE `ChaChaPoly` / `XChaCha20-Poly1305` zero-PII push decryption (`NAT-008`) | **No** (`< 24 MiB`) |
| `HpmWatchApp` | watchOS 11+ (watchOS 26 ready) | Pure-SwiftUI zero-custody companion (`WatchSnapshotV1 <= 16 KiB`, Digital Crown, Double Tap, `.privacySensitive()`) | **No** (`NAT-007`) |
| `HpmWatchWidgetsExtension` | watchOS 11+ | Smart Stack relevance cards (`10..100`) + all 4 complication families | **No** |
| `HpmIOSUITests` / `HpmMacOSUITests` | iOS / macOS | Deterministic `XCUITest` suites targeting `hpm.<surface>.<element>` IDs with all 9 `HPM_TEST_*` env vars | — |

## Prerequisites (macOS)

```bash
brew install xcodegen
xcode-select --version   # Xcode 16.0+ (Swift 6.0); Xcode 26 SDK enables native .glassEffect() & .tabBarMinimizeBehavior()
```

## 1. Regenerate Canonical 66-Token Apple Assets (`0.0000` Drift)

```bash
python3 scripts/native-tokens/generate-native-tokens.py \
  --out-apple apps/apple/Packages/HpmGlacierKit/Sources/HpmGlacierKit/Tokens

# Verify byte-for-byte parity against apps/web/src/styles/tokens.css:
python3 scripts/native-tokens/generate-native-tokens.py \
  --check --out-apple apps/apple/Packages/HpmGlacierKit/Sources/HpmGlacierKit/Tokens
```

## 2. Optional: Build Shared Rust UniFFI `.xcframework`

`HpmGlacierKit` compiles cleanly **both with and without** the prebuilt `HpmAppFfi.xcframework` (Swift module `HpmAppFfi`, C module `hpm_app_ffiFFI`) thanks to `#if canImport(HpmAppFfi)` in `HpmCoreBridge.swift` paired with `FixtureHpmCoreClient` for SwiftUI Previews and UI tests.

```bash
./integrations/hpm-app-ffi/scripts/build-apple-xcframework.sh
```

## 3. Generate Xcode Project & Build with `xcodebuild`

```bash
cd apps/apple
xcodegen generate

# SwiftPM package unit tests (macOS host):
swift test --package-path Packages/HpmGlacierKit

# Build macOS app + desktop widgets (unsigned local dev build):
xcodebuild -project HpmGlacier.xcodeproj \
  -scheme HpmMacOS \
  -configuration Debug \
  -destination 'platform=macOS' \
  CODE_SIGNING_ALLOWED=NO \
  build

# Build iOS + iPadOS app + Widgets + 4 Live Activities + Push extension + watchOS companion:
xcodebuild -project HpmGlacier.xcodeproj \
  -scheme HpmIOS \
  -configuration Debug \
  -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO \
  build

# Build watchOS companion + Smart Stack complications independently:
xcodebuild -project HpmGlacier.xcodeproj \
  -scheme HpmWatchApp \
  -configuration Debug \
  -destination 'generic/platform=watchOS Simulator' \
  CODE_SIGNING_ALLOWED=NO \
  build
```

## 4. Run Deterministic XCUITest Suites

```bash
# Freeze iOS simulator status bar before visual runs (SPEC-16 §7.1):
xcrun simctl status_bar booted override --time 09:41 --batteryState charged --batteryLevel 100

xcodebuild -project HpmGlacier.xcodeproj \
  -scheme HpmIOS \
  -destination 'platform=iOS Simulator,name=iPhone 16 Pro' \
  test

xcodebuild -project HpmGlacier.xcodeproj \
  -scheme HpmMacOS \
  -destination 'platform=macOS' \
  test
```

### Supported `HPM_TEST_*` Launch Environment Variables

- `HPM_TEST_FROZEN_CLOCK_MS` (e.g. `1795789800000`)
- `HPM_TEST_DISABLE_MOTION` (`0` | `1`)
- `HPM_TEST_MOTION_PHASE` (`0.0`..`1.0`)
- `HPM_TEST_THEME` (`light` | `dark`)
- `HPM_TEST_CONTRAST` (`standard` | `more` — collapses Layer A glass chrome to 100% opaque `surface` + `1.5pt` `lineControl`)
- `HPM_TEST_CVD` (`off` | `plus` — activates `cvd-gain-mark`/`cvd-loss-mark`, mandatory chart patterns, `20pt` glyphs, `ink` TTL fills)
- `HPM_TEST_LOCALE` (`en-US` | `de-CH` | `pseudo`)
- `HPM_TEST_DYNAMIC_TYPE` (`default` | `xSmall` | `AX3` | `AX5` — escalates Instrument Serif to New York at AX3–AX5)
- `HPM_TEST_FIXTURE_MODE` (`0` | `1` — permanently locks `SignGateState::lockedDemoMode`)

## Security & Custody Guarantees

- **Zero private keys (`INV-CLI-06`):** No raw EVM private keys, mnemonics, or keystore passphrases are generated, stored, or transmitted anywhere in `apps/apple/`. External signing routes strictly through unsigned payloads (Safe{Mobile}, Rabby, MetaMask, Rainbow, Coinbase Wallet, Ledger Live, WalletConnect v2, ERC-4527 Keystone QR, or RIP-7212 `P-256` Passkey Safe co-signer assertions).
- **Zero embedded browser shells (`INV-NAT-01`):** Pure SwiftUI 6, AppKit/UIKit, and Metal (`GlacierShaders.metal`).
- **watchOS zero custody (`NAT-007`):** `Watch/` accepts strictly `WatchSnapshotV1 <= 16,384 bytes` and permits only closed `WatchActionIntent` non-custodial actions (`silencePassiveAlert`, `acknowledgeSentinelEvent`, disarm-only `pauseAutomationPolicy`, `handoffToCompanion`).
- **Zero-PII continuity & push (`NAT-008`):** `NSUserActivity` Handoff dictionaries carry strictly short opaque IDs and 6-hex digest tails; remote notifications decrypt strictly on-device inside `NotificationService`.
