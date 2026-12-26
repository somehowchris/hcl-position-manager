import SwiftUI

/// Calm `<60s` First-Run Onboarding Sheet (Fable 5.2 Sample 5 — zero `HPM-API-OFFLINE` wall!).
/// Showcases `terrain-at-dusk` panoramic artwork (automatically omitted under Reduce Transparency,
/// Increase Contrast, or `CVD+`) and offers four non-blocking entry paths:
/// 1. Explore Demo Portfolio (instant read-only fixture data, signing locked)
/// 2. Watch-Only Address (arbitrary EVM address via local RPC, zero held-out presets)
/// 3. Local Bonjour Node Discovery (`_hpm-link._tcp.local` / local `hpm serve`)
/// 4. Single-QR Phone Pairing (`HPM-LINK/1` Noise XX)
public struct OnboardingSheetView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    public let stage: OnboardingStage
    public let hpmLink: HpmLinkPairingState
    public let initialNodeUrl: String
    public let onSelectStage: (OnboardingStage) -> Void
    public let onSubmitWatchAddress: (String) -> Void
    public let onConnectNode: ((String) -> Void)?
    public let onCompleteDemo: () -> Void
    public let onOpenQrPairing: () -> Void
    public let onDismiss: () -> Void

    @State private var watchAddressInput: String = ""
    @State private var watchAddressError: String?
    @State private var nodeUrlInput: String

    public init(
        stage: OnboardingStage,
        hpmLink: HpmLinkPairingState,
        initialNodeUrl: String = "http://127.0.0.1:8080",
        onSelectStage: @escaping (OnboardingStage) -> Void,
        onSubmitWatchAddress: @escaping (String) -> Void,
        onConnectNode: ((String) -> Void)? = nil,
        onCompleteDemo: @escaping () -> Void,
        onOpenQrPairing: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.stage = stage
        self.hpmLink = hpmLink
        self.initialNodeUrl = initialNodeUrl
        self.onSelectStage = onSelectStage
        self.onSubmitWatchAddress = onSubmitWatchAddress
        self.onConnectNode = onConnectNode
        self.onCompleteDemo = onCompleteDemo
        self.onOpenQrPairing = onOpenQrPairing
        self.onDismiss = onDismiss
        self._nodeUrlInput = State(initialValue: initialNodeUrl)
    }

    private var shouldOmitBrandArt: Bool {
        theme.prefersOpaqueChrome || reduceTransparency || colorSchemeContrast == .increased || theme.isCvdPlus
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                // Full-bleed dusk panorama header (omitted under HC / Reduce Transparency / CVD+).
                // Keep the scaledToFill image inside `.background` so wide aspect ratios never stretch
                // the VStack past the viewport width and push the Skip button off-screen.
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(.brandAlpinePeak, size: 20, color: GlacierRawTokens.Dark.glacier.displayP3Color)
                        Text("Glacier Ledger")
                            .glacierText(.bodySemibold)
                            .foregroundStyle(theme.onGlacierField)
                        Spacer()
                        Button("Skip") {
                            onDismiss()
                        }
                        .glacierText(.label)
                        .foregroundStyle(theme.onGlacierField.opacity(0.92))
                        .frame(minWidth: 44, minHeight: 44, alignment: .trailing)
                        .contentShape(Rectangle())
                        .buttonStyle(.plain)
                    }
                    Text("Start in under a minute.")
                        .glacierText(.pageTitle)
                        .foregroundStyle(theme.onGlacierField)
                    Text("Zero private keys enter Glacier. Choose how you want to inspect positions right now.")
                        .glacierText(.body)
                        .foregroundStyle(theme.onGlacierField.opacity(0.84))
                }
                .padding(GlacierSpacing.lg)
                .frame(maxWidth: .infinity, minHeight: shouldOmitBrandArt ? 148 : 176, alignment: .bottomLeading)
                .environment(\.colorScheme, .dark)
                .background {
                    ZStack {
                        theme.glacierField
                        if !shouldOmitBrandArt {
                            Image("terrain-at-dusk")
                                .resizable()
                                .scaledToFill()
                                .overlay(
                                    LinearGradient(
                                        colors: [theme.glacierField.opacity(0.18), theme.glacierField.opacity(0.88)],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    )
                                )
                                .allowsHitTesting(false)
                        }
                    }
                }
                .clipped()
                .overlay(alignment: .bottom) {
                    if theme.colorScheme == .dark {
                        Rectangle().fill(theme.glacier.opacity(0.55)).frame(height: 1)
                    }
                }

                // 4 calm entry choices
                VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                    optionRow(
                        target: .demoPortfolio,
                        symbol: .simulated,
                        title: "Explore demo portfolio",
                        subtitle: "Open synthetic multi-chain positions instantly. Signing stays locked.",
                        badge: "Instant"
                    ) {
                        onSelectStage(.demoPortfolio)
                        onCompleteDemo()
                    }

                    optionRow(
                        target: .watchOnlyAddress,
                        symbol: .succeeded,
                        title: "Watch-only wallet address",
                        subtitle: "Enter any EVM address or ENS resolved strictly via local RPC.",
                        badge: "Read-only"
                    ) {
                        onSelectStage(.watchOnlyAddress)
                    }

                    if stage == .watchOnlyAddress {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: GlacierSpacing.xs) {
                                TextField("0x… (42-char EVM address)", text: $watchAddressInput)
                                    .glacierText(.code)
                                    .textFieldStyle(.plain)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 8)
                                    .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineControl, lineWidth: 1))
                                Button("Inspect") {
                                    let trimmed = watchAddressInput.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard HpmAddressValidator.isValidEvmAddress(trimmed) else {
                                        watchAddressError = "Enter a valid 42-character 0x EVM address."
                                        return
                                    }
                                    watchAddressError = nil
                                    onSubmitWatchAddress(trimmed)
                                    onDismiss()
                                }
                                .glacierText(.labelSemibold)
                                .foregroundStyle(theme.onAction)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 34)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.action))
                                .buttonStyle(.plain)
                            }
                            if let watchAddressError {
                                Text(watchAddressError)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.emberInk)
                            }
                        }
                        .padding(.leading, 32)
                        .padding(.bottom, 4)
                    }

                    optionRow(
                        target: .discoveringLocalNode,
                        symbol: .live,
                        title: "Connect local hpm serve node",
                        subtitle: "Connect directly to your self-hosted loopback or LAN hpm serve endpoint.",
                        badge: "Live RPC"
                    ) {
                        onSelectStage(.discoveringLocalNode)
                    }

                    if stage == .discoveringLocalNode {
                        VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                            HStack(spacing: GlacierSpacing.xs) {
                                TextField("http://127.0.0.1:8080", text: $nodeUrlInput)
                                    .glacierText(.code)
                                    .textFieldStyle(.plain)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 8)
                                    .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineControl, lineWidth: 1))
                                Button("Connect") {
                                    let trimmed = nodeUrlInput.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard HpmApiEffectExecutor.validateBaseURL(trimmed) != nil else { return }
                                    onConnectNode?(trimmed)
                                }
                                .glacierText(.labelSemibold)
                                .foregroundStyle(theme.onAction)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 34)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.action))
                                .buttonStyle(.plain)
                            }
                            HStack(spacing: GlacierSpacing.xs) {
                                GlacierStatusGlyphView(.live, size: 13)
                                Text("Self-hosted hpm serve only · zero cloud relay or third-party APIs (ADR-001).")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink2)
                                Spacer()
                                Button("Use demo meanwhile") {
                                    onCompleteDemo()
                                }
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(GlacierSpacing.xs)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.signalWash))
                        .padding(.leading, 32)
                    }

                    optionRow(
                        target: .pairedReady,
                        symbol: .bridgeAttested,
                        title: "Single-QR phone pairing",
                        subtitle: hpmLink.sasCodeHex6.isEmpty
                            ? "Pair with desktop or phone via Noise XX LAN (derives visual SAS on scan)."
                            : "Pair with \(hpmLink.peerDeviceName) via Noise XX LAN (SAS \(hpmLink.sasCodeHex6.uppercased())).",
                        badge: "HPM-LINK/1"
                    ) {
                        onSelectStage(.pairedReady)
                        onOpenQrPairing()
                    }

                    Text("Strictly RPC-only (ADR-001) · Zero third-party indexers · Zero key custody (INV-CLI-06).")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .padding(.top, GlacierSpacing.xs)
                }
                .padding(GlacierSpacing.lg)
            }
        }
        .background(theme.canvas)
        .accessibilityIdentifier("hpm.onboarding.sheet")
    }

    private func optionRow(
        target: OnboardingStage,
        symbol: GlacierSymbol,
        title: String,
        subtitle: String,
        badge: String,
        action: @escaping () -> Void
    ) -> some View {
        let active = stage == target
        return Button(action: action) {
            HStack(spacing: GlacierSpacing.sm) {
                GlacierStatusGlyphView(symbol, size: 18, color: active ? theme.signalInk : nil)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .glacierText(.bodySemibold)
                        .foregroundStyle(theme.ink)
                    Text(subtitle)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Text(badge)
                    .glacierText(.axisTick)
                    .foregroundStyle(active ? theme.signalInk : theme.ink3)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.chip).fill(active ? theme.signalWash : theme.well))
            }
            .padding(GlacierSpacing.sm)
            .frame(maxWidth: .infinity, minHeight: 54, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous).fill(theme.surface))
            .overlay(
                RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous)
                    .strokeBorder(active ? theme.signalInk : theme.lineHair, lineWidth: active ? 1.5 : theme.controlBorderWidth)
            )
        }
        .buttonStyle(.plain)
    }
}
