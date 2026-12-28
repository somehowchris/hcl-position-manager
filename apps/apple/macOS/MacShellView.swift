import AppKit
import HpmGlacierKit
import SwiftUI

/// Primary macOS shell featuring:
/// - **4 unified primary destinations** (`Review`, `Positions`, `Score`, `Protection`) + `Cmd+K` Search
/// - **Trimmed 4-item unified toolbar** (Title, non-overflowable Snapshot Pin, `Cmd+K`, Inspector toggle;
///   Appearance / `CVD+` / Locale live in `CommandMenu("View")` — zero toolbar pill spam!)
/// - **Responsive width classes**:
///   - `>= 1440pt`: Sidebar + inline Inspector open side by side
///   - `1180–1439pt`: Sidebar auto-hides whenever Inspector opens (`~920pt` canvas at `1280pt`)
///   - `< 1180pt`: Overlay Inspector dismissed via backdrop tap or `Esc`
/// - Strictly honors the Two-Layer Material Boundary (SPEC-16 §3.1): explicit `.glassEffect` reserved
///   exclusively for `Cmd+K` palette inside `GlassEffectContainer`.
struct MacShellView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.openWindow) private var openWindow
    @Bindable var store: HpmCoreStore

    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var windowWidth: CGFloat = 1440

    private var isOverlayInspectorWidth: Bool {
        windowWidth < 1180
    }

    private var isMediumDesktopWidth: Bool {
        windowWidth >= 1180 && windowWidth < 1440
    }

    private var inlineInspectorBinding: Binding<Bool> {
        Binding(
            get: { store.shell.inspectorVisible && !isOverlayInspectorWidth },
            set: { desired in
                if desired != store.shell.inspectorVisible {
                    store.dispatch(.toggleInspector)
                }
            }
        )
    }

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .trailing) {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    sidebar
                        .navigationSplitViewColumnWidth(min: 216, ideal: 236, max: 260)
                } detail: {
                    detailWorkbench(for: store.shell.selectedRoute)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(theme.canvas)
                }
                .inspector(isPresented: inlineInspectorBinding) {
                    MacInspectorView(store: store)
                        .inspectorColumnWidth(min: 320, ideal: 356, max: 420)
                }
                // Strictly 4 unified toolbar items: (1) Title, (2) Non-overflowable Snapshot Pin, (3) Cmd+K, (4) Inspector
                .toolbar(id: "hpm.main.toolbar") {
                    ToolbarItem(id: "hpm.snapshot-pin", placement: .navigation) {
                        LiveSnapshotPinPill(store: store)
                    }
                    .customizationBehavior(.disabled)

                    ToolbarItem(id: "hpm.search-palette", placement: .primaryAction) {
                        Button {
                            store.dispatch(.setCommandPalette(true))
                        } label: {
                            Label("Search", systemImage: "magnifyingglass")
                        }
                        .help("Open Command Palette (Cmd+K)")
                    }
                    .customizationBehavior(.disabled)

                    ToolbarItem(id: "hpm.inspector-toggle", placement: .primaryAction) {
                        Button {
                            store.dispatch(.toggleInspector)
                        } label: {
                            Label("Inspector", systemImage: "sidebar.right")
                        }
                        .help("Toggle Inspector (Cmd+I)")
                    }
                    .customizationBehavior(.disabled)
                }
                .navigationTitle(store.shell.selectedRoute.title)

                // Overlay Inspector for narrow windows (< 1180pt) with backdrop tap & Esc dismiss
                if isOverlayInspectorWidth && store.shell.inspectorVisible {
                    Color.black.opacity(0.24)
                        .ignoresSafeArea()
                        .onTapGesture { store.dispatch(.toggleInspector) }

                    MacInspectorView(store: store, showCloseButton: true)
                        .frame(width: 348)
                        .frame(maxHeight: .infinity)
                        .shadow(color: Color.black.opacity(theme.colorScheme == .dark ? 0.45 : 0.16), radius: 18, x: -6, y: 0)
                        .transition(.move(edge: .trailing).combined(with: .opacity))
                        .zIndex(2)
                }

                // Floating Cmd+K Command Palette (ONLY explicit `.glassEffect` container!)
                if store.shell.commandPalettePresented {
                    Color.black.opacity(0.24)
                        .ignoresSafeArea()
                        .onTapGesture { store.dispatch(.setCommandPalette(false)) }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .zIndex(3)

                    MacCommandPaletteView(store: store)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .transition(.opacity.combined(with: .scale(scale: 0.98)))
                        .zIndex(4)
                }

                // Non-monetary transient toast bar & Handoff mismatch banner (`P1-13`)
                VStack {
                    if let mismatch = store.shell.handoffMismatchBanner {
                        HStack(spacing: GlacierSpacing.xs) {
                            GlacierStatusGlyphView(.caution, size: 14)
                            Text(mismatch)
                                .glacierText(.label)
                                .foregroundStyle(theme.saffronInk)
                            Button("Dismiss") { store.dispatch(.setHandoffMismatchBanner(nil)) }
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                                .buttonStyle(.plain)
                        }
                        .padding(.horizontal, GlacierSpacing.md)
                        .padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.pill).fill(theme.saffronWash))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.pill).strokeBorder(theme.saffronInk, lineWidth: 1))
                        .padding(.top, GlacierSpacing.sm)
                    }
                    Spacer()
                    if let toast = store.shell.lastToastMessage {
                        HStack(spacing: GlacierSpacing.xs) {
                            GlacierStatusGlyphView(.succeeded, size: 14)
                            Text(toast)
                                .glacierText(.label)
                                .foregroundStyle(theme.ink)
                            Button("Dismiss") { store.dispatch(.clearToast) }
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                                .buttonStyle(.plain)
                        }
                        .padding(.horizontal, GlacierSpacing.md)
                        .padding(.vertical, 10)
                        .glacierChrome(.floatingPill, cornerRadius: GlacierRadius.pill)
                        .padding(.bottom, GlacierSpacing.md)
                    }
                }
                .frame(maxWidth: .infinity)
                .zIndex(5)
            }
            .onAppear {
                windowWidth = geo.size.width
                applyResponsiveWidthPolicy(width: geo.size.width, inspectorOpen: store.shell.inspectorVisible)
            }
            .onChange(of: geo.size.width) { _, newWidth in
                windowWidth = newWidth
                applyResponsiveWidthPolicy(width: newWidth, inspectorOpen: store.shell.inspectorVisible)
            }
            .onChange(of: store.shell.inspectorVisible) { _, open in
                applyResponsiveWidthPolicy(width: windowWidth, inspectorOpen: open)
            }
        }
        .sheet(
            isPresented: Binding(
                get: { store.handoff.isSheetPresented },
                set: { store.dispatch(.presentSigningSheet($0)) }
            )
        ) {
            MacHandoffToPhoneSheet(store: store)
                .glacierThemed(
                    schemeOverride: store.shell.themeMode.preferredColorScheme,
                    contrastOverride: store.shell.contrastOverride,
                    cvdOverride: store.shell.cvdOverride,
                    disableMotion: store.testConfig.disableMotion,
                    motionPhase: store.testConfig.motionPhase
                )
        }
        .sheet(
            isPresented: Binding(
                get: { store.shell.onboardingSheetPresented },
                set: { store.dispatch(.setOnboardingPresented($0)) }
            )
        ) {
            OnboardingSheetView(
                stage: store.shell.onboardingStage,
                hpmLink: store.handoff.hpmLink,
                initialNodeUrl: store.shell.apiBaseUrl ?? "http://127.0.0.1:8080",
                onSelectStage: { store.dispatch(.setOnboardingStage($0)) },
                onSubmitWatchAddress: { addr in
                    store.dispatch(.setWatchOnlyAddress(addr))
                    store.dispatch(.selectRoute(.history))
                },
                onConnectNode: { url in
                    store.dispatch(.connectLiveBackend(apiBaseUrl: url, sessionToken: nil))
                    store.dispatch(.setOnboardingPresented(false))
                },
                onCompleteDemo: {
                    store.dispatch(.enterDemoMode)
                    store.dispatch(.setOnboardingPresented(false))
                    store.dispatch(.selectRoute(.review))
                },
                onOpenQrPairing: {
                    store.dispatch(.startHpmLinkPairing(localDeviceName: Host.current().localizedName ?? "Mac"))
                    store.dispatch(.setOnboardingPresented(false))
                    store.dispatch(.presentSigningSheet(true))
                },
                onDismiss: {
                    store.dispatch(.setOnboardingPresented(false))
                }
            )
            .frame(width: 560, height: 560)
            .glacierThemed(
                schemeOverride: store.shell.themeMode.preferredColorScheme,
                contrastOverride: store.shell.contrastOverride,
                cvdOverride: store.shell.cvdOverride,
                disableMotion: store.testConfig.disableMotion,
                motionPhase: store.testConfig.motionPhase
            )
        }
    }

    /// Enforces the 3 Fable 5.2 responsive desktop width classes (`>=1440`, `1180–1439`, `<1180`).
    /// Restores sidebar visibility cleanly when narrowing below `1180pt` where Inspector becomes overlay (`P2-01`).
    private func applyResponsiveWidthPolicy(width: CGFloat, inspectorOpen: Bool) {
        if width >= 1440 {
            columnVisibility = .all
        } else if width >= 1180 {
            columnVisibility = inspectorOpen ? .detailOnly : .all
        } else {
            columnVisibility = .all
        }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Brand mark lockup (alpine-peak poppy/plum brand ink — strictly non-interactive!)
            HStack(spacing: GlacierSpacing.xs) {
                GlacierStatusGlyphView(.brandAlpinePeak, size: 22, color: theme.glacier)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Glacier")
                        .glacierText(.title)
                        .foregroundStyle(theme.ink)
                    Text(store.shell.operatingMode.isReadOnly ? store.shell.operatingMode.badgeLabel : "Zero-Custody Desk")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }
                Spacer()
            }
            .padding(.horizontal, GlacierSpacing.md)
            .padding(.vertical, GlacierSpacing.sm)

            // 4 unified primary destinations + inline sub-routes (preserving every `hpm.shell.nav-*` ID!)
            List {
                ForEach(GlacierPrimaryDestination.allCases) { destination in
                    Section(destination.title) {
                        ForEach(destination.routes) { route in
                            let selected = store.shell.selectedRoute == route
                            Button {
                                store.dispatch(.selectRoute(route))
                            } label: {
                                HStack(spacing: GlacierSpacing.xs) {
                                    GlacierStatusGlyphView(
                                        route.symbol,
                                        size: theme.isCvdPlus ? 18 : 15,
                                        color: selected ? theme.signalInk : nil
                                    )
                                    Text(route.title)
                                        .glacierText(selected ? .bodySemibold : .body)
                                        .foregroundStyle(theme.ink)
                                    Spacer()
                                    if route == .sentinel && store.shell.unreadSentinelCount > 0 {
                                        Text("\(store.shell.unreadSentinelCount)")
                                            .glacierText(.axisTick)
                                            .foregroundStyle(theme.garnetInk)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(theme.garnetWash))
                                    } else if route == .sagas && !store.sagas.activeSagas.isEmpty {
                                        Text("\(store.sagas.activeSagas.count)")
                                            .glacierText(.axisTick)
                                            .foregroundStyle(theme.signalInk)
                                    }
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 6)
                                .frame(minHeight: 28)
                                .background(
                                    RoundedRectangle(cornerRadius: GlacierRadius.badge, style: .continuous)
                                        .fill(selected ? theme.signalWash : .clear)
                                )
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("hpm.shell.nav-\(route.rawValue)")
                            .accessibilityAddTraits(selected ? .isSelected : [])
                        }
                    }
                }
            }
            .listStyle(.sidebar)
            .scrollContentBackground(theme.prefersOpaqueChrome ? .hidden : .automatic)

            // Calm sidebar footer with alert-pipeline heartbeat status & setup button
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    if theme.isCvdPlus {
                        badge("CVD+")
                    }
                    if theme.isIncreasedContrast {
                        badge("HC · Opaque")
                    }
                    badge(store.shell.operatingMode.badgeLabel)
                    if store.usingNativeFfi {
                        badge("UniFFI")
                    }
                    Spacer()
                    Button("Setup") {
                        store.dispatch(.setOnboardingPresented(true))
                    }
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.signalInk)
                    .buttonStyle(.plain)
                }
                Text("Zero private keys held (INV-CLI-06)")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
            }
            .padding(GlacierSpacing.sm)
            .glacierHairlineTop()
        }
        .background(theme.prefersOpaqueChrome ? theme.well : .clear)
        .accessibilityIdentifier("hpm.shell.nav-sidebar")
    }

    private func badge(_ text: String) -> some View {
        Text(text)
            .glacierText(.axisTick)
            .foregroundStyle(theme.ink2)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(RoundedRectangle(cornerRadius: 4).fill(theme.surface))
            .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(theme.lineControl, lineWidth: 1))
    }

    @ViewBuilder
    func detailWorkbench(for route: HpmRoute) -> some View {
        switch route {
        case .review:
            ReviewDeskView(store: store)
        case .railMap:
            RailMapWorkbenchView(store: store)
        case .strata:
            StrataWorkbenchView(store: store)
        case .fleet:
            FleetWorkbenchView(store: store)
        case .history:
            HistoryWorkbenchView(store: store)
        case .score:
            ScoreWorkbenchView(store: store)
        case .sentinel:
            SentinelShieldView(store: store)
        case .sagas:
            SagaTrackerView(store: store)
        }
    }
}

/// Multi-window detached workbench root.
struct MacDetachedWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let route: HpmRoute

    var body: some View {
        Group {
            switch route {
            case .review: ReviewDeskView(store: store)
            case .railMap: RailMapWorkbenchView(store: store)
            case .strata: StrataWorkbenchView(store: store)
            case .fleet: FleetWorkbenchView(store: store)
            case .history: HistoryWorkbenchView(store: store)
            case .score: ScoreWorkbenchView(store: store)
            case .sentinel: SentinelShieldView(store: store)
            case .sagas: SagaTrackerView(store: store)
            }
        }
        .background(theme.canvas)
        .navigationTitle("Glacier · \(route.title)")
    }
}

/// Floating `Cmd+K` Command Palette (`hpm.shell.command-palette`).
/// Strictly read-only navigation & safe preferences — NEVER 1-keystroke blind execution!
/// Uses the sole explicit `.glassEffect` container on macOS 26 (`GlassEffectContainer`).
struct MacCommandPaletteView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    @State private var query: String = ""

    private struct PaletteItem: Identifiable {
        let id: String
        let title: String
        let subtitle: String
        let symbol: GlacierSymbol
        let shortcut: String?
        let perform: () -> Void
    }

    private var items: [PaletteItem] {
        let q = GlacierUtf8Query(query)
        var matched: [PaletteItem] = []
        if q.isEmpty {
            matched.reserveCapacity(HpmRoute.allCases.count + store.fleet.rows.count + 12)
        }

        for route in HpmRoute.allCases {
            let title = "Go to \(route.title)"
            let subtitle = route.primaryDestination.title
            guard q.isEmpty || q.matches(title) || q.matches(subtitle) else { continue }
            matched.append(
                PaletteItem(
                    id: "route-\(route.rawValue)",
                    title: title,
                    subtitle: subtitle,
                    symbol: route.symbol,
                    shortcut: "Cmd+\(route.keyboardIndex)"
                ) {
                    store.dispatch(.selectRoute(route))
                }
            )
        }

        // Pre-filter raw UTF-8 fields BEFORE materializing PaletteItem, formatted subtitles,
        // or escaping closures (100% exact uncapped parity with post-materialization filter).
        for row in store.fleet.rows where q.matchesMacPalettePositionRow(row) {
            matched.append(
                PaletteItem(
                    id: "pos-\(row.id)",
                    title: row.name,
                    subtitle: "\(row.protocolName) · \(row.chainName) · gap \(row.exitGapBps) bps",
                    symbol: row.statusSymbol,
                    shortcut: nil
                ) {
                    store.dispatch(.selectFleetRow(row.id))
                    store.dispatch(.selectRoute(.fleet))
                }
            )
        }

        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        for preset in ReviewSlice.ReviewScenarioPreset.allCases {
            let title = "Review Scenario: \(preset.rawValue)"
            let subtitle = "Debug fixture simulation preset"
            guard q.isEmpty || q.matches(title) || q.matches(subtitle) else { continue }
            matched.append(
                PaletteItem(
                    id: "scenario-\(preset.rawValue)",
                    title: title,
                    subtitle: subtitle,
                    symbol: preset == .criticalHazard || preset == .expired ? .critical : (preset == .cautionDigest || preset == .ttlExpiring ? .caution : .finalSealed),
                    shortcut: nil
                ) {
                    store.dispatch(.selectReviewScenario(preset))
                    store.dispatch(.selectRoute(.review))
                }
            )
        }
        #endif

        let onboardingTitle = "Open First-Run Setup (<60s)"
        let onboardingSubtitle = "Demo / Watch-only / Local node / QR pairing"
        if q.isEmpty || q.matches(onboardingTitle) || q.matches(onboardingSubtitle) {
            matched.append(
                PaletteItem(
                    id: "act-onboarding",
                    title: onboardingTitle,
                    subtitle: onboardingSubtitle,
                    symbol: .live,
                    shortcut: nil
                ) {
                    store.dispatch(.setCommandPalette(false))
                    store.dispatch(.setOnboardingPresented(true))
                }
            )
        }

        let privacyTitle = store.shell.privacyMode.isRedacted ? "Reveal financial amounts" : "Redact financial amounts (••••)"
        let privacySubtitle = "Safe preference"
        if q.isEmpty || q.matches(privacyTitle) || q.matches(privacySubtitle) {
            matched.append(
                PaletteItem(
                    id: "act-privacy",
                    title: privacyTitle,
                    subtitle: privacySubtitle,
                    symbol: .incomplete,
                    shortcut: "Cmd+Shift+P"
                ) {
                    store.dispatch(.togglePrivacy)
                    store.dispatch(.setCommandPalette(false))
                }
            )
        }

        let cvdTitle = store.shell.cvdOverride == .plus ? "Switch CVD+ override off" : "Enable CVD+ palette & patterns"
        let cvdSubtitle = "Accessibility"
        if q.isEmpty || q.matches(cvdTitle) || q.matches(cvdSubtitle) {
            matched.append(
                PaletteItem(
                    id: "act-cvd",
                    title: cvdTitle,
                    subtitle: cvdSubtitle,
                    symbol: .succeeded,
                    shortcut: nil
                ) {
                    store.dispatch(.setCvd(store.shell.cvdOverride == .plus ? nil : .plus))
                    store.dispatch(.setCommandPalette(false))
                }
            )
        }

        let resimTitle = "Jump to Review & run fresh REVM simulation"
        let resimSubtitle = "Signing always remains gated"
        if q.isEmpty || q.matches(resimTitle) || q.matches(resimSubtitle) {
            matched.append(
                PaletteItem(
                    id: "act-resim",
                    title: resimTitle,
                    subtitle: resimSubtitle,
                    symbol: .simulated,
                    shortcut: "Cmd+Shift+Enter"
                ) {
                    store.dispatch(.requestSimulation)
                    store.dispatch(.selectRoute(.review))
                }
            )
        }

        return matched
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: GlacierSpacing.xs) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(theme.ink3)
                TextField("Jump to route, position, scenario (e.g. pendle, hazard)…", text: $query)
                    .glacierText(.bodyLg)
                    .textFieldStyle(.plain)
                Button("Esc") {
                    store.dispatch(.setCommandPalette(false))
                }
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])
            }
            .padding(GlacierSpacing.md)

            Divider().overlay(theme.lineHair)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(items) { item in
                        Button(action: item.perform) {
                            HStack(spacing: GlacierSpacing.sm) {
                                GlacierStatusGlyphView(item.symbol, size: 15)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.title)
                                        .glacierText(.bodyMedium)
                                        .foregroundStyle(theme.ink)
                                    Text(item.subtitle)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                                Spacer()
                                if let shortcut = item.shortcut {
                                    Text(shortcut)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(RoundedRectangle(cornerRadius: 4).fill(theme.well))
                                }
                            }
                            .padding(.horizontal, GlacierSpacing.md)
                            .padding(.vertical, 9)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.vertical, 6)
            }
            .frame(maxHeight: 340)
        }
        .frame(width: 540)
        .glacierChrome(.commandPalette, cornerRadius: GlacierRadius.panel)
        .accessibilityIdentifier("hpm.shell.command-palette")
    }
}

/// 340pt Menu Bar Extra live portfolio & Sentinel heartbeat popover (`hpm.shell.menubar-popover`).
struct MacMenuBarPopoverView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.openWindow) private var openWindow
    let store: HpmCoreStore

    var body: some View {
        let sev = store.sentinel.highestSeverity
        let disconnected = store.shell.operatingMode == .offlineUnconfigured
        let shieldSym: GlacierSymbol = disconnected ? .incomplete : (sev >= 3 ? .critical : (sev >= 1 ? .caution : .succeeded))
        let shieldLabel: String = {
            if disconnected { return "Not connected" }
            switch sev {
            case 3: return "Threat"
            case 2: return "High Alert"
            case 1: return "Caution"
            default: return "Shield Nominal"
            }
        }()

        VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
            HStack {
                GlacierStatusGlyphView(.brandAlpinePeak, size: 18, color: theme.glacier)
                Text("Glacier Ledger")
                    .glacierText(.bodySemibold)
                    .foregroundStyle(theme.ink)
                Spacer()
                StatusPillView(symbol: shieldSym, label: shieldLabel, compact: true)
            }

            PipelineHeartbeatPill(heartbeat: store.sentinel.pipelineHeartbeat)

            VStack(alignment: .leading, spacing: 2) {
                Text(store.fleet.isPartialTotal ? "Net realizable exit (partial)" : "Net realizable exit")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
                FormattedAmountText(
                    rawUnits: store.fleet.totalRealizableUnits,
                    scale: 2,
                    symbol: store.fleet.baseCurrency,
                    availability: store.fleet.rows.isEmpty ? .unpriced : (store.fleet.isPartialTotal ? .incomplete : .priced),
                    locale: store.shell.locale,
                    redacted: store.shell.privacyMode.isRedacted,
                    role: .figure
                )
                .glacierLiveNumeric(value: store.fleet.totalRealizableUnits)
                if !store.fleet.rows.isEmpty {
                    FormattedAmountText(
                        rawUnits: store.fleet.totalDelta24hUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        showPlus: true,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .hash
                    )
                }
                if store.fleet.inTransitUnits > 0 {
                    Text("+ \(store.shell.privacyMode.isRedacted ? "••••" : store.fleet.inTransitUsdcDisplay) in bridge transit")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.signalInk)
                }
            }
            .padding(GlacierSpacing.sm)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.input)

            if let saga = store.sagas.activeSagas.first {
                HStack(spacing: GlacierSpacing.xs) {
                    GlacierStatusGlyphView(.bridgeAttested, size: 14)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(saga.bridgeProtocol) · \(saga.compactRoute)")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink)
                        Text("\(saga.currentConfirmations)/\(saga.targetConfirmations) \(saga.dstChainLabel) · \(saga.phase.rawValue)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    Spacer()
                    Text(GlacierNumberFormatter.formatCountdown(seconds: saga.etaP50Secs))
                        .glacierText(.hash)
                        .foregroundStyle(theme.signalInk)
                }
                .padding(.vertical, 4)
            }

            Divider().overlay(theme.lineHair)

            HStack(spacing: GlacierSpacing.xs) {
                Button {
                    openWindow(id: "main-desk")
                    NSApp.activate(ignoringOtherApps: true)
                    store.dispatch(.selectRoute(.review))
                } label: {
                    Text("Open Review Desk")
                        .glacierText(.labelSemibold)
                        .foregroundStyle(theme.onAction)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.action))
                }
                .buttonStyle(.plain)

                Button {
                    store.dispatch(.togglePrivacy)
                } label: {
                    Text(store.shell.privacyMode.isRedacted ? "Reveal" : "Hide ••••")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineControl, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(GlacierSpacing.md)
        .frame(width: 340)
        .background(theme.surface)
        .accessibilityIdentifier("hpm.shell.menubar-popover")
    }
}
