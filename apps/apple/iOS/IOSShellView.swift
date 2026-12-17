import HpmGlacierKit
import SwiftUI

/// Adaptive iPhone + iPadOS Stage Manager shell (SPEC-16 §5.2.2–5.2.3 / Fable 5.2).
/// - Unifies navigation to **4 primary destinations + Search** (`Review`, `Positions` [Fleet/Strata/History],
///   `Score` [HCL/Rail Map], `Protection` [Sentinel/Sagas], + `Search`) — eliminating the `More` dumping ground!
/// - Uses system native Apple 26 `TabView` chrome without double-applying `.glassEffect` or fixed tint;
///   guards `.tabBarMinimizeBehavior(.onScrollDown)` cleanly with `#if compiler(>=6.2)`.
/// - `.regular` (iPadOS Stage Manager): `NavigationSplitView` + flattened opaque `.inspector` + hardware shortcuts.
/// - `@SceneStorage` preserves selected tab & route across Stage Manager window resizing with zero state loss!
struct IOSShellView: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.glacierTheme) private var theme

    let store: HpmCoreStore
    let journalCoordinator: SigningJournalCoordinator
    let liveActivities: LiveActivityManager

    @SceneStorage("hpm.ios.selectedTab") private var selectedTabRaw: String = IOSTab.review.rawValue
    @State private var showLinkPairingSheet: Bool = false
    @State private var showDisplaySettingsSheet: Bool = false

    enum IOSTab: String, CaseIterable, Hashable, Identifiable {
        case review
        case positions
        case score
        case protection
        case search

        var id: String { rawValue }

        var title: String {
            switch self {
            case .review: return "Review"
            case .positions: return "Positions"
            case .score: return "Score"
            case .protection: return "Protection"
            case .search: return "Search"
            }
        }

        var imageName: String {
            switch self {
            case .review: return "hpm.status.final-sealed"
            case .positions: return "hpm.status.succeeded"
            case .score: return "hpm.status.simulated"
            case .protection: return "hpm.status.live"
            case .search: return "hpm.status.queued"
            }
        }
    }

    private var selectedTabBinding: Binding<IOSTab> {
        Binding(
            get: { IOSTab(rawValue: selectedTabRaw) ?? .review },
            set: { newTab in
                selectedTabRaw = newTab.rawValue
                switch newTab {
                case .review: store.dispatch(.selectRoute(.review))
                case .positions: store.dispatch(.selectRoute(.fleet))
                case .score: store.dispatch(.selectRoute(.score))
                case .protection: store.dispatch(.selectRoute(.sentinel))
                case .search: break
                }
            }
        )
    }

    private var protectionBadgeCount: Int {
        store.shell.unreadSentinelCount
    }

    var body: some View {
        Group {
            if sizeClass == .regular {
                ipadRegularShell
            } else {
                iphoneCompactTabShell
            }
        }
        .sheet(
            isPresented: Binding(
                get: { store.handoff.isSheetPresented },
                set: { store.dispatch(.presentSigningSheet($0)) }
            )
        ) {
            SigningHandoffSheet(
                store: store,
                journalCoordinator: journalCoordinator,
                liveActivities: liveActivities,
                onOpenPairing: { showLinkPairingSheet = true }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
            .modifier(OpaqueCollapseSheetBackground(prefersOpaque: theme.prefersOpaqueChrome, surface: theme.surface))
        }
        .sheet(isPresented: $showLinkPairingSheet) {
            HpmLinkPairingSheet(store: store)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $showDisplaySettingsSheet) {
            NavigationStack {
                IOSMoreScreen(store: store, onOpenLinkPairing: { showLinkPairingSheet = true })
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Done") { showDisplaySettingsSheet = false }
                        }
                    }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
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
                    store.dispatch(.selectRoute(.fleet))
                },
                onConnectNode: { url in
                    store.dispatch(.connectLiveBackend(apiBaseUrl: url, sessionToken: nil))
                },
                onCompleteDemo: {
                    store.dispatch(.enterDemoMode)
                    store.dispatch(.selectRoute(.review))
                },
                onOpenQrPairing: {
                    store.dispatch(.setOnboardingPresented(false))
                    showLinkPairingSheet = true
                },
                onDismiss: {
                    store.dispatch(.setOnboardingPresented(false))
                }
            )
            .presentationDetents([.large])
            .presentationDragIndicator(.visible)
        }
        .task {
            if store.testConfig.frozenClockMs != nil {
                selectedTabRaw = IOSTab.review.rawValue
            }
        }
        .onChange(of: store.shell.selectedRoute) { _, route in
            switch route.primaryDestination {
            case .review: selectedTabRaw = IOSTab.review.rawValue
            case .positions: selectedTabRaw = IOSTab.positions.rawValue
            case .score: selectedTabRaw = IOSTab.score.rawValue
            case .protection: selectedTabRaw = IOSTab.protection.rawValue
            }
        }
    }

    /// 4 unified primary destinations (`Review`, `Positions`, `Score`, `Protection`) + dedicated `Search`.
    private var iphoneCompactTabShell: some View {
        TabView(selection: selectedTabBinding) {
            Tab(IOSTab.review.title, image: IOSTab.review.imageName, value: IOSTab.review) {
                NavigationStack {
                    IOSReviewScreen(
                        store: store,
                        liveActivities: liveActivities,
                        onOpenSettings: { showDisplaySettingsSheet = true }
                    )
                }
            }

            Tab(IOSTab.positions.title, image: IOSTab.positions.imageName, value: IOSTab.positions) {
                NavigationStack {
                    IOSFleetScreen(store: store)
                }
            }

            Tab(IOSTab.score.title, image: IOSTab.score.imageName, value: IOSTab.score) {
                NavigationStack {
                    IOSScoreScreen(store: store)
                }
            }

            Tab(IOSTab.protection.title, image: IOSTab.protection.imageName, value: IOSTab.protection) {
                NavigationStack {
                    IOSProtectionScreen(store: store, liveActivities: liveActivities)
                }
            }
            .badge(protectionBadgeCount)

            Tab(IOSTab.search.title, systemImage: "magnifyingglass", value: IOSTab.search, role: .search) {
                NavigationStack {
                    IOSSearchHubScreen(
                        store: store,
                        onOpenLinkPairing: { showLinkPairingSheet = true },
                        onOpenSettings: { showDisplaySettingsSheet = true }
                    )
                }
            }
        }
        .tint(theme.accentSystem)
        .modifier(FloatingTabBarMinimizeModifier())
        .accessibilityIdentifier("hpm.shell.tab-bar")
    }

    private var ipadRegularShell: some View {
        NavigationSplitView {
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
                                        size: theme.isCvdPlus ? 20 : 16,
                                        color: selected ? theme.signalInk : nil
                                    )
                                    Text(route.title)
                                        .glacierText(selected ? .bodySemibold : .body)
                                        .foregroundStyle(theme.ink)
                                    Spacer()
                                }
                                .frame(minHeight: 44)
                            }
                            .buttonStyle(.plain)
                            .hoverEffect(.highlight)
                            .listRowBackground(selected ? theme.signalWash : Color.clear)
                            .accessibilityIdentifier("hpm.shell.nav-\(route.rawValue)")
                        }
                    }
                }
            }
            .navigationTitle("Glacier")
            .scrollContentBackground(theme.prefersOpaqueChrome ? .hidden : .automatic)
            .background(theme.prefersOpaqueChrome ? theme.well : .clear)
            .accessibilityIdentifier("hpm.shell.nav-sidebar")
        } detail: {
            NavigationStack {
                ipadDetailContent
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            SnapshotPinPill(
                                chainLabel: store.shell.pinnedChainLabel,
                                blockNumber: store.shell.pinnedBlock,
                                ageSeconds: store.shell.pinnedBlockAgeSecs,
                                connectivity: store.shell.connectivity,
                                isRefreshing: store.shell.isRefreshing,
                                locale: store.shell.locale
                            )
                        }
                        ToolbarItemGroup(placement: .topBarTrailing) {
                            Button {
                                showDisplaySettingsSheet = true
                            } label: {
                                Image(systemName: "slider.horizontal.3")
                            }
                            .hoverEffect(.highlight)

                            Button {
                                store.dispatch(.toggleInspector)
                            } label: {
                                Image(systemName: "sidebar.right")
                            }
                            .keyboardShortcut("i", modifiers: .command)
                            .hoverEffect(.highlight)
                        }
                    }
            }
        }
        // Flattened single opaque `surface` inspector plate (zero nested Russian-doll cards — Fable 5.2 C7!)
        .inspector(
            isPresented: Binding(
                get: { store.shell.inspectorVisible },
                set: { desired in
                    if desired != store.shell.inspectorVisible {
                        store.dispatch(.toggleInspector)
                    }
                }
            )
        ) {
            ScrollView {
                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    Text("Provenance inspector")
                        .glacierText(.title)
                        .foregroundStyle(theme.ink)

                    WalletVerificationCardView(
                        verification: store.review.walletVerification,
                        planIdHex6: store.review.planId,
                        approvalDigestHex6: store.review.approvalDigestHex6,
                        chainLabel: store.review.chainLabel,
                        maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay,
                        compact: true
                    )

                    // Gate Unsigned JSON strictly on authoritative `ExportAuthorization` (`P1-03`)!
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Unsigned JSON")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                        if store.review.exportAuthorization.canExportUnsignedJson,
                           !store.review.unsignedPayloadJson.isEmpty {
                            Text(store.review.unsignedPayloadJson)
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink)
                                .padding(GlacierSpacing.xs)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                        } else {
                            Text(store.review.exportAuthorization.blockReason ?? "Unsigned JSON is locked until live-fork REVM simulation certifies this execution.")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                                .padding(GlacierSpacing.xs)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                        }
                    }
                    .padding(.top, GlacierSpacing.xs)
                    .glacierHairlineTop()
                }
                .padding(GlacierSpacing.md)
            }
            .background(theme.surface)
            .overlay(alignment: .leading) {
                Rectangle().fill(theme.lineHair).frame(width: theme.isIncreasedContrast ? 1.5 : 1.0)
            }
            .accessibilityIdentifier("hpm.railmap.inspector")
        }
        .tint(theme.accentSystem)
    }

    @ViewBuilder
    private var ipadDetailContent: some View {
        switch store.shell.selectedRoute {
        case .review:
            IOSReviewScreen(
                store: store,
                liveActivities: liveActivities,
                onOpenSettings: { showDisplaySettingsSheet = true }
            )
        case .fleet, .strata, .history:
            IOSFleetScreen(store: store)
        case .score, .railMap:
            IOSScoreScreen(store: store)
        case .sentinel, .sagas:
            IOSProtectionScreen(store: store, liveActivities: liveActivities)
        }
    }
}

/// Applies opaque collapse background on sheets ONLY when Reduce Transparency / Increase Contrast / CVD+ is active;
/// otherwise lets iOS render its native sheet chrome without extra fixed tint films.
private struct OpaqueCollapseSheetBackground: ViewModifier {
    let prefersOpaque: Bool
    let surface: Color

    func body(content: Content) -> some View {
        if prefersOpaque {
            content.presentationBackground(surface)
        } else {
            content
        }
    }
}

/// Applies iOS 26 floating tab bar minimize-on-scroll behavior with graceful iOS 18 fallback.
private struct FloatingTabBarMinimizeModifier: ViewModifier {
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            content.tabBarMinimizeBehavior(.onScrollDown)
        } else {
            content
        }
        #else
        content
        #endif
    }
}
