import AppKit
import HpmGlacierKit
import SwiftUI

/// Payload used by macOS multi-window scenes (`WindowGroup(for: DetachedWorkbench.self)`).
public struct DetachedWorkbench: Codable, Hashable, Sendable {
    public let route: HpmRoute

    public init(route: HpmRoute) {
        self.route = route
    }
}

@main
struct HpmMacApp: App {
    @State private var store = HpmCoreStore()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("Glacier Ledger") {
            MacShellView(store: store)
                .glacierThemed(
                    schemeOverride: store.shell.themeMode.preferredColorScheme,
                    contrastOverride: store.shell.contrastMode,
                    cvdOverride: store.shell.cvdMode,
                    disableMotion: store.testConfig.disableMotion,
                    motionPhase: store.testConfig.motionPhase
                )
                .frame(minWidth: 1080, minHeight: 700)
                .task {
                    configureAmbientSync()
                    store.startLiveClockIfUnfrozen()
                }
                .onOpenURL { url in
                    store.handleDeepLink(url)
                }
                .onContinueUserActivity(HpmActivityType.reviewPlan.rawValue) { store.handleUserActivity($0) }
                .onContinueUserActivity(HpmActivityType.signHandoff.rawValue) { store.handleUserActivity($0) }
                .onContinueUserActivity(HpmActivityType.triageSentinel.rawValue) { store.handleUserActivity($0) }
                .onContinueUserActivity(HpmActivityType.trackSaga.rawValue) { store.handleUserActivity($0) }
                .onContinueUserActivity(HpmActivityType.inspectStrata.rawValue) { store.handleUserActivity($0) }
                .onContinueUserActivity(HpmActivityType.editScore.rawValue) { store.handleUserActivity($0) }
                .userActivity(store.currentHandoffPayload().activityType.rawValue) { activity in
                    let payload = store.currentHandoffPayload()
                    activity.title = payload.title
                    activity.isEligibleForHandoff = true
                    let info = payload.toSanitizedUserInfo()
                    activity.userInfo = info
                    activity.requiredUserInfoKeys = Set(info.keys)
                }
        }
        .windowStyle(.titleBar)
        .windowToolbarStyle(.unified(showsTitle: true))
        .commands {
            glacierCommands
        }

        // Multi-window detached workbenches sharing the single authoritative HpmCoreStore (ADR-031 / SPEC-17 §1.3 A)
        WindowGroup("Detached Workbench", id: "detached-workbench", for: DetachedWorkbench.self) { $value in
            let route = value?.route ?? .score
            MacDetachedWorkbenchView(store: store, route: route)
                .glacierThemed(
                    schemeOverride: store.shell.themeMode.preferredColorScheme,
                    contrastOverride: store.shell.contrastMode,
                    cvdOverride: store.shell.cvdMode,
                    disableMotion: store.testConfig.disableMotion,
                    motionPhase: store.testConfig.motionPhase
                )
                .frame(minWidth: 760, minHeight: 540)
        }

        // Menu Bar Extra live portfolio & Sentinel heartbeat popover (340pt wide, SPEC-16 §5.2.1)
        MenuBarExtra {
            MacMenuBarPopoverView(store: store)
                .glacierThemed(
                    schemeOverride: store.shell.themeMode.preferredColorScheme,
                    contrastOverride: store.shell.contrastMode,
                    cvdOverride: store.shell.cvdMode,
                    disableMotion: store.testConfig.disableMotion,
                    motionPhase: store.testConfig.motionPhase
                )
        } label: {
            Label {
                Text("Glacier Ledger")
            } icon: {
                Image("hpm.brand.alpine-peak")
                    .renderingMode(.template)
            }
        }
        .menuBarExtraStyle(.window)
    }

    @CommandsBuilder
    private var glacierCommands: some Commands {
        CommandGroup(after: .sidebar) {
            Button("Command Palette…") {
                store.dispatch(.setCommandPalette(!store.shell.commandPalettePresented))
            }
            .keyboardShortcut("k", modifiers: .command)

            Button("Toggle Inspector") {
                store.dispatch(.toggleInspector)
            }
            .keyboardShortcut("i", modifiers: .command)

            Button("Toggle Privacy Redaction") {
                store.dispatch(.togglePrivacy)
            }
            .keyboardShortcut("p", modifiers: [.command, .shift])

            Divider()

            ForEach(HpmRoute.allCases) { route in
                let digit = KeyEquivalent(String(route.keyboardIndex).first ?? "1")
                Button(route.title) {
                    store.dispatch(.selectRoute(route))
                }
                .keyboardShortcut(digit, modifiers: .command)
            }
        }

        CommandMenu("View") {
            Picker(
                "Appearance",
                selection: Binding(
                    get: { store.shell.themeMode },
                    set: { store.dispatch(.setTheme($0)) }
                )
            ) {
                Text("System").tag(HpmThemeMode.system)
                Text("Light · Parchment").tag(HpmThemeMode.light)
                Text("Dark · Obsidian-Plum").tag(HpmThemeMode.dark)
            }

            Divider()

            Toggle(
                "CVD+ Palette & Patterns",
                isOn: Binding(
                    get: { store.shell.cvdMode == .plus },
                    set: { store.dispatch(.setCvd($0 ? .plus : .off)) }
                )
            )

            Toggle(
                "Increase Contrast (Opaque Chrome)",
                isOn: Binding(
                    get: { store.shell.contrastMode == .more },
                    set: { store.dispatch(.setContrast($0 ? .more : .standard)) }
                )
            )

            Toggle(
                "Redact Financial Amounts (••••)",
                isOn: Binding(
                    get: { store.shell.privacyMode.isRedacted },
                    set: { _ in store.dispatch(.togglePrivacy) }
                )
            )

            Divider()

            Picker(
                "Numeric Locale",
                selection: Binding(
                    get: { store.shell.locale },
                    set: { store.dispatch(.setLocale($0)) }
                )
            ) {
                Text("en-US (1,234.56)").tag(GlacierLocale.enUS)
                Text("de-CH (1’234.56)").tag(GlacierLocale.deCH)
                Text("pseudo (+40%)").tag(GlacierLocale.pseudo)
            }

            Divider()

            Picker(
                "Review Scenario",
                selection: Binding(
                    get: { store.review.simulationScenario },
                    set: { store.dispatch(.selectReviewScenario($0)) }
                )
            ) {
                ForEach(ReviewSlice.ReviewScenarioPreset.allCases, id: \.self) { preset in
                    Text(preset.rawValue).tag(preset)
                }
            }

            Button(store.shell.connectivity == .offline503 ? "Simulate Online" : "Simulate Offline (503)") {
                store.dispatch(.setConnectivity(store.shell.connectivity == .offline503 ? .online : .offline503))
            }

            Button("Welcome & Onboarding…") {
                store.dispatch(.setOnboardingPresented(true))
            }

            Divider()

            Button("Detach Current Window") {
                openWindow(id: "detached-workbench", value: DetachedWorkbench(route: store.shell.selectedRoute))
            }
        }

        CommandMenu("Execution") {
            Button("Compile HCL Strategy") {
                store.dispatch(.updateHclSource(store.score.source))
            }
            .keyboardShortcut(.return, modifiers: .command)

            Button("Plan & Local REVM Simulate") {
                store.dispatch(.runLocalSimulation)
                store.dispatch(.selectRoute(.review))
            }
            .keyboardShortcut(.return, modifiers: [.command, .shift])

            Divider()

            Button("Hand Off Signing to iPhone…") {
                store.dispatch(.selectRoute(.review))
                store.dispatch(.presentSigningSheet(true))
            }
            .keyboardShortcut("h", modifiers: [.command, .shift])
            .disabled(!store.review.signGate.isArmed)

            Button("Copy Unsigned Payload JSON") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(store.review.unsignedPayloadJson, forType: .string)
            }
            .keyboardShortcut("c", modifiers: [.command, .shift])
            .disabled(!store.review.signGate.isArmed)

            Divider()

            Button("Detach Strategy Score Window") {
                openWindow(id: "detached-workbench", value: DetachedWorkbench(route: .score))
            }
            Button("Detach Rail Map Window") {
                openWindow(id: "detached-workbench", value: DetachedWorkbench(route: .railMap))
            }
            Button("Detach Sentinel Shield Window") {
                openWindow(id: "detached-workbench", value: DetachedWorkbench(route: .sentinel))
            }
        }
    }

    private func configureAmbientSync() {
        store.onAmbientSync = { snapshot in
            let sev = snapshot.sentinel.highestSeverity
            let tone: HpmAmbientTone = sev >= 3 ? .critical : (sev >= 1 ? .caution : .sealed)
            let label = sev >= 3 ? "Threat" : (sev >= 1 ? "1 Caution" : "Shield OK")
            let glyph = sev >= 3 ? "hpm.status.critical" : (sev >= 1 ? "hpm.status.caution" : "hpm.status.succeeded")
            let usdc = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalRealizableUnits, scale: 2, symbol: "USDC", locale: snapshot.shell.locale
            )
            let delta = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalDelta24hUnits, scale: 2, symbol: "USDC", showPlus: true, locale: snapshot.shell.locale
            )
            let widget = WidgetSnapshotV1(
                schemaVersion: 1,
                generatedAtUnixMs: snapshot.shell.nowUnixMs,
                staleAfterUnixMs: snapshot.shell.nowUnixMs + 900_000,
                privacyRedacted: snapshot.shell.privacyMode.isRedacted,
                baseCurrency: snapshot.shell.baseCurrency,
                netRealizableByCurrency: ["USDC": usdc, "ETH": "134.1280 ETH", "cbBTC": "4.6142 cbBTC"],
                delta24hByCurrency: ["USDC": delta, "ETH": "+0.3880 ETH", "cbBTC": "+0.0134 cbBTC"],
                firnRatioBps: 10_000,
                iceRatioBps: UInt32(max(0, 10_000 - snapshot.fleet.fleetGapBps)),
                exitGapBps: UInt32(max(0, snapshot.fleet.fleetGapBps)),
                minHealthFactorBps: UInt32(max(0, snapshot.fleet.minHealthFactorBps)),
                policyFloorHfBps: 15_000,
                shieldStatusLabel: label,
                shieldGlyphId: glyph,
                shieldTone: tone,
                pinnedBlockLabel: GlacierNumberFormatter.formatBlockPin(snapshot.shell.pinnedBlock, locale: snapshot.shell.locale),
                blockAgeLabel: "\(snapshot.shell.pinnedChainLabel) · \(snapshot.shell.pinnedBlockAgeSecs)s",
                activeSagaCount: snapshot.sagas.activeSagas.count,
                nextSagaEtaLabel: snapshot.sagas.activeSagas.first.map { GlacierNumberFormatter.formatCountdown(seconds: $0.etaP50Secs) },
                digestItems: WidgetSnapshotV1.placeholder.digestItems,
                chainFeeds: WidgetSnapshotV1.placeholder.chainFeeds,
                parkedSagaRoute: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.compactRoute,
                parkedSagaDayLabel: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked }).flatMap { s in
                    s.dayRingCurrentDay.flatMap { cur in s.dayRingTotalDays.map { "Day \(cur)/\($0)" } }
                },
                parkedSagaDayCurrent: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.dayRingCurrentDay,
                parkedSagaDayTotal: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.dayRingTotalDays
            )
            HpmAppGroupStore.writeWidgetSnapshot(widget)
        }
    }
}
