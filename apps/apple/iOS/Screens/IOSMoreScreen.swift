import HpmGlacierKit
import SwiftUI

/// Unified iOS/iPadOS **Score** destination (`HCL` | `Rail Map`), eliminating the old `More` tab!
/// Colors HCL keywords with `theme.hclKeyword` (mauve `#eccde2` in Dark), `focusLine` with `theme.focusLineWash` (ice wash),
/// and unverified SHA-256 strings with `theme.ink2`.
struct IOSScoreScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    enum SubView: String, CaseIterable, Identifiable {
        case hcl = "HCL Strategy"
        case railMap = "Rail Map"
        var id: String { rawValue }
    }

    @State private var activeSubView: SubView = .hcl

    var body: some View {
        VStack(spacing: 0) {
            Picker("Score view", selection: $activeSubView) {
                ForEach(SubView.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, GlacierSpacing.md)
            .padding(.vertical, GlacierSpacing.xs)
            .background(theme.canvas)

            if activeSubView == .hcl {
                let lines = store.score.source.components(separatedBy: "\n")
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: GlacierSpacing.md) {
                        HStack {
                            Text(store.score.filePath)
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                            Spacer()
                            Text("\(store.score.analysisLatencyUs) \u{00B5}s offline")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }

                        // Monochrome-by-weight read-only HCL buffer (100% opaque surface)
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(0..<lines.count, id: \.self) { idx in
                                let line = lines[idx]
                                let lineNo = idx + 1
                                let isFocused = store.score.focusLine == lineNo
                                HStack(alignment: .firstTextBaseline, spacing: 8) {
                                    Text("\(lineNo)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(isFocused ? theme.ink : theme.ink3)
                                        .frame(width: 24, alignment: .trailing)
                                    Text(line)
                                        .glacierText(.hash)
                                        .foregroundStyle(lineTint(line))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(isFocused ? theme.focusLineWash : .clear)
                                .overlay(alignment: .leading) {
                                    if isFocused {
                                        Rectangle().fill(theme.signalInk).frame(width: 2.5)
                                    }
                                }
                            }
                        }
                        .padding(.vertical, GlacierSpacing.xs)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth))
                        .accessibilityIdentifier("hpm.score.editor")

                        // Strategy diff summary
                        LazyVStack(alignment: .leading, spacing: 4) {
                            Text("Pending diff")
                                .glacierText(.labelSemibold)
                                .foregroundStyle(theme.ink2)
                            ForEach(store.score.diffLines) { line in
                                let bg: Color = {
                                    switch line.marker {
                                    case "+": return theme.lagoonWash
                                    case "-": return theme.emberWash
                                    case "~": return theme.saffronWash
                                    default: return .clear
                                    }
                                }()
                                HStack(spacing: 8) {
                                    Text("\(line.lineNumber)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                        .frame(width: 22, alignment: .trailing)
                                    Text(line.marker)
                                        .glacierText(.hash)
                                        .foregroundStyle(theme.ink2)
                                        .frame(width: 12)
                                    Text(line.text)
                                        .glacierText(.hash)
                                        .foregroundStyle(theme.ink)
                                    Spacer()
                                }
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(bg)
                            }
                        }
                        .padding(GlacierSpacing.sm)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
                    }
                    .padding(GlacierSpacing.md)
                }
                .glacierScrollEdgeHardTop()
            } else {
                ScrollView {
                    RailMapCanvasView(slice: store.railMap, redacted: store.shell.privacyMode.isRedacted) { nodeId in
                        store.dispatch(.selectRailNode(nodeId))
                    }
                    .padding(GlacierSpacing.md)
                }
                .glacierScrollEdgeHardTop()
            }
        }
        .background(theme.canvas)
        .navigationTitle("Score")
        .onAppear {
            if store.shell.selectedRoute == .railMap { activeSubView = .railMap }
        }
        .onChange(of: store.shell.selectedRoute) { _, route in
            if route == .railMap { activeSubView = .railMap }
            else if route == .score { activeSubView = .hcl }
        }
    }

    private func lineTint(_ line: String) -> Color {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { return theme.ink3 }
        if trimmed.contains("sha256:TODO") || trimmed.contains("sha256:unpinned") { return theme.ink2 }
        if ["workspace ", "module ", "intent ", "guard ", "protect ", "strategy ", "policy "].contains(where: { trimmed.hasPrefix($0) }) {
            return theme.hclKeyword
        }
        return theme.ink
    }
}

/// Unified iOS/iPadOS **Protection** destination (`Sentinel` | `Sagas`).
struct IOSProtectionScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let liveActivities: LiveActivityManager

    enum SubView: String, CaseIterable, Identifiable {
        case sentinel = "Sentinel"
        case sagas = "Sagas"
        var id: String { rawValue }
    }

    @State private var activeSubView: SubView = .sentinel

    var body: some View {
        VStack(spacing: 0) {
            Picker("Protection view", selection: $activeSubView) {
                Text("Sentinel (\(store.shell.unreadSentinelCount))").tag(SubView.sentinel)
                Text("Sagas (\(store.sagas.activeSagas.count))").tag(SubView.sagas)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, GlacierSpacing.md)
            .padding(.vertical, GlacierSpacing.xs)
            .background(theme.canvas)

            if activeSubView == .sentinel {
                IOSSentinelScreen(store: store, liveActivities: liveActivities)
            } else {
                IOSSagasScreen(store: store, liveActivities: liveActivities)
            }
        }
        .background(theme.canvas)
        .navigationTitle("Protection")
        .onAppear {
            activeSubView = (store.shell.selectedRoute == .sagas) ? .sagas : .sentinel
        }
        .onChange(of: store.shell.selectedRoute) { _, route in
            if route == .sagas { activeSubView = .sagas }
            else if route == .sentinel { activeSubView = .sentinel }
        }
    }
}

/// Dedicated iOS **Search** hub pairing live position/route search with quick access to Pairing, Onboarding & Settings.
struct IOSSearchHubScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let onOpenLinkPairing: () -> Void
    let onOpenSettings: () -> Void

    @State private var query: String = ""

    private var matchingRows: [FleetPositionRow] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return store.fleet.rows }
        return store.fleet.rows.filter {
            $0.name.lowercased().contains(q)
                || $0.protocolName.lowercased().contains(q)
                || $0.chainName.lowercased().contains(q)
        }
    }

    var body: some View {
        List {
            Section("Jump to workspace") {
                ForEach(HpmRoute.allCases) { route in
                    Button {
                        store.dispatch(.selectRoute(route))
                    } label: {
                        HStack(spacing: GlacierSpacing.sm) {
                            GlacierStatusGlyphView(route.symbol, size: 15)
                            Text(route.title)
                                .glacierText(.bodyMedium)
                                .foregroundStyle(theme.ink)
                            Spacer()
                            Text(route.primaryDestination.title)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                    }
                    .listRowBackground(theme.surface)
                }
            }

            Section("Positions (\(matchingRows.count))") {
                ForEach(matchingRows) { row in
                    Button {
                        store.dispatch(.selectFleetRow(row.id))
                        store.dispatch(.selectRoute(.fleet))
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.name).glacierText(.bodyMedium).foregroundStyle(theme.ink)
                                Text("\(row.protocolName) · \(row.chainName) · \(row.exitGapBps) bp")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink3)
                            }
                            Spacer()
                            StatusPillView(symbol: row.statusSymbol, label: row.statusLabel, compact: true)
                        }
                    }
                    .listRowBackground(theme.surface)
                }
            }

            Section("Setup & display") {
                Button("First-Run Setup (<60s)…") {
                    store.dispatch(.setOnboardingPresented(true))
                }
                .listRowBackground(theme.surface)

                Button(
                    store.handoff.hpmLink.sasCodeHex6.isEmpty
                        ? "HPM-LINK/1 Desktop Pairing…"
                        : "HPM-LINK/1 Desktop Pairing (SAS \(store.handoff.hpmLink.sasCodeHex6.uppercased()))",
                    action: onOpenLinkPairing
                )
                    .listRowBackground(theme.surface)

                Button("Display, CVD+ & Locale Settings…", action: onOpenSettings)
                    .listRowBackground(theme.surface)
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(theme.canvas)
        .searchable(text: $query, prompt: "Search positions, protocols, routes")
        .navigationTitle("Search")
    }
}

/// Display, Accessibility, Locale & `HPM-LINK/1` settings sheet (replaces legacy `More` dumping ground tab).
struct IOSMoreScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let onOpenLinkPairing: () -> Void

    var body: some View {
        List {
            Section("Cross-ecosystem continuity") {
                Button(action: onOpenLinkPairing) {
                    HStack(spacing: GlacierSpacing.sm) {
                        GlacierStatusGlyphView(store.handoff.hpmLink.isPaired ? .succeeded : .bridgePending, size: 18)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("HPM-LINK/1 Desktop Pairing")
                                .glacierText(.bodyMedium)
                                .foregroundStyle(theme.ink)
                            Text(store.handoff.hpmLink.isPaired
                                ? "Paired: \(store.handoff.hpmLink.peerDeviceName)"
                                : "Pair Linux or Windows GPUI via Noise XX QR")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        Spacer()
                        Text(store.handoff.hpmLink.sasCodeHex6.isEmpty ? "Not paired" : "SAS \(store.handoff.hpmLink.sasCodeHex6.uppercased())")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink2)
                    }
                    .frame(minHeight: GlacierTouchTargets.iosPt)
                }
                .listRowBackground(theme.surface)

                Button("Open First-Run Setup (<60s)") {
                    store.dispatch(.setOnboardingPresented(true))
                }
                .listRowBackground(theme.surface)
            }

            Section("Display & accessibility") {
                Picker(
                    "Theme",
                    selection: Binding(
                        get: { store.shell.themeMode },
                        set: { store.dispatch(.setTheme($0)) }
                    )
                ) {
                    Text("System").tag(HpmThemeMode.system)
                    Text("Light · Parchment").tag(HpmThemeMode.light)
                    Text("Dark · Obsidian-Plum").tag(HpmThemeMode.dark)
                }
                .listRowBackground(theme.surface)

                Toggle(
                    "CVD+ Palette & Patterns",
                    isOn: Binding(
                        get: { store.shell.cvdOverride == .plus },
                        set: { store.dispatch(.setCvd($0 ? .plus : nil)) }
                    )
                )
                .listRowBackground(theme.surface)

                Toggle(
                    "Increase Contrast (Opaque Chrome)",
                    isOn: Binding(
                        get: { store.shell.contrastOverride == .more },
                        set: { store.dispatch(.setContrast($0 ? .more : nil)) }
                    )
                )
                .listRowBackground(theme.surface)

                Toggle(
                    "Privacy Redaction (••••)",
                    isOn: Binding(
                        get: { store.shell.privacyMode.isRedacted },
                        set: { _ in store.dispatch(.togglePrivacy) }
                    )
                )
                .listRowBackground(theme.surface)

                Picker(
                    "Locale",
                    selection: Binding(
                        get: { store.shell.locale },
                        set: { store.dispatch(.setLocale($0)) }
                    )
                ) {
                    Text("en-US").tag(GlacierLocale.enUS)
                    Text("de-CH").tag(GlacierLocale.deCH)
                    Text("pseudo").tag(GlacierLocale.pseudo)
                }
                .listRowBackground(theme.surface)
            }

            Section("Security posture") {
                Text("Zero embedded keys (INV-CLI-06) · RPC-only data plane (ADR-001) · Zero third-party indexers.")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
                    .listRowBackground(theme.surface)
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(theme.canvas)
        .navigationTitle("Display & Pairing")
    }
}
