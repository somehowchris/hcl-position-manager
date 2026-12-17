import HpmGlacierKit
import SwiftUI
import UIKit

/// Unified iOS/iPadOS **Positions** destination (`Fleet` | `Strata` | `History`, eliminating `More`!).
/// - Transparent **in-transit / awaiting Wave 1** breakdown so active bridges never drop Net Realizable visually.
/// - **`StillWaterListModifier`** freezing row reorders on drag/scroll (`"N moves pending"`, `800ms` settle, `20s` idle fade).
/// - Shared **`LogExitGapRulerView`** (`1bp–100%`) inline on Fleet rows & detail sheet.
/// - 3-segment **`StrataReturnMicrobarView`** (omitting `< 2pt` slivers) in Strata mode & detail sheet.
/// - Safe non-custodial `.swipeActions` (`Pin`, `Strata`, `Silence 1h` — NEVER swipe-to-sign!).
struct IOSFleetScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    enum SubView: String, CaseIterable, Identifiable {
        case fleet = "Fleet"
        case strata = "Strata"
        case history = "History"
        var id: String { rawValue }
    }

    @State private var activeSubView: SubView = .fleet
    @State private var inspectedStrataPosition: FleetPositionRow?
    @State private var stillWater = StillWaterController()

    private var displayedRows: [FleetPositionRow] {
        stillWater.stabilizedRows(store.fleet.filteredRows)
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Positions view", selection: $activeSubView) {
                ForEach(SubView.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, GlacierSpacing.md)
            .padding(.vertical, GlacierSpacing.xs)
            .background(theme.canvas)

            switch activeSubView {
            case .fleet:
                fleetList
            case .strata:
                strataList
            case .history:
                historyList
            }
        }
        .background(theme.canvas)
        .navigationTitle("Positions")
        .onAppear { syncSubViewFromRoute(store.shell.selectedRoute) }
        .onChange(of: store.shell.selectedRoute) { _, route in
            syncSubViewFromRoute(route)
        }
        .sheet(item: $inspectedStrataPosition) { row in
            NavigationStack {
                IOSStrataDetailSheet(store: store, focusRow: row)
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    private func syncSubViewFromRoute(_ route: HpmRoute) {
        switch route {
        case .strata: activeSubView = .strata
        case .history: activeSubView = .history
        default: activeSubView = .fleet
        }
    }

    private var fleetList: some View {
        List {
            // Editorial Net Realizable + transparent in-transit / awaiting Wave 1 breakdown
            Section {
                VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                    Text("Net realizable exit")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                    FormattedAmountText(
                        rawUnits: store.fleet.totalRealizableUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        availability: store.fleet.isPartialTotal ? .incomplete : .priced,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .figure
                    )
                    HStack {
                        FormattedAmountText(
                            rawUnits: store.fleet.totalDelta24hUnits,
                            scale: 2,
                            symbol: store.fleet.baseCurrency,
                            showPlus: true,
                            locale: store.shell.locale,
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .hash
                        )
                        Spacer()
                        Text("Gap \(GlacierNumberFormatter.formatBps(store.fleet.fleetGapBps, locale: store.shell.locale))")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink3)
                    }

                    // Transparent bridge accounting (never drops Net Realizable mid-bridge!)
                    if store.fleet.inTransitUnits > 0 || store.fleet.awaitingWave1Units > 0 {
                        Divider().overlay(theme.lineHair)
                        HStack {
                            Label("In bridge transit", image: "hpm.status.bridge-attested")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                            Spacer()
                            PrivacyRedactedText(
                                GlacierNumberFormatter.formatSignedScaled(
                                    store.fleet.inTransitUnits,
                                    scale: 2,
                                    symbol: store.fleet.baseCurrency,
                                    showPlus: true,
                                    locale: store.shell.locale
                                ),
                                redacted: store.shell.privacyMode.isRedacted,
                                role: .axisTick,
                                color: theme.ink
                            )
                        }
                        HStack {
                            Label("Awaiting Wave 1", image: "hpm.status.awaiting-approval")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                            Spacer()
                            PrivacyRedactedText(
                                GlacierNumberFormatter.formatSignedScaled(
                                    store.fleet.awaitingWave1Units,
                                    scale: 2,
                                    symbol: store.fleet.baseCurrency,
                                    showPlus: true,
                                    locale: store.shell.locale
                                ),
                                redacted: store.shell.privacyMode.isRedacted,
                                role: .axisTick,
                                color: theme.ink
                            )
                        }
                    }

                    HealthFactorGaugeView(healthFactorBps: store.fleet.minHealthFactorBps)
                        .padding(.top, 4)
                }
                .padding(.vertical, 6)
                .listRowBackground(theme.surface)
                .accessibilityIdentifier("hpm.fleet.kpi-strip")
            }

            // "Needs your review" exception queue
            if !store.fleet.needsYouRows.isEmpty {
                Section("Needs your review") {
                    ForEach(store.fleet.needsYouRows) { row in
                        HStack(spacing: GlacierSpacing.sm) {
                            GlacierStatusGlyphView(row.statusSymbol, size: theme.statusGlyphSize)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.name)
                                    .glacierText(.bodyMedium)
                                    .foregroundStyle(theme.ink)
                                Text(row.attentionReason ?? row.statusLabel)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink2)
                            }
                            Spacer()
                            Text(row.chainName)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        .frame(minHeight: GlacierTouchTargets.iosPt)
                        .listRowBackground(theme.saffronWash.opacity(0.65))
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button("Silence 1h") {
                                store.dispatch(.silenceFleetRow(row.id))
                            }
                            .tint(theme.saffronInk)
                        }
                    }
                }
                .accessibilityIdentifier("hpm.fleet.needs-you-queue")
            }

            // All positions with inline LogExitGapRulerView & safe swipe actions
            Section("Positions (\(displayedRows.count))") {
                ForEach(displayedRows) { row in
                    Button {
                        stillWater.noteUserActivity()
                        inspectedStrataPosition = row
                    } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(spacing: GlacierSpacing.sm) {
                                GlacierStatusGlyphView(row.statusSymbol, size: theme.statusGlyphSize)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 4) {
                                        Text(row.name)
                                            .glacierText(.bodySemibold)
                                            .foregroundStyle(theme.ink)
                                        if row.isPinned {
                                            Text("Pinned")
                                                .glacierText(.axisTick)
                                                .foregroundStyle(theme.signalInk)
                                        }
                                    }
                                    Text("\(row.protocolName) · \(row.chainName)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                                Spacer()
                                VStack(alignment: .trailing, spacing: 2) {
                                    FormattedAmountText(
                                        rawUnits: row.realizableUnits,
                                        scale: 2,
                                        symbol: store.fleet.baseCurrency,
                                        availability: row.availability,
                                        locale: store.shell.locale,
                                        redacted: store.shell.privacyMode.isRedacted,
                                        role: .bodyMedium
                                    )
                                    Text(row.healthFactorBps > 0 ? "HF \(row.healthFactorDisplay)" : row.statusLabel)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                            }
                            if row.availability == .priced {
                                HStack(spacing: 8) {
                                    LogExitGapRulerView(
                                        gapBps: row.exitGapBps,
                                        limitBps: 250,
                                        locale: store.shell.locale,
                                        redacted: store.shell.privacyMode.isRedacted,
                                        compact: true,
                                        accessibilityId: nil
                                    )
                                    Text("\(row.exitGapBps) bp")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                        .frame(width: 44, alignment: .trailing)
                                }
                                .padding(.leading, 26)
                            }
                        }
                        .frame(minHeight: GlacierTouchTargets.iosPt)
                    }
                    .listRowBackground(theme.surface)
                    .swipeActions(edge: .leading, allowsFullSwipe: false) {
                        Button(row.isPinned ? "Unpin" : "Pin") {
                            store.dispatch(.togglePinFleetRow(row.id))
                        }
                        .tint(theme.signalInk)

                        Button("Strata") {
                            inspectedStrataPosition = row
                        }
                        .tint(theme.lagoonInk)
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button("Silence 1h") {
                            store.dispatch(.silenceFleetRow(row.id))
                        }
                        .tint(theme.saffronInk)
                    }
                    .contextMenu {
                        Button("Inspect Strata tree") { inspectedStrataPosition = row }
                        Button(row.isPinned ? "Unpin position" : "Pin position") { store.dispatch(.togglePinFleetRow(row.id)) }
                        Button("Copy holder summary") {
                            UIPasteboard.general.string = row.holderShort
                        }
                    } preview: {
                        VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                            Text(row.name).glacierText(.title).foregroundStyle(theme.ink)
                            Text("\(row.protocolName) · \(row.chainName)").glacierText(.hash).foregroundStyle(theme.ink3)
                            FirnIceBarView(
                                valuation: DualValuationDisplay(
                                    label: row.protocolName,
                                    markUnits: row.markUnits,
                                    realizableUnits: row.realizableUnits,
                                    symbol: store.fleet.baseCurrency,
                                    gapBps: row.exitGapBps,
                                    availability: row.availability
                                ),
                                locale: store.shell.locale,
                                redacted: store.shell.privacyMode.isRedacted,
                                compact: true
                            )
                        }
                        .padding(GlacierSpacing.md)
                        .frame(width: 300)
                        .background(theme.surface)
                    }
                    .accessibilityIdentifier("hpm.strata.row.\(row.id)")
                }
            }
            .accessibilityIdentifier("hpm.fleet.table")
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .glacierScrollEdgeHardTop()
        .glacierStillWater(controller: stillWater, rowIds: store.fleet.filteredRows.map(\.id))
        .searchable(
            text: Binding(
                get: { store.fleet.searchQuery },
                set: { store.dispatch(.setFleetSearch($0)) }
            ),
            prompt: "Filter protocol, chain, or position"
        )
        .refreshable {
            await store.send(.refreshSnapshot)
        }
    }

    private var strataList: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text("\u{2211} Owned realizable total")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                    FormattedAmountText(
                        rawUnits: store.strata.ownedTotalUnits,
                        scale: 2,
                        symbol: store.strata.baseCurrency,
                        availability: store.strata.hasIncompleteLeaf ? .incomplete : .priced,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .figure
                    )
                    .accessibilityIdentifier("hpm.strata.owned-total")
                    Text("\u{2248} Look-through underlying excluded from \u{2211}")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .accessibilityIdentifier("hpm.strata.lookthrough-badge")
                }
                .listRowBackground(theme.surface)
            }

            Section("Recursive claim tree (3-segment return microbar)") {
                ForEach(store.strata.visibleNodes) { node in
                    HStack(spacing: GlacierSpacing.xs) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(node.name)
                                .glacierText(node.isLookThroughOnly ? .body : .bodySemibold)
                                .foregroundStyle(node.isLookThroughOnly ? theme.ink3 : theme.ink)
                            Text(node.isLookThroughOnly ? "\u{2248} exposure" : "\(node.protocolName) · \(node.chainName)")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        .padding(.leading, CGFloat(node.depth) * 14)
                        Spacer()
                        StrataReturnMicrobarView(segments: node.composition, width: 92)
                    }
                    .frame(minHeight: GlacierTouchTargets.iosPt)
                    .listRowBackground(theme.surface)
                    .accessibilityIdentifier("hpm.strata.row.\(node.id)")
                }
            }
            .accessibilityIdentifier("hpm.strata.treegrid")
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .glacierScrollEdgeHardTop()
    }

    private var historyList: some View {
        List {
            Section("Arbitrary wallet (local eRPC)") {
                HStack(spacing: GlacierSpacing.xs) {
                    TextField(
                        "Any EVM address (0x…)",
                        text: Binding(
                            get: { store.history.queryAddress },
                            set: { store.dispatch(.updateHistoryAddress($0)) }
                        )
                    )
                    .glacierText(.code)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .onSubmit {
                        store.dispatch(.submitHistoryQuery(address: store.history.queryAddress))
                    }
                    .accessibilityIdentifier("hpm.history.address-bar")

                    Button("Analyze") {
                        store.dispatch(.submitHistoryQuery(address: store.history.queryAddress))
                    }
                    .buttonStyle(.bordered)
                    .disabled(store.history.queryStatus.isLoading)
                }
                .listRowBackground(theme.surface)

                if let err = store.history.addressValidationError {
                    Text(err)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.emberInk)
                        .listRowBackground(theme.surface)
                } else if case let .error(msg) = store.history.queryStatus {
                    Text(msg)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.emberInk)
                        .listRowBackground(theme.surface)
                } else if let completed = store.history.completedAddress {
                    Text("Showing results for \(HpmAddressValidator.shortened(completed))")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .listRowBackground(theme.surface)
                }

                VStack(alignment: .leading, spacing: 6) {
                    if store.history.queryStatus.isLoading {
                        ProgressView()
                            .tint(theme.signalInk)
                        Text("Querying local eRPC…")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    } else {
                        ProgressView(
                            value: Double(store.history.backfillCompleted),
                            total: Double(max(1, store.history.backfillTotal))
                        )
                        .tint(theme.signalInk)
                        Text("Backfill \(store.history.backfillCompleted)/\(store.history.backfillTotal) · \(store.history.backfillEtaLabel)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                }
                .accessibilityIdentifier("hpm.history.fraction-progress")
                .listRowBackground(theme.surface)
            }

            Section("Checkpoints (\(store.history.windowLabel) · zero interpolation)") {
                ForEach(store.history.points) { pt in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(pt.timestampLabel)
                                .glacierText(.labelSemibold)
                                .foregroundStyle(theme.ink)
                            Text(pt.isIncomplete ? "Unpriced gap — line broken honestly" : "Pinned per-chain")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        Spacer()
                        FormattedAmountText(
                            rawUnits: pt.realizableUnits,
                            scale: 2,
                            symbol: "USDC",
                            availability: pt.realizableUnits == nil ? .unpriced : .priced,
                            locale: store.shell.locale,
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .hash
                        )
                    }
                    .listRowBackground(theme.surface)
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .glacierScrollEdgeHardTop()
    }
}

private struct IOSStrataDetailSheet: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let focusRow: FleetPositionRow

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                FirnIceBarView(
                    valuation: DualValuationDisplay(
                        label: focusRow.protocolName,
                        markUnits: focusRow.markUnits,
                        realizableUnits: focusRow.realizableUnits,
                        symbol: store.fleet.baseCurrency,
                        gapBps: focusRow.exitGapBps,
                        availability: focusRow.availability
                    ),
                    mandateLimitBps: 250,
                    locale: store.shell.locale,
                    redacted: store.shell.privacyMode.isRedacted
                )

                Text("Claim decomposition (\u{2211} owned vs \u{2248} look-through)")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)
                    .padding(.top, GlacierSpacing.xs)
                    .glacierHairlineTop()

                ForEach(store.strata.visibleNodes) { node in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(node.name)
                                .glacierText(node.isLookThroughOnly ? .body : .bodyMedium)
                                .foregroundStyle(node.isLookThroughOnly ? theme.ink3 : theme.ink)
                            Text(node.isLookThroughOnly ? "\u{2248} exposure (excluded from \u{2211})" : "\(node.protocolName) · \(node.chainName)")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        .padding(.leading, CGFloat(node.depth) * 14)
                        Spacer()
                        StrataReturnMicrobarView(segments: node.composition, width: 96)
                    }
                    .padding(.vertical, 6)
                    .glacierHairlineTop()
                }
            }
            .padding(GlacierSpacing.md)
        }
        .background(theme.surface)
        .navigationTitle(focusRow.name)
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("hpm.strata.treegrid")
    }
}
