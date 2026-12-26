import HpmGlacierKit
import SwiftUI

/// macOS Fleet / Portfolio Ledger Wall (`hpm.fleet.*`, modeled on `ui-v3/fleet-1440.png`).
/// - Calm dark `glacierField` header banner with Realizable NAV, Accounting mark, Mark-to-exit gap,
///   and transparent **in-transit / awaiting Wave 1** breakdown (so active bridges NEVER visually drop NAV!).
/// - Chain filter placed **directly above the table it filters** (removed from top toolbar!).
/// - **Still Water** interaction freeze (`StillWaterListModifier`: freezes row reorders & wash flashes on drag/scroll,
///   quiet `"N moves pending"` pill, settles `800ms` after release in one `motion.smooth` move, `20s` idle fade!).
/// - Shared **`LogExitGapRulerView`** (`1bp–100%`) inline in the `Exit gap` column + Light `1.5pt` `saffronInk` stroke on dots!
struct FleetWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    @State private var sortOrder: [KeyPathComparator<FleetPositionRow>] = [
        KeyPathComparator(\.realizableUnits, order: .reverse)
    ]
    @State private var stillWater = StillWaterController()

    private var liveSortedRows: [FleetPositionRow] {
        store.fleet.filteredRows.sorted(using: sortOrder)
    }

    private var displayedRows: [FleetPositionRow] {
        stillWater.stabilizedRows(liveSortedRows)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Calm dark `glacierField` header matching `fleet-1440.png`
            HStack(alignment: .center, spacing: GlacierSpacing.xl) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Portfolio Fleet")
                        .glacierText(.pageTitle)
                        .foregroundStyle(theme.onGlacierField)
                    let chainCount = Set(store.fleet.rows.map(\.chainName)).count
                    Text("\(store.fleet.rows.count) positions on \(chainCount) chains · \(store.shell.operatingMode.badgeLabel)")
                        .glacierText(.body)
                        .foregroundStyle(theme.onGlacierField.opacity(0.76))
                }
                Spacer()
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(store.fleet.isPartialTotal ? "Realizable NAV (partial)" : "Realizable NAV")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.onGlacierField.opacity(0.70))
                        if store.fleet.isPartialTotal {
                            Text("Exit unpriced rows excluded")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.onGlacierField.opacity(0.85))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(theme.onGlacierField.opacity(0.16)))
                        }
                    }
                    FormattedAmountText(
                        rawUnits: store.fleet.totalRealizableUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        availability: store.fleet.rows.isEmpty ? .unpriced : (store.fleet.isPartialTotal ? .incomplete : .priced),
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .figure
                    )
                }
                Rectangle()
                    .fill(theme.onGlacierField.opacity(0.18))
                    .frame(width: 1, height: 42)
                VStack(alignment: .leading, spacing: 4) {
                    VStack(alignment: .leading, spacing: 0) {
                        Text("Accounting mark")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.onGlacierField.opacity(0.68))
                        PrivacyRedactedText(
                            GlacierNumberFormatter.formatSignedScaled(
                                store.fleet.totalMarkUnits,
                                scale: 2,
                                symbol: store.fleet.baseCurrency,
                                locale: store.shell.locale
                            ),
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .labelSemibold,
                            color: theme.onGlacierField
                        )
                    }
                    VStack(alignment: .leading, spacing: 0) {
                        Text("Mark-to-exit gap")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.onGlacierField.opacity(0.68))
                        Text(GlacierNumberFormatter.formatBps(store.fleet.fleetGapBps, locale: store.shell.locale))
                            .glacierText(.hash)
                            .foregroundStyle(theme.onGlacierField)
                    }
                }
            }
            .padding(.horizontal, GlacierSpacing.lg)
            .padding(.vertical, GlacierSpacing.md)
            .frame(maxWidth: .infinity)
            .background(theme.glacierField)
            .overlay(alignment: .bottom) {
                if theme.colorScheme == .dark {
                    Rectangle().fill(theme.glacier.opacity(0.50)).frame(height: 1)
                }
            }
            .environment(\.colorScheme, .dark)

            // KPI strip + transparent in-transit / awaiting Wave 1 breakdown (`hpm.fleet.kpi-strip`)
            HStack(spacing: GlacierSpacing.xl) {
                kpiItem("24h delta") {
                    FormattedAmountText(
                        rawUnits: store.fleet.totalDelta24hUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        showPlus: true,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .bodySemibold
                    )
                }
                kpiItem("In transit (bridge)") {
                    HStack(spacing: 5) {
                        GlacierStatusGlyphView(.bridgeAttested, size: 12, color: theme.signalInk)
                        PrivacyRedactedText(
                            GlacierNumberFormatter.formatSignedScaled(
                                store.fleet.inTransitUnits,
                                scale: 2,
                                symbol: store.fleet.baseCurrency,
                                showPlus: true,
                                locale: store.shell.locale
                            ),
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .hash,
                            color: theme.ink
                        )
                    }
                }
                kpiItem("Awaiting Wave 1") {
                    HStack(spacing: 5) {
                        GlacierStatusGlyphView(.awaitingApproval, size: 12, color: theme.signalInk)
                        PrivacyRedactedText(
                            GlacierNumberFormatter.formatSignedScaled(
                                store.fleet.awaitingWave1Units,
                                scale: 2,
                                symbol: store.fleet.baseCurrency,
                                showPlus: true,
                                locale: store.shell.locale
                            ),
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .hash,
                            color: theme.ink
                        )
                    }
                }
                kpiItem("Total incl. in-transit") {
                    FormattedAmountText(
                        rawUnits: store.fleet.combinedWithInTransitUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .bodySemibold
                    )
                }
                kpiItem("Min health factor") {
                    HealthFactorGaugeView(healthFactorBps: store.fleet.minHealthFactorBps, compact: true)
                        .frame(width: 126)
                }
                Spacer()
                if stillWater.isAmbientIdle {
                    Text("Resting")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }
            }
            .padding(.horizontal, GlacierSpacing.lg)
            .padding(.vertical, GlacierSpacing.sm)
            .background(theme.surface)
            .overlay(alignment: .bottom) {
                Rectangle().fill(theme.lineHair).frame(height: 1)
            }
            .accessibilityIdentifier("hpm.fleet.kpi-strip")

            // "Needs your review" exception queue (`hpm.fleet.needs-you-queue`)
            if !store.fleet.needsYouRows.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: GlacierSpacing.sm) {
                        ForEach(store.fleet.needsYouRows) { item in
                            HStack(spacing: GlacierSpacing.xs) {
                                GlacierStatusGlyphView(item.statusSymbol, size: 14)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.name)
                                        .glacierText(.labelSemibold)
                                        .foregroundStyle(theme.ink)
                                    Text(item.attentionReason ?? item.statusLabel)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink2)
                                }
                                Button("Silence 1h") {
                                    store.dispatch(.silenceFleetRow(item.id))
                                }
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.saffronInk)
                                .buttonStyle(.plain)
                                .padding(.leading, 4)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                            .overlay(
                                RoundedRectangle(cornerRadius: GlacierRadius.input)
                                    .strokeBorder(
                                        theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder,
                                        lineWidth: theme.colorScheme == .light ? 1.5 : 1.0
                                    )
                            )
                        }
                    }
                    .padding(.horizontal, GlacierSpacing.lg)
                    .padding(.top, GlacierSpacing.sm)
                }
                .accessibilityIdentifier("hpm.fleet.needs-you-queue")
            }

            // Table filter bar directly ABOVE the table it filters (matching `fleet-1440.png`!)
            HStack(spacing: GlacierSpacing.sm) {
                Text("All positions")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)

                TextField(
                    "Filter wallet, protocol, chain…",
                    text: Binding(
                        get: { store.fleet.searchQuery },
                        set: { store.dispatch(.setFleetSearch($0)) }
                    )
                )
                .textFieldStyle(.roundedBorder)
                .frame(width: 240)

                Spacer()

                Picker(
                    "Chain",
                    selection: Binding(
                        get: { store.fleet.chainFilter },
                        set: { store.dispatch(.setFleetChainFilter($0)) }
                    )
                ) {
                    Text("All").tag("All")
                    Text("Ethereum").tag("Ethereum")
                    Text("Base").tag("Base")
                    Text("Optimism").tag("Optimism")
                    Text("Arbitrum").tag("Arbitrum")
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 340)

                Text("\(displayedRows.count) matching")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
            }
            .padding(.horizontal, GlacierSpacing.lg)
            .padding(.vertical, GlacierSpacing.sm)

            // Sortable macOS native Table stabilized by Still Water (`hpm.fleet.table`)
            Table(
                displayedRows,
                selection: Binding(
                    get: { store.fleet.selectedRowId },
                    set: {
                        stillWater.noteUserActivity()
                        store.dispatch(.selectFleetRow($0))
                    }
                ),
                sortOrder: $sortOrder
            ) {
                TableColumn("Position", value: \.name) { row in
                    HStack(spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(row.statusSymbol, size: theme.isCvdPlus ? 18 : 14)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(row.name)
                                .glacierText(.bodyMedium)
                                .foregroundStyle(theme.ink)
                            Text("\(row.protocolName) · \(row.holderShort)")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                    }
                }
                .width(min: 190, ideal: 230)

                TableColumn("Chain", value: \.chainName) { row in
                    Text(row.chainName)
                        .glacierText(.body)
                        .foregroundStyle(theme.ink2)
                }
                .width(min: 76, ideal: 90)

                TableColumn("Realizable exit", value: \.realizableUnits) { row in
                    FormattedAmountText(
                        rawUnits: row.realizableUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        availability: row.availability,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .bodyMedium
                    )
                    .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .width(min: 126, ideal: 146)

                TableColumn("24h delta", value: \.delta24hUnits) { row in
                    FormattedAmountText(
                        rawUnits: row.delta24hUnits,
                        scale: 2,
                        symbol: store.fleet.baseCurrency,
                        showPlus: true,
                        availability: row.availability == .exitUnavailable ? .unpriced : .priced,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .hash
                    )
                    .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .width(min: 110, ideal: 130)

                TableColumn("Exit gap (1bp–100%)", value: \.exitGapBps) { row in
                    if row.availability == .exitUnavailable {
                        Text("—")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink3)
                            .frame(maxWidth: .infinity, alignment: .trailing)
                    } else {
                        HStack(spacing: 6) {
                            LogExitGapRulerView(
                                gapBps: row.exitGapBps,
                                limitBps: 250,
                                locale: store.shell.locale,
                                redacted: store.shell.privacyMode.isRedacted,
                                compact: true,
                                accessibilityId: nil
                            )
                            .frame(width: 72)
                            Text("\(row.exitGapBps)bp")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink)
                                .frame(width: 38, alignment: .trailing)
                        }
                    }
                }
                .width(min: 120, ideal: 126)

                TableColumn("Health", value: \.healthFactorBps) { row in
                    Text(row.healthFactorDisplay)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .width(min: 56, ideal: 68)

                TableColumn("Status", value: \.statusLabel) { row in
                    StatusPillView(symbol: row.statusSymbol, label: row.statusLabel, compact: true)
                }
                .width(min: 106, ideal: 124)
            }
            .glacierStillWater(controller: stillWater, rowIds: liveSortedRows.map(\.id))
            .accessibilityIdentifier("hpm.fleet.table")
            .padding(.horizontal, GlacierSpacing.lg)

            // Exit Friction Gap Map strip (`hpm.fleet.gap-map`) with mandatory Light 1.5pt saffronInk outline
            exitFrictionGapMap
                .padding(.horizontal, GlacierSpacing.lg)
                .padding(.vertical, GlacierSpacing.sm)
        }
        .background(theme.canvas)
    }

    private var exitFrictionGapMap: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Exit friction across positions (log gap vs. realizable size)")
                    .glacierText(.label)
                    .foregroundStyle(theme.ink2)
                Spacer()
                Text("250 bps default cap · 100% opaque")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
            }
            Canvas { ctx, size in
                ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(theme.surface))
                let rows = store.fleet.rows
                var maxVal: Int64 = 1
                for row in rows where row.availability == .priced && row.realizableUnits > 0 {
                    if row.realizableUnits > maxVal {
                        maxVal = row.realizableUnits
                    }
                }

                // Soft baseline cap guide (250 bps)
                let capPos = CGFloat(GlacierLogScale.logExitGapPositionBps(250)) / 10_000.0
                let capY = size.height - 12 - (size.height - 24) * capPos
                var capLine = Path()
                capLine.move(to: CGPoint(x: 12, y: capY))
                capLine.addLine(to: CGPoint(x: size.width - 12, y: capY))
                ctx.stroke(capLine, with: .color(theme.saffronInk.opacity(0.65)), style: StrokeStyle(lineWidth: 1, dash: [4, 3]))

                let selectedId = store.fleet.selectedRowId
                let plotWidth = size.width - 44
                let plotHeight = size.height - 24
                let maxValFloat = CGFloat(maxVal)
                var nominalDots = Path()
                var cautionDots = Path()
                var criticalDots = Path()

                for row in rows where row.availability == .priced && row.realizableUnits > 0 {
                    let x = 22 + plotWidth * CGFloat(row.realizableUnits) / maxValFloat
                    let logPos = CGFloat(GlacierLogScale.logExitGapPositionBps(UInt32(max(0, row.exitGapBps)))) / 10_000.0
                    let y = size.height - 12 - plotHeight * logPos
                    let r: CGFloat = row.id == selectedId ? 6.5 : 4.5
                    let dotRect = CGRect(x: x - r, y: y - r, width: r * 2, height: r * 2)
                    if row.exitGapBps > 250 {
                        criticalDots.addEllipse(in: dotRect)
                    } else if row.exitGapBps > 50 {
                        cautionDots.addEllipse(in: dotRect)
                    } else {
                        nominalDots.addEllipse(in: dotRect)
                    }
                }

                if !nominalDots.isEmpty {
                    ctx.fill(nominalDots, with: .color(theme.lagoonMark))
                    ctx.stroke(nominalDots, with: .color(theme.lagoonInk), lineWidth: 1.0)
                }
                if !cautionDots.isEmpty {
                    ctx.fill(cautionDots, with: .color(theme.saffronMark))
                    ctx.stroke(cautionDots, with: .color(theme.saffronInk), lineWidth: theme.colorScheme == .light ? 1.5 : 1.0)
                }
                if !criticalDots.isEmpty {
                    ctx.fill(criticalDots, with: .color(theme.garnetMark))
                    ctx.stroke(criticalDots, with: .color(theme.garnetInk), lineWidth: 1.0)
                }
            }
            .frame(height: 68)
            .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.input))
            .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
        }
        .accessibilityIdentifier("hpm.fleet.gap-map")
    }

    private func kpiItem<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
            content()
        }
    }
}
