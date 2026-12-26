import HpmGlacierKit
import SwiftUI

/// Self-verifying O(1) lookup index for `FleetSlice.rows` by row ID (owned exclusively by `@State` on `@MainActor`).
private final class MacFleetRowLookupCache {
    private var indexById: [String: Int] = [:]
    private var lastIndexedRev: UInt64 = 0

    func resolve(selectedRowId: String?, in rows: [FleetPositionRow], fleetRev: UInt64) -> FleetPositionRow? {
        guard !rows.isEmpty else { return nil }
        guard let selectedId = selectedRowId else {
            return rows.first
        }
        if let idx = indexById[selectedId], idx < rows.count, rows[idx].id == selectedId {
            return rows[idx]
        }
        if lastIndexedRev == fleetRev {
            return rows.first
        }
        indexById.removeAll(keepingCapacity: true)
        indexById.reserveCapacity(rows.count)
        for (idx, row) in rows.enumerated() where indexById[row.id] == nil {
            indexById[row.id] = idx
        }
        lastIndexedRev = fleetRev
        if let idx = indexById[selectedId] {
            return rows[idx]
        }
        return rows.first
    }
}

/// Right `.inspector` pane flattened to ONE opaque `surface` plate with hairline-divided sections
/// (zero Russian-doll nested card framing — Fable 5.2 C7).
struct MacInspectorView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    var showCloseButton: Bool = false
    @State private var fleetRowLookup = MacFleetRowLookupCache()

    init(store: HpmCoreStore, showCloseButton: Bool = false) {
        self.store = store
        self.showCloseButton = showCloseButton
    }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.md) {
                HStack {
                    Text("Inspector")
                        .glacierText(.title)
                        .foregroundStyle(theme.ink)
                    Spacer()
                    Text(store.shell.selectedRoute.compactTitle)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 4).fill(theme.well))
                    if showCloseButton {
                        Button("Esc") {
                            store.dispatch(.toggleInspector)
                        }
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink2)
                        .buttonStyle(.plain)
                        .keyboardShortcut(.escape, modifiers: [])
                    }
                }

                switch store.shell.selectedRoute {
                case .railMap:
                    railMapInspector
                case .strata:
                    strataInspector
                case .fleet:
                    fleetInspector
                case .sentinel:
                    sentinelInspector
                case .sagas:
                    sagasInspector
                case .history:
                    historyInspector
                case .score:
                    scoreInspector
                default:
                    reviewInspector
                }
            }
            .padding(GlacierSpacing.md)
        }
        .background(theme.surface)
        .overlay(alignment: .leading) {
            Rectangle().fill(theme.lineHair).frame(width: theme.isIncreasedContrast ? 1.5 : 1.0)
        }
        .accessibilityIdentifier("hpm.railmap.inspector")
    }

    private var reviewInspector: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
            WalletVerificationCardView(
                verification: store.review.walletVerification,
                planIdHex6: store.review.planId,
                approvalDigestHex6: store.review.approvalDigestHex6,
                chainLabel: store.review.chainLabel,
                maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay,
                compact: true
            )

            inspectorCard(title: "Certificate provenance") {
                kvRow("Mode", store.shell.operatingMode.badgeLabel)
                kvRow("Origin", store.review.reviewOrigin.badgeLabel)
                kvRow("Execution ID", store.review.executionId.isEmpty ? "—" : store.review.executionId)
                kvRow("Plan ID (internal)", store.review.planId.isEmpty ? "—" : store.review.planId)
                kvRow("Approval digest", store.review.approvalDigestHex6.isEmpty ? "—" : store.review.approvalDigestHex6)
                kvRow("Holder", store.review.holderDisplay)
                kvRow("Recipient", store.review.recipientDisplay)
                kvRow("Nonce", "#\(store.review.nonce)")
                kvRow(
                    "Pinned block",
                    store.review.pinnedBlock > 0
                        ? GlacierNumberFormatter.formatBlockPin(store.review.pinnedBlock, locale: store.shell.locale)
                        : "—"
                )
                kvRow("Block hash", store.review.pinnedBlockHashShort)
            }

            // Strictly gate unsigned payload JSON on `exportAuthorization.canExportUnsignedJson` (`P1-03`).
            inspectorCard(title: "Unsigned EIP-1559 / SafeTx JSON") {
                if store.review.exportAuthorization.canExportUnsignedJson && !store.review.unsignedPayloadJson.isEmpty {
                    Text(store.review.unsignedPayloadJson)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink)
                        .textSelection(.enabled)
                        .padding(GlacierSpacing.xs)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 6).fill(theme.well))
                } else {
                    Text(store.review.exportAuthorization.blockReason ?? "Unsigned payload locked until certified in live mode.")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(GlacierSpacing.xs)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 6).fill(theme.well))
                }
            }
        }
    }

    private var fleetInspector: some View {
        Group {
            if let row = fleetRowLookup.resolve(
                selectedRowId: store.fleet.selectedRowId,
                in: store.fleet.rows,
                fleetRev: store.sliceRevs.fleetRev
            ) {
                inspectorCard(title: row.name) {
                    StatusPillView(symbol: row.statusSymbol, label: row.statusLabel, compact: true)
                    kvRow("Protocol", row.protocolName)
                    kvRow("Chain", row.chainName)
                    kvRow("Holder", row.holderShort)
                    kvRow("Exit gap", row.availability == .exitUnavailable ? "Unavailable" : "\(row.exitGapBps) bps")
                    if row.availability == .priced {
                        LogExitGapRulerView(
                            gapBps: row.exitGapBps,
                            limitBps: 250,
                            locale: store.shell.locale,
                            redacted: store.shell.privacyMode.isRedacted,
                            compact: false,
                            accessibilityId: nil
                        )
                    }
                }
            }
        }
    }

    private var sagasInspector: some View {
        Group {
            if let saga = store.sagas.selectedSaga {
                inspectorCard(title: "Horizon & ActivityKit policy") {
                    kvRow("Saga", saga.id)
                    kvRow("Protocol", saga.bridgeProtocol)
                    kvRow("Horizon", saga.horizon.statusBadge)
                    Text(saga.horizon.detailNote)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink2)
                    if let op = saga.opStackPhase {
                        kvRow("OP Stack step", op.rawValue)
                        Text(op.actionHint)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                }
            }
        }
    }

    private var railMapInspector: some View {
        Group {
            if let node = store.railMap.selectedNode {
                inspectorCard(title: node.title) {
                    StatusPillView(symbol: node.symbol, label: node.symbol.accessibilityName, compact: true)
                    kvRow("Step ID", node.id)
                    kvRow("Chain", node.chainName)
                    kvRow("Protocol", node.protocolName)
                    kvRow("Target", node.targetContractShort)
                    kvRow("Selector", node.selectorHex)
                    kvRow("Gas est.", node.gasEstimate)
                    kvRow("Bundle", node.bundleId ?? "Async boundary")
                    Text("Lowered ABI preview")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .padding(.top, 4)
                    Text(node.loweredCalldataPreview)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink)
                        .textSelection(.enabled)
                        .padding(GlacierSpacing.xs)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 6).fill(theme.well))

                    Button("Open line \(node.focusLine) in Score") {
                        store.dispatch(.focusHclLine(node.focusLine))
                        store.dispatch(.selectRoute(.score))
                    }
                    .glacierText(.label)
                    .foregroundStyle(theme.signalInk)
                    .buttonStyle(.plain)
                    .padding(.top, 4)
                }
            } else {
                Text("Select a DAG node to inspect lowered ABI calldata.")
                    .glacierText(.body)
                    .foregroundStyle(theme.ink3)
            }
        }
    }

    private var strataInspector: some View {
        inspectorCard(title: "Attribution bridge") {
            ForEach(store.strata.attribution) { row in
                HStack {
                    Text(row.label)
                        .glacierText(.body)
                        .foregroundStyle(theme.ink)
                    Spacer()
                    FormattedAmountText(
                        rawUnits: row.units,
                        scale: 2,
                        symbol: store.strata.baseCurrency,
                        showPlus: row.kind != .principal,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .hash
                    )
                }
                .padding(.vertical, 3)
            }
        }
        .accessibilityIdentifier("hpm.strata.attribution-bridge")
    }

    private var sentinelInspector: some View {
        Group {
            if let threat = store.sentinel.selectedThreat {
                inspectorCard(title: "ONNX Tier B Call-Frame Trace") {
                    Text("Uncertainty: \(threat.uncertaintyBps / 100).\(threat.uncertaintyBps % 100 / 10)% (<= 25% cap)")
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink2)
                    ForEach(threat.callFrames) { frame in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 4) {
                                Text("[\(frame.id)] d\(frame.depth)")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(frame.isHighlightedTopFrame ? theme.garnetInk : theme.ink3)
                                Text(frame.targetLabel)
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink)
                            }
                            Text("\(frame.selector) · \(frame.note)")
                                .glacierText(.axisTick)
                                .foregroundStyle(frame.isHighlightedTopFrame ? theme.garnetInk : theme.ink3)
                        }
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(frame.isHighlightedTopFrame ? theme.garnetWash : theme.well)
                        )
                    }
                }
                .accessibilityIdentifier("hpm.sentinel.onnx-trace")
            }
        }
    }

    private var historyInspector: some View {
        inspectorCard(title: "Pinned block checkpoints") {
            if let pt = store.history.pinnedPoint {
                kvRow("Date", pt.timestampLabel)
                ForEach(pt.blockPins.keys.sorted(), id: \.self) { chain in
                    kvRow(chain, pt.blockPins[chain] ?? "—")
                }
            }
        }
    }

    private var scoreInspector: some View {
        inspectorCard(title: "Symbol outline (\(store.score.analysisLatencyUs) µs)") {
            ForEach(store.score.symbolOutline, id: \.self) { entry in
                Text(entry)
                    .glacierText(.hash)
                    .foregroundStyle(theme.ink2)
                    .padding(.vertical, 2)
            }
        }
    }

    private func inspectorCard<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        LazyVStack(alignment: .leading, spacing: GlacierSpacing.xs) {
            Text(title)
                .glacierText(.label)
                .foregroundStyle(theme.ink2)
            content()
        }
        .padding(.top, GlacierSpacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glacierHairlineTop()
    }

    private func kvRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(key)
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
            Spacer()
            Text(value)
                .glacierText(.hash)
                .foregroundStyle(theme.ink)
                .textSelection(.enabled)
        }
    }
}
