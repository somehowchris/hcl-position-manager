import HpmGlacierKit
import SwiftUI

/// macOS Historical Analytics workbench (`hpm.history.*`).
/// Reconstructs ANY arbitrary EVM address (`ADR-010`) strictly via local eRPC with:
/// - Determinate backfill fraction bar (`hpm.history.fraction-progress`),
/// - Dashed Firn mark vs solid Ice realizable Equity Curve breaking cleanly on `Unpriced` checkpoints (ZERO interpolation!),
/// - Directly aligned bottom `bps` Exit-Gap strip (NEVER dual y-axis!),
/// - Clickable pinned per-chain `{chain_id -> block_hash}` checkpoints.
struct HistoryWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.lg) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Historical analytics")
                            .glacierText(.pageTitle)
                            .foregroundStyle(theme.ink)
                        Text("Arbitrary-wallet eRPC reconstruction · Unpriced checkpoints break both lines cleanly (zero interpolation).")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                    Picker(
                        "Window",
                        selection: Binding(
                            get: { store.history.windowLabel },
                            set: { store.dispatch(.setHistoryWindow($0)) }
                        )
                    ) {
                        Text("24h").tag("24h")
                        Text("7d").tag("7d")
                        Text("30d").tag("30d")
                        Text("90d").tag("90d")
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 220)
                }

                // Arbitrary-address bar (`hpm.history.address-bar`, validated & submitted explicitly, `P1-11`)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: GlacierSpacing.sm) {
                        TextField(
                            "Any 42-char EVM address (0x…) reconstructed strictly via local RPC",
                            text: Binding(
                                get: { store.history.queryAddress },
                                set: { store.dispatch(.updateHistoryAddress($0)) }
                            )
                        )
                        .glacierText(.code)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            store.dispatch(.submitHistoryQuery(address: store.history.queryAddress))
                        }
                        .accessibilityIdentifier("hpm.history.address-bar")

                        Button(store.history.queryStatus.isLoading ? "Loading…" : "Analyze") {
                            store.dispatch(.submitHistoryQuery(address: store.history.queryAddress))
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.history.queryStatus.isLoading)
                        .accessibilityIdentifier("hpm.history.analyze-btn")

                        Button(store.history.showReconcileTab ? "Show chart" : "Reconcile ledger") {
                            store.dispatch(.toggleHistoryReconcile(!store.history.showReconcileTab))
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("hpm.history.reconcile-tab")
                    }

                    if let validationError = store.history.addressValidationError {
                        Text(validationError)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.garnetInk)
                    } else if case let .error(message) = store.history.queryStatus {
                        Text(message)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.garnetInk)
                    } else if let completed = store.history.completedAddress {
                        Text("Showing verified eRPC checkpoints for \(HpmAddressValidator.shortened(completed)) · Window \(store.history.windowLabel)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                }

                // Determinate archive backfill progress bar (`hpm.history.fraction-progress`)
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Archive backfill · \(store.history.backfillCompleted) / \(store.history.backfillTotal) checkpoints")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                        Spacer()
                        Text(store.history.backfillEtaLabel)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    ProgressView(
                        value: Double(store.history.backfillCompleted),
                        total: Double(max(1, store.history.backfillTotal))
                    )
                    .tint(theme.signalInk)
                }
                .accessibilityIdentifier("hpm.history.fraction-progress")

                if store.history.points.isEmpty {
                    Text(
                        store.history.queryStatus.isLoading
                            ? "Reconstructing checkpoints via local eRPC…"
                            : "Enter an arbitrary 0x EVM address and select Analyze to reconstruct dual-valuation checkpoints."
                    )
                    .glacierText(.body)
                    .foregroundStyle(theme.ink3)
                    .padding(GlacierSpacing.lg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
                } else if store.history.showReconcileTab {
                    reconcileTable
                } else {
                    equityCurveSection
                    alignedExitGapStrip
                }

                // Interactive checkpoint selector row (O(1) pinned lookup hoisted outside ForEach)
                let pinnedPointId = store.history.resolvedPinnedPointId
                HStack(spacing: GlacierSpacing.xs) {
                    Text("Pinned checkpoint:")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                    ForEach(store.history.points) { pt in
                        let selected = pt.id == pinnedPointId
                        Button {
                            store.dispatch(.pinHistoryPoint(pt.id))
                            GlacierHaptics.shared.play(.tick, disabled: store.testConfig.disableMotion)
                        } label: {
                            HStack(spacing: 4) {
                                if pt.isIncomplete {
                                    GlacierStatusGlyphView(.incomplete, size: 11)
                                }
                                Text(pt.timestampLabel)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(selected ? theme.onAction : theme.ink)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(selected ? theme.action : theme.well))
                            .overlay(Capsule().strokeBorder(theme.lineHair, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                    }
                    Spacer()
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }

    private var equityCurveSection: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
            HStack {
                Text("Dual-valuation equity curve (dashed Firn mark vs. solid Ice exit)")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)
                Spacer()
                Text("TWR index \(String(format: "%.2f", Double(store.history.twrIndexBps) / 100.0))")
                    .glacierText(.hash)
                    .foregroundStyle(theme.ink2)
            }

            Canvas { ctx, size in
                ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(theme.surface))
                let pts = store.history.points
                guard pts.count >= 2 else { return }

                var rawMin: Int64?
                var rawMax: Int64?
                for pt in pts {
                    if let m = pt.markUnits {
                        rawMin = rawMin.map { min($0, m) } ?? m
                        rawMax = rawMax.map { max($0, m) } ?? m
                    }
                    if let r = pt.realizableUnits {
                        rawMin = rawMin.map { min($0, r) } ?? r
                        rawMax = rawMax.map { max($0, r) } ?? r
                    }
                }
                let minV = (rawMin ?? 40_000_000) - 200_000
                let maxV = (rawMax ?? 44_000_000) + 200_000
                let span = max(Int64(1), maxV - minV)

                func xPos(_ i: Int) -> CGFloat {
                    24 + (size.width - 48) * CGFloat(i) / CGFloat(pts.count - 1)
                }
                func yPos(_ v: Int64) -> CGFloat {
                    size.height - 22 - (size.height - 44) * CGFloat(v - minV) / CGFloat(span)
                }

                // Horizontal hairlines
                for frac in [0.25, 0.5, 0.75] {
                    let y = size.height * frac
                    var line = Path()
                    line.move(to: CGPoint(x: 24, y: y))
                    line.addLine(to: CGPoint(x: size.width - 24, y: y))
                    ctx.stroke(line, with: .color(theme.lineHair), lineWidth: 1)
                }

                // Draw Firn (dashed) & Ice (solid), breaking cleanly on nil (Unpriced) checkpoints!
                var firnPath = Path()
                var icePath = Path()
                var firnOpen = false
                var iceOpen = false

                for (i, pt) in pts.enumerated() {
                    let x = xPos(i)
                    if let m = pt.markUnits {
                        let p = CGPoint(x: x, y: yPos(m))
                        if firnOpen { firnPath.addLine(to: p) } else { firnPath.move(to: p); firnOpen = true }
                    } else {
                        firnOpen = false
                        // Honest unpriced gap vertical shade
                        let gapRect = CGRect(x: x - 14, y: 12, width: 28, height: size.height - 24)
                        ctx.fill(Path(gapRect), with: .color(theme.well))
                        let label = ctx.resolve(Text("unpriced").font(.system(size: 10, design: .monospaced)).foregroundStyle(theme.ink3))
                        ctx.draw(label, at: CGPoint(x: x, y: size.height * 0.5), anchor: .center)
                    }

                    if let r = pt.realizableUnits {
                        let p = CGPoint(x: x, y: yPos(r))
                        if iceOpen { icePath.addLine(to: p) } else { icePath.move(to: p); iceOpen = true }
                    } else {
                        iceOpen = false
                    }
                }

                ctx.stroke(firnPath, with: .color(theme.ink3), style: StrokeStyle(lineWidth: 1.5, dash: [5, 4]))
                ctx.stroke(icePath, with: .color(theme.lagoonMark), style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))

                // Data dots + pinned crosshair (O(1) pinned ID hoisted outside Canvas loop)
                let pinnedId = store.history.resolvedPinnedPointId
                for (i, pt) in pts.enumerated() {
                    let x = xPos(i)
                    let isPinned = pt.id == pinnedId
                    if isPinned {
                        var guide = Path()
                        guide.move(to: CGPoint(x: x, y: 8))
                        guide.addLine(to: CGPoint(x: x, y: size.height - 8))
                        ctx.stroke(guide, with: .color(theme.signalInk), style: StrokeStyle(lineWidth: 1, dash: [3, 2]))
                    }
                    if isPinned, let r = pt.realizableUnits {
                        let y = yPos(r)
                        let rad: CGFloat = 5
                        ctx.fill(Path(ellipseIn: CGRect(x: x - rad, y: y - rad, width: rad * 2, height: rad * 2)), with: .color(theme.lagoonInk))
                    }
                }

                // Batch unpinned equity curve dots into 1 Path fill with sub-pixel thinning
                // preserving isolated priced checkpoints, contiguous-run endpoints, and bucket extrema.
                var unpinnedDots = Path()
                let dotRad: CGFloat = 3
                let maxDotColumns = max(2, Int(max(0, size.width - 48) / 4.0))
                if pts.count <= maxDotColumns {
                    for (i, pt) in pts.enumerated() {
                        if let r = pt.realizableUnits {
                            let x = xPos(i)
                            let y = yPos(r)
                            unpinnedDots.addEllipse(in: CGRect(x: x - dotRad, y: y - dotRad, width: dotRad * 2, height: dotRad * 2))
                        }
                    }
                } else {
                    let bucketCount = maxDotColumns
                    let totalCount = pts.count
                    for b in 0..<bucketCount {
                        let start = (b * totalCount) / bucketCount
                        let end = min(totalCount, ((b + 1) * totalCount) / bucketCount)
                        guard start < end else { continue }
                        var minIdx: Int?
                        var maxIdx: Int?
                        var minVal: Int64 = .max
                        var maxVal: Int64 = .min
                        for i in start..<end {
                            guard let r = pts[i].realizableUnits else { continue }
                            let hasPrevPriced = i > 0 && pts[i - 1].realizableUnits != nil
                            let hasNextPriced = i + 1 < totalCount && pts[i + 1].realizableUnits != nil
                            if !hasPrevPriced || !hasNextPriced {
                                // Always emit isolated priced checkpoints and contiguous priced-run endpoints
                                // (including i == 0 and i == totalCount - 1) so partial RPC gaps never hide observations.
                                let x = xPos(i)
                                let y = yPos(r)
                                unpinnedDots.addEllipse(in: CGRect(x: x - dotRad, y: y - dotRad, width: dotRad * 2, height: dotRad * 2))
                                continue
                            }
                            if minIdx == nil || r < minVal {
                                minVal = r
                                minIdx = i
                            }
                            if maxIdx == nil || r > maxVal {
                                maxVal = r
                                maxIdx = i
                            }
                        }
                        if let lo = minIdx, let r = pts[lo].realizableUnits {
                            let x = xPos(lo)
                            let y = yPos(r)
                            unpinnedDots.addEllipse(in: CGRect(x: x - dotRad, y: y - dotRad, width: dotRad * 2, height: dotRad * 2))
                        }
                        if let hi = maxIdx, hi != minIdx, let r = pts[hi].realizableUnits {
                            let x = xPos(hi)
                            let y = yPos(r)
                            unpinnedDots.addEllipse(in: CGRect(x: x - dotRad, y: y - dotRad, width: dotRad * 2, height: dotRad * 2))
                        }
                    }
                }
                if !unpinnedDots.isEmpty {
                    ctx.fill(unpinnedDots, with: .color(theme.lagoonInk))
                }
            }
            .frame(height: 220)
            .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card))
            .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth))
            .accessibilityIdentifier("hpm.history.equity-chart")
        }
    }

    private var alignedExitGapStrip: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
            Text("Aligned exit-gap strip (bps — separate scale, never dual y-axis)")
                .glacierText(.label)
                .foregroundStyle(theme.ink2)

            Canvas { ctx, size in
                ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(theme.surface))
                let pts = store.history.points
                guard pts.count >= 2 else { return }
                var maxBps: Int64 = 60
                for pt in pts {
                    if let bps = pt.exitGapBps, bps > maxBps {
                        maxBps = bps
                    }
                }

                let plotWidth = size.width - 48
                let denom = CGFloat(pts.count - 1)
                let minLabelSpacing: CGFloat = 24
                let cornerSize = CGSize(width: 2, height: 2)
                var slateBars = Path()
                var saffronBars = Path()
                var labelPoints: [(x: CGFloat, y: CGFloat, bps: Int64?)] = []
                labelPoints.reserveCapacity(min(pts.count, Int(max(1, plotWidth) / minLabelSpacing) + 2))
                var lastLabelX: CGFloat = -.greatestFiniteMagnitude

                for (i, pt) in pts.enumerated() {
                    let x = 24 + plotWidth * CGFloat(i) / denom
                    if let bps = pt.exitGapBps {
                        let h = max(4, (size.height - 20) * CGFloat(bps) / CGFloat(maxBps))
                        let rect = CGRect(x: x - 12, y: size.height - 10 - h, width: 24, height: h)
                        if bps >= 40 {
                            saffronBars.addRoundedRect(in: rect, cornerSize: cornerSize)
                        } else {
                            slateBars.addRoundedRect(in: rect, cornerSize: cornerSize)
                        }
                        if x - lastLabelX >= minLabelSpacing {
                            labelPoints.append((x: x, y: rect.minY - 3, bps: bps))
                            lastLabelX = x
                        }
                    } else if x - lastLabelX >= minLabelSpacing {
                        labelPoints.append((x: x, y: size.height * 0.5, bps: nil))
                        lastLabelX = x
                    }
                }

                if !slateBars.isEmpty {
                    ctx.fill(slateBars, with: .color(theme.slateMark))
                }
                if !saffronBars.isEmpty {
                    ctx.fill(saffronBars, with: .color(theme.saffronMark))
                    if theme.colorScheme == .light {
                        ctx.stroke(saffronBars, with: .color(theme.saffronInk), lineWidth: 1.5)
                    }
                }

                var unpricedResolved: GraphicsContext.ResolvedText?
                for item in labelPoints {
                    if let bps = item.bps {
                        let label = ctx.resolve(Text("\(bps)").font(.system(size: 10, design: .monospaced)).foregroundStyle(theme.ink2))
                        ctx.draw(label, at: CGPoint(x: item.x, y: item.y), anchor: .bottom)
                    } else {
                        let resolved: GraphicsContext.ResolvedText
                        if let cached = unpricedResolved {
                            resolved = cached
                        } else {
                            let created = ctx.resolve(Text("—").font(.system(size: 11, design: .monospaced)).foregroundStyle(theme.ink3))
                            unpricedResolved = created
                            resolved = created
                        }
                        ctx.draw(resolved, at: CGPoint(x: item.x, y: item.y), anchor: .center)
                    }
                }
            }
            .frame(height: 76)
            .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.input))
            .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
            .accessibilityIdentifier("hpm.history.exit-gap-strip")
        }
    }

    private var reconcileTable: some View {
        LazyVStack(alignment: .leading, spacing: 0) {
            ForEach(store.history.points) { pt in
                HStack {
                    Text(pt.timestampLabel)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink)
                        .frame(width: 72, alignment: .leading)
                    FormattedAmountText(
                        rawUnits: pt.markUnits,
                        scale: 2,
                        symbol: "USDC",
                        availability: pt.markUnits == nil ? .unpriced : .priced,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .hash
                    )
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    FormattedAmountText(
                        rawUnits: pt.realizableUnits,
                        scale: 2,
                        symbol: "USDC",
                        availability: pt.realizableUnits == nil ? .unpriced : .priced,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        role: .hash
                    )
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    Text(pt.exitGapBps.map { "\($0) bps" } ?? "—")
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink2)
                        .frame(width: 80, alignment: .trailing)
                }
                .padding(.horizontal, GlacierSpacing.sm)
                .padding(.vertical, 8)
                .background(theme.surface)
                .glacierHairlineTop()
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card))
        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
    }
}
