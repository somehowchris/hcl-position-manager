import SwiftUI

/// Operational status pill upholding Carbon's 3-of-4 rule (geometric shape + semantic color + text label).
/// Strictly avoids Garnet except when `symbol == .critical`.
public struct StatusPillView: View {
    @Environment(\.glacierTheme) private var theme

    public let symbol: GlacierSymbol
    public let label: String
    public let compact: Bool

    public init(symbol: GlacierSymbol, label: String, compact: Bool = false) {
        self.symbol = symbol
        self.label = label
        self.compact = compact
    }

    private var backgroundFill: Color {
        switch symbol {
        case .succeeded, .finalSealed, .bridgeFinalized: return theme.lagoonWash
        case .caution: return theme.saffronWash
        case .failed: return theme.emberWash
        case .critical: return theme.garnetWash
        case .live, .awaitingApproval, .bridgeAttested: return theme.signalWash
        default: return theme.well
        }
    }

    private var borderStroke: Color {
        switch symbol {
        case .caution: return theme.cautionBorder
        case .critical: return theme.garnetInk
        default: return theme.isIncreasedContrast ? theme.lineControl : theme.lineHair
        }
    }

    private var textColor: Color {
        switch symbol {
        case .succeeded, .finalSealed, .bridgeFinalized: return theme.lagoonInk
        case .caution: return theme.saffronInk
        case .failed: return theme.emberInk
        case .critical: return theme.garnetInk
        case .live, .awaitingApproval, .bridgeAttested: return theme.signalInk
        default: return theme.ink2
        }
    }

    public var body: some View {
        HStack(spacing: compact ? 4 : 6) {
            GlacierStatusGlyphView(symbol, size: compact ? 13 : (theme.isCvdPlus ? 18 : 14))
            Text(label)
                .glacierText(compact ? .axisTick : .label)
                .foregroundStyle(textColor)
                .lineLimit(1)
        }
        .padding(.horizontal, compact ? 7 : 10)
        .padding(.vertical, compact ? 3 : 5)
        .background(Capsule().fill(backgroundFill))
        .overlay(
            Capsule().strokeBorder(
                symbol == .caution && theme.colorScheme == .light ? theme.saffronInk : borderStroke,
                lineWidth: (symbol == .caution && theme.colorScheme == .light) ? 1.5 : theme.controlBorderWidth
            )
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(symbol.accessibilityName): \(label)")
    }
}

/// Live Block-Pin Freshness Pill (SPEC-17 §2.2.3 & SPEC-16 §5.2.1).
/// Tone shifts honestly: neutral (<30s), quiet (30–119s), saffron (>=120s MAX_GATE_AGE_SECS), garnet (Offline503).
public struct SnapshotPinPill: View {
    @Environment(\.glacierTheme) private var theme

    public let chainLabel: String
    public let blockNumber: UInt64
    public let ageSeconds: Int
    public let connectivity: HpmConnectivityState
    public let isRefreshing: Bool
    public let locale: GlacierLocale

    public init(
        chainLabel: String,
        blockNumber: UInt64,
        ageSeconds: Int,
        connectivity: HpmConnectivityState,
        isRefreshing: Bool,
        locale: GlacierLocale
    ) {
        self.chainLabel = chainLabel
        self.blockNumber = blockNumber
        self.ageSeconds = ageSeconds
        self.connectivity = connectivity
        self.isRefreshing = isRefreshing
        self.locale = locale
    }

    private var pinSymbol: GlacierSymbol {
        if connectivity == .offline503 { return .incomplete }
        if ageSeconds >= 120 || connectivity == .degraded { return .caution }
        return .live
    }

    private var toneColor: Color {
        if connectivity == .offline503 { return theme.garnetInk }
        if ageSeconds >= 120 || connectivity == .degraded { return theme.saffronInk }
        return ageSeconds < 30 ? theme.ink2 : theme.ink3
    }

    private var freshnessFraction: CGFloat {
        if connectivity == .offline503 { return 0 }
        let clamped = min(max(ageSeconds, 0), 120)
        return CGFloat(120 - clamped) / 120.0
    }

    public var body: some View {
        let blockText = GlacierNumberFormatter.formatBlockPin(blockNumber, locale: locale)
        let suffix: String = {
            if connectivity == .offline503 { return "Offline · Cached" }
            if isRefreshing { return "Refreshing…" }
            return "\(ageSeconds)s"
        }()

        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                GlacierStatusGlyphView(pinSymbol, size: 12, color: toneColor)
                Text("\(blockText) · \(chainLabel) · \(suffix)")
                    .glacierText(.hash)
                    .glacierLiveNumeric(value: blockNumber, countsDown: false)
                    .foregroundStyle(toneColor)
                    .lineLimit(1)
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Rectangle().fill(theme.lineHair)
                    Rectangle()
                        .fill(toneColor)
                        .frame(width: max(0, geo.size.width * freshnessFraction))
                }
            }
            .frame(height: 1.5)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge, style: .continuous).fill(theme.well))
        .overlay(
            RoundedRectangle(cornerRadius: GlacierRadius.badge, style: .continuous)
                .strokeBorder(connectivity == .offline503 ? theme.garnetInk : theme.lineHair, lineWidth: 1)
        )
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("hpm.shell.snapshot-pin")
        .accessibilityLabel("Snapshot pin \(blockText) on \(chainLabel), \(suffix)")
    }
}

/// Clock-isolated leaf wrapper around `SnapshotPinPill` so 1 Hz `store.clock` ticks only
/// re-evaluate this pill instead of invalidating `MacShellView`, `IOSShellView`, or `IOSReviewScreen`.
public struct LiveSnapshotPinPill: View {
    public let store: HpmCoreStore

    public init(store: HpmCoreStore) {
        self.store = store
    }

    public var body: some View {
        SnapshotPinPill(
            chainLabel: store.shell.pinnedChainLabel,
            blockNumber: store.shell.pinnedBlock,
            ageSeconds: store.clock.pinnedBlockAgeSecs,
            connectivity: store.shell.connectivity,
            isRefreshing: store.shell.isRefreshing,
            locale: store.shell.locale
        )
    }
}

/// Crisp horizontal Health-Factor threshold gauge (SPEC-16 §5.3 #2 — zero decorative radial dials on desktop/mobile).
public struct HealthFactorGaugeView: View {
    @Environment(\.glacierTheme) private var theme

    public let healthFactorBps: Int64 // e.g. 21400 = 2.14
    public let policyFloorBps: Int64  // e.g. 15000 = 1.50
    public let compact: Bool

    public init(healthFactorBps: Int64, policyFloorBps: Int64 = 15_000, compact: Bool = false) {
        self.healthFactorBps = healthFactorBps
        self.policyFloorBps = policyFloorBps
        self.compact = compact
    }

    private var hfText: String {
        guard healthFactorBps > 0 else { return GlacierNumberFormatter.unpricedDash }
        return String(format: "%lld.%02lld", healthFactorBps / 10_000, (healthFactorBps % 10_000) / 100)
    }

    private var zoneColor: Color {
        if healthFactorBps <= 11_000 { return theme.garnetMark }
        if healthFactorBps <= policyFloorBps { return theme.saffronMark }
        return theme.lagoonMark
    }

    private var normalizedFill: CGFloat {
        // Maps HF 1.00..3.00 onto 0.0..1.0 cleanly.
        let clamped = min(max(healthFactorBps, 10_000), 30_000)
        return CGFloat(clamped - 10_000) / 20_000.0
    }

    private var policyFloorPosition: CGFloat {
        let clamped = min(max(policyFloorBps, 10_000), 30_000)
        return CGFloat(clamped - 10_000) / 20_000.0
    }

    private var liquidationDistancePct: String {
        guard healthFactorBps > 10_000 else { return "0.0%" }
        let distBps = ((healthFactorBps - 10_000) * 10_000) / healthFactorBps
        return String(format: "%lld.%lld%%", distBps / 100, (distBps % 100) / 10)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text("HF \(hfText)")
                    .glacierText(compact ? .label : .bodyMedium)
                    .monospacedDigit()
                    .foregroundStyle(theme.ink)
                Spacer()
                if !compact {
                    Text("\(liquidationDistancePct) buffer")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }
            }
            GeometryReader { geo in
                let w = geo.size.width
                let isCautionZone = healthFactorBps > 11_000 && healthFactorBps <= policyFloorBps
                let barShape = RoundedRectangle(cornerRadius: 2, style: .continuous)
                ZStack(alignment: .leading) {
                    barShape.fill(theme.well)
                    barShape
                        .fill(zoneColor)
                        .frame(width: max(3, w * normalizedFill))
                        .overlay {
                            if isCautionZone && theme.colorScheme == .light {
                                barShape.strokeBorder(theme.saffronInk, lineWidth: 1.5)
                            }
                        }
                    // Policy floor tick
                    Rectangle()
                        .fill(theme.ink)
                        .frame(width: 1.5, height: 10)
                        .offset(x: max(0, min(w - 1.5, w * policyFloorPosition)))
                }
            }
            .frame(height: 6)
            .overlay(RoundedRectangle(cornerRadius: 2).strokeBorder(theme.lineHair, lineWidth: 1))
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Health factor \(hfText), liquidation buffer \(liquidationDistancePct)")
    }
}

/// 3-segment fixed-zero Strata Return Microbar (Fable 5.2 Sample 2 P1):
/// - Left of zero: **costs** (`feesPaid + debt`, `emberMark` horizontal hatch)
/// - Right of zero: **earned** (`nativeYield + swapFees`, `lagoonMark` solid) + **hollow incentives** (`incentives`, hollow `lilacInk` stroke + 45° tick)
/// - Explicitly **omits slivers `< 2pt`** wide so sub-pixel fragments never muddy the 120pt inline column!
public struct StrataReturnMicrobarView: View {
    @Environment(\.glacierTheme) private var theme

    public let data: StrataMicrobarData
    public let width: CGFloat

    public init(data: StrataMicrobarData, width: CGFloat = 120) {
        self.data = data
        self.width = width
    }

    public init(segments: [CompositionSegment], width: CGFloat = 120) {
        self.data = StrataMicrobarData.from(segments: segments)
        self.width = width
    }

    public var body: some View {
        Canvas { ctx, size in
            let midX = (size.width * 0.36).rounded()
            let barH: CGFloat = 8
            let y = ((size.height - barH) * 0.5).rounded()
            let minSliverPt: CGFloat = 2.0

            // Track background
            ctx.fill(
                Path(roundedRect: CGRect(x: 0, y: y, width: size.width, height: barH), cornerRadius: 2),
                with: .color(theme.well)
            )

            let posMax = max(Int64(1_500), data.earnedBps + data.incentiveBps)
            let negMax = max(Int64(1_000), data.costBps)
            let posScale = (size.width - midX - 2) / CGFloat(posMax)
            let negScale = (midX - 2) / CGFloat(negMax)

            // 1. Left of zero: Costs (feesPaid + debt) — omit if < 2pt
            let rawCostW = CGFloat(data.costBps) * negScale
            if rawCostW >= minSliverPt {
                let clampedW = min(rawCostW, midX)
                let rect = CGRect(x: midX - clampedW, y: y, width: clampedW, height: barH)
                ctx.fill(Path(rect), with: .color(theme.emberMark))
                var hatch = Path()
                hatch.move(to: CGPoint(x: rect.minX, y: y + barH * 0.5))
                hatch.addLine(to: CGPoint(x: rect.maxX, y: y + barH * 0.5))
                ctx.stroke(hatch, with: .color(theme.surface.opacity(0.65)), lineWidth: 1.0)
            }

            // 2. Right of zero: Earned yield & swap fees (solid) — omit if < 2pt
            var cursor = midX
            let rawEarnedW = CGFloat(data.earnedBps) * posScale
            if rawEarnedW >= minSliverPt {
                let clampedW = min(rawEarnedW, size.width - cursor)
                let rect = CGRect(x: cursor, y: y, width: clampedW, height: barH)
                ctx.fill(Path(rect), with: .color(theme.lagoonMark))
                cursor += clampedW
            }

            // 3. Right of zero: Hollow incentives (outlined + subtle 45° tick) — omit if < 2pt
            let rawIncW = CGFloat(data.incentiveBps) * posScale
            if rawIncW >= minSliverPt && cursor < size.width - minSliverPt {
                let clampedW = min(rawIncW, size.width - cursor)
                let rect = CGRect(x: cursor, y: y, width: clampedW, height: barH)
                ctx.fill(Path(rect), with: .color(theme.surface))
                var stripes = Path()
                var sx = rect.minX - barH
                while sx < rect.maxX + barH {
                    stripes.move(to: CGPoint(x: sx, y: rect.maxY))
                    stripes.addLine(to: CGPoint(x: sx + barH, y: rect.minY))
                    sx += 4.5
                }
                ctx.drawLayer { layer in
                    layer.clip(to: Path(rect))
                    layer.stroke(stripes, with: .color(theme.lilacMark.opacity(0.65)), lineWidth: 0.9)
                }
                ctx.stroke(Path(rect.insetBy(dx: 0.5, dy: 0.5)), with: .color(theme.lilacInk), lineWidth: 1.0)
            }

            // Fixed zero tick
            var zeroTick = Path()
            zeroTick.move(to: CGPoint(x: midX, y: 1))
            zeroTick.addLine(to: CGPoint(x: midX, y: size.height - 1))
            ctx.stroke(zeroTick, with: .color(theme.ink), lineWidth: 1.25)
        }
        .frame(width: width, height: 14)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Return microbar: costs minus \(data.costBps) bps, earned plus \(data.earnedBps) bps, incentives plus \(data.incentiveBps) bps")
    }
}

/// Alert-pipeline heartbeat pill ensuring silence never masquerades as safety (Fable 5.2 Sample 5 P0).
public struct PipelineHeartbeatPill: View {
    @Environment(\.glacierTheme) private var theme
    public let heartbeat: PipelineHeartbeat

    public init(heartbeat: PipelineHeartbeat) {
        self.heartbeat = heartbeat
    }

    public var body: some View {
        let isHealthy = heartbeat.isHealthy
        let isEscalated = heartbeat.isEscalated24h
        let sym: GlacierSymbol = isHealthy ? .live : (isEscalated ? .critical : .caution)
        let stroke: Color = isHealthy
            ? theme.lineHair
            : (isEscalated ? theme.garnetInk : theme.saffronInk)
        let bg: Color = isHealthy
            ? theme.lagoonWash
            : (isEscalated ? theme.garnetWash : theme.saffronWash)
        let fg: Color = isHealthy
            ? theme.lagoonInk
            : (isEscalated ? theme.garnetInk : theme.saffronInk)

        HStack(spacing: 6) {
            GlacierStatusGlyphView(sym, size: 12, color: fg)
            Text(heartbeat.shortLabel)
                .glacierText(.axisTick)
                .foregroundStyle(fg)
                .lineLimit(1)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(Capsule().fill(bg))
        .overlay(
            Capsule().strokeBorder(
                stroke,
                lineWidth: (!isHealthy && theme.colorScheme == .light) || isEscalated ? 1.5 : theme.controlBorderWidth
            )
        )
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("hpm.sentinel.pipeline-heartbeat")
        .accessibilityLabel(heartbeat.accessibilitySummary)
    }
}

/// Backward-compatible alias delegating inline 120pt Strata bars directly to the 3-segment `StrataReturnMicrobarView`.
public struct CompositionBarView: View {
    public let segments: [CompositionSegment]
    public let width: CGFloat

    public init(segments: [CompositionSegment], width: CGFloat = 120) {
        self.segments = segments
        self.width = width
    }

    public var body: some View {
        StrataReturnMicrobarView(segments: segments, width: width)
    }
}

/// Signed floating waterfall Proceeds Bridge (SPEC-16 §5.3 #4).
public struct ProceedsBridgeView: View {
    @Environment(\.glacierTheme) private var theme

    public let rows: [ProceedsRow]
    public let locale: GlacierLocale
    public let redacted: Bool

    public init(rows: [ProceedsRow], locale: GlacierLocale, redacted: Bool) {
        self.rows = rows
        self.locale = locale
        self.redacted = redacted
    }

    public var body: some View {
        let maxAbs = max(Int64(1), rows.map { abs($0.amountUnits) }.max() ?? 1)

        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Proceeds bridge")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)
                Spacer()
                Text("Predicted vs. simulated")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
            }
            .padding(.bottom, GlacierSpacing.sm)

            ForEach(rows) { row in
                HStack(spacing: GlacierSpacing.sm) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.label)
                            .glacierText(row.category == .net ? .bodyMedium : .body)
                            .foregroundStyle(theme.ink)
                        Text(row.detail)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    .frame(minWidth: 140, alignment: .leading)

                    GeometryReader { geo in
                        let frac = min(1.0, CGFloat(abs(row.amountUnits)) / CGFloat(maxAbs))
                        let predFrac = min(1.0, CGFloat(abs(row.predictedUnits)) / CGFloat(maxAbs))
                        let barColor: Color = {
                            switch row.category {
                            case .gross: return theme.slateMark
                            case .deduction, .gas: return theme.emberMark
                            case .residual: return theme.saffronMark
                            case .net: return theme.lagoonMark
                            }
                        }()
                        ZStack(alignment: .leading) {
                            RoundedRectangle(cornerRadius: 2).fill(theme.well).frame(height: 8)
                            RoundedRectangle(cornerRadius: 2)
                                .fill(barColor)
                                .frame(width: max(3, geo.size.width * frac), height: 8)
                                .overlay {
                                    if row.category == .residual && theme.colorScheme == .light {
                                        RoundedRectangle(cornerRadius: 2)
                                            .strokeBorder(theme.saffronInk, lineWidth: 1.5)
                                    }
                                }
                            Rectangle()
                                .fill(theme.ink)
                                .frame(width: 1.5, height: 12)
                                .offset(x: max(0, min(geo.size.width - 1.5, geo.size.width * predFrac)))
                        }
                        .frame(maxHeight: .infinity)
                    }
                    .frame(height: 16)

                    FormattedAmountText(
                        rawUnits: row.amountUnits,
                        scale: row.scale,
                        symbol: row.symbol,
                        showPlus: row.category == .residual,
                        locale: locale,
                        redacted: redacted,
                        role: row.category == .net ? .bodyMedium : .body
                    )
                    .frame(minWidth: 128, alignment: .trailing)
                }
                .padding(.vertical, 9)
                .glacierHairlineTop()
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.review.proceeds-bridge")
    }
}
