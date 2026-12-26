import SwiftUI

/// Fixed Shared Log Exit-Gap Ruler (`1bp | 10bp | 1% | 10% | 100%`, Fable 5.2 P0).
/// Replaces the broken-axis `GapLens` so every position across Review & Fleet shares one honest
/// logarithmic coordinate space plotting `●` observed exit gap + `╎` `risk_mandate` limit tick!
/// Computes exact marker coordinates using pure integer `GlacierLogScale.logExitGapPositionBps` (zero monetary floats).
public struct LogExitGapRulerView: View {
    @Environment(\.glacierTheme) private var theme

    public let gapBps: Int64
    public let limitBps: Int64
    public let deltaDisplay: String?
    public let routeNote: String?
    public let locale: GlacierLocale
    public let redacted: Bool
    public let compact: Bool
    public let accessibilityId: String?

    private static let ticks: [(label: String, posBps: UInt16)] = [
        ("1bp", 0),
        ("10bp", 2_500),
        ("1%", 5_000),
        ("10%", 7_500),
        ("100%", 10_000),
    ]

    public init(
        gapBps: Int64,
        limitBps: Int64 = 150,
        deltaDisplay: String? = nil,
        routeNote: String? = nil,
        locale: GlacierLocale = .enUS,
        redacted: Bool = false,
        compact: Bool = false,
        accessibilityId: String? = "hpm.review.gap-lens"
    ) {
        self.gapBps = max(0, gapBps)
        self.limitBps = max(1, limitBps)
        self.deltaDisplay = deltaDisplay
        self.routeNote = routeNote
        self.locale = locale
        self.redacted = redacted
        self.compact = compact
        self.accessibilityId = accessibilityId
    }

    private var gapFraction: CGFloat {
        let clamped = UInt32(min(max(gapBps, 0), 10_000))
        return CGFloat(GlacierLogScale.logExitGapPositionBps(clamped)) / 10_000.0
    }

    private var limitFraction: CGFloat {
        let clamped = UInt32(min(max(limitBps, 1), 10_000))
        return CGFloat(GlacierLogScale.logExitGapPositionBps(clamped)) / 10_000.0
    }

    private var isOverLimit: Bool { gapBps > limitBps }
    private var isNearLimit: Bool { !isOverLimit && gapBps * 2 >= limitBps }

    private var dotFill: Color {
        if isOverLimit { return theme.garnetMark }
        if isNearLimit { return theme.saffronMark }
        return theme.lagoonMark
    }

    private var dotStroke: Color {
        if isOverLimit { return theme.garnetInk }
        // Mandatory 1.5pt saffronInk stroke on saffronMark in Light mode!
        if isNearLimit { return theme.saffronInk }
        return theme.lagoonInk
    }

    public var body: some View {
        let content = VStack(alignment: .leading, spacing: compact ? 2 : 6) {
            if !compact {
                HStack(alignment: .firstTextBaseline) {
                    Text("Shared log exit-gap ruler")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                    Spacer()
                    let bpsText = GlacierNumberFormatter.formatBps(gapBps, locale: locale)
                    if let deltaDisplay {
                        PrivacyRedactedText("\(deltaDisplay) (\(bpsText))", redacted: redacted, role: .hash, color: theme.ink)
                    } else {
                        Text(bpsText)
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink)
                    }
                }
            }

            Canvas { ctx, size in
                let padX: CGFloat = compact ? 5 : 8
                let trackW = max(1, size.width - padX * 2)
                let midY = size.height * 0.5

                // Base ruler hairline
                var rail = Path()
                rail.move(to: CGPoint(x: padX, y: midY))
                rail.addLine(to: CGPoint(x: padX + trackW, y: midY))
                ctx.stroke(rail, with: .color(theme.lineControl.opacity(0.6)), lineWidth: 1.5)

                // Decade ticks (1bp | 10bp | 1% | 10% | 100%) batched into one stroke call
                let tickH: CGFloat = compact ? 5 : 8
                var ticksPath = Path()
                for tick in Self.ticks {
                    let tx = padX + trackW * (CGFloat(tick.posBps) / 10_000.0)
                    ticksPath.move(to: CGPoint(x: tx, y: midY - tickH * 0.5))
                    ticksPath.addLine(to: CGPoint(x: tx, y: midY + tickH * 0.5))
                }
                ctx.stroke(ticksPath, with: .color(theme.lineHair), lineWidth: 1.0)

                // Active span bar from 1bp origin to observed gap
                let dotX = padX + trackW * gapFraction
                if dotX > padX {
                    var fillLine = Path()
                    fillLine.move(to: CGPoint(x: padX, y: midY))
                    fillLine.addLine(to: CGPoint(x: dotX, y: midY))
                    ctx.stroke(fillLine, with: .color(dotStroke.opacity(0.75)), lineWidth: compact ? 2.5 : 3.0)
                }

                // Dashed vertical `risk_mandate` limit tick (`╎`)
                let limitX = padX + trackW * limitFraction
                var limitPath = Path()
                limitPath.move(to: CGPoint(x: limitX, y: compact ? 1 : 2))
                limitPath.addLine(to: CGPoint(x: limitX, y: size.height - (compact ? 1 : 2)))
                ctx.stroke(
                    limitPath,
                    with: .color(isOverLimit ? theme.garnetInk : theme.ink2),
                    style: StrokeStyle(lineWidth: 1.4, dash: [2.5, 2.0])
                )

                // Solid gap dot (`●`) with mandatory 1.5pt saffronInk stroke in Light mode
                let r: CGFloat = compact ? 3.5 : 4.8
                let dotRect = CGRect(x: dotX - r, y: midY - r, width: r * 2, height: r * 2)
                let dotPath = Path(ellipseIn: dotRect)
                ctx.fill(dotPath, with: .color(dotFill))
                let strokeW: CGFloat = (isNearLimit && theme.colorScheme == .light) ? 1.5 : 1.2
                ctx.stroke(dotPath, with: .color(dotStroke), lineWidth: strokeW)
            }
            .frame(height: compact ? 14 : 22)

            if !compact {
                // Decade labels aligned exactly to the 5 log decades
                HStack {
                    ForEach(Self.ticks, id: \.label) { tick in
                        if tick.posBps > 0 { Spacer(minLength: 0) }
                        Text(tick.label)
                            .font(.system(size: 10, weight: .regular, design: .monospaced))
                            .foregroundStyle(theme.ink3)
                    }
                }

                HStack {
                    Text(routeNote ?? "Log scale across all positions")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                        .lineLimit(1)
                    Spacer()
                    Text("Mandate limit \(GlacierNumberFormatter.formatBps(limitBps, locale: locale))")
                        .glacierText(.axisTick)
                        .foregroundStyle(isOverLimit ? theme.garnetInk : theme.ink2)
                }
            }
        }
        .padding(compact ? 0 : GlacierSpacing.sm)
        .background {
            if !compact {
                RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous)
                    .fill(theme.well.opacity(0.65))
            }
        }
        .overlay {
            if !compact {
                RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous)
                    .strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Exit gap \(gapBps) basis points against \(limitBps) basis point mandate limit on shared log ruler")

        if let accessibilityId {
            content.accessibilityIdentifier(accessibilityId)
        } else {
            content
        }
    }
}

/// Firn & Ice Dual-Valuation Comparator + Shared Log Exit-Gap Ruler (SPEC-16 §5.3 #1 / Fable 5.2).
/// - **Firn** (`onchain_mark_base`): Bar-local pixel-snapped `6x6 pt` archival stipple (degrades cleanly
///   to hollow dashed fill below `14pt` height to prevent moiré on non-integer DPI displays!).
/// - **Ice** (`swap_realizable_base`): Solid `lagoonMark` bar (`cvdGainMark` under `CVD+`).
/// - **Gap**: `135°` diagonal `ink-3` hatch with `1px` dimension end-ticks.
/// - **Log Exit-Gap Ruler**: Replaces broken-axis zoom with one fixed `1bp–100%` shared log axis.
/// - Survives 100% achromatopsia by stipple-vs-solid density; NEVER substitutes mark for unavailable exit!
public struct FirnIceBarView: View {
    @Environment(\.glacierTheme) private var theme

    public let valuation: DualValuationDisplay
    public let mandateLimitBps: Int64
    public let locale: GlacierLocale
    public let redacted: Bool
    public let compact: Bool

    public init(
        valuation: DualValuationDisplay,
        mandateLimitBps: Int64 = 150,
        locale: GlacierLocale = .enUS,
        redacted: Bool = false,
        compact: Bool = false
    ) {
        self.valuation = valuation
        self.mandateLimitBps = mandateLimitBps
        self.locale = locale
        self.redacted = redacted
        self.compact = compact
    }

    private var iceRatio: CGFloat {
        guard valuation.markUnits > 0 else { return 0 }
        let clamped = min(max(valuation.realizableUnits, 0), valuation.markUnits)
        return CGFloat(clamped) / CGFloat(valuation.markUnits)
    }

    private var gapUnits: Int64 {
        valuation.realizableUnits - valuation.markUnits
    }

    public var body: some View {
        let barH: CGFloat = compact ? 10 : 14
        VStack(alignment: .leading, spacing: compact ? GlacierSpacing.xs : GlacierSpacing.sm) {
            // Header figures — always in `ink` AAA, exact Frame-0 values (ZERO count-up animations!)
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: GlacierSpacing.lg) {
                    iceHeader
                    Spacer(minLength: GlacierSpacing.sm)
                    firnHeader
                }
                VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                    iceHeader
                    firnHeader
                }
            }

            if valuation.availability == .exitUnavailable {
                HStack(spacing: GlacierSpacing.xs) {
                    GlacierStatusGlyphView(.incomplete, size: 16)
                    Text("Exit unavailable — locked position or no executable route. Accounting mark is NOT substituted.")
                        .glacierText(.body)
                        .foregroundStyle(theme.ink2)
                }
                .padding(GlacierSpacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineControl, lineWidth: 1))
            } else {
                // Full-scale shared percentage coordinate track
                VStack(alignment: .leading, spacing: 6) {
                    // Row 1: Accounting mark (Firn — stippled >= 14pt, hollow dashed < 14pt to prevent moiré)
                    HStack(spacing: GlacierSpacing.xs) {
                        Text("Mark")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                            .frame(width: 36, alignment: .leading)
                        FirnStippleRect(baseColor: theme.well, dotColor: theme.ink3.opacity(0.65))
                            .frame(height: barH)
                            .clipShape(RoundedRectangle(cornerRadius: 3, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 3, style: .continuous)
                                    .strokeBorder(theme.lineControl, style: StrokeStyle(lineWidth: 1, dash: [3, 2]))
                            )
                    }

                    // Row 2: Realizable exit (Ice — solid) + Gap (135° hatch)
                    HStack(spacing: GlacierSpacing.xs) {
                        Text("Exit")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.lagoonInk)
                            .frame(width: 36, alignment: .leading)
                        GeometryReader { geo in
                            let iceW = max(4, geo.size.width * iceRatio)
                            let gapW = max(0, geo.size.width - iceW)
                            HStack(spacing: 0) {
                                Rectangle()
                                    .fill(theme.lagoonMark)
                                    .frame(width: iceW)
                                if gapW > 0 {
                                    GapHatchRect(bg: theme.surface, lineColor: theme.ink3)
                                        .frame(width: gapW)
                                }
                            }
                            .clipShape(RoundedRectangle(cornerRadius: 3, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 3, style: .continuous)
                                    .strokeBorder(theme.lagoonInk, lineWidth: 1)
                            )
                            .overlay(alignment: .leading) {
                                Rectangle()
                                    .fill(theme.ink)
                                    .frame(width: 1, height: barH + 6)
                                    .offset(x: iceW)
                            }
                        }
                        .frame(height: barH)
                    }
                }

                // Fixed shared log Exit-Gap Ruler (1bp | 10bp | 1% | 10% | 100%)
                if !compact && valuation.availability == .priced {
                    let deltaText = GlacierNumberFormatter.formatSignedScaled(
                        gapUnits,
                        scale: valuation.scale,
                        symbol: valuation.symbol,
                        showPlus: false,
                        locale: locale
                    )
                    LogExitGapRulerView(
                        gapBps: valuation.gapBps,
                        limitBps: mandateLimitBps,
                        deltaDisplay: deltaText,
                        routeNote: valuation.routeNote,
                        locale: locale,
                        redacted: redacted,
                        compact: false,
                        accessibilityId: "hpm.review.gap-lens"
                    )
                }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.review.firn-ice-comparator")
    }

    private var iceHeader: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(theme.lagoonMark)
                    .frame(width: 8, height: 8)
                Text("\(valuation.label) realizable exit")
                    .glacierText(.label)
                    .foregroundStyle(theme.ink2)
            }
            FormattedAmountText(
                rawUnits: valuation.realizableUnits,
                scale: valuation.scale,
                symbol: valuation.symbol,
                availability: valuation.availability,
                locale: locale,
                redacted: redacted,
                role: compact ? .title : .figure
            )
        }
    }

    private var firnHeader: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(theme.well)
                    .frame(width: 8, height: 8)
                    .overlay(Rectangle().strokeBorder(theme.lineControl, lineWidth: 0.9))
                Text("Accounting mark (Firn)")
                    .glacierText(.label)
                    .foregroundStyle(theme.ink3)
            }
            FormattedAmountText(
                rawUnits: valuation.markUnits,
                scale: valuation.scale,
                symbol: valuation.symbol,
                availability: valuation.availability == .exitUnavailable ? .priced : valuation.availability,
                locale: locale,
                redacted: redacted,
                role: compact ? .bodyMedium : .title
            )
        }
    }
}

/// Renders the pixel-snapped bar-local `6x6 pt` staggered archival Firn stipple via SwiftUI Canvas
/// using a single batched `Path` fill instead of per-dot `Path(ellipseIn:)` draws.
/// Degrades cleanly to hollow solid `baseColor` below `14pt` height to prevent moiré on non-integer DPI displays (`C12`).
public struct FirnStippleRect: View {
    public let baseColor: Color
    public let dotColor: Color
    public let cellSize: CGFloat

    public init(baseColor: Color, dotColor: Color, cellSize: CGFloat = 6.0) {
        self.baseColor = baseColor
        self.dotColor = dotColor
        self.cellSize = cellSize
    }

    /// Computes exact pixel-snapped staggered stipple dot rectangles for `size`.
    /// Returns an empty list below `14pt` height (`C12` anti-moiré guard).
    public nonisolated static func stippleDotRects(in size: CGSize, cellSize: CGFloat = 6.0) -> [CGRect] {
        guard size.height.isFinite, size.width.isFinite, cellSize.isFinite,
              size.height >= 14.0, size.width > 0 else { return [] }
        let step = max(4.0, cellSize.rounded())
        let radius: CGFloat = 0.95
        let diameter = radius * 2.0
        let halfStep = (step * 0.5).rounded()
        let quarterStep = (step * 0.25).rounded()
        var rects: [CGRect] = []
        let approxRows = Int(((size.height + step) / step).rounded(.up))
        let approxCols = Int(((size.width + step) / step).rounded(.up))
        rects.reserveCapacity(max(0, approxRows * approxCols))
        var row = 0
        var y: CGFloat = halfStep
        while y < size.height + step {
            let xOffset: CGFloat = (row % 2 == 0) ? 0 : halfStep
            var x: CGFloat = xOffset + quarterStep
            while x < size.width + step {
                rects.append(CGRect(x: x - radius, y: y - radius, width: diameter, height: diameter))
                x += step
            }
            row += 1
            y += step
        }
        return rects
    }

    /// Accumulates all pixel-snapped staggered stipple ellipses into ONE `Path` so `Canvas`
    /// issues a single CoreGraphics fill call regardless of bar width (`405×`–`606×` fewer fills).
    public nonisolated static func makeStipplePath(in size: CGSize, cellSize: CGFloat = 6.0) -> Path {
        guard size.height.isFinite, size.width.isFinite, cellSize.isFinite,
              size.height >= 14.0, size.width > 0 else { return Path() }
        let step = max(4.0, cellSize.rounded())
        let radius: CGFloat = 0.95
        let diameter = radius * 2.0
        let halfStep = (step * 0.5).rounded()
        let quarterStep = (step * 0.25).rounded()
        var dots = Path()
        var row = 0
        var y: CGFloat = halfStep
        while y < size.height + step {
            let xOffset: CGFloat = (row % 2 == 0) ? 0 : halfStep
            var x: CGFloat = xOffset + quarterStep
            while x < size.width + step {
                let rect = CGRect(x: x - radius, y: y - radius, width: diameter, height: diameter)
                dots.addEllipse(in: rect)
                x += step
            }
            row += 1
            y += step
        }
        return dots
    }

    public var body: some View {
        Canvas { ctx, size in
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(baseColor))
            // C12 anti-moiré guard: omit sub-14pt stipple in favor of crisp hollow dashed bar.
            let dots = Self.makeStipplePath(in: size, cellSize: cellSize)
            if !dots.isEmpty {
                ctx.fill(dots, with: .color(dotColor))
            }
        }
        .accessibilityHidden(true)
    }
}

/// 135-degree diagonal hatch pattern for Firn-vs-Ice Gap friction zones.
public struct GapHatchRect: View {
    public let bg: Color
    public let lineColor: Color
    public let pitch: CGFloat

    public init(bg: Color, lineColor: Color, pitch: CGFloat = 6.0) {
        self.bg = bg
        self.lineColor = lineColor
        self.pitch = pitch
    }

    public var body: some View {
        Canvas { ctx, size in
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(bg))
            let step = max(4.0, pitch.rounded())
            var lines = Path()
            var offset: CGFloat = -size.height
            while offset < size.width + size.height {
                lines.move(to: CGPoint(x: offset, y: 0))
                lines.addLine(to: CGPoint(x: offset + size.height, y: size.height))
                offset += step
            }
            ctx.stroke(lines, with: .color(lineColor.opacity(0.65)), lineWidth: 1.0)
        }
        .accessibilityHidden(true)
    }
}

/// 45-degree diagonal stripe band (used strictly on HazardSlab top bar in Garnet).
public struct DiagonalHazardBand: View {
    public let background: Color
    public let stripe: Color

    public init(background: Color, stripe: Color) {
        self.background = background
        self.stripe = stripe
    }

    public var body: some View {
        Canvas { ctx, size in
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(background))
            var path = Path()
            let pitch: CGFloat = 10
            var x: CGFloat = -size.height
            while x < size.width + size.height {
                path.move(to: CGPoint(x: x, y: size.height))
                path.addLine(to: CGPoint(x: x + size.height, y: 0))
                path.addLine(to: CGPoint(x: x + size.height + pitch * 0.48, y: 0))
                path.addLine(to: CGPoint(x: x + pitch * 0.48, y: size.height))
                path.closeSubpath()
                x += pitch
            }
            ctx.fill(path, with: .color(stripe))
        }
        .accessibilityHidden(true)
    }
}
