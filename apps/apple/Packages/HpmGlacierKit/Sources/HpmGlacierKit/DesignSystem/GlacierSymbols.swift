import SwiftUI
#if canImport(CoreGraphics)
import CoreGraphics
#endif

/// Single-variant glyph rendering discipline (SPEC-16 §5.1 — never mix outlined and filled inside one view).
public enum GlacierGlyphVariant: Hashable, Sendable {
    case outlined
    case filled
}

/// Complete canonical catalog of all 16 geometric operational status glyphs plus brand mark (SPEC-16 §5.1).
/// ZERO Unicode pictographs or emojis are permitted anywhere in Glacier Ledger UI trees!
public enum GlacierSymbol: String, CaseIterable, Codable, Hashable, Sendable {
    case notStarted = "hpm.status.not-started"
    case simulated = "hpm.status.simulated"
    case queued = "hpm.status.queued"
    case live = "hpm.status.live"
    case awaitingApproval = "hpm.status.awaiting-approval"
    case succeeded = "hpm.status.succeeded"
    case finalSealed = "hpm.status.final-sealed"
    case caution = "hpm.status.caution"
    case failed = "hpm.status.failed"
    case critical = "hpm.status.critical"
    case incomplete = "hpm.status.incomplete"
    case skipped = "hpm.status.skipped"
    case bridgePending = "hpm.status.bridge-pending"
    case bridgeAttested = "hpm.status.bridge-attested"
    case bridgeFinalized = "hpm.status.bridge-finalized"
    case atomicBundle = "hpm.status.atomic-bundle"
    case brandAlpinePeak = "hpm.brand.alpine-peak"

    /// Human-readable VoiceOver description upholding Carbon's 3-of-4 rule (`shape + color + label`).
    public var accessibilityName: String {
        switch self {
        case .notStarted: return "Not started"
        case .simulated: return "Simulated"
        case .queued: return "Queued"
        case .live: return "Live"
        case .awaitingApproval: return "Awaiting approval"
        case .succeeded: return "Succeeded"
        case .finalSealed: return "Final sealed"
        case .caution: return "Caution"
        case .failed: return "Failed"
        case .critical: return "Critical hazard"
        case .incomplete: return "Incomplete or unpriced"
        case .skipped: return "Skipped"
        case .bridgePending: return "Bridge pending"
        case .bridgeAttested: return "Bridge attested"
        case .bridgeFinalized: return "Bridge finalized"
        case .atomicBundle: return "Atomic bundle"
        case .brandAlpinePeak: return "Glacier Ledger"
        }
    }

    public func semanticColor(in theme: GlacierTheme) -> Color {
        switch self {
        case .notStarted, .incomplete, .skipped:
            return theme.ink3
        case .simulated, .queued, .bridgePending, .atomicBundle:
            return theme.ink2
        case .live, .awaitingApproval, .bridgeAttested:
            return theme.signalInk
        case .succeeded, .finalSealed, .bridgeFinalized:
            return theme.lagoonInk
        case .caution:
            return theme.saffronInk
        case .failed:
            return theme.emberInk
        case .critical:
            return theme.garnetInk
        case .brandAlpinePeak:
            return theme.glacier
        }
    }
}

#if canImport(CoreGraphics)
struct GlacierGlyphTileKey: Hashable, Sendable {
    let symbol: GlacierSymbol
    let variant: GlacierGlyphVariant
    let sizeBits: UInt64
    let scaleBits: UInt64
    let isLightScheme: Bool
    let primary: Color.Resolved
    let secondary: Color.Resolved?
    let tertiary: Color.Resolved?
    let quaternary: Color.Resolved?
}

struct GlacierGlyphTile: Sendable {
    let image: CGImage
    let effectiveScale: CGFloat
}

/// Bounded `@MainActor` Display P3 `CGImage` tile cache for `GlacierStatusGlyphView`.
/// Replaces repeated per-row SwiftUI `Canvas` path tessellation with cached GPU-backed `Image` quads
/// while preserving exact Light/Dark/HC/CVD+/colorOverride fidelity across macOS 15, iOS 18, and watchOS 11.
@MainActor
final class GlacierGlyphTileCache {
    static let shared = GlacierGlyphTileCache()

    nonisolated static let maxCachedPixelSide: Int = 256

    let maxEntries: Int
    private var entries: [GlacierGlyphTileKey: GlacierGlyphTile] = [:]
    private var insertionOrder: [GlacierGlyphTileKey] = []
    private(set) var hitCount: Int = 0
    private(set) var missCount: Int = 0

    private let colorSpace: CGColorSpace =
        CGColorSpace(name: CGColorSpace.displayP3) ?? CGColorSpaceCreateDeviceRGB()

    private let lightEnvironment: EnvironmentValues = {
        var env = EnvironmentValues()
        env.colorScheme = .light
        return env
    }()

    private let darkEnvironment: EnvironmentValues = {
        var env = EnvironmentValues()
        env.colorScheme = .dark
        return env
    }()

    init(maxEntries: Int = 128) {
        self.maxEntries = max(1, maxEntries)
    }

    var entryCount: Int {
        entries.count
    }

    nonisolated static func canonicalBitPattern(_ value: CGFloat) -> UInt64 {
        let d = Double(value)
        return (d == 0 ? 0.0 : d).bitPattern
    }

    func resolveColor(_ color: Color, scheme: ColorScheme) -> Color.Resolved {
        color.resolve(in: scheme == .dark ? darkEnvironment : lightEnvironment)
    }

    func makeKey(
        symbol: GlacierSymbol,
        variant: GlacierGlyphVariant,
        size: CGFloat,
        displayScale: CGFloat,
        theme: GlacierTheme,
        colorOverride: Color?
    ) -> GlacierGlyphTileKey? {
        guard size.isFinite, size > 0, displayScale.isFinite, displayScale > 0 else {
            return nil
        }
        let scheme = theme.colorScheme
        let strokeColor = colorOverride ?? symbol.semanticColor(in: theme)
        let sizeBits = Self.canonicalBitPattern(size)
        let scaleBits = Self.canonicalBitPattern(displayScale)

        switch symbol {
        case .notStarted, .simulated, .queued, .awaitingApproval, .succeeded, .failed,
             .incomplete, .skipped, .bridgePending, .bridgeAttested, .bridgeFinalized, .atomicBundle:
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: false,
                primary: resolveColor(strokeColor, scheme: scheme),
                secondary: nil,
                tertiary: nil,
                quaternary: nil
            )
        case .live:
            let hasLightRing = (scheme == .light && colorOverride == nil)
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: hasLightRing,
                primary: resolveColor(strokeColor, scheme: scheme),
                secondary: resolveColor(colorOverride ?? theme.signalCore, scheme: scheme),
                tertiary: hasLightRing ? resolveColor(theme.signalInk, scheme: scheme) : nil,
                quaternary: nil
            )
        case .finalSealed:
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: false,
                primary: resolveColor(strokeColor, scheme: scheme),
                secondary: resolveColor(theme.surface, scheme: scheme),
                tertiary: nil,
                quaternary: nil
            )
        case .caution:
            let fillColor = (colorOverride == nil) ? theme.saffronMark : strokeColor.opacity(0.2)
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: scheme == .light,
                primary: resolveColor(fillColor, scheme: scheme),
                secondary: resolveColor(colorOverride ?? theme.saffronInk, scheme: scheme),
                tertiary: resolveColor(colorOverride ?? theme.ink, scheme: scheme),
                quaternary: nil
            )
        case .critical:
            let isCompactFilled = size <= 14.0 || variant == .filled
            let inkTone = colorOverride ?? theme.garnetInk
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: false,
                primary: resolveColor(inkTone, scheme: scheme),
                secondary: resolveColor(isCompactFilled ? inkTone : theme.garnetWash, scheme: scheme),
                tertiary: resolveColor(isCompactFilled ? theme.surface : inkTone, scheme: scheme),
                quaternary: nil
            )
        case .brandAlpinePeak:
            return GlacierGlyphTileKey(
                symbol: symbol,
                variant: variant,
                sizeBits: sizeBits,
                scaleBits: scaleBits,
                isLightScheme: false,
                primary: resolveColor(strokeColor, scheme: scheme),
                secondary: resolveColor(strokeColor.opacity(0.16), scheme: scheme),
                tertiary: resolveColor(colorOverride ?? theme.ink, scheme: scheme),
                quaternary: resolveColor(colorOverride ?? theme.ink3, scheme: scheme)
            )
        }
    }

    func tile(
        symbol: GlacierSymbol,
        variant: GlacierGlyphVariant,
        size: CGFloat,
        displayScale: CGFloat,
        theme: GlacierTheme,
        colorOverride: Color?
    ) -> GlacierGlyphTile? {
        guard let key = makeKey(
            symbol: symbol,
            variant: variant,
            size: size,
            displayScale: displayScale,
            theme: theme,
            colorOverride: colorOverride
        ) else {
            return nil
        }

        let rawPixels = (size * displayScale).rounded(.up)
        guard rawPixels.isFinite, rawPixels >= 1, rawPixels <= CGFloat(Self.maxCachedPixelSide) else {
            return nil
        }
        let pixelSide = Int(rawPixels)

        if let cached = entries[key] {
            hitCount += 1
            return cached
        }

        guard let rendered = renderTile(key: key, resolvedSize: size, pixelSide: pixelSide) else {
            return nil
        }

        if entries.count >= maxEntries, !insertionOrder.isEmpty {
            let evicted = insertionOrder.removeFirst()
            entries.removeValue(forKey: evicted)
        }
        entries[key] = rendered
        insertionOrder.append(key)
        missCount += 1
        return rendered
    }

    private func renderTile(
        key: GlacierGlyphTileKey,
        resolvedSize: CGFloat,
        pixelSide: Int
    ) -> GlacierGlyphTile? {
        guard let cgCtx = CGContext(
            data: nil,
            width: pixelSide,
            height: pixelSide,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }

        let effectiveScale = CGFloat(pixelSide) / resolvedSize
        cgCtx.setAllowsAntialiasing(true)
        cgCtx.setShouldAntialias(true)
        // Flip CoreGraphics bottom-left origin to match SwiftUI Canvas top-left coordinate space.
        cgCtx.translateBy(x: 0, y: CGFloat(pixelSide))
        cgCtx.scaleBy(x: effectiveScale, y: -effectiveScale)

        Self.drawGlyphPaths(
            key: key,
            resolvedSize: resolvedSize,
            fill: { path, resolved in
                cgCtx.setFillColor(resolved.cgColor)
                cgCtx.addPath(path.cgPath)
                cgCtx.fillPath()
            },
            stroke: { path, resolved, style in
                cgCtx.setStrokeColor(resolved.cgColor)
                cgCtx.setLineWidth(style.lineWidth)
                cgCtx.setLineCap(style.lineCap)
                cgCtx.setLineJoin(style.lineJoin)
                cgCtx.setMiterLimit(style.miterLimit)
                if style.dash.isEmpty {
                    cgCtx.setLineDash(phase: 0, lengths: [])
                } else {
                    cgCtx.setLineDash(phase: style.dashPhase, lengths: style.dash)
                }
                cgCtx.addPath(path.cgPath)
                cgCtx.strokePath()
            }
        )

        guard let image = cgCtx.makeImage() else {
            return nil
        }
        return GlacierGlyphTile(image: image, effectiveScale: effectiveScale)
    }

    private static func drawGlyphPaths(
        key: GlacierGlyphTileKey,
        resolvedSize: CGFloat,
        fill: (Path, Color.Resolved) -> Void,
        stroke: (Path, Color.Resolved, StrokeStyle) -> Void
    ) {
        let s = resolvedSize / 20.0
        let sw = (key.variant == .filled ? 1.7 : 1.5) * s
        let style = StrokeStyle(lineWidth: sw, lineCap: .round, lineJoin: .round)
        let primary = key.primary
        let secondary = key.secondary ?? primary
        let tertiary = key.tertiary ?? primary
        let quaternary = key.quaternary ?? primary

        func circle(r: CGFloat) -> Path {
            let rr = r * s
            return Path(ellipseIn: CGRect(x: 10 * s - rr, y: 10 * s - rr, width: rr * 2, height: rr * 2))
        }

        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: x * s, y: y * s)
        }

        switch key.symbol {
        case .notStarted:
            stroke(circle(r: 6.5), primary, style)

        case .simulated:
            stroke(circle(r: 6.8), primary, style)
            var diamond = Path()
            diamond.addLines([pt(10, 6.5), pt(13.5, 10), pt(10, 13.5), pt(6.5, 10)])
            diamond.closeSubpath()
            fill(diamond, primary)

        case .queued:
            let dashed = StrokeStyle(lineWidth: sw, lineCap: .round, dash: [2.8 * s, 2.4 * s])
            stroke(circle(r: 6.5), primary, dashed)

        case .live:
            stroke(circle(r: 7.0), primary, style)
            fill(circle(r: 3.4), secondary)
            if let liveOutline = key.tertiary {
                stroke(circle(r: 3.4), liveOutline, StrokeStyle(lineWidth: 0.8 * s))
            }

        case .awaitingApproval:
            stroke(circle(r: 7.0), primary, style)
            var bars = Path()
            bars.move(to: pt(8, 6.8))
            bars.addLine(to: pt(8, 13.2))
            bars.move(to: pt(12, 6.8))
            bars.addLine(to: pt(12, 13.2))
            stroke(bars, primary, style)

        case .succeeded:
            stroke(circle(r: 7.0), primary, style)
            var check = Path()
            check.move(to: pt(6.6, 10.2))
            check.addLine(to: pt(9.1, 12.6))
            check.addLine(to: pt(13.6, 7.4))
            stroke(check, primary, style)

        case .finalSealed:
            stroke(circle(r: 8.0), primary, style)
            fill(circle(r: 4.8), primary)
            var check = Path()
            check.move(to: pt(7.6, 10.1))
            check.addLine(to: pt(9.4, 11.9))
            check.addLine(to: pt(12.6, 8.2))
            stroke(check, secondary, StrokeStyle(lineWidth: 1.4 * s, lineCap: .round, lineJoin: .round))

        case .caution:
            var tri = Path()
            tri.addLines([pt(10, 2.8), pt(17.6, 16.2), pt(2.4, 16.2)])
            tri.closeSubpath()
            fill(tri, primary)
            let cautionStrokeW = key.isLightScheme ? max(1.5, sw) : sw
            stroke(tri, secondary, StrokeStyle(lineWidth: cautionStrokeW, lineCap: .round, lineJoin: .round))
            var bang = Path()
            bang.move(to: pt(10, 7.5))
            bang.addLine(to: pt(10, 11.7))
            stroke(bang, tertiary, StrokeStyle(lineWidth: 1.5 * s, lineCap: .round))
            fill(Path(ellipseIn: CGRect(x: 9.1 * s, y: 13.2 * s, width: 1.8 * s, height: 1.8 * s)), tertiary)

        case .failed:
            let rect = CGRect(x: 3 * s, y: 3 * s, width: 14 * s, height: 14 * s)
            stroke(Path(roundedRect: rect, cornerRadius: 2.5 * s), primary, style)
            var cross = Path()
            cross.move(to: pt(7, 7))
            cross.addLine(to: pt(13, 13))
            cross.move(to: pt(13, 7))
            cross.addLine(to: pt(7, 13))
            stroke(cross, primary, style)

        case .critical:
            let isCompactFilled = resolvedSize <= 14.0 || key.variant == .filled
            var oct = Path()
            oct.addLines([
                pt(7.1, 2.5), pt(12.9, 2.5),
                pt(17.5, 7.1), pt(17.5, 12.9),
                pt(12.9, 17.5), pt(7.1, 17.5),
                pt(2.5, 12.9), pt(2.5, 7.1),
            ])
            oct.closeSubpath()
            fill(oct, secondary)
            if !isCompactFilled {
                stroke(oct, primary, StrokeStyle(lineWidth: 1.6 * s, lineJoin: .round))
            }
            var bang = Path()
            bang.move(to: pt(10, 6.2))
            bang.addLine(to: pt(10, 11.4))
            stroke(bang, tertiary, StrokeStyle(lineWidth: (isCompactFilled ? 2.0 : 1.7) * s, lineCap: .round))
            fill(Path(ellipseIn: CGRect(x: 8.9 * s, y: 12.9 * s, width: 2.2 * s, height: 2.2 * s)), tertiary)

        case .incomplete:
            stroke(circle(r: 6.8), primary, style)
            var leftHalf = Path()
            leftHalf.addArc(center: pt(10, 10), radius: 6.8 * s, startAngle: .degrees(90), endAngle: .degrees(270), clockwise: false)
            leftHalf.closeSubpath()
            fill(leftHalf, primary)

        case .skipped:
            stroke(circle(r: 6.8), primary, style)
            var slash = Path()
            slash.move(to: pt(5.2, 14.8))
            slash.addLine(to: pt(14.8, 5.2))
            stroke(slash, primary, style)

        case .bridgePending:
            var dia = Path()
            dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
            dia.closeSubpath()
            stroke(dia, primary, style)

        case .bridgeAttested:
            var dia = Path()
            dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
            dia.closeSubpath()
            stroke(dia, primary, style)
            var inner = Path()
            inner.addLines([pt(10, 6.2), pt(13.8, 10), pt(10, 13.8), pt(6.2, 10)])
            inner.closeSubpath()
            fill(inner, primary)

        case .bridgeFinalized:
            var dia = Path()
            dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
            dia.closeSubpath()
            fill(dia, primary)

        case .atomicBundle:
            let bStyle = StrokeStyle(lineWidth: 1.4 * s, lineCap: .square, lineJoin: .miter)
            var brackets = Path()
            brackets.addLines([pt(6.5, 3.5), pt(3.0, 3.5), pt(3.0, 16.5), pt(6.5, 16.5)])
            brackets.move(to: pt(5.3, 3.5))
            brackets.addLine(to: pt(5.3, 16.5))
            brackets.addLines([pt(13.5, 3.5), pt(17.0, 3.5), pt(17.0, 16.5), pt(13.5, 16.5)])
            brackets.move(to: pt(14.7, 3.5))
            brackets.addLine(to: pt(14.7, 16.5))
            stroke(brackets, primary, bStyle)

        case .brandAlpinePeak:
            var peak = Path()
            peak.addLines([pt(10, 2.4), pt(17.5, 11.8), pt(2.5, 11.8)])
            peak.closeSubpath()
            fill(peak, secondary)
            stroke(peak, primary, style)
            var ridge = Path()
            ridge.move(to: pt(10, 2.4))
            ridge.addLine(to: pt(12.2, 11.8))
            stroke(ridge, primary, StrokeStyle(lineWidth: 1.15 * s, lineCap: .round))
            var bar1 = Path(); bar1.move(to: pt(3.0, 14.3)); bar1.addLine(to: pt(17.0, 14.3))
            var bar2 = Path(); bar2.move(to: pt(4.6, 16.5)); bar2.addLine(to: pt(15.4, 16.5))
            var bar3 = Path(); bar3.move(to: pt(6.6, 18.6)); bar3.addLine(to: pt(13.4, 18.6))
            stroke(bar1, tertiary, StrokeStyle(lineWidth: 1.4 * s, lineCap: .round))
            stroke(bar2, primary, StrokeStyle(lineWidth: 1.3 * s, lineCap: .round))
            stroke(bar3, quaternary, StrokeStyle(lineWidth: 1.2 * s, lineCap: .round))
        }
    }
}
#endif

/// Pure-vector SwiftUI glyph renderer for all 16 status glyphs + `hpm.brand.alpine-peak` on the exact
/// `20x20` grid defined in SPEC-16 §5.1 (`1.5pt` stroke, true regular 8-vertex octagon for `.critical`),
/// backed by a bounded `@MainActor` Display P3 `CGImage` tile cache with Canvas fallback.
/// Scales cleanly to `20pt` automatically under `CVD+`.
public struct GlacierStatusGlyphView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.displayScale) private var displayScale

    public let symbol: GlacierSymbol
    public let size: CGFloat?
    public let variant: GlacierGlyphVariant
    public let colorOverride: Color?

    public init(
        _ symbol: GlacierSymbol,
        size: CGFloat? = nil,
        variant: GlacierGlyphVariant = .outlined,
        color: Color? = nil
    ) {
        self.symbol = symbol
        self.size = size
        self.variant = variant
        self.colorOverride = color
    }

    public var body: some View {
        let resolvedSize = size ?? theme.statusGlyphSize
        #if canImport(CoreGraphics)
        if let tile = GlacierGlyphTileCache.shared.tile(
            symbol: symbol,
            variant: variant,
            size: resolvedSize,
            displayScale: displayScale,
            theme: theme,
            colorOverride: colorOverride
        ) {
            Image(tile.image, scale: tile.effectiveScale, label: Text(symbol.accessibilityName))
                .renderingMode(.original)
                .frame(width: resolvedSize, height: resolvedSize)
        } else {
            canvasFallback(resolvedSize: resolvedSize)
        }
        #else
        canvasFallback(resolvedSize: resolvedSize)
        #endif
    }

    private func canvasFallback(resolvedSize: CGFloat) -> some View {
        let strokeColor = colorOverride ?? symbol.semanticColor(in: theme)

        return Canvas { ctx, canvasSize in
            let s = min(canvasSize.width, canvasSize.height) / 20.0
            let sw = (variant == .filled ? 1.7 : 1.5) * s
            let style = StrokeStyle(lineWidth: sw, lineCap: .round, lineJoin: .round)

            func circle(r: CGFloat) -> Path {
                let rr = r * s
                return Path(ellipseIn: CGRect(x: 10 * s - rr, y: 10 * s - rr, width: rr * 2, height: rr * 2))
            }

            func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: x * s, y: y * s)
            }

            switch symbol {
            case .notStarted:
                ctx.stroke(circle(r: 6.5), with: .color(strokeColor), style: style)

            case .simulated:
                ctx.stroke(circle(r: 6.8), with: .color(strokeColor), style: style)
                var diamond = Path()
                diamond.addLines([pt(10, 6.5), pt(13.5, 10), pt(10, 13.5), pt(6.5, 10)])
                diamond.closeSubpath()
                ctx.fill(diamond, with: .color(strokeColor))

            case .queued:
                let dashed = StrokeStyle(lineWidth: sw, lineCap: .round, dash: [2.8 * s, 2.4 * s])
                ctx.stroke(circle(r: 6.5), with: .color(strokeColor), style: dashed)

            case .live:
                ctx.stroke(circle(r: 7.0), with: .color(strokeColor), style: style)
                ctx.fill(circle(r: 3.4), with: .color(colorOverride ?? theme.signalCore))
                if theme.colorScheme == .light && colorOverride == nil {
                    ctx.stroke(circle(r: 3.4), with: .color(theme.signalInk), lineWidth: 0.8 * s)
                }

            case .awaitingApproval:
                ctx.stroke(circle(r: 7.0), with: .color(strokeColor), style: style)
                var bars = Path()
                bars.move(to: pt(8, 6.8))
                bars.addLine(to: pt(8, 13.2))
                bars.move(to: pt(12, 6.8))
                bars.addLine(to: pt(12, 13.2))
                ctx.stroke(bars, with: .color(strokeColor), style: style)

            case .succeeded:
                ctx.stroke(circle(r: 7.0), with: .color(strokeColor), style: style)
                var check = Path()
                check.move(to: pt(6.6, 10.2))
                check.addLine(to: pt(9.1, 12.6))
                check.addLine(to: pt(13.6, 7.4))
                ctx.stroke(check, with: .color(strokeColor), style: style)

            case .finalSealed:
                ctx.stroke(circle(r: 8.0), with: .color(strokeColor), style: style)
                ctx.fill(circle(r: 4.8), with: .color(strokeColor))
                var check = Path()
                check.move(to: pt(7.6, 10.1))
                check.addLine(to: pt(9.4, 11.9))
                check.addLine(to: pt(12.6, 8.2))
                ctx.stroke(
                    check,
                    with: .color(theme.surface),
                    style: StrokeStyle(lineWidth: 1.4 * s, lineCap: .round, lineJoin: .round)
                )

            case .caution:
                var tri = Path()
                tri.addLines([pt(10, 2.8), pt(17.6, 16.2), pt(2.4, 16.2)])
                tri.closeSubpath()
                ctx.fill(tri, with: .color(colorOverride == nil ? theme.saffronMark : strokeColor.opacity(0.2)))
                // Mandatory 1.5pt saffronInk outline on saffronMark in Light mode (1.73:1 -> AAA legibility).
                let cautionStrokeW = theme.colorScheme == .light ? max(1.5, sw) : sw
                ctx.stroke(
                    tri,
                    with: .color(colorOverride ?? theme.saffronInk),
                    style: StrokeStyle(lineWidth: cautionStrokeW, lineCap: .round, lineJoin: .round)
                )
                var bang = Path()
                bang.move(to: pt(10, 7.5))
                bang.addLine(to: pt(10, 11.7))
                let markInk = colorOverride ?? theme.ink
                ctx.stroke(bang, with: .color(markInk), style: StrokeStyle(lineWidth: 1.5 * s, lineCap: .round))
                ctx.fill(
                    Path(ellipseIn: CGRect(x: 9.1 * s, y: 13.2 * s, width: 1.8 * s, height: 1.8 * s)),
                    with: .color(markInk)
                )

            case .failed:
                let rect = CGRect(x: 3 * s, y: 3 * s, width: 14 * s, height: 14 * s)
                ctx.stroke(Path(roundedRect: rect, cornerRadius: 2.5 * s), with: .color(strokeColor), style: style)
                var cross = Path()
                cross.move(to: pt(7, 7))
                cross.addLine(to: pt(13, 13))
                cross.move(to: pt(13, 7))
                cross.addLine(to: pt(7, 13))
                ctx.stroke(cross, with: .color(strokeColor), style: style)

            case .critical:
                // True regular 8-vertex octagon — GARNET ONLY (SPEC-16 §5.1).
                // At <= 14pt, fill solid garnet with knocked-out `!` for crisp optical silhouette legibility.
                let isCompactFilled = resolvedSize <= 14.0 || variant == .filled
                let inkTone = colorOverride ?? theme.garnetInk
                let bangTone = isCompactFilled ? theme.surface : inkTone
                var oct = Path()
                oct.addLines([
                    pt(7.1, 2.5), pt(12.9, 2.5),
                    pt(17.5, 7.1), pt(17.5, 12.9),
                    pt(12.9, 17.5), pt(7.1, 17.5),
                    pt(2.5, 12.9), pt(2.5, 7.1),
                ])
                oct.closeSubpath()
                ctx.fill(oct, with: .color(isCompactFilled ? inkTone : theme.garnetWash))
                if !isCompactFilled {
                    ctx.stroke(oct, with: .color(inkTone), style: StrokeStyle(lineWidth: 1.6 * s, lineJoin: .round))
                }
                var bang = Path()
                bang.move(to: pt(10, 6.2))
                bang.addLine(to: pt(10, 11.4))
                ctx.stroke(bang, with: .color(bangTone), style: StrokeStyle(lineWidth: (isCompactFilled ? 2.0 : 1.7) * s, lineCap: .round))
                ctx.fill(
                    Path(ellipseIn: CGRect(x: 8.9 * s, y: 12.9 * s, width: 2.2 * s, height: 2.2 * s)),
                    with: .color(bangTone)
                )

            case .incomplete:
                ctx.stroke(circle(r: 6.8), with: .color(strokeColor), style: style)
                var leftHalf = Path()
                leftHalf.addArc(center: pt(10, 10), radius: 6.8 * s, startAngle: .degrees(90), endAngle: .degrees(270), clockwise: false)
                leftHalf.closeSubpath()
                ctx.fill(leftHalf, with: .color(strokeColor))

            case .skipped:
                ctx.stroke(circle(r: 6.8), with: .color(strokeColor), style: style)
                var slash = Path()
                slash.move(to: pt(5.2, 14.8))
                slash.addLine(to: pt(14.8, 5.2))
                ctx.stroke(slash, with: .color(strokeColor), style: style)

            case .bridgePending:
                var dia = Path()
                dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
                dia.closeSubpath()
                ctx.stroke(dia, with: .color(strokeColor), style: style)

            case .bridgeAttested:
                // Hollow outer diamond + solid inner diamond — disambiguated from `.incomplete` half-circle.
                var dia = Path()
                dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
                dia.closeSubpath()
                ctx.stroke(dia, with: .color(strokeColor), style: style)
                var inner = Path()
                inner.addLines([pt(10, 6.2), pt(13.8, 10), pt(10, 13.8), pt(6.2, 10)])
                inner.closeSubpath()
                ctx.fill(inner, with: .color(strokeColor))

            case .bridgeFinalized:
                var dia = Path()
                dia.addLines([pt(10, 2.5), pt(17.5, 10), pt(10, 17.5), pt(2.5, 10)])
                dia.closeSubpath()
                ctx.fill(dia, with: .color(strokeColor))

            case .atomicBundle:
                let bStyle = StrokeStyle(lineWidth: 1.4 * s, lineCap: .square, lineJoin: .miter)
                var brackets = Path()
                brackets.addLines([pt(6.5, 3.5), pt(3.0, 3.5), pt(3.0, 16.5), pt(6.5, 16.5)])
                brackets.move(to: pt(5.3, 3.5))
                brackets.addLine(to: pt(5.3, 16.5))
                brackets.addLines([pt(13.5, 3.5), pt(17.0, 3.5), pt(17.0, 16.5), pt(13.5, 16.5)])
                brackets.move(to: pt(14.7, 3.5))
                brackets.addLine(to: pt(14.7, 16.5))
                ctx.stroke(brackets, with: .color(strokeColor), style: bStyle)

            case .brandAlpinePeak:
                var peak = Path()
                peak.addLines([pt(10, 2.4), pt(17.5, 11.8), pt(2.5, 11.8)])
                peak.closeSubpath()
                ctx.fill(peak, with: .color(strokeColor.opacity(0.16)))
                ctx.stroke(peak, with: .color(strokeColor), style: style)
                var ridge = Path()
                ridge.move(to: pt(10, 2.4))
                ridge.addLine(to: pt(12.2, 11.8))
                ctx.stroke(ridge, with: .color(strokeColor), style: StrokeStyle(lineWidth: 1.15 * s, lineCap: .round))
                // 3 compressed firn strata bars
                var bar1 = Path(); bar1.move(to: pt(3.0, 14.3)); bar1.addLine(to: pt(17.0, 14.3))
                var bar2 = Path(); bar2.move(to: pt(4.6, 16.5)); bar2.addLine(to: pt(15.4, 16.5))
                var bar3 = Path(); bar3.move(to: pt(6.6, 18.6)); bar3.addLine(to: pt(13.4, 18.6))
                ctx.stroke(bar1, with: .color(colorOverride ?? theme.ink), style: StrokeStyle(lineWidth: 1.4 * s, lineCap: .round))
                ctx.stroke(bar2, with: .color(strokeColor), style: StrokeStyle(lineWidth: 1.3 * s, lineCap: .round))
                ctx.stroke(bar3, with: .color(colorOverride ?? theme.ink3), style: StrokeStyle(lineWidth: 1.2 * s, lineCap: .round))
            }
        }
        .frame(width: resolvedSize, height: resolvedSize)
        .accessibilityLabel(symbol.accessibilityName)
    }
}
