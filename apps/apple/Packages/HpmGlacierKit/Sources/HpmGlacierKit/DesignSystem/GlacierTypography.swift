import SwiftUI

/// Supported display locales for deterministic numeric formatting parity (SPEC-11 C9 / SPEC-16 §4.3).
public enum GlacierLocale: String, Codable, Hashable, CaseIterable, Sendable {
    case enUS = "en-US"
    case deCH = "de-CH"
    case pseudo = "pseudo"
}

/// Three-voice semantic typography scale matching SPEC-16 §4.1–4.2 (Fable 5.2 upgrade).
/// - Voice 1: Instrument Serif (falls back to Apple New York ONLY on `legibilityWeight == .bold`
///   or Increase Contrast — NOT `AX3`! Uses `.kerning` to preserve `fi`/`fl` ligatures; omitted on watchOS).
/// - Voice 2: SF Pro / SF Compact with `.monospacedDigit()` for financial amounts; allows `.semibold` at `<= 15pt`.
/// - Voice 3: SF Mono for HCL source, EIP-55 addresses, `0x` hashes, block pins, and axis ticks.
public enum GlacierTextRole: Sendable {
    case verdict
    case verdictCompact
    case pageTitle
    case figure
    case title
    case bodyLg
    case body
    case bodyMedium
    case bodySemibold
    case label
    case labelSemibold
    case code
    case hash
    case axisTick
}

public enum GlacierTypography {
    /// PostScript name for bundled Instrument Serif Regular (zero italics!).
    public static let displaySerifFontName = "InstrumentSerif-Regular"

    /// Maximum point size permitted to use `.semibold` weight (`<= 15pt` per SPEC-16 / Fable 5.2).
    public static let maxSemiboldSizePt: CGFloat = 15.0

    public static func allowsSemibold(sizePt: CGFloat) -> Bool {
        sizePt <= maxSemiboldSizePt
    }

    public static func font(
        for role: GlacierTextRole,
        dynamicTypeSize: DynamicTypeSize = .large,
        legibilityWeight: LegibilityWeight? = nil,
        isIncreasedContrast: Bool = false
    ) -> Font {
        #if os(watchOS)
        _ = (dynamicTypeSize, legibilityWeight, isIncreasedContrast)
        switch role {
        case .verdict: return .system(size: 22, weight: .semibold, design: .rounded)
        case .verdictCompact: return .system(size: 20, weight: .semibold, design: .rounded)
        case .pageTitle: return .system(size: 20, weight: .semibold, design: .default)
        case .figure: return .system(size: 24, weight: .medium, design: .default).monospacedDigit()
        case .title: return .system(size: 16, weight: .medium, design: .default)
        case .bodyLg: return .system(size: 15, weight: .regular, design: .default)
        case .body: return .system(size: 14, weight: .regular, design: .default)
        case .bodyMedium: return .system(size: 14, weight: .medium, design: .default)
        case .bodySemibold: return .system(size: 14, weight: .semibold, design: .default)
        case .label: return .system(size: 12, weight: .medium, design: .default)
        case .labelSemibold: return .system(size: 12, weight: .semibold, design: .default)
        case .code: return .system(size: 11, weight: .regular, design: .monospaced).monospacedDigit()
        case .hash: return .system(size: 11, weight: .regular, design: .monospaced).monospacedDigit()
        case .axisTick: return .system(size: 10, weight: .regular, design: .monospaced).monospacedDigit()
        }
        #else
        // Fall back from Instrument Serif to Apple New York strictly on Bold Text or Increase Contrast
        // (NOT AX3 Dynamic Type, so large accessibility displays retain authentic display voice!).
        let useNewYorkFallback = (legibilityWeight == .bold) || isIncreasedContrast
        #if os(macOS)
        let verdictSize: CGFloat = 48
        let verdictCompactSize: CGFloat = 44
        let bodyLgSize: CGFloat = 15
        let bodySize: CGFloat = 13
        let labelSize: CGFloat = 12
        let hashSize: CGFloat = 11.5
        #else
        let isAx5 = dynamicTypeSize >= .accessibility5
        let isAx3 = dynamicTypeSize >= .accessibility3
        let verdictSize: CGFloat = isAx5 ? 56 : (isAx3 ? 48 : 42)
        let verdictCompactSize: CGFloat = isAx5 ? 50 : (isAx3 ? 44 : 36)
        let bodyLgSize: CGFloat = 17
        let bodySize: CGFloat = 15
        let labelSize: CGFloat = 13
        let hashSize: CGFloat = 12
        #endif

        switch role {
        case .verdict:
            if useNewYorkFallback {
                return .system(size: verdictSize, weight: legibilityWeight == .bold ? .medium : .regular, design: .serif)
            }
            return .custom(displaySerifFontName, size: verdictSize, relativeTo: .largeTitle)
        case .verdictCompact:
            if useNewYorkFallback {
                return .system(size: verdictCompactSize, weight: legibilityWeight == .bold ? .medium : .regular, design: .serif)
            }
            return .custom(displaySerifFontName, size: verdictCompactSize, relativeTo: .largeTitle)
        case .pageTitle:
            if useNewYorkFallback {
                return .system(size: 34, weight: legibilityWeight == .bold ? .medium : .regular, design: .serif)
            }
            return .custom(displaySerifFontName, size: 34, relativeTo: .title)
        case .figure:
            return .system(size: 28, weight: .medium, design: .default).monospacedDigit()
        case .title:
            return .system(size: 17, weight: .medium, design: .default)
        case .bodyLg:
            return .system(size: bodyLgSize, weight: .regular, design: .default)
        case .body:
            return .system(size: bodySize, weight: .regular, design: .default)
        case .bodyMedium:
            return .system(size: bodySize, weight: .medium, design: .default)
        case .bodySemibold:
            let weight: Font.Weight = allowsSemibold(sizePt: bodySize) ? .semibold : .medium
            return .system(size: bodySize, weight: weight, design: .default)
        case .label:
            return .system(size: labelSize, weight: .medium, design: .default)
        case .labelSemibold:
            let weight: Font.Weight = allowsSemibold(sizePt: labelSize) ? .semibold : .medium
            return .system(size: labelSize, weight: weight, design: .default)
        case .code:
            return .system(size: 13, weight: .regular, design: .monospaced).monospacedDigit()
        case .hash:
            return .system(size: hashSize, weight: .regular, design: .monospaced).monospacedDigit()
        case .axisTick:
            return .system(size: 11, weight: .regular, design: .monospaced).monospacedDigit()
        }
        #endif
    }

    /// Tapered display kerning preserving `fi`/`fl` ligatures in Instrument Serif:
    /// `-0.03em` at `>= 40pt`, `-0.015em` at `34pt`, and `0` under AX Dynamic Type sizes.
    public static func kerning(for role: GlacierTextRole, dynamicTypeSize: DynamicTypeSize = .large) -> CGFloat {
        guard dynamicTypeSize < .accessibility1 else { return 0 }
        switch role {
        case .verdict:
            #if os(macOS)
            return -1.44 // -0.03em at 48pt
            #else
            return -1.26 // -0.03em at 42pt
            #endif
        case .verdictCompact:
            #if os(macOS)
            return -1.32 // -0.03em at 44pt
            #else
            return -0.54 // -0.015em at 36pt
            #endif
        case .pageTitle:
            return -0.51 // -0.015em at 34pt
        default:
            return tracking(for: role)
        }
    }

    public static func tracking(for role: GlacierTextRole) -> CGFloat {
        switch role {
        case .verdict: return -1.44
        case .verdictCompact: return -1.32
        case .pageTitle: return -0.51
        case .figure: return -0.5
        case .title: return -0.17
        default: return 0
        }
    }

    public static func isDisplaySerifRole(_ role: GlacierTextRole) -> Bool {
        role == .verdict || role == .verdictCompact || role == .pageTitle
    }
}

public struct GlacierTextStyleModifier: ViewModifier {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.legibilityWeight) private var legibilityWeight
    @Environment(\.glacierTheme) private var theme
    public let role: GlacierTextRole

    public func body(content: Content) -> some View {
        let resolvedFont = GlacierTypography.font(
            for: role,
            dynamicTypeSize: dynamicTypeSize,
            legibilityWeight: legibilityWeight,
            isIncreasedContrast: theme.isIncreasedContrast
        )
        // Preserve Instrument Serif ligatures with tapered `.kerning` on display serif roles.
        if GlacierTypography.isDisplaySerifRole(role) {
            let kern = GlacierTypography.kerning(for: role, dynamicTypeSize: dynamicTypeSize)
            content
                .font(resolvedFont)
                .kerning(kern)
        } else {
            let amount = GlacierTypography.tracking(for: role)
            content
                .font(resolvedFont)
                .tracking(amount)
        }
    }
}

/// Scoped rolling numeric text transition STRICTLY for `>= 1,000 ms` live-ticking values:
/// - Depleting SimulationCertificate TTL countdown (`countsDown: true`, 1s cadence)
/// - Streaming Menu Bar / Fleet / Dynamic Island portfolio ticks (`>= 1s`)
/// Sub-second feeds (e.g. 200ms Base Denim / OP Flashblocks block numbers) hard-cut instantaneously
/// (`minRollIntervalSeconds >= 1.0`) to prevent 120Hz lock & blurry smear.
/// NEVER attach to frame-0 Review Desk / Approval certified amounts!
public struct GlacierLiveNumericModifier<V: Equatable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.glacierDisableMotion) private var disableMotion
    public let value: V
    public let countsDown: Bool
    public let minRollIntervalSeconds: TimeInterval

    @State private var lastUpdateAt: Date?
    @State private var shouldRoll: Bool = false

    public func body(content: Content) -> some View {
        let allowRoll = !reduceMotion && !disableMotion && shouldRoll
        Group {
            if allowRoll {
                content
                    .monospacedDigit()
                    .contentTransition(.numericText(countsDown: countsDown))
                    .animation(GlacierMotion.snappyAnimation, value: value)
            } else {
                content
                    .monospacedDigit()
                    .contentTransition(.identity)
            }
        }
        .onChange(of: value) { _, _ in
            let now = Date()
            if let prev = lastUpdateAt {
                shouldRoll = now.timeIntervalSince(prev) >= max(1.0, minRollIntervalSeconds)
            } else {
                shouldRoll = false
            }
            lastUpdateAt = now
        }
    }
}

public extension View {
    func glacierText(_ role: GlacierTextRole) -> some View {
        modifier(GlacierTextStyleModifier(role: role))
    }

    func glacierLiveNumeric<V: Equatable>(
        value: V,
        countsDown: Bool = false,
        minRollIntervalSeconds: TimeInterval = 1.0
    ) -> some View {
        modifier(
            GlacierLiveNumericModifier(
                value: value,
                countsDown: countsDown,
                minRollIntervalSeconds: minRollIntervalSeconds
            )
        )
    }
}

/// Pure integer financial & numeric formatter — ZERO floating-point monetary arithmetic!
/// Enforces explicit `+` and true Unicode minus `−` (U+2212), authentic `de-CH` grouping (`’` U+2019),
/// `en-US` grouping (`,`), and honest `—` for `Unpriced` / `≥` prefix for incomplete partial sums.
public enum GlacierNumberFormatter {
    /// True Unicode minus sign (U+2212) mandated by SPEC-16 §4.3.
    public static let unicodeMinus = "\u{2212}"
    /// Authentic Swiss thousands separator (U+2019 RIGHT SINGLE QUOTATION MARK).
    public static let swissGrouping = "\u{2019}"
    /// Em dash for `ValuationOutcome::Unpriced` (NEVER substitute `0`).
    public static let unpricedDash = "\u{2014}"
    /// Partial-sum lower-bound prefix.
    public static let incompletePrefix = "\u{2265}"

    /// Formats a signed scaled integer (`rawUnits` in `10^-scale` units) without floats.
    /// Example: `formatSignedScaled(124015, scale: 2, symbol: "USDC", showPlus: true, locale: .deCH)`
    /// returns `"+1’240.15 USDC"`.
    public static func formatSignedScaled(
        _ rawUnits: Int64,
        scale: Int,
        symbol: String? = nil,
        showPlus: Bool = false,
        incomplete: Bool = false,
        locale: GlacierLocale = .enUS
    ) -> String {
        let isNegative = rawUnits < 0
        let magnitude: UInt64 = rawUnits == Int64.min
            ? UInt64(Int64.max) &+ 1
            : UInt64(isNegative ? -rawUnits : rawUnits)

        let sign: String
        if isNegative {
            sign = unicodeMinus
        } else if showPlus && magnitude > 0 {
            sign = "+"
        } else {
            sign = ""
        }

        let digits = String(magnitude)
        let wholePart: String
        let fracPart: String

        if scale <= 0 {
            wholePart = digits
            fracPart = ""
        } else if digits.count <= scale {
            wholePart = "0"
            fracPart = String(repeating: "0", count: scale - digits.count) + digits
        } else {
            let splitIndex = digits.index(digits.endIndex, offsetBy: -scale)
            wholePart = String(digits[..<splitIndex])
            fracPart = String(digits[splitIndex...])
        }

        let sep = (locale == .deCH) ? swissGrouping : ","
        let groupedWhole = groupThousands(wholePart, separator: sep)
        let prefix = incomplete ? "\(incompletePrefix) " : ""
        let number = fracPart.isEmpty ? "\(prefix)\(sign)\(groupedWhole)" : "\(prefix)\(sign)\(groupedWhole).\(fracPart)"

        let decorated: String
        if let symbol, !symbol.isEmpty {
            decorated = "\(number) \(symbol)"
        } else {
            decorated = number
        }
        return locale == .pseudo ? "[\(decorated)]" : decorated
    }

    /// Formats basis points cleanly with explicit `+` / Unicode `−` (`U+2212`) when signed.
    public static func formatBps(_ bps: Int64, showPlus: Bool = false, locale: GlacierLocale = .enUS) -> String {
        formatSignedScaled(bps, scale: 0, symbol: "bps", showPlus: showPlus, locale: locale)
    }

    /// Formats integer block number pin (`#54,218,400` or `#54’218’400`).
    public static func formatBlockPin(_ block: UInt64, locale: GlacierLocale = .enUS) -> String {
        let sep = (locale == .deCH) ? swissGrouping : ","
        return "#\(groupThousands(String(block), separator: sep))"
    }

    /// Formats countdown seconds as `MM:SS` or `HH:MM:SS` using zero floats.
    public static func formatCountdown(seconds: Int) -> String {
        let clamped = max(0, seconds)
        let hrs = clamped / 3600
        let mins = (clamped % 3600) / 60
        let secs = clamped % 60
        if hrs > 0 {
            return String(format: "%02d:%02d:%02d", hrs, mins, secs)
        }
        return String(format: "%02d:%02d", mins, secs)
    }

    /// Groups a hex fingerprint into 4-char blocks for easy side-by-side wallet verification (e.g. `8e4a 39b4 f201`).
    public static func groupHexFingerprint(_ hex: String, groupSize: Int = 4) -> String {
        let stripped = hex.replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: " ", with: "")
            .lowercased()
        let size = max(2, groupSize)
        var out = ""
        for (idx, ch) in stripped.enumerated() {
            if idx > 0 && idx % size == 0 {
                out.append(" ")
            }
            out.append(ch)
        }
        return out
    }

    /// Applies locale grouping to a pre-formatted `en-US` number string (replaces ASCII `-` with `U+2212`
    /// and `,` with `U+2019` under `de-CH`).
    public static func localizePreformatted(_ text: String, locale: GlacierLocale) -> String {
        var result = text.replacingOccurrences(of: "-", with: unicodeMinus)
        if locale == .deCH {
            result = result.replacingOccurrences(of: ",", with: swissGrouping)
        }
        if locale == .pseudo {
            result = "[\(result) ···]"
        }
        return result
    }

    private static func groupThousands(_ digits: String, separator: String) -> String {
        guard digits.count > 3 else { return digits }
        var output = ""
        output.reserveCapacity(digits.count + (digits.count / 3))
        let count = digits.count
        for (idx, ch) in digits.enumerated() {
            if idx > 0 && (count - idx) % 3 == 0 {
                output.append(separator)
            }
            output.append(ch)
        }
        return output
    }
}
