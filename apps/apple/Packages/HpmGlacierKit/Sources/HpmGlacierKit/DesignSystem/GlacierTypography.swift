import SwiftUI

/// Supported display locales for deterministic numeric formatting parity (SPEC-11 C9 / SPEC-16 §4.3).
public enum GlacierLocale: String, Codable, Hashable, CaseIterable, Sendable {
    case enUS = "en-US"
    case deCH = "de-CH"
    case pseudo = "pseudo"
}

/// Shared interface and technical roles with native Dynamic Type adaptations.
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
    /// Legacy PostScript name for bundled Instrument Serif Regular.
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
        let token = spec(for: role)
        #if os(macOS)
        let size = token.macosSizePt
        #else
        let size = dynamicTypeSize >= .accessibility5 ? token.iosAx5SizePt
            : dynamicTypeSize >= .accessibility3 ? token.iosAx3SizePt : token.iosSizePt
        #endif
        let emphasized = role == .bodySemibold || role == .labelSemibold
        let boldHeading = (legibilityWeight == .bold || isIncreasedContrast)
            && (role == .verdict || role == .verdictCompact || role == .pageTitle)
        let weight: Font.Weight = boldHeading || (emphasized && allowsSemibold(sizePt: size))
            ? .semibold : (token.weight >= 500 || emphasized ? .medium : .regular)
        let font = Font.system(size: size, weight: weight, design: token.voice == "mono" ? .monospaced : .default)
        return token.tabularNums ? font.monospacedDigit() : font
        #endif
    }

    private static func spec(for role: GlacierTextRole) -> GlacierTypeRoleSpec {
        switch role {
        case .verdict:
            #if os(macOS)
            return GlacierTypographySpec.verdict
            #else
            return GlacierTypographySpec.verdictMobile
            #endif
        case .verdictCompact: return GlacierTypographySpec.verdictMobile
        case .pageTitle:
            #if os(macOS)
            return GlacierTypographySpec.pageTitle
            #else
            return GlacierTypographySpec.pageMobile
            #endif
        case .figure: return GlacierTypographySpec.figure
        case .title: return GlacierTypographySpec.title
        case .bodyLg: return GlacierTypographySpec.bodyLg
        case .body: return GlacierTypographySpec.body
        case .bodyMedium, .bodySemibold: return GlacierTypographySpec.control
        case .label, .labelSemibold: return GlacierTypographySpec.label
        case .code: return GlacierTypographySpec.code
        case .hash: return GlacierTypographySpec.hash
        case .axisTick: return GlacierTypographySpec.axisTick
        }
    }

    public static func kerning(for role: GlacierTextRole, dynamicTypeSize: DynamicTypeSize = .large) -> CGFloat {
        dynamicTypeSize >= .accessibility1 ? 0 : tracking(for: role)
    }

    public static func tracking(for role: GlacierTextRole) -> CGFloat {
        let token = spec(for: role)
        #if os(macOS)
        return token.macosSizePt * token.trackingEm
        #elseif os(watchOS)
        return 0
        #else
        return token.iosSizePt * token.trackingEm
        #endif
    }

    public static func isDisplaySerifRole(_ role: GlacierTextRole) -> Bool {
        spec(for: role).voice == "display"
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
        content
            .font(resolvedFont)
            .tracking(GlacierTypography.kerning(for: role, dynamicTypeSize: dynamicTypeSize))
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
        let magnitude: UInt64 = rawUnits.magnitude
        let effectiveScale = max(0, scale)

        let digitCount = decimalDigitCount(magnitude)
        let wholeDigits: Int
        let leadingFracZeros: Int
        let fracFromMag: Int
        if effectiveScale == 0 {
            wholeDigits = digitCount
            leadingFracZeros = 0
            fracFromMag = 0
        } else if digitCount <= effectiveScale {
            wholeDigits = 1
            leadingFracZeros = effectiveScale - digitCount
            fracFromMag = digitCount
        } else {
            wholeDigits = digitCount - effectiveScale
            leadingFracZeros = 0
            fracFromMag = effectiveScale
        }

        let isDeCH = (locale == .deCH)
        let isPseudo = (locale == .pseudo)
        let sepCount = (wholeDigits - 1) / 3
        let sepBytes = isDeCH ? 3 : 1
        let nonEmptySymbol: String? = (symbol?.isEmpty == false) ? symbol : nil

        let pseudoOpenBytes = isPseudo ? 1 : 0
        let incompleteBytes = incomplete ? 4 : 0 // U+2265 (3 bytes) + ' ' (1 byte)
        let signBytes = isNegative ? 3 : ((showPlus && magnitude > 0) ? 1 : 0)
        let wholeBytes = wholeDigits + sepCount * sepBytes
        let fracBytes = effectiveScale > 0 ? (1 + effectiveScale) : 0
        let symbolBytes = nonEmptySymbol.map { 1 + $0.utf8.count } ?? 0
        let pseudoCloseBytes = isPseudo ? 1 : 0
        let totalBytes = pseudoOpenBytes + incompleteBytes + signBytes + wholeBytes + fracBytes + symbolBytes + pseudoCloseBytes

        return String(unsafeUninitializedCapacity: totalBytes) { buf in
            var pos = 0
            if isPseudo {
                buf[pos] = 0x5B // '['
                pos += 1
            }
            if incomplete {
                // U+2265 '≥' (E2 89 A5) + ' '
                buf[pos] = 0xE2
                buf[pos + 1] = 0x89
                buf[pos + 2] = 0xA5
                buf[pos + 3] = 0x20
                pos += 4
            }
            if isNegative {
                // U+2212 '−' (E2 88 92)
                buf[pos] = 0xE2
                buf[pos + 1] = 0x88
                buf[pos + 2] = 0x92
                pos += 3
            } else if showPlus && magnitude > 0 {
                buf[pos] = 0x2B // '+'
                pos += 1
            }

            let wholeEnd = pos + wholeBytes
            let fracEnd = wholeEnd + fracBytes
            var writeIdx = fracEnd
            var rem = magnitude

            if effectiveScale > 0 {
                for _ in 0..<fracFromMag {
                    writeIdx -= 1
                    buf[writeIdx] = UInt8(truncatingIfNeeded: rem % 10) &+ 0x30
                    rem /= 10
                }
                for _ in 0..<leadingFracZeros {
                    writeIdx -= 1
                    buf[writeIdx] = 0x30 // '0'
                }
                writeIdx -= 1
                buf[writeIdx] = 0x2E // '.'
            }

            if effectiveScale > 0 && digitCount <= effectiveScale {
                writeIdx -= 1
                buf[writeIdx] = 0x30 // '0'
            } else {
                var groupPos = 0
                for _ in 0..<wholeDigits {
                    if groupPos == 3 {
                        if isDeCH {
                            // U+2019 '’' (E2 80 99)
                            writeIdx -= 3
                            buf[writeIdx] = 0xE2
                            buf[writeIdx + 1] = 0x80
                            buf[writeIdx + 2] = 0x99
                        } else {
                            writeIdx -= 1
                            buf[writeIdx] = 0x2C // ','
                        }
                        groupPos = 0
                    }
                    writeIdx -= 1
                    buf[writeIdx] = UInt8(truncatingIfNeeded: rem % 10) &+ 0x30
                    rem /= 10
                    groupPos += 1
                }
            }

            pos = fracEnd
            if let symbol, !symbol.isEmpty {
                buf[pos] = 0x20 // ' '
                pos += 1
                for byte in symbol.utf8 {
                    buf[pos] = byte
                    pos += 1
                }
            }
            if isPseudo {
                buf[pos] = 0x5D // ']'
                pos += 1
            }
            return pos
        }
    }

    /// Formats basis points cleanly with explicit `+` / Unicode `−` (`U+2212`) when signed.
    public static func formatBps(_ bps: Int64, showPlus: Bool = false, locale: GlacierLocale = .enUS) -> String {
        formatSignedScaled(bps, scale: 0, symbol: "bps", showPlus: showPlus, locale: locale)
    }

    /// Formats integer block number pin (`#54,218,400` or `#54’218’400`).
    public static func formatBlockPin(_ block: UInt64, locale: GlacierLocale = .enUS) -> String {
        let isDeCH = (locale == .deCH)
        let digitCount = decimalDigitCount(block)
        let sepCount = (digitCount - 1) / 3
        let sepBytes = isDeCH ? 3 : 1
        let totalBytes = 1 + digitCount + sepCount * sepBytes

        return String(unsafeUninitializedCapacity: totalBytes) { buf in
            buf[0] = 0x23 // '#'
            var writeIdx = totalBytes
            var rem = block
            var groupPos = 0
            for _ in 0..<digitCount {
                if groupPos == 3 {
                    if isDeCH {
                        writeIdx -= 3
                        buf[writeIdx] = 0xE2
                        buf[writeIdx + 1] = 0x80
                        buf[writeIdx + 2] = 0x99
                    } else {
                        writeIdx -= 1
                        buf[writeIdx] = 0x2C // ','
                    }
                    groupPos = 0
                }
                writeIdx -= 1
                buf[writeIdx] = UInt8(truncatingIfNeeded: rem % 10) &+ 0x30
                rem /= 10
                groupPos += 1
            }
            return totalBytes
        }
    }

    /// Formats countdown seconds as `MM:SS` or `HH:MM:SS` using zero floats.
    public static func formatCountdown(seconds: Int) -> String {
        let clamped = max(0, seconds)
        let hrs = clamped / 3600
        let mins = (clamped % 3600) / 60
        let secs = clamped % 60
        if hrs == 0 {
            return String(unsafeUninitializedCapacity: 5) { buf in
                buf[0] = UInt8(mins / 10) &+ 0x30
                buf[1] = UInt8(mins % 10) &+ 0x30
                buf[2] = 0x3A // ':'
                buf[3] = UInt8(secs / 10) &+ 0x30
                buf[4] = UInt8(secs % 10) &+ 0x30
                return 5
            }
        }
        let hrsDigits = max(2, decimalDigitCount(UInt64(hrs)))
        let totalBytes = hrsDigits + 6
        return String(unsafeUninitializedCapacity: totalBytes) { buf in
            var writeIdx = hrsDigits
            var rem = hrs
            while writeIdx > 0 {
                writeIdx -= 1
                buf[writeIdx] = UInt8(rem % 10) &+ 0x30
                rem /= 10
            }
            buf[hrsDigits] = 0x3A // ':'
            buf[hrsDigits + 1] = UInt8(mins / 10) &+ 0x30
            buf[hrsDigits + 2] = UInt8(mins % 10) &+ 0x30
            buf[hrsDigits + 3] = 0x3A // ':'
            buf[hrsDigits + 4] = UInt8(secs / 10) &+ 0x30
            buf[hrsDigits + 5] = UInt8(secs % 10) &+ 0x30
            return totalBytes
        }
    }

    /// Groups a hex fingerprint into 4-char blocks for easy side-by-side wallet verification (e.g. `8e4a 39b4 f201`).
    public static func groupHexFingerprint(_ hex: String, groupSize: Int = 4) -> String {
        let size = max(2, groupSize)
        let utf8 = hex.utf8
        let end = utf8.endIndex
        var isAllAscii = true
        var cleanedCount = 0
        var idx = utf8.startIndex
        while idx < end {
            let b = utf8[idx]
            if b >= 0x80 {
                isAllAscii = false
                break
            }
            if b == 0x30 { // '0'
                let next = utf8.index(after: idx)
                if next < end && utf8[next] == 0x78 { // 'x'
                    idx = utf8.index(after: next)
                    continue
                }
            }
            if b != 0x20 { // ' '
                cleanedCount += 1
            }
            idx = utf8.index(after: idx)
        }

        if isAllAscii {
            guard cleanedCount > 0 else { return "" }
            let spaces = (cleanedCount - 1) / size
            let totalBytes = cleanedCount + spaces
            return String(unsafeUninitializedCapacity: totalBytes) { buf in
                var outIdx = 0
                var emitted = 0
                var scan = utf8.startIndex
                while scan < end {
                    let b = utf8[scan]
                    if b == 0x30 { // '0'
                        let next = utf8.index(after: scan)
                        if next < end && utf8[next] == 0x78 { // 'x'
                            scan = utf8.index(after: next)
                            continue
                        }
                    }
                    if b != 0x20 { // ' '
                        if emitted > 0 && emitted % size == 0 {
                            buf[outIdx] = 0x20
                            outIdx += 1
                        }
                        buf[outIdx] = (b >= 0x41 && b <= 0x5A) ? (b &+ 32) : b
                        outIdx += 1
                        emitted += 1
                    }
                    scan = utf8.index(after: scan)
                }
                return outIdx
            }
        }

        let stripped = hex.replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: " ", with: "")
            .lowercased()
        var out = ""
        for (i, ch) in stripped.enumerated() {
            if i > 0 && i % size == 0 {
                out.append(" ")
            }
            out.append(ch)
        }
        return out
    }

    /// Applies locale grouping to a pre-formatted `en-US` number string (replaces ASCII `-` with `U+2212`
    /// and `,` with `U+2019` under `de-CH`).
    public static func localizePreformatted(_ text: String, locale: GlacierLocale) -> String {
        let isDeCH = (locale == .deCH)
        let isPseudo = (locale == .pseudo)
        let utf8 = text.utf8
        var minusCount = 0
        var commaCount = 0
        for b in utf8 {
            if b == 0x2D { // '-'
                minusCount += 1
            } else if isDeCH && b == 0x2C { // ','
                commaCount += 1
            }
        }
        if !isPseudo && minusCount == 0 && commaCount == 0 {
            return text
        }
        let pseudoExtra = isPseudo ? 9 : 0 // '[' (1) + " ···" (7) + ']' (1)
        let totalBytes = utf8.count + minusCount * 2 + commaCount * 2 + pseudoExtra
        return String(unsafeUninitializedCapacity: totalBytes) { buf in
            var pos = 0
            if isPseudo {
                buf[pos] = 0x5B // '['
                pos += 1
            }
            for b in utf8 {
                if b == 0x2D {
                    // U+2212 '−' (E2 88 92)
                    buf[pos] = 0xE2
                    buf[pos + 1] = 0x88
                    buf[pos + 2] = 0x92
                    pos += 3
                } else if isDeCH && b == 0x2C {
                    // U+2019 '’' (E2 80 99)
                    buf[pos] = 0xE2
                    buf[pos + 1] = 0x80
                    buf[pos + 2] = 0x99
                    pos += 3
                } else {
                    buf[pos] = b
                    pos += 1
                }
            }
            if isPseudo {
                // " ···]" -> ' ' (20), 3 × U+00B7 (C2 B7), ']' (5D)
                buf[pos] = 0x20
                buf[pos + 1] = 0xC2
                buf[pos + 2] = 0xB7
                buf[pos + 3] = 0xC2
                buf[pos + 4] = 0xB7
                buf[pos + 5] = 0xC2
                buf[pos + 6] = 0xB7
                buf[pos + 7] = 0x5D
                pos += 8
            }
            return pos
        }
    }

    @inline(__always)
    private static func decimalDigitCount(_ value: UInt64) -> Int {
        var count = 1
        var v = value
        while v >= 10 {
            v /= 10
            count &+= 1
        }
        return count
    }
}
