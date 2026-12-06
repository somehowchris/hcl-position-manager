// GENERATED FILE - DO NOT EDIT BY HAND.
// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css
// Source SHA-256: 86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298
// Generator: scripts/native-tokens/generate-native-tokens.py
// Spec: docs/specs/16-native-apple-glacier-design-system.md (SPEC-16)

import SwiftUI

/// Provenance and invariant metadata for the compiled Glacier Ledger token set.
public enum GlacierTokenMetadata: Sendable {
    public static let schemaVersion: String = "1.0.0"
    public static let sourcePalette: String = "apps/web/src/styles/tokens.css"
    public static let sourceSha256: String = "86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298"
    public static let inGamutTokenCount: Int = 66
    public static let semanticTokenCountPerScheme: Int = 33
    public static let allowListCount: Int = 0
    public static let maxGlowClaimantsPerViewport: Int = 1
    public static let saffronTtlWarningThresholdSeconds: Int = 20
    public static let garnetTtlExpiredSeconds: Int = 0
}

/// Appearance family supported by Glacier Ledger.
public enum GlacierAppearance: String, Sendable, Equatable, Hashable, CaseIterable {
    case light = "light"
    case dark = "dark"
}

/// Asset catalog names matching `Colors.xcassets/<name>.colorset`.
public enum GlacierAssetName: String, Sendable, Equatable, Hashable, CaseIterable {
    case canvas = "canvas"
    case surface = "surface"
    case raised = "raised"
    case well = "well"
    case ink = "ink"
    case ink2 = "ink-2"
    case ink3 = "ink-3"
    case lineHair = "line-hair"
    case lineControl = "line-control"
    case glacier = "glacier"
    case glacierField = "glacier-field"
    case onGlacier = "on-glacier"
    case signalCore = "signal-core"
    case signalInk = "signal-ink"
    case signalWash = "signal-wash"
    case lagoonInk = "lagoon-ink"
    case lagoonMark = "lagoon-mark"
    case lagoonWash = "lagoon-wash"
    case emberInk = "ember-ink"
    case emberMark = "ember-mark"
    case emberWash = "ember-wash"
    case saffronInk = "saffron-ink"
    case saffronMark = "saffron-mark"
    case saffronWash = "saffron-wash"
    case garnetInk = "garnet-ink"
    case garnetMark = "garnet-mark"
    case garnetWash = "garnet-wash"
    case lilacInk = "lilac-ink"
    case lilacMark = "lilac-mark"
    case lilacWash = "lilac-wash"
    case slateMark = "slate-mark"
    case cvdGainMark = "cvd-gain-mark"
    case cvdLossMark = "cvd-loss-mark"

    /// Resolves this color set from the provided resource bundle.
    public func color(in bundle: Bundle) -> Color {
        Color(rawValue, bundle: bundle)
    }
}

/// Exact color coordinates for one Glacier Ledger token.
public struct GlacierColorValue: Sendable, Equatable, Hashable {
    public let name: String
    public let srgbHex: String
    public let argbU32: UInt32
    public let srgbRed: Double
    public let srgbGreen: Double
    public let srgbBlue: Double
    public let p3Red: Double
    public let p3Green: Double
    public let p3Blue: Double
    public let oklchL: Double
    public let oklchC: Double
    public let oklchH: Double
    public let alpha: Double

    public init(
        name: String,
        srgbHex: String,
        argbU32: UInt32,
        srgbRed: Double,
        srgbGreen: Double,
        srgbBlue: Double,
        p3Red: Double,
        p3Green: Double,
        p3Blue: Double,
        oklchL: Double,
        oklchC: Double,
        oklchH: Double,
        alpha: Double = 1.0
    ) {
        self.name = name
        self.srgbHex = srgbHex
        self.argbU32 = argbU32
        self.srgbRed = srgbRed
        self.srgbGreen = srgbGreen
        self.srgbBlue = srgbBlue
        self.p3Red = p3Red
        self.p3Green = p3Green
        self.p3Blue = p3Blue
        self.oklchL = oklchL
        self.oklchC = oklchC
        self.oklchH = oklchH
        self.alpha = alpha
    }

    /// Wide-gamut Display P3 SwiftUI `Color`.
    public var displayP3Color: Color {
        Color(.displayP3, red: p3Red, green: p3Green, blue: p3Blue, opacity: alpha)
    }

    /// In-gamut sRGB SwiftUI `Color`.
    public var srgbColor: Color {
        Color(.sRGB, red: srgbRed, green: srgbGreen, blue: srgbBlue, opacity: alpha)
    }
}

/// Raw verified 66-token tables (33 Light + 33 Dark + Display P3 boosted `signal-core`).
public enum GlacierRawTokens: Sendable {
    public enum Light: Sendable {
        public static let canvas = GlacierColorValue(name: "canvas", srgbHex: "#f5eee4", argbU32: 0xFFF5EEE4, srgbRed: 0.9627, srgbGreen: 0.9331, srgbBlue: 0.8925, p3Red: 0.9575, p3Green: 0.9341, p3Blue: 0.8968, oklchL: 0.9520, oklchC: 0.0160, oklchH: 76.00)
        public static let surface = GlacierColorValue(name: "surface", srgbHex: "#fefbf8", argbU32: 0xFFFEFBF8, srgbRed: 0.9950, srgbGreen: 0.9856, srgbBlue: 0.9729, p3Red: 0.9933, p3Green: 0.9859, p3Blue: 0.9742, oklchL: 0.9900, oklchC: 0.0050, oklchH: 76.00)
        public static let raised = GlacierColorValue(name: "raised", srgbHex: "#fffefd", argbU32: 0xFFFFFEFD, srgbRed: 0.9993, srgbGreen: 0.9956, srgbBlue: 0.9905, p3Red: 0.9986, p3Green: 0.9957, p3Blue: 0.9910, oklchL: 0.9970, oklchC: 0.0020, oklchH: 76.00)
        public static let well = GlacierColorValue(name: "well", srgbHex: "#efe5da", argbU32: 0xFFEFE5DA, srgbRed: 0.9357, srgbGreen: 0.8971, srgbBlue: 0.8549, p3Red: 0.9290, p3Green: 0.8984, p3Blue: 0.8595, oklchL: 0.9260, oklchC: 0.0180, oklchH: 70.00)
        public static let ink = GlacierColorValue(name: "ink", srgbHex: "#190f17", argbU32: 0xFF190F17, srgbRed: 0.0982, srgbGreen: 0.0576, srgbBlue: 0.0919, p3Red: 0.0921, p3Green: 0.0593, p3Blue: 0.0899, oklchL: 0.1850, oklchC: 0.0240, oklchH: 332.00)
        public static let ink2 = GlacierColorValue(name: "ink-2", srgbHex: "#53464f", argbU32: 0xFF53464F, srgbRed: 0.3260, srgbGreen: 0.2729, srgbBlue: 0.3112, p3Red: 0.3173, p3Green: 0.2749, p3Blue: 0.3089, oklchL: 0.4100, oklchC: 0.0240, oklchH: 336.00)
        public static let ink3 = GlacierColorValue(name: "ink-3", srgbHex: "#6b5e66", argbU32: 0xFF6B5E66, srgbRed: 0.4194, srgbGreen: 0.3703, srgbBlue: 0.4009, p3Red: 0.4112, p3Green: 0.3720, p3Blue: 0.3991, oklchL: 0.4980, oklchC: 0.0200, oklchH: 340.00)
        public static let lineHair = GlacierColorValue(name: "line-hair", srgbHex: "#d7cdc5", argbU32: 0xFFD7CDC5, srgbRed: 0.8446, srgbGreen: 0.8050, srgbBlue: 0.7725, p3Red: 0.8377, p3Green: 0.8063, p3Blue: 0.7762, oklchL: 0.8550, oklchC: 0.0160, oklchH: 62.00)
        public static let lineControl = GlacierColorValue(name: "line-control", srgbHex: "#7f707a", argbU32: 0xFF7F707A, srgbRed: 0.4979, srgbGreen: 0.4387, srgbBlue: 0.4783, p3Red: 0.4880, p3Green: 0.4408, p3Blue: 0.4759, oklchL: 0.5620, oklchC: 0.0240, oklchH: 338.00)
        public static let glacier = GlacierColorValue(name: "glacier", srgbHex: "#4a1d3e", argbU32: 0xFF4A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00)
        public static let glacierField = GlacierColorValue(name: "glacier-field", srgbHex: "#211120", argbU32: 0xFF211120, srgbRed: 0.1307, srgbGreen: 0.0673, srgbBlue: 0.1268, p3Red: 0.1217, p3Green: 0.0702, p3Blue: 0.1235, oklchL: 0.2080, oklchC: 0.0380, oklchH: 329.00)
        public static let onGlacier = GlacierColorValue(name: "on-glacier", srgbHex: "#fcf8f2", argbU32: 0xFFFCF8F2, srgbRed: 0.9883, srgbGreen: 0.9715, srgbBlue: 0.9486, p3Red: 0.9853, p3Green: 0.9720, p3Blue: 0.9509, oklchL: 0.9800, oklchC: 0.0090, oklchH: 76.00)
        public static let signalCore = GlacierColorValue(name: "signal-core", srgbHex: "#78cbe7", argbU32: 0xFF78CBE7, srgbRed: 0.4717, srgbGreen: 0.7966, srgbBlue: 0.9072, p3Red: 0.5482, p3Green: 0.7885, p3Blue: 0.8945, oklchL: 0.8000, oklchC: 0.0900, oklchH: 222.00)
        public static let signalInk = GlacierColorValue(name: "signal-ink", srgbHex: "#0b5e92", argbU32: 0xFF0B5E92, srgbRed: 0.0446, srgbGreen: 0.3695, srgbBlue: 0.5721, p3Red: 0.1634, p3Green: 0.3638, p3Blue: 0.5559, oklchL: 0.4650, oklchC: 0.1100, oklchH: 244.00)
        public static let signalWash = GlacierColorValue(name: "signal-wash", srgbHex: "#d5eefc", argbU32: 0xFFD5EEFC, srgbRed: 0.8363, srgbGreen: 0.9330, srgbBlue: 0.9868, p3Red: 0.8545, p3Green: 0.9300, p3Blue: 0.9807, oklchL: 0.9350, oklchC: 0.0320, oklchH: 232.00)
        public static let lagoonInk = GlacierColorValue(name: "lagoon-ink", srgbHex: "#0c6357", argbU32: 0xFF0C6357, srgbRed: 0.0490, srgbGreen: 0.3888, srgbBlue: 0.3406, p3Red: 0.1733, p3Green: 0.3828, p3Blue: 0.3417, oklchL: 0.4500, oklchC: 0.0780, oklchH: 180.00)
        public static let lagoonMark = GlacierColorValue(name: "lagoon-mark", srgbHex: "#15907d", argbU32: 0xFF15907D, srgbRed: 0.0822, srgbGreen: 0.5665, srgbBlue: 0.4887, p3Red: 0.2625, p3Green: 0.5581, p3Blue: 0.4912, oklchL: 0.5880, oklchC: 0.1040, oklchH: 178.00)
        public static let lagoonWash = GlacierColorValue(name: "lagoon-wash", srgbHex: "#d9f2ec", argbU32: 0xFFD9F2EC, srgbRed: 0.8513, srgbGreen: 0.9506, srgbBlue: 0.9242, p3Red: 0.8700, p3Green: 0.9475, p3Blue: 0.9250, oklchL: 0.9420, oklchC: 0.0280, oklchH: 178.00)
        public static let emberInk = GlacierColorValue(name: "ember-ink", srgbHex: "#9f3211", argbU32: 0xFF9F3211, srgbRed: 0.6219, srgbGreen: 0.1951, srgbBlue: 0.0682, p3Red: 0.5741, p3Green: 0.2266, p3Blue: 0.1201, oklchL: 0.4750, oklchC: 0.1500, oklchH: 36.00)
        public static let emberMark = GlacierColorValue(name: "ember-mark", srgbHex: "#d2502c", argbU32: 0xFFD2502C, srgbRed: 0.8240, srgbGreen: 0.3135, srgbBlue: 0.1727, p3Red: 0.7642, p3Green: 0.3472, p3Blue: 0.2203, oklchL: 0.6000, oklchC: 0.1720, oklchH: 36.00)
        public static let emberWash = GlacierColorValue(name: "ember-wash", srgbHex: "#fee6de", argbU32: 0xFFFEE6DE, srgbRed: 0.9943, srgbGreen: 0.9024, srgbBlue: 0.8707, p3Red: 0.9788, p3Green: 0.9056, p3Blue: 0.8754, oklchL: 0.9420, oklchC: 0.0280, oklchH: 40.00)
        public static let saffronInk = GlacierColorValue(name: "saffron-ink", srgbHex: "#764e05", argbU32: 0xFF764E05, srgbRed: 0.4646, srgbGreen: 0.3060, srgbBlue: 0.0186, p3Red: 0.4415, p3Green: 0.3129, p3Blue: 0.0995, oklchL: 0.4580, oklchC: 0.0950, oklchH: 74.00)
        public static let saffronMark = GlacierColorValue(name: "saffron-mark", srgbHex: "#e6af3b", argbU32: 0xFFE6AF3B, srgbRed: 0.9018, srgbGreen: 0.6857, srgbBlue: 0.2305, p3Red: 0.8685, p3Green: 0.6943, p3Blue: 0.3209, oklchL: 0.7850, oklchC: 0.1420, oklchH: 82.00)
        public static let saffronWash = GlacierColorValue(name: "saffron-wash", srgbHex: "#fbedcf", argbU32: 0xFFFBEDCF, srgbRed: 0.9848, srgbGreen: 0.9301, srgbBlue: 0.8127, p3Red: 0.9754, p3Green: 0.9320, p3Blue: 0.8253, oklchL: 0.9500, oklchC: 0.0420, oklchH: 86.00)
        public static let garnetInk = GlacierColorValue(name: "garnet-ink", srgbHex: "#97073b", argbU32: 0xFF97073B, srgbRed: 0.5920, srgbGreen: 0.0271, srgbBlue: 0.2324, p3Red: 0.5417, p3Green: 0.1138, p3Blue: 0.2364, oklchL: 0.4350, oklchC: 0.1700, oklchH: 10.00)
        public static let garnetMark = GlacierColorValue(name: "garnet-mark", srgbHex: "#ad0445", argbU32: 0xFFAD0445, srgbRed: 0.6800, srgbGreen: 0.0163, srgbBlue: 0.2688, p3Red: 0.6227, p3Green: 0.1292, p3Blue: 0.2733, oklchL: 0.4800, oklchC: 0.1900, oklchH: 10.00)
        public static let garnetWash = GlacierColorValue(name: "garnet-wash", srgbHex: "#fce3e5", argbU32: 0xFFFCE3E5, srgbRed: 0.9884, srgbGreen: 0.8889, srgbBlue: 0.8971, p3Red: 0.9717, p3Green: 0.8925, p3Blue: 0.8982, oklchL: 0.9360, oklchC: 0.0280, oklchH: 12.00)
        public static let lilacInk = GlacierColorValue(name: "lilac-ink", srgbHex: "#723d82", argbU32: 0xFF723D82, srgbRed: 0.4473, srgbGreen: 0.2396, srgbBlue: 0.5094, p3Red: 0.4194, p3Green: 0.2500, p3Blue: 0.4948, oklchL: 0.4550, oklchC: 0.1220, oklchH: 318.00)
        public static let lilacMark = GlacierColorValue(name: "lilac-mark", srgbHex: "#9f64ac", argbU32: 0xFF9F64AC, srgbRed: 0.6234, srgbGreen: 0.3939, srgbBlue: 0.6757, p3Red: 0.5907, p3Green: 0.4042, p3Blue: 0.6594, oklchL: 0.5950, oklchC: 0.1240, oklchH: 320.00)
        public static let lilacWash = GlacierColorValue(name: "lilac-wash", srgbHex: "#f4e7f7", argbU32: 0xFFF4E7F7, srgbRed: 0.9566, srgbGreen: 0.9042, srgbBlue: 0.9684, p3Red: 0.9476, p3Green: 0.9060, p3Blue: 0.9638, oklchL: 0.9420, oklchC: 0.0260, oklchH: 320.00)
        public static let slateMark = GlacierColorValue(name: "slate-mark", srgbHex: "#75626f", argbU32: 0xFF75626F, srgbRed: 0.4577, srgbGreen: 0.3828, srgbBlue: 0.4370, p3Red: 0.4456, p3Green: 0.3856, p3Blue: 0.4337, oklchL: 0.5180, oklchC: 0.0320, oklchH: 336.00)
        public static let cvdGainMark = GlacierColorValue(name: "cvd-gain-mark", srgbHex: "#094b58", argbU32: 0xFF094B58, srgbRed: 0.0342, srgbGreen: 0.2950, srgbBlue: 0.3455, p3Red: 0.1271, p3Green: 0.2903, p3Blue: 0.3393, oklchL: 0.3820, oklchC: 0.0640, oklchH: 215.00)
        public static let cvdLossMark = GlacierColorValue(name: "cvd-loss-mark", srgbHex: "#c06a0e", argbU32: 0xFFC06A0E, srgbRed: 0.7545, srgbGreen: 0.4141, srgbBlue: 0.0543, p3Red: 0.7090, p3Green: 0.4312, p3Blue: 0.1655, oklchL: 0.6100, oklchC: 0.1420, oklchH: 58.00)
        public static let signalCoreP3Boost = GlacierColorValue(name: "signal-core-p3-boost", srgbHex: "#78cbe7", argbU32: 0xFF78CBE7, srgbRed: 0.4717, srgbGreen: 0.7966, srgbBlue: 0.9072, p3Red: 0.4805, p3Green: 0.7986, p3Blue: 0.9357, oklchL: 0.8000, oklchC: 0.1150, oklchH: 222.00)
        public static let ringHair = GlacierColorValue(name: "ring-hair", srgbHex: "#190f17", argbU32: 0x1A190F17, srgbRed: 0.0982, srgbGreen: 0.0576, srgbBlue: 0.0919, p3Red: 0.0921, p3Green: 0.0593, p3Blue: 0.0899, oklchL: 0.1850, oklchC: 0.0240, oklchH: 332.00, alpha: 0.1000)
        public static let dotGridInk = GlacierColorValue(name: "dot-grid-ink", srgbHex: "#4a1d3e", argbU32: 0x164A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00, alpha: 0.0850)
        public static let laneTintA = GlacierColorValue(name: "lane-tint-a", srgbHex: "#4a1d3e", argbU32: 0x0A4A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00, alpha: 0.0380)
        public static let laneTintB = GlacierColorValue(name: "lane-tint-b", srgbHex: "#15907d", argbU32: 0x0915907D, srgbRed: 0.0822, srgbGreen: 0.5665, srgbBlue: 0.4887, p3Red: 0.2625, p3Green: 0.5581, p3Blue: 0.4912, oklchL: 0.5880, oklchC: 0.1040, oklchH: 178.00, alpha: 0.0360)
        public static let action = GlacierColorValue(name: "action", srgbHex: "#4a1d3e", argbU32: 0xFF4A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00)
        public static let onAction = GlacierColorValue(name: "on-action", srgbHex: "#fcf8f2", argbU32: 0xFFFCF8F2, srgbRed: 0.9883, srgbGreen: 0.9715, srgbBlue: 0.9486, p3Red: 0.9853, p3Green: 0.9720, p3Blue: 0.9509, oklchL: 0.9800, oklchC: 0.0090, oklchH: 76.00)
        public static let onGlacierField = GlacierColorValue(name: "on-glacier-field", srgbHex: "#fcf8f2", argbU32: 0xFFFCF8F2, srgbRed: 0.9883, srgbGreen: 0.9715, srgbBlue: 0.9486, p3Red: 0.9853, p3Green: 0.9720, p3Blue: 0.9509, oklchL: 0.9800, oklchC: 0.0090, oklchH: 76.00)
        public static let hclKeyword = GlacierColorValue(name: "hcl-keyword", srgbHex: "#4a1d3e", argbU32: 0xFF4A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00)
        public static let accentSystem = GlacierColorValue(name: "accent-system", srgbHex: "#4a1d3e", argbU32: 0xFF4A1D3E, srgbRed: 0.2885, srgbGreen: 0.1147, srgbBlue: 0.2451, p3Red: 0.2668, p3Green: 0.1247, p3Blue: 0.2391, oklchL: 0.3100, oklchC: 0.0820, oklchH: 338.00)
        public static let focusLineWash = GlacierColorValue(name: "focus-line-wash", srgbHex: "#d5eefc", argbU32: 0xFFD5EEFC, srgbRed: 0.8363, srgbGreen: 0.9330, srgbBlue: 0.9868, p3Red: 0.8545, p3Green: 0.9300, p3Blue: 0.9807, oklchL: 0.9350, oklchC: 0.0320, oklchH: 232.00)
    }
    public enum Dark: Sendable {
        public static let canvas = GlacierColorValue(name: "canvas", srgbHex: "#150c13", argbU32: 0xFF150C13, srgbRed: 0.0836, srgbGreen: 0.0461, srgbBlue: 0.0759, p3Red: 0.0780, p3Green: 0.0476, p3Blue: 0.0742, oklchL: 0.1700, oklchC: 0.0220, oklchH: 334.00)
        public static let surface = GlacierColorValue(name: "surface", srgbHex: "#21151e", argbU32: 0xFF21151E, srgbRed: 0.1281, srgbGreen: 0.0811, srgbBlue: 0.1183, p3Red: 0.1210, p3Green: 0.0830, p3Blue: 0.1162, oklchL: 0.2140, oklchC: 0.0260, oklchH: 334.00)
        public static let raised = GlacierColorValue(name: "raised", srgbHex: "#2c1e29", argbU32: 0xFF2C1E29, srgbRed: 0.1706, srgbGreen: 0.1176, srgbBlue: 0.1594, p3Red: 0.1625, p3Green: 0.1198, p3Blue: 0.1570, oklchL: 0.2560, oklchC: 0.0280, oklchH: 334.00)
        public static let well = GlacierColorValue(name: "well", srgbHex: "#0e060c", argbU32: 0xFF0E060C, srgbRed: 0.0537, srgbGreen: 0.0237, srgbBlue: 0.0473, p3Red: 0.0490, p3Green: 0.0247, p3Blue: 0.0458, oklchL: 0.1380, oklchC: 0.0200, oklchH: 334.00)
        public static let ink = GlacierColorValue(name: "ink", srgbHex: "#f7f2eb", argbU32: 0xFFF7F2EB, srgbRed: 0.9670, srgbGreen: 0.9473, srgbBlue: 0.9225, p3Red: 0.9635, p3Green: 0.9480, p3Blue: 0.9252, oklchL: 0.9620, oklchC: 0.0100, oklchH: 74.00)
        public static let ink2 = GlacierColorValue(name: "ink-2", srgbHex: "#c6b7bc", argbU32: 0xFFC6B7BC, srgbRed: 0.7764, srgbGreen: 0.7187, srgbBlue: 0.7382, p3Red: 0.7666, p3Green: 0.7207, p3Blue: 0.7374, oklchL: 0.7940, oklchC: 0.0180, oklchH: 355.00)
        public static let ink3 = GlacierColorValue(name: "ink-3", srgbHex: "#9e9096", argbU32: 0xFF9E9096, srgbRed: 0.6198, srgbGreen: 0.5659, srgbBlue: 0.5869, p3Red: 0.6107, p3Green: 0.5678, p3Blue: 0.5859, oklchL: 0.6680, oklchC: 0.0180, oklchH: 352.00)
        public static let lineHair = GlacierColorValue(name: "line-hair", srgbHex: "#3a2d37", argbU32: 0xFF3A2D37, srgbRed: 0.2286, srgbGreen: 0.1751, srgbBlue: 0.2142, p3Red: 0.2201, p3Green: 0.1772, p3Blue: 0.2119, oklchL: 0.3150, oklchC: 0.0260, oklchH: 336.00)
        public static let lineControl = GlacierColorValue(name: "line-control", srgbHex: "#82717b", argbU32: 0xFF82717B, srgbRed: 0.5107, srgbGreen: 0.4432, srgbBlue: 0.4826, p3Red: 0.4995, p3Green: 0.4457, p3Blue: 0.4804, oklchL: 0.5680, oklchC: 0.0260, oklchH: 342.00)
        public static let glacier = GlacierColorValue(name: "glacier", srgbHex: "#fa9073", argbU32: 0xFFFA9073, srgbRed: 0.9800, srgbGreen: 0.5648, srgbBlue: 0.4526, p3Red: 0.9236, p3Green: 0.5851, p3Blue: 0.4775, oklchL: 0.7600, oklchC: 0.1350, oklchH: 36.00)
        public static let glacierField = GlacierColorValue(name: "glacier-field", srgbHex: "#381e31", argbU32: 0xFF381E31, srgbRed: 0.2200, srgbGreen: 0.1185, srgbBlue: 0.1917, p3Red: 0.2059, p3Green: 0.1233, p3Blue: 0.1880, oklchL: 0.2780, oklchC: 0.0500, oklchH: 338.00)
        public static let onGlacier = GlacierColorValue(name: "on-glacier", srgbHex: "#fbf7f2", argbU32: 0xFFFBF7F2, srgbRed: 0.9840, srgbGreen: 0.9691, srgbBlue: 0.9488, p3Red: 0.9814, p3Green: 0.9696, p3Blue: 0.9509, oklchL: 0.9780, oklchC: 0.0080, oklchH: 76.00)
        public static let signalCore = GlacierColorValue(name: "signal-core", srgbHex: "#66ddfc", argbU32: 0xFF66DDFC, srgbRed: 0.3983, srgbGreen: 0.8652, srgbBlue: 0.9894, p3Red: 0.5232, p3Green: 0.8547, p3Blue: 0.9745, oklchL: 0.8400, oklchC: 0.1150, oklchH: 218.00)
        public static let signalInk = GlacierColorValue(name: "signal-ink", srgbHex: "#71b4e2", argbU32: 0xFF71B4E2, srgbRed: 0.4442, srgbGreen: 0.7044, srgbBlue: 0.8845, p3Red: 0.5034, p3Green: 0.6977, p3Blue: 0.8677, oklchL: 0.7420, oklchC: 0.0950, oklchH: 240.00)
        public static let signalWash = GlacierColorValue(name: "signal-wash", srgbHex: "#0c2f3b", argbU32: 0xFF0C2F3B, srgbRed: 0.0454, srgbGreen: 0.1829, srgbBlue: 0.2307, p3Red: 0.0852, p3Green: 0.1800, p3Blue: 0.2257, oklchL: 0.2850, oklchC: 0.0450, oklchH: 225.00)
        public static let lagoonInk = GlacierColorValue(name: "lagoon-ink", srgbHex: "#5fcdb0", argbU32: 0xFF5FCDB0, srgbRed: 0.3708, srgbGreen: 0.8029, srgbBlue: 0.6918, p3Red: 0.4860, p3Green: 0.7932, p3Blue: 0.6967, oklchL: 0.7750, oklchC: 0.1100, oklchH: 174.00)
        public static let lagoonMark = GlacierColorValue(name: "lagoon-mark", srgbHex: "#47bda6", argbU32: 0xFF47BDA6, srgbRed: 0.2802, srgbGreen: 0.7396, srgbBlue: 0.6513, p3Red: 0.4133, p3Green: 0.7299, p3Blue: 0.6541, oklchL: 0.7250, oklchC: 0.1100, oklchH: 178.00)
        public static let lagoonWash = GlacierColorValue(name: "lagoon-wash", srgbHex: "#0a2d29", argbU32: 0xFF0A2D29, srgbRed: 0.0409, srgbGreen: 0.1774, srgbBlue: 0.1624, p3Red: 0.0809, p3Green: 0.1745, p3Blue: 0.1622, oklchL: 0.2720, oklchC: 0.0400, oklchH: 185.00)
        public static let emberInk = GlacierColorValue(name: "ember-ink", srgbHex: "#fea684", argbU32: 0xFFFEA684, srgbRed: 0.9971, srgbGreen: 0.6513, srgbBlue: 0.5167, p3Red: 0.9476, p3Green: 0.6667, p3Blue: 0.5409, oklchL: 0.8050, oklchC: 0.1150, oklchH: 42.00)
        public static let emberMark = GlacierColorValue(name: "ember-mark", srgbHex: "#f28360", argbU32: 0xFFF28360, srgbRed: 0.9482, srgbGreen: 0.5120, srgbBlue: 0.3765, p3Red: 0.8906, p3Green: 0.5344, p3Blue: 0.4072, oklchL: 0.7250, oklchC: 0.1450, oklchH: 38.00)
        public static let emberWash = GlacierColorValue(name: "ember-wash", srgbHex: "#3b1e16", argbU32: 0xFF3B1E16, srgbRed: 0.2310, srgbGreen: 0.1169, srgbBlue: 0.0860, p3Red: 0.2155, p3Green: 0.1224, p3Blue: 0.0928, oklchL: 0.2720, oklchC: 0.0480, oklchH: 36.00)
        public static let saffronInk = GlacierColorValue(name: "saffron-ink", srgbHex: "#f6cc70", argbU32: 0xFFF6CC70, srgbRed: 0.9638, srgbGreen: 0.7982, srgbBlue: 0.4400, p3Red: 0.9371, p3Green: 0.8044, p3Blue: 0.4927, oklchL: 0.8620, oklchC: 0.1200, oklchH: 85.00)
        public static let saffronMark = GlacierColorValue(name: "saffron-mark", srgbHex: "#f2bb4c", argbU32: 0xFFF2BB4C, srgbRed: 0.9480, srgbGreen: 0.7332, srgbBlue: 0.2978, p3Red: 0.9146, p3Green: 0.7417, p3Blue: 0.3762, oklchL: 0.8220, oklchC: 0.1400, oklchH: 82.00)
        public static let saffronWash = GlacierColorValue(name: "saffron-wash", srgbHex: "#31250e", argbU32: 0xFF31250E, srgbRed: 0.1928, srgbGreen: 0.1436, srgbBlue: 0.0566, p3Red: 0.1851, p3Green: 0.1455, p3Blue: 0.0701, oklchL: 0.2720, oklchC: 0.0400, oklchH: 80.00)
        public static let garnetInk = GlacierColorValue(name: "garnet-ink", srgbHex: "#fc8f9e", argbU32: 0xFFFC8F9E, srgbRed: 0.9878, srgbGreen: 0.5609, srgbBlue: 0.6186, p3Red: 0.9303, p3Green: 0.5820, p3Blue: 0.6236, oklchL: 0.7700, oklchC: 0.1320, oklchH: 12.00)
        public static let garnetMark = GlacierColorValue(name: "garnet-mark", srgbHex: "#e7436d", argbU32: 0xFFE7436D, srgbRed: 0.9044, srgbGreen: 0.2637, srgbBlue: 0.4279, p3Red: 0.8350, p3Green: 0.3153, p3Blue: 0.4331, oklchL: 0.6300, oklchC: 0.2000, oklchH: 10.00)
        public static let garnetWash = GlacierColorValue(name: "garnet-wash", srgbHex: "#43151d", argbU32: 0xFF43151D, srgbRed: 0.2635, srgbGreen: 0.0813, srgbBlue: 0.1151, p3Red: 0.2420, p3Green: 0.0932, p3Blue: 0.1172, oklchL: 0.2720, oklchC: 0.0720, oklchH: 12.00)
        public static let lilacInk = GlacierColorValue(name: "lilac-ink", srgbHex: "#daabe9", argbU32: 0xFFDAABE9, srgbRed: 0.8558, srgbGreen: 0.6696, srgbBlue: 0.9141, p3Red: 0.8267, p3Green: 0.6769, p3Blue: 0.8983, oklchL: 0.8040, oklchC: 0.1000, oklchH: 318.00)
        public static let lilacMark = GlacierColorValue(name: "lilac-mark", srgbHex: "#c68dd7", argbU32: 0xFFC68DD7, srgbRed: 0.7746, srgbGreen: 0.5545, srgbBlue: 0.8428, p3Red: 0.7416, p3Green: 0.5636, p3Blue: 0.8251, oklchL: 0.7250, oklchC: 0.1200, oklchH: 318.00)
        public static let lilacWash = GlacierColorValue(name: "lilac-wash", srgbHex: "#311e37", argbU32: 0xFF311E37, srgbRed: 0.1938, srgbGreen: 0.1186, srgbBlue: 0.2170, p3Red: 0.1828, p3Green: 0.1218, p3Blue: 0.2111, oklchL: 0.2720, oklchC: 0.0520, oklchH: 318.00)
        public static let slateMark = GlacierColorValue(name: "slate-mark", srgbHex: "#968390", argbU32: 0xFF968390, srgbRed: 0.5902, srgbGreen: 0.5140, srgbBlue: 0.5651, p3Red: 0.5776, p3Green: 0.5168, p3Blue: 0.5621, oklchL: 0.6320, oklchC: 0.0300, oklchH: 338.00)
        public static let cvdGainMark = GlacierColorValue(name: "cvd-gain-mark", srgbHex: "#229398", argbU32: 0xFF229398, srgbRed: 0.1326, srgbGreen: 0.5746, srgbBlue: 0.5962, p3Red: 0.2816, p3Green: 0.5663, p3Blue: 0.5903, oklchL: 0.6050, oklchC: 0.0950, oklchH: 200.00)
        public static let cvdLossMark = GlacierColorValue(name: "cvd-loss-mark", srgbHex: "#fec778", argbU32: 0xFFFEC778, srgbRed: 0.9959, srgbGreen: 0.7795, srgbBlue: 0.4717, p3Red: 0.9621, p3Green: 0.7880, p3Blue: 0.5169, oklchL: 0.8620, oklchC: 0.1150, oklchH: 75.00)
        public static let signalCoreP3Boost = GlacierColorValue(name: "signal-core-p3-boost", srgbHex: "#66ddfc", argbU32: 0xFF66DDFC, srgbRed: 0.3983, srgbGreen: 0.8652, srgbBlue: 0.9894, p3Red: 0.4926, p3Green: 0.8591, p3Blue: 0.9900, oklchL: 0.8400, oklchC: 0.1250, oklchH: 218.00)
        public static let ringHair = GlacierColorValue(name: "ring-hair", srgbHex: "#f7f2eb", argbU32: 0x1FF7F2EB, srgbRed: 0.9670, srgbGreen: 0.9473, srgbBlue: 0.9225, p3Red: 0.9635, p3Green: 0.9480, p3Blue: 0.9252, oklchL: 0.9620, oklchC: 0.0100, oklchH: 74.00, alpha: 0.1200)
        public static let dotGridInk = GlacierColorValue(name: "dot-grid-ink", srgbHex: "#f7f2eb", argbU32: 0x13F7F2EB, srgbRed: 0.9670, srgbGreen: 0.9473, srgbBlue: 0.9225, p3Red: 0.9635, p3Green: 0.9480, p3Blue: 0.9252, oklchL: 0.9620, oklchC: 0.0100, oklchH: 74.00, alpha: 0.0750)
        public static let laneTintA = GlacierColorValue(name: "lane-tint-a", srgbHex: "#fa9073", argbU32: 0x0EFA9073, srgbRed: 0.9800, srgbGreen: 0.5648, srgbBlue: 0.4526, p3Red: 0.9236, p3Green: 0.5851, p3Blue: 0.4775, oklchL: 0.7600, oklchC: 0.1350, oklchH: 36.00, alpha: 0.0550)
        public static let laneTintB = GlacierColorValue(name: "lane-tint-b", srgbHex: "#47bda6", argbU32: 0x0C47BDA6, srgbRed: 0.2802, srgbGreen: 0.7396, srgbBlue: 0.6513, p3Red: 0.4133, p3Green: 0.7299, p3Blue: 0.6541, oklchL: 0.7250, oklchC: 0.1100, oklchH: 178.00, alpha: 0.0480)
        public static let action = GlacierColorValue(name: "action", srgbHex: "#f7f2eb", argbU32: 0xFFF7F2EB, srgbRed: 0.9670, srgbGreen: 0.9473, srgbBlue: 0.9225, p3Red: 0.9635, p3Green: 0.9480, p3Blue: 0.9252, oklchL: 0.9620, oklchC: 0.0100, oklchH: 74.00)
        public static let onAction = GlacierColorValue(name: "on-action", srgbHex: "#150c13", argbU32: 0xFF150C13, srgbRed: 0.0836, srgbGreen: 0.0461, srgbBlue: 0.0759, p3Red: 0.0780, p3Green: 0.0476, p3Blue: 0.0742, oklchL: 0.1700, oklchC: 0.0220, oklchH: 334.00)
        public static let onGlacierField = GlacierColorValue(name: "on-glacier-field", srgbHex: "#fbf7f2", argbU32: 0xFFFBF7F2, srgbRed: 0.9840, srgbGreen: 0.9691, srgbBlue: 0.9488, p3Red: 0.9814, p3Green: 0.9696, p3Blue: 0.9509, oklchL: 0.9780, oklchC: 0.0080, oklchH: 76.00)
        public static let hclKeyword = GlacierColorValue(name: "hcl-keyword", srgbHex: "#eccde2", argbU32: 0xFFECCDE2, srgbRed: 0.9265, srgbGreen: 0.8026, srgbBlue: 0.8859, p3Red: 0.9061, p3Green: 0.8071, p3Blue: 0.8809, oklchL: 0.8800, oklchC: 0.0450, oklchH: 338.00)
        public static let accentSystem = GlacierColorValue(name: "accent-system", srgbHex: "#71b4e2", argbU32: 0xFF71B4E2, srgbRed: 0.4442, srgbGreen: 0.7044, srgbBlue: 0.8845, p3Red: 0.5034, p3Green: 0.6977, p3Blue: 0.8677, oklchL: 0.7420, oklchC: 0.0950, oklchH: 240.00)
        public static let focusLineWash = GlacierColorValue(name: "focus-line-wash", srgbHex: "#0c2f3b", argbU32: 0xFF0C2F3B, srgbRed: 0.0454, srgbGreen: 0.1829, srgbBlue: 0.2307, p3Red: 0.0852, p3Green: 0.1800, p3Blue: 0.2257, oklchL: 0.2850, oklchC: 0.0450, oklchH: 225.00)
    }
}

/// Resolved Glacier Ledger palette honoring Appearance, Increase Contrast, CVD+, and Reduce Transparency.
/// Garnet tokens (`garnetInk`, `garnetMark`, `garnetWash`) are restricted strictly to
/// HazardSlab (`blocks_approval == true`) and expired certificates.
public struct GlacierPalette: Sendable, Equatable {
    public let canvas: Color
    public let surface: Color
    public let raised: Color
    public let well: Color
    public let ink: Color
    public let ink2: Color
    public let ink3: Color
    public let lineHair: Color
    public let lineControl: Color
    public let glacier: Color
    public let glacierField: Color
    public let onGlacier: Color
    public let signalCore: Color
    public let signalInk: Color
    public let signalWash: Color
    public let lagoonInk: Color
    public let lagoonMark: Color
    public let lagoonWash: Color
    public let emberInk: Color
    public let emberMark: Color
    public let emberWash: Color
    public let saffronInk: Color
    public let saffronMark: Color
    public let saffronWash: Color
    public let garnetInk: Color
    public let garnetMark: Color
    public let garnetWash: Color
    public let lilacInk: Color
    public let lilacMark: Color
    public let lilacWash: Color
    public let slateMark: Color
    public let cvdGainMark: Color
    public let cvdLossMark: Color
    public let signalCoreP3Boost: Color
    public let action: Color
    public let onAction: Color
    public let onGlacierField: Color
    public let hclKeyword: Color
    public let accentSystem: Color
    public let focusLineWash: Color
    public let ctaForeground: Color
    public let onSignal: Color
    public let ringHair: Color
    public let dotGridInk: Color
    public let laneTintA: Color
    public let laneTintB: Color
    public let ttlFillRest: Color
    public let ttlFillWarn: Color
    public let ttlFillExpired: Color
    public let cautionBorder: Color
    public let watchBezelGround: Color
    public let appearance: GlacierAppearance
    public let statusGlyphSizePt: CGFloat
    public let controlBorderPt: CGFloat
    public let forceCategoricalPatterns: Bool
    public let isCvdPlus: Bool
    public let isIncreasedContrast: Bool
    public let prefersOpaqueChrome: Bool

    /// Deterministic factory resolving Light/Dark + Increase Contrast + CVD+ + Reduce Transparency.
    public static func resolve(
        appearance: GlacierAppearance,
        isIncreasedContrast: Bool = false,
        isCvdPlus: Bool = false,
        reduceTransparency: Bool = false
    ) -> GlacierPalette {
        let isDark = (appearance == .dark)
        let canvas = isDark ? GlacierRawTokens.Dark.canvas.displayP3Color : GlacierRawTokens.Light.canvas.displayP3Color
        let surface = isDark ? GlacierRawTokens.Dark.surface.displayP3Color : GlacierRawTokens.Light.surface.displayP3Color
        let raised = isDark ? GlacierRawTokens.Dark.raised.displayP3Color : GlacierRawTokens.Light.raised.displayP3Color
        let well = isDark ? GlacierRawTokens.Dark.well.displayP3Color : GlacierRawTokens.Light.well.displayP3Color
        let ink = isDark ? GlacierRawTokens.Dark.ink.displayP3Color : GlacierRawTokens.Light.ink.displayP3Color
        let ink2 = isDark ? GlacierRawTokens.Dark.ink2.displayP3Color : GlacierRawTokens.Light.ink2.displayP3Color
        let ink3Base = isDark ? GlacierRawTokens.Dark.ink3.displayP3Color : GlacierRawTokens.Light.ink3.displayP3Color
        let lineHairBase = isDark ? GlacierRawTokens.Dark.lineHair.displayP3Color : GlacierRawTokens.Light.lineHair.displayP3Color
        let lineControl = isDark ? GlacierRawTokens.Dark.lineControl.displayP3Color : GlacierRawTokens.Light.lineControl.displayP3Color
        let glacier = isDark ? GlacierRawTokens.Dark.glacier.displayP3Color : GlacierRawTokens.Light.glacier.displayP3Color
        let glacierField = isDark ? GlacierRawTokens.Dark.glacierField.displayP3Color : GlacierRawTokens.Light.glacierField.displayP3Color
        let onGlacier = isDark ? GlacierRawTokens.Dark.onGlacier.displayP3Color : GlacierRawTokens.Light.onGlacier.displayP3Color
        let signalCore = isDark ? GlacierRawTokens.Dark.signalCore.displayP3Color : GlacierRawTokens.Light.signalCore.displayP3Color
        let signalCoreP3Boost = isDark ? GlacierRawTokens.Dark.signalCoreP3Boost.displayP3Color : GlacierRawTokens.Light.signalCoreP3Boost.displayP3Color
        let signalInk = isDark ? GlacierRawTokens.Dark.signalInk.displayP3Color : GlacierRawTokens.Light.signalInk.displayP3Color
        let signalWash = isDark ? GlacierRawTokens.Dark.signalWash.displayP3Color : GlacierRawTokens.Light.signalWash.displayP3Color
        let lagoonInk = isDark ? GlacierRawTokens.Dark.lagoonInk.displayP3Color : GlacierRawTokens.Light.lagoonInk.displayP3Color
        let lagoonMarkBase = isDark ? GlacierRawTokens.Dark.lagoonMark.displayP3Color : GlacierRawTokens.Light.lagoonMark.displayP3Color
        let lagoonWash = isDark ? GlacierRawTokens.Dark.lagoonWash.displayP3Color : GlacierRawTokens.Light.lagoonWash.displayP3Color
        let emberInk = isDark ? GlacierRawTokens.Dark.emberInk.displayP3Color : GlacierRawTokens.Light.emberInk.displayP3Color
        let emberMarkBase = isDark ? GlacierRawTokens.Dark.emberMark.displayP3Color : GlacierRawTokens.Light.emberMark.displayP3Color
        let emberWash = isDark ? GlacierRawTokens.Dark.emberWash.displayP3Color : GlacierRawTokens.Light.emberWash.displayP3Color
        let saffronInk = isDark ? GlacierRawTokens.Dark.saffronInk.displayP3Color : GlacierRawTokens.Light.saffronInk.displayP3Color
        let saffronMark = isDark ? GlacierRawTokens.Dark.saffronMark.displayP3Color : GlacierRawTokens.Light.saffronMark.displayP3Color
        let saffronWash = isDark ? GlacierRawTokens.Dark.saffronWash.displayP3Color : GlacierRawTokens.Light.saffronWash.displayP3Color
        let garnetInk = isDark ? GlacierRawTokens.Dark.garnetInk.displayP3Color : GlacierRawTokens.Light.garnetInk.displayP3Color
        let garnetMark = isDark ? GlacierRawTokens.Dark.garnetMark.displayP3Color : GlacierRawTokens.Light.garnetMark.displayP3Color
        let garnetWash = isDark ? GlacierRawTokens.Dark.garnetWash.displayP3Color : GlacierRawTokens.Light.garnetWash.displayP3Color
        let lilacInk = isDark ? GlacierRawTokens.Dark.lilacInk.displayP3Color : GlacierRawTokens.Light.lilacInk.displayP3Color
        let lilacMark = isDark ? GlacierRawTokens.Dark.lilacMark.displayP3Color : GlacierRawTokens.Light.lilacMark.displayP3Color
        let lilacWash = isDark ? GlacierRawTokens.Dark.lilacWash.displayP3Color : GlacierRawTokens.Light.lilacWash.displayP3Color
        let slateMark = isDark ? GlacierRawTokens.Dark.slateMark.displayP3Color : GlacierRawTokens.Light.slateMark.displayP3Color
        let cvdGainMark = isDark ? GlacierRawTokens.Dark.cvdGainMark.displayP3Color : GlacierRawTokens.Light.cvdGainMark.displayP3Color
        let cvdLossMark = isDark ? GlacierRawTokens.Dark.cvdLossMark.displayP3Color : GlacierRawTokens.Light.cvdLossMark.displayP3Color
        let ringHairBase = isDark ? GlacierRawTokens.Dark.ringHair.displayP3Color : GlacierRawTokens.Light.ringHair.displayP3Color
        let dotGridInk = isDark ? GlacierRawTokens.Dark.dotGridInk.displayP3Color : GlacierRawTokens.Light.dotGridInk.displayP3Color
        let laneTintA = isDark ? GlacierRawTokens.Dark.laneTintA.displayP3Color : GlacierRawTokens.Light.laneTintA.displayP3Color
        let laneTintB = isDark ? GlacierRawTokens.Dark.laneTintB.displayP3Color : GlacierRawTokens.Light.laneTintB.displayP3Color
        let hclKeyword = isDark ? GlacierRawTokens.Dark.hclKeyword.displayP3Color : GlacierRawTokens.Light.hclKeyword.displayP3Color
        let boostHair = isIncreasedContrast || isCvdPlus
        return GlacierPalette(
            canvas: canvas,
            surface: surface,
            raised: raised,
            well: well,
            ink: ink,
            ink2: ink2,
            ink3: boostHair ? ink2 : ink3Base,
            lineHair: boostHair ? lineControl : lineHairBase,
            lineControl: lineControl,
            glacier: glacier,
            glacierField: glacierField,
            onGlacier: onGlacier,
            signalCore: signalCore,
            signalInk: signalInk,
            signalWash: signalWash,
            lagoonInk: lagoonInk,
            lagoonMark: isCvdPlus ? cvdGainMark : lagoonMarkBase,
            lagoonWash: lagoonWash,
            emberInk: emberInk,
            emberMark: isCvdPlus ? cvdLossMark : emberMarkBase,
            emberWash: emberWash,
            saffronInk: saffronInk,
            saffronMark: saffronMark,
            saffronWash: saffronWash,
            garnetInk: garnetInk,
            garnetMark: garnetMark,
            garnetWash: garnetWash,
            lilacInk: lilacInk,
            lilacMark: lilacMark,
            lilacWash: lilacWash,
            slateMark: slateMark,
            cvdGainMark: cvdGainMark,
            cvdLossMark: cvdLossMark,
            signalCoreP3Boost: signalCoreP3Boost,
            action: isDark ? ink : glacier,
            onAction: isDark ? canvas : onGlacier,
            onGlacierField: onGlacier,
            hclKeyword: hclKeyword,
            accentSystem: isDark ? signalInk : glacier,
            focusLineWash: signalWash,
            ctaForeground: isDark ? canvas : onGlacier,
            onSignal: isDark ? well : ink,
            ringHair: isIncreasedContrast ? lineControl : ringHairBase,
            dotGridInk: dotGridInk,
            laneTintA: laneTintA,
            laneTintB: laneTintB,
            ttlFillRest: isCvdPlus ? ink : glacier,
            ttlFillWarn: isCvdPlus ? ink : saffronMark,
            ttlFillExpired: garnetMark,
            cautionBorder: isCvdPlus ? saffronInk : saffronMark,
            watchBezelGround: Color(.sRGB, red: 0.0, green: 0.0, blue: 0.0, opacity: 1.0),
            appearance: appearance,
            statusGlyphSizePt: isCvdPlus ? 20.0 : 16.0,
            controlBorderPt: isIncreasedContrast ? 1.5 : 1.0,
            forceCategoricalPatterns: isCvdPlus,
            isCvdPlus: isCvdPlus,
            isIncreasedContrast: isIncreasedContrast,
            prefersOpaqueChrome: reduceTransparency || isIncreasedContrast || isCvdPlus
        )
    }

    /// Convenience resolver bound directly to SwiftUI environment values.
    public static func resolve(
        colorScheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard,
        differentiateWithoutColor: Bool = false,
        reduceTransparency: Bool = false
    ) -> GlacierPalette {
        resolve(
            appearance: colorScheme == .dark ? .dark : .light,
            isIncreasedContrast: contrast == .increased,
            isCvdPlus: differentiateWithoutColor,
            reduceTransparency: reduceTransparency
        )
    }

    public static let light = resolve(appearance: .light)
    public static let dark = resolve(appearance: .dark)
    public static let lightHighContrast = resolve(appearance: .light, isIncreasedContrast: true)
    public static let darkHighContrast = resolve(appearance: .dark, isIncreasedContrast: true)
    public static let lightCvdPlus = resolve(appearance: .light, isCvdPlus: true)
    public static let darkCvdPlus = resolve(appearance: .dark, isCvdPlus: true)
    public static let lightHighContrastCvdPlus = resolve(appearance: .light, isIncreasedContrast: true, isCvdPlus: true)
    public static let darkHighContrastCvdPlus = resolve(appearance: .dark, isIncreasedContrast: true, isCvdPlus: true)
}

private struct GlacierPaletteEnvironmentKey: EnvironmentKey {
    static let defaultValue: GlacierPalette = .light
}

public extension EnvironmentValues {
    var glacierPalette: GlacierPalette {
        get { self[GlacierPaletteEnvironmentKey.self] }
        set { self[GlacierPaletteEnvironmentKey.self] = newValue }
    }
}

/// Single-Glow Arbitration claimants ordered from highest to lowest priority.
public enum GlacierGlowClaimant: Int, Sendable, Equatable, Hashable, Comparable, CaseIterable {
    case armedSign = 0
    case liveNode = 1
    case nowMarker = 2
    case activeSelection = 3

    public static func < (lhs: GlacierGlowClaimant, rhs: GlacierGlowClaimant) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Grants at most one glowing element per viewport (`SPEC-16` section 3.3).
public enum GlacierGlowArbitrator: Sendable {
    public static func winner(among claimants: Set<GlacierGlowClaimant>) -> GlacierGlowClaimant? {
        claimants.min()
    }
}

/// Physics spring parameters from `SPEC-16` section 6.1.
public struct GlacierSpringSpec: Sendable, Equatable, Hashable {
    public let duration: Double
    public let bounce: Double
    public let response: Double
    public let dampingFraction: Double
    public let mass: Double
    public let stiffness: Double
    public let damping: Double
    public let isRationed: Bool

    @available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, *)
    public var swiftUISpring: Spring {
        Spring(duration: duration, bounce: bounce)
    }

    @available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, *)
    public var animation: Animation {
        .spring(swiftUISpring)
    }
}

/// The Seal authored certificate ring timing (`SPEC-16` section 6.1).
public struct GlacierSealSpec: Sendable, Equatable, Hashable {
    public let drawDurationMs: Int
    public let settleDelayMs: Int
    public let settleFadeMs: Int
    public let enterC1X: Double
    public let enterC1Y: Double
    public let enterC2X: Double
    public let enterC2Y: Double
    public let exitC1X: Double
    public let exitC1Y: Double
    public let exitC2X: Double
    public let exitC2Y: Double

    public var drawDurationSeconds: Double { Double(drawDurationMs) / 1000.0 }
    public var settleDelaySeconds: Double { Double(settleDelayMs) / 1000.0 }
    public var settleFadeSeconds: Double { Double(settleFadeMs) / 1000.0 }
}

/// Canonical motion token values.
public enum GlacierMotionSpec: Sendable {
    public static let snappy = GlacierSpringSpec(duration: 0.24, bounce: 0.05, response: 0.24, dampingFraction: 0.95, mass: 1.0, stiffness: 685.4, damping: 49.7, isRationed: false)
    public static let smooth = GlacierSpringSpec(duration: 0.36, bounce: 0.00, response: 0.36, dampingFraction: 1.00, mass: 1.0, stiffness: 304.6, damping: 34.9, isRationed: false)
    public static let bouncy = GlacierSpringSpec(duration: 0.42, bounce: 0.22, response: 0.42, dampingFraction: 0.78, mass: 1.0, stiffness: 223.8, damping: 23.3, isRationed: true)
    public static let seal = GlacierSealSpec(
        drawDurationMs: 480, settleDelayMs: 1400, settleFadeMs: 640,
        enterC1X: 0.22, enterC1Y: 1.00, enterC2X: 0.36, enterC2Y: 1.00,
        exitC1X: 0.55, exitC1Y: 0.00, exitC2X: 1.00, exitC2Y: 0.45
    )
    public static let reducedMotionFadeMs: Int = 120
    public static let reducedMotionFadeSeconds: Double = 0.12
    public static let quickDurationMs: Int = 120
    public static let baseDurationMs: Int = 200
    public static let shimmerDelayMs: Int = 250
    public static let latchSealDrawMs: Int = 340
    public static let holdToArmMs: Int = 720
    public static let stillWaterSettleMs: Int = 800
    public static let stillWaterIdleFadeMs: Int = 20000
    public static let numericRollMinIntervalMs: Int = 1000
    public static let hapticTickMinIntervalMs: Int = 45
    public static let liveCellFlashMs: Int = 600
    public static let liveCellFlashCooldownMs: Int = 10000
    public static let marchCycleMs: Int = 1200
    public static let frameBudget120HzMs: Double = 8.33
    public static let frameBudget60HzMs: Double = 16.67
}

/// Semantic haptic vocabulary (`SPEC-16` section 6.3).
public enum GlacierHapticToken: String, Sendable, Equatable, Hashable, CaseIterable {
    case tick = "tick"
    case confirm = "confirm"
    case approvalSealed = "approval_sealed"
    case sentinelWarning = "sentinel_warning"
    case urgentThreat = "urgent_threat"
    case settlementComplete = "settlement_complete"
}

/// Two-Layer material boundary constants (`SPEC-16` section 3).
public enum GlacierMaterialLayer: String, Sendable, Equatable, Hashable, CaseIterable {
    case functionalChrome = "layer_a_functional_chrome"
    case editorialData = "layer_b_editorial_data"
}

public enum GlacierMaterialSpec: Sendable {
    /// Fixed 8% warm cream tint removed per Fable 5.2 / SPEC-16 (let canvas refract naturally).
    public static let macosCanvasWarmthTintAlpha: Double = 0.0
    public static let linuxBlurSigmaPx: Double = 14.0
    public static let linuxCanvasAlpha: Double = 0.88
    public static let editorialDataOpacity: Double = 1.0
    public static let opaqueCollapseControlBorderPt: CGFloat = 1.5
    public static let focusRingWidthPt: CGFloat = 2.0
    public static let focusRingOffsetPt: CGFloat = 3.0
}

/// Spacing ladder (pt).
public enum GlacierSpacing: Sendable {
    public static let unit: CGFloat = 4
    public static let xs: CGFloat = 8
    public static let sm: CGFloat = 12
    public static let md: CGFloat = 16
    public static let lg: CGFloat = 24
    public static let xl: CGFloat = 32
    public static let section: CGFloat = 40
    public static let sectionLg: CGFloat = 48
    public static let hairlinePx: CGFloat = 1
    public static let hairlineRetinaPt: CGFloat = 0.5
    public static let hazardBandPt: CGFloat = 6
    public static let ttlTrackHeightPt: CGFloat = 6
    public static let mobileExportBarMinPt: CGFloat = 56
    public static let sidebarMinPt: CGFloat = 220
    public static let sidebarMaxPt: CGFloat = 260
    public static let inspectorMinPt: CGFloat = 320
    public static let inspectorMaxPt: CGFloat = 440
    public static let menubarWidthPt: CGFloat = 340
}

/// Corner radius ladder (pt).
public enum GlacierRadius: Sendable {
    public static let sheet: CGFloat = 0
    public static let chip: CGFloat = 4
    public static let badge: CGFloat = 6
    public static let input: CGFloat = 8
    public static let webCard: CGFloat = 10
    public static let card: CGFloat = 12
    public static let watchCard: CGFloat = 14
    public static let panel: CGFloat = 16
    public static let pill: CGFloat = 9999
}

/// Platform minimum touch target floors (`SPEC-16` section 7.2).
public enum GlacierTouchTargets: Sendable {
    public static let iosPt: CGFloat = 44
    public static let ipadosPt: CGFloat = 44
    public static let watchosPt: CGFloat = 44
    public static let androidDp: CGFloat = 48
    public static let desktopPx: CGFloat = 24
    public static let desktopRecommendedPt: CGFloat = 28
    public static let primaryCtaMobilePt: CGFloat = 44
    public static let primaryCtaDesktopPx: CGFloat = 36
}

/// Typography voice identifiers and role metrics (`SPEC-16` section 4).
public struct GlacierTypeRoleSpec: Sendable, Equatable, Hashable {
    public let id: String
    public let voice: String
    public let macosSizePt: CGFloat
    public let macosLineHeightPt: CGFloat
    public let iosSizePt: CGFloat
    public let iosLineHeightPt: CGFloat
    public let iosAx3SizePt: CGFloat
    public let iosAx3LineHeightPt: CGFloat
    public let iosAx5SizePt: CGFloat
    public let iosAx5LineHeightPt: CGFloat
    public let watchosSizePt: CGFloat
    public let watchosLineHeightPt: CGFloat
    public let weight: Int
    public let trackingEm: CGFloat
    public let tabularNums: Bool
    public let escalateToNewYorkAtAx3: Bool
}

public enum GlacierTypographySpec: Sendable {
    public static let displayFontFamily: String = "Instrument Serif"
    public static let displayAx3FallbackFamily: String = "New York"
    public static let sansFontFamily: String = "SF Pro"
    public static let watchSansFontFamily: String = "SF Compact"
    public static let monoFontFamily: String = "SF Mono"
    public static let numericFeatures: String = "tnum, lnum"
    public static let maxProseMeasureCh: Int = 68
    public static let brand = GlacierTypeRoleSpec(id: "glacier.brand", voice: "display", macosSizePt: 24, macosLineHeightPt: 24, iosSizePt: 24, iosLineHeightPt: 24, iosAx3SizePt: 30, iosAx3LineHeightPt: 32, iosAx5SizePt: 34, iosAx5LineHeightPt: 36, watchosSizePt: 18, watchosLineHeightPt: 20, weight: 400, trackingEm: -0.02, tabularNums: false, escalateToNewYorkAtAx3: true)
    public static let verdict = GlacierTypeRoleSpec(id: "glacier.verdict", voice: "display", macosSizePt: 48, macosLineHeightPt: 50, iosSizePt: 38, iosLineHeightPt: 40, iosAx3SizePt: 52, iosAx3LineHeightPt: 56, iosAx5SizePt: 60, iosAx5LineHeightPt: 64, watchosSizePt: 22, watchosLineHeightPt: 24, weight: 400, trackingEm: -0.03, tabularNums: false, escalateToNewYorkAtAx3: true)
    public static let pageTitle = GlacierTypeRoleSpec(id: "glacier.pageTitle", voice: "display", macosSizePt: 34, macosLineHeightPt: 38, iosSizePt: 34, iosLineHeightPt: 38, iosAx3SizePt: 44, iosAx3LineHeightPt: 48, iosAx5SizePt: 52, iosAx5LineHeightPt: 56, watchosSizePt: 20, watchosLineHeightPt: 22, weight: 400, trackingEm: -0.025, tabularNums: false, escalateToNewYorkAtAx3: true)
    public static let figure = GlacierTypeRoleSpec(id: "glacier.figure", voice: "sans", macosSizePt: 28, macosLineHeightPt: 34, iosSizePt: 28, iosLineHeightPt: 34, iosAx3SizePt: 36, iosAx3LineHeightPt: 42, iosAx5SizePt: 44, iosAx5LineHeightPt: 50, watchosSizePt: 24, watchosLineHeightPt: 28, weight: 500, trackingEm: -0.02, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let title = GlacierTypeRoleSpec(id: "glacier.title", voice: "sans", macosSizePt: 17, macosLineHeightPt: 24, iosSizePt: 17, iosLineHeightPt: 22, iosAx3SizePt: 23, iosAx3LineHeightPt: 28, iosAx5SizePt: 28, iosAx5LineHeightPt: 34, watchosSizePt: 16, watchosLineHeightPt: 19, weight: 500, trackingEm: -0.01, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let bodyLg = GlacierTypeRoleSpec(id: "glacier.bodyLg", voice: "sans", macosSizePt: 15, macosLineHeightPt: 22, iosSizePt: 17, iosLineHeightPt: 24, iosAx3SizePt: 24, iosAx3LineHeightPt: 31, iosAx5SizePt: 32, iosAx5LineHeightPt: 40, watchosSizePt: 15, watchosLineHeightPt: 19, weight: 400, trackingEm: 0, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let body = GlacierTypeRoleSpec(id: "glacier.body", voice: "sans", macosSizePt: 13, macosLineHeightPt: 19, iosSizePt: 15, iosLineHeightPt: 20, iosAx3SizePt: 21, iosAx3LineHeightPt: 27, iosAx5SizePt: 28, iosAx5LineHeightPt: 35, watchosSizePt: 14, watchosLineHeightPt: 17, weight: 400, trackingEm: 0, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let label = GlacierTypeRoleSpec(id: "glacier.label", voice: "sans", macosSizePt: 12, macosLineHeightPt: 16, iosSizePt: 13, iosLineHeightPt: 18, iosAx3SizePt: 19, iosAx3LineHeightPt: 24, iosAx5SizePt: 24, iosAx5LineHeightPt: 30, watchosSizePt: 12, watchosLineHeightPt: 15, weight: 500, trackingEm: 0, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let code = GlacierTypeRoleSpec(id: "glacier.code", voice: "mono", macosSizePt: 13, macosLineHeightPt: 20, iosSizePt: 13, iosLineHeightPt: 19, iosAx3SizePt: 17, iosAx3LineHeightPt: 24, iosAx5SizePt: 21, iosAx5LineHeightPt: 28, watchosSizePt: 11, watchosLineHeightPt: 14, weight: 400, trackingEm: 0, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let hash = GlacierTypeRoleSpec(id: "glacier.hash", voice: "mono", macosSizePt: 11.5, macosLineHeightPt: 16, iosSizePt: 12, iosLineHeightPt: 16, iosAx3SizePt: 16, iosAx3LineHeightPt: 21, iosAx5SizePt: 19, iosAx5LineHeightPt: 25, watchosSizePt: 11, watchosLineHeightPt: 13, weight: 400, trackingEm: 0, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let axisTick = GlacierTypeRoleSpec(id: "glacier.axisTick", voice: "mono", macosSizePt: 11, macosLineHeightPt: 14, iosSizePt: 11, iosLineHeightPt: 14, iosAx3SizePt: 13, iosAx3LineHeightPt: 16, iosAx5SizePt: 15, iosAx5LineHeightPt: 18, watchosSizePt: 10, watchosLineHeightPt: 12, weight: 400, trackingEm: 0, tabularNums: true, escalateToNewYorkAtAx3: false)
}

/// Dynamic Type scaling steps (`xSmall` through `AX5`).
public enum GlacierDynamicTypeCategory: String, Sendable, Equatable, Hashable, CaseIterable {
    case xSmall = "xSmall"
    case small = "small"
    case medium = "medium"
    case large = "large"
    case xLarge = "xLarge"
    case xxLarge = "xxLarge"
    case xxxLarge = "xxxLarge"
    case ax1 = "AX1"
    case ax2 = "AX2"
    case ax3 = "AX3"
    case ax4 = "AX4"
    case ax5 = "AX5"

    public var scaleFactor: CGFloat {
        switch self {
        case .xSmall: return 0.8235
        case .small: return 0.8824
        case .medium: return 0.9412
        case .large: return 1.0000
        case .xLarge: return 1.1176
        case .xxLarge: return 1.2353
        case .xxxLarge: return 1.3529
        case .ax1: return 1.6471
        case .ax2: return 1.9412
        case .ax3: return 2.3529
        case .ax4: return 2.7647
        case .ax5: return 3.1176
        }
    }

    public var usesNewYorkDisplayFallback: Bool {
        switch self {
        case .ax3, .ax4, .ax5: return true
        default: return false
        }
    }

    public var stacksLabelValueRows: Bool {
        switch self {
        case .ax1, .ax2, .ax3, .ax4, .ax5: return true
        default: return false
        }
    }
}

/// All 16 canonical custom SF Symbol status templates plus the brand mark (`SPEC-16` section 5.1).
public enum GlacierSymbolName: String, Sendable, Equatable, Hashable, CaseIterable {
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
    case alpinePeak = "hpm.brand.alpine-peak"

    public static let statusSymbols: [GlacierSymbolName] = [
        .notStarted,
        .simulated,
        .queued,
        .live,
        .awaitingApproval,
        .succeeded,
        .finalSealed,
        .caution,
        .failed,
        .critical,
        .incomplete,
        .skipped,
        .bridgePending,
        .bridgeAttested,
        .bridgeFinalized,
        .atomicBundle,
    ]

    public var isAuthorityRestrictedGarnet: Bool {
        self == .critical
    }
}
