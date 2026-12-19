// GENERATED FILE - DO NOT EDIT BY HAND.
// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css
// Source SHA-256: 567bb937a6275c8e3e9df15574801ca19b75defe5b32f37d3eef3838372ffd9b
// Generator: scripts/native-tokens/generate-native-tokens.py
// Palette and type scale: SPEC-10. Platform metadata: SPEC-16.

import SwiftUI

/// Provenance and invariant metadata for the compiled Glacier Ledger token set.
public enum GlacierTokenMetadata: Sendable {
    public static let schemaVersion: String = "1.0.0"
    public static let sourcePalette: String = "apps/web/src/styles/tokens.css"
    public static let sourceSha256: String = "567bb937a6275c8e3e9df15574801ca19b75defe5b32f37d3eef3838372ffd9b"
    public static let inGamutTokenCount: Int = 190
    public static let semanticTokenCountPerScheme: Int = 95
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
    case hairline = "hairline"
    case brand = "brand"
    case field = "field"
    case fieldInk = "field-ink"
    case fieldDim = "field-dim"
    case fieldStroke = "field-stroke"
    case artSand = "art-sand"
    case action = "action"
    case onAction = "on-action"
    case onGlacierField = "on-glacier-field"
    case hclKeyword = "hcl-keyword"
    case accentSystem = "accent-system"
    case focusLineWash = "focus-line-wash"
    case ctaBg = "cta-bg"
    case ctaFg = "cta-fg"
    case onSignal = "on-signal"
    case ringHair = "ring-hair"
    case gainMark = "gain-mark"
    case lossMark = "loss-mark"
    case ttlNominal = "ttl-nominal"
    case ttlWarning = "ttl-warning"
    case paper = "paper"
    case sheet = "sheet"
    case rule = "rule"
    case selectionBg = "selection-bg"
    case fieldInk2 = "field-ink-2"
    case fieldInk3 = "field-ink-3"
    case fieldRule = "field-rule"
    case fieldWash = "field-wash"
    case fieldWarn = "field-warn"
    case toneCobaltBg = "tone-cobalt-bg"
    case toneCobaltBorder = "tone-cobalt-border"
    case toneCobaltFg = "tone-cobalt-fg"
    case toneCobaltSolid = "tone-cobalt-solid"
    case toneSignalBg = "tone-signal-bg"
    case toneSignalBorder = "tone-signal-border"
    case toneSignalFg = "tone-signal-fg"
    case toneSignalSolid = "tone-signal-solid"
    case toneLagoonBg = "tone-lagoon-bg"
    case toneLagoonBorder = "tone-lagoon-border"
    case toneLagoonFg = "tone-lagoon-fg"
    case toneLagoonSolid = "tone-lagoon-solid"
    case toneSaffronBg = "tone-saffron-bg"
    case toneSaffronBorder = "tone-saffron-border"
    case toneSaffronFg = "tone-saffron-fg"
    case toneSaffronSolid = "tone-saffron-solid"
    case toneEmberBg = "tone-ember-bg"
    case toneEmberBorder = "tone-ember-border"
    case toneEmberFg = "tone-ember-fg"
    case toneEmberSolid = "tone-ember-solid"
    case toneGarnetBg = "tone-garnet-bg"
    case toneGarnetBorder = "tone-garnet-border"
    case toneGarnetFg = "tone-garnet-fg"
    case toneGarnetSolid = "tone-garnet-solid"
    case toneSlateBg = "tone-slate-bg"
    case toneSlateBorder = "tone-slate-border"
    case toneSlateFg = "tone-slate-fg"
    case toneSlateSolid = "tone-slate-solid"
    case toneLilacBg = "tone-lilac-bg"
    case toneLilacBorder = "tone-lilac-border"
    case toneLilacFg = "tone-lilac-fg"
    case toneLilacSolid = "tone-lilac-solid"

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

/// Verified Swiss colour tables in sRGB and Display P3.
public enum GlacierRawTokens: Sendable {
    public enum Light: Sendable {
        public static let canvas = GlacierColorValue(name: "canvas", srgbHex: "#f7f0e4", argbU32: 0xFFF7F0E4, srgbRed: 0.9682, srgbGreen: 0.9409, srgbBlue: 0.8925, p3Red: 0.9635, p3Green: 0.9418, p3Blue: 0.8975, oklchL: 0.9570, oklchC: 0.0180, oklchH: 82.00)
        public static let surface = GlacierColorValue(name: "surface", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let raised = GlacierColorValue(name: "raised", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let well = GlacierColorValue(name: "well", srgbHex: "#f0e6d8", argbU32: 0xFFF0E6D8, srgbRed: 0.9405, srgbGreen: 0.9023, srgbBlue: 0.8457, p3Red: 0.9339, p3Green: 0.9036, p3Blue: 0.8517, oklchL: 0.9290, oklchC: 0.0220, oklchH: 78.00)
        public static let ink = GlacierColorValue(name: "ink", srgbHex: "#140b12", argbU32: 0xFF140B12, srgbRed: 0.0773, srgbGreen: 0.0444, srgbBlue: 0.0721, p3Red: 0.0723, p3Green: 0.0457, p3Blue: 0.0705, oklchL: 0.1660, oklchC: 0.0200, oklchH: 332.00)
        public static let ink2 = GlacierColorValue(name: "ink-2", srgbHex: "#4c4049", argbU32: 0xFF4C4049, srgbRed: 0.2985, srgbGreen: 0.2506, srgbBlue: 0.2852, p3Red: 0.2907, p3Green: 0.2524, p3Blue: 0.2831, oklchL: 0.3870, oklchC: 0.0220, oklchH: 336.00)
        public static let ink3 = GlacierColorValue(name: "ink-3", srgbHex: "#665b62", argbU32: 0xFF665B62, srgbRed: 0.3996, srgbGreen: 0.3567, srgbBlue: 0.3853, p3Red: 0.3924, p3Green: 0.3583, p3Blue: 0.3836, oklchL: 0.4840, oklchC: 0.0180, oklchH: 338.00)
        public static let lineHair = GlacierColorValue(name: "line-hair", srgbHex: "#d6cec2", argbU32: 0xFFD6CEC2, srgbRed: 0.8391, srgbGreen: 0.8067, srgbBlue: 0.7622, p3Red: 0.8335, p3Green: 0.8078, p3Blue: 0.7669, oklchL: 0.8540, oklchC: 0.0180, oklchH: 76.00)
        public static let lineControl = GlacierColorValue(name: "line-control", srgbHex: "#796d76", argbU32: 0xFF796D76, srgbRed: 0.4758, srgbGreen: 0.4256, srgbBlue: 0.4614, p3Red: 0.4674, p3Green: 0.4274, p3Blue: 0.4592, oklchL: 0.5480, oklchC: 0.0210, oklchH: 336.00)
        public static let glacier = GlacierColorValue(name: "glacier", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let glacierField = GlacierColorValue(name: "glacier-field", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let onGlacier = GlacierColorValue(name: "on-glacier", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let signalCore = GlacierColorValue(name: "signal-core", srgbHex: "#45d5f3", argbU32: 0xFF45D5F3, srgbRed: 0.2689, srgbGreen: 0.8357, srgbBlue: 0.9548, p3Red: 0.4450, p3Green: 0.8244, p3Blue: 0.9400, oklchL: 0.8100, oklchC: 0.1260, oklchH: 215.00)
        public static let signalInk = GlacierColorValue(name: "signal-ink", srgbHex: "#066d82", argbU32: 0xFF066D82, srgbRed: 0.0253, srgbGreen: 0.4261, srgbBlue: 0.5097, p3Red: 0.1848, p3Green: 0.4194, p3Blue: 0.5002, oklchL: 0.4930, oklchC: 0.0870, oklchH: 218.00)
        public static let signalWash = GlacierColorValue(name: "signal-wash", srgbHex: "#d3effa", argbU32: 0xFFD3EFFA, srgbRed: 0.8288, srgbGreen: 0.9382, srgbBlue: 0.9823, p3Red: 0.8496, p3Green: 0.9348, p3Blue: 0.9768, oklchL: 0.9360, oklchC: 0.0330, oklchH: 224.00)
        public static let lagoonInk = GlacierColorValue(name: "lagoon-ink", srgbHex: "#0e4725", argbU32: 0xFF0E4725, srgbRed: 0.0534, srgbGreen: 0.2765, srgbBlue: 0.1469, p3Red: 0.1259, p3Green: 0.2722, p3Blue: 0.1592, oklchL: 0.3510, oklchC: 0.0810, oklchH: 153.00)
        public static let lagoonMark = GlacierColorValue(name: "lagoon-mark", srgbHex: "#038d68", argbU32: 0xFF038D68, srgbRed: 0.0135, srgbGreen: 0.5545, srgbBlue: 0.4066, p3Red: 0.2438, p3Green: 0.5460, p3Blue: 0.4164, oklchL: 0.5720, oklchC: 0.1180, oklchH: 166.00)
        public static let lagoonWash = GlacierColorValue(name: "lagoon-wash", srgbHex: "#e0f6e7", argbU32: 0xFFE0F6E7, srgbRed: 0.8775, srgbGreen: 0.9653, srgbBlue: 0.9055, p3Red: 0.8939, p3Green: 0.9625, p3Blue: 0.9096, oklchL: 0.9530, oklchC: 0.0310, oklchH: 156.00)
        public static let emberInk = GlacierColorValue(name: "ember-ink", srgbHex: "#964a0b", argbU32: 0xFF964A0B, srgbRed: 0.5883, srgbGreen: 0.2890, srgbBlue: 0.0451, p3Red: 0.5497, p3Green: 0.3051, p3Blue: 0.1195, oklchL: 0.4950, oklchC: 0.1220, oklchH: 52.00)
        public static let emberMark = GlacierColorValue(name: "ember-mark", srgbHex: "#cf5919", argbU32: 0xFFCF5919, srgbRed: 0.8104, srgbGreen: 0.3481, srgbBlue: 0.0973, p3Red: 0.7540, p3Green: 0.3760, p3Blue: 0.1777, oklchL: 0.6050, oklchC: 0.1650, oklchH: 44.00)
        public static let emberWash = GlacierColorValue(name: "ember-wash", srgbHex: "#fde9df", argbU32: 0xFFFDE9DF, srgbRed: 0.9929, srgbGreen: 0.9149, srgbBlue: 0.8734, p3Red: 0.9797, p3Green: 0.9176, p3Blue: 0.8787, oklchL: 0.9480, oklchC: 0.0260, oklchH: 50.00)
        public static let saffronInk = GlacierColorValue(name: "saffron-ink", srgbHex: "#614702", argbU32: 0xFF614702, srgbRed: 0.3808, srgbGreen: 0.2782, srgbBlue: 0.0090, p3Red: 0.3651, p3Green: 0.2823, p3Blue: 0.0803, oklchL: 0.4150, oklchC: 0.0840, oklchH: 84.00)
        public static let saffronMark = GlacierColorValue(name: "saffron-mark", srgbHex: "#edb529", argbU32: 0xFFEDB529, srgbRed: 0.9311, srgbGreen: 0.7084, srgbBlue: 0.1608, p3Red: 0.8968, p3Green: 0.7173, p3Blue: 0.2893, oklchL: 0.8030, oklchC: 0.1550, oklchH: 84.00)
        public static let saffronWash = GlacierColorValue(name: "saffron-wash", srgbHex: "#fdf1cc", argbU32: 0xFFFDF1CC, srgbRed: 0.9935, srgbGreen: 0.9438, srgbBlue: 0.8019, p3Red: 0.9849, p3Green: 0.9455, p3Blue: 0.8170, oklchL: 0.9580, oklchC: 0.0490, oklchH: 91.00)
        public static let garnetInk = GlacierColorValue(name: "garnet-ink", srgbHex: "#780126", argbU32: 0xFF780126, srgbRed: 0.4705, srgbGreen: 0.0043, srgbBlue: 0.1496, p3Red: 0.4295, p3Green: 0.0749, p3Blue: 0.1559, oklchL: 0.3650, oklchC: 0.1450, oklchH: 14.00)
        public static let garnetMark = GlacierColorValue(name: "garnet-mark", srgbHex: "#780126", argbU32: 0xFF780126, srgbRed: 0.4705, srgbGreen: 0.0043, srgbBlue: 0.1496, p3Red: 0.4295, p3Green: 0.0749, p3Blue: 0.1559, oklchL: 0.3650, oklchC: 0.1450, oklchH: 14.00)
        public static let garnetWash = GlacierColorValue(name: "garnet-wash", srgbHex: "#fee5e7", argbU32: 0xFFFEE5E7, srgbRed: 0.9963, srgbGreen: 0.8967, srgbBlue: 0.9048, p3Red: 0.9796, p3Green: 0.9002, p3Blue: 0.9059, oklchL: 0.9420, oklchC: 0.0280, oklchH: 12.00)
        public static let lilacInk = GlacierColorValue(name: "lilac-ink", srgbHex: "#63347d", argbU32: 0xFF63347D, srgbRed: 0.3879, srgbGreen: 0.2031, srgbBlue: 0.4893, p3Red: 0.3631, p3Green: 0.2124, p3Blue: 0.4738, oklchL: 0.4180, oklchC: 0.1250, oklchH: 312.00)
        public static let lilacMark = GlacierColorValue(name: "lilac-mark", srgbHex: "#8a55ab", argbU32: 0xFF8A55AB, srgbRed: 0.5413, srgbGreen: 0.3325, srgbBlue: 0.6714, p3Red: 0.5118, p3Green: 0.3421, p3Blue: 0.6520, oklchL: 0.5450, oklchC: 0.1400, oklchH: 311.00)
        public static let lilacWash = GlacierColorValue(name: "lilac-wash", srgbHex: "#f2e8f9", argbU32: 0xFFF2E8F9, srgbRed: 0.9485, srgbGreen: 0.9103, srgbBlue: 0.9774, p3Red: 0.9419, p3Green: 0.9116, p3Blue: 0.9722, oklchL: 0.9440, oklchC: 0.0250, oklchH: 311.00)
        public static let slateMark = GlacierColorValue(name: "slate-mark", srgbHex: "#776973", argbU32: 0xFF776973, srgbRed: 0.4677, srgbGreen: 0.4108, srgbBlue: 0.4515, p3Red: 0.4582, p3Green: 0.4128, p3Blue: 0.4490, oklchL: 0.5370, oklchC: 0.0240, oklchH: 336.00)
        public static let cvdGainMark = GlacierColorValue(name: "cvd-gain-mark", srgbHex: "#05373c", argbU32: 0xFF05373C, srgbRed: 0.0181, srgbGreen: 0.2165, srgbBlue: 0.2338, p3Red: 0.0860, p3Green: 0.2129, p3Blue: 0.2306, oklchL: 0.3090, oklchC: 0.0500, oklchH: 204.00)
        public static let cvdLossMark = GlacierColorValue(name: "cvd-loss-mark", srgbHex: "#ba691a", argbU32: 0xFFBA691A, srgbRed: 0.7294, srgbGreen: 0.4101, srgbBlue: 0.1013, p3Red: 0.6863, p3Green: 0.4258, p3Blue: 0.1822, oklchL: 0.6000, oklchC: 0.1340, oklchH: 58.00)
        public static let hairline = GlacierColorValue(name: "hairline", srgbHex: "#d6cec2", argbU32: 0xFFD6CEC2, srgbRed: 0.8391, srgbGreen: 0.8067, srgbBlue: 0.7622, p3Red: 0.8335, p3Green: 0.8078, p3Blue: 0.7669, oklchL: 0.8540, oklchC: 0.0180, oklchH: 76.00)
        public static let brand = GlacierColorValue(name: "brand", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let field = GlacierColorValue(name: "field", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let fieldInk = GlacierColorValue(name: "field-ink", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let fieldDim = GlacierColorValue(name: "field-dim", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9020, srgbGreen: 0.8440, srgbBlue: 0.8879, p3Red: 0.8921, p3Green: 0.8460, p3Blue: 0.8851, oklchL: 0.8950, oklchC: 0.0220, oklchH: 334.00)
        public static let fieldStroke = GlacierColorValue(name: "field-stroke", srgbHex: "#bfa4b9", argbU32: 0xFFBFA4B9, srgbRed: 0.7499, srgbGreen: 0.6450, srgbBlue: 0.7257, p3Red: 0.7327, p3Green: 0.6488, p3Blue: 0.7207, oklchL: 0.7500, oklchC: 0.0420, oklchH: 334.00)
        public static let artSand = GlacierColorValue(name: "art-sand", srgbHex: "#eee1cf", argbU32: 0xFFEEE1CF, srgbRed: 0.9332, srgbGreen: 0.8819, srgbBlue: 0.8113, p3Red: 0.9244, p3Green: 0.8836, p3Blue: 0.8189, oklchL: 0.9150, oklchC: 0.0280, oklchH: 76.00)
        public static let action = GlacierColorValue(name: "action", srgbHex: "#581d65", argbU32: 0xFF581D65, srgbRed: 0.3449, srgbGreen: 0.1128, srgbBlue: 0.3951, p3Red: 0.3177, p3Green: 0.1281, p3Blue: 0.3817, oklchL: 0.3550, oklchC: 0.1300, oklchH: 320.00)
        public static let onAction = GlacierColorValue(name: "on-action", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let onGlacierField = GlacierColorValue(name: "on-glacier-field", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let hclKeyword = GlacierColorValue(name: "hcl-keyword", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let accentSystem = GlacierColorValue(name: "accent-system", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let focusLineWash = GlacierColorValue(name: "focus-line-wash", srgbHex: "#d3effa", argbU32: 0xFFD3EFFA, srgbRed: 0.8288, srgbGreen: 0.9382, srgbBlue: 0.9823, p3Red: 0.8496, p3Green: 0.9348, p3Blue: 0.9768, oklchL: 0.9360, oklchC: 0.0330, oklchH: 224.00)
        public static let ctaBg = GlacierColorValue(name: "cta-bg", srgbHex: "#581d65", argbU32: 0xFF581D65, srgbRed: 0.3449, srgbGreen: 0.1128, srgbBlue: 0.3951, p3Red: 0.3177, p3Green: 0.1281, p3Blue: 0.3817, oklchL: 0.3550, oklchC: 0.1300, oklchH: 320.00)
        public static let ctaFg = GlacierColorValue(name: "cta-fg", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let onSignal = GlacierColorValue(name: "on-signal", srgbHex: "#140b12", argbU32: 0xFF140B12, srgbRed: 0.0773, srgbGreen: 0.0444, srgbBlue: 0.0721, p3Red: 0.0723, p3Green: 0.0457, p3Blue: 0.0705, oklchL: 0.1660, oklchC: 0.0200, oklchH: 332.00)
        public static let ringHair = GlacierColorValue(name: "ring-hair", srgbHex: "#d6cec2", argbU32: 0xFFD6CEC2, srgbRed: 0.8391, srgbGreen: 0.8067, srgbBlue: 0.7622, p3Red: 0.8335, p3Green: 0.8078, p3Blue: 0.7669, oklchL: 0.8540, oklchC: 0.0180, oklchH: 76.00)
        public static let gainMark = GlacierColorValue(name: "gain-mark", srgbHex: "#038d68", argbU32: 0xFF038D68, srgbRed: 0.0135, srgbGreen: 0.5545, srgbBlue: 0.4066, p3Red: 0.2438, p3Green: 0.5460, p3Blue: 0.4164, oklchL: 0.5720, oklchC: 0.1180, oklchH: 166.00)
        public static let lossMark = GlacierColorValue(name: "loss-mark", srgbHex: "#cf5919", argbU32: 0xFFCF5919, srgbRed: 0.8104, srgbGreen: 0.3481, srgbBlue: 0.0973, p3Red: 0.7540, p3Green: 0.3760, p3Blue: 0.1777, oklchL: 0.6050, oklchC: 0.1650, oklchH: 44.00)
        public static let ttlNominal = GlacierColorValue(name: "ttl-nominal", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let ttlWarning = GlacierColorValue(name: "ttl-warning", srgbHex: "#edb529", argbU32: 0xFFEDB529, srgbRed: 0.9311, srgbGreen: 0.7084, srgbBlue: 0.1608, p3Red: 0.8968, p3Green: 0.7173, p3Blue: 0.2893, oklchL: 0.8030, oklchC: 0.1550, oklchH: 84.00)
        public static let paper = GlacierColorValue(name: "paper", srgbHex: "#f7f0e4", argbU32: 0xFFF7F0E4, srgbRed: 0.9682, srgbGreen: 0.9409, srgbBlue: 0.8925, p3Red: 0.9635, p3Green: 0.9418, p3Blue: 0.8975, oklchL: 0.9570, oklchC: 0.0180, oklchH: 82.00)
        public static let sheet = GlacierColorValue(name: "sheet", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let rule = GlacierColorValue(name: "rule", srgbHex: "#d6cec2", argbU32: 0xFFD6CEC2, srgbRed: 0.8391, srgbGreen: 0.8067, srgbBlue: 0.7622, p3Red: 0.8335, p3Green: 0.8078, p3Blue: 0.7669, oklchL: 0.8540, oklchC: 0.0180, oklchH: 76.00)
        public static let selectionBg = GlacierColorValue(name: "selection-bg", srgbHex: "#d3effa", argbU32: 0xFFD3EFFA, srgbRed: 0.8288, srgbGreen: 0.9382, srgbBlue: 0.9823, p3Red: 0.8496, p3Green: 0.9348, p3Blue: 0.9768, oklchL: 0.9360, oklchC: 0.0330, oklchH: 224.00)
        public static let fieldInk2 = GlacierColorValue(name: "field-ink-2", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9020, srgbGreen: 0.8440, srgbBlue: 0.8879, p3Red: 0.8921, p3Green: 0.8460, p3Blue: 0.8851, oklchL: 0.8950, oklchC: 0.0220, oklchH: 334.00)
        public static let fieldInk3 = GlacierColorValue(name: "field-ink-3", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9020, srgbGreen: 0.8440, srgbBlue: 0.8879, p3Red: 0.8921, p3Green: 0.8460, p3Blue: 0.8851, oklchL: 0.8950, oklchC: 0.0220, oklchH: 334.00)
        public static let fieldRule = GlacierColorValue(name: "field-rule", srgbHex: "#bfa4b9", argbU32: 0xFFBFA4B9, srgbRed: 0.7499, srgbGreen: 0.6450, srgbBlue: 0.7257, p3Red: 0.7327, p3Green: 0.6488, p3Blue: 0.7207, oklchL: 0.7500, oklchC: 0.0420, oklchH: 334.00)
        public static let fieldWash = GlacierColorValue(name: "field-wash", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let fieldWarn = GlacierColorValue(name: "field-warn", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let toneCobaltBg = GlacierColorValue(name: "tone-cobalt-bg", srgbHex: "#f4e7f4", argbU32: 0xFFF4E7F4, srgbRed: 0.9556, srgbGreen: 0.9047, srgbBlue: 0.9551, p3Red: 0.9468, p3Green: 0.9064, p3Blue: 0.9516, oklchL: 0.9410, oklchC: 0.0220, oklchH: 326.00)
        public static let toneCobaltBorder = GlacierColorValue(name: "tone-cobalt-border", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let toneCobaltFg = GlacierColorValue(name: "tone-cobalt-fg", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let toneCobaltSolid = GlacierColorValue(name: "tone-cobalt-solid", srgbHex: "#220d22", argbU32: 0xFF220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00)
        public static let toneSignalBg = GlacierColorValue(name: "tone-signal-bg", srgbHex: "#d3effa", argbU32: 0xFFD3EFFA, srgbRed: 0.8288, srgbGreen: 0.9382, srgbBlue: 0.9823, p3Red: 0.8496, p3Green: 0.9348, p3Blue: 0.9768, oklchL: 0.9360, oklchC: 0.0330, oklchH: 224.00)
        public static let toneSignalBorder = GlacierColorValue(name: "tone-signal-border", srgbHex: "#066d82", argbU32: 0xFF066D82, srgbRed: 0.0253, srgbGreen: 0.4261, srgbBlue: 0.5097, p3Red: 0.1848, p3Green: 0.4194, p3Blue: 0.5002, oklchL: 0.4930, oklchC: 0.0870, oklchH: 218.00)
        public static let toneSignalFg = GlacierColorValue(name: "tone-signal-fg", srgbHex: "#066d82", argbU32: 0xFF066D82, srgbRed: 0.0253, srgbGreen: 0.4261, srgbBlue: 0.5097, p3Red: 0.1848, p3Green: 0.4194, p3Blue: 0.5002, oklchL: 0.4930, oklchC: 0.0870, oklchH: 218.00)
        public static let toneSignalSolid = GlacierColorValue(name: "tone-signal-solid", srgbHex: "#45d5f3", argbU32: 0xFF45D5F3, srgbRed: 0.2689, srgbGreen: 0.8357, srgbBlue: 0.9548, p3Red: 0.4450, p3Green: 0.8244, p3Blue: 0.9400, oklchL: 0.8100, oklchC: 0.1260, oklchH: 215.00)
        public static let toneLagoonBg = GlacierColorValue(name: "tone-lagoon-bg", srgbHex: "#e0f6e7", argbU32: 0xFFE0F6E7, srgbRed: 0.8775, srgbGreen: 0.9653, srgbBlue: 0.9055, p3Red: 0.8939, p3Green: 0.9625, p3Blue: 0.9096, oklchL: 0.9530, oklchC: 0.0310, oklchH: 156.00)
        public static let toneLagoonBorder = GlacierColorValue(name: "tone-lagoon-border", srgbHex: "#038d68", argbU32: 0xFF038D68, srgbRed: 0.0135, srgbGreen: 0.5545, srgbBlue: 0.4066, p3Red: 0.2438, p3Green: 0.5460, p3Blue: 0.4164, oklchL: 0.5720, oklchC: 0.1180, oklchH: 166.00)
        public static let toneLagoonFg = GlacierColorValue(name: "tone-lagoon-fg", srgbHex: "#0e4725", argbU32: 0xFF0E4725, srgbRed: 0.0534, srgbGreen: 0.2765, srgbBlue: 0.1469, p3Red: 0.1259, p3Green: 0.2722, p3Blue: 0.1592, oklchL: 0.3510, oklchC: 0.0810, oklchH: 153.00)
        public static let toneLagoonSolid = GlacierColorValue(name: "tone-lagoon-solid", srgbHex: "#038d68", argbU32: 0xFF038D68, srgbRed: 0.0135, srgbGreen: 0.5545, srgbBlue: 0.4066, p3Red: 0.2438, p3Green: 0.5460, p3Blue: 0.4164, oklchL: 0.5720, oklchC: 0.1180, oklchH: 166.00)
        public static let toneSaffronBg = GlacierColorValue(name: "tone-saffron-bg", srgbHex: "#fdf1cc", argbU32: 0xFFFDF1CC, srgbRed: 0.9935, srgbGreen: 0.9438, srgbBlue: 0.8019, p3Red: 0.9849, p3Green: 0.9455, p3Blue: 0.8170, oklchL: 0.9580, oklchC: 0.0490, oklchH: 91.00)
        public static let toneSaffronBorder = GlacierColorValue(name: "tone-saffron-border", srgbHex: "#614702", argbU32: 0xFF614702, srgbRed: 0.3808, srgbGreen: 0.2782, srgbBlue: 0.0090, p3Red: 0.3651, p3Green: 0.2823, p3Blue: 0.0803, oklchL: 0.4150, oklchC: 0.0840, oklchH: 84.00)
        public static let toneSaffronFg = GlacierColorValue(name: "tone-saffron-fg", srgbHex: "#614702", argbU32: 0xFF614702, srgbRed: 0.3808, srgbGreen: 0.2782, srgbBlue: 0.0090, p3Red: 0.3651, p3Green: 0.2823, p3Blue: 0.0803, oklchL: 0.4150, oklchC: 0.0840, oklchH: 84.00)
        public static let toneSaffronSolid = GlacierColorValue(name: "tone-saffron-solid", srgbHex: "#edb529", argbU32: 0xFFEDB529, srgbRed: 0.9311, srgbGreen: 0.7084, srgbBlue: 0.1608, p3Red: 0.8968, p3Green: 0.7173, p3Blue: 0.2893, oklchL: 0.8030, oklchC: 0.1550, oklchH: 84.00)
        public static let toneEmberBg = GlacierColorValue(name: "tone-ember-bg", srgbHex: "#fde9df", argbU32: 0xFFFDE9DF, srgbRed: 0.9929, srgbGreen: 0.9149, srgbBlue: 0.8734, p3Red: 0.9797, p3Green: 0.9176, p3Blue: 0.8787, oklchL: 0.9480, oklchC: 0.0260, oklchH: 50.00)
        public static let toneEmberBorder = GlacierColorValue(name: "tone-ember-border", srgbHex: "#cf5919", argbU32: 0xFFCF5919, srgbRed: 0.8104, srgbGreen: 0.3481, srgbBlue: 0.0973, p3Red: 0.7540, p3Green: 0.3760, p3Blue: 0.1777, oklchL: 0.6050, oklchC: 0.1650, oklchH: 44.00)
        public static let toneEmberFg = GlacierColorValue(name: "tone-ember-fg", srgbHex: "#964a0b", argbU32: 0xFF964A0B, srgbRed: 0.5883, srgbGreen: 0.2890, srgbBlue: 0.0451, p3Red: 0.5497, p3Green: 0.3051, p3Blue: 0.1195, oklchL: 0.4950, oklchC: 0.1220, oklchH: 52.00)
        public static let toneEmberSolid = GlacierColorValue(name: "tone-ember-solid", srgbHex: "#cf5919", argbU32: 0xFFCF5919, srgbRed: 0.8104, srgbGreen: 0.3481, srgbBlue: 0.0973, p3Red: 0.7540, p3Green: 0.3760, p3Blue: 0.1777, oklchL: 0.6050, oklchC: 0.1650, oklchH: 44.00)
        public static let toneGarnetBg = GlacierColorValue(name: "tone-garnet-bg", srgbHex: "#fee5e7", argbU32: 0xFFFEE5E7, srgbRed: 0.9963, srgbGreen: 0.8967, srgbBlue: 0.9048, p3Red: 0.9796, p3Green: 0.9002, p3Blue: 0.9059, oklchL: 0.9420, oklchC: 0.0280, oklchH: 12.00)
        public static let toneGarnetBorder = GlacierColorValue(name: "tone-garnet-border", srgbHex: "#780126", argbU32: 0xFF780126, srgbRed: 0.4705, srgbGreen: 0.0043, srgbBlue: 0.1496, p3Red: 0.4295, p3Green: 0.0749, p3Blue: 0.1559, oklchL: 0.3650, oklchC: 0.1450, oklchH: 14.00)
        public static let toneGarnetFg = GlacierColorValue(name: "tone-garnet-fg", srgbHex: "#780126", argbU32: 0xFF780126, srgbRed: 0.4705, srgbGreen: 0.0043, srgbBlue: 0.1496, p3Red: 0.4295, p3Green: 0.0749, p3Blue: 0.1559, oklchL: 0.3650, oklchC: 0.1450, oklchH: 14.00)
        public static let toneGarnetSolid = GlacierColorValue(name: "tone-garnet-solid", srgbHex: "#780126", argbU32: 0xFF780126, srgbRed: 0.4705, srgbGreen: 0.0043, srgbBlue: 0.1496, p3Red: 0.4295, p3Green: 0.0749, p3Blue: 0.1559, oklchL: 0.3650, oklchC: 0.1450, oklchH: 14.00)
        public static let toneSlateBg = GlacierColorValue(name: "tone-slate-bg", srgbHex: "#f1eaef", argbU32: 0xFFF1EAEF, srgbRed: 0.9441, srgbGreen: 0.9164, srgbBlue: 0.9358, p3Red: 0.9392, p3Green: 0.9174, p3Blue: 0.9346, oklchL: 0.9430, oklchC: 0.0100, oklchH: 336.00)
        public static let toneSlateBorder = GlacierColorValue(name: "tone-slate-border", srgbHex: "#776973", argbU32: 0xFF776973, srgbRed: 0.4677, srgbGreen: 0.4108, srgbBlue: 0.4515, p3Red: 0.4582, p3Green: 0.4128, p3Blue: 0.4490, oklchL: 0.5370, oklchC: 0.0240, oklchH: 336.00)
        public static let toneSlateFg = GlacierColorValue(name: "tone-slate-fg", srgbHex: "#4c4049", argbU32: 0xFF4C4049, srgbRed: 0.2985, srgbGreen: 0.2506, srgbBlue: 0.2852, p3Red: 0.2907, p3Green: 0.2524, p3Blue: 0.2831, oklchL: 0.3870, oklchC: 0.0220, oklchH: 336.00)
        public static let toneSlateSolid = GlacierColorValue(name: "tone-slate-solid", srgbHex: "#776973", argbU32: 0xFF776973, srgbRed: 0.4677, srgbGreen: 0.4108, srgbBlue: 0.4515, p3Red: 0.4582, p3Green: 0.4128, p3Blue: 0.4490, oklchL: 0.5370, oklchC: 0.0240, oklchH: 336.00)
        public static let toneLilacBg = GlacierColorValue(name: "tone-lilac-bg", srgbHex: "#f2e8f9", argbU32: 0xFFF2E8F9, srgbRed: 0.9485, srgbGreen: 0.9103, srgbBlue: 0.9774, p3Red: 0.9419, p3Green: 0.9116, p3Blue: 0.9722, oklchL: 0.9440, oklchC: 0.0250, oklchH: 311.00)
        public static let toneLilacBorder = GlacierColorValue(name: "tone-lilac-border", srgbHex: "#8a55ab", argbU32: 0xFF8A55AB, srgbRed: 0.5413, srgbGreen: 0.3325, srgbBlue: 0.6714, p3Red: 0.5118, p3Green: 0.3421, p3Blue: 0.6520, oklchL: 0.5450, oklchC: 0.1400, oklchH: 311.00)
        public static let toneLilacFg = GlacierColorValue(name: "tone-lilac-fg", srgbHex: "#63347d", argbU32: 0xFF63347D, srgbRed: 0.3879, srgbGreen: 0.2031, srgbBlue: 0.4893, p3Red: 0.3631, p3Green: 0.2124, p3Blue: 0.4738, oklchL: 0.4180, oklchC: 0.1250, oklchH: 312.00)
        public static let toneLilacSolid = GlacierColorValue(name: "tone-lilac-solid", srgbHex: "#8a55ab", argbU32: 0xFF8A55AB, srgbRed: 0.5413, srgbGreen: 0.3325, srgbBlue: 0.6714, p3Red: 0.5118, p3Green: 0.3421, p3Blue: 0.6520, oklchL: 0.5450, oklchC: 0.1400, oklchH: 311.00)
        public static let signalCoreP3Boost = signalCore
        public static let dotGridInk = GlacierColorValue(name: "dot-grid-ink", srgbHex: "#220d22", argbU32: 0x16220D22, srgbRed: 0.1314, srgbGreen: 0.0501, srgbBlue: 0.1320, p3Red: 0.1207, p3Green: 0.0543, p3Blue: 0.1277, oklchL: 0.2000, oklchC: 0.0500, oklchH: 327.00, alpha: 0.0850)
        public static let laneTintA = GlacierColorValue(name: "lane-tint-a", srgbHex: "#581d65", argbU32: 0x0A581D65, srgbRed: 0.3449, srgbGreen: 0.1128, srgbBlue: 0.3951, p3Red: 0.3177, p3Green: 0.1281, p3Blue: 0.3817, oklchL: 0.3550, oklchC: 0.1300, oklchH: 320.00, alpha: 0.0380)
        public static let laneTintB = GlacierColorValue(name: "lane-tint-b", srgbHex: "#038d68", argbU32: 0x09038D68, srgbRed: 0.0135, srgbGreen: 0.5545, srgbBlue: 0.4066, p3Red: 0.2438, p3Green: 0.5460, p3Blue: 0.4164, oklchL: 0.5720, oklchC: 0.1180, oklchH: 166.00, alpha: 0.0360)
    }
    public enum Dark: Sendable {
        public static let canvas = GlacierColorValue(name: "canvas", srgbHex: "#130b12", argbU32: 0xFF130B12, srgbRed: 0.0762, srgbGreen: 0.0440, srgbBlue: 0.0695, p3Red: 0.0713, p3Green: 0.0453, p3Blue: 0.0680, oklchL: 0.1650, oklchC: 0.0190, oklchH: 334.00)
        public static let surface = GlacierColorValue(name: "surface", srgbHex: "#1d131b", argbU32: 0xFF1D131B, srgbRed: 0.1155, srgbGreen: 0.0761, srgbBlue: 0.1071, p3Red: 0.1094, p3Green: 0.0777, p3Blue: 0.1053, oklchL: 0.2050, oklchC: 0.0220, oklchH: 334.00)
        public static let raised = GlacierColorValue(name: "raised", srgbHex: "#261b24", argbU32: 0xFF261B24, srgbRed: 0.1497, srgbGreen: 0.1050, srgbBlue: 0.1401, p3Red: 0.1428, p3Green: 0.1068, p3Blue: 0.1381, oklchL: 0.2390, oklchC: 0.0240, oklchH: 334.00)
        public static let well = GlacierColorValue(name: "well", srgbHex: "#0c060b", argbU32: 0xFF0C060B, srgbRed: 0.0467, srgbGreen: 0.0234, srgbBlue: 0.0414, p3Red: 0.0428, p3Green: 0.0242, p3Blue: 0.0402, oklchL: 0.1340, oklchC: 0.0160, oklchH: 334.00)
        public static let ink = GlacierColorValue(name: "ink", srgbHex: "#fdf9f2", argbU32: 0xFFFDF9F2, srgbRed: 0.9906, srgbGreen: 0.9765, srgbBlue: 0.9491, p3Red: 0.9881, p3Green: 0.9770, p3Blue: 0.9519, oklchL: 0.9830, oklchC: 0.0100, oklchH: 84.00)
        public static let ink2 = GlacierColorValue(name: "ink-2", srgbHex: "#c8bcc1", argbU32: 0xFFC8BCC1, srgbRed: 0.7854, srgbGreen: 0.7357, srgbBlue: 0.7566, p3Red: 0.7769, p3Green: 0.7374, p3Blue: 0.7556, oklchL: 0.8060, oklchC: 0.0160, oklchH: 350.00)
        public static let ink3 = GlacierColorValue(name: "ink-3", srgbHex: "#9e9398", argbU32: 0xFF9E9398, srgbRed: 0.6208, srgbGreen: 0.5751, srgbBlue: 0.5978, p3Red: 0.6130, p3Green: 0.5767, p3Blue: 0.5966, oklchL: 0.6740, oklchC: 0.0160, oklchH: 346.00)
        public static let lineHair = GlacierColorValue(name: "line-hair", srgbHex: "#3c3038", argbU32: 0xFF3C3038, srgbRed: 0.2338, srgbGreen: 0.1880, srgbBlue: 0.2212, p3Red: 0.2264, p3Green: 0.1897, p3Blue: 0.2192, oklchL: 0.3250, oklchC: 0.0220, oklchH: 336.00)
        public static let lineControl = GlacierColorValue(name: "line-control", srgbHex: "#7f727a", argbU32: 0xFF7F727A, srgbRed: 0.4989, srgbGreen: 0.4455, srgbBlue: 0.4787, p3Red: 0.4899, p3Green: 0.4474, p3Blue: 0.4768, oklchL: 0.5660, oklchC: 0.0210, oklchH: 340.00)
        public static let glacier = GlacierColorValue(name: "glacier", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let glacierField = GlacierColorValue(name: "glacier-field", srgbHex: "#2b1625", argbU32: 0xFF2B1625, srgbRed: 0.1686, srgbGreen: 0.0868, srgbBlue: 0.1458, p3Red: 0.1572, p3Green: 0.0906, p3Blue: 0.1427, oklchL: 0.2360, oklchC: 0.0420, oklchH: 338.00)
        public static let onGlacier = GlacierColorValue(name: "on-glacier", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let signalCore = GlacierColorValue(name: "signal-core", srgbHex: "#27e3de", argbU32: 0xFF27E3DE, srgbRed: 0.1519, srgbGreen: 0.8886, srgbBlue: 0.8696, p3Red: 0.4266, p3Green: 0.8758, p3Blue: 0.8646, oklchL: 0.8290, oklchC: 0.1370, oklchH: 192.00)
        public static let signalInk = GlacierColorValue(name: "signal-ink", srgbHex: "#149eb8", argbU32: 0xFF149EB8, srgbRed: 0.0766, srgbGreen: 0.6213, srgbBlue: 0.7214, p3Red: 0.2863, p3Green: 0.6121, p3Blue: 0.7092, oklchL: 0.6460, oklchC: 0.1110, oklchH: 215.00)
        public static let signalWash = GlacierColorValue(name: "signal-wash", srgbHex: "#0b2c36", argbU32: 0xFF0B2C36, srgbRed: 0.0421, srgbGreen: 0.1708, srgbBlue: 0.2122, p3Red: 0.0790, p3Green: 0.1681, p3Blue: 0.2078, oklchL: 0.2730, oklchC: 0.0420, oklchH: 223.00)
        public static let lagoonInk = GlacierColorValue(name: "lagoon-ink", srgbHex: "#92d48b", argbU32: 0xFF92D48B, srgbRed: 0.5741, srgbGreen: 0.8303, srgbBlue: 0.5454, p3Red: 0.6297, p3Green: 0.8234, p3Blue: 0.5729, oklchL: 0.8070, oklchC: 0.1200, oklchH: 142.00)
        public static let lagoonMark = GlacierColorValue(name: "lagoon-mark", srgbHex: "#259375", argbU32: 0xFF259375, srgbRed: 0.1444, srgbGreen: 0.5762, srgbBlue: 0.4583, p3Red: 0.2867, p3Green: 0.5680, p3Blue: 0.4649, oklchL: 0.5950, oklchC: 0.1070, oklchH: 170.00)
        public static let lagoonWash = GlacierColorValue(name: "lagoon-wash", srgbHex: "#14291c", argbU32: 0xFF14291C, srgbRed: 0.0786, srgbGreen: 0.1623, srgbBlue: 0.1114, p3Red: 0.0984, p3Green: 0.1602, p3Blue: 0.1153, oklchL: 0.2600, oklchC: 0.0370, oklchH: 156.00)
        public static let emberInk = GlacierColorValue(name: "ember-ink", srgbHex: "#ffac7b", argbU32: 0xFFFFAC7B, srgbRed: 0.9992, srgbGreen: 0.6737, srgbBlue: 0.4817, p3Red: 0.9519, p3Green: 0.6879, p3Blue: 0.5134, oklchL: 0.8140, oklchC: 0.1170, oklchH: 51.00)
        public static let emberMark = GlacierColorValue(name: "ember-mark", srgbHex: "#faa06e", argbU32: 0xFFFAA06E, srgbRed: 0.9814, srgbGreen: 0.6269, srgbBlue: 0.4321, p3Red: 0.9311, p3Green: 0.6430, p3Blue: 0.4664, oklchL: 0.7860, oklchC: 0.1260, oklchH: 49.00)
        public static let emberWash = GlacierColorValue(name: "ember-wash", srgbHex: "#381d11", argbU32: 0xFF381D11, srgbRed: 0.2182, srgbGreen: 0.1139, srgbBlue: 0.0656, p3Red: 0.2039, p3Green: 0.1188, p3Blue: 0.0749, oklchL: 0.2640, oklchC: 0.0470, oklchH: 45.00)
        public static let saffronInk = GlacierColorValue(name: "saffron-ink", srgbHex: "#fcd066", argbU32: 0xFFFCD066, srgbRed: 0.9878, srgbGreen: 0.8168, srgbBlue: 0.4019, p3Red: 0.9604, p3Green: 0.8233, p3Blue: 0.4668, oklchL: 0.8760, oklchC: 0.1330, oklchH: 87.00)
        public static let saffronMark = GlacierColorValue(name: "saffron-mark", srgbHex: "#fcd44b", argbU32: 0xFFFCD44B, srgbRed: 0.9888, srgbGreen: 0.8295, srgbBlue: 0.2944, p3Red: 0.9630, p3Green: 0.8355, p3Blue: 0.3933, oklchL: 0.8800, oklchC: 0.1550, oklchH: 92.00)
        public static let saffronWash = GlacierColorValue(name: "saffron-wash", srgbHex: "#30250e", argbU32: 0xFF30250E, srgbRed: 0.1868, srgbGreen: 0.1438, srgbBlue: 0.0536, p3Red: 0.1800, p3Green: 0.1455, p3Blue: 0.0675, oklchL: 0.2700, oklchC: 0.0400, oklchH: 84.00)
        public static let garnetInk = GlacierColorValue(name: "garnet-ink", srgbHex: "#fb5376", argbU32: 0xFFFB5376, srgbRed: 0.9847, srgbGreen: 0.3244, srgbBlue: 0.4636, p3Red: 0.9110, p3Green: 0.3736, p3Blue: 0.4712, oklchL: 0.6800, oklchC: 0.2040, oklchH: 12.00)
        public static let garnetMark = GlacierColorValue(name: "garnet-mark", srgbHex: "#fb5376", argbU32: 0xFFFB5376, srgbRed: 0.9847, srgbGreen: 0.3244, srgbBlue: 0.4636, p3Red: 0.9110, p3Green: 0.3736, p3Blue: 0.4712, oklchL: 0.6800, oklchC: 0.2040, oklchH: 12.00)
        public static let garnetWash = GlacierColorValue(name: "garnet-wash", srgbHex: "#391118", argbU32: 0xFF391118, srgbRed: 0.2223, srgbGreen: 0.0649, srgbBlue: 0.0938, p3Red: 0.2036, p3Green: 0.0750, p3Blue: 0.0956, oklchL: 0.2440, oklchC: 0.0640, oklchH: 12.00)
        public static let lilacInk = GlacierColorValue(name: "lilac-ink", srgbHex: "#d2acea", argbU32: 0xFFD2ACEA, srgbRed: 0.8249, srgbGreen: 0.6757, srgbBlue: 0.9193, p3Red: 0.8011, p3Green: 0.6814, p3Blue: 0.9030, oklchL: 0.8000, oklchC: 0.0950, oklchH: 312.00)
        public static let lilacMark = GlacierColorValue(name: "lilac-mark", srgbHex: "#ba88dc", argbU32: 0xFFBA88DC, srgbRed: 0.7302, srgbGreen: 0.5324, srgbBlue: 0.8613, p3Red: 0.7003, p3Green: 0.5405, p3Blue: 0.8408, oklchL: 0.7060, oklchC: 0.1300, oklchH: 311.00)
        public static let lilacWash = GlacierColorValue(name: "lilac-wash", srgbHex: "#2c1e34", argbU32: 0xFF2C1E34, srgbRed: 0.1717, srgbGreen: 0.1170, srgbBlue: 0.2050, p3Red: 0.1634, p3Green: 0.1192, p3Blue: 0.1995, oklchL: 0.2620, oklchC: 0.0450, oklchH: 312.00)
        public static let slateMark = GlacierColorValue(name: "slate-mark", srgbHex: "#968791", argbU32: 0xFF968791, srgbRed: 0.5900, srgbGreen: 0.5287, srgbBlue: 0.5695, p3Red: 0.5797, p3Green: 0.5308, p3Blue: 0.5671, oklchL: 0.6400, oklchC: 0.0240, oklchH: 338.00)
        public static let cvdGainMark = GlacierColorValue(name: "cvd-gain-mark", srgbHex: "#137a89", argbU32: 0xFF137A89, srgbRed: 0.0756, srgbGreen: 0.4801, srgbBlue: 0.5373, p3Red: 0.2217, p3Green: 0.4729, p3Blue: 0.5293, oklchL: 0.5340, oklchC: 0.0880, oklchH: 210.00)
        public static let cvdLossMark = GlacierColorValue(name: "cvd-loss-mark", srgbHex: "#fba272", argbU32: 0xFFFBA272, srgbRed: 0.9862, srgbGreen: 0.6335, srgbBlue: 0.4486, p3Red: 0.9361, p3Green: 0.6494, p3Blue: 0.4810, oklchL: 0.7910, oklchC: 0.1240, oklchH: 48.00)
        public static let hairline = GlacierColorValue(name: "hairline", srgbHex: "#3c3038", argbU32: 0xFF3C3038, srgbRed: 0.2338, srgbGreen: 0.1880, srgbBlue: 0.2212, p3Red: 0.2264, p3Green: 0.1897, p3Blue: 0.2192, oklchL: 0.3250, oklchC: 0.0220, oklchH: 336.00)
        public static let brand = GlacierColorValue(name: "brand", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let field = GlacierColorValue(name: "field", srgbHex: "#2b1625", argbU32: 0xFF2B1625, srgbRed: 0.1686, srgbGreen: 0.0868, srgbBlue: 0.1458, p3Red: 0.1572, p3Green: 0.0906, p3Blue: 0.1427, oklchL: 0.2360, oklchC: 0.0420, oklchH: 338.00)
        public static let fieldInk = GlacierColorValue(name: "field-ink", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let fieldDim = GlacierColorValue(name: "field-dim", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9034, srgbGreen: 0.8437, srgbBlue: 0.8860, p3Red: 0.8932, p3Green: 0.8458, p3Blue: 0.8833, oklchL: 0.8950, oklchC: 0.0220, oklchH: 336.00)
        public static let fieldStroke = GlacierColorValue(name: "field-stroke", srgbHex: "#c0a4b8", argbU32: 0xFFC0A4B8, srgbRed: 0.7524, srgbGreen: 0.6444, srgbBlue: 0.7222, p3Red: 0.7347, p3Green: 0.6484, p3Blue: 0.7175, oklchL: 0.7500, oklchC: 0.0420, oklchH: 336.00)
        public static let artSand = GlacierColorValue(name: "art-sand", srgbHex: "#eee1cf", argbU32: 0xFFEEE1CF, srgbRed: 0.9332, srgbGreen: 0.8819, srgbBlue: 0.8113, p3Red: 0.9244, p3Green: 0.8836, p3Blue: 0.8189, oklchL: 0.9150, oklchC: 0.0280, oklchH: 76.00)
        public static let action = GlacierColorValue(name: "action", srgbHex: "#fdf9f2", argbU32: 0xFFFDF9F2, srgbRed: 0.9906, srgbGreen: 0.9765, srgbBlue: 0.9491, p3Red: 0.9881, p3Green: 0.9770, p3Blue: 0.9519, oklchL: 0.9830, oklchC: 0.0100, oklchH: 84.00)
        public static let onAction = GlacierColorValue(name: "on-action", srgbHex: "#130b12", argbU32: 0xFF130B12, srgbRed: 0.0762, srgbGreen: 0.0440, srgbBlue: 0.0695, p3Red: 0.0713, p3Green: 0.0453, p3Blue: 0.0680, oklchL: 0.1650, oklchC: 0.0190, oklchH: 334.00)
        public static let onGlacierField = GlacierColorValue(name: "on-glacier-field", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let hclKeyword = GlacierColorValue(name: "hcl-keyword", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let accentSystem = GlacierColorValue(name: "accent-system", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let focusLineWash = GlacierColorValue(name: "focus-line-wash", srgbHex: "#0b2c36", argbU32: 0xFF0B2C36, srgbRed: 0.0421, srgbGreen: 0.1708, srgbBlue: 0.2122, p3Red: 0.0790, p3Green: 0.1681, p3Blue: 0.2078, oklchL: 0.2730, oklchC: 0.0420, oklchH: 223.00)
        public static let ctaBg = GlacierColorValue(name: "cta-bg", srgbHex: "#fdf9f2", argbU32: 0xFFFDF9F2, srgbRed: 0.9906, srgbGreen: 0.9765, srgbBlue: 0.9491, p3Red: 0.9881, p3Green: 0.9770, p3Blue: 0.9519, oklchL: 0.9830, oklchC: 0.0100, oklchH: 84.00)
        public static let ctaFg = GlacierColorValue(name: "cta-fg", srgbHex: "#130b12", argbU32: 0xFF130B12, srgbRed: 0.0762, srgbGreen: 0.0440, srgbBlue: 0.0695, p3Red: 0.0713, p3Green: 0.0453, p3Blue: 0.0680, oklchL: 0.1650, oklchC: 0.0190, oklchH: 334.00)
        public static let onSignal = GlacierColorValue(name: "on-signal", srgbHex: "#0c060b", argbU32: 0xFF0C060B, srgbRed: 0.0467, srgbGreen: 0.0234, srgbBlue: 0.0414, p3Red: 0.0428, p3Green: 0.0242, p3Blue: 0.0402, oklchL: 0.1340, oklchC: 0.0160, oklchH: 334.00)
        public static let ringHair = GlacierColorValue(name: "ring-hair", srgbHex: "#3c3038", argbU32: 0xFF3C3038, srgbRed: 0.2338, srgbGreen: 0.1880, srgbBlue: 0.2212, p3Red: 0.2264, p3Green: 0.1897, p3Blue: 0.2192, oklchL: 0.3250, oklchC: 0.0220, oklchH: 336.00)
        public static let gainMark = GlacierColorValue(name: "gain-mark", srgbHex: "#259375", argbU32: 0xFF259375, srgbRed: 0.1444, srgbGreen: 0.5762, srgbBlue: 0.4583, p3Red: 0.2867, p3Green: 0.5680, p3Blue: 0.4649, oklchL: 0.5950, oklchC: 0.1070, oklchH: 170.00)
        public static let lossMark = GlacierColorValue(name: "loss-mark", srgbHex: "#faa06e", argbU32: 0xFFFAA06E, srgbRed: 0.9814, srgbGreen: 0.6269, srgbBlue: 0.4321, p3Red: 0.9311, p3Green: 0.6430, p3Blue: 0.4664, oklchL: 0.7860, oklchC: 0.1260, oklchH: 49.00)
        public static let ttlNominal = GlacierColorValue(name: "ttl-nominal", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let ttlWarning = GlacierColorValue(name: "ttl-warning", srgbHex: "#fcd44b", argbU32: 0xFFFCD44B, srgbRed: 0.9888, srgbGreen: 0.8295, srgbBlue: 0.2944, p3Red: 0.9630, p3Green: 0.8355, p3Blue: 0.3933, oklchL: 0.8800, oklchC: 0.1550, oklchH: 92.00)
        public static let paper = GlacierColorValue(name: "paper", srgbHex: "#130b12", argbU32: 0xFF130B12, srgbRed: 0.0762, srgbGreen: 0.0440, srgbBlue: 0.0695, p3Red: 0.0713, p3Green: 0.0453, p3Blue: 0.0680, oklchL: 0.1650, oklchC: 0.0190, oklchH: 334.00)
        public static let sheet = GlacierColorValue(name: "sheet", srgbHex: "#1d131b", argbU32: 0xFF1D131B, srgbRed: 0.1155, srgbGreen: 0.0761, srgbBlue: 0.1071, p3Red: 0.1094, p3Green: 0.0777, p3Blue: 0.1053, oklchL: 0.2050, oklchC: 0.0220, oklchH: 334.00)
        public static let rule = GlacierColorValue(name: "rule", srgbHex: "#3c3038", argbU32: 0xFF3C3038, srgbRed: 0.2338, srgbGreen: 0.1880, srgbBlue: 0.2212, p3Red: 0.2264, p3Green: 0.1897, p3Blue: 0.2192, oklchL: 0.3250, oklchC: 0.0220, oklchH: 336.00)
        public static let selectionBg = GlacierColorValue(name: "selection-bg", srgbHex: "#0b2c36", argbU32: 0xFF0B2C36, srgbRed: 0.0421, srgbGreen: 0.1708, srgbBlue: 0.2122, p3Red: 0.0790, p3Green: 0.1681, p3Blue: 0.2078, oklchL: 0.2730, oklchC: 0.0420, oklchH: 223.00)
        public static let fieldInk2 = GlacierColorValue(name: "field-ink-2", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9034, srgbGreen: 0.8437, srgbBlue: 0.8860, p3Red: 0.8932, p3Green: 0.8458, p3Blue: 0.8833, oklchL: 0.8950, oklchC: 0.0220, oklchH: 336.00)
        public static let fieldInk3 = GlacierColorValue(name: "field-ink-3", srgbHex: "#e6d7e2", argbU32: 0xFFE6D7E2, srgbRed: 0.9034, srgbGreen: 0.8437, srgbBlue: 0.8860, p3Red: 0.8932, p3Green: 0.8458, p3Blue: 0.8833, oklchL: 0.8950, oklchC: 0.0220, oklchH: 336.00)
        public static let fieldRule = GlacierColorValue(name: "field-rule", srgbHex: "#c0a4b8", argbU32: 0xFFC0A4B8, srgbRed: 0.7524, srgbGreen: 0.6444, srgbBlue: 0.7222, p3Red: 0.7347, p3Green: 0.6484, p3Blue: 0.7175, oklchL: 0.7500, oklchC: 0.0420, oklchH: 336.00)
        public static let fieldWash = GlacierColorValue(name: "field-wash", srgbHex: "#2b1625", argbU32: 0xFF2B1625, srgbRed: 0.1686, srgbGreen: 0.0868, srgbBlue: 0.1458, p3Red: 0.1572, p3Green: 0.0906, p3Blue: 0.1427, oklchL: 0.2360, oklchC: 0.0420, oklchH: 338.00)
        public static let fieldWarn = GlacierColorValue(name: "field-warn", srgbHex: "#ffffff", argbU32: 0xFFFFFFFF, srgbRed: 1.0000, srgbGreen: 1.0000, srgbBlue: 1.0000, p3Red: 1.0000, p3Green: 1.0000, p3Blue: 1.0000, oklchL: 1.0000, oklchC: 0.0000, oklchH: 0.00)
        public static let toneCobaltBg = GlacierColorValue(name: "tone-cobalt-bg", srgbHex: "#301c31", argbU32: 0xFF301C31, srgbRed: 0.1888, srgbGreen: 0.1082, srgbBlue: 0.1908, p3Red: 0.1773, p3Green: 0.1118, p3Blue: 0.1861, oklchL: 0.2610, oklchC: 0.0480, oklchH: 326.00)
        public static let toneCobaltBorder = GlacierColorValue(name: "tone-cobalt-border", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let toneCobaltFg = GlacierColorValue(name: "tone-cobalt-fg", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let toneCobaltSolid = GlacierColorValue(name: "tone-cobalt-solid", srgbHex: "#c79afd", argbU32: 0xFFC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00)
        public static let toneSignalBg = GlacierColorValue(name: "tone-signal-bg", srgbHex: "#0b2c36", argbU32: 0xFF0B2C36, srgbRed: 0.0421, srgbGreen: 0.1708, srgbBlue: 0.2122, p3Red: 0.0790, p3Green: 0.1681, p3Blue: 0.2078, oklchL: 0.2730, oklchC: 0.0420, oklchH: 223.00)
        public static let toneSignalBorder = GlacierColorValue(name: "tone-signal-border", srgbHex: "#149eb8", argbU32: 0xFF149EB8, srgbRed: 0.0766, srgbGreen: 0.6213, srgbBlue: 0.7214, p3Red: 0.2863, p3Green: 0.6121, p3Blue: 0.7092, oklchL: 0.6460, oklchC: 0.1110, oklchH: 215.00)
        public static let toneSignalFg = GlacierColorValue(name: "tone-signal-fg", srgbHex: "#149eb8", argbU32: 0xFF149EB8, srgbRed: 0.0766, srgbGreen: 0.6213, srgbBlue: 0.7214, p3Red: 0.2863, p3Green: 0.6121, p3Blue: 0.7092, oklchL: 0.6460, oklchC: 0.1110, oklchH: 215.00)
        public static let toneSignalSolid = GlacierColorValue(name: "tone-signal-solid", srgbHex: "#27e3de", argbU32: 0xFF27E3DE, srgbRed: 0.1519, srgbGreen: 0.8886, srgbBlue: 0.8696, p3Red: 0.4266, p3Green: 0.8758, p3Blue: 0.8646, oklchL: 0.8290, oklchC: 0.1370, oklchH: 192.00)
        public static let toneLagoonBg = GlacierColorValue(name: "tone-lagoon-bg", srgbHex: "#14291c", argbU32: 0xFF14291C, srgbRed: 0.0786, srgbGreen: 0.1623, srgbBlue: 0.1114, p3Red: 0.0984, p3Green: 0.1602, p3Blue: 0.1153, oklchL: 0.2600, oklchC: 0.0370, oklchH: 156.00)
        public static let toneLagoonBorder = GlacierColorValue(name: "tone-lagoon-border", srgbHex: "#259375", argbU32: 0xFF259375, srgbRed: 0.1444, srgbGreen: 0.5762, srgbBlue: 0.4583, p3Red: 0.2867, p3Green: 0.5680, p3Blue: 0.4649, oklchL: 0.5950, oklchC: 0.1070, oklchH: 170.00)
        public static let toneLagoonFg = GlacierColorValue(name: "tone-lagoon-fg", srgbHex: "#92d48b", argbU32: 0xFF92D48B, srgbRed: 0.5741, srgbGreen: 0.8303, srgbBlue: 0.5454, p3Red: 0.6297, p3Green: 0.8234, p3Blue: 0.5729, oklchL: 0.8070, oklchC: 0.1200, oklchH: 142.00)
        public static let toneLagoonSolid = GlacierColorValue(name: "tone-lagoon-solid", srgbHex: "#259375", argbU32: 0xFF259375, srgbRed: 0.1444, srgbGreen: 0.5762, srgbBlue: 0.4583, p3Red: 0.2867, p3Green: 0.5680, p3Blue: 0.4649, oklchL: 0.5950, oklchC: 0.1070, oklchH: 170.00)
        public static let toneSaffronBg = GlacierColorValue(name: "tone-saffron-bg", srgbHex: "#30250e", argbU32: 0xFF30250E, srgbRed: 0.1868, srgbGreen: 0.1438, srgbBlue: 0.0536, p3Red: 0.1800, p3Green: 0.1455, p3Blue: 0.0675, oklchL: 0.2700, oklchC: 0.0400, oklchH: 84.00)
        public static let toneSaffronBorder = GlacierColorValue(name: "tone-saffron-border", srgbHex: "#fcd066", argbU32: 0xFFFCD066, srgbRed: 0.9878, srgbGreen: 0.8168, srgbBlue: 0.4019, p3Red: 0.9604, p3Green: 0.8233, p3Blue: 0.4668, oklchL: 0.8760, oklchC: 0.1330, oklchH: 87.00)
        public static let toneSaffronFg = GlacierColorValue(name: "tone-saffron-fg", srgbHex: "#fcd066", argbU32: 0xFFFCD066, srgbRed: 0.9878, srgbGreen: 0.8168, srgbBlue: 0.4019, p3Red: 0.9604, p3Green: 0.8233, p3Blue: 0.4668, oklchL: 0.8760, oklchC: 0.1330, oklchH: 87.00)
        public static let toneSaffronSolid = GlacierColorValue(name: "tone-saffron-solid", srgbHex: "#fcd44b", argbU32: 0xFFFCD44B, srgbRed: 0.9888, srgbGreen: 0.8295, srgbBlue: 0.2944, p3Red: 0.9630, p3Green: 0.8355, p3Blue: 0.3933, oklchL: 0.8800, oklchC: 0.1550, oklchH: 92.00)
        public static let toneEmberBg = GlacierColorValue(name: "tone-ember-bg", srgbHex: "#381d11", argbU32: 0xFF381D11, srgbRed: 0.2182, srgbGreen: 0.1139, srgbBlue: 0.0656, p3Red: 0.2039, p3Green: 0.1188, p3Blue: 0.0749, oklchL: 0.2640, oklchC: 0.0470, oklchH: 45.00)
        public static let toneEmberBorder = GlacierColorValue(name: "tone-ember-border", srgbHex: "#faa06e", argbU32: 0xFFFAA06E, srgbRed: 0.9814, srgbGreen: 0.6269, srgbBlue: 0.4321, p3Red: 0.9311, p3Green: 0.6430, p3Blue: 0.4664, oklchL: 0.7860, oklchC: 0.1260, oklchH: 49.00)
        public static let toneEmberFg = GlacierColorValue(name: "tone-ember-fg", srgbHex: "#ffac7b", argbU32: 0xFFFFAC7B, srgbRed: 0.9992, srgbGreen: 0.6737, srgbBlue: 0.4817, p3Red: 0.9519, p3Green: 0.6879, p3Blue: 0.5134, oklchL: 0.8140, oklchC: 0.1170, oklchH: 51.00)
        public static let toneEmberSolid = GlacierColorValue(name: "tone-ember-solid", srgbHex: "#faa06e", argbU32: 0xFFFAA06E, srgbRed: 0.9814, srgbGreen: 0.6269, srgbBlue: 0.4321, p3Red: 0.9311, p3Green: 0.6430, p3Blue: 0.4664, oklchL: 0.7860, oklchC: 0.1260, oklchH: 49.00)
        public static let toneGarnetBg = GlacierColorValue(name: "tone-garnet-bg", srgbHex: "#391118", argbU32: 0xFF391118, srgbRed: 0.2223, srgbGreen: 0.0649, srgbBlue: 0.0938, p3Red: 0.2036, p3Green: 0.0750, p3Blue: 0.0956, oklchL: 0.2440, oklchC: 0.0640, oklchH: 12.00)
        public static let toneGarnetBorder = GlacierColorValue(name: "tone-garnet-border", srgbHex: "#fb5376", argbU32: 0xFFFB5376, srgbRed: 0.9847, srgbGreen: 0.3244, srgbBlue: 0.4636, p3Red: 0.9110, p3Green: 0.3736, p3Blue: 0.4712, oklchL: 0.6800, oklchC: 0.2040, oklchH: 12.00)
        public static let toneGarnetFg = GlacierColorValue(name: "tone-garnet-fg", srgbHex: "#fb5376", argbU32: 0xFFFB5376, srgbRed: 0.9847, srgbGreen: 0.3244, srgbBlue: 0.4636, p3Red: 0.9110, p3Green: 0.3736, p3Blue: 0.4712, oklchL: 0.6800, oklchC: 0.2040, oklchH: 12.00)
        public static let toneGarnetSolid = GlacierColorValue(name: "tone-garnet-solid", srgbHex: "#fb5376", argbU32: 0xFFFB5376, srgbRed: 0.9847, srgbGreen: 0.3244, srgbBlue: 0.4636, p3Red: 0.9110, p3Green: 0.3736, p3Blue: 0.4712, oklchL: 0.6800, oklchC: 0.2040, oklchH: 12.00)
        public static let toneSlateBg = GlacierColorValue(name: "tone-slate-bg", srgbHex: "#2b2329", argbU32: 0xFF2B2329, srgbRed: 0.1681, srgbGreen: 0.1382, srgbBlue: 0.1597, p3Red: 0.1632, p3Green: 0.1393, p3Blue: 0.1584, oklchL: 0.2680, oklchC: 0.0150, oklchH: 336.00)
        public static let toneSlateBorder = GlacierColorValue(name: "tone-slate-border", srgbHex: "#968791", argbU32: 0xFF968791, srgbRed: 0.5900, srgbGreen: 0.5287, srgbBlue: 0.5695, p3Red: 0.5797, p3Green: 0.5308, p3Blue: 0.5671, oklchL: 0.6400, oklchC: 0.0240, oklchH: 338.00)
        public static let toneSlateFg = GlacierColorValue(name: "tone-slate-fg", srgbHex: "#c8bcc1", argbU32: 0xFFC8BCC1, srgbRed: 0.7854, srgbGreen: 0.7357, srgbBlue: 0.7566, p3Red: 0.7769, p3Green: 0.7374, p3Blue: 0.7556, oklchL: 0.8060, oklchC: 0.0160, oklchH: 350.00)
        public static let toneSlateSolid = GlacierColorValue(name: "tone-slate-solid", srgbHex: "#968791", argbU32: 0xFF968791, srgbRed: 0.5900, srgbGreen: 0.5287, srgbBlue: 0.5695, p3Red: 0.5797, p3Green: 0.5308, p3Blue: 0.5671, oklchL: 0.6400, oklchC: 0.0240, oklchH: 338.00)
        public static let toneLilacBg = GlacierColorValue(name: "tone-lilac-bg", srgbHex: "#2c1e34", argbU32: 0xFF2C1E34, srgbRed: 0.1717, srgbGreen: 0.1170, srgbBlue: 0.2050, p3Red: 0.1634, p3Green: 0.1192, p3Blue: 0.1995, oklchL: 0.2620, oklchC: 0.0450, oklchH: 312.00)
        public static let toneLilacBorder = GlacierColorValue(name: "tone-lilac-border", srgbHex: "#ba88dc", argbU32: 0xFFBA88DC, srgbRed: 0.7302, srgbGreen: 0.5324, srgbBlue: 0.8613, p3Red: 0.7003, p3Green: 0.5405, p3Blue: 0.8408, oklchL: 0.7060, oklchC: 0.1300, oklchH: 311.00)
        public static let toneLilacFg = GlacierColorValue(name: "tone-lilac-fg", srgbHex: "#d2acea", argbU32: 0xFFD2ACEA, srgbRed: 0.8249, srgbGreen: 0.6757, srgbBlue: 0.9193, p3Red: 0.8011, p3Green: 0.6814, p3Blue: 0.9030, oklchL: 0.8000, oklchC: 0.0950, oklchH: 312.00)
        public static let toneLilacSolid = GlacierColorValue(name: "tone-lilac-solid", srgbHex: "#ba88dc", argbU32: 0xFFBA88DC, srgbRed: 0.7302, srgbGreen: 0.5324, srgbBlue: 0.8613, p3Red: 0.7003, p3Green: 0.5405, p3Blue: 0.8408, oklchL: 0.7060, oklchC: 0.1300, oklchH: 311.00)
        public static let signalCoreP3Boost = signalCore
        public static let dotGridInk = GlacierColorValue(name: "dot-grid-ink", srgbHex: "#fdf9f2", argbU32: 0x13FDF9F2, srgbRed: 0.9906, srgbGreen: 0.9765, srgbBlue: 0.9491, p3Red: 0.9881, p3Green: 0.9770, p3Blue: 0.9519, oklchL: 0.9830, oklchC: 0.0100, oklchH: 84.00, alpha: 0.0750)
        public static let laneTintA = GlacierColorValue(name: "lane-tint-a", srgbHex: "#c79afd", argbU32: 0x0EC79AFD, srgbRed: 0.7796, srgbGreen: 0.6036, srgbBlue: 0.9928, p3Red: 0.7522, p3Green: 0.6106, p3Blue: 0.9681, oklchL: 0.7650, oklchC: 0.1450, oklchH: 304.00, alpha: 0.0550)
        public static let laneTintB = GlacierColorValue(name: "lane-tint-b", srgbHex: "#259375", argbU32: 0x0C259375, srgbRed: 0.1444, srgbGreen: 0.5762, srgbBlue: 0.4583, p3Red: 0.2867, p3Green: 0.5680, p3Blue: 0.4649, oklchL: 0.5950, oklchC: 0.1070, oklchH: 170.00, alpha: 0.0480)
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
    public let hairline: Color
    public let brand: Color
    public let field: Color
    public let fieldInk: Color
    public let fieldDim: Color
    public let fieldStroke: Color
    public let artSand: Color
    public let action: Color
    public let onAction: Color
    public let onGlacierField: Color
    public let hclKeyword: Color
    public let accentSystem: Color
    public let focusLineWash: Color
    public let ctaBg: Color
    public let ctaFg: Color
    public let onSignal: Color
    public let ringHair: Color
    public let gainMark: Color
    public let lossMark: Color
    public let ttlNominal: Color
    public let ttlWarning: Color
    public let paper: Color
    public let sheet: Color
    public let rule: Color
    public let selectionBg: Color
    public let fieldInk2: Color
    public let fieldInk3: Color
    public let fieldRule: Color
    public let fieldWash: Color
    public let fieldWarn: Color
    public let toneCobaltBg: Color
    public let toneCobaltBorder: Color
    public let toneCobaltFg: Color
    public let toneCobaltSolid: Color
    public let toneSignalBg: Color
    public let toneSignalBorder: Color
    public let toneSignalFg: Color
    public let toneSignalSolid: Color
    public let toneLagoonBg: Color
    public let toneLagoonBorder: Color
    public let toneLagoonFg: Color
    public let toneLagoonSolid: Color
    public let toneSaffronBg: Color
    public let toneSaffronBorder: Color
    public let toneSaffronFg: Color
    public let toneSaffronSolid: Color
    public let toneEmberBg: Color
    public let toneEmberBorder: Color
    public let toneEmberFg: Color
    public let toneEmberSolid: Color
    public let toneGarnetBg: Color
    public let toneGarnetBorder: Color
    public let toneGarnetFg: Color
    public let toneGarnetSolid: Color
    public let toneSlateBg: Color
    public let toneSlateBorder: Color
    public let toneSlateFg: Color
    public let toneSlateSolid: Color
    public let toneLilacBg: Color
    public let toneLilacBorder: Color
    public let toneLilacFg: Color
    public let toneLilacSolid: Color
    public let signalCoreP3Boost: Color
    public let ctaForeground: Color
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
        let ink3 = isDark ? GlacierRawTokens.Dark.ink3.displayP3Color : GlacierRawTokens.Light.ink3.displayP3Color
        let lineHair = isDark ? GlacierRawTokens.Dark.lineHair.displayP3Color : GlacierRawTokens.Light.lineHair.displayP3Color
        let lineControl = isDark ? GlacierRawTokens.Dark.lineControl.displayP3Color : GlacierRawTokens.Light.lineControl.displayP3Color
        let glacier = isDark ? GlacierRawTokens.Dark.glacier.displayP3Color : GlacierRawTokens.Light.glacier.displayP3Color
        let glacierField = isDark ? GlacierRawTokens.Dark.glacierField.displayP3Color : GlacierRawTokens.Light.glacierField.displayP3Color
        let onGlacier = isDark ? GlacierRawTokens.Dark.onGlacier.displayP3Color : GlacierRawTokens.Light.onGlacier.displayP3Color
        let signalCore = isDark ? GlacierRawTokens.Dark.signalCore.displayP3Color : GlacierRawTokens.Light.signalCore.displayP3Color
        let signalInk = isDark ? GlacierRawTokens.Dark.signalInk.displayP3Color : GlacierRawTokens.Light.signalInk.displayP3Color
        let signalWash = isDark ? GlacierRawTokens.Dark.signalWash.displayP3Color : GlacierRawTokens.Light.signalWash.displayP3Color
        let lagoonInk = isDark ? GlacierRawTokens.Dark.lagoonInk.displayP3Color : GlacierRawTokens.Light.lagoonInk.displayP3Color
        let lagoonMark = isDark ? GlacierRawTokens.Dark.lagoonMark.displayP3Color : GlacierRawTokens.Light.lagoonMark.displayP3Color
        let lagoonWash = isDark ? GlacierRawTokens.Dark.lagoonWash.displayP3Color : GlacierRawTokens.Light.lagoonWash.displayP3Color
        let emberInk = isDark ? GlacierRawTokens.Dark.emberInk.displayP3Color : GlacierRawTokens.Light.emberInk.displayP3Color
        let emberMark = isDark ? GlacierRawTokens.Dark.emberMark.displayP3Color : GlacierRawTokens.Light.emberMark.displayP3Color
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
        let hairline = isDark ? GlacierRawTokens.Dark.hairline.displayP3Color : GlacierRawTokens.Light.hairline.displayP3Color
        let brand = isDark ? GlacierRawTokens.Dark.brand.displayP3Color : GlacierRawTokens.Light.brand.displayP3Color
        let field = isDark ? GlacierRawTokens.Dark.field.displayP3Color : GlacierRawTokens.Light.field.displayP3Color
        let fieldInk = isDark ? GlacierRawTokens.Dark.fieldInk.displayP3Color : GlacierRawTokens.Light.fieldInk.displayP3Color
        let fieldDim = isDark ? GlacierRawTokens.Dark.fieldDim.displayP3Color : GlacierRawTokens.Light.fieldDim.displayP3Color
        let fieldStroke = isDark ? GlacierRawTokens.Dark.fieldStroke.displayP3Color : GlacierRawTokens.Light.fieldStroke.displayP3Color
        let artSand = isDark ? GlacierRawTokens.Dark.artSand.displayP3Color : GlacierRawTokens.Light.artSand.displayP3Color
        let action = isDark ? GlacierRawTokens.Dark.action.displayP3Color : GlacierRawTokens.Light.action.displayP3Color
        let onAction = isDark ? GlacierRawTokens.Dark.onAction.displayP3Color : GlacierRawTokens.Light.onAction.displayP3Color
        let onGlacierField = isDark ? GlacierRawTokens.Dark.onGlacierField.displayP3Color : GlacierRawTokens.Light.onGlacierField.displayP3Color
        let hclKeyword = isDark ? GlacierRawTokens.Dark.hclKeyword.displayP3Color : GlacierRawTokens.Light.hclKeyword.displayP3Color
        let accentSystem = isDark ? GlacierRawTokens.Dark.accentSystem.displayP3Color : GlacierRawTokens.Light.accentSystem.displayP3Color
        let focusLineWash = isDark ? GlacierRawTokens.Dark.focusLineWash.displayP3Color : GlacierRawTokens.Light.focusLineWash.displayP3Color
        let ctaBg = isDark ? GlacierRawTokens.Dark.ctaBg.displayP3Color : GlacierRawTokens.Light.ctaBg.displayP3Color
        let ctaFg = isDark ? GlacierRawTokens.Dark.ctaFg.displayP3Color : GlacierRawTokens.Light.ctaFg.displayP3Color
        let onSignal = isDark ? GlacierRawTokens.Dark.onSignal.displayP3Color : GlacierRawTokens.Light.onSignal.displayP3Color
        let ringHair = isDark ? GlacierRawTokens.Dark.ringHair.displayP3Color : GlacierRawTokens.Light.ringHair.displayP3Color
        let gainMark = isDark ? GlacierRawTokens.Dark.gainMark.displayP3Color : GlacierRawTokens.Light.gainMark.displayP3Color
        let lossMark = isDark ? GlacierRawTokens.Dark.lossMark.displayP3Color : GlacierRawTokens.Light.lossMark.displayP3Color
        let ttlNominal = isDark ? GlacierRawTokens.Dark.ttlNominal.displayP3Color : GlacierRawTokens.Light.ttlNominal.displayP3Color
        let ttlWarning = isDark ? GlacierRawTokens.Dark.ttlWarning.displayP3Color : GlacierRawTokens.Light.ttlWarning.displayP3Color
        let paper = isDark ? GlacierRawTokens.Dark.paper.displayP3Color : GlacierRawTokens.Light.paper.displayP3Color
        let sheet = isDark ? GlacierRawTokens.Dark.sheet.displayP3Color : GlacierRawTokens.Light.sheet.displayP3Color
        let rule = isDark ? GlacierRawTokens.Dark.rule.displayP3Color : GlacierRawTokens.Light.rule.displayP3Color
        let selectionBg = isDark ? GlacierRawTokens.Dark.selectionBg.displayP3Color : GlacierRawTokens.Light.selectionBg.displayP3Color
        let fieldInk2 = isDark ? GlacierRawTokens.Dark.fieldInk2.displayP3Color : GlacierRawTokens.Light.fieldInk2.displayP3Color
        let fieldInk3 = isDark ? GlacierRawTokens.Dark.fieldInk3.displayP3Color : GlacierRawTokens.Light.fieldInk3.displayP3Color
        let fieldRule = isDark ? GlacierRawTokens.Dark.fieldRule.displayP3Color : GlacierRawTokens.Light.fieldRule.displayP3Color
        let fieldWash = isDark ? GlacierRawTokens.Dark.fieldWash.displayP3Color : GlacierRawTokens.Light.fieldWash.displayP3Color
        let fieldWarn = isDark ? GlacierRawTokens.Dark.fieldWarn.displayP3Color : GlacierRawTokens.Light.fieldWarn.displayP3Color
        let toneCobaltBg = isDark ? GlacierRawTokens.Dark.toneCobaltBg.displayP3Color : GlacierRawTokens.Light.toneCobaltBg.displayP3Color
        let toneCobaltBorder = isDark ? GlacierRawTokens.Dark.toneCobaltBorder.displayP3Color : GlacierRawTokens.Light.toneCobaltBorder.displayP3Color
        let toneCobaltFg = isDark ? GlacierRawTokens.Dark.toneCobaltFg.displayP3Color : GlacierRawTokens.Light.toneCobaltFg.displayP3Color
        let toneCobaltSolid = isDark ? GlacierRawTokens.Dark.toneCobaltSolid.displayP3Color : GlacierRawTokens.Light.toneCobaltSolid.displayP3Color
        let toneSignalBg = isDark ? GlacierRawTokens.Dark.toneSignalBg.displayP3Color : GlacierRawTokens.Light.toneSignalBg.displayP3Color
        let toneSignalBorder = isDark ? GlacierRawTokens.Dark.toneSignalBorder.displayP3Color : GlacierRawTokens.Light.toneSignalBorder.displayP3Color
        let toneSignalFg = isDark ? GlacierRawTokens.Dark.toneSignalFg.displayP3Color : GlacierRawTokens.Light.toneSignalFg.displayP3Color
        let toneSignalSolid = isDark ? GlacierRawTokens.Dark.toneSignalSolid.displayP3Color : GlacierRawTokens.Light.toneSignalSolid.displayP3Color
        let toneLagoonBg = isDark ? GlacierRawTokens.Dark.toneLagoonBg.displayP3Color : GlacierRawTokens.Light.toneLagoonBg.displayP3Color
        let toneLagoonBorder = isDark ? GlacierRawTokens.Dark.toneLagoonBorder.displayP3Color : GlacierRawTokens.Light.toneLagoonBorder.displayP3Color
        let toneLagoonFg = isDark ? GlacierRawTokens.Dark.toneLagoonFg.displayP3Color : GlacierRawTokens.Light.toneLagoonFg.displayP3Color
        let toneLagoonSolid = isDark ? GlacierRawTokens.Dark.toneLagoonSolid.displayP3Color : GlacierRawTokens.Light.toneLagoonSolid.displayP3Color
        let toneSaffronBg = isDark ? GlacierRawTokens.Dark.toneSaffronBg.displayP3Color : GlacierRawTokens.Light.toneSaffronBg.displayP3Color
        let toneSaffronBorder = isDark ? GlacierRawTokens.Dark.toneSaffronBorder.displayP3Color : GlacierRawTokens.Light.toneSaffronBorder.displayP3Color
        let toneSaffronFg = isDark ? GlacierRawTokens.Dark.toneSaffronFg.displayP3Color : GlacierRawTokens.Light.toneSaffronFg.displayP3Color
        let toneSaffronSolid = isDark ? GlacierRawTokens.Dark.toneSaffronSolid.displayP3Color : GlacierRawTokens.Light.toneSaffronSolid.displayP3Color
        let toneEmberBg = isDark ? GlacierRawTokens.Dark.toneEmberBg.displayP3Color : GlacierRawTokens.Light.toneEmberBg.displayP3Color
        let toneEmberBorder = isDark ? GlacierRawTokens.Dark.toneEmberBorder.displayP3Color : GlacierRawTokens.Light.toneEmberBorder.displayP3Color
        let toneEmberFg = isDark ? GlacierRawTokens.Dark.toneEmberFg.displayP3Color : GlacierRawTokens.Light.toneEmberFg.displayP3Color
        let toneEmberSolid = isDark ? GlacierRawTokens.Dark.toneEmberSolid.displayP3Color : GlacierRawTokens.Light.toneEmberSolid.displayP3Color
        let toneGarnetBg = isDark ? GlacierRawTokens.Dark.toneGarnetBg.displayP3Color : GlacierRawTokens.Light.toneGarnetBg.displayP3Color
        let toneGarnetBorder = isDark ? GlacierRawTokens.Dark.toneGarnetBorder.displayP3Color : GlacierRawTokens.Light.toneGarnetBorder.displayP3Color
        let toneGarnetFg = isDark ? GlacierRawTokens.Dark.toneGarnetFg.displayP3Color : GlacierRawTokens.Light.toneGarnetFg.displayP3Color
        let toneGarnetSolid = isDark ? GlacierRawTokens.Dark.toneGarnetSolid.displayP3Color : GlacierRawTokens.Light.toneGarnetSolid.displayP3Color
        let toneSlateBg = isDark ? GlacierRawTokens.Dark.toneSlateBg.displayP3Color : GlacierRawTokens.Light.toneSlateBg.displayP3Color
        let toneSlateBorder = isDark ? GlacierRawTokens.Dark.toneSlateBorder.displayP3Color : GlacierRawTokens.Light.toneSlateBorder.displayP3Color
        let toneSlateFg = isDark ? GlacierRawTokens.Dark.toneSlateFg.displayP3Color : GlacierRawTokens.Light.toneSlateFg.displayP3Color
        let toneSlateSolid = isDark ? GlacierRawTokens.Dark.toneSlateSolid.displayP3Color : GlacierRawTokens.Light.toneSlateSolid.displayP3Color
        let toneLilacBg = isDark ? GlacierRawTokens.Dark.toneLilacBg.displayP3Color : GlacierRawTokens.Light.toneLilacBg.displayP3Color
        let toneLilacBorder = isDark ? GlacierRawTokens.Dark.toneLilacBorder.displayP3Color : GlacierRawTokens.Light.toneLilacBorder.displayP3Color
        let toneLilacFg = isDark ? GlacierRawTokens.Dark.toneLilacFg.displayP3Color : GlacierRawTokens.Light.toneLilacFg.displayP3Color
        let toneLilacSolid = isDark ? GlacierRawTokens.Dark.toneLilacSolid.displayP3Color : GlacierRawTokens.Light.toneLilacSolid.displayP3Color
        let dotGridInk = isDark ? GlacierRawTokens.Dark.dotGridInk.displayP3Color : GlacierRawTokens.Light.dotGridInk.displayP3Color
        let laneTintA = isDark ? GlacierRawTokens.Dark.laneTintA.displayP3Color : GlacierRawTokens.Light.laneTintA.displayP3Color
        let laneTintB = isDark ? GlacierRawTokens.Dark.laneTintB.displayP3Color : GlacierRawTokens.Light.laneTintB.displayP3Color
        return GlacierPalette(
            canvas: canvas,
            surface: surface,
            raised: raised,
            well: well,
            ink: ink,
            ink2: ink2,
            ink3: isIncreasedContrast ? ink2 : isCvdPlus ? ink2 : ink3,
            lineHair: isIncreasedContrast ? ink2 : isCvdPlus ? lineControl : lineHair,
            lineControl: isIncreasedContrast ? ink2 : lineControl,
            glacier: glacier,
            glacierField: glacierField,
            onGlacier: onGlacier,
            signalCore: signalCore,
            signalInk: isIncreasedContrast ? ink : signalInk,
            signalWash: signalWash,
            lagoonInk: isIncreasedContrast ? ink : lagoonInk,
            lagoonMark: isCvdPlus ? cvdGainMark : lagoonMark,
            lagoonWash: lagoonWash,
            emberInk: isIncreasedContrast ? ink : emberInk,
            emberMark: isCvdPlus ? cvdLossMark : emberMark,
            emberWash: emberWash,
            saffronInk: isIncreasedContrast ? ink : saffronInk,
            saffronMark: saffronMark,
            saffronWash: saffronWash,
            garnetInk: isIncreasedContrast ? ink : garnetInk,
            garnetMark: garnetMark,
            garnetWash: garnetWash,
            lilacInk: isIncreasedContrast ? ink : lilacInk,
            lilacMark: lilacMark,
            lilacWash: lilacWash,
            slateMark: slateMark,
            cvdGainMark: cvdGainMark,
            cvdLossMark: cvdLossMark,
            hairline: isIncreasedContrast ? ink2 : isCvdPlus ? lineControl : hairline,
            brand: brand,
            field: field,
            fieldInk: fieldInk,
            fieldDim: fieldDim,
            fieldStroke: fieldStroke,
            artSand: artSand,
            action: action,
            onAction: onAction,
            onGlacierField: onGlacierField,
            hclKeyword: hclKeyword,
            accentSystem: accentSystem,
            focusLineWash: focusLineWash,
            ctaBg: ctaBg,
            ctaFg: ctaFg,
            onSignal: onSignal,
            ringHair: isIncreasedContrast ? ink2 : isCvdPlus ? lineControl : ringHair,
            gainMark: isCvdPlus ? cvdGainMark : gainMark,
            lossMark: isCvdPlus ? cvdLossMark : lossMark,
            ttlNominal: isCvdPlus ? ink : ttlNominal,
            ttlWarning: isCvdPlus ? ink : ttlWarning,
            paper: paper,
            sheet: sheet,
            rule: isIncreasedContrast ? ink2 : isCvdPlus ? lineControl : rule,
            selectionBg: selectionBg,
            fieldInk2: fieldInk2,
            fieldInk3: fieldInk3,
            fieldRule: fieldRule,
            fieldWash: fieldWash,
            fieldWarn: fieldWarn,
            toneCobaltBg: toneCobaltBg,
            toneCobaltBorder: toneCobaltBorder,
            toneCobaltFg: isIncreasedContrast ? ink : toneCobaltFg,
            toneCobaltSolid: toneCobaltSolid,
            toneSignalBg: toneSignalBg,
            toneSignalBorder: toneSignalBorder,
            toneSignalFg: isIncreasedContrast ? ink : toneSignalFg,
            toneSignalSolid: toneSignalSolid,
            toneLagoonBg: toneLagoonBg,
            toneLagoonBorder: toneLagoonBorder,
            toneLagoonFg: isIncreasedContrast ? ink : toneLagoonFg,
            toneLagoonSolid: toneLagoonSolid,
            toneSaffronBg: toneSaffronBg,
            toneSaffronBorder: toneSaffronBorder,
            toneSaffronFg: isIncreasedContrast ? ink : toneSaffronFg,
            toneSaffronSolid: toneSaffronSolid,
            toneEmberBg: toneEmberBg,
            toneEmberBorder: toneEmberBorder,
            toneEmberFg: isIncreasedContrast ? ink : toneEmberFg,
            toneEmberSolid: toneEmberSolid,
            toneGarnetBg: toneGarnetBg,
            toneGarnetBorder: toneGarnetBorder,
            toneGarnetFg: isIncreasedContrast ? ink : toneGarnetFg,
            toneGarnetSolid: toneGarnetSolid,
            toneSlateBg: toneSlateBg,
            toneSlateBorder: toneSlateBorder,
            toneSlateFg: isIncreasedContrast ? ink : toneSlateFg,
            toneSlateSolid: toneSlateSolid,
            toneLilacBg: toneLilacBg,
            toneLilacBorder: toneLilacBorder,
            toneLilacFg: isIncreasedContrast ? ink : toneLilacFg,
            toneLilacSolid: toneLilacSolid,
            signalCoreP3Boost: signalCore,
            ctaForeground: ctaFg,
            dotGridInk: dotGridInk,
            laneTintA: laneTintA,
            laneTintB: laneTintB,
            ttlFillRest: isCvdPlus ? ink : ttlNominal,
            ttlFillWarn: isCvdPlus ? ink : ttlWarning,
            ttlFillExpired: garnetMark,
            cautionBorder: toneSaffronBorder,
            watchBezelGround: Color(.sRGB, red: 0.0, green: 0.0, blue: 0.0, opacity: 1.0),
            appearance: appearance,
            statusGlyphSizePt: isCvdPlus ? 20.0 : 16.0,
            controlBorderPt: isIncreasedContrast ? 2.0 : 1.0,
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
        drawDurationMs: 340, settleDelayMs: 1400, settleFadeMs: 640,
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
    public static let action: CGFloat = 2
    public static let control: CGFloat = 6
    public static let well: CGFloat = 8
    public static let sheet: CGFloat = 10
    public static let panel: CGFloat = 12
    public static let chip: CGFloat = 6
    public static let badge: CGFloat = 6
    public static let input: CGFloat = 6
    public static let webCard: CGFloat = 12
    public static let card: CGFloat = 12
    public static let watchCard: CGFloat = 12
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
    public static let primaryCtaDesktopPx: CGFloat = 44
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
    public let italic: Bool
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
    public static let brand = GlacierTypeRoleSpec(id: "glacier.brand", voice: "sans", macosSizePt: 20, macosLineHeightPt: 28, iosSizePt: 20, iosLineHeightPt: 28, iosAx3SizePt: 30, iosAx3LineHeightPt: 32, iosAx5SizePt: 34, iosAx5LineHeightPt: 36, watchosSizePt: 18, watchosLineHeightPt: 20, weight: 550, trackingEm: -0.015, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let verdict = GlacierTypeRoleSpec(id: "glacier.verdict", voice: "sans", macosSizePt: 52, macosLineHeightPt: 56, iosSizePt: 36, iosLineHeightPt: 40, iosAx3SizePt: 52, iosAx3LineHeightPt: 56, iosAx5SizePt: 60, iosAx5LineHeightPt: 64, watchosSizePt: 22, watchosLineHeightPt: 24, weight: 500, trackingEm: -0.04, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let pageTitle = GlacierTypeRoleSpec(id: "glacier.pageTitle", voice: "sans", macosSizePt: 36, macosLineHeightPt: 40, iosSizePt: 28, iosLineHeightPt: 32, iosAx3SizePt: 44, iosAx3LineHeightPt: 48, iosAx5SizePt: 52, iosAx5LineHeightPt: 56, watchosSizePt: 20, watchosLineHeightPt: 22, weight: 500, trackingEm: -0.035, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let figure = GlacierTypeRoleSpec(id: "glacier.figure", voice: "sans", macosSizePt: 28, macosLineHeightPt: 36, iosSizePt: 28, iosLineHeightPt: 36, iosAx3SizePt: 36, iosAx3LineHeightPt: 42, iosAx5SizePt: 44, iosAx5LineHeightPt: 50, watchosSizePt: 24, watchosLineHeightPt: 28, weight: 500, trackingEm: -0.02, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let title = GlacierTypeRoleSpec(id: "glacier.title", voice: "sans", macosSizePt: 16, macosLineHeightPt: 24, iosSizePt: 16, iosLineHeightPt: 24, iosAx3SizePt: 23, iosAx3LineHeightPt: 28, iosAx5SizePt: 28, iosAx5LineHeightPt: 34, watchosSizePt: 16, watchosLineHeightPt: 19, weight: 550, trackingEm: -0.01, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let bodyLg = GlacierTypeRoleSpec(id: "glacier.bodyLg", voice: "sans", macosSizePt: 17, macosLineHeightPt: 28, iosSizePt: 17, iosLineHeightPt: 28, iosAx3SizePt: 24, iosAx3LineHeightPt: 31, iosAx5SizePt: 32, iosAx5LineHeightPt: 40, watchosSizePt: 15, watchosLineHeightPt: 19, weight: 400, trackingEm: 0, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let body = GlacierTypeRoleSpec(id: "glacier.body", voice: "sans", macosSizePt: 14, macosLineHeightPt: 20, iosSizePt: 14, iosLineHeightPt: 20, iosAx3SizePt: 21, iosAx3LineHeightPt: 27, iosAx5SizePt: 28, iosAx5LineHeightPt: 35, watchosSizePt: 14, watchosLineHeightPt: 17, weight: 400, trackingEm: 0, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let label = GlacierTypeRoleSpec(id: "glacier.label", voice: "sans", macosSizePt: 12, macosLineHeightPt: 16, iosSizePt: 12, iosLineHeightPt: 16, iosAx3SizePt: 19, iosAx3LineHeightPt: 24, iosAx5SizePt: 24, iosAx5LineHeightPt: 30, watchosSizePt: 12, watchosLineHeightPt: 15, weight: 500, trackingEm: 0, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let code = GlacierTypeRoleSpec(id: "glacier.code", voice: "mono", macosSizePt: 13, macosLineHeightPt: 20, iosSizePt: 13, iosLineHeightPt: 20, iosAx3SizePt: 17, iosAx3LineHeightPt: 24, iosAx5SizePt: 21, iosAx5LineHeightPt: 28, watchosSizePt: 11, watchosLineHeightPt: 14, weight: 400, trackingEm: 0, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let hash = GlacierTypeRoleSpec(id: "glacier.hash", voice: "mono", macosSizePt: 12, macosLineHeightPt: 20, iosSizePt: 12, iosLineHeightPt: 20, iosAx3SizePt: 16, iosAx3LineHeightPt: 21, iosAx5SizePt: 19, iosAx5LineHeightPt: 25, watchosSizePt: 11, watchosLineHeightPt: 13, weight: 400, trackingEm: 0, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let axisTick = GlacierTypeRoleSpec(id: "glacier.axisTick", voice: "mono", macosSizePt: 11, macosLineHeightPt: 14, iosSizePt: 11, iosLineHeightPt: 14, iosAx3SizePt: 13, iosAx3LineHeightPt: 16, iosAx5SizePt: 15, iosAx5LineHeightPt: 18, watchosSizePt: 10, watchosLineHeightPt: 12, weight: 400, trackingEm: 0, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let figureXl = GlacierTypeRoleSpec(id: "glacier.figureXl", voice: "sans", macosSizePt: 40, macosLineHeightPt: 44, iosSizePt: 40, iosLineHeightPt: 44, iosAx3SizePt: 36, iosAx3LineHeightPt: 42, iosAx5SizePt: 44, iosAx5LineHeightPt: 50, watchosSizePt: 24, watchosLineHeightPt: 28, weight: 500, trackingEm: -0.03, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let section = GlacierTypeRoleSpec(id: "glacier.section", voice: "sans", macosSizePt: 20, macosLineHeightPt: 28, iosSizePt: 20, iosLineHeightPt: 28, iosAx3SizePt: 23, iosAx3LineHeightPt: 28, iosAx5SizePt: 28, iosAx5LineHeightPt: 34, watchosSizePt: 16, watchosLineHeightPt: 19, weight: 550, trackingEm: -0.015, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let control = GlacierTypeRoleSpec(id: "glacier.control", voice: "sans", macosSizePt: 14, macosLineHeightPt: 20, iosSizePt: 14, iosLineHeightPt: 20, iosAx3SizePt: 21, iosAx3LineHeightPt: 27, iosAx5SizePt: 28, iosAx5LineHeightPt: 35, watchosSizePt: 14, watchosLineHeightPt: 17, weight: 500, trackingEm: -0.005, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let table = GlacierTypeRoleSpec(id: "glacier.table", voice: "sans", macosSizePt: 13, macosLineHeightPt: 20, iosSizePt: 13, iosLineHeightPt: 20, iosAx3SizePt: 21, iosAx3LineHeightPt: 27, iosAx5SizePt: 28, iosAx5LineHeightPt: 35, watchosSizePt: 14, watchosLineHeightPt: 17, weight: 450, trackingEm: 0, italic: false, tabularNums: true, escalateToNewYorkAtAx3: false)
    public static let editorial = GlacierTypeRoleSpec(id: "glacier.editorial", voice: "display", macosSizePt: 52, macosLineHeightPt: 56, iosSizePt: 52, iosLineHeightPt: 56, iosAx3SizePt: 52, iosAx3LineHeightPt: 56, iosAx5SizePt: 60, iosAx5LineHeightPt: 64, watchosSizePt: 22, watchosLineHeightPt: 24, weight: 400, trackingEm: -0.025, italic: true, tabularNums: false, escalateToNewYorkAtAx3: true)
    public static let prose = GlacierTypeRoleSpec(id: "glacier.prose", voice: "sans", macosSizePt: 17, macosLineHeightPt: 28, iosSizePt: 17, iosLineHeightPt: 28, iosAx3SizePt: 24, iosAx3LineHeightPt: 31, iosAx5SizePt: 32, iosAx5LineHeightPt: 40, watchosSizePt: 15, watchosLineHeightPt: 19, weight: 400, trackingEm: 0, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let page = GlacierTypeRoleSpec(id: "glacier.page", voice: "sans", macosSizePt: 36, macosLineHeightPt: 40, iosSizePt: 28, iosLineHeightPt: 32, iosAx3SizePt: 44, iosAx3LineHeightPt: 48, iosAx5SizePt: 52, iosAx5LineHeightPt: 56, watchosSizePt: 20, watchosLineHeightPt: 22, weight: 500, trackingEm: -0.035, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let verdictMobile = GlacierTypeRoleSpec(id: "glacier.verdictMobile", voice: "sans", macosSizePt: 36, macosLineHeightPt: 40, iosSizePt: 36, iosLineHeightPt: 40, iosAx3SizePt: 52, iosAx3LineHeightPt: 56, iosAx5SizePt: 60, iosAx5LineHeightPt: 64, watchosSizePt: 22, watchosLineHeightPt: 24, weight: 500, trackingEm: -0.035, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
    public static let pageMobile = GlacierTypeRoleSpec(id: "glacier.pageMobile", voice: "sans", macosSizePt: 28, macosLineHeightPt: 32, iosSizePt: 28, iosLineHeightPt: 32, iosAx3SizePt: 44, iosAx3LineHeightPt: 48, iosAx5SizePt: 52, iosAx5LineHeightPt: 56, watchosSizePt: 20, watchosLineHeightPt: 22, weight: 500, trackingEm: -0.025, italic: false, tabularNums: false, escalateToNewYorkAtAx3: false)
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
