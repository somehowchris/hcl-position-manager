import SwiftUI

/// Explicit CVD override mode matching `HPM_TEST_CVD=off|plus` and SPEC-16 §7.1.
public enum GlacierCvdMode: String, Codable, Hashable, CaseIterable, Sendable {
    case off
    case plus
}

/// Explicit contrast override mode matching `HPM_TEST_CONTRAST=standard|more` and SPEC-16 §7.1.
public enum GlacierContrastMode: String, Codable, Hashable, CaseIterable, Sendable {
    case standard
    case more
}

/// Enable `Codable` on generated `GlacierGlowClaimant` (same module) for `ShellSlice` serialization.
extension GlacierGlowClaimant: Codable {}

/// Thin convenience adapter around the generated `GlacierPalette` in `Tokens/GlacierTokens.generated.swift`.
/// Forward shared roles directly so preference changes apply to sheets and fields.
public struct GlacierTheme: Sendable, Equatable {
    public let palette: GlacierPalette
    public let colorScheme: ColorScheme
    public let reduceTransparency: Bool

    public init(palette: GlacierPalette, reduceTransparency: Bool) {
        self.palette = palette
        self.colorScheme = (palette.appearance == .dark) ? .dark : .light
        self.reduceTransparency = reduceTransparency
    }

    /// Precomputed 16-slot lookup table covering every `(colorScheme, contrast, cvd, reduceTransparency)`
    /// combination, indexed by `(dark << 3) | (hc << 2) | (cvd << 1) | rt`.
    /// Immutable `Sendable` storage requires zero locks and eliminates 95 boxed `Color` allocations per root evaluation.
    private static let resolvedThemes: [GlacierTheme] = (0..<16).map { index in
        let isDark = (index & 0b1000) != 0
        let isHighContrast = (index & 0b0100) != 0
        let isCvdPlus = (index & 0b0010) != 0
        let reduceTransparency = (index & 0b0001) != 0
        let palette = GlacierPalette.resolve(
            appearance: isDark ? .dark : .light,
            isIncreasedContrast: isHighContrast,
            isCvdPlus: isCvdPlus,
            reduceTransparency: reduceTransparency
        )
        return GlacierTheme(palette: palette, reduceTransparency: reduceTransparency)
    }

    public static func resolve(
        colorScheme: ColorScheme,
        contrast: GlacierContrastMode = .standard,
        cvd: GlacierCvdMode = .off,
        reduceTransparency: Bool = false
    ) -> GlacierTheme {
        let index =
            ((colorScheme == .dark ? 1 : 0) << 3)
            | ((contrast == .more ? 1 : 0) << 2)
            | ((cvd == .plus ? 1 : 0) << 1)
            | (reduceTransparency ? 1 : 0)
        return resolvedThemes[index]
    }

    public var isCvdPlus: Bool { palette.isCvdPlus }
    public var isIncreasedContrast: Bool { palette.isIncreasedContrast }
    public var prefersOpaqueChrome: Bool { palette.prefersOpaqueChrome }
    public var controlBorderWidth: CGFloat { palette.controlBorderPt }
    public var statusGlyphSize: CGFloat { palette.statusGlyphSizePt }

    public var canvas: Color { palette.canvas }
    public var surface: Color { palette.surface }
    public var raised: Color { palette.raised }
    public var well: Color { palette.well }
    public var ink: Color { palette.ink }
    public var ink2: Color { palette.ink2 }
    public var ink3: Color { palette.ink3 }
    public var lineHair: Color { palette.lineHair }
    public var lineControl: Color { palette.lineControl }

    public var brand: Color { palette.brand }
    public var field: Color { palette.field }
    public var fieldInk: Color { palette.fieldInk }
    public var fieldDim: Color { palette.fieldDim }
    public var fieldStroke: Color { palette.fieldStroke }
    public var artSand: Color { palette.artSand }
    public var hairline: Color { palette.hairline }

    public var glacier: Color { palette.glacier }
    public var glacierField: Color { palette.glacierField }
    public var onGlacier: Color { palette.onGlacier }
    public var onGlacierField: Color { palette.onGlacierField }
    public var action: Color { palette.action }
    public var onAction: Color { palette.onAction }
    public var hclKeyword: Color { palette.hclKeyword }
    public var accentSystem: Color { palette.accentSystem }
    public var focusLineWash: Color { palette.focusLineWash }
    public var ctaForeground: Color { palette.onAction }

    public var signalCore: Color { palette.signalCore }
    public var signalCoreP3Boost: Color { palette.signalCoreP3Boost }
    public var signalInk: Color { palette.signalInk }
    public var signalWash: Color { palette.signalWash }

    public var lagoonInk: Color { palette.lagoonInk }
    public var lagoonMark: Color { palette.lagoonMark }
    public var lagoonWash: Color { palette.lagoonWash }

    public var emberInk: Color { palette.emberInk }
    public var emberMark: Color { palette.emberMark }
    public var emberWash: Color { palette.emberWash }

    public var saffronInk: Color { palette.saffronInk }
    public var saffronMark: Color { palette.saffronMark }
    public var saffronWash: Color { palette.saffronWash }

    // Garnet tokens — STRICTLY restricted to HazardSlab (`blocks_approval == true`) & Expired TTL!
    public var garnetInk: Color { palette.garnetInk }
    public var garnetMark: Color { palette.garnetMark }
    public var garnetWash: Color { palette.garnetWash }

    public var lilacInk: Color { palette.lilacInk }
    public var lilacMark: Color { palette.lilacMark }
    public var lilacWash: Color { palette.lilacWash }
    public var slateMark: Color { palette.slateMark }

    public var cvdGainMark: Color { palette.cvdGainMark }
    public var cvdLossMark: Color { palette.cvdLossMark }

    public var cautionBorder: Color { palette.cautionBorder }
    public var ttlRestFill: Color { palette.ttlFillRest }
    public var ttlWarnFill: Color { palette.ttlFillWarn }
    public var ttlExpiredFill: Color { palette.ttlFillExpired }
    public var laneTintA: Color { palette.laneTintA }
    public var laneTintB: Color { palette.laneTintB }
}

private struct GlacierThemeKey: EnvironmentKey {
    static let defaultValue: GlacierTheme = .resolve(colorScheme: .light)
}

private struct GlacierCvdOverrideKey: EnvironmentKey {
    static let defaultValue: GlacierCvdMode? = nil
}

private struct GlacierContrastOverrideKey: EnvironmentKey {
    static let defaultValue: GlacierContrastMode? = nil
}

private struct GlacierDisableMotionKey: EnvironmentKey {
    static let defaultValue: Bool = false
}

private struct GlacierMotionPhaseKey: EnvironmentKey {
    static let defaultValue: Double? = nil
}

public extension EnvironmentValues {
    var glacierTheme: GlacierTheme {
        get { self[GlacierThemeKey.self] }
        set { self[GlacierThemeKey.self] = newValue }
    }

    var glacierCvdOverride: GlacierCvdMode? {
        get { self[GlacierCvdOverrideKey.self] }
        set { self[GlacierCvdOverrideKey.self] = newValue }
    }

    var glacierContrastOverride: GlacierContrastMode? {
        get { self[GlacierContrastOverrideKey.self] }
        set { self[GlacierContrastOverrideKey.self] = newValue }
    }

    var glacierDisableMotion: Bool {
        get { self[GlacierDisableMotionKey.self] }
        set { self[GlacierDisableMotionKey.self] = newValue }
    }

    var glacierMotionPhase: Double? {
        get { self[GlacierMotionPhaseKey.self] }
        set { self[GlacierMotionPhaseKey.self] = newValue }
    }
}

/// Root modifier resolving system `colorScheme`, `colorSchemeContrast`, `accessibilityReduceTransparency`,
/// and `accessibilityDifferentiateWithoutColor` with explicit operator / `HPM_TEST_*` overrides.
public struct GlacierThemeProviderModifier: ViewModifier {
    @Environment(\.colorScheme) private var systemScheme
    @Environment(\.colorSchemeContrast) private var systemContrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityDifferentiateWithoutColor) private var differentiateWithoutColor

    public let schemeOverride: ColorScheme?
    public let contrastOverride: GlacierContrastMode?
    public let cvdOverride: GlacierCvdMode?
    public let disableMotion: Bool
    public let motionPhase: Double?

    public func body(content: Content) -> some View {
        let effectiveScheme = schemeOverride ?? systemScheme
        // OS Increase Contrast and Differentiate Without Color act as non-downgradable accessibility floors (`P1-24`).
        let effectiveContrast: GlacierContrastMode = (contrastOverride == .more || systemContrast == .increased) ? .more : .standard
        let effectiveCvd: GlacierCvdMode = (cvdOverride == .plus || differentiateWithoutColor) ? .plus : .off
        let resolved = GlacierTheme.resolve(
            colorScheme: effectiveScheme,
            contrast: effectiveContrast,
            cvd: effectiveCvd,
            reduceTransparency: reduceTransparency
        )
        content
            .environment(\.glacierTheme, resolved)
            .environment(\.glacierPalette, resolved.palette)
            .environment(\.glacierContrastOverride, effectiveContrast)
            .environment(\.glacierCvdOverride, effectiveCvd)
            .environment(\.glacierDisableMotion, disableMotion)
            .environment(\.glacierMotionPhase, motionPhase)
            .preferredColorScheme(schemeOverride)
    }
}

public extension View {
    func glacierThemed(
        schemeOverride: ColorScheme? = nil,
        contrastOverride: GlacierContrastMode? = nil,
        cvdOverride: GlacierCvdMode? = nil,
        disableMotion: Bool = false,
        motionPhase: Double? = nil
    ) -> some View {
        modifier(
            GlacierThemeProviderModifier(
                schemeOverride: schemeOverride,
                contrastOverride: contrastOverride,
                cvdOverride: cvdOverride,
                disableMotion: disableMotion,
                motionPhase: motionPhase
            )
        )
    }
}
