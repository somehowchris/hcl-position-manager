import SwiftUI

/// Renders privacy-sensitive financial text respecting both explicit `PrivacyMode` (`••••`)
/// and Apple's OS `.privacySensitive()` redaction (Lock Screen, StandBy, wrist-down Watch).
public struct PrivacyRedactedText: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.redactionReasons) private var redactionReasons

    public let text: String
    public let isRedacted: Bool
    public let role: GlacierTextRole
    public let color: Color?
    public let placeholder: String

    public init(
        _ text: String,
        redacted: Bool,
        role: GlacierTextRole = .bodyMedium,
        color: Color? = nil,
        placeholder: String = "••••"
    ) {
        self.text = text
        self.isRedacted = redacted
        self.role = role
        self.color = color
        self.placeholder = placeholder
    }

    public var body: some View {
        let shouldHide = isRedacted || redactionReasons.contains(.privacy)
        Text(shouldHide ? placeholder : text)
            .glacierText(role)
            .monospacedDigit()
            .foregroundStyle(color ?? theme.ink)
            .environment(\.layoutDirection, .leftToRight)
            .privacySensitive()
            .accessibilityLabel(shouldHide ? "Redacted amount" : text)
    }
}

/// Canonical `<Amount>` view enforcing the Glacier Ink Amount Rule (SPEC-16 §4.3):
/// - ALWAYS rendered in high-contrast `ink` (>= 14:1 AAA), NEVER colored red/green alone.
/// - Tabular lining digits (`.monospacedDigit()`), isolated LTR inside RTL locales.
/// - Exact Frame-0 value (ZERO count-up animations on Review/Approval surfaces!).
/// - Honest `—` + `unpriced` badge for `ValuationAvailability.unpriced`.
public struct FormattedAmountText: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.redactionReasons) private var redactionReasons

    public let rawUnits: Int64?
    public let scale: Int
    public let symbol: String?
    public let showPlus: Bool
    public let availability: ValuationAvailability
    public let locale: GlacierLocale
    public let redacted: Bool
    public let role: GlacierTextRole

    public init(
        rawUnits: Int64?,
        scale: Int = 2,
        symbol: String? = "USDC",
        showPlus: Bool = false,
        availability: ValuationAvailability = .priced,
        locale: GlacierLocale = .enUS,
        redacted: Bool = false,
        role: GlacierTextRole = .bodyMedium
    ) {
        self.rawUnits = rawUnits
        self.scale = scale
        self.symbol = symbol
        self.showPlus = showPlus
        self.availability = availability
        self.locale = locale
        self.redacted = redacted
        self.role = role
    }

    public var body: some View {
        switch availability {
        case .unpriced:
            HStack(spacing: GlacierSpacing.unit) {
                Text(GlacierNumberFormatter.unpricedDash)
                    .glacierText(role)
                    .foregroundStyle(theme.ink)
                Text("unpriced")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(theme.well))
                    .overlay(Capsule().strokeBorder(theme.lineHair, lineWidth: 1))
            }
        case .exitUnavailable:
            HStack(spacing: GlacierSpacing.unit) {
                GlacierStatusGlyphView(.incomplete, size: 13)
                Text("Exit unavailable")
                    .glacierText(.label)
                    .foregroundStyle(theme.ink2)
            }
        case .priced, .incomplete:
            if let rawUnits {
                let shouldSkipFormatting = redacted || redactionReasons.contains(.privacy)
                let formatted = shouldSkipFormatting
                    ? ""
                    : GlacierNumberFormatter.formatSignedScaled(
                        rawUnits,
                        scale: scale,
                        symbol: symbol,
                        showPlus: showPlus,
                        incomplete: availability == .incomplete,
                        locale: locale
                    )
                HStack(spacing: GlacierSpacing.unit) {
                    if availability == .incomplete {
                        GlacierStatusGlyphView(.incomplete, size: 13)
                    }
                    PrivacyRedactedText(formatted, redacted: redacted, role: role, color: theme.ink)
                }
            } else {
                Text(GlacierNumberFormatter.unpricedDash)
                    .glacierText(role)
                    .foregroundStyle(theme.ink)
            }
        }
    }
}
