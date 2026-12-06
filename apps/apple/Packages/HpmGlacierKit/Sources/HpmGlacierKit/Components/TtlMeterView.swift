import SwiftUI

/// SimulationCertificate TTL Meter enforcing the Saffron Clock Rule (SPEC-16 §5.4 #4 / NAT-005):
/// - Recessed `well` track (`6pt` height, `1px` `lineHair` stroke)
/// - `glacier` fill at rest (`> 20s`)
/// - `saffronMark` STRICTLY at `<= 20s`
/// - `garnetMark` + `"Expired — Do not sign"` at `0s`
/// - Promotes rest & warning fills to `ink` under `CVD+`
public struct TtlMeterView: View {
    @Environment(\.glacierTheme) private var theme

    public let remainingSeconds: Int
    public let totalSeconds: Int
    public let label: String
    public let compact: Bool

    public init(
        remainingSeconds: Int,
        totalSeconds: Int,
        label: String = "Certificate TTL",
        compact: Bool = false
    ) {
        self.remainingSeconds = remainingSeconds
        self.totalSeconds = max(1, totalSeconds)
        self.label = label
        self.compact = compact
    }

    public var band: TtlBand {
        TtlBand.from(remainingSeconds: remainingSeconds)
    }

    private var fillFraction: CGFloat {
        if remainingSeconds <= 0 { return 0 }
        return min(1.0, CGFloat(remainingSeconds) / CGFloat(totalSeconds))
    }

    private var barFillColor: Color {
        switch band {
        case .nominal: return theme.ttlRestFill
        case .warning: return theme.ttlWarnFill
        case .expired: return theme.ttlExpiredFill
        }
    }

    private var countdownColor: Color {
        switch band {
        case .nominal: return theme.ink
        case .warning: return theme.saffronInk
        case .expired: return theme.garnetInk
        }
    }

    private var statusGlyph: GlacierSymbol {
        switch band {
        case .nominal: return .succeeded
        case .warning: return .caution
        case .expired: return .critical
        }
    }

    public var body: some View {
        let formattedTime = band == .expired
            ? "Expired — Do not sign"
            : GlacierNumberFormatter.formatCountdown(seconds: remainingSeconds)

        VStack(alignment: .leading, spacing: compact ? 4 : 6) {
            HStack(spacing: 6) {
                GlacierStatusGlyphView(statusGlyph, size: compact ? 12 : 14)
                Text(label)
                    .glacierText(.label)
                    .foregroundStyle(band == .expired ? theme.garnetInk : theme.ink2)
                Spacer()
                Text(formattedTime)
                    .glacierText(compact ? .hash : .bodyMedium)
                    .glacierLiveNumeric(value: remainingSeconds, countsDown: true)
                    .foregroundStyle(countdownColor)
                    .environment(\.layoutDirection, .leftToRight)
            }

            GeometryReader { geo in
                let shape = RoundedRectangle(cornerRadius: 3, style: .continuous)
                ZStack(alignment: .leading) {
                    shape.fill(band == .expired ? theme.garnetWash : theme.well)
                    if band == .expired {
                        shape.fill(theme.ttlExpiredFill.opacity(0.28))
                    } else {
                        shape
                            .fill(barFillColor)
                            .frame(width: max(2, geo.size.width * fillFraction))
                    }
                }
                .overlay(
                    shape.strokeBorder(
                        band == .expired ? theme.garnetInk : (band == .warning ? theme.saffronInk : theme.lineHair),
                        // Mandatory 1.5pt saffronInk stroke on saffronMark in Light mode!
                        lineWidth: (band == .expired || (band == .warning && theme.colorScheme == .light)) ? 1.5 : 1.0
                    )
                )
            }
            .frame(height: 6)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("hpm.review.ttl-meter")
        .accessibilityLabel(label)
        .accessibilityValue(
            band == .expired
                ? "Expired — Do not sign"
                : "\(formattedTime) remaining\(band == .warning ? ", expiring soon" : "")"
        )
    }
}
