import SwiftUI

/// Single authoritative 6-state fail-closed Signing Gate CTA (NAT-002 / ADR-031 §2.2).
/// Shells NEVER compute independent signing eligibility: button enablement, visual authority,
/// and recovery hints flow strictly from `SignGateState`.
public struct SignGateButton: View {
    @Environment(\.glacierTheme) private var theme

    public let state: SignGateState
    public let glowWinner: GlacierGlowClaimant?
    public let armedLabel: String?
    public let accessibilityId: String
    public let action: () -> Void

    public init(
        state: SignGateState,
        glowWinner: GlacierGlowClaimant? = nil,
        armedLabel: String? = nil,
        accessibilityId: String = "hpm.review.export-cta",
        action: @escaping () -> Void
    ) {
        self.state = state
        self.glowWinner = glowWinner
        self.armedLabel = armedLabel
        self.accessibilityId = accessibilityId
        self.action = action
    }

    private var glyph: GlacierSymbol {
        switch state {
        case .lockedOffline: return .incomplete
        case .lockedHazard, .lockedExpired: return .critical
        case .lockedMissingDigest: return .awaitingApproval
        case .lockedDemoMode: return .simulated
        case let .armed(_, _, _, band):
            return band == .warning ? .caution : .finalSealed
        }
    }

    private var buttonTitle: String {
        if case .armed = state, let armedLabel {
            return armedLabel
        }
        return state.lockTitle
    }

    private var fillColor: Color {
        switch state {
        case .armed:
            return theme.action
        case .lockedHazard, .lockedExpired:
            return theme.garnetWash
        default:
            return theme.well
        }
    }

    private var textColor: Color {
        switch state {
        case .armed:
            return theme.onAction
        case .lockedHazard, .lockedExpired:
            return theme.garnetInk
        default:
            return theme.ink2
        }
    }

    private var strokeColor: Color {
        switch state {
        case .armed:
            return theme.colorScheme == .dark ? theme.signalCore : theme.action
        case .lockedHazard, .lockedExpired:
            return theme.garnetInk
        default:
            return theme.lineControl
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button(action: action) {
                HStack(spacing: GlacierSpacing.xs) {
                    GlacierStatusGlyphView(
                        glyph,
                        size: theme.isCvdPlus ? 18 : 15,
                        color: textColor
                    )
                    Text(buttonTitle)
                        .glacierText(.bodyMedium)
                        .foregroundStyle(textColor)
                        .lineLimit(1)
                    if let digest6 = state.digestHex6 {
                        Text("· \(digest6)")
                            .glacierText(.hash)
                            .foregroundStyle(textColor.opacity(0.85))
                    }
                }
                .frame(maxWidth: .infinity)
                .frame(minHeight: minimumHitHeight)
                .padding(.horizontal, GlacierSpacing.md)
                .background(Capsule().fill(fillColor))
                .overlay(Capsule().strokeBorder(strokeColor, lineWidth: state.isGarnetLocked ? 1.5 : theme.controlBorderWidth))
            }
            .buttonStyle(.plain)
            .disabled(!state.isArmed)
            .glacierArbitratedGlow(
                claimant: .armedSign,
                winner: state.isArmed ? glowWinner : nil,
                cornerRadius: GlacierRadius.pill
            )
            .accessibilityIdentifier(accessibilityId)
            .accessibilityLabel(buttonTitle)
            .accessibilityHint(state.recoverySentence)
            .accessibilityValue(state.isArmed ? "Armed, unsigned export only" : "Locked")

            Text(state.recoverySentence)
                .glacierText(.axisTick)
                .foregroundStyle(state.isGarnetLocked ? theme.garnetInk : theme.ink3)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var minimumHitHeight: CGFloat {
        #if os(macOS)
        return 38
        #else
        return 46
        #endif
    }
}
