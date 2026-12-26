import SwiftUI

/// Top-level Garnet Hazard Slab replacing the Verdict Band strictly when:
/// 1. A guard violation has `blocksApproval == true`, OR
/// 2. The `SimulationCertificate` is expired (`0s` TTL).
/// NEVER nested inside another card; Garnet tokens are restricted exclusively to this slab & expired TTL (SPEC-16 §5.4 #3).
public struct HazardSlabView: View {
    @Environment(\.glacierTheme) private var theme

    public let headline: String
    public let diagCode: String
    public let summary: String
    public let decodedCall: String?
    public let targetDisplay: String?
    public let counterfactualLoss: String?
    public let actionLabel: String
    public let redacted: Bool
    public let onPrimaryAction: () -> Void

    public init(
        hazard: HazardDetail,
        redacted: Bool = false,
        onOpenStepInScore: @escaping () -> Void
    ) {
        self.headline = "Do not sign."
        self.diagCode = hazard.diagCode
        self.summary = hazard.title
        self.decodedCall = hazard.decodedCall
        self.targetDisplay = hazard.targetAddressDisplay
        self.counterfactualLoss = hazard.counterfactualLossDisplay
        self.actionLabel = "Open step in Score"
        self.redacted = redacted
        self.onPrimaryAction = onOpenStepInScore
    }

    public init(
        expiredExecutionId: String,
        redacted: Bool = false,
        onResimulate: @escaping () -> Void
    ) {
        self.headline = "Expired — Do not sign."
        self.diagCode = "E8101"
        self.summary = "Simulation certificate for \(expiredExecutionId) has expired past its server-clock gate."
        self.decodedCall = nil
        self.targetDisplay = nil
        self.counterfactualLoss = "Stale calldata can settle at unbounded slippage or revert on-chain."
        self.actionLabel = "Run fresh REVM simulation"
        self.redacted = redacted
        self.onPrimaryAction = onResimulate
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Top 6pt 45-degree Garnet hazard stripe bar (SPEC-16 §5.4 #3)
            DiagonalHazardBand(background: theme.garnetWash, stripe: theme.garnetMark)
                .frame(height: 6)

            VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                HStack(alignment: .top, spacing: GlacierSpacing.sm) {
                    GlacierStatusGlyphView(.critical, size: 28, color: theme.garnetInk)
                        .padding(.top, 4)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: GlacierSpacing.xs) {
                            Text(diagCode)
                                .glacierText(.hash)
                                .foregroundStyle(theme.garnetInk)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(RoundedRectangle(cornerRadius: 4).fill(theme.surface))
                                .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(theme.garnetInk, lineWidth: 1))
                            Text("blocks_approval = true")
                                .glacierText(.hash)
                                .foregroundStyle(theme.garnetInk)
                        }
                        Text(headline)
                            .glacierText(.verdict)
                            .foregroundStyle(theme.garnetInk)
                        Text(summary)
                            .glacierText(.bodyLg)
                            .foregroundStyle(theme.ink)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                if let decodedCall {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Decoded call")
                            .glacierText(.label)
                            .foregroundStyle(theme.garnetInk)
                        Text(decodedCall)
                            .glacierText(.code)
                            .foregroundStyle(theme.ink)
                            .textSelection(.enabled)
                        if let targetDisplay {
                            Text("Target: \(targetDisplay)")
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                        }
                    }
                    .padding(GlacierSpacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.garnetInk, lineWidth: 1))
                }

                if let counterfactualLoss {
                    HStack(alignment: .firstTextBaseline, spacing: GlacierSpacing.xs) {
                        Text("If signed, you lose:")
                            .glacierText(.bodyMedium)
                            .foregroundStyle(theme.garnetInk)
                        PrivacyRedactedText(
                            counterfactualLoss,
                            redacted: redacted,
                            role: .title,
                            color: theme.ink
                        )
                    }
                }

                // Single safe recovery action (signing stays unconditionally locked!)
                Button(action: onPrimaryAction) {
                    HStack(spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(.simulated, size: 15, color: theme.garnetInk)
                        Text(actionLabel)
                            .glacierText(.bodyMedium)
                            .foregroundStyle(theme.garnetInk)
                    }
                    .padding(.horizontal, GlacierSpacing.md)
                    .frame(minHeight: 40)
                    .background(Capsule().fill(theme.surface))
                    .overlay(Capsule().strokeBorder(theme.garnetInk, lineWidth: 1.5))
                }
                .buttonStyle(.plain)
                .accessibilityHint("Navigates directly to the offending HCL source line or refreshes simulation.")
            }
            .padding(GlacierSpacing.lg)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.garnetWash)
        .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous)
                .strokeBorder(theme.garnetInk, lineWidth: 2.0)
        )
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isHeader)
        .accessibilityIdentifier("hpm.review.hazard-slab")
        .accessibilityLabel("Critical alert: \(headline) \(summary)")
    }
}
