import SwiftUI

/// Side-by-side `"What your wallet will show"` verification card (Fable 5.2 C2/C3).
/// Surfaces fields external wallets ACTUALLY display (`safeTxHash` / `to` + `nonce` + value + method)
/// and explicitly demotes HPM's internal BLAKE3 `approval_digest` to `"Plan ID"`.
public struct WalletVerificationCardView: View {
    @Environment(\.glacierTheme) private var theme

    public let verification: WalletVerificationView
    public let planIdHex6: String
    public let approvalDigestHex6: String?
    public let chainLabel: String
    public let maxFeeCeilingDisplay: String
    public let compact: Bool

    public init(
        verification: WalletVerificationView,
        planIdHex6: String,
        approvalDigestHex6: String? = nil,
        chainLabel: String,
        maxFeeCeilingDisplay: String,
        compact: Bool = false
    ) {
        self.verification = verification
        self.planIdHex6 = planIdHex6
        self.approvalDigestHex6 = approvalDigestHex6
        self.chainLabel = chainLabel
        self.maxFeeCeilingDisplay = maxFeeCeilingDisplay
        self.compact = compact
    }

    public var body: some View {
        let outerR = GlacierRadius.input
        VStack(alignment: .leading, spacing: compact ? 5 : 7) {
            HStack(spacing: GlacierSpacing.xs) {
                Text("What your wallet will show")
                    .glacierText(.labelSemibold)
                    .foregroundStyle(theme.ink)
                Spacer()
                Text(verification.kindBadge)
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.signalInk)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(
                        RoundedRectangle(cornerRadius: GlacierConcentricRadius.inner(outer: outerR, inset: 4), style: .continuous)
                            .fill(theme.signalWash)
                    )
            }

            switch verification {
            case let .safe(safeTxHash, toShort, nonce, operationLabel):
                kvRow("safeTxHash", GlacierNumberFormatter.groupHexFingerprint(safeTxHash, groupSize: 4), emphasize: true)
                kvRow("To (contract)", toShort)
                kvRow("Fixed nonce", "#\(nonce)")
                kvRow("Operation", operationLabel)
            case let .eoa(toShort, nonce, valueDisplay, methodLabel):
                kvRow("To (contract)", toShort, emphasize: true)
                kvRow("Nonce", "#\(nonce)")
                kvRow("Value", valueDisplay)
                kvRow("Method", methodLabel)
            case let .eip712(domainHash, messageHash):
                kvRow("domainHash", domainHash, emphasize: true)
                kvRow("messageHash", messageHash)
            case let .passkey(rpId, challengeShort):
                kvRow("Relying party", rpId, emphasize: true)
                kvRow("Challenge (safeTxHash)", challengeShort)
            case let .unavailable(reason):
                Text(reason)
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink2)
                    .fixedSize(horizontal: false, vertical: true)
            }

            kvRow("Chain", chainLabel)
            kvRow("Max total fee", maxFeeCeilingDisplay)

            Divider().overlay(theme.lineHair)

            // Distinct internal HPM identifiers — NEVER claim an external wallet renders BLAKE3 (`P1-06`)!
            if !planIdHex6.isEmpty {
                HStack(alignment: .firstTextBaseline) {
                    Text("Plan ID (internal)")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                    Spacer()
                    Text(planIdHex6)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink2)
                        .textSelection(.enabled)
                }
            }
            if let digest = approvalDigestHex6, !digest.isEmpty, digest != planIdHex6 {
                HStack(alignment: .firstTextBaseline) {
                    Text("Approval digest (internal, not shown in wallet)")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                    Spacer()
                    Text(digest)
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink2)
                        .textSelection(.enabled)
                }
            }

            // Honest TTL disclaimer (Fable 5.2 C3)
            Text("TTL expiry locks export in Glacier only — it does not void an unsigned request already open inside your external wallet.")
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(compact ? GlacierSpacing.xs : GlacierSpacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: outerR, style: .continuous).fill(theme.well))
        .overlay(
            RoundedRectangle(cornerRadius: outerR, style: .continuous)
                .strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth)
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.signing.wallet-verification")
    }

    private func kvRow(_ key: String, _ value: String, emphasize: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: GlacierSpacing.xs) {
            Text(key)
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
            Spacer(minLength: 8)
            Text(value)
                .font(.system(size: emphasize ? 12.5 : 11.5, weight: emphasize ? .semibold : .regular, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(theme.ink)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
    }
}

/// Multi-sig Safe `CollectingSignatures` waiting view (Fable 5.2 C4).
/// Displays `●○` geometric signer pips (zero emojis!), shelf-life bar, Copy/Share `CoSignerBrief`,
/// and same-nonce replacement action.
public struct CollectingSignaturesView: View {
    @Environment(\.glacierTheme) private var theme

    public let signedCount: Int
    public let threshold: Int
    public let totalOwners: Int
    public let shelfLifeRemainingSecs: Int
    public let shelfLifeTotalSecs: Int
    public let signers: [SignerSignatureChip]
    public let brief: CoSignerBrief
    public let canShareBrief: Bool
    public let canReplace: Bool
    public let onCopyBrief: (String) -> Void
    public let onReplaceAtSameNonce: () -> Void
    public let onSimulateCoSign: (() -> Void)?

    @State private var copied: Bool = false

    public init(
        signedCount: Int,
        threshold: Int,
        totalOwners: Int = 3,
        shelfLifeRemainingSecs: Int,
        shelfLifeTotalSecs: Int = 3_600,
        signers: [SignerSignatureChip],
        brief: CoSignerBrief,
        canShareBrief: Bool = true,
        canReplace: Bool = true,
        onCopyBrief: @escaping (String) -> Void,
        onReplaceAtSameNonce: @escaping () -> Void,
        onSimulateCoSign: (() -> Void)? = nil
    ) {
        self.signedCount = signedCount
        self.threshold = max(1, threshold)
        self.totalOwners = max(threshold, totalOwners)
        self.shelfLifeRemainingSecs = max(0, shelfLifeRemainingSecs)
        self.shelfLifeTotalSecs = max(1, shelfLifeTotalSecs)
        self.signers = signers
        self.brief = brief
        self.canShareBrief = canShareBrief
        self.canReplace = canReplace
        self.onCopyBrief = onCopyBrief
        self.onReplaceAtSameNonce = onReplaceAtSameNonce
        self.onSimulateCoSign = onSimulateCoSign
    }

    private var thresholdMet: Bool {
        signedCount >= threshold
    }

    private var shelfLifeFraction: CGFloat {
        min(1.0, max(0.0, CGFloat(shelfLifeRemainingSecs) / CGFloat(max(1, shelfLifeTotalSecs))))
    }

    private var isShelfLifeLow: Bool {
        shelfLifeRemainingSecs > 0 && shelfLifeRemainingSecs <= 600
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
            HStack(alignment: .center, spacing: GlacierSpacing.xs) {
                // Geometric signer pips (`●○` drawn strictly as Canvas circles — zero emojis!)
                HStack(spacing: 5) {
                    ForEach(0..<threshold, id: \.self) { idx in
                        let signed = idx < signedCount
                        Circle()
                            .fill(signed ? theme.lagoonMark : theme.surface)
                            .frame(width: 11, height: 11)
                            .overlay(
                                Circle()
                                    .strokeBorder(signed ? theme.lagoonInk : theme.lineControl, lineWidth: 1.5)
                            )
                    }
                }
                .accessibilityHidden(true)

                Text(thresholdMet ? "Threshold met (\(signedCount) of \(threshold))" : "Collecting signatures · \(signedCount) of \(threshold) signed")
                    .glacierText(.bodySemibold)
                    .foregroundStyle(theme.ink)

                Spacer()

                Text("Nonce #\(brief.fixedNonce)")
                    .glacierText(.hash)
                    .foregroundStyle(theme.ink3)
            }

            // Individual signer chips
            if !signers.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(signers) { chip in
                        HStack(spacing: 6) {
                            Circle()
                                .fill(chip.hasSigned ? theme.lagoonMark : .clear)
                                .frame(width: 7, height: 7)
                                .overlay(
                                    Circle()
                                        .strokeBorder(chip.hasSigned ? theme.lagoonInk : theme.ink3, lineWidth: 1.2)
                                )
                            Text(chip.label)
                                .glacierText(.label)
                                .foregroundStyle(theme.ink)
                            Text(chip.signerShort)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                            Spacer()
                            Text(chip.hasSigned ? "Signed" : "Awaiting")
                                .glacierText(.axisTick)
                                .foregroundStyle(chip.hasSigned ? theme.lagoonInk : theme.ink3)
                        }
                    }
                }
            }

            // Shelf-life bar (quote validity for co-signers)
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text("Co-signer shelf life")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                    Spacer()
                    Text(shelfLifeRemainingSecs == 0 ? "Shelf life expired" : GlacierNumberFormatter.formatCountdown(seconds: shelfLifeRemainingSecs))
                        .glacierText(.hash)
                        .foregroundStyle(shelfLifeRemainingSecs == 0 ? theme.garnetInk : (isShelfLifeLow ? theme.saffronInk : theme.ink2))
                }
                GeometryReader { geo in
                    let barShape = RoundedRectangle(cornerRadius: 2.5, style: .continuous)
                    ZStack(alignment: .leading) {
                        barShape.fill(theme.well)
                        barShape
                            .fill(
                                shelfLifeRemainingSecs == 0
                                    ? theme.garnetMark
                                    : (isShelfLifeLow ? theme.saffronMark : (thresholdMet ? theme.lagoonMark : theme.signalInk))
                            )
                            .frame(width: max(2, geo.size.width * shelfLifeFraction))
                    }
                    .overlay(
                        barShape.strokeBorder(
                            isShelfLifeLow && theme.colorScheme == .light ? theme.saffronInk : theme.lineHair,
                            lineWidth: isShelfLifeLow && theme.colorScheme == .light ? 1.5 : 1.0
                        )
                    )
                }
                .frame(height: 6)
            }

            // Actions: Copy CoSignerBrief, ShareLink (strictly gated on `canShareBrief && shelfLifeRemainingSecs > 0`, `P1-03`), Replace at same nonce
            let shareAllowed = canShareBrief && shelfLifeRemainingSecs > 0
            HStack(spacing: GlacierSpacing.xs) {
                Button {
                    guard shareAllowed else { return }
                    onCopyBrief(brief.formattedShareText)
                    copied = true
                } label: {
                    Text(copied ? "Brief copied" : "Copy co-signer brief")
                        .glacierText(.labelSemibold)
                        .foregroundStyle(shareAllowed ? theme.ink : theme.ink3)
                        .padding(.horizontal, 10)
                        .frame(minHeight: 34)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineControl, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(!shareAllowed)

                if shareAllowed {
                    ShareLink(item: brief.formattedShareText) {
                        Text("Share")
                            .glacierText(.label)
                            .foregroundStyle(theme.signalInk)
                            .padding(.horizontal, 10)
                            .frame(minHeight: 34)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.signalWash))
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                #if DEBUG || HPM_ALLOW_TEST_HARNESS
                if let onSimulateCoSign, !thresholdMet {
                    Button("+1 co-sign") {
                        onSimulateCoSign()
                    }
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.lagoonInk)
                    .buttonStyle(.plain)
                }
                #endif

                if canReplace {
                    Button("Replace nonce #\(brief.fixedNonce)") {
                        onReplaceAtSameNonce()
                    }
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.emberInk)
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(GlacierSpacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous).fill(thresholdMet ? theme.lagoonWash : theme.surface))
        .overlay(
            RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous)
                .strokeBorder(thresholdMet ? theme.lagoonInk : theme.lineControl, lineWidth: theme.controlBorderWidth)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Multi-sig queue: \(signedCount) of \(threshold) signatures collected at nonce \(brief.fixedNonce)")
    }
}

/// Clock-isolated leaf wrapper around `CollectingSignaturesView` so 1 Hz shelf-life countdowns
/// never invalidate parent Review Desk or Handoff sheet views.
public struct LiveCollectingSignaturesView: View {
    public let store: HpmCoreStore
    public let intent: SigningIntentRecord
    public let brief: CoSignerBrief
    public let canShareBrief: Bool
    public let onCopyBrief: (String) -> Void
    public let onReplaceAtSameNonce: () -> Void
    public let onSimulateCoSign: (() -> Void)?

    public init(
        store: HpmCoreStore,
        intent: SigningIntentRecord,
        brief: CoSignerBrief,
        canShareBrief: Bool = true,
        onCopyBrief: @escaping (String) -> Void,
        onReplaceAtSameNonce: @escaping () -> Void,
        onSimulateCoSign: (() -> Void)? = nil
    ) {
        self.store = store
        self.intent = intent
        self.brief = brief
        self.canShareBrief = canShareBrief
        self.onCopyBrief = onCopyBrief
        self.onReplaceAtSameNonce = onReplaceAtSameNonce
        self.onSimulateCoSign = onSimulateCoSign
    }

    public var body: some View {
        let nowMs = store.clockUnixMs
        let shelfRem = intent.shelfLifeUnixMs > nowMs
            ? Int((intent.shelfLifeUnixMs - nowMs) / 1_000)
            : 0
        CollectingSignaturesView(
            signedCount: intent.signedCount,
            threshold: intent.signatureThreshold,
            totalOwners: max(intent.signatureThreshold, intent.signers.count),
            shelfLifeRemainingSecs: shelfRem,
            signers: intent.signers,
            brief: brief,
            canShareBrief: canShareBrief,
            canReplace: intent.canReplace,
            onCopyBrief: onCopyBrief,
            onReplaceAtSameNonce: onReplaceAtSameNonce,
            onSimulateCoSign: onSimulateCoSign
        )
    }
}
