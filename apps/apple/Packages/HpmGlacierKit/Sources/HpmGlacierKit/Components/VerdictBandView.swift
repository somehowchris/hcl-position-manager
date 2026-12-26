import SwiftUI

/// Backward-compatible wrapper delegating `"The Seal"` to the upgraded `"The Latch"` ring (`TheLatchRingView`).
public struct TheSealRingView: View {
    public let sealSequence: Int
    public let tint: Color
    public let size: CGFloat

    public init(sealSequence: Int, tint: Color, size: CGFloat = 44) {
        self.sealSequence = sealSequence
        self.tint = tint
        self.size = size
    }

    public var body: some View {
        TheLatchRingView(
            sealSequence: sealSequence,
            remainingSeconds: 120,
            totalSeconds: 120,
            tint: tint,
            size: size,
            onDarkField: true
        )
    }
}

/// Top-level `ui-v3` Glacier Ledger Panoramic Verdict Band (SPEC-16 §5.4 #1 & #2 / Fable 5.2).
/// - Clean & Demo Read-Only verdicts render the **full-bleed dark `glacierField` sky** (`.environment(\.colorScheme, .dark)`
///   applied to the sky copy subtree so semantic inks pass AAA in both Light and Dark; Dark mode adds subtle `1pt` poppy
///   top & bottom rules over the lifted `#381e31` velvet-plum band!), centered Display title (`ViewThatFits` `48/50 -> 44/50`
///   with tapered `.kerning`), clean 1-line subtitle + provenance paired with `TheLatchRingView`, balanced
///   `HoldToArmButton` (`palette.action` / `palette.onAction`) + `"View certificate"`, seamless `review-contour-field`
///   monolith horizon (host `colorScheme` selects Light cream vs Dark obsidian WebP; automatically omitted under
///   `accessibilityReduceTransparency`, `colorSchemeContrast == .increased`, or `CVD+`!), protocol provenance strip
///   (`REVM 43 · Aave v3 · Pendle v4 · Across v3 · Uniswap v4 · Safe 1.4.1`), and centered seated `Unsigned export`
///   focal card with delicate architectural hairline connectors!
/// - Zero 6-hex typing input box on Clean verdict!
/// - When `review.blockingHazard != nil` or `review.verdictKind == .expired`, callers MUST replace this band
///   entirely with `HazardSlabView` (Garnet authority strictly isolated to HazardSlab!).
public struct VerdictBandView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    public let review: ReviewSlice
    public let locale: GlacierLocale
    public let redacted: Bool
    public let glowWinner: GlacierGlowClaimant?
    public let compact: Bool
    public let heroCtaAccessibilityId: String
    public let onDigestInputChanged: (String) -> Void
    public let onResimulate: () -> Void
    public let onExportUnsigned: (() -> Void)?
    public let onViewCertificate: (() -> Void)?

    private static let protocolProvenance: [(symbol: GlacierSymbol, name: String)] = [
        (.simulated, "REVM 43"),
        (.succeeded, "Aave v3"),
        (.incomplete, "Pendle v4"),
        (.bridgeAttested, "Across v3"),
        (.atomicBundle, "Uniswap v4"),
        (.finalSealed, "Safe 1.4.1"),
    ]

    public init(
        review: ReviewSlice,
        locale: GlacierLocale,
        redacted: Bool,
        glowWinner: GlacierGlowClaimant? = nil,
        compact: Bool = false,
        heroCtaAccessibilityId: String = "hpm.review.hero-export-cta",
        onDigestInputChanged: @escaping (String) -> Void,
        onResimulate: @escaping () -> Void,
        onExportUnsigned: (() -> Void)? = nil,
        onViewCertificate: (() -> Void)? = nil
    ) {
        self.review = review
        self.locale = locale
        self.redacted = redacted
        self.glowWinner = glowWinner
        self.compact = compact
        self.heroCtaAccessibilityId = heroCtaAccessibilityId
        self.onDigestInputChanged = onDigestInputChanged
        self.onResimulate = onResimulate
        self.onExportUnsigned = onExportUnsigned
        self.onViewCertificate = onViewCertificate
    }

    private var isPanoramicHero: Bool {
        review.verdictKind == .clean || review.verdictKind == .demoReadOnly
    }

    private var isCaution: Bool {
        review.verdictKind == .caution || review.verdictKind == .incompleteExit
    }

    private var shouldOmitBrandArt: Bool {
        theme.prefersOpaqueChrome || reduceTransparency || colorSchemeContrast == .increased || theme.isCvdPlus
    }

    private var isDarkScheme: Bool {
        theme.colorScheme == .dark
    }

    private var formattedRealizable: String {
        GlacierNumberFormatter.formatSignedScaled(
            review.soloValuation.realizableUnits,
            scale: review.soloValuation.scale,
            symbol: review.soloValuation.symbol,
            locale: locale
        )
    }

    private var formattedGas: String {
        if let gasRow = review.proceedsBridge.first(where: { $0.category == .gas }) {
            return GlacierNumberFormatter.formatSignedScaled(
                abs(gasRow.amountUnits),
                scale: gasRow.scale,
                symbol: gasRow.symbol,
                locale: locale
            )
        }
        return review.maxFeeCeilingDisplay
    }

    private var subtitleLine: String {
        if review.verdictKind == .demoReadOnly {
            return "Read-only demo fixture · Net \(redacted ? "••••" : formattedRealizable) realizable · \(review.soloValuation.gapBps) bps exit spread."
        }
        return "Net \(redacted ? "••••" : formattedRealizable) realizable after \(redacted ? "••••" : formattedGas) gas; \(review.soloValuation.gapBps) bps exit spread (Solo unwind · \(review.reviewOrigin.badgeLabel))."
    }

    public var body: some View {
        if isPanoramicHero {
            panoramicHeroBand
        } else {
            cautionOrReadOnlyBand
        }
    }

    // MARK: - ui-v3 Full-Bleed Panoramic Monolith Hero

    private var panoramicHeroBand: some View {
        VStack(spacing: 0) {
            // 1. Dark `glacierField` sky with `.environment(\.colorScheme, .dark)` so semantic inks hit AAA in both schemes.
            VStack(spacing: compact ? GlacierSpacing.sm : GlacierSpacing.md) {
                // Centered Display title (`ViewThatFits` 48/50 -> 44/50, tapered `.kerning`, Instrument Serif)
                ViewThatFits(in: .horizontal) {
                    Text(review.verdictHeadline)
                        .glacierText(.verdict)
                        .foregroundStyle(theme.onGlacierField)
                        .lineLimit(1)
                        .multilineTextAlignment(.center)

                    Text(review.verdictHeadline)
                        .glacierText(.verdictCompact)
                        .foregroundStyle(theme.onGlacierField)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.top, compact ? GlacierSpacing.lg : GlacierSpacing.section)

                // Clean 1-line subtitle (plain-English currency BEFORE basis points)
                Text(subtitleLine)
                    .glacierText(compact ? .body : .bodyLg)
                    .foregroundStyle(theme.onGlacierField.opacity(0.84))
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 560)

                // Provenance line + live The Latch ring (rendered ONLY when an active certificate/TTL exists, `P1-04`).
                if review.hasActiveTtl && !review.approvalDigestHex6.isEmpty {
                    let countdownColor = review.ttlBand == .warning
                        ? GlacierRawTokens.Dark.saffronInk.displayP3Color
                        : theme.onGlacierField.opacity(0.86)
                    let pinnedText = "Pinned \(review.chainLabel) \(GlacierNumberFormatter.formatBlockPin(review.pinnedBlock, locale: locale))"
                    let countdownLabel = "expires in \(GlacierNumberFormatter.formatCountdown(seconds: review.certRemainingSecs))"
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: GlacierSpacing.xs) {
                            TheLatchRingView(
                                sealSequence: review.sealSequence,
                                remainingSeconds: review.certRemainingSecs,
                                totalSeconds: review.certTotalDurationSecs,
                                tint: theme.onGlacierField,
                                size: 24,
                                onDarkField: true
                            )
                            Text("Digest \(review.approvalDigestHex6)")
                                .glacierText(.hash)
                                .foregroundStyle(theme.onGlacierField.opacity(0.76))
                                .fixedSize(horizontal: true, vertical: false)
                            Text("·")
                                .foregroundStyle(theme.onGlacierField.opacity(0.42))
                            Text(countdownLabel)
                                .glacierText(.hash)
                                .glacierLiveNumeric(value: review.certRemainingSecs, countsDown: true)
                                .foregroundStyle(countdownColor)
                                .fixedSize(horizontal: true, vertical: false)
                            Text("·")
                                .foregroundStyle(theme.onGlacierField.opacity(0.42))
                            Text(pinnedText)
                                .glacierText(.hash)
                                .foregroundStyle(theme.onGlacierField.opacity(0.76))
                                .fixedSize(horizontal: true, vertical: false)
                        }

                        VStack(spacing: 4) {
                            HStack(spacing: GlacierSpacing.xs) {
                                TheLatchRingView(
                                    sealSequence: review.sealSequence,
                                    remainingSeconds: review.certRemainingSecs,
                                    totalSeconds: review.certTotalDurationSecs,
                                    tint: theme.onGlacierField,
                                    size: 22,
                                    onDarkField: true
                                )
                                Text("Digest \(review.approvalDigestHex6)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.onGlacierField.opacity(0.76))
                                    .fixedSize(horizontal: true, vertical: false)
                                Text("·")
                                    .foregroundStyle(theme.onGlacierField.opacity(0.42))
                                Text(countdownLabel)
                                    .glacierText(.hash)
                                    .glacierLiveNumeric(value: review.certRemainingSecs, countsDown: true)
                                    .foregroundStyle(countdownColor)
                                    .fixedSize(horizontal: true, vertical: false)
                            }
                            Text(pinnedText)
                                .glacierText(.hash)
                                .foregroundStyle(theme.onGlacierField.opacity(0.76))
                                .lineLimit(1)
                                .minimumScaleFactor(0.85)
                        }
                    }
                    .padding(.top, 2)
                }

                // Balanced CTA row: Hold-to-Arm (`palette.action` / `palette.onAction`) + "View certificate"
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: GlacierSpacing.sm) {
                        primaryHeroCta
                        if review.hasActiveTtl {
                            secondaryCertificateButton
                        }
                    }
                    VStack(spacing: GlacierSpacing.xs) {
                        primaryHeroCta
                        if review.hasActiveTtl {
                            secondaryCertificateButton
                        }
                    }
                }
                .padding(.top, GlacierSpacing.xs)
                .padding(.bottom, shouldOmitBrandArt ? GlacierSpacing.lg : GlacierSpacing.md)
            }
            .padding(.horizontal, compact ? GlacierSpacing.md : GlacierSpacing.xl)
            .frame(maxWidth: .infinity)
            .background(theme.glacierField)
            .overlay(alignment: .top) {
                if isDarkScheme {
                    Rectangle().fill(theme.glacier.opacity(0.55)).frame(height: 1)
                }
            }
            .environment(\.colorScheme, .dark)

            // 2. Seamless `review-contour-field` panoramic monolith horizon (host colorScheme selects Light vs Dark WebP!).
            // Automatically omitted under Reduce Transparency, Increase Contrast, or CVD+.
            if !shouldOmitBrandArt {
                theme.glacierField
                    .frame(maxWidth: .infinity)
                    .frame(height: compact ? 150 : 250)
                    .overlay {
                        Image("review-contour-field")
                            .resizable()
                            .scaledToFill()
                            .allowsHitTesting(false)
                            .accessibilityHidden(true)
                    }
                    .overlay(alignment: .bottom) {
                        // Seamless dissolve into editorial `canvas` ground
                        LinearGradient(
                            colors: [.clear, theme.canvas.opacity(0.92), theme.canvas],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                        .frame(height: compact ? 36 : 54)
                        .allowsHitTesting(false)
                    }
                    .clipped()
                    .overlay(alignment: .bottom) {
                        if isDarkScheme {
                            Rectangle().fill(theme.glacier.opacity(0.40)).frame(height: 1)
                        }
                    }
            } else {
                // Opaque collapse crisp horizontal rule
                Rectangle()
                    .fill(isDarkScheme ? theme.glacier : theme.lineControl)
                    .frame(height: 1.5)
            }

            // 3. Calm monochrome protocol provenance strip (zero pill spam, zero emojis)
            protocolStrip
                .padding(.top, GlacierSpacing.md)
                .padding(.horizontal, compact ? GlacierSpacing.md : GlacierSpacing.xl)

            // 4. Centered seated `Unsigned export` focal card with delicate architectural hairline connectors
            seatedExportCardWithConnectors
                .padding(.top, GlacierSpacing.lg)
                .padding(.bottom, GlacierSpacing.md)
                .padding(.horizontal, compact ? GlacierSpacing.md : GlacierSpacing.xl)
        }
        .frame(maxWidth: .infinity)
        .background(theme.canvas)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.review.verdict-band")
    }

    private var primaryHeroCta: some View {
        HoldToArmButton(
            state: review.signGate,
            title: "Export unsigned payload",
            fingerprintHex6: review.walletVerification.shortFingerprintHex6(fallback: review.approvalDigestHex6),
            walletVisibleSummary: review.walletVerification.voiceOverSummary,
            glowWinner: glowWinner,
            accessibilityId: heroCtaAccessibilityId,
            onDarkField: true
        ) {
            onExportUnsigned?()
        }
    }

    private var secondaryCertificateButton: some View {
        let shape = RoundedRectangle(cornerRadius: GlacierRadius.input, style: .continuous)
        return Button {
            if let onViewCertificate {
                onViewCertificate()
            } else {
                onResimulate()
            }
        } label: {
            Text("View certificate")
                .glacierText(.bodySemibold)
                .foregroundStyle(theme.onGlacierField)
                .padding(.horizontal, 20)
                .frame(minHeight: compact ? 48 : 42)
                .background(shape.fill(theme.glacierField))
                .overlay(
                    shape.strokeBorder(
                        theme.onGlacierField.opacity(0.46),
                        lineWidth: 1.0
                    )
                )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("hpm.review.view-certificate-btn")
    }

    private var protocolStrip: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: GlacierSpacing.lg) {
                ForEach(Self.protocolProvenance, id: \.name) { entry in
                    HStack(spacing: 6) {
                        GlacierStatusGlyphView(entry.symbol, size: 12, color: theme.ink3)
                        Text(entry.name)
                            .glacierText(.labelSemibold)
                            .foregroundStyle(theme.ink2)
                            .lineLimit(1)
                    }
                }
            }
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 96), spacing: GlacierSpacing.sm)], spacing: 6) {
                ForEach(Self.protocolProvenance, id: \.name) { entry in
                    HStack(spacing: 5) {
                        GlacierStatusGlyphView(entry.symbol, size: 11, color: theme.ink3)
                        Text(entry.name)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                            .lineLimit(1)
                    }
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Verified stack: REVM 43, Aave v3, Pendle v4, Across v3, Uniswap v4, Safe 1.4.1")
    }

    private var seatedExportCardWithConnectors: some View {
        let passedCount = review.guardChecks.filter(\.passed).count
        let totalCount = review.guardChecks.count
        let pinLabel = "Pinned Base \(GlacierNumberFormatter.formatBlockPin(review.pinnedBlock, locale: locale))"
        let gasLabel = "Gas & L1 · \(redacted ? "••••" : formattedGas)"

        return ZStack {
            // Delicate architectural hairline connectors fanning out on wide screens (`review-1440.png`)
            if !compact {
                ArchitecturalConnectorLines(
                    lineColor: theme.lineControl.opacity(theme.isIncreasedContrast ? 0.85 : 0.48),
                    dotColor: isDarkScheme ? theme.glacier : theme.ink2
                )
                .frame(height: 116)
                .overlay(alignment: .leading) {
                    HStack(spacing: 5) {
                        Circle()
                            .strokeBorder(theme.ink3, lineWidth: 1.0)
                            .frame(width: 6, height: 6)
                        Text(pinLabel)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                    }
                    .padding(.bottom, 22)
                }
                .overlay(alignment: .trailing) {
                    HStack(spacing: 5) {
                        GlacierStatusGlyphView(.succeeded, size: 11, color: theme.ink2)
                        Text(gasLabel)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                    }
                    .padding(.bottom, 22)
                }
                .allowsHitTesting(false)
            }

            // Centered seated `Unsigned export` focal card (One-Card Ceiling e1SeatedFocalCard)
            VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                HStack(spacing: GlacierSpacing.sm) {
                    ZStack {
                        RoundedRectangle(
                            cornerRadius: GlacierConcentricRadius.inner(outer: GlacierRadius.card, inset: 6),
                            style: .continuous
                        )
                        .fill(theme.well)
                        GlacierStatusGlyphView(.brandAlpinePeak, size: 16, color: theme.glacier)
                    }
                    .frame(width: 34, height: 34)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("Unsigned export")
                            .glacierText(.bodySemibold)
                            .foregroundStyle(theme.ink)
                        Text("Solo unwind · \(passedCount)/\(totalCount) guards · \(review.reviewOrigin.badgeLabel)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }

                    Spacer()

                    HStack(spacing: 5) {
                        let badgeLabel: String = {
                            if review.verdictKind == .demoReadOnly { return "Demo · Locked" }
                            if review.sourceStale { return "Stale" }
                            return review.signGate.isArmed ? "Certified" : "Locked"
                        }()
                        GlacierStatusGlyphView(
                            review.signGate.isArmed ? .finalSealed : .awaitingApproval,
                            size: 13,
                            color: review.signGate.isArmed ? theme.lagoonInk : theme.ink3
                        )
                        Text(badgeLabel)
                            .glacierText(.labelSemibold)
                            .foregroundStyle(review.signGate.isArmed ? theme.lagoonInk : theme.ink3)
                    }
                }

                Divider().overlay(theme.lineHair)

                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Realizable Exit")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                        PrivacyRedactedText(formattedRealizable, redacted: redacted, role: .title, color: theme.ink)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("Plan \(review.approvalDigestHex6) · Nonce #\(review.nonce)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                        Text("Exit gap \(GlacierNumberFormatter.formatBps(review.soloValuation.gapBps, locale: locale))")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink2)
                    }
                }
            }
            .padding(GlacierSpacing.md)
            .frame(maxWidth: 380)
            .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - Caution / Incomplete / Offline Band (with mandatory Light saffronInk stroke)

    private var cautionOrReadOnlyBand: some View {
        let border = isCaution
            ? (theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder)
            : theme.lineControl
        let glyph: GlacierSymbol = {
            switch review.verdictKind {
            case .caution: return .caution
            case .incompleteExit, .offline: return .incomplete
            default: return .caution
            }
        }()

        return VStack(alignment: .leading, spacing: GlacierSpacing.md) {
            HStack(alignment: .top, spacing: GlacierSpacing.sm) {
                GlacierStatusGlyphView(glyph, size: 22)
                    .padding(.top, 6)
                VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                    ViewThatFits(in: .horizontal) {
                        Text(review.verdictHeadline)
                            .glacierText(.verdict)
                            .foregroundStyle(theme.ink)
                            .lineLimit(1)
                        Text(review.verdictHeadline)
                            .glacierText(.verdictCompact)
                            .foregroundStyle(theme.ink)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Text(review.verdictSubtitle)
                        .glacierText(.body)
                        .foregroundStyle(theme.ink2)
                }
                Spacer()
                Button("Re-simulate", action: onResimulate)
                    .glacierText(.labelSemibold)
                    .foregroundStyle(theme.ink)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineControl, lineWidth: 1))
                    .buttonStyle(.plain)
            }

            if !review.cautionReasons.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(review.cautionReasons.prefix(3).enumerated()), id: \.offset) { _, reason in
                        HStack(alignment: .top, spacing: 8) {
                            GlacierStatusGlyphView(.caution, size: 13)
                                .padding(.top, 2)
                            Text(reason)
                                .glacierText(.body)
                                .foregroundStyle(theme.ink)
                        }
                    }
                }
                .padding(GlacierSpacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.saffronWash))
                .overlay(
                    RoundedRectangle(cornerRadius: GlacierRadius.input)
                        .strokeBorder(theme.saffronInk, lineWidth: theme.colorScheme == .light ? 1.5 : 1.0)
                )
            }

            // Secondary digest confirmation shown ONLY on Caution / Incomplete Exit (NEVER on Clean verdict!).
            // NEVER prints the expected 6-hex answer inside the prompt or placeholder (`P1-05`).
            if isCaution && !review.approvalDigestHex6.isEmpty && !review.sourceStale {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Confirm 6-hex approval digest tail")
                            .glacierText(.labelSemibold)
                            .foregroundStyle(theme.ink)
                        Spacer()
                        Text("Verify from certificate")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.saffronInk)
                    }
                    HStack(spacing: GlacierSpacing.xs) {
                        TextField(
                            "6-hex digest tail",
                            text: Binding(
                                get: { review.typedDigestTail },
                                set: { onDigestInputChanged($0) }
                            )
                        )
                        .glacierText(.code)
                        .textFieldStyle(.plain)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        #endif
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                        .overlay(
                            RoundedRectangle(cornerRadius: GlacierRadius.input)
                                .strokeBorder(review.digestVerified ? theme.lagoonInk : theme.lineControl, lineWidth: 1.2)
                        )
                        .accessibilityIdentifier("hpm.review.digest-input")
                        .accessibilityLabel("Six character hexadecimal approval digest tail confirmation")

                        StatusPillView(
                            symbol: review.digestVerified ? .succeeded : .awaitingApproval,
                            label: review.digestVerified ? "Matched" : "Pending",
                            compact: false
                        )
                    }
                    Text("Internal HPM approval digest confirmation only — verify \(review.walletVerification.kindBadge) fields inside your wallet when signing.")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }
            }
        }
        .padding(GlacierSpacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous).fill(theme.surface))
        .overlay(
            RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous)
                .strokeBorder(border, lineWidth: (isCaution && theme.colorScheme == .light) || theme.isIncreasedContrast || theme.isCvdPlus ? 1.5 : 1.0)
        )
        .padding(.horizontal, compact ? GlacierSpacing.md : GlacierSpacing.lg)
        .padding(.top, GlacierSpacing.md)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.review.verdict-band")
    }
}

/// Delicate architectural hairline connector rays echoing `review-1440.png` flanking the seated `Unsigned export` card.
private struct ArchitecturalConnectorLines: View {
    let lineColor: Color
    let dotColor: Color

    var body: some View {
        Canvas { ctx, size in
            guard size.width > 520 else { return }
            let cardHalf: CGFloat = 196
            let centerX = size.width * 0.5
            let leftCardX = centerX - cardHalf
            let rightCardX = centerX + cardHalf
            let yOuter = size.height * 0.22
            let yInner = size.height * 0.62

            var leftRay = Path()
            leftRay.move(to: CGPoint(x: 0, y: yOuter))
            leftRay.addLine(to: CGPoint(x: leftCardX * 0.68, y: yInner))
            leftRay.addLine(to: CGPoint(x: leftCardX - 10, y: yInner))
            ctx.stroke(leftRay, with: .color(lineColor), lineWidth: 1.0)

            var rightRay = Path()
            rightRay.move(to: CGPoint(x: size.width, y: yOuter))
            rightRay.addLine(to: CGPoint(x: rightCardX + (size.width - rightCardX) * 0.32, y: yInner))
            rightRay.addLine(to: CGPoint(x: rightCardX + 10, y: yInner))
            ctx.stroke(rightRay, with: .color(lineColor), lineWidth: 1.0)

            let r: CGFloat = 2.6
            let leftNode = CGPoint(x: leftCardX * 0.52, y: yOuter + (yInner - yOuter) * (0.52 / 0.68))
            let rightNode = CGPoint(x: rightCardX + (size.width - rightCardX) * 0.48, y: yOuter + (yInner - yOuter) * (0.52 / 0.68))
            ctx.fill(Path(ellipseIn: CGRect(x: leftNode.x - r, y: leftNode.y - r, width: r * 2, height: r * 2)), with: .color(dotColor))
            ctx.fill(Path(ellipseIn: CGRect(x: rightNode.x - r, y: rightNode.y - r, width: r * 2, height: r * 2)), with: .color(dotColor))
        }
        .accessibilityHidden(true)
    }
}
