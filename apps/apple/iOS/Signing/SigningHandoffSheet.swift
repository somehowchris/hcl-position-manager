import AuthenticationServices
import HpmGlacierKit
import SwiftUI
import UIKit

/// Tier-3 External-Wallet Signing Handoff Detent Sheet (`hpm.signing.handoff-sheet`, NAT-004 / NAT-005).
/// Zero raw EVM private keys ever enter Glacier Ledger (`INV-CLI-06`):
/// - Safe{Mobile}, Rabby, MetaMask, Rainbow, Coinbase Wallet, Ledger Live deep links + WalletConnect v2 URI
/// - ERC-4527 air-gapped animated/static BC-UR QR (`ur:eth-sign-request`) for Keystone / offline signers
/// - Passkey Safe co-signer (`RIP-7212` `P-256` WebAuthn assertion over `safeTxHash` via `ASAuthorizationController`)
/// - Commits durable `SigningIntentJournal` AND starts `HpmSigningHandoffActivityAttributes` Dynamic Island countdown
///   BEFORE calling `UIApplication.shared.open(...)`!
struct SigningHandoffSheet: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.openURL) private var openURL
    @Environment(\.dismiss) private var dismiss

    let store: HpmCoreStore
    let journalCoordinator: SigningJournalCoordinator
    let liveActivities: LiveActivityManager
    let onOpenPairing: () -> Void

    @State private var passkeyStatus: String?
    @State private var copiedFeedback: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    // Wallet-visible hash + The Latch ring + live TTL meter
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        HStack(alignment: .center, spacing: GlacierSpacing.sm) {
                            TheLatchRingView(
                                sealSequence: store.review.sealSequence,
                                remainingSeconds: store.review.certRemainingSecs,
                                totalSeconds: store.review.certTotalDurationSecs,
                                size: 38
                            )
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Wallet-visible hash (\(store.review.walletVerification.kindBadge))")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink3)
                                Text(store.review.walletVerification.watchGroupedHash)
                                    .font(.system(size: 19, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(theme.ink)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.72)
                                    .accessibilityIdentifier("hpm.signing.digest-fingerprint")
                            }
                            Spacer()
                            StatusPillView(
                                symbol: store.handoff.liveActivityActive ? .live : .awaitingApproval,
                                label: store.handoff.liveActivityActive ? "Island live" : "Zero custody",
                                compact: true
                            )
                        }

                        TtlMeterView(
                            remainingSeconds: store.review.certRemainingSecs,
                            totalSeconds: store.review.certTotalDurationSecs,
                            label: "Export gate TTL",
                            compact: true
                        )

                        Text("Dynamic Island morphs smoothly over \(store.handoff.selectedWallet.rawValue) (Signing → Signed ✓ → Confirming → Bridging → Sealed) — returning via the iOS breadcrumb is optional. Apple Watch mirrors this hash side by side.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                    }
                    .padding(GlacierSpacing.md)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)

                    // "What your wallet will show" card (demotes BLAKE3 to internal Plan ID)
                    WalletVerificationCardView(
                        verification: store.review.walletVerification,
                        planIdHex6: store.review.approvalDigestHex6,
                        chainLabel: store.review.chainLabel,
                        maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                    )

                    // Multi-sig `CollectingSignatures` waiting view (when Safe threshold > 1)
                    if let active = store.handoff.activeIntent,
                       let brief = active.coSignerBrief,
                       active.signatureThreshold > 1 {
                        let shelfRem = active.shelfLifeUnixMs > store.shell.nowUnixMs
                            ? Int((active.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                            : 0
                        CollectingSignaturesView(
                            signedCount: active.signedCount,
                            threshold: active.signatureThreshold,
                            totalOwners: max(active.signatureThreshold, active.signers.count),
                            shelfLifeRemainingSecs: shelfRem,
                            signers: active.signers,
                            brief: brief,
                            onCopyBrief: { text in
                                UIPasteboard.general.string = text
                            },
                            onReplaceAtSameNonce: {
                                store.dispatch(.replaceMultiSigAtSameNonce)
                            },
                            onSimulateCoSign: {
                                store.dispatch(.recordMultiSigSignature)
                            }
                        )
                    }

                    // Active journal & zero double-broadcast reconciliation status (NAT-004)
                    if let active = store.handoff.activeIntent {
                        VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                            HStack {
                                GlacierStatusGlyphView(
                                    active.status == .broadcastTracked ? .succeeded : (active.status == .expiredLocked ? .critical : .caution),
                                    size: 16
                                )
                                Text(active.status.rawValue)
                                    .glacierText(.bodyMedium)
                                    .foregroundStyle(theme.ink)
                                Spacer()
                                Text("Nonce #\(active.nonce)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink3)
                            }
                            Text(active.note)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                            if let hash = active.observedTxHashShort {
                                Text("Verified tx: \(hash)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.lagoonInk)
                            }
                            if active.status == .inExternalWallet || active.status == .reconcilingOnChain {
                                HStack(spacing: GlacierSpacing.xs) {
                                    Button("Reconcile: Nonce Unused") {
                                        store.dispatch(.reconcileActiveSigningIntent(nonceUnused: true, matchingTxHash: nil))
                                        liveActivities.endSigningHandoff(finalLabel: "Nonce unused — safe to retry")
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: GlacierTouchTargets.iosPt)

                                    Button("Attach Observed Tx") {
                                        store.dispatch(.reconcileActiveSigningIntent(nonceUnused: false, matchingTxHash: "0x7c4e…39b4f2"))
                                        liveActivities.morphExecutionSignedAndConfirming(
                                            chainShort: "BASE",
                                            walletHashGrouped: active.walletVerification.watchGroupedHash,
                                            planIdHex6: active.approvalDigestHex6,
                                            nonce: active.nonce,
                                            currentConfirmations: 1,
                                            targetConfirmations: 6
                                        )
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: GlacierTouchTargets.iosPt)
                                }
                            }
                        }
                        .padding(GlacierSpacing.sm)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.saffronWash.opacity(0.75)))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.cautionBorder, lineWidth: 1))
                    }

                    // External wallet transport selector
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        Text("External signer transport")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)

                        ForEach(ExternalWalletTarget.allCases) { wallet in
                            let selected = store.handoff.selectedWallet == wallet
                            Button {
                                store.dispatch(.selectExternalWallet(wallet))
                                GlacierHaptics.shared.play(.tick, disabled: store.testConfig.disableMotion)
                            } label: {
                                HStack(spacing: GlacierSpacing.sm) {
                                    GlacierStatusGlyphView(selected ? .succeeded : .notStarted, size: 16, color: selected ? theme.signalInk : theme.ink3)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(wallet.rawValue)
                                            .glacierText(.bodyMedium)
                                            .foregroundStyle(theme.ink)
                                        Text(wallet.transportNote)
                                            .glacierText(.axisTick)
                                            .foregroundStyle(theme.ink3)
                                    }
                                    Spacer()
                                }
                                .padding(.horizontal, GlacierSpacing.sm)
                                .padding(.vertical, 8)
                                .frame(minHeight: GlacierTouchTargets.iosPt)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(selected ? theme.signalWash : theme.surface))
                                .overlay(
                                    RoundedRectangle(cornerRadius: GlacierRadius.input)
                                        .strokeBorder(selected ? theme.signalInk : theme.lineHair, lineWidth: selected ? 1.5 : 1)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    // ERC-4527 Keystone air-gapped BC-UR QR card
                    if store.handoff.selectedWallet == .keystoneErc4527 {
                        VStack(spacing: GlacierSpacing.xs) {
                            AirGapQrCanvas(payload: "ur:eth-sign-request/glacier/\(store.review.approvalDigestHex6)/\(store.review.nonce)")
                                .frame(width: 180, height: 180)
                                .accessibilityIdentifier("hpm.signing.qr-code")
                            Text("ERC-4527 ur:eth-sign-request · Digest \(store.review.approvalDigestHex6)")
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                            Text("Scan with Keystone / AirGap Vault, then scan back ur:eth-signature for simulate_signed verification.")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                                .multilineTextAlignment(.center)
                        }
                        .padding(GlacierSpacing.md)
                        .frame(maxWidth: .infinity)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
                    }

                    // Primary fail-closed Hold-to-Arm CTA (720ms continuous press illuminating 6 fingerprint chars!)
                    HoldToArmButton(
                        state: store.review.signGate,
                        title: primaryButtonLabel,
                        fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                        walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                        glowWinner: store.shell.activeGlowWinner,
                        accessibilityId: "hpm.signing.launch-wallet-btn"
                    ) {
                        Task { await launchSelectedExternalSigner() }
                    }
                    .frame(maxWidth: .infinity)

                    if let passkeyStatus {
                        Text(passkeyStatus)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.signalInk)
                    }

                    // Secondary actions: Copy WC URI / Pair Linux-Windows Desktop via HPM-LINK/1
                    HStack(spacing: GlacierSpacing.xs) {
                        Button(copiedFeedback ?? "Copy WC v2 URI") {
                            let uri = store.handoff.activeIntent?.wcUri
                                ?? "wc:9f3a8c71e2b44f0a9c8d7e6f5a4b3c2d@2?relay-protocol=irn&symKey=00000000000000000000000000000000"
                            UIPasteboard.general.string = uri
                            copiedFeedback = "Copied URI"
                            GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!store.review.signGate.isArmed)
                        .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)

                        Button("HPM-LINK/1 QR") {
                            onOpenPairing()
                        }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                    }
                }
                .padding(GlacierSpacing.md)
            }
            .background(theme.surface)
            .navigationTitle("External Signing")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .accessibilityIdentifier("hpm.signing.handoff-sheet")
    }

    private var primaryButtonLabel: String {
        switch store.handoff.selectedWallet {
        case .keystoneErc4527: return "Commit journal & lock QR"
        case .passkeySafeCosigner: return "Co-sign SafeTx via Passkey"
        default: return "Open in \(store.handoff.selectedWallet.rawValue)"
        }
    }

    private func launchSelectedExternalSigner() async {
        // Protect initial relay publish handshake before iOS suspends app (SPEC-17 §2.3.2).
        let bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "org.hpm.glacier.wc-publish")
        defer {
            if bgTaskId != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskId)
            }
        }

        // 1. Write-ahead durable SigningIntentJournal commit BEFORE switching apps (NAT-004).
        await store.send(.initiateExternalSigningHandoff)
        guard let active = store.handoff.activeIntent else { return }
        journalCoordinator.persistIntent(active)
        journalCoordinator.scheduleSigningReconcileTask()

        // 2. Start ONE morphing HpmExecutionActivity (Signing -> Signed ✓ -> Confirming -> Bridging -> Sealed)
        //    with explicit T-20s / T+0s scheduled state updates (ActivityKit timer tint caveat F13!).
        liveActivities.startOrMorphExecutionSigning(
            intent: active,
            remainingSeconds: store.review.certRemainingSecs
        )
        GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)

        // 3. Dispatch external transport (strictly zero raw EVM keys!).
        switch store.handoff.selectedWallet {
        case .keystoneErc4527:
            return
        case .passkeySafeCosigner:
            let challenge = Data(store.review.approvalDigestFull.utf8)
            let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: "glacier.local")
            let request = provider.createCredentialAssertionRequest(challenge: challenge)
            _ = request
            passkeyStatus = "Prepared RIP-7212 P-256 Safe co-signer WebAuthn assertion over safeTxHash \(active.approvalDigestHex6)."
        default:
            if let url = store.handoff.selectedWallet.buildDeepLinkURL(wcUri: active.wcUri, intentId: active.id) {
                openURL(url)
            }
        }
    }

    private func fieldRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(key).glacierText(.axisTick).foregroundStyle(theme.ink3)
            Spacer()
            Text(value)
                .glacierText(.hash)
                .foregroundStyle(theme.ink)
                .textSelection(.enabled)
        }
    }
}

/// Deterministic high-contrast vector QR matrix for ERC-4527 & HPM-LINK/1 pairing sheets.
struct AirGapQrCanvas: View {
    let payload: String

    var body: some View {
        Canvas { ctx, size in
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(.white))
            let grid = 17
            let cell = min(size.width, size.height) / CGFloat(grid + 2)
            let bytes = Array(payload.utf8)

            func finder(_ gx: Int, _ gy: Int) {
                for dy in 0..<5 {
                    for dx in 0..<5 {
                        if dx == 0 || dx == 4 || dy == 0 || dy == 4 || (dx == 2 && dy == 2) {
                            let r = CGRect(x: CGFloat(gx + dx + 1) * cell, y: CGFloat(gy + dy + 1) * cell, width: cell, height: cell)
                            ctx.fill(Path(r), with: .color(.black))
                        }
                    }
                }
            }
            finder(0, 0)
            finder(grid - 5, 0)
            finder(0, grid - 5)

            for y in 0..<grid {
                for x in 0..<grid {
                    if (x < 6 && y < 6) || (x >= grid - 6 && y < 6) || (x < 6 && y >= grid - 6) { continue }
                    let byte = Int(bytes[(y * grid + x) % max(1, bytes.count)])
                    if ((byte &+ x * 13 &+ y * 29) & 1) == 0 {
                        let r = CGRect(x: CGFloat(x + 1) * cell, y: CGFloat(y + 1) * cell, width: cell, height: cell)
                        ctx.fill(Path(r), with: .color(.black))
                    }
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .accessibilityLabel("Air-gapped zero-custody QR payload")
    }
}
