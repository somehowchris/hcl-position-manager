import AuthenticationServices
import HpmGlacierKit
import SwiftUI
import UIKit

/// External-Wallet Signing Handoff Detent Sheet (`hpm.signing.handoff-sheet`, `NAT-004` / `NAT-005` / `P0-05`–`P0-09`).
/// Zero raw EVM private keys ever enter Glacier Ledger (`INV-CLI-06`):
/// - Two-phase durable journal commit (`PersistSigningIntent` -> `SigningIntentPersisted`) BEFORE any wallet
///   launch or QR display (`P0-06`, `P0-08`).
/// - Real ISO QR rendered via `GlacierQrCodeView` (`CIQRCodeGenerator`), revealed ONLY when authorized + committed (`P0-09`).
/// - Single honest `"Check transaction status"` action (`RequestSigningReconciliation`) — zero fabricated reconcile buttons (`P0-07`)!
/// - Authentic RIP-7212 WebAuthn Passkey challenge derived strictly from `VerifiedUnsignedExecution.safeTxHashBytes()` (`P0-05`).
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
    @State private var activePasskeyCoordinator: PasskeyAssertionCoordinator?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    // Wallet-visible hash + The Latch ring + live TTL meter
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        HStack(alignment: .center, spacing: GlacierSpacing.sm) {
                            if store.review.hasActiveTtl {
                                TheLatchRingView(
                                    sealSequence: store.review.sealSequence,
                                    remainingSeconds: store.review.certRemainingSecs,
                                    totalSeconds: store.review.certTotalDurationSecs,
                                    size: 38
                                )
                            }
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Wallet-visible fields (\(store.review.walletVerification.kindBadge))")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink3)
                                Text(store.review.walletVerification.watchGroupedHashOptional ?? "Unavailable")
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

                        if store.review.hasActiveTtl {
                            TtlMeterView(
                                remainingSeconds: store.review.certRemainingSecs,
                                totalSeconds: store.review.certTotalDurationSecs,
                                label: "Export gate TTL",
                                compact: true
                            )
                        }

                        Text("Dynamic Island tracks handoff over \(store.handoff.selectedWallet.rawValue). Durable journal commits BEFORE wallet switch so double-broadcast is structurally impossible.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                    }
                    .padding(GlacierSpacing.md)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)

                    // "What your wallet will show" card (derived strictly from VerifiedUnsignedExecution, `P0-05` / `P1-06`)
                    WalletVerificationCardView(
                        verification: store.review.walletVerification,
                        planIdHex6: store.review.planId,
                        approvalDigestHex6: store.review.approvalDigestHex6,
                        chainLabel: store.review.chainLabel,
                        maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                    )

                    if let journalErr = store.handoff.journalError {
                        Text(journalErr)
                            .glacierText(.label)
                            .foregroundStyle(theme.garnetInk)
                            .padding(GlacierSpacing.sm)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.garnetWash))
                    }

                    // Multi-sig `CollectingSignatures` waiting view (when Safe threshold > 1 & verified brief exists)
                    if let active = store.handoff.activeIntent,
                       let brief = active.coSignerBrief,
                       active.signatureThreshold > 1 {
                        let shelfRem = active.shelfLifeUnixMs > store.shell.nowUnixMs
                            ? Int((active.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                            : 0
                        #if DEBUG || HPM_ALLOW_TEST_HARNESS
                        let debugCoSign: (() -> Void)? = { store.dispatch(.recordMultiSigSignature) }
                        #else
                        let debugCoSign: (() -> Void)? = nil
                        #endif
                        CollectingSignaturesView(
                            signedCount: active.signedCount,
                            threshold: active.signatureThreshold,
                            totalOwners: max(active.signatureThreshold, active.signers.count),
                            shelfLifeRemainingSecs: shelfRem,
                            signers: active.signers,
                            brief: brief,
                            canShareBrief: store.review.exportAuthorization.canShareCosignerBrief,
                            canReplace: active.canReplace,
                            onCopyBrief: { text in
                                guard store.review.exportAuthorization.canShareCosignerBrief else { return }
                                UIPasteboard.general.string = text
                            },
                            onReplaceAtSameNonce: {
                                store.dispatch(.replaceMultiSigAtSameNonce)
                            },
                            onSimulateCoSign: debugCoSign
                        )
                    }

                    // Active journal & honest on-chain nonce reconciliation (`P0-07`, `P0-08`)
                    if let active = store.handoff.activeIntent {
                        VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                            HStack {
                                GlacierStatusGlyphView(
                                    active.status == .includedConfirmed || active.status == .broadcastTracked
                                        ? .succeeded
                                        : (active.status == .expiredLocked || active.status == .nonceConsumedByExternalTx ? .critical : .caution),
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
                            if let blockReason = active.retryBlockReason {
                                Text(blockReason)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink3)
                            }
                            if let hash = active.observedTxHashShort {
                                Text("Observed tx: \(hash)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.lagoonInk)
                            }
                            HStack(spacing: GlacierSpacing.xs) {
                                if active.status.blocksRetry {
                                    Button("Check transaction status") {
                                        store.dispatch(.requestSigningReconciliation(intentId: active.id))
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: GlacierTouchTargets.iosPt)
                                    .accessibilityIdentifier("hpm.signing.reconcile-status-btn")
                                }
                                if active.canDismiss {
                                    Button("Dismiss") {
                                        store.dispatch(.dismissSigningIntent(intentId: active.id))
                                        liveActivities.endSigningHandoff(entityId: active.id, finalLabel: "Intent closed")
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

                    // ERC-4527 Keystone air-gapped BC-UR QR card — real CIQRCodeGenerator gated on durable journal commit (`P0-09`)!
                    if store.handoff.selectedWallet == .keystoneErc4527 {
                        let qrAuthorized = store.review.exportAuthorization.canDisplayQr
                            && store.handoff.activeIntent?.journalCommitted == true
                        let urPayload = store.handoff.activeIntent?.erc4527UrPayload
                            ?? store.review.unsignedExecution?.erc4527UrPayload
                            ?? ""
                        VStack(spacing: GlacierSpacing.xs) {
                            GlacierQrCodeView(
                                payload: urPayload,
                                isAuthorized: qrAuthorized,
                                lockedMessage: store.review.exportAuthorization.blockReason
                                    ?? "Commit the durable signing journal below to unlock the ERC-4527 QR payload.",
                                size: 180,
                                accessibilityLabelText: "ERC-4527 unsigned air-gapped signing QR"
                            )
                            .accessibilityIdentifier("hpm.signing.qr-code")

                            Text("ERC-4527 ur:eth-sign-request · Digest \(store.review.approvalDigestHex6)")
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                            Text("Scan with Keystone / AirGap Vault after journal commit.")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                                .multilineTextAlignment(.center)
                        }
                        .padding(GlacierSpacing.md)
                        .frame(maxWidth: .infinity)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
                    }

                    // Primary fail-closed Hold-to-Arm CTA bound strictly to SignGateState & ExportAuthorization
                    HoldToArmButton(
                        state: store.review.exportAuthorization.canLaunchWallet
                            ? store.review.signGate
                            : .lockedOffline(reason: store.review.exportAuthorization.blockReason ?? store.review.signGate.recoverySentence),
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

                    // Secondary actions: Copy verified WC URI (ONLY if real URI present + authorized!) / Pair via HPM-LINK/1
                    let verifiedWcUri = store.handoff.activeIntent?.wcUri ?? store.review.unsignedExecution?.walletConnectUri ?? ""
                    let canCopyWc = store.review.exportAuthorization.canCopy
                        && store.handoff.activeIntent?.journalCommitted == true
                        && !verifiedWcUri.isEmpty
                    HStack(spacing: GlacierSpacing.xs) {
                        Button(copiedFeedback ?? "Copy WC v2 URI") {
                            guard canCopyWc else { return }
                            UIPasteboard.general.string = verifiedWcUri
                            copiedFeedback = "Copied URI"
                            GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!canCopyWc)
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
        case .keystoneErc4527: return "Commit journal & unlock QR"
        case .passkeySafeCosigner: return "Co-sign SafeTx via Passkey"
        default: return "Open in \(store.handoff.selectedWallet.rawValue)"
        }
    }

    private func launchSelectedExternalSigner() async {
        guard store.review.exportAuthorization.canLaunchWallet,
              store.review.signGate.isArmed else {
            return
        }

        let bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "org.hpm.glacier.wc-publish")
        defer {
            if bgTaskId != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskId)
            }
        }

        // Phase 1: Initiate prepared intent and await durable atomic write-ahead journal commit BEFORE launch (`P0-06`).
        await store.send(.initiateExternalSigningHandoff)
        // Wait up to 1s for the async journal commit effect to complete on `@MainActor`.
        for _ in 0..<20 {
            if store.handoff.activeIntent?.journalCommitted == true || store.handoff.journalError != nil {
                break
            }
            try? await Task.sleep(for: .milliseconds(50))
        }

        // Fail closed if durable commit did NOT succeed!
        guard let active = store.handoff.activeIntent, active.journalCommitted else {
            return
        }
        journalCoordinator.scheduleSigningReconcileTask()

        // Phase 2: Start entity-keyed morphing Dynamic Island activity AFTER journal commit.
        liveActivities.startOrMorphExecutionSigning(
            intent: active,
            remainingSeconds: store.review.certRemainingSecs
        )
        GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)

        // Phase 3: Dispatch external signer transport (strictly zero raw EVM keys!).
        switch store.handoff.selectedWallet {
        case .keystoneErc4527:
            return
        case .passkeySafeCosigner:
            // Authentic 32-byte safeTxHash challenge ONLY — never UTF-8 of internal approvalDigest (`P0-05`)!
            guard let verified = store.review.unsignedExecution,
                  let challengeBytes = verified.safeTxHashBytes(),
                  let rpId = verified.passkeyRpId, !rpId.isEmpty else {
                passkeyStatus = "Passkey co-signing unavailable: verified 32-byte safeTxHash and RP ID required."
                return
            }
            let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
            let request = provider.createCredentialAssertionRequest(challenge: challengeBytes)
            let coordinator = PasskeyAssertionCoordinator { outcome in
                Task { @MainActor in
                    self.passkeyStatus = outcome
                    self.activePasskeyCoordinator = nil
                }
            }
            self.activePasskeyCoordinator = coordinator
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = coordinator
            controller.presentationContextProvider = coordinator
            passkeyStatus = "Requesting WebAuthn P-256 Passkey assertion over 32-byte safeTxHash…"
            controller.performRequests()
        default:
            if let url = store.handoff.selectedWallet.buildDeepLinkURL(wcUri: active.wcUri, intentId: active.id) {
                openURL(url)
            } else {
                passkeyStatus = "No live WalletConnect URI attached to this unsigned execution — copy JSON or use air-gapped QR."
            }
        }
    }
}

/// Real `ASAuthorizationController` delegate executing P-256 WebAuthn Passkey Safe co-sign assertions (`P0-05`).
@MainActor
private final class PasskeyAssertionCoordinator: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let onComplete: @Sendable (String) -> Void

    init(onComplete: @escaping @Sendable (String) -> Void) {
        self.onComplete = onComplete
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
            ?? ASPresentationAnchor()
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        if let assertion = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
            let sigLen = assertion.signature.count
            onComplete("Passkey P-256 assertion captured (\(sigLen) bytes) over 32-byte safeTxHash.")
        } else {
            onComplete("WebAuthn assertion completed.")
        }
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: any Error) {
        onComplete("Passkey assertion cancelled or failed: \(error.localizedDescription)")
    }
}
