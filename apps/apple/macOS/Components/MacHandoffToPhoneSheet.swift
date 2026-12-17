import AppKit
import HpmGlacierKit
import SwiftUI

/// macOS Handoff-to-iPhone / External Wallet Signing Sheet (zero key custody, NAT-004 / NAT-005 / NAT-009).
/// Enforces:
/// - `"What your wallet will show"` derived strictly from `VerifiedUnsignedExecution` (`P0-05`)
/// - Real `CoreImage` `CIQRCodeGenerator` (`GlacierQrCodeView`) gated on `exportAuthorization.canDisplayQr && journalCommitted` (`P0-09`)
/// - Durable two-phase commit before export + honest `"Check transaction status"` via local eRPC (`P0-06`, `P0-07`, `P0-08`)
/// - Real `HPM-LINK/1` Noise XX pairing QR & peer-derived visual SAS (`P0-09`)
struct MacHandoffToPhoneSheet: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    @State private var phonePromptSent: Bool = false
    @State private var peerQrInput: String = ""
    @State private var showPairingSection: Bool = false

    private var exportAuth: ExportAuthorization {
        store.review.exportAuthorization
    }

    private var canDisplaySigningQr: Bool {
        exportAuth.canDisplayQr && (store.handoff.activeIntent?.journalCommitted == true)
    }

    private var signingQrPayload: String {
        if let active = store.handoff.activeIntent, !active.erc4527UrPayload.isEmpty {
            return active.erc4527UrPayload
        }
        return store.review.unsignedExecution?.erc4527UrPayload ?? ""
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Export unsigned payload")
                            .glacierText(.title)
                            .foregroundStyle(theme.ink)
                        Text("Zero private keys enter Glacier Ledger. Match the wallet-visible fields below.")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                    Button("Close") {
                        store.dispatch(.presentSigningSheet(false))
                    }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.escape, modifiers: [])
                }

                // Wallet-visible fingerprint + The Latch live TTL ring (only when active TTL exists)
                HStack(spacing: GlacierSpacing.md) {
                    if store.review.hasActiveTtl {
                        TheLatchRingView(
                            sealSequence: store.review.sealSequence,
                            remainingSeconds: store.review.certRemainingSecs,
                            totalSeconds: store.review.certTotalDurationSecs,
                            size: 40
                        )
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Wallet-visible hash (\(store.review.walletVerification.kindBadge))")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                        Text(store.review.walletVerification.watchGroupedHashOptional ?? "Unavailable")
                            .font(.system(size: 18, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(theme.ink)
                            .textSelection(.enabled)
                            .accessibilityIdentifier("hpm.signing.digest-fingerprint")
                    }
                    Spacer()
                    if store.review.hasActiveTtl {
                        TtlMeterView(
                            remainingSeconds: store.review.certRemainingSecs,
                            totalSeconds: store.review.certTotalDurationSecs,
                            label: "Export TTL",
                            compact: true
                        )
                        .frame(width: 170)
                    }
                }
                .padding(GlacierSpacing.sm)
                .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.input)

                // "What your wallet will show" card (demotes BLAKE3 to internal Plan ID)
                WalletVerificationCardView(
                    verification: store.review.walletVerification,
                    planIdHex6: store.review.planId,
                    approvalDigestHex6: store.review.approvalDigestHex6,
                    chainLabel: store.review.chainLabel,
                    maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                )

                // Durable journal error notice if atomic write failed (`P0-06`)
                if let journalError = store.handoff.journalError {
                    HStack(spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(.critical, size: 15)
                        Text("Durable journal error — export blocked: \(journalError)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.garnetInk)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(GlacierSpacing.xs)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.garnetWash))
                }

                // Multi-sig `CollectingSignatures` queue when active Safe intent is pending co-signers
                if let intent = store.handoff.activeIntent,
                   let brief = intent.coSignerBrief,
                   intent.signatureThreshold > 1 {
                    let shelfRem = intent.shelfLifeUnixMs > store.shell.nowUnixMs
                        ? Int((intent.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                        : 0
                    #if DEBUG || HPM_ALLOW_TEST_HARNESS
                    let simulateCoSignAction: (() -> Void)? = {
                        store.dispatch(.recordMultiSigSignature)
                    }
                    #else
                    let simulateCoSignAction: (() -> Void)? = nil
                    #endif
                    CollectingSignaturesView(
                        signedCount: intent.signedCount,
                        threshold: intent.signatureThreshold,
                        totalOwners: max(intent.signatureThreshold, intent.signers.count),
                        shelfLifeRemainingSecs: shelfRem,
                        signers: intent.signers,
                        brief: brief,
                        canShareBrief: exportAuth.canShareCosignerBrief,
                        canReplace: intent.canReplace,
                        onCopyBrief: { text in
                            guard exportAuth.canShareCosignerBrief else { return }
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(text, forType: .string)
                        },
                        onReplaceAtSameNonce: {
                            store.dispatch(.replaceMultiSigAtSameNonce)
                        },
                        onSimulateCoSign: simulateCoSignAction
                    )
                }

                // Wallet target selection
                VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                    Text("Preferred external signer")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                    Picker(
                        "Signer",
                        selection: Binding(
                            get: { store.handoff.selectedWallet },
                            set: { store.dispatch(.selectExternalWallet($0)) }
                        )
                    ) {
                        ForEach(ExternalWalletTarget.allCases) { wallet in
                            Text(wallet.rawValue).tag(wallet)
                        }
                    }
                    .pickerStyle(.menu)
                    Text(store.handoff.selectedWallet.transportNote)
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }

                // Continuity methods & scannable CoreImage QR (`P0-09`)
                HStack(alignment: .top, spacing: GlacierSpacing.md) {
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        Text("Mac → iPhone handoff & air-gap QR")
                            .glacierText(.bodySemibold)
                            .foregroundStyle(theme.ink)
                        Text("Commits the unsigned intent to the durable signing journal before revealing a scannable QR or notifying your paired iPhone.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                            .fixedSize(horizontal: false, vertical: true)

                        Button(phonePromptSent ? "Journal commit requested" : "Send \"Confirm on iPhone\" prompt") {
                            guard exportAuth.canLaunchWallet else { return }
                            phonePromptSent = true
                            store.dispatch(.initiateExternalSigningHandoff)
                            GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                        }
                        .glacierText(.labelSemibold)
                        .foregroundStyle(exportAuth.canLaunchWallet ? theme.signalInk : theme.ink3)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(exportAuth.canLaunchWallet ? theme.signalWash : theme.well))
                        .buttonStyle(.plain)
                        .disabled(!exportAuth.canLaunchWallet)

                        if store.handoff.selectedWallet == .keystoneErc4527 {
                            Text("Keystone return: use Continuity Camera on iPhone to scan ur:eth-signature back into Glacier.")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }

                        if let intent = store.handoff.activeIntent {
                            StatusPillView(
                                symbol: intent.status == .broadcastTracked || intent.status == .thresholdMet || intent.status == .includedConfirmed ? .succeeded : .awaitingApproval,
                                label: "\(intent.status.rawValue) · Nonce #\(intent.nonce)",
                                compact: true
                            )
                            Text(intent.note)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                            if let blockReason = intent.retryBlockReason {
                                Text(blockReason)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.saffronInk)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    // Real CoreImage CIQRCodeGenerator (`P0-09`), gated on durable journal commit
                    VStack(spacing: 6) {
                        GlacierQrCodeView(
                            payload: signingQrPayload,
                            isAuthorized: canDisplaySigningQr,
                            lockedMessage: exportAuth.blockReason ?? "Hold to commit journal before revealing QR.",
                            size: 112,
                            accessibilityLabelText: "Scannable unsigned signing request QR"
                        )
                        .accessibilityIdentifier("hpm.signing.qr-code")
                        Text(canDisplaySigningQr ? "Journal committed" : "QR locked")
                            .glacierText(.axisTick)
                            .foregroundStyle(canDisplaySigningQr ? theme.lagoonInk : theme.ink3)
                    }
                }

                // HPM-LINK/1 pairing disclosure (real Noise XX QR + peer-derived SAS, zero hardcoded codes)
                DisclosureGroup("HPM-LINK/1 Companion Pairing", isExpanded: $showPairingSection) {
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        HStack(alignment: .top, spacing: GlacierSpacing.md) {
                            GlacierQrCodeView(
                                payload: store.handoff.hpmLink.qrPairingPayload,
                                isAuthorized: !store.handoff.hpmLink.qrPairingPayload.isEmpty,
                                lockedMessage: "Click Generate Pairing QR to advertise Noise XX key.",
                                size: 100,
                                accessibilityLabelText: "HPM-LINK/1 Noise XX pairing QR"
                            )
                            VStack(alignment: .leading, spacing: 6) {
                                Text(store.handoff.hpmLink.isPaired ? "Paired with \(store.handoff.hpmLink.peerDeviceName)" : "Not paired")
                                    .glacierText(.labelSemibold)
                                    .foregroundStyle(theme.ink)
                                if !store.handoff.hpmLink.sasCodeHex6.isEmpty {
                                    Text("Derived SAS: \(store.handoff.hpmLink.sasCodeHex6.uppercased())")
                                        .glacierText(.hash)
                                        .foregroundStyle(theme.signalInk)
                                }
                                HStack(spacing: GlacierSpacing.xs) {
                                    Button("Generate Pairing QR") {
                                        store.dispatch(.startHpmLinkPairing(localDeviceName: Host.current().localizedName ?? "Mac"))
                                    }
                                    .buttonStyle(.bordered)

                                    if store.handoff.hpmLink.isPaired {
                                        Button("Unpair") {
                                            store.dispatch(.unpairHpmLink)
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                                HStack(spacing: GlacierSpacing.xs) {
                                    TextField("Paste peer HPM-LINK/1 QR JSON…", text: $peerQrInput)
                                        .glacierText(.code)
                                        .textFieldStyle(.roundedBorder)
                                    Button("Register Peer") {
                                        store.dispatch(.registerHpmLinkPeer(qrPayloadJson: peerQrInput))
                                        peerQrInput = ""
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(peerQrInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                                if !store.handoff.hpmLink.sasCodeHex6.isEmpty && !store.handoff.hpmLink.sasConfirmed {
                                    Button("Confirm matching visual SAS") {
                                        store.dispatch(.confirmHpmLinkSas)
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                                if let err = store.handoff.hpmLink.lastErrorCode {
                                    Text(err)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.garnetInk)
                                }
                            }
                        }
                    }
                    .padding(.top, GlacierSpacing.xs)
                }
                .glacierText(.label)
                .foregroundStyle(theme.ink2)

                HoldToArmButton(
                    state: store.review.signGate,
                    title: "Hold to commit journal & export",
                    fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                    walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                    glowWinner: store.shell.activeGlowWinner,
                    accessibilityId: "hpm.signing.confirm-handoff-btn"
                ) {
                    guard exportAuth.canLaunchWallet else { return }
                    store.dispatch(.initiateExternalSigningHandoff)
                }

                HStack(spacing: GlacierSpacing.sm) {
                    Button("Copy unsigned JSON") {
                        guard exportAuth.canCopy, !store.review.unsignedPayloadJson.isEmpty else { return }
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(store.review.unsignedPayloadJson, forType: .string)
                    }
                    .disabled(!exportAuth.canCopy || store.review.unsignedPayloadJson.isEmpty)

                    Spacer()

                    // Honest RPC-backed reconciliation — NEVER fabricates nonce-unused or tx hashes (`P0-07`, `P0-08`).
                    if let active = store.handoff.activeIntent {
                        Button("Check transaction status") {
                            store.dispatch(.requestSigningReconciliation(intentId: active.id))
                        }
                        .accessibilityIdentifier("hpm.signing.reconcile-status-btn")

                        if active.canDismiss {
                            Button("Dismiss intent") {
                                store.dispatch(.dismissSigningIntent(intentId: active.id))
                            }
                        }
                    }
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .frame(width: 620, height: 680)
        .background(theme.canvas)
        .accessibilityIdentifier("hpm.signing.handoff-sheet")
    }
}
