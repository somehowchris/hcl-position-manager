import AppKit
import HpmGlacierKit
import SwiftUI

/// macOS Handoff-to-iPhone / External Wallet Signing Sheet (zero key custody, NAT-004 / NAT-005 / NAT-009).
/// Showcases:
/// - `"What your wallet will show"` (`safeTxHash` / `to` + `nonce`, BLAKE3 demoted to `"Plan ID"`)
/// - Multi-sig `CollectingSignatures` (`●○` pips, shelf-life bar, Copy/Share `CoSignerBrief`, replace at same nonce)
/// - Instant `"Send 'Confirm on iPhone' prompt"` + QR fallback + Continuity Camera note for Keystone return
/// - `720ms` `HoldToArmButton` bound strictly to fail-closed `SignGateState`
struct MacHandoffToPhoneSheet: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    @State private var phonePromptSent: Bool = false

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

                // Wallet-visible fingerprint + The Latch live TTL ring
                HStack(spacing: GlacierSpacing.md) {
                    TheLatchRingView(
                        sealSequence: store.review.sealSequence,
                        remainingSeconds: store.review.certRemainingSecs,
                        totalSeconds: store.review.certTotalDurationSecs,
                        size: 40
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Wallet-visible hash (\(store.review.walletVerification.kindBadge))")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                        Text(store.review.walletVerification.watchGroupedHash)
                            .font(.system(size: 18, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(theme.ink)
                            .textSelection(.enabled)
                            .accessibilityIdentifier("hpm.signing.digest-fingerprint")
                    }
                    Spacer()
                    TtlMeterView(
                        remainingSeconds: store.review.certRemainingSecs,
                        totalSeconds: store.review.certTotalDurationSecs,
                        label: "Export TTL",
                        compact: true
                    )
                    .frame(width: 170)
                }
                .padding(GlacierSpacing.sm)
                .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.input)

                // "What your wallet will show" card (demotes BLAKE3 to internal Plan ID)
                WalletVerificationCardView(
                    verification: store.review.walletVerification,
                    planIdHex6: store.review.approvalDigestHex6,
                    chainLabel: store.review.chainLabel,
                    maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                )

                // Multi-sig `CollectingSignatures` queue when active Safe intent is pending co-signers
                if let intent = store.handoff.activeIntent,
                   let brief = intent.coSignerBrief,
                   intent.signatureThreshold > 1 {
                    let shelfRem = intent.shelfLifeUnixMs > store.shell.nowUnixMs
                        ? Int((intent.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                        : 0
                    CollectingSignaturesView(
                        signedCount: intent.signedCount,
                        threshold: intent.signatureThreshold,
                        totalOwners: max(intent.signatureThreshold, intent.signers.count),
                        shelfLifeRemainingSecs: shelfRem,
                        signers: intent.signers,
                        brief: brief,
                        onCopyBrief: { text in
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(text, forType: .string)
                        },
                        onReplaceAtSameNonce: {
                            store.dispatch(.replaceMultiSigAtSameNonce)
                        },
                        onSimulateCoSign: {
                            store.dispatch(.recordMultiSigSignature)
                        }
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

                // Continuity methods: Active "Confirm on iPhone" push + QR fallback + Continuity Camera
                HStack(alignment: .top, spacing: GlacierSpacing.md) {
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        Text("Mac → iPhone instant prompt")
                            .glacierText(.bodySemibold)
                            .foregroundStyle(theme.ink)
                        Text("Sends a zero-PII push notification directly to your paired iPhone so you do not have to hunt for the App Switcher Handoff icon. Apple Watch displays the grouped wallet hash side by side.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink2)
                            .fixedSize(horizontal: false, vertical: true)

                        Button(phonePromptSent ? "Prompt sent to iPhone" : "Send \"Confirm on iPhone\" prompt") {
                            phonePromptSent = true
                            store.dispatch(.initiateExternalSigningHandoff)
                            GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                        }
                        .glacierText(.labelSemibold)
                        .foregroundStyle(theme.signalInk)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.signalWash))
                        .buttonStyle(.plain)
                        .disabled(!store.review.signGate.isArmed)

                        if store.handoff.selectedWallet == .keystoneErc4527 {
                            Text("Keystone return: use Continuity Camera on iPhone to scan ur:eth-signature back into Glacier.")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }

                        if let intent = store.handoff.activeIntent {
                            StatusPillView(
                                symbol: intent.status == .broadcastTracked || intent.status == .thresholdMet ? .succeeded : .awaitingApproval,
                                label: "\(intent.status.rawValue) · Nonce #\(intent.nonce)",
                                compact: true
                            )
                            Text(intent.note)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    // Deterministic vector matrix QR fallback (HPM-LINK/1 / ERC-4527)
                    VStack(spacing: 6) {
                        DeterministicQrPreview(seed: store.handoff.hpmLink.qrPairingPayload)
                            .frame(width: 112, height: 112)
                            .accessibilityIdentifier("hpm.signing.qr-code")
                        Text("SAS \(store.handoff.hpmLink.sasCodeHex6.uppercased())")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink2)
                    }
                    .padding(GlacierSpacing.xs)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
                }

                HoldToArmButton(
                    state: store.review.signGate,
                    title: "Hold to commit journal & export",
                    fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                    walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                    glowWinner: store.shell.activeGlowWinner,
                    accessibilityId: "hpm.signing.confirm-handoff-btn"
                ) {
                    store.dispatch(.initiateExternalSigningHandoff)
                }

                HStack {
                    Button("Copy unsigned JSON") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(store.review.unsignedPayloadJson, forType: .string)
                    }
                    .disabled(!store.review.signGate.isArmed)

                    Spacer()

                    if store.handoff.activeIntent != nil {
                        Button("Reconcile nonce via eRPC") {
                            store.dispatch(.reconcileActiveSigningIntent(nonceUnused: true, matchingTxHash: nil))
                        }
                    }
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .frame(width: 600, height: 640)
        .background(theme.canvas)
        .accessibilityIdentifier("hpm.signing.handoff-sheet")
    }
}

/// Deterministic high-contrast QR matrix preview drawn cleanly via SwiftUI Canvas.
struct DeterministicQrPreview: View {
    let seed: String

    var body: some View {
        Canvas { ctx, size in
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(.white))
            let grid = 15
            let cell = min(size.width, size.height) / CGFloat(grid + 2)
            let bytes = Array(seed.utf8)

            func drawFinder(gx: Int, gy: Int) {
                for dy in 0..<5 {
                    for dx in 0..<5 {
                        let edge = dx == 0 || dx == 4 || dy == 0 || dy == 4
                        let center = dx == 2 && dy == 2
                        if edge || center {
                            let r = CGRect(x: CGFloat(gx + dx + 1) * cell, y: CGFloat(gy + dy + 1) * cell, width: cell, height: cell)
                            ctx.fill(Path(r), with: .color(.black))
                        }
                    }
                }
            }
            drawFinder(gx: 0, gy: 0)
            drawFinder(gx: grid - 5, gy: 0)
            drawFinder(gx: 0, gy: grid - 5)

            for y in 0..<grid {
                for x in 0..<grid {
                    let inFinder = (x < 6 && y < 6) || (x >= grid - 6 && y < 6) || (x < 6 && y >= grid - 6)
                    if inFinder { continue }
                    let idx = (y * grid + x) % max(1, bytes.count)
                    let bit = ((Int(bytes[idx]) ^ (x * 31 + y * 17)) & 1) == 0
                    if bit {
                        let r = CGRect(x: CGFloat(x + 1) * cell, y: CGFloat(y + 1) * cell, width: cell, height: cell)
                        ctx.fill(Path(r), with: .color(.black))
                    }
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 6))
        .accessibilityLabel("Zero-custody QR handoff payload")
    }
}
