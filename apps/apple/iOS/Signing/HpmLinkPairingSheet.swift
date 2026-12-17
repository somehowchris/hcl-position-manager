import HpmGlacierKit
import SwiftUI
import UIKit

/// `HPM-LINK/1` QR pairing sheet for Linux & Windows GPUI desktop continuity (`NAT-009` / `P0-09`).
/// Uses real `CoreImage` (`GlacierQrCodeView`) for `PairingQrPayload` JSON and derives the 6-hex
/// visual Short Authentication String (SAS) strictly from exchanged public keys and pairing nonce
/// — NEVER hardcoded SAS strings or fake peer names!
struct HpmLinkPairingSheet: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.dismiss) private var dismiss
    let store: HpmCoreStore

    @State private var peerQrInput: String = ""

    private var hasDerivedSas: Bool {
        store.handoff.hpmLink.remotePubkeyHex != nil && !store.handoff.hpmLink.sasCodeHex6.isEmpty
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    Text("Pair with Linux or Windows Desktop")
                        .glacierText(.title)
                        .foregroundStyle(theme.ink)
                    Text("End-to-end encrypted XChaCha20-Poly1305 signing handoff over local LAN mDNS or your self-hosted hpm-api relay. Any 1-byte tamper fails closed with diagnostic E8100.")
                        .glacierText(.body)
                        .foregroundStyle(theme.ink2)

                    // Local device pairing QR (real CIQRCodeGenerator encoding PairingQrPayload JSON)
                    VStack(spacing: GlacierSpacing.sm) {
                        GlacierQrCodeView(
                            payload: store.handoff.hpmLink.qrPairingPayload,
                            isAuthorized: !store.handoff.hpmLink.qrPairingPayload.isEmpty,
                            lockedMessage: "Generating HPM-LINK/1 pairing session…",
                            size: 176,
                            accessibilityLabelText: "HPM-LINK/1 pairing QR payload"
                        )
                        .accessibilityIdentifier("hpm.signing.qr-code")

                        Text(store.handoff.hpmLink.transportLabel)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)

                        Button("Rotate pairing nonce") {
                            store.dispatch(.startHpmLinkPairing(localDeviceName: UIDevice.current.name))
                        }
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.signalInk)
                        .buttonStyle(.plain)
                    }
                    .padding(GlacierSpacing.md)
                    .frame(maxWidth: .infinity)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)

                    // Register peer's HPM-LINK/1 QR payload to derive authentic visual SAS
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        Text("Register peer QR payload")
                            .glacierText(.labelSemibold)
                            .foregroundStyle(theme.ink)
                        HStack(spacing: GlacierSpacing.xs) {
                            TextField("Paste desktop HPM-LINK/1 QR JSON", text: $peerQrInput)
                                .glacierText(.code)
                                .textFieldStyle(.plain)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled(true)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                            Button("Derive SAS") {
                                store.dispatch(.registerHpmLinkPeer(qrPayloadJson: peerQrInput))
                            }
                            .buttonStyle(.bordered)
                            .disabled(peerQrInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        if let err = store.handoff.hpmLink.lastErrorCode {
                            Text(err)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.garnetInk)
                        }
                    }

                    // Derived 6-char visual Short Authentication String (SAS)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Visual Short Authentication String (SAS)")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                        HStack {
                            Text(hasDerivedSas ? store.handoff.hpmLink.sasCodeHex6.uppercased() : "------")
                                .font(.system(size: 28, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(hasDerivedSas ? theme.ink : theme.ink3)
                            Spacer()
                            StatusPillView(
                                symbol: store.handoff.hpmLink.isPaired ? .succeeded : .awaitingApproval,
                                label: store.handoff.hpmLink.isPaired ? "Paired" : (hasDerivedSas ? "Confirm SAS" : "Awaiting peer"),
                                compact: false
                            )
                        }
                        Text(hasDerivedSas
                            ? "Confirm \(store.handoff.hpmLink.sasCodeHex6.uppercased()) matches the desktop screen on \(store.handoff.hpmLink.peerDeviceName) before pairing."
                            : "Scan or paste your desktop peer's HPM-LINK/1 QR payload to derive the mutual Noise XX visual SAS.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    .padding(GlacierSpacing.md)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.well))

                    if store.handoff.hpmLink.isPaired {
                        Button("Unpair \(store.handoff.hpmLink.peerDeviceName)") {
                            store.dispatch(.unpairHpmLink)
                        }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                    } else {
                        Button {
                            store.dispatch(.confirmHpmLinkSas)
                            GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                        } label: {
                            Text("Confirm Matching SAS & Pair")
                                .glacierText(.bodySemibold)
                                .foregroundStyle(hasDerivedSas ? theme.onAction : theme.ink3)
                                .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(hasDerivedSas ? theme.action : theme.well))
                        }
                        .buttonStyle(.plain)
                        .disabled(!hasDerivedSas)
                    }
                }
                .padding(GlacierSpacing.md)
            }
            .background(theme.canvas)
            .navigationTitle("HPM-LINK/1")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
            .onAppear {
                if store.handoff.hpmLink.qrPairingPayload.isEmpty {
                    store.dispatch(.startHpmLinkPairing(localDeviceName: UIDevice.current.name))
                }
            }
        }
    }
}
