import HpmGlacierKit
import SwiftUI

/// `HPM-LINK/1` QR pairing sheet for Linux & Windows GPUI desktop continuity (NAT-009 / SPEC-17 §4.2).
/// Uses mutual Noise `XX` handshake over zero-cloud local mDNS LAN (`_hpm-link._tcp.local`)
/// with a 6-character visual BLAKE3 Short Authentication String (SAS) — strictly transport-auth only,
/// NEVER raw EVM keys!
struct HpmLinkPairingSheet: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.dismiss) private var dismiss
    let store: HpmCoreStore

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

                    VStack(spacing: GlacierSpacing.sm) {
                        AirGapQrCanvas(payload: store.handoff.hpmLink.qrPairingPayload)
                            .frame(width: 176, height: 176)
                            .accessibilityIdentifier("hpm.signing.qr-code")

                        Text(store.handoff.hpmLink.transportLabel)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    .padding(GlacierSpacing.md)
                    .frame(maxWidth: .infinity)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)

                    // Visual 6-char BLAKE3 Short Authentication String (SAS)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Visual Short Authentication String (SAS)")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                        HStack {
                            Text(store.handoff.hpmLink.sasCodeHex6.uppercased())
                                .font(.system(size: 28, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(theme.ink)
                            Spacer()
                            StatusPillView(
                                symbol: store.handoff.hpmLink.isPaired ? .succeeded : .awaitingApproval,
                                label: store.handoff.hpmLink.isPaired ? "Paired" : "Confirm SAS",
                                compact: false
                            )
                        }
                        Text("Confirm \(store.handoff.hpmLink.sasCodeHex6.uppercased()) matches the desktop screen on \(store.handoff.hpmLink.peerDeviceName) before pairing.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                    }
                    .padding(GlacierSpacing.md)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.well))

                    Button {
                        store.dispatch(.confirmHpmLinkSas)
                        GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                    } label: {
                        Text(store.handoff.hpmLink.isPaired ? "Paired with \(store.handoff.hpmLink.peerDeviceName)" : "Confirm Matching SAS & Pair")
                            .glacierText(.bodySemibold)
                            .foregroundStyle(store.handoff.hpmLink.isPaired ? theme.onGlacier : theme.onAction)
                            .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(store.handoff.hpmLink.isPaired ? theme.lagoonInk : theme.action))
                    }
                    .buttonStyle(.plain)
                    .disabled(store.handoff.hpmLink.isPaired)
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
        }
    }
}
