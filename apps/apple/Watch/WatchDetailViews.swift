import SwiftUI

/// Sentinel alert detail screen on watchOS — strictly read-only + non-custodial triage & Handoff!
struct WatchSentinelDetailView: View {
    let store: WatchConnectivityStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                if !store.snapshot.isAvailable {
                    Label("Open Glacier on iPhone", image: "hpm.status.incomplete")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(HpmAmbientColors.darkInk2)
                        .padding(12)
                } else if store.snapshot.activeAlerts.isEmpty {
                    Label("Sentinel feeds nominal", image: "hpm.status.succeeded")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(HpmAmbientColors.darkLagoonInk)
                        .padding(12)
                } else {
                    ForEach(store.snapshot.activeAlerts) { alert in
                        let isCritical = alert.severity >= 3
                        let isSilenced = store.silencedAlertIds.contains(alert.id)
                        let isAck = alert.acknowledged || store.acknowledgedAlertIds.contains(alert.id)

                        VStack(alignment: .leading, spacing: 6) {
                            Label(alert.title, image: alert.glyphId)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(isCritical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                            Text("\(alert.chainLabel) · \(alert.avoidedLossBpsText)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                                .privacySensitive()

                            Button {
                                guard !store.isDoubleTapGuarded else { return }
                                store.handoffToCompanion(
                                    activityType: "org.hpm.glacier.activity.triage-sentinel",
                                    entityId: alert.id,
                                    policyId: alert.policyId,
                                    title: "Sentinel Triage"
                                )
                            } label: {
                                Text("Continue on iPhone")
                                    .font(.system(size: 12, weight: .semibold))
                                    .frame(maxWidth: .infinity, minHeight: 44)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(isCritical ? HpmAmbientColors.darkGarnetMark : HpmAmbientColors.darkSignalInk)
                            .handGestureShortcut(.primaryAction)

                            if alert.isPassive && !isSilenced {
                                // Explicit tap ONLY (Double Tap NEVER binds to SilencePassiveAlert!)
                                Button("Silence 1h") {
                                    store.silencePassiveAlert(alertId: alert.id, durationSecs: 3600)
                                }
                                .frame(minHeight: 44)
                            } else if isSilenced && store.pendingUndoSilencedAlertId == alert.id {
                                Button("Undo silence (6s)") {
                                    store.undoSilencePassiveAlert(alertId: alert.id)
                                }
                                .frame(minHeight: 44)
                            } else if !isAck {
                                Button("Acknowledge") {
                                    store.acknowledgeSentinelEvent(eventId: alert.id)
                                }
                                .frame(minHeight: 44)
                            }
                        }
                        .padding(10)
                        .background(RoundedRectangle(cornerRadius: 14).fill(isCritical ? HpmAmbientColors.darkGarnetWash : HpmAmbientColors.darkSurface))
                    }
                }
            }
            .padding(.horizontal, 6)
        }
        .background(Color.black.ignoresSafeArea())
        .navigationTitle("Sentinel")
    }
}

/// Bridge Saga chronological checkpoint scrubber navigated by Digital Crown (`haptic.tick`).
struct WatchSagaDetailView: View {
    let saga: WatchSagaSummary
    let store: WatchConnectivityStore

    @State private var crownCheckpoint: Double = 0

    private var activeIndex: Int {
        min(max(Int(crownCheckpoint.rounded()), 0), max(0, saga.checkpoints.count - 1))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                Text(saga.routeLabel)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(HpmAmbientColors.darkInk)
                Text("\(saga.phaseLabel) · \(saga.confirmationsText)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkSignalInk)

                ProgressView(value: Double(saga.phaseIndex), total: Double(max(1, saga.totalPhases)))
                    .tint(HpmAmbientColors.darkSignalCore)

                ForEach(Array(saga.checkpoints.enumerated()), id: \.offset) { idx, checkpoint in
                    HStack(alignment: .top, spacing: 6) {
                        Image(idx < saga.phaseIndex ? "hpm.status.final-sealed" : (idx == saga.phaseIndex ? "hpm.status.bridge-attested" : "hpm.status.not-started"))
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 12, height: 12)
                            .foregroundStyle(idx == activeIndex ? HpmAmbientColors.darkSignalCore : HpmAmbientColors.darkInk3)
                            .padding(.top, 2)
                        Text(checkpoint)
                            .font(.system(size: 11))
                            .foregroundStyle(idx == activeIndex ? HpmAmbientColors.darkInk : HpmAmbientColors.darkInk2)
                    }
                    .padding(7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 10).fill(idx == activeIndex ? HpmAmbientColors.darkSurface : Color.clear))
                }

                Button("Open on iPhone") {
                    store.handoffToCompanion(
                        activityType: "org.hpm.glacier.activity.track-saga",
                        entityId: saga.id,
                        title: "Track Saga \(saga.id)"
                    )
                }
                .frame(minHeight: 44)
                .handGestureShortcut(.primaryAction)
            }
            .padding(.horizontal, 6)
        }
        .background(Color.black.ignoresSafeArea())
        .focusable(true)
        .digitalCrownRotation(
            $crownCheckpoint,
            from: 0,
            through: Double(max(0, saga.checkpoints.count - 1)),
            by: 1.0,
            sensitivity: .low,
            isContinuous: false,
            isHapticFeedbackEnabled: true
        )
        .navigationTitle("Saga \(saga.id)")
    }
}

/// Strictly disarm-only automation pause view (`NAT-007`).
/// Cannot resume policies, alter recipients, or sign/broadcast transactions!
struct WatchPolicyPauseView: View {
    let store: WatchConnectivityStore
    private let policyId = "base_clmm_shield"

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                Label("Disarm-only pause", image: "hpm.status.caution")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(HpmAmbientColors.darkSaffronInk)
                Text("Temporarily pauses future off-chain automation legs for \(policyId). Never cancels an in-flight transaction. Resuming requires your paired desktop or iPhone. Watch cannot sign transactions.")
                    .font(.system(size: 11))
                    .foregroundStyle(HpmAmbientColors.darkInk2)

                let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
                let pauseState = store.pauseStates[policyId] ?? .active
                let isBusyOrPaused: Bool = {
                    switch pauseState {
                    case .pendingConfirmation: return true
                    case let .pausedConfirmed(until): return nowMs < until
                    case .active, .failed: return false
                    }
                }()
                let buttonLabel: String = {
                    switch pauseState {
                    case .active: return "Pause 1 position · 1h"
                    case .pendingConfirmation: return "Pending iPhone confirmation…"
                    case let .pausedConfirmed(until):
                        return nowMs < until ? "Paused · 1 pos · 1h (confirmed)" : "Pause 1 position · 1h"
                    case .failed: return "Retry pause (1h)"
                    }
                }()

                Button(buttonLabel) {
                    store.pauseAutomationPolicy(policyId: policyId, pauseTtlSecs: 3600)
                }
                .disabled(isBusyOrPaused || !store.snapshot.isAvailable)
                .frame(minHeight: 44)

                if case let .failed(reason) = pauseState {
                    Text(reason)
                        .font(.system(size: 10))
                        .foregroundStyle(HpmAmbientColors.darkGarnetInk)
                }

                Text("Auto-resumes after 1 hour. Scoped strictly to 1 position; never cancels an in-flight tx.")
                    .font(.system(size: 10))
                    .foregroundStyle(HpmAmbientColors.darkInk3)
            }
            .padding(.horizontal, 6)
        }
        .background(Color.black.ignoresSafeArea())
        .navigationTitle("Policy")
    }
}
