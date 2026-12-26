import HpmGlacierKit
import SwiftUI

/// iOS/iPadOS Cross-Chain Saga Monitoring feed (`hpm.saga.*`, NAT-006 / Fable 5.2 C9).
/// Supports standard Across/Superchain sagas, **OP Stack 3-step withdrawals** (`Initiate -> Prove -> Finalize`
/// + `ProofInvalidated`), and **`< 7h30m` (`27,000s`) ActivityKit self-parking** to Widget day-ring + local offline notification!
struct IOSSagasScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let liveActivities: LiveActivityManager

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.md) {
                ForEach(store.sagas.activeSagas) { saga in
                    VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(saga.displayRouteLabel(redacted: store.shell.privacyMode.isRedacted))
                                    .glacierText(.title)
                                    .foregroundStyle(theme.ink)
                                Text("\(saga.bridgeProtocol) · Saga \(saga.id)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink3)
                            }
                            Spacer()
                            StatusPillView(
                                symbol: saga.phase == .completed ? .finalSealed : (saga.phase == .settledReserved ? .awaitingApproval : .bridgeAttested),
                                label: saga.phase.rawValue,
                                compact: true
                            )
                        }

                        // Horizon & <7h30m self-parking notice
                        HStack(spacing: 6) {
                            GlacierStatusGlyphView(saga.horizon.isParked ? .queued : .live, size: 12, color: theme.signalInk)
                            Text(saga.horizon.statusBadge)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                            if let cur = saga.dayRingCurrentDay, let total = saga.dayRingTotalDays {
                                Spacer()
                                Text("Day \(cur) / \(total)")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink2)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.signalWash))

                        // OP Stack 3-step withdrawal indicator
                        if let opPhase = saga.opStackPhase {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 8) {
                                    ForEach([OpStackWithdrawalPhase.initiate, .prove, .finalize], id: \.self) { step in
                                        let invalid = (opPhase == .proofInvalidated && step == .prove)
                                        let done = (step.stepIndex < opPhase.stepIndex && !invalid) || saga.phase == .completed
                                        let current = (step.stepIndex == opPhase.stepIndex && saga.phase != .completed)
                                        HStack(spacing: 4) {
                                            GlacierStatusGlyphView(
                                                invalid ? .critical : (done ? .finalSealed : (current ? .bridgeAttested : .notStarted)),
                                                size: 12
                                            )
                                            Text(invalid ? "Re-prove" : step.shortLabel)
                                                .glacierText(.axisTick)
                                                .foregroundStyle(invalid ? theme.garnetInk : (current ? theme.ink : theme.ink3))
                                        }
                                        if step != .finalize { Spacer() }
                                    }
                                }
                                Text(opPhase.actionHint)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(opPhase == .proofInvalidated ? theme.garnetInk : theme.ink2)
                            }
                        }

                        // Vertical PearlChain
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(saga.checkpoints.enumerated()), id: \.offset) { idx, cp in
                                HStack(alignment: .top, spacing: GlacierSpacing.xs) {
                                    GlacierStatusGlyphView(
                                        idx < saga.phase.index ? .finalSealed : (idx == saga.phase.index ? .bridgeAttested : .notStarted),
                                        size: 14
                                    )
                                    .padding(.top, 2)
                                    Text(cp)
                                        .glacierText(.body)
                                        .foregroundStyle(idx <= saga.phase.index ? theme.ink : theme.ink3)
                                }
                            }
                        }
                        .accessibilityIdentifier("hpm.saga.pearl-chain")

                        ProgressView(
                            value: Double(saga.currentConfirmations),
                            total: Double(max(1, saga.targetConfirmations))
                        )
                        .tint(saga.phase == .completed ? theme.lagoonMark : theme.signalInk)

                        HStack {
                            Text(saga.opStackPhase != nil
                                ? "Challenge day \(saga.dayRingCurrentDay ?? 0)/\(saga.dayRingTotalDays ?? 7)"
                                : "\(saga.currentConfirmations)/\(saga.targetConfirmations) \(saga.dstChainLabel) blocks")
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                            Spacer()
                            if saga.etaP50Secs > 0 && !saga.horizon.isParked {
                                Text("ETA \(GlacierNumberFormatter.formatCountdown(seconds: saga.etaP50Secs))")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.signalInk)
                            }
                        }

                        if let reorg = saga.reorgNotice {
                            Text(reorg)
                                .glacierText(.label)
                                .foregroundStyle(theme.saffronInk)
                                .padding(GlacierSpacing.xs)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 6).fill(theme.saffronWash))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6)
                                        .strokeBorder(theme.saffronInk, lineWidth: theme.colorScheme == .light ? 1.5 : 1.0)
                                )
                        }

                        // Actions
                        VStack(spacing: GlacierSpacing.xs) {
                            if saga.opStackPhase != nil && saga.phase != .completed {
                                HStack(spacing: GlacierSpacing.xs) {
                                    Button("Advance OP step") {
                                        store.dispatch(.advanceOpStackWithdrawal(sagaId: saga.id))
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)

                                    Button("Schedule offline alert") {
                                        liveActivities.parkLongHorizonSagaWithNotification(saga)
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: GlacierTouchTargets.iosPt)
                                }
                            } else if saga.phase == .settledReserved {
                                Button {
                                    store.dispatch(.resimulateSagaWave1(sagaId: saga.id))
                                } label: {
                                    Text(saga.wave1ResimCompleted ? "Wave 1 re-sim passed (+\(saga.wave1DriftBps) bps)" : "Re-simulate Wave 1 in evm2")
                                        .glacierText(.label)
                                        .foregroundStyle(theme.ink)
                                        .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                                }
                                .buttonStyle(.plain)
                                .disabled(saga.wave1ResimCompleted)

                                Button {
                                    // Bind Review Desk strictly to this saga's finalized destination block & delivered amount (`P0-10`)!
                                    store.dispatch(.prepareSagaWave1Review(sagaId: saga.id))
                                } label: {
                                    Text("Review Wave 1 on Review Desk")
                                        .glacierText(.bodySemibold)
                                        .foregroundStyle(theme.onAction)
                                        .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.action))
                                }
                                .buttonStyle(.plain)
                                .disabled(!saga.wave1ResimCompleted || store.shell.operatingMode != .live)
                            } else {
                                HStack(spacing: GlacierSpacing.xs) {
                                    Button(saga.horizon.isParked ? "Park to Widget" : "Pin to Dynamic Island") {
                                        if saga.horizon.isParked {
                                            liveActivities.parkLongHorizonSagaWithNotification(saga)
                                        } else {
                                            liveActivities.startOrUpdateSaga(saga, redacted: store.shell.privacyMode.isRedacted)
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .frame(minHeight: GlacierTouchTargets.iosPt)

                                    #if DEBUG || HPM_ALLOW_TEST_HARNESS
                                    if saga.phase == .destObservedUnfinalized {
                                        Button("Reorg check") {
                                            store.dispatch(.simulateSagaReorg(sagaId: saga.id))
                                        }
                                        .buttonStyle(.bordered)
                                        .frame(minHeight: GlacierTouchTargets.iosPt)
                                    }
                                    #endif
                                }
                            }
                        }
                    }
                    .padding(GlacierSpacing.md)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth))
                }
            }
            .padding(GlacierSpacing.md)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }
}
