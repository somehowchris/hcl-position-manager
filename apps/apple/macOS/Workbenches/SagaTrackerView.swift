import HpmGlacierKit
import SwiftUI

/// macOS Cross-Chain Bridge Saga Tracker (`hpm.saga.*`, NAT-006 / Fable 5.2 C9).
/// - Tracks standard bridges (Wave 0 -> Transit -> Finality -> Wave 1 Mandatory Fresh REVM Re-Sim -> Sealed).
/// - Models **OP Stack 3-step canonical withdrawals** (`Initiate -> Prove -> Finalize` + `ProofInvalidated`).
/// - Displays **`< 7h30m` (`27,000s`) ActivityKit self-parking** status + Widget day-ring progress so multi-day
///   waits park gracefully ahead of Apple's 8-hour OS kill limit!
/// - Confirms active bridge USDC remains transparently counted in portfolio Net Realizable.
struct SagaTrackerView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    private let stageNames = ["Wave 0", "Transit", "Finality", "Wave 1 Gate", "Sealed"]
    private let opSteps: [OpStackWithdrawalPhase] = [.initiate, .prove, .finalize]

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.lg) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Cross-chain sagas")
                            .glacierText(.pageTitle)
                            .foregroundStyle(theme.ink)
                        Text("RPC-only ArrivalVerifier tracking · Wave 1 ALWAYS pauses for fresh local evm2 re-simulation.")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                    StatusPillView(
                        symbol: .bridgeAttested,
                        label: "In transit: \(store.shell.privacyMode.isRedacted ? "••••" : store.fleet.inTransitUsdcDisplay)",
                        compact: true
                    )
                }

                if store.sagas.activeSagas.isEmpty {
                    Text(
                        store.shell.operatingMode == .offlineUnconfigured
                            ? "Connect a local hpm serve node to track active cross-chain bridge sagas."
                            : "No active cross-chain bridge sagas."
                    )
                    .glacierText(.body)
                    .foregroundStyle(theme.ink3)
                    .padding(GlacierSpacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
                }

                ForEach(store.sagas.activeSagas) { saga in
                    VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(saga.displayRouteLabel(redacted: store.shell.privacyMode.isRedacted))
                                    .glacierText(.title)
                                    .foregroundStyle(theme.ink)
                                Text("Saga \(saga.id) · \(saga.bridgeProtocol) · Delivered: \(store.shell.privacyMode.isRedacted ? "••••" : saga.deliveredAmountDisplay)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink3)
                            }
                            Spacer()
                            HStack(spacing: GlacierSpacing.xs) {
                                StatusPillView(
                                    symbol: saga.horizon.isParked ? .queued : .live,
                                    label: saga.horizon.statusBadge,
                                    compact: true
                                )
                                StatusPillView(
                                    symbol: sagaSymbol(saga.phase),
                                    label: saga.phase.rawValue,
                                    compact: true
                                )
                            }
                        }

                        // OP Stack 3-signature withdrawal track OR standard 5-stage PearlChain
                        if let opPhase = saga.opStackPhase {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 0) {
                                    ForEach(Array(opSteps.enumerated()), id: \.offset) { idx, step in
                                        let isInvalidated = (opPhase == .proofInvalidated && step == .prove)
                                        let done = (idx < opPhase.stepIndex && !isInvalidated) || saga.phase == .completed
                                        let current = (idx == opPhase.stepIndex && saga.phase != .completed)
                                        VStack(spacing: 6) {
                                            GlacierStatusGlyphView(
                                                isInvalidated ? .critical : (done ? .finalSealed : (current ? .bridgeAttested : .notStarted)),
                                                size: 18
                                            )
                                            Text(isInvalidated ? "Re-prove" : step.shortLabel)
                                                .glacierText(.axisTick)
                                                .foregroundStyle(isInvalidated ? theme.garnetInk : (current ? theme.ink : theme.ink3))
                                        }
                                        .frame(minWidth: 96)
                                        .accessibilityIdentifier(current ? "hpm.saga.bridge-checkpoint" : "hpm.saga.op-\(idx)")

                                        if idx < opSteps.count - 1 {
                                            Rectangle()
                                                .fill(done ? theme.lagoonMark : theme.lineHair)
                                                .frame(height: 2)
                                                .padding(.bottom, 18)
                                        }
                                    }
                                }
                                .accessibilityIdentifier("hpm.saga.pearl-chain")

                                Text(opPhase.actionHint)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(opPhase == .proofInvalidated ? theme.garnetInk : theme.ink2)

                                if let curDay = saga.dayRingCurrentDay, let totalDays = saga.dayRingTotalDays {
                                    HStack(spacing: GlacierSpacing.xs) {
                                        Text("Widget day-ring: Day \(curDay) of \(totalDays)")
                                            .glacierText(.labelSemibold)
                                            .foregroundStyle(theme.signalInk)
                                        ProgressView(value: Double(curDay), total: Double(max(1, totalDays)))
                                            .tint(theme.signalInk)
                                        Text("Parked < 7h30m")
                                            .glacierText(.axisTick)
                                            .foregroundStyle(theme.ink3)
                                    }
                                    .padding(GlacierSpacing.xs)
                                    .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.signalWash))
                                }
                            }
                        } else {
                            // Standard Horizontal PearlChain (SPEC-17 §1.3 A #4)
                            HStack(spacing: 0) {
                                ForEach(0..<stageNames.count, id: \.self) { idx in
                                    let completed = idx < saga.phase.index || saga.phase == .completed
                                    let current = idx == saga.phase.index && saga.phase != .completed
                                    VStack(spacing: 6) {
                                        GlacierStatusGlyphView(
                                            completed ? .finalSealed : (current ? .bridgeAttested : .notStarted),
                                            size: 18
                                        )
                                        Text(stageNames[idx])
                                            .glacierText(.axisTick)
                                            .foregroundStyle(current ? theme.ink : theme.ink3)
                                    }
                                    .frame(minWidth: 74)
                                    .accessibilityIdentifier(current ? "hpm.saga.bridge-checkpoint" : "hpm.saga.stage-\(idx)")

                                    if idx < stageNames.count - 1 {
                                        Rectangle()
                                            .fill(idx < saga.phase.index ? theme.lagoonMark : theme.lineHair)
                                            .frame(height: 2)
                                            .padding(.bottom, 18)
                                    }
                                }
                            }
                            .padding(.vertical, GlacierSpacing.xs)
                            .accessibilityIdentifier("hpm.saga.pearl-chain")
                        }

                        // Self-parking notice for >45m / >7h30m bridges
                        if saga.horizon.isParked {
                            Text(saga.horizon.detailNote)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                        }

                        // Confirmation depth bar
                        if saga.opStackPhase == nil {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("ArrivalVerifier finality · \(saga.currentConfirmations) / \(saga.targetConfirmations) \(saga.dstChainLabel) blocks")
                                        .glacierText(.label)
                                        .foregroundStyle(theme.ink2)
                                    Spacer()
                                    if saga.etaP50Secs > 0 {
                                        Text("ETA p50 \(GlacierNumberFormatter.formatCountdown(seconds: saga.etaP50Secs)) · p95 \(GlacierNumberFormatter.formatCountdown(seconds: saga.etaP95Secs))")
                                            .glacierText(.hash)
                                            .foregroundStyle(theme.signalInk)
                                    }
                                }
                                ProgressView(
                                    value: Double(saga.currentConfirmations),
                                    total: Double(max(1, saga.targetConfirmations))
                                )
                                .tint(saga.phase == .completed ? theme.lagoonMark : theme.signalInk)
                            }
                        }

                        if let reorg = saga.reorgNotice {
                            HStack(spacing: GlacierSpacing.xs) {
                                GlacierStatusGlyphView(.caution, size: 15)
                                Text(reorg)
                                    .glacierText(.body)
                                    .foregroundStyle(theme.saffronInk)
                            }
                            .padding(GlacierSpacing.sm)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.saffronWash))
                            .overlay(
                                RoundedRectangle(cornerRadius: GlacierRadius.input)
                                    .strokeBorder(
                                        theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder,
                                        lineWidth: theme.colorScheme == .light ? 1.5 : 1.0
                                    )
                            )
                        }

                        // Checkpoints list
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(saga.checkpoints.enumerated()), id: \.offset) { idx, cp in
                                HStack(spacing: 8) {
                                    Text("\(idx + 1).")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                    Text(cp)
                                        .glacierText(.body)
                                        .foregroundStyle(theme.ink2)
                                }
                            }
                        }

                        // Interactive state-machine controls (honors NAT-006 mandatory Wave-1 re-sim & P0-10 Saga-bound Review!)
                        HStack(spacing: GlacierSpacing.xs) {
                            if let opPhase = saga.opStackPhase, saga.phase != .completed {
                                Button(opPhase == .proofInvalidated ? "Re-prove root (L1)" : "Advance OP Stack step") {
                                    store.dispatch(.advanceOpStackWithdrawal(sagaId: saga.id))
                                }
                                .buttonStyle(.bordered)

                                #if DEBUG || HPM_ALLOW_TEST_HARNESS
                                if opPhase != .proofInvalidated {
                                    Button("Simulate ProofInvalidated") {
                                        store.dispatch(.invalidateOpStackProof(sagaId: saga.id))
                                        GlacierHaptics.shared.play(.sentinelWarning, disabled: store.testConfig.disableMotion)
                                    }
                                    .buttonStyle(.bordered)
                                }
                                #endif
                            } else if saga.phase == .settledReserved {
                                Button(saga.wave1ResimCompleted ? "Wave 1 re-simulated (+\(saga.wave1DriftBps) bps)" : "Re-simulate Wave 1 in evm2") {
                                    store.dispatch(.resimulateSagaWave1(sagaId: saga.id))
                                }
                                .buttonStyle(.bordered)
                                .disabled(saga.wave1ResimCompleted)

                                let wave1Blocked = !saga.wave1ResimCompleted || store.shell.operatingMode.isReadOnly
                                Button {
                                    store.dispatch(.prepareSagaWave1Review(sagaId: saga.id))
                                    GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                                } label: {
                                    Text("Review Wave 1 External Handoff")
                                        .glacierText(.labelSemibold)
                                        .foregroundStyle(wave1Blocked ? theme.ink3 : theme.onAction)
                                        .padding(.horizontal, 12)
                                        .frame(minHeight: 32)
                                        .background(
                                            RoundedRectangle(cornerRadius: GlacierRadius.badge)
                                                .fill(wave1Blocked ? theme.well : theme.action)
                                        )
                                }
                                .buttonStyle(.plain)
                                .disabled(wave1Blocked)
                            } else if saga.phase != .completed {
                                #if DEBUG || HPM_ALLOW_TEST_HARNESS
                                Button("Advance checkpoint") {
                                    store.dispatch(.simulateSagaAdvance(sagaId: saga.id))
                                }
                                .buttonStyle(.bordered)
                                #endif
                            }

                            #if DEBUG || HPM_ALLOW_TEST_HARNESS
                            if saga.opStackPhase == nil && saga.phase == .destObservedUnfinalized {
                                Button("Inject dest reorg rollback") {
                                    store.dispatch(.simulateSagaReorg(sagaId: saga.id))
                                    GlacierHaptics.shared.play(.sentinelWarning, disabled: store.testConfig.disableMotion)
                                }
                                .buttonStyle(.bordered)
                            }
                            #endif
                        }
                    }
                    .padding(GlacierSpacing.md)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth))
                    .onTapGesture {
                        store.dispatch(.selectSaga(saga.id))
                    }
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }

    private func sagaSymbol(_ phase: SagaPhase) -> GlacierSymbol {
        switch phase {
        case .wave0Pending: return .live
        case .sourceConfirmed: return .bridgePending
        case .destObservedUnfinalized: return .bridgeAttested
        case .settledReserved, .recoverableCustodyHold: return .awaitingApproval
        case .wave1Approved: return .succeeded
        case .completed: return .finalSealed
        }
    }
}
