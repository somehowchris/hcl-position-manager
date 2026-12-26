import HpmGlacierKit
import SwiftUI

/// macOS ExEx Sentinel Shield Console (`hpm.sentinel.*`, 3:14 AM Triage Hierarchy — Fable 5.2 Sample 5).
/// - Surfaces `PipelineHeartbeatPill` (`"Alert pipeline healthy"` vs `"Not being watched"`).
/// - Renders quiet `OvernightSummary` card for Guardian-handled events (`wake_on_handled_guardian = false`).
/// - Active alerts keep **`<= 4` chunks above the fold**:
///   1. Plain-English verdict + currency at risk BEFORE basis points
///   2. Unambiguous `whoMustAct` badge (`Guardian Handled` / `Guardian In Flight` / `You Must Act` / `Co-Sign Needed`)
///   3. Single calm primary action (`theme.action` / `theme.onAction`)
///   4. Secondary non-cancelling `1 position · 1h` Pause (`PolicyPauseCapability`)
/// - Moves deep forensic `protection_math` & ONNX Tier B trace into a calm collapsible disclosure below the fold.
struct SentinelShieldView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.lg) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Sentinel shield")
                            .glacierText(.pageTitle)
                            .foregroundStyle(theme.ink)
                        Text("Live local Reth / Nitro ExEx monitoring across 4 chains · Disarm-only 1-position pause.")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                    PipelineHeartbeatPill(heartbeat: store.sentinel.pipelineHeartbeat)
                }

                // Quiet Overnight Guardian summary (default: zero 3 AM wakeups when Guardian already succeeded)
                if let overnight = store.sentinel.overnightSummary {
                    HStack(spacing: GlacierSpacing.sm) {
                        GlacierStatusGlyphView(.finalSealed, size: 16, color: theme.lagoonInk)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(overnight.headline)
                                .glacierText(.bodySemibold)
                                .foregroundStyle(theme.ink)
                            Text(overnight.detail)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                        }
                        Spacer()
                        Text("Quiet morning digest")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.lagoonInk)
                    }
                    .padding(GlacierSpacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.lagoonWash))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
                }

                // Active threats — 3:14 AM Triage (`<= 4` chunks above the fold!)
                if store.sentinel.threats.isEmpty {
                    Text(
                        store.shell.operatingMode == .offlineUnconfigured
                            ? "Connect a local hpm serve node to stream live ExEx Sentinel alerts."
                            : "No active Sentinel threats across monitored chains."
                    )
                    .glacierText(.body)
                    .foregroundStyle(theme.ink3)
                    .padding(GlacierSpacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: 1))
                }

                ForEach(store.sentinel.threats) { threat in
                    let isCritical = threat.severity >= 3 && threat.whoMustAct.requiresUserAction
                    VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                        // Chunk 1 & 2: Unambiguous Who-Must-Act badge + Currency BEFORE bps + Plain-English verdict
                        HStack(alignment: .top, spacing: GlacierSpacing.sm) {
                            GlacierStatusGlyphView(threat.whoMustAct.symbol, size: 22)
                                .padding(.top, 2)
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: GlacierSpacing.xs) {
                                    StatusPillView(
                                        symbol: threat.whoMustAct.symbol,
                                        label: threat.whoMustAct.rawValue,
                                        compact: true
                                    )
                                    Text(threat.chainName)
                                        .glacierText(.hash)
                                        .foregroundStyle(theme.ink2)
                                }
                                // Currency at risk BEFORE basis points
                                PrivacyRedactedText(
                                    threat.atRiskDisplay,
                                    redacted: store.shell.privacyMode.isRedacted,
                                    role: .figure,
                                    color: isCritical ? theme.garnetInk : theme.ink
                                )
                                Text(threat.plainVerdict)
                                    .glacierText(.bodyLg)
                                    .foregroundStyle(theme.ink)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                        }

                        // Chunk 3 & 4: Incident-bound Review CTA (`P0-10`) + clock-isolated 1-position x 1h Pause (`P1-08`)
                        MacSentinelThreatActionRow(store: store, threat: threat)

                        // Deep forensic math & ONNX class distribution tucked cleanly below the fold
                        DisclosureGroup("Forensic evidence · \(threat.triggerKind) (\u{0394}L \(GlacierNumberFormatter.formatBps(threat.deltaLossBps, locale: store.shell.locale)))") {
                            VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                                HStack(spacing: GlacierSpacing.xl) {
                                    mathMetric("Counterfactual \u{0394}L", GlacierNumberFormatter.formatBps(threat.deltaLossBps, locale: store.shell.locale))
                                    mathMetric("Exit cost", GlacierNumberFormatter.formatBps(threat.exitCostBps, locale: store.shell.locale))
                                    mathMetric("Margin", "\(threat.tierMarginBps) bps")
                                    mathMetric("GuardV2", "\(threat.guardV2AddressShort) · \(threat.guardV2Selector)")
                                    mathMetric("Custody mode", threat.custodyTierLabel)
                                }
                                .padding(GlacierSpacing.sm)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))

                                ForEach(threat.classScores) { score in
                                    HStack(spacing: GlacierSpacing.sm) {
                                        Text(score.label)
                                            .glacierText(.hash)
                                            .foregroundStyle(theme.ink)
                                            .frame(width: 140, alignment: .leading)
                                        ProgressView(value: Double(score.probabilityBps), total: 10_000)
                                            .tint(score.probabilityBps >= 5_000 ? theme.garnetMark : theme.slateMark)
                                        Text("\(score.probabilityBps / 100).\(score.probabilityBps % 100 / 10)%")
                                            .glacierText(.hash)
                                            .foregroundStyle(theme.ink)
                                            .frame(width: 56, alignment: .trailing)
                                    }
                                }
                            }
                            .padding(.top, GlacierSpacing.xs)
                        }
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                    }
                    .padding(GlacierSpacing.md)
                    .background(
                        RoundedRectangle(cornerRadius: GlacierRadius.card)
                            .fill(isCritical ? theme.garnetWash : theme.saffronWash)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: GlacierRadius.card)
                            .strokeBorder(
                                isCritical ? theme.garnetInk : (theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder),
                                lineWidth: isCritical ? 2.0 : (theme.colorScheme == .light ? 1.5 : 1.0)
                            )
                    )
                    .accessibilityIdentifier("hpm.sentinel.threat-alert")
                }

                // 4-Chain ExEx liveness strip (`hpm.sentinel.shield-card`)
                VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                    Text("Local ExEx chain feeds")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: GlacierSpacing.sm)], spacing: GlacierSpacing.sm) {
                        ForEach(store.sentinel.feeds) { feed in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    GlacierStatusGlyphView(feed.symbol, size: 14)
                                    Text(feed.chainName)
                                        .glacierText(.bodyMedium)
                                        .foregroundStyle(theme.ink)
                                    Spacer()
                                    Text(feed.cadenceLabel)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.signalInk)
                                }
                                Text(GlacierNumberFormatter.formatBlockPin(feed.latestBlock, locale: store.shell.locale))
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink)
                                Text("\(feed.feedMode) · \(feed.latencyMs) ms")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink3)
                            }
                            .padding(GlacierSpacing.sm)
                            .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                            .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
                        }
                    }
                }
                .padding(.top, GlacierSpacing.xs)
                .glacierHairlineTop()
                .accessibilityIdentifier("hpm.sentinel.shield-card")

                // Rolling 24h anti-bait griefing budget gauge
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Rolling 24h anti-bait budget")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                        Spacer()
                        Text("\(store.sentinel.griefingBudgetUsedBps) / \(store.sentinel.griefingBudgetCapBps) bps used")
                            .glacierText(.hash)
                            .foregroundStyle(theme.ink)
                    }
                    ProgressView(
                        value: Double(store.sentinel.griefingBudgetUsedBps),
                        total: Double(max(1, store.sentinel.griefingBudgetCapBps))
                    )
                    .tint(theme.lagoonMark)
                }
                .padding(.top, GlacierSpacing.xs)
                .glacierHairlineTop()
            }
            .padding(GlacierSpacing.lg)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }

    private func mathMetric(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
            Text(value)
                .glacierText(.hash)
                .foregroundStyle(theme.ink)
        }
    }
}

/// Clock-isolated leaf view for Sentinel threat actions + 1h pause countdown so `SentinelShieldView`
/// only observes `store.clock` when a confirmed pause timer is actively counting down.
private struct MacSentinelThreatActionRow: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let threat: SentinelThreatEvent

    var body: some View {
        let needsClock: Bool = {
            if case .pausedConfirmed = store.sentinel.pauseStates[threat.policyId] { return true }
            return store.sentinel.pausedPolicies[threat.policyId] != nil
        }()
        let nowMs: UInt64 = needsClock ? store.clockUnixMs : 0
        let pauseState = store.sentinel.pauseState(for: threat.policyId, nowUnixMs: nowMs)
        let isPaused = pauseState.isPausedConfirmed(at: nowMs)
        let isPendingPause = pauseState.isPendingConfirmation

        return VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
            HStack(spacing: GlacierSpacing.sm) {
                Button {
                    if threat.whoMustAct.requiresUserAction {
                        store.dispatch(.prepareSentinelExit(eventId: threat.id))
                    } else {
                        store.dispatch(.selectSentinelThreat(threat.id))
                        store.dispatch(.selectRoute(.sagas))
                    }
                } label: {
                    Text(threat.whoMustAct.requiresUserAction ? "Prepare unsigned exit" : "Inspect settlement")
                        .glacierText(.bodySemibold)
                        .foregroundStyle(theme.onAction)
                        .padding(.horizontal, 16)
                        .frame(minHeight: 38)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.action))
                }
                .buttonStyle(.plain)

                Button {
                    store.dispatch(
                        .pauseAutomationPolicy(
                            policyId: threat.policyId,
                            positionId: threat.positionId,
                            durationSecs: PolicyPauseCapability.defaultDurationSecs
                        )
                    )
                    GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                } label: {
                    Text(
                        isPaused || isPendingPause
                            ? pauseState.statusLabel(nowUnixMs: nowMs)
                            : "Pause 1 position · 1h"
                    )
                    .glacierText(.label)
                    .foregroundStyle((isPaused || isPendingPause) ? theme.ink3 : theme.ink)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 38)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineControl, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(isPaused || isPendingPause)
                .help("Stops future automated legs for \(threat.positionId) only (1h auto-resume). Never cancels an already-sent transaction.")
                .accessibilityIdentifier("hpm.sentinel.pause-policy-btn")

                Button(threat.acknowledged ? "Acknowledged" : "Acknowledge") {
                    store.dispatch(.acknowledgeSentinelThreat(threat.id))
                }
                .glacierText(.label)
                .foregroundStyle(theme.ink2)
                .buttonStyle(.plain)
                .disabled(threat.acknowledged)
                .padding(.leading, 4)

                Spacer()
            }

            if case let .failed(reason) = pauseState {
                Text("Pause request failed: \(reason)")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.garnetInk)
            } else {
                Text("Pause applies to \(threat.positionId) for 1 hour after backend confirmation (auto-resumes). In-flight rescue transactions are never cancelled.")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
            }
        }
    }
}
