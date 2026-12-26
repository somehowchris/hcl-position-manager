import HpmGlacierKit
import SwiftUI

/// iOS/iPadOS **3:14 AM Sentinel Triage** screen (`hpm.sentinel.*`, Fable 5.2 Sample 5).
/// Keeps **`<= 4` chunks above the fold**:
/// 1. Plain-English verdict + currency at risk BEFORE bps
/// 2. Unambiguous `whoMustAct` badge (`Guardian Handled` vs `You Must Act` vs `Co-Sign Needed`)
/// 3. Calm primary CTA (`theme.action` / `theme.onAction`)
/// 4. Secondary non-cancelling `1 position · 1h` Pause (`PolicyPauseCapability`)
/// Plus `PipelineHeartbeatPill` (`"Alert pipeline healthy"` / `"Not being watched"`) and quiet `OvernightSummary`.
struct IOSSentinelScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let liveActivities: LiveActivityManager

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.md) {
                // Alert-pipeline heartbeat pill (silence never masquerades as safety!)
                HStack {
                    PipelineHeartbeatPill(heartbeat: store.sentinel.pipelineHeartbeat)
                    Spacer()
                }

                // Quiet Overnight Guardian digest (default: zero 3 AM wakeups when handled)
                if let overnight = store.sentinel.overnightSummary {
                    HStack(alignment: .top, spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(.finalSealed, size: 15, color: theme.lagoonInk)
                            .padding(.top, 2)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(overnight.headline)
                                .glacierText(.labelSemibold)
                                .foregroundStyle(theme.ink)
                            Text(overnight.detail)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                        }
                    }
                    .padding(GlacierSpacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.lagoonWash))
                }

                // Active threats — strictly <= 4 calm chunks above the fold
                ForEach(store.sentinel.threats) { threat in
                    let isCritical = threat.severity >= 3 && threat.whoMustAct.requiresUserAction
                    VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                        // Chunk 1: Unambiguous Who-Must-Act badge
                        HStack {
                            StatusPillView(
                                symbol: threat.whoMustAct.symbol,
                                label: threat.whoMustAct.rawValue,
                                compact: true
                            )
                            Spacer()
                            Text(threat.chainName)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                        }

                        // Chunk 2: Currency BEFORE bps + plain-English verdict
                        PrivacyRedactedText(
                            threat.atRiskDisplay,
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .figure,
                            color: isCritical ? theme.garnetInk : theme.ink
                        )
                        Text(threat.plainVerdict)
                            .glacierText(.body)
                            .foregroundStyle(theme.ink)
                            .fixedSize(horizontal: false, vertical: true)

                        // Chunk 3: Incident-bound Review Desk preparation (`P0-10`, `P1-07`)
                        Button {
                            store.dispatch(.prepareSentinelExit(eventId: threat.id))
                        } label: {
                            Text(threat.whoMustAct.requiresUserAction ? "Prepare unsigned exit" : "Inspect settlement")
                                .glacierText(.bodySemibold)
                                .foregroundStyle(theme.onAction)
                                .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.action))
                        }
                        .buttonStyle(.plain)

                        // Chunk 4: Secondary non-cancelling 1-position x 1h Pause + Pin Island (`P1-08`, clock-isolated)
                        IOSSentinelPauseActionRow(
                            store: store,
                            liveActivities: liveActivities,
                            threat: threat
                        )

                        Text("1h pause auto-resumes for \(threat.positionId) only; never cancels an in-flight tx.")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)

                        // Forensic details tucked below the fold
                        DisclosureGroup("Forensic details · \u{0394}L \(GlacierNumberFormatter.formatBps(threat.deltaLossBps, locale: store.shell.locale))") {
                            VStack(alignment: .leading, spacing: 4) {
                                triageRow("Trigger", threat.triggerKind)
                                triageRow("Counterfactual \u{0394}L", GlacierNumberFormatter.formatBps(-threat.deltaLossBps, locale: store.shell.locale))
                                triageRow("Exit cost", GlacierNumberFormatter.formatBps(threat.exitCostBps, locale: store.shell.locale))
                                triageRow("GuardV2", "\(threat.guardV2AddressShort) · \(threat.guardV2Selector)")
                                triageRow("Custody mode", threat.custodyTierLabel)
                                Divider().overlay(theme.lineHair)
                                ForEach(threat.callFrames) { frame in
                                    Text("[\(frame.id)] \(frame.targetLabel) · \(frame.note)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(frame.isHighlightedTopFrame ? theme.garnetInk : theme.ink2)
                                }
                            }
                            .padding(.top, 4)
                        }
                        .glacierText(.label)
                        .foregroundStyle(theme.ink2)
                        .accessibilityIdentifier("hpm.sentinel.onnx-trace")
                    }
                    .padding(GlacierSpacing.md)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.card).fill(isCritical ? theme.garnetWash : theme.saffronWash))
                    .overlay(
                        RoundedRectangle(cornerRadius: GlacierRadius.card)
                            .strokeBorder(
                                isCritical ? theme.garnetInk : (theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder),
                                lineWidth: isCritical ? 2.0 : (theme.colorScheme == .light ? 1.5 : 1.0)
                            )
                    )
                    .accessibilityIdentifier("hpm.sentinel.threat-alert")
                }

                // 4-chain ExEx strip (`hpm.sentinel.shield-card`)
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: GlacierSpacing.xs) {
                    ForEach(store.sentinel.feeds) { feed in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                GlacierStatusGlyphView(feed.symbol, size: 13)
                                Text(feed.chainName)
                                    .glacierText(.label)
                                    .foregroundStyle(theme.ink)
                                    .lineLimit(1)
                            }
                            Text("\(feed.cadenceLabel) · \(feed.latencyMs) ms")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                        }
                        .padding(GlacierSpacing.sm)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.surface))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineHair, lineWidth: 1))
                    }
                }
                .accessibilityIdentifier("hpm.sentinel.shield-card")
            }
            .padding(GlacierSpacing.md)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }

    private func triageRow(_ key: String, _ val: String) -> some View {
        HStack {
            Text(key).glacierText(.axisTick).foregroundStyle(theme.ink3)
            Spacer()
            Text(val).glacierText(.hash).foregroundStyle(theme.ink).lineLimit(1)
        }
    }
}

/// Clock-isolated leaf view for iOS Sentinel pause countdown so `IOSSentinelScreen` does not
/// subscribe to `store.clock` unless a confirmed 1h pause is actively counting down.
private struct IOSSentinelPauseActionRow: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let liveActivities: LiveActivityManager
    let threat: SentinelThreatEvent

    var body: some View {
        let needsClock: Bool = {
            if case .pausedConfirmed = store.sentinel.pauseStates[threat.policyId] { return true }
            return store.sentinel.pausedPolicies[threat.policyId] != nil
        }()
        let nowMs: UInt64 = needsClock ? store.clockUnixMs : 0
        let pauseState = store.sentinel.pauseState(for: threat.policyId, nowUnixMs: nowMs)
        let isBusyOrPaused = pauseState.isPendingConfirmation || pauseState.isPausedConfirmed(at: nowMs)

        return VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
            HStack(spacing: GlacierSpacing.xs) {
                Button(isBusyOrPaused
                    ? pauseState.statusLabel(nowUnixMs: nowMs)
                    : "Pause 1 pos · 1h") {
                    store.dispatch(.pauseAutomationPolicy(
                        policyId: threat.policyId,
                        positionId: threat.positionId,
                        durationSecs: PolicyPauseCapability.defaultDurationSecs
                    ))
                    GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
                }
                .buttonStyle(.bordered)
                .frame(maxWidth: .infinity, minHeight: GlacierTouchTargets.iosPt)
                .disabled(isBusyOrPaused)
                .accessibilityIdentifier("hpm.sentinel.pause-policy-btn")
                .accessibilityHint("Pauses future automated legs for \(threat.positionId) for 1 hour. Never cancels an in-flight transaction.")

                Button("Pin Island") {
                    liveActivities.startOrUpdateSentinel(threat, redacted: store.shell.privacyMode.isRedacted)
                }
                .buttonStyle(.bordered)
                .frame(minHeight: GlacierTouchTargets.iosPt)
            }

            if case let .failed(reason) = pauseState {
                Text("Pause failed: \(reason)")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.garnetInk)
            }
        }
    }
}
