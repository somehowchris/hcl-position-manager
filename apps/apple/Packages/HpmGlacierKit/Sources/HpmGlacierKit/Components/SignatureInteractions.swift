import Observation
import SwiftUI
#if os(iOS) && canImport(UIKit)
import UIKit
#endif

// MARK: - Signature Blueprint #1: The Latch (Seal Draw -> CCW Live TTL Countdown -> Incremental Re-Seal)

/// "The Latch" — unified certificate seal & live wall-clock TTL ring (Fable 5.2 / SPEC-16 §6.1).
/// 1. Draws clockwise in `340ms` (`timingCurve(0.33, 0, 0.25, 1)`).
/// 2. Pulses stroke width `1.5 -> 2.0 -> 1.5pt` over `120ms` synced to `CoreHaptics` transient at `t = 340ms`.
/// 3. Seamlessly becomes the live wall-clock TTL countdown, un-drawing **counterclockwise** as time depletes
///    (shifts to `saffronMark` + `1.5pt` `saffronInk` contrast at `<= 20s`; open/dim garnet at `0s`).
/// 4. Re-simulating closes ONLY the open gap in `120ms + 220ms * gapFraction`, suppressing duplicate
///    seal haptics within `10s`.
/// 5. Deterministic static render under `accessibilityReduceMotion`, `HPM_TEST_DISABLE_MOTION=1`, or `forcedPhase`.
public struct TheLatchRingView: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.glacierDisableMotion) private var disableMotion
    @Environment(\.glacierMotionPhase) private var forcedPhase

    public let sealSequence: Int
    public let remainingSeconds: Int
    public let totalSeconds: Int
    public let tint: Color?
    public let size: CGFloat
    public let onDarkField: Bool

    @State private var ringTrim: CGFloat = 1.0
    @State private var strokeWidthPt: CGFloat = GlacierMotion.latchBaseStrokePt
    @State private var isSealing: Bool = false
    @State private var lastObservedFraction: Double = 1.0
    @State private var sealTask: Task<Void, Never>?

    public init(
        sealSequence: Int,
        remainingSeconds: Int = 98,
        totalSeconds: Int = 120,
        tint: Color? = nil,
        size: CGFloat = 44,
        onDarkField: Bool = false
    ) {
        self.sealSequence = sealSequence
        self.remainingSeconds = remainingSeconds
        self.totalSeconds = max(1, totalSeconds)
        self.tint = tint
        self.size = size
        self.onDarkField = onDarkField
    }

    private var ttlBand: TtlBand {
        TtlBand.from(remainingSeconds: remainingSeconds)
    }

    private var targetTtlFraction: CGFloat {
        if remainingSeconds <= 0 { return 0.0 }
        return min(1.0, max(0.0, CGFloat(remainingSeconds) / CGFloat(max(1, totalSeconds))))
    }

    private var effectiveTrim: CGFloat {
        if let forcedPhase {
            return CGFloat(min(max(forcedPhase, 0.0), 1.0))
        }
        if reduceMotion || disableMotion {
            return targetTtlFraction
        }
        return ringTrim
    }

    private var activeStrokeColor: Color {
        switch ttlBand {
        case .expired:
            let garnet = onDarkField ? GlacierRawTokens.Dark.garnetInk.displayP3Color : theme.garnetInk
            return garnet.opacity(0.75)
        case .warning:
            if theme.isCvdPlus { return onDarkField ? theme.onGlacierField : theme.ink }
            return onDarkField ? GlacierRawTokens.Dark.saffronMark.displayP3Color : theme.saffronMark
        case .nominal:
            if let tint { return tint }
            return onDarkField ? theme.onGlacierField : theme.signalInk
        }
    }

    private var needsLightSaffronOutline: Bool {
        ttlBand == .warning && !onDarkField && theme.colorScheme == .light && !theme.isCvdPlus
    }

    private var centerGlyph: GlacierSymbol {
        switch ttlBand {
        case .expired: return .critical
        case .warning: return .caution
        case .nominal: return .finalSealed
        }
    }

    public var body: some View {
        ZStack {
            // Track ring (open/dim when expired at 0s)
            Circle()
                .stroke(
                    ttlBand == .expired
                        ? (onDarkField ? GlacierRawTokens.Dark.garnetInk.displayP3Color : theme.garnetInk).opacity(0.42)
                        : (onDarkField ? theme.onGlacierField.opacity(0.22) : theme.lineHair),
                    style: ttlBand == .expired
                        ? StrokeStyle(lineWidth: 1.25, dash: [3, 3])
                        : StrokeStyle(lineWidth: 1.25)
                )

            // Mandatory 1.5pt saffronInk outer rim in Light mode when showing saffronMark
            if needsLightSaffronOutline && effectiveTrim > 0 {
                Circle()
                    .trim(from: 0, to: effectiveTrim)
                    .stroke(
                        theme.saffronInk,
                        style: StrokeStyle(lineWidth: strokeWidthPt + 1.5, lineCap: .round)
                    )
                    .rotationEffect(.degrees(-90))
            }

            // Primary Latch ring: draws clockwise on seal, un-draws counterclockwise as TTL depletes
            Circle()
                .trim(from: 0, to: effectiveTrim)
                .stroke(
                    activeStrokeColor,
                    style: StrokeStyle(lineWidth: strokeWidthPt, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))

            GlacierStatusGlyphView(
                centerGlyph,
                size: size * 0.44,
                color: ttlBand == .warning && !onDarkField && theme.colorScheme == .light
                    ? theme.saffronInk
                    : activeStrokeColor
            )
            .opacity(ttlBand == .expired ? 0.65 : (effectiveTrim > 0.15 ? 1.0 : 0.45))
        }
        .frame(width: size, height: size)
        .onAppear {
            ringTrim = targetTtlFraction
            lastObservedFraction = Double(targetTtlFraction)
        }
        .onChange(of: remainingSeconds) { _, _ in
            guard !isSealing else { return }
            let next = targetTtlFraction
            lastObservedFraction = Double(next)
            if reduceMotion || disableMotion || forcedPhase != nil {
                ringTrim = next
            } else {
                withAnimation(.linear(duration: 0.95)) {
                    ringTrim = next
                }
            }
        }
        .onChange(of: sealSequence) { oldVal, newVal in
            guard newVal != oldVal else { return }
            sealTask?.cancel()
            sealTask = nil
            guard forcedPhase == nil, !reduceMotion, !disableMotion else {
                isSealing = false
                ringTrim = targetTtlFraction
                strokeWidthPt = GlacierMotion.latchBaseStrokePt
                lastObservedFraction = Double(targetTtlFraction)
                return
            }

            let isInitialDraw = (oldVal <= 0 || lastObservedFraction <= 0.01)
            let gapFraction = isInitialDraw ? 1.0 : min(max(1.0 - lastObservedFraction, 0.0), 1.0)
            let drawDuration = isInitialDraw
                ? Double(GlacierMotion.latchDrawDurationMs) / 1000.0
                : GlacierMotion.latchResealDurationSeconds(gapFraction: gapFraction)
            let drawAnim = isInitialDraw
                ? GlacierMotion.latchDrawAnimation
                : GlacierMotion.latchResealAnimation(gapFraction: gapFraction)

            isSealing = true
            strokeWidthPt = GlacierMotion.latchBaseStrokePt
            if isInitialDraw {
                ringTrim = 0.0
            }
            withAnimation(drawAnim) {
                ringTrim = 1.0
            }

            // Sync haptic transient precisely to latch closure (suppressing duplicates within 10s).
            GlacierHaptics.shared.playLatchSealed(delaySeconds: drawDuration, disabled: disableMotion)

            let drawMs = Int((drawDuration * 1000.0).rounded())
            let halfPulseMs = GlacierMotion.latchPulseDurationMs / 2
            sealTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(drawMs))
                guard !Task.isCancelled else { return }
                withAnimation(.easeOut(duration: Double(halfPulseMs) / 1000.0)) {
                    strokeWidthPt = GlacierMotion.latchPeakStrokePt
                }
                try? await Task.sleep(for: .milliseconds(halfPulseMs))
                guard !Task.isCancelled else { return }
                withAnimation(.easeIn(duration: Double(halfPulseMs) / 1000.0)) {
                    strokeWidthPt = GlacierMotion.latchBaseStrokePt
                }
                isSealing = false
                lastObservedFraction = Double(targetTtlFraction)
                ringTrim = targetTtlFraction
                sealTask = nil
            }
        }
        .onDisappear {
            sealTask?.cancel()
            sealTask = nil
            isSealing = false
            strokeWidthPt = GlacierMotion.latchBaseStrokePt
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            ttlBand == .expired
                ? "Certificate expired"
                : "Simulation certificate latched, \(GlacierNumberFormatter.formatCountdown(seconds: remainingSeconds)) remaining"
        )
    }
}

// MARK: - Signature Blueprint #2: Hold to Arm (720ms continuous press, 6 x 120ms fingerprint chars)

/// Deliberate `720ms` Hold-to-Arm CTA (`Fable 5.2` / `SPEC-16 §6.1`).
/// - Continuous `720ms` press illuminates the **6 fingerprint characters** one per `120ms` with a rising
///   continuous `CHHapticPattern` (`I 0.15 -> 0.50`).
/// - Early release springs back **silently** (`motion.snappy`, zero failure buzz!).
/// - **Assistive-tech & keyboard bypass (WCAG 2.5.1 / 2.5.7):** When VoiceOver, Switch Control, or
///   hardware keyboard focus activates the control, executes as a standard accessible button click
///   with an explicit VoiceOver announcement of the wallet-visible hash and Plan ID.
/// - Strictly bound to fail-closed `SignGateState` (`theme.action` / `theme.onAction`).
public struct HoldToArmButton: View {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityVoiceOverEnabled) private var voiceOverEnabled
    @Environment(\.accessibilitySwitchControlEnabled) private var switchControlEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.glacierDisableMotion) private var disableMotion

    public let state: SignGateState
    public let title: String
    public let fingerprintHex6: String
    public let walletVisibleSummary: String?
    public let glowWinner: GlacierGlowClaimant?
    public let accessibilityId: String
    public let onDarkField: Bool
    public let onArmedComplete: () -> Void

    @State private var holdProgress: CGFloat = 0.0
    @State private var isPressing: Bool = false
    @State private var holdTask: Task<Void, Never>?
    @State private var buttonSize: CGSize = CGSize(width: 240, height: 48)
    @FocusState private var isKeyboardFocused: Bool

    public init(
        state: SignGateState,
        title: String = "Export unsigned payload",
        fingerprintHex6: String,
        walletVisibleSummary: String? = nil,
        glowWinner: GlacierGlowClaimant? = nil,
        accessibilityId: String = "hpm.review.export-cta",
        onDarkField: Bool = false,
        onArmedComplete: @escaping () -> Void
    ) {
        self.state = state
        self.title = title
        self.fingerprintHex6 = fingerprintHex6
        self.walletVisibleSummary = walletVisibleSummary
        self.glowWinner = glowWinner
        self.accessibilityId = accessibilityId
        self.onDarkField = onDarkField
        self.onArmedComplete = onArmedComplete
    }

    private var prefersDirectAccessibleActivation: Bool {
        // Expose single-press accessible confirmation for VoiceOver, Switch Control, Keyboard, and Reduce Motion (`P1-24`).
        voiceOverEnabled || switchControlEnabled || isKeyboardFocused || reduceMotion
    }

    private var normalizedChars: [Character] {
        Self.normalizeFingerprintChars(fingerprintHex6, count: GlacierMotion.holdToArmCharCount)
    }

    nonisolated static func normalizeFingerprintChars(_ raw: String, count: Int = GlacierMotion.holdToArmCharCount) -> [Character] {
        guard count > 0 else { return [] }
        let utf8 = raw.utf8
        var isAllAscii = true
        for byte in utf8 where byte >= 0x80 {
            isAllAscii = false
            break
        }
        if isAllAscii {
            var result: [Character] = []
            result.reserveCapacity(count)
            var idx = utf8.startIndex
            let end = utf8.endIndex
            while idx < end && result.count < count {
                let b = utf8[idx]
                if b == 0x30 { // '0'
                    let next = utf8.index(after: idx)
                    if next < end && utf8[next] == 0x78 { // 'x'
                        idx = utf8.index(after: next)
                        continue
                    }
                }
                let lower = (b >= 0x41 && b <= 0x5A) ? (b &+ 32) : b
                result.append(Character(UnicodeScalar(lower)))
                idx = utf8.index(after: idx)
            }
            while result.count < count {
                result.append("0")
            }
            return result
        }

        let cleaned = raw
            .replacingOccurrences(of: "0x", with: "")
            .lowercased()
        var result: [Character] = []
        result.reserveCapacity(count)
        for ch in cleaned.prefix(count) {
            result.append(ch)
        }
        while result.count < count {
            result.append("0")
        }
        return result
    }

    private var illuminatedCharCount: Int {
        let raw = Int((Double(holdProgress) * Double(GlacierMotion.holdToArmCharCount)).rounded(.down))
        return min(GlacierMotion.holdToArmCharCount, max(0, raw))
    }

    private var baseFill: Color {
        switch state {
        case .armed:
            // On always-dark velvet `glacierField`, use luminous parchment in BOTH schemes
            // (`16.96:1` Light / `14.06:1` Dark) so the primary CTA never collapses plum-on-plum!
            return onDarkField ? theme.onGlacierField : theme.action
        case .lockedHazard, .lockedExpired:
            return theme.garnetWash
        default:
            return onDarkField ? theme.onGlacierField.opacity(0.14) : theme.well
        }
    }

    private var foregroundInk: Color {
        switch state {
        case .armed:
            return onDarkField ? theme.glacierField : theme.onAction
        case .lockedHazard, .lockedExpired:
            return theme.garnetInk
        default:
            return onDarkField ? theme.onGlacierField.opacity(0.76) : theme.ink2
        }
    }

    private var borderStroke: Color {
        switch state {
        case .armed:
            if onDarkField {
                return theme.onGlacierField
            }
            return theme.colorScheme == .dark ? theme.signalCore.opacity(0.65) : theme.action
        case .lockedHazard, .lockedExpired:
            return theme.garnetInk
        default:
            return onDarkField ? theme.onGlacierField.opacity(0.45) : theme.lineControl
        }
    }

    private var controlHeight: CGFloat {
        #if os(macOS)
        return 42
        #else
        return 48
        #endif
    }

    public var body: some View {
        let corner = GlacierRadius.input
        let shape = RoundedRectangle(cornerRadius: corner, style: .continuous)

        Button {
            guard state.isArmed else { return }
            if prefersDirectAccessibleActivation || disableMotion {
                triggerAccessibleDirectArm()
            }
        } label: {
            ZStack(alignment: .leading) {
                shape.fill(baseFill)

                // Continuous 720ms fill progress bar while holding
                if state.isArmed && holdProgress > 0 {
                    GeometryReader { geo in
                        Rectangle()
                            .fill(theme.signalCore.opacity(theme.colorScheme == .dark ? 0.30 : 0.24))
                            .frame(width: geo.size.width * min(1.0, max(0.0, holdProgress)))
                    }
                    .clipShape(shape)
                    .allowsHitTesting(false)
                }

                HStack(spacing: GlacierSpacing.xs) {
                    GlacierStatusGlyphView(
                        state.isArmed ? .finalSealed : (state.isGarnetLocked ? .critical : .awaitingApproval),
                        size: theme.isCvdPlus ? 18 : 14,
                        color: foregroundInk
                    )

                    Text(state.isArmed ? (isPressing ? "Holding…" : title) : state.lockTitle)
                        .glacierText(.bodySemibold)
                        .foregroundStyle(foregroundInk)
                        .lineLimit(1)

                    if state.isArmed {
                        HStack(spacing: 1.5) {
                            ForEach(Array(normalizedChars.enumerated()), id: \.offset) { idx, ch in
                                let lit = isPressing && idx < illuminatedCharCount
                                let litCharInk = (theme.colorScheme == .dark || onDarkField)
                                    ? GlacierRawTokens.Light.signalInk.displayP3Color
                                    : theme.signalCore
                                Text(String(ch))
                                    .font(.system(size: 11.5, weight: lit ? .bold : .medium, design: .monospaced))
                                    .foregroundStyle(lit ? litCharInk : foregroundInk.opacity(isPressing ? 0.38 : 0.72))
                                    .padding(.horizontal, 1.5)
                                    .padding(.vertical, 1)
                                    .background(
                                        RoundedRectangle(cornerRadius: 2.5, style: .continuous)
                                            .fill(lit ? baseFill.opacity(0.88) : .clear)
                                    )
                            }
                        }
                        .padding(.leading, 2)
                        .accessibilityHidden(true)
                    }
                }
                .padding(.horizontal, 18)
                .frame(minHeight: controlHeight)
            }
            .fixedSize(horizontal: false, vertical: true)
            .overlay(
                GeometryReader { geo in
                    Color.clear
                        .onAppear { buttonSize = geo.size }
                        .onChange(of: geo.size) { _, next in buttonSize = next }
                }
                .allowsHitTesting(false)
            )
            .overlay(
                shape.strokeBorder(
                    borderStroke,
                    lineWidth: state.isGarnetLocked ? 1.5 : theme.controlBorderWidth
                )
            )
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .focused($isKeyboardFocused)
        .disabled(!state.isArmed)
        .accessibilityAddTraits(.isButton)
        .accessibilityIdentifier(accessibilityId)
        .accessibilityLabel(state.isArmed ? "\(title), hold briefly or activate to export unsigned payload" : state.lockTitle)
        .accessibilityValue(
            state.isArmed
                ? "Wallet verification: \(walletVisibleSummary ?? "Verify fields externally.")"
                : "Locked"
        )
        .accessibilityHint(state.isArmed ? "Activates external signing handoff with zero key custody." : state.recoverySentence)
        .simultaneousGesture(
            DragGesture(minimumDistance: 0)
                .onChanged { value in
                    guard state.isArmed, !prefersDirectAccessibleActivation, !disableMotion else { return }
                    let hitRect = CGRect(origin: .zero, size: buttonSize).insetBy(dx: -12, dy: -12)
                    if !hitRect.contains(value.location) {
                        if isPressing {
                            cancelHoldSilently()
                        }
                        return
                    }
                    if !isPressing {
                        beginHold()
                    }
                }
                .onEnded { _ in
                    if isPressing && holdProgress < 1.0 {
                        cancelHoldSilently()
                    }
                }
        )
        .onChange(of: state) { _, nextState in
            if !nextState.isArmed && isPressing {
                cancelHoldSilently()
            }
        }
        .glacierArbitratedGlow(
            claimant: .armedSign,
            winner: state.isArmed ? glowWinner : nil,
            cornerRadius: corner
        )
        .onDisappear {
            holdTask?.cancel()
            GlacierHaptics.shared.stopHoldToArmRamp()
        }
    }

    private func beginHold() {
        holdTask?.cancel()
        let startingState = state
        isPressing = true
        holdProgress = 0.0
        GlacierHaptics.shared.startHoldToArmRamp(disabled: disableMotion)

        holdTask = Task { @MainActor in
            let steps = GlacierMotion.holdToArmCharCount
            let stepMs = GlacierMotion.holdToArmCharStepMs
            for step in 1...steps {
                try? await Task.sleep(for: .milliseconds(stepMs))
                guard !Task.isCancelled, isPressing, state.isArmed, state == startingState else {
                    cancelHoldSilently()
                    return
                }
                let next = CGFloat(step) / CGFloat(steps)
                withAnimation(reduceMotion ? .easeOut(duration: 0.08) : .linear(duration: Double(stepMs) / 1000.0)) {
                    holdProgress = next
                }
            }
            guard !Task.isCancelled, isPressing, state.isArmed, state == startingState else {
                cancelHoldSilently()
                return
            }
            isPressing = false
            GlacierHaptics.shared.playHoldToArmComplete(disabled: disableMotion)
            announceArmedDigest()
            onArmedComplete()
            withAnimation(GlacierMotion.snappyAnimation) {
                holdProgress = 0.0
            }
        }
    }

    /// Silent spring-back on early release (zero failure buzz per Fable 5.2 Sample 3!).
    private func cancelHoldSilently() {
        holdTask?.cancel()
        holdTask = nil
        isPressing = false
        GlacierHaptics.shared.stopHoldToArmRamp()
        withAnimation(reduceMotion ? GlacierMotion.reducedAnimation : GlacierMotion.snappyAnimation) {
            holdProgress = 0.0
        }
    }

    private func triggerAccessibleDirectArm() {
        GlacierHaptics.shared.playHoldToArmComplete(disabled: disableMotion)
        announceArmedDigest()
        onArmedComplete()
    }

    private func announceArmedDigest() {
        #if os(iOS) && canImport(UIKit)
        let summary = walletVisibleSummary ?? "Verify fields in your external wallet."
        UIAccessibility.post(
            notification: .announcement,
            argument: "Unsigned export ready. \(summary)"
        )
        #endif
    }
}

// MARK: - Signature Blueprint #3: Still Water (Freeze Fleet Reorders on Touch/Drag, 800ms Settle, 20s Idle Fade)

/// Tracks touch/drag/scroll freeze state, pending row reorder count, `800ms` settle timer,
/// and `20s` ambient idle fade for Fleet tables & lists (`Still Water`, Fable 5.2 Sample 3).
/// Also enforces wash-flash materiality (`>= 25 bps` / `0.25%` or risk-band crossing) and concurrency budget.
@MainActor
@Observable
public final class StillWaterController {
    public private(set) var isFrozen: Bool = false
    public private(set) var pendingMovesCount: Int = 0
    public private(set) var isAmbientIdle: Bool = false
    public private(set) var activeWashIds: Set<String> = []

    @ObservationIgnored
    private var frozenOrderIds: [String] = []
    @ObservationIgnored
    private var frozenRankById: [String: Int] = [:]
    @ObservationIgnored
    private var settleTask: Task<Void, Never>?
    @ObservationIgnored
    private var idleTask: Task<Void, Never>?
    @ObservationIgnored
    private var recentWashTimestamps: [Date] = []

    public init() {}

    /// Call when touch, pointer-down, drag, or scroll begins.
    public func beginInteraction(currentRowIds: [String]) {
        if let task = settleTask {
            task.cancel()
            settleTask = nil
        }
        if let task = idleTask {
            task.cancel()
            idleTask = nil
        }
        if isAmbientIdle {
            isAmbientIdle = false
        }
        if !isFrozen {
            frozenOrderIds = currentRowIds
            frozenRankById.removeAll(keepingCapacity: true)
            frozenRankById.reserveCapacity(currentRowIds.count)
            for (idx, id) in currentRowIds.enumerated() where frozenRankById[id] == nil {
                frozenRankById[id] = idx
            }
            isFrozen = true
        }
    }

    /// Call when touch, drag, or scroll ends; settles `800ms` later in ONE `motion.smooth` move.
    public func endInteraction(disableMotion: Bool = false) {
        if let task = settleTask {
            task.cancel()
            settleTask = nil
        }
        if disableMotion {
            commitPendingMoves()
            return
        }
        settleTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(GlacierMotion.stillWaterSettleDelayMs))
            guard !Task.isCancelled, let self else { return }
            self.settleTask = nil
            withAnimation(GlacierMotion.smoothAnimation) {
                self.commitPendingMoves()
            }
            self.armIdleFadeTimer()
        }
    }

    /// Immediately commits pending row moves (e.g. tapping the quiet `"N moves pending"` pill).
    public func commitPendingMoves() {
        if isFrozen { isFrozen = false }
        frozenOrderIds.removeAll(keepingCapacity: true)
        frozenRankById.removeAll(keepingCapacity: true)
        if pendingMovesCount != 0 { pendingMovesCount = 0 }
    }

    /// Returns rows in frozen order while touching/scrolling (so values keep hard-cutting in place
    /// without rows jumping under the user's finger!), tracking how many rows want to reorder.
    public func stabilizedRows<T: Identifiable>(_ liveRows: [T]) -> [T] where T.ID == String {
        guard isFrozen, !frozenOrderIds.isEmpty else {
            return liveRows
        }
        let hasUniqueFrozenIds = frozenRankById.count == frozenOrderIds.count
        if hasUniqueFrozenIds && liveRows.count == frozenOrderIds.count {
            var isSameOrder = true
            for idx in liveRows.indices {
                if liveRows[idx].id != frozenOrderIds[idx] {
                    isSameOrder = false
                    break
                }
            }
            if isSameOrder {
                return liveRows
            }
        }

        var placed = Array<T?>(repeating: nil, count: frozenOrderIds.count)
        var additions: [T] = []
        for row in liveRows {
            if let slot = frozenRankById[row.id] {
                if placed[slot] == nil {
                    placed[slot] = row
                } else {
                    additions.append(row)
                }
            } else {
                additions.append(row)
            }
        }

        var ordered: [T] = []
        ordered.reserveCapacity(liveRows.count)
        if hasUniqueFrozenIds {
            for slot in placed {
                if let row = slot {
                    ordered.append(row)
                }
            }
        } else {
            for id in frozenOrderIds {
                if let slot = frozenRankById[id], let row = placed[slot] {
                    ordered.append(row)
                }
            }
        }
        if !additions.isEmpty {
            ordered.append(contentsOf: additions)
        }
        return ordered
    }

    /// Recomputes pending reorder count when live data changes while frozen.
    public func observeLiveOrder(_ liveIds: [String]) {
        guard isFrozen else {
            if pendingMovesCount != 0 { pendingMovesCount = 0 }
            return
        }
        var moves = 0
        for (newIdx, id) in liveIds.enumerated() {
            if let oldIdx = frozenRankById[id], oldIdx != newIdx {
                moves += 1
            }
        }
        if pendingMovesCount != moves {
            pendingMovesCount = moves
        }
    }

    /// Checks whether a live row change warrants a subtle wash flash (frozen -> false; materiality >= 25 bps
    /// or risk-band crossing; <= 3 concurrent and <= 2 new/s).
    public func shouldAllowWash(
        rowId: String,
        deltaBps: Int64,
        crossedRiskBand: Bool
    ) -> Bool {
        guard !isFrozen, !isAmbientIdle else { return false }
        guard crossedRiskBand || abs(deltaBps) >= GlacierMotion.fleetWashMaterialityBps else { return false }
        let now = Date()
        recentWashTimestamps.removeAll { now.timeIntervalSince($0) > 1.0 }
        guard activeWashIds.count < GlacierMotion.fleetWashMaxConcurrent,
              recentWashTimestamps.count < GlacierMotion.fleetWashMaxNewPerSecond else {
            return false
        }
        activeWashIds.insert(rowId)
        recentWashTimestamps.append(now)
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(GlacierMotionSpec.liveCellFlashMs))
            self?.activeWashIds.remove(rowId)
        }
        return true
    }

    /// Starts or resets the `20s` idle fade timer to quiet ambient motion once the desk rests.
    public func armIdleFadeTimer() {
        if let task = idleTask {
            task.cancel()
            idleTask = nil
        }
        idleTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(GlacierMotion.stillWaterIdleFadeSeconds))
            guard !Task.isCancelled, let self else { return }
            self.idleTask = nil
            withAnimation(GlacierMotion.smoothAnimation) {
                if !self.isAmbientIdle {
                    self.isAmbientIdle = true
                }
            }
        }
    }

    public func noteUserActivity() {
        if isAmbientIdle {
            isAmbientIdle = false
        }
        armIdleFadeTimer()
    }
}

/// Applies the `Still Water` freeze-on-interaction policy to Fleet tables/lists, rendering a quiet
/// `"N moves pending"` pill whenever row order updates arrive mid-scroll and settling `800ms` after release.
public struct StillWaterListModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.glacierDisableMotion) private var disableMotion

    public let controller: StillWaterController
    public let currentRowIds: [String]

    public init(controller: StillWaterController, currentRowIds: [String]) {
        self.controller = controller
        self.currentRowIds = currentRowIds
    }

    public func body(content: Content) -> some View {
        content
            .simultaneousGesture(
                DragGesture(minimumDistance: 2)
                    .onChanged { value in
                        controller.beginInteraction(currentRowIds: currentRowIds)
                        #if os(watchOS)
                        let dragVelocityY: CGFloat = 0
                        #else
                        let dragVelocityY: CGFloat = value.velocity.height
                        #endif
                        GlacierHaptics.shared.playThrottledTick(
                            deltaPt: value.translation.height,
                            velocityPtPerSec: dragVelocityY,
                            disabled: disableMotion
                        )
                    }
                    .onEnded { _ in
                        controller.endInteraction(disableMotion: disableMotion)
                    }
            )
            .onChange(of: currentRowIds) { _, nextIds in
                controller.observeLiveOrder(nextIds)
            }
            .onAppear {
                if !disableMotion {
                    controller.armIdleFadeTimer()
                }
            }
            .overlay(alignment: .topTrailing) {
                if controller.isFrozen && controller.pendingMovesCount > 0 {
                    Button {
                        withAnimation(disableMotion ? nil : GlacierMotion.smoothAnimation) {
                            controller.commitPendingMoves()
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(theme.signalInk)
                                .frame(width: 6, height: 6)
                            Text("\(controller.pendingMovesCount) \(controller.pendingMovesCount == 1 ? "move" : "moves") pending")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink2)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Capsule().fill(theme.surface))
                        .overlay(Capsule().strokeBorder(theme.lineControl, lineWidth: theme.controlBorderWidth))
                    }
                    .buttonStyle(.plain)
                    .padding(GlacierSpacing.xs)
                    .transition(.opacity)
                    .accessibilityLabel("\(controller.pendingMovesCount) row moves pending, tap to settle")
                }
            }
    }
}

public extension View {
    func glacierStillWater(controller: StillWaterController, rowIds: [String]) -> some View {
        modifier(StillWaterListModifier(controller: controller, currentRowIds: rowIds))
    }
}
