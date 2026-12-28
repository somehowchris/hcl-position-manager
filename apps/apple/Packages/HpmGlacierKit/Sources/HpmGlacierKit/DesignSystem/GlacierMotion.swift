import SwiftUI
#if os(iOS) && canImport(CoreHaptics)
import CoreHaptics
#elseif os(macOS) && canImport(AppKit)
import AppKit
#elseif os(watchOS) && canImport(WatchKit)
import WatchKit
#endif

/// Exact SPEC-16 §6.1 physics spring vocabulary & Fable 5.2 signature interaction timings
/// (`The Latch`, `Hold to Arm`, `Still Water`, plus `tick` haptic throttle).
public enum GlacierMotion {
    /// `motion.snappy`: response 0.24s, bounce 0.05 (zeta = 0.95, m=1.0, k=685.4, c=49.7).
    public static let snappy = Spring(duration: GlacierMotionSpec.snappy.duration, bounce: GlacierMotionSpec.snappy.bounce)

    /// `motion.smooth`: response 0.36s, bounce 0.0 (zeta = 1.00 critically damped, m=1.0, k=304.6, c=34.9).
    public static let smooth = Spring(duration: GlacierMotionSpec.smooth.duration, bounce: GlacierMotionSpec.smooth.bounce)

    /// `motion.bouncy`: response 0.42s, bounce 0.22 (zeta = 0.78, m=1.0, k=223.8, c=23.3).
    /// Strictly rationed to freshly settled Saga arrival inside the app (OS owns Dynamic Island expansion).
    public static let bouncy = Spring(duration: GlacierMotionSpec.bouncy.duration, bounce: GlacierMotionSpec.bouncy.bounce)

    // MARK: - Signature Blueprint #1: The Latch (340ms clockwise seal + 120ms pulse -> CCW TTL countdown)

    public static let latchDrawDurationMs: Int = 340
    public static let latchPulseDurationMs: Int = 120
    public static let latchBaseStrokePt: CGFloat = 1.5
    public static let latchPeakStrokePt: CGFloat = 2.0
    public static let latchHapticSuppressionWindowSeconds: TimeInterval = 10.0

    public static var latchDrawAnimation: Animation {
        .timingCurve(0.33, 0.0, 0.25, 1.0, duration: Double(latchDrawDurationMs) / 1000.0)
    }

    public static var latchPulseAnimation: Animation {
        .easeInOut(duration: Double(latchPulseDurationMs) / 1000.0)
    }

    /// Incremental re-seal duration (`120ms + 220ms * gapFraction`) closing only the open TTL gap.
    public static func latchResealDurationSeconds(gapFraction: Double) -> Double {
        let clamped = min(max(gapFraction, 0.0), 1.0)
        return 0.12 + 0.22 * clamped
    }

    public static func latchResealAnimation(gapFraction: Double) -> Animation {
        .timingCurve(0.33, 0.0, 0.25, 1.0, duration: latchResealDurationSeconds(gapFraction: gapFraction))
    }

    // MARK: - Signature Blueprint #2: Hold to Arm (720ms continuous press, 6 x 120ms fingerprint chars)

    public static let holdToArmDurationMs: Int = 720
    public static let holdToArmCharStepMs: Int = 120
    public static let holdToArmCharCount: Int = 6
    public static let holdToArmDurationSeconds: Double = 0.72

    // MARK: - Signature Blueprint #3: Still Water (freeze reorders on touch/drag, settle 800ms after release, 20s idle fade)

    public static let stillWaterSettleDelayMs: Int = 800
    public static let stillWaterIdleFadeSeconds: Double = 20.0
    public static let fleetWashMaterialityBps: Int64 = 25 // >= 0.25% or risk-band crossing
    public static let fleetWashMaxConcurrent: Int = 3
    public static let fleetWashMaxNewPerSecond: Int = 2

    // MARK: - Haptic Tick Throttle Constants

    public static let tickMinIntervalSeconds: TimeInterval = 0.045 // >= 45ms
    public static let tickMinTravelPt: CGFloat = 6.0               // >= 6pt
    public static let tickMuteVelocityPtPerSec: CGFloat = 800.0    // muted above 800 pt/s

    // MARK: - Legacy Aliases (Preserved for binary/source compatibility)

    public static let sealDrawDurationMs: Int = latchDrawDurationMs
    public static let sealHoldDelayMs: Int = GlacierMotionSpec.seal.settleDelayMs
    public static let sealSettleFadeMs: Int = GlacierMotionSpec.seal.settleFadeMs
    public static let reducedFadeDurationMs: Int = GlacierMotionSpec.reducedMotionFadeMs

    public static var snappyAnimation: Animation { .spring(snappy) }
    public static var smoothAnimation: Animation { .spring(smooth) }
    public static var bouncyAnimation: Animation { .spring(bouncy) }
    public static var sealDrawAnimation: Animation { latchDrawAnimation }

    public static var sealSettleFadeAnimation: Animation {
        .timingCurve(0.55, 0.0, 1.0, 0.45, duration: 0.64)
    }

    public static var reducedAnimation: Animation {
        .easeOut(duration: 0.12)
    }

    /// Resolves either the authored animation or reduced-motion cross-fade / nil when motion is disabled.
    public static func resolve(
        _ preferred: Animation,
        reduceMotion: Bool,
        disableMotion: Bool
    ) -> Animation? {
        if disableMotion { return nil }
        return reduceMotion ? reducedAnimation : preferred
    }
}

/// All 6 semantic haptic cues defined in SPEC-16 §6.3.
public enum GlacierHapticCue: String, CaseIterable, Hashable, Sendable {
    case tick
    case confirm
    case approvalSealed = "approval_sealed"
    case sentinelWarning = "sentinel_warning"
    case urgentThreat = "urgent_threat"
    case settlementComplete = "settlement_complete"

    public var sensoryFeedbackValue: SensoryFeedback {
        switch self {
        case .tick:
            return .selection
        case .confirm:
            return .impact(weight: .medium, intensity: 0.7)
        case .approvalSealed:
            return .success
        case .sentinelWarning:
            return .warning
        case .urgentThreat:
            return .error
        case .settlementComplete:
            return .success
        }
    }
}

/// Cross-platform haptic engine binding `CoreHaptics` (iOS/iPadOS custom patterns for
/// The Latch, Hold-to-Arm continuous intensity ramp `0.15 -> 0.50`, `urgent_threat`, and `settlement_complete`),
/// `NSHapticFeedbackManager` (macOS), and `WKInterfaceDevice` (watchOS).
/// Includes mandatory `tick` throttling (`>= 45ms`, `>= 6pt`, muted `> 800 pt/s`) and
/// `10s` duplicate latch-haptic suppression.
@MainActor
public final class GlacierHaptics {
    public static let shared = GlacierHaptics()

    private var lastTickAt: Date = .distantPast
    private var accumulatedTickDeltaPt: CGFloat = 0
    private var lastLatchSealHapticAt: Date = .distantPast

    #if os(iOS) && canImport(CoreHaptics)
    private let supportsHaptics: Bool = CHHapticEngine.capabilitiesForHardware().supportsHaptics
    private var engine: CHHapticEngine?
    private var isEngineRunning: Bool = false
    private var cachedPatterns: [GlacierHapticCue: CHHapticPattern] = [:]
    private var cachedPlayers: [GlacierHapticCue: any CHHapticPatternPlayer] = [:]
    private var cachedHoldRampPattern: CHHapticPattern?
    private var holdRampPlayer: (any CHHapticPatternPlayer)?
    #endif

    private init() {}

    /// Throttled scrubbing / scroll tick enforcing `>= 45ms`, `>= 6pt`, and mute above `800 pt/s`.
    public func playThrottledTick(
        deltaPt: CGFloat,
        velocityPtPerSec: CGFloat = 0,
        disabled: Bool = false
    ) {
        guard !disabled else { return }
        if abs(velocityPtPerSec) > GlacierMotion.tickMuteVelocityPtPerSec {
            accumulatedTickDeltaPt = 0
            return
        }
        accumulatedTickDeltaPt += abs(deltaPt)
        let now = Date()
        guard accumulatedTickDeltaPt >= GlacierMotion.tickMinTravelPt,
              now.timeIntervalSince(lastTickAt) >= GlacierMotion.tickMinIntervalSeconds else {
            return
        }
        lastTickAt = now
        accumulatedTickDeltaPt = 0
        play(.tick, disabled: false)
    }

    /// Plays The Latch seal transient at `t = delaySeconds` (default `0.34s`), suppressing duplicate
    /// haptics within `10s` during rapid incremental re-seals.
    public func playLatchSealed(delaySeconds: TimeInterval = 0.34, disabled: Bool = false) {
        guard !disabled else { return }
        let now = Date()
        guard now.timeIntervalSince(lastLatchSealHapticAt) >= GlacierMotion.latchHapticSuppressionWindowSeconds else {
            return
        }
        lastLatchSealHapticAt = now
        #if os(iOS) && canImport(CoreHaptics)
        playCoreHapticsLatchTransient(at: max(0.0, delaySeconds))
        #else
        if delaySeconds <= 0.01 {
            play(.approvalSealed, disabled: false)
        } else {
            let ms = Int((delaySeconds * 1000.0).rounded())
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(ms))
                self.play(.approvalSealed, disabled: false)
            }
        }
        #endif
    }

    /// Starts the `720ms` Hold-to-Arm continuous rising `CHHapticPattern` (`I 0.15 -> 0.50`).
    /// Early release calls `stopHoldToArmRamp()` silently (zero failure buzz!).
    public func startHoldToArmRamp(disabled: Bool = false) {
        guard !disabled else { return }
        #if os(iOS) && canImport(CoreHaptics)
        guard supportsHaptics else { return }
        do {
            try ensureEngineStarted()
            try holdRampPlayer?.stop(atTime: CHHapticTimeImmediate)
            let pattern = try holdRampPattern()
            let player = try engine?.makePlayer(with: pattern)
            holdRampPlayer = player
            try player?.start(atTime: CHHapticTimeImmediate)
        } catch {
            isEngineRunning = false
            cachedPlayers.removeAll(keepingCapacity: true)
            holdRampPlayer = nil
            // Silently ignore haptic unavailability.
        }
        #endif
    }

    /// Stops Hold-to-Arm haptic ramp silently on early release (no error vibration).
    public func stopHoldToArmRamp() {
        #if os(iOS) && canImport(CoreHaptics)
        try? holdRampPlayer?.stop(atTime: CHHapticTimeImmediate)
        holdRampPlayer = nil
        #endif
    }

    /// Fires crisp completion transient when Hold-to-Arm completes all 6 fingerprint characters (`t = 720ms`).
    public func playHoldToArmComplete(disabled: Bool = false) {
        stopHoldToArmRamp()
        play(.confirm, disabled: disabled)
    }

    public func play(_ cue: GlacierHapticCue, disabled: Bool = false) {
        guard !disabled else { return }
        #if os(iOS) && canImport(CoreHaptics)
        playCoreHaptics(cue)
        #elseif os(macOS) && canImport(AppKit)
        let performer = NSHapticFeedbackManager.defaultPerformer
        switch cue {
        case .tick:
            performer.perform(.alignment, performanceTime: .now)
        case .confirm, .sentinelWarning:
            performer.perform(.generic, performanceTime: .now)
        case .approvalSealed, .settlementComplete:
            performer.perform(.levelChange, performanceTime: .now)
        case .urgentThreat:
            performer.perform(.generic, performanceTime: .now)
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(110))
                NSHapticFeedbackManager.defaultPerformer.perform(.generic, performanceTime: .now)
            }
        }
        #elseif os(watchOS) && canImport(WatchKit)
        let device = WKInterfaceDevice.current()
        switch cue {
        case .tick:
            device.play(.click)
        case .confirm:
            device.play(.directionUp)
        case .approvalSealed, .settlementComplete:
            device.play(.success)
        case .sentinelWarning:
            device.play(.notification)
        case .urgentThreat:
            device.play(.failure)
        }
        #endif
    }

    #if os(iOS) && canImport(CoreHaptics)
    private func handleEngineStopped() {
        isEngineRunning = false
        cachedPlayers.removeAll(keepingCapacity: true)
        holdRampPlayer = nil
    }

    private func handleEngineReset() {
        isEngineRunning = false
        cachedPlayers.removeAll(keepingCapacity: true)
        holdRampPlayer = nil
        guard let engine else { return }
        do {
            try engine.start()
            isEngineRunning = true
        } catch {
            isEngineRunning = false
        }
    }

    private func ensureEngineStarted() throws {
        if engine == nil {
            let created = try CHHapticEngine()
            created.playsHapticsOnly = true
            created.stoppedHandler = { [weak self] _ in
                Task { @MainActor in
                    self?.handleEngineStopped()
                }
            }
            created.resetHandler = { [weak self] in
                Task { @MainActor in
                    self?.handleEngineReset()
                }
            }
            self.engine = created
            self.isEngineRunning = false
        }
        if !isEngineRunning {
            try engine?.start()
            isEngineRunning = true
        }
    }

    private func holdRampPattern() throws -> CHHapticPattern {
        if let existing = cachedHoldRampPattern {
            return existing
        }
        let continuous = CHHapticEvent(
            eventType: .hapticContinuous,
            parameters: [
                CHHapticEventParameter(parameterID: .hapticIntensity, value: 0.50),
                CHHapticEventParameter(parameterID: .hapticSharpness, value: 0.45),
            ],
            relativeTime: 0.0,
            duration: GlacierMotion.holdToArmDurationSeconds
        )
        // Control curve scales base 0.50 intensity linearly from 0.15 -> 0.50 across 720ms.
        let curve = CHHapticParameterCurve(
            parameterID: .hapticIntensityControl,
            controlPoints: [
                CHHapticParameterCurve.ControlPoint(relativeTime: 0.00, value: 0.30), // 0.15 effective
                CHHapticParameterCurve.ControlPoint(relativeTime: 0.24, value: 0.54), // 0.27 effective
                CHHapticParameterCurve.ControlPoint(relativeTime: 0.48, value: 0.78), // 0.39 effective
                CHHapticParameterCurve.ControlPoint(relativeTime: 0.72, value: 1.00), // 0.50 effective
            ],
            relativeTime: 0.0
        )
        let pattern = try CHHapticPattern(events: [continuous], parameterCurves: [curve])
        cachedHoldRampPattern = pattern
        return pattern
    }

    private func pattern(for cue: GlacierHapticCue) throws -> CHHapticPattern {
        if let existing = cachedPatterns[cue] {
            return existing
        }
        let events: [CHHapticEvent]
        switch cue {
        case .tick:
            events = [transient(at: 0.0, intensity: 0.35, sharpness: 0.85)]
        case .confirm:
            events = [transient(at: 0.0, intensity: 0.72, sharpness: 0.70)]
        case .approvalSealed:
            // Synchronized with "The Latch" 340ms clockwise ring draw + 120ms pulse.
            events = [
                transient(at: 0.34, intensity: 0.85, sharpness: 0.90),
            ]
        case .sentinelWarning:
            events = [
                transient(at: 0.0, intensity: 0.65, sharpness: 0.50),
                transient(at: 0.14, intensity: 0.65, sharpness: 0.50),
            ]
        case .urgentThreat:
            // Unmistakable triple crisp emergency texture (t=0, 110, 220ms).
            events = [
                transient(at: 0.0, intensity: 1.0, sharpness: 0.95),
                transient(at: 0.11, intensity: 1.0, sharpness: 0.95),
                transient(at: 0.22, intensity: 1.0, sharpness: 0.95),
            ]
        case .settlementComplete:
            events = [
                CHHapticEvent(
                    eventType: .hapticContinuous,
                    parameters: [
                        CHHapticEventParameter(parameterID: .hapticIntensity, value: 0.50),
                        CHHapticEventParameter(parameterID: .hapticSharpness, value: 0.45),
                    ],
                    relativeTime: 0.0,
                    duration: 0.18
                ),
                transient(at: 0.20, intensity: 0.80, sharpness: 0.75),
            ]
        }
        let compiled = try CHHapticPattern(events: events, parameters: [])
        cachedPatterns[cue] = compiled
        return compiled
    }

    private func cachedPlayer(for cue: GlacierHapticCue) throws -> (any CHHapticPatternPlayer)? {
        if let existing = cachedPlayers[cue] {
            return existing
        }
        guard let engine else { return nil }
        let compiled = try pattern(for: cue)
        let player = try engine.makePlayer(with: compiled)
        cachedPlayers[cue] = player
        return player
    }

    private func playCoreHapticsLatchTransient(at delay: TimeInterval) {
        guard supportsHaptics else { return }
        if abs(delay - 0.34) < 0.0005 {
            playCoreHaptics(.approvalSealed)
            return
        }
        do {
            try ensureEngineStarted()
            let events = [transient(at: delay, intensity: 0.85, sharpness: 0.90)]
            let pattern = try CHHapticPattern(events: events, parameters: [])
            let player = try engine?.makePlayer(with: pattern)
            try player?.start(atTime: CHHapticTimeImmediate)
        } catch {
            isEngineRunning = false
            cachedPlayers.removeAll(keepingCapacity: true)
            // Silently ignore haptic unavailability.
        }
    }

    private func playCoreHaptics(_ cue: GlacierHapticCue) {
        guard supportsHaptics else { return }
        do {
            try ensureEngineStarted()
            let player = try cachedPlayer(for: cue)
            do {
                try player?.start(atTime: CHHapticTimeImmediate)
            } catch {
                // Engine may have stopped before the async stoppedHandler task ran; restart once.
                isEngineRunning = false
                cachedPlayers.removeAll(keepingCapacity: true)
                try ensureEngineStarted()
                let refreshed = try cachedPlayer(for: cue)
                try refreshed?.start(atTime: CHHapticTimeImmediate)
            }
        } catch {
            isEngineRunning = false
            cachedPlayers.removeAll(keepingCapacity: true)
            // Silently ignore haptic engine unavailability (e.g. Simulator or silenced state).
        }
    }

    private func transient(at time: TimeInterval, intensity: Float, sharpness: Float) -> CHHapticEvent {
        CHHapticEvent(
            eventType: .hapticTransient,
            parameters: [
                CHHapticEventParameter(parameterID: .hapticIntensity, value: intensity),
                CHHapticEventParameter(parameterID: .hapticSharpness, value: sharpness),
            ],
            relativeTime: time
        )
    }
    #endif
}

public extension View {
    /// Declarative SwiftUI `.sensoryFeedback` bridge for Glacier haptic cues.
    func glacierSensoryFeedback<T: Equatable>(_ cue: GlacierHapticCue, trigger: T) -> some View {
        sensoryFeedback(cue.sensoryFeedbackValue, trigger: trigger)
    }
}
