import Foundation
import SwiftUI

/// SwiftUI shader extensions wiring `Metal/GlacierShaders.metal` via `ShaderLibrary.bundle(.module)`.
/// Honors `accessibilityReduceMotion` and `HPM_TEST_DISABLE_MOTION=1` deterministically.
public enum GlacierShaders {
    #if !os(watchOS)
    public static func firnStipple(
        baseColor: Color,
        dotColor: Color,
        cellSize: Float = 6.0,
        dotRadius: Float = 0.95
    ) -> Shader {
        ShaderLibrary.bundle(.module).firnArchivalStipple(
            .color(baseColor),
            .color(dotColor),
            .float(cellSize),
            .float(dotRadius)
        )
    }

    public static func gapHatch(
        backgroundColor: Color,
        lineColor: Color,
        pitch: Float = 5.5,
        strokeWidth: Float = 1.0
    ) -> Shader {
        ShaderLibrary.bundle(.module).gapFrictionHatch(
            .color(backgroundColor),
            .color(lineColor),
            .float(pitch),
            .float(strokeWidth)
        )
    }

    public static func diagonalStripe(
        backgroundColor: Color,
        stripeColor: Color,
        pitch: Float = 10.0,
        dutyCycle: Float = 0.48
    ) -> Shader {
        ShaderLibrary.bundle(.module).diagonalBandStripe(
            .color(backgroundColor),
            .color(stripeColor),
            .float(pitch),
            .float(dutyCycle)
        )
    }

    public static func shimmerSweep(
        size: CGSize,
        phase: Float,
        highlightColor: Color,
        intensity: Float = 0.22,
        reduceMotion: Bool
    ) -> Shader {
        ShaderLibrary.bundle(.module).glacierShimmerSweep(
            .float2(Float(size.width), Float(size.height)),
            .float(phase),
            .color(highlightColor),
            .float(intensity),
            .float(reduceMotion ? 1.0 : 0.0)
        )
    }
    #endif
}

/// Calm 30Hz glacier-shimmer modifier for Tier-2 bounded loading skeletons (disabled under Reduce Motion,
/// `HPM_TEST_DISABLE_MOTION=1`, or inactive/backgrounded scenes).
/// Applies a mandatory `>= 250ms` activation delay so fast local simulations never flash a skeleton.
public struct GlacierShimmerModifier: ViewModifier {
    /// Target calm shimmer cadence (`30 Hz` — 4× fewer GPU shader passes than `120 Hz`
    /// while keeping the 1.2s loading sweep fluid).
    public nonisolated static let shimmerFrameInterval: TimeInterval = 1.0 / 30.0

    /// Full shimmer sweep cycle duration in seconds.
    public nonisolated static let shimmerCycleSeconds: TimeInterval = 1.2

    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.glacierDisableMotion) private var disableMotion
    @Environment(\.glacierMotionPhase) private var forcedPhase
    @Environment(\.scenePhase) private var scenePhase

    public let active: Bool
    public let delayMs: Int

    @State private var shimmerArmed: Bool = false

    public init(active: Bool, delayMs: Int = 250) {
        self.active = active
        self.delayMs = max(250, delayMs)
    }

    /// Pure cadence/pause decision for live `TimelineView` animation (false whenever inactive,
    /// unarmed, pinned via `forcedPhase`, Reduce Motion / disable-motion enabled, or scene inactive).
    public nonisolated static func shouldAnimateTimeline(
        active: Bool,
        shimmerArmed: Bool,
        forcedPhase: Double?,
        reduceMotion: Bool,
        disableMotion: Bool,
        scenePhaseIsActive: Bool
    ) -> Bool {
        guard active, shimmerArmed, forcedPhase == nil else { return false }
        guard !reduceMotion, !disableMotion, scenePhaseIsActive else { return false }
        return true
    }

    /// Computes deterministic normalized `[0, 1)` shimmer phase from reference-date seconds.
    public nonisolated static func phase(forReferenceSeconds seconds: TimeInterval) -> Float {
        let raw = seconds.truncatingRemainder(dividingBy: shimmerCycleSeconds) / shimmerCycleSeconds
        return Float(raw < 0 ? raw + 1.0 : raw)
    }

    public func body(content: Content) -> some View {
        let shouldShow = active && (forcedPhase != nil || shimmerArmed)
        Group {
            #if os(watchOS)
            content.opacity(shouldShow ? 0.72 : 1.0)
            #else
            let highlightColor = theme.surface
            let animateLive = Self.shouldAnimateTimeline(
                active: active,
                shimmerArmed: shimmerArmed,
                forcedPhase: forcedPhase,
                reduceMotion: reduceMotion,
                disableMotion: disableMotion,
                scenePhaseIsActive: scenePhase == .active
            )
            if !shouldShow || reduceMotion || disableMotion {
                content
            } else if let forcedPhase {
                content.visualEffect { effect, proxy in
                    effect.colorEffect(
                        GlacierShaders.shimmerSweep(
                            size: proxy.size,
                            phase: Float(forcedPhase),
                            highlightColor: highlightColor,
                            reduceMotion: false
                        )
                    )
                }
            } else {
                TimelineView(
                    .animation(
                        minimumInterval: Self.shimmerFrameInterval,
                        paused: !animateLive
                    )
                ) { timeline in
                    let phase = Self.phase(
                        forReferenceSeconds: timeline.date.timeIntervalSinceReferenceDate
                    )
                    content.visualEffect { effect, proxy in
                        effect.colorEffect(
                            GlacierShaders.shimmerSweep(
                                size: proxy.size,
                                phase: phase,
                                highlightColor: highlightColor,
                                reduceMotion: false
                            )
                        )
                    }
                }
            }
            #endif
        }
        .task(id: active) {
            if !active {
                // Instant result cut-in once local data arrives.
                shimmerArmed = false
                return
            }
            try? await Task.sleep(for: .milliseconds(delayMs))
            if !Task.isCancelled && active {
                withAnimation(reduceMotion || disableMotion ? nil : .easeOut(duration: 0.18)) {
                    shimmerArmed = true
                }
            }
        }
    }
}

public extension View {
    func glacierShimmer(active: Bool, delayMs: Int = 250) -> some View {
        modifier(GlacierShimmerModifier(active: active, delayMs: delayMs))
    }
}
