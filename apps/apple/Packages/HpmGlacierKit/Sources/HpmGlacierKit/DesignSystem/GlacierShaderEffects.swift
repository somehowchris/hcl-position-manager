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

/// Calm 120Hz glacier-shimmer modifier for Tier-2 bounded loading skeletons (disabled under Reduce Motion).
/// Applies a mandatory `>= 250ms` activation delay so fast local simulations never flash a skeleton.
public struct GlacierShimmerModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.glacierDisableMotion) private var disableMotion
    @Environment(\.glacierMotionPhase) private var forcedPhase

    public let active: Bool
    public let delayMs: Int

    @State private var shimmerArmed: Bool = false

    public init(active: Bool, delayMs: Int = 250) {
        self.active = active
        self.delayMs = max(250, delayMs)
    }

    public func body(content: Content) -> some View {
        let shouldShow = active && (forcedPhase != nil || shimmerArmed)
        let highlightColor = theme.surface
        Group {
            #if os(watchOS)
            content.opacity(shouldShow ? 0.72 : 1.0)
            #else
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
                TimelineView(.animation(minimumInterval: 1.0 / 120.0)) { timeline in
                    let seconds = timeline.date.timeIntervalSinceReferenceDate
                    let phase = Float(seconds.truncatingRemainder(dividingBy: 1.2) / 1.2)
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
