import SwiftUI
#if os(macOS) && canImport(AppKit)
import AppKit
#endif

/// Elevation ladder per SPEC-16 §3.3 (e0 flat editorial -> e3 escaping overlays).
public enum GlacierElevation: Sendable {
    case e0FlatEditorial
    case e1SeatedFocalCard
    case e2FloatingControl
    case e3EscapingOverlay
}

/// Functional Layer A chrome role (SPEC-16 §3.1).
/// Strictly forbidden behind editorial financial figures, code wells, or Hazard Slabs!
public enum GlacierChromeRole: Sendable {
    case sidebar
    case toolbar
    case inspector
    case floatingPill
    case popover
    case commandPalette
    case menuBar
}

/// Concentric radius geometry (`inner = max(outer - inset, 4)`) per Apple HIG / SPEC-16 P2.
/// Renames zero-radius sheet alias to `.leaf` while keeping `GlacierRadius.sheet` compatible.
public enum GlacierConcentricRadius: Sendable {
    public static let leaf: CGFloat = 0

    public static func inner(outer: CGFloat, inset: CGFloat) -> CGFloat {
        max(outer - inset, 4)
    }
}

/// Single-Glow Arbitration uses generated `GlacierGlowClaimant` & `GlacierGlowArbitrator`
/// from `Tokens/GlacierTokens.generated.swift` (`armedSign > liveNode > nowMarker > activeSelection`).

#if os(macOS) && canImport(AppKit)
/// Native macOS `NSVisualEffectView` wrapper backing legacy pre-macOS-26 custom popovers
/// when translucency is allowed (automatically replaced by opaque `surface`/`well` under HC/ReduceTransparency/CVD+).
public struct GlacierVisualEffectBackdrop: NSViewRepresentable {
    public let material: NSVisualEffectView.Material
    public let blendingMode: NSVisualEffectView.BlendingMode
    public let state: NSVisualEffectView.State

    public init(
        material: NSVisualEffectView.Material = .popover,
        blendingMode: NSVisualEffectView.BlendingMode = .withinWindow,
        state: NSVisualEffectView.State = .followsWindowActiveState
    ) {
        self.material = material
        self.blendingMode = blendingMode
        self.state = state
    }

    public func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = state
        return view
    }

    public func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
        nsView.state = state
    }
}
#endif

/// Layer A — Functional Chrome modifier implementing the strict Two-Layer Material Boundary (SPEC-16 §3.1–3.2).
/// - Standard Apple 26 containers (`sidebar`, `toolbar`, `inspector`, `TabView`, sheets) receive native OS chrome
///   without double-applying `.glassEffect` or any fixed cream tint film!
/// - Explicit `.glassEffect` is reserved **exclusively** for `.commandPalette` (`Cmd+K`) inside `GlassEffectContainer`.
/// - Automatically collapses to 100% opaque `surface` (or `well` for sidebars) + `1.5pt` `lineControl` stroke
///   whenever `accessibilityReduceTransparency`, `colorSchemeContrast == .increased`, or `CVD+` is active!
public struct GlacierLayerAChromeModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme
    @Environment(\.accessibilityReduceTransparency) private var envReduceTransparency
    @Environment(\.colorSchemeContrast) private var envContrast

    public let role: GlacierChromeRole
    public let cornerRadius: CGFloat

    private var shouldCollapseOpaque: Bool {
        theme.prefersOpaqueChrome || envReduceTransparency || envContrast == .increased
    }

    private var strokeColor: Color {
        shouldCollapseOpaque ? theme.lineControl : theme.lineHair
    }

    private var strokeWidth: CGFloat {
        shouldCollapseOpaque ? 1.5 : 1.0
    }

    public func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .background {
                if shouldCollapseOpaque {
                    shape.fill(role == .sidebar ? theme.well : theme.surface)
                } else {
                    translucentBackdrop(shape: shape)
                }
            }
            .overlay {
                if cornerRadius > 0 {
                    shape.strokeBorder(strokeColor, lineWidth: strokeWidth)
                }
            }
            .clipShape(shape)
            .shadow(
                color: shadowColor,
                radius: shadowRadius,
                x: 0,
                y: shadowYOffset
            )
    }

    @ViewBuilder
    private func translucentBackdrop(shape: RoundedRectangle) -> some View {
        // Reserve `.glassEffect` strictly for the Cmd+K command palette inside GlassEffectContainer.
        // Zero fixed warm tint over standard Apple 26 containers so dark bands never turn muddy.
        if role == .commandPalette {
            #if compiler(>=6.2)
            if #available(macOS 26.0, iOS 26.0, *) {
                GlassEffectContainer {
                    shape
                        .fill(.clear)
                        .glassEffect(.regular, in: shape)
                }
            } else {
                legacyTranslucentBackdrop(shape: shape)
            }
            #else
            legacyTranslucentBackdrop(shape: shape)
            #endif
        } else if role == .floatingPill || role == .popover || role == .menuBar {
            shape.fill(theme.surface)
        } else {
            shape.fill(.clear)
        }
    }

    @ViewBuilder
    private func legacyTranslucentBackdrop(shape: RoundedRectangle) -> some View {
        #if os(macOS)
        GlacierVisualEffectBackdrop(material: .popover, blendingMode: .withinWindow)
            .clipShape(shape)
        #elseif os(watchOS)
        shape.fill(.regularMaterial)
        #else
        shape.fill(.ultraThinMaterial)
        #endif
    }

    private var shadowColor: Color {
        guard !shouldCollapseOpaque else { return .clear }
        switch role {
        case .commandPalette, .popover, .menuBar:
            return Color.black.opacity(theme.colorScheme == .dark ? 0.42 : 0.16)
        case .floatingPill:
            return Color.black.opacity(theme.colorScheme == .dark ? 0.34 : 0.12)
        case .sidebar, .toolbar, .inspector:
            return .clear
        }
    }

    private var shadowRadius: CGFloat {
        switch role {
        case .commandPalette: return 22
        case .popover, .menuBar: return 14
        case .floatingPill: return 10
        case .sidebar, .toolbar, .inspector: return 0
        }
    }

    private var shadowYOffset: CGFloat {
        switch role {
        case .commandPalette: return 12
        case .popover, .menuBar: return 8
        case .floatingPill: return 4
        case .sidebar, .toolbar, .inspector: return 0
        }
    }
}

/// Layer B — 100% Opaque Editorial Data Surface (SPEC-16 §3.1 & §3.3).
/// Zero blur is ever permitted behind financial numbers, HCL source, or safety evidence.
public struct GlacierLayerBDataSurfaceModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme

    public let elevation: GlacierElevation
    public let cornerRadius: CGFloat
    public let customFill: Color?

    public func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let fill: Color = customFill ?? {
            switch elevation {
            case .e0FlatEditorial: return theme.canvas
            case .e1SeatedFocalCard: return theme.surface
            case .e2FloatingControl: return theme.surface
            case .e3EscapingOverlay: return theme.raised
            }
        }()

        content
            .background(shape.fill(fill))
            .overlay {
                if elevation != .e0FlatEditorial {
                    shape.strokeBorder(
                        elevation == .e3EscapingOverlay ? theme.lineControl : theme.lineHair,
                        lineWidth: theme.controlBorderWidth
                    )
                }
            }
            .overlay(alignment: .top) {
                if elevation == .e1SeatedFocalCard && theme.colorScheme == .dark {
                    Rectangle()
                        .fill(theme.ink.opacity(0.07))
                        .frame(height: 1)
                        .padding(.horizontal, cornerRadius * 0.5)
                }
            }
            .shadow(
                color: elevation == .e1SeatedFocalCard && theme.colorScheme == .light
                    ? Color.black.opacity(0.08)
                    : .clear,
                radius: elevation == .e1SeatedFocalCard ? 14 : 0,
                x: 0,
                y: elevation == .e1SeatedFocalCard ? 6 : 0
            )
            .containerShape(shape)
    }
}

/// Applies the single rationed glow token (<= 1 per window) with per-scheme Fable 5.2 optics:
/// - Light: crisp flat `1.5pt` `signalInk` stroke + flat `3pt` `signalWash` outer ring (zero orange blur on paper!).
/// - Dark: crisp `1.5pt` `signalCore` stroke + cerulean `signalCore` halo (`0.42` opacity).
public struct GlacierGlowModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme
    public let claimant: GlacierGlowClaimant
    public let activeWinner: GlacierGlowClaimant?
    public let cornerRadius: CGFloat

    public func body(content: Content) -> some View {
        let isWinner = activeWinner == claimant
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let isDark = theme.colorScheme == .dark
        content
            .overlay {
                if isWinner {
                    ZStack {
                        if !isDark && !theme.prefersOpaqueChrome {
                            RoundedRectangle(cornerRadius: cornerRadius + 2, style: .continuous)
                                .stroke(theme.signalWash, lineWidth: 3.0)
                                .padding(-2.0)
                        }
                        shape.strokeBorder(
                            isDark ? theme.signalCore : theme.signalInk,
                            lineWidth: 1.5
                        )
                    }
                }
            }
            .shadow(
                color: isWinner && isDark && !theme.prefersOpaqueChrome
                    ? theme.signalCore.opacity(0.42)
                    : .clear,
                radius: isWinner && isDark ? 14 : 0,
                x: 0,
                y: isWinner && isDark ? 4 : 0
            )
    }
}

/// Applies `.scrollEdgeEffectStyle(.hard, for: .top)` on Apple 26 SDKs cleanly guarded by `#if compiler(>=6.2)`.
public struct GlacierHardTopScrollEdgeModifier: ViewModifier {
    public func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, iOS 26.0, *) {
            content.scrollEdgeEffectStyle(.hard, for: .top)
        } else {
            content
        }
        #else
        content
        #endif
    }
}

/// Enforces the mandatory `1.5pt` `saffronInk` outline on `saffronMark` shapes in Light mode (`1.73:1` -> AAA!).
public struct GlacierSaffronMarkStrokeModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme
    public let cornerRadius: CGFloat

    public func body(content: Content) -> some View {
        content.overlay {
            if theme.colorScheme == .light {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(theme.saffronInk, lineWidth: 1.5)
            }
        }
    }
}

public extension View {
    func glacierChrome(_ role: GlacierChromeRole, cornerRadius: CGFloat = GlacierRadius.card) -> some View {
        modifier(GlacierLayerAChromeModifier(role: role, cornerRadius: cornerRadius))
    }

    func glacierDataSurface(
        _ elevation: GlacierElevation = .e0FlatEditorial,
        cornerRadius: CGFloat = GlacierRadius.card,
        fill: Color? = nil
    ) -> some View {
        modifier(GlacierLayerBDataSurfaceModifier(elevation: elevation, cornerRadius: cornerRadius, customFill: fill))
    }

    func glacierHairlineTop() -> some View {
        modifier(GlacierTopHairlineModifier())
    }

    func glacierArbitratedGlow(
        claimant: GlacierGlowClaimant,
        winner: GlacierGlowClaimant?,
        cornerRadius: CGFloat = GlacierRadius.pill
    ) -> some View {
        modifier(GlacierGlowModifier(claimant: claimant, activeWinner: winner, cornerRadius: cornerRadius))
    }

    func glacierScrollEdgeHardTop() -> some View {
        modifier(GlacierHardTopScrollEdgeModifier())
    }

    func glacierSaffronMarkOutline(cornerRadius: CGFloat = 2) -> some View {
        modifier(GlacierSaffronMarkStrokeModifier(cornerRadius: cornerRadius))
    }
}

private struct GlacierTopHairlineModifier: ViewModifier {
    @Environment(\.glacierTheme) private var theme

    func body(content: Content) -> some View {
        content.overlay(alignment: .top) {
            Rectangle()
                .fill(theme.lineHair)
                .frame(height: theme.isIncreasedContrast ? 1.5 : 1.0)
        }
    }
}
