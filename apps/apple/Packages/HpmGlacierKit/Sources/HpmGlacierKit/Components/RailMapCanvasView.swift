import SwiftUI

/// Hardware-accelerated 120Hz Lonser Rail Map DAG (`SwiftUI Canvas` pan/zoom) + synchronized
/// accessible Steps Grid (SPEC-16 §5.3 #5).
/// - Whisper-tinted chain swimlanes (`laneTintA` / `laneTintB`).
/// - Content-addressed `layoutHash` guarantees `0px` node movement on live status ticks.
/// - Atomic bundle corner-tick brackets (`ATOMIC · WEIROLL`).
/// - Async bridge diamonds (`45°`).
/// - 3-tier semantic zoom floor (`>= 11pt`; below `0.55x` hides body text instead of shrinking below `11pt`).
public struct RailMapCanvasView: View {
    @Environment(\.glacierTheme) private var theme

    public let slice: RailMapSlice
    public let redacted: Bool
    public let onSelectNode: (String) -> Void

    @State private var zoomScale: CGFloat = 1.0
    @State private var baseZoomScale: CGFloat = 1.0
    @State private var panOffset: CGSize = .zero
    @State private var dragStartOffset: CGSize = .zero

    private let laneHeight: CGFloat = 112
    private let columnSpacing: CGFloat = 264
    private let nodeWidth: CGFloat = 224
    private let nodeHeight: CGFloat = 68
    private let originX: CGFloat = 116
    private let originY: CGFloat = 34

    public init(slice: RailMapSlice, redacted: Bool = false, onSelectNode: @escaping (String) -> Void) {
        self.slice = slice
        self.redacted = redacted
        self.onSelectNode = onSelectNode
    }

    private func displayAmount(for node: RailMapNode) -> String {
        if redacted && !node.isAsyncBoundary {
            return "••••"
        }
        return node.amountSummary
    }

    private func center(for node: RailMapNode) -> CGPoint {
        CGPoint(
            x: originX + CGFloat(node.columnIndex) * columnSpacing + nodeWidth * 0.5,
            y: originY + CGFloat(node.laneIndex) * laneHeight + laneHeight * 0.5
        )
    }

    private var visibleNodes: [RailMapNode] {
        if slice.chainFilter == "All" { return slice.nodes }
        return slice.nodes.filter { $0.chainName.caseInsensitiveCompare(slice.chainFilter) == .orderedSame }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.md) {
            // Zoom & layout provenance toolbar
            HStack(spacing: GlacierSpacing.xs) {
                Text("Ordering: \(slice.orderingMode)")
                    .glacierText(.hash)
                    .foregroundStyle(theme.ink2)
                Text("·")
                    .foregroundStyle(theme.ink3)
                Text("DAG \(slice.layoutHash)")
                    .glacierText(.hash)
                    .foregroundStyle(theme.ink3)
                Spacer()
                zoomButton(label: "−", accessibility: "Zoom out") {
                    zoomScale = max(0.45, zoomScale - 0.15)
                }
                Text("\(Int(round(zoomScale * 100)))%")
                    .glacierText(.axisTick)
                    .monospacedDigit()
                    .foregroundStyle(theme.ink2)
                    .frame(width: 40)
                zoomButton(label: "+", accessibility: "Zoom in") {
                    zoomScale = min(1.6, zoomScale + 0.15)
                }
                zoomButton(label: "Reset", accessibility: "Reset pan and zoom") {
                    zoomScale = 1.0
                    panOffset = .zero
                    dragStartOffset = .zero
                }
            }

            // Interactive 120Hz Canvas surface (Layer B opaque data surface)
            ZStack(alignment: .topLeading) {
                Canvas { ctx, size in
                    ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(theme.surface))

                    ctx.translateBy(x: panOffset.width, y: panOffset.height)
                    ctx.scaleBy(x: zoomScale, y: zoomScale)

                    let totalWidth = max(size.width / zoomScale + 200, CGFloat(max(3, slice.nodes.map(\.columnIndex).max() ?? 2) + 1) * columnSpacing + 180)

                    // 1. Chain swimlanes
                    for (idx, laneName) in slice.lanes.enumerated() {
                        let y = originY + CGFloat(idx) * laneHeight
                        let laneRect = CGRect(x: 0, y: y, width: totalWidth, height: laneHeight)
                        ctx.fill(Path(laneRect), with: .color(idx % 2 == 0 ? theme.laneTintA : theme.laneTintB))

                        var divider = Path()
                        divider.move(to: CGPoint(x: 0, y: y + laneHeight))
                        divider.addLine(to: CGPoint(x: totalWidth, y: y + laneHeight))
                        ctx.stroke(divider, with: .color(theme.lineHair), lineWidth: 1)

                        let resolvedLabel = ctx.resolve(
                            Text(laneName)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(theme.ink2)
                        )
                        ctx.draw(resolvedLabel, at: CGPoint(x: 16, y: y + 18), anchor: .leading)
                    }

                    // 2. Atomic bundle corner-tick brackets (filtered to visible nodes)
                    let visibleIds = Set(visibleNodes.map(\.id))
                    let visibleBundleIds = Set(visibleNodes.compactMap(\.bundleId))
                    for bundle in slice.bundles where slice.chainFilter == "All" || visibleBundleIds.contains(bundle.id) {
                        let x0 = originX + CGFloat(bundle.startColumn) * columnSpacing - 12
                        let x1 = originX + CGFloat(bundle.endColumn) * columnSpacing + nodeWidth + 12
                        let y0 = originY + CGFloat(bundle.laneIndex) * laneHeight + 12
                        let y1 = y0 + laneHeight - 24
                        let tick: CGFloat = 10

                        var bracket = Path()
                        bracket.move(to: CGPoint(x: x0 + tick, y: y0))
                        bracket.addLine(to: CGPoint(x: x0, y: y0))
                        bracket.addLine(to: CGPoint(x: x0, y: y1))
                        bracket.addLine(to: CGPoint(x: x0 + tick, y: y1))
                        bracket.move(to: CGPoint(x: x1 - tick, y: y0))
                        bracket.addLine(to: CGPoint(x: x1, y: y0))
                        bracket.addLine(to: CGPoint(x: x1, y: y1))
                        bracket.addLine(to: CGPoint(x: x1 - tick, y: y1))
                        ctx.stroke(bracket, with: .color(theme.lineControl), style: StrokeStyle(lineWidth: 1.4, lineCap: .square))

                        if zoomScale >= 0.55 {
                            let tag = ctx.resolve(
                                Text(bundle.label)
                                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                                    .foregroundStyle(theme.ink3)
                            )
                            ctx.draw(tag, at: CGPoint(x: x0 + 6, y: y0 - 2), anchor: .bottomLeading)
                        }
                    }

                    // 3. Orthogonal 90/45 edges + circular port dots (filtered to visible endpoints)
                    for edge in slice.edges where visibleIds.contains(edge.fromNodeId) && visibleIds.contains(edge.toNodeId) {
                        guard let fromNode = visibleNodes.first(where: { $0.id == edge.fromNodeId }),
                              let toNode = visibleNodes.first(where: { $0.id == edge.toNodeId }) else {
                            continue
                        }
                        let p1 = CGPoint(x: center(for: fromNode).x + (fromNode.isAsyncBoundary ? 24 : nodeWidth * 0.5), y: center(for: fromNode).y)
                        let p2 = CGPoint(x: center(for: toNode).x - (toNode.isAsyncBoundary ? 24 : nodeWidth * 0.5), y: center(for: toNode).y)
                        let midX = (p1.x + p2.x) * 0.5

                        var line = Path()
                        line.move(to: p1)
                        line.addLine(to: CGPoint(x: midX, y: p1.y))
                        line.addLine(to: CGPoint(x: midX, y: p2.y))
                        line.addLine(to: p2)

                        let strokeStyle = edge.isAsync
                            ? StrokeStyle(lineWidth: 1.4, dash: [4, 3])
                            : StrokeStyle(lineWidth: 1.2)
                        ctx.stroke(line, with: .color(edge.isAsync ? theme.signalInk : theme.lineControl), style: strokeStyle)

                        // Circular port dots
                        ctx.fill(Path(ellipseIn: CGRect(x: p1.x - 3, y: p1.y - 3, width: 6, height: 6)), with: .color(theme.ink2))
                        ctx.fill(Path(ellipseIn: CGRect(x: p2.x - 3, y: p2.y - 3, width: 6, height: 6)), with: .color(edge.isAsync ? theme.signalInk : theme.ink2))
                    }

                    // 4. Pill nodes & 45-degree Async Bridge diamonds
                    for node in visibleNodes {
                        let c = center(for: node)
                        let isSelected = node.id == slice.selectedNodeId
                        let accent = node.symbol.semanticColor(in: theme)

                        if node.isAsyncBoundary {
                            let r: CGFloat = 24
                            var diamond = Path()
                            diamond.addLines([
                                CGPoint(x: c.x, y: c.y - r),
                                CGPoint(x: c.x + r, y: c.y),
                                CGPoint(x: c.x, y: c.y + r),
                                CGPoint(x: c.x - r, y: c.y),
                            ])
                            diamond.closeSubpath()
                            ctx.fill(diamond, with: .color(isSelected ? theme.signalWash : theme.raised))
                            ctx.stroke(diamond, with: .color(isSelected ? theme.signalInk : accent), lineWidth: isSelected ? 2.0 : 1.5)

                            if zoomScale >= 0.55 {
                                let label = ctx.resolve(
                                    Text(node.protocolName)
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(theme.ink)
                                )
                                ctx.draw(label, at: CGPoint(x: c.x, y: c.y + r + 10), anchor: .top)
                            }
                        } else {
                            let rect = CGRect(x: c.x - nodeWidth * 0.5, y: c.y - nodeHeight * 0.5, width: nodeWidth, height: nodeHeight)
                            let pill = Path(roundedRect: rect, cornerRadius: GlacierRadius.card)
                            ctx.fill(pill, with: .color(isSelected ? theme.signalWash : theme.raised))
                            ctx.stroke(
                                pill,
                                with: .color(isSelected ? theme.signalInk : (theme.isIncreasedContrast ? theme.lineControl : theme.lineHair)),
                                lineWidth: isSelected ? 1.8 : 1.0
                            )

                            // Leading status indicator dot (respects 1.5px stroke)
                            ctx.fill(
                                Path(ellipseIn: CGRect(x: rect.minX + 12, y: rect.minY + 15, width: 8, height: 8)),
                                with: .color(accent)
                            )

                            if zoomScale >= 0.55 {
                                let titleText = ctx.resolve(
                                    Text(node.title)
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(theme.ink)
                                )
                                ctx.draw(titleText, at: CGPoint(x: rect.minX + 28, y: rect.minY + 19), anchor: .leading)
                            }
                            if zoomScale >= 0.80 {
                                let subText = ctx.resolve(
                                    Text("\(node.protocolName) · \(displayAmount(for: node))")
                                        .font(.system(size: 11, weight: .regular, design: .monospaced))
                                        .foregroundStyle(theme.ink2)
                                )
                                ctx.draw(subText, at: CGPoint(x: rect.minX + 12, y: rect.maxY - 17), anchor: .leading)
                            }
                        }
                    }
                }
                .gesture(
                    DragGesture(minimumDistance: 4)
                        .onChanged { value in
                            panOffset = CGSize(
                                width: dragStartOffset.width + value.translation.width,
                                height: dragStartOffset.height + value.translation.height
                            )
                        }
                        .onEnded { _ in
                            dragStartOffset = panOffset
                        }
                )
                #if !os(watchOS)
                .gesture(
                    MagnifyGesture()
                        .onChanged { value in
                            zoomScale = min(max(baseZoomScale * value.magnification, 0.45), 1.6)
                        }
                        .onEnded { _ in
                            baseZoomScale = zoomScale
                        }
                )
                #endif
                .onTapGesture { location in
                    let world = CGPoint(
                        x: (location.x - panOffset.width) / zoomScale,
                        y: (location.y - panOffset.height) / zoomScale
                    )
                    if let hit = visibleNodes.first(where: { node in
                        let c = center(for: node)
                        let w = node.isAsyncBoundary ? 56 : nodeWidth
                        let h = node.isAsyncBoundary ? 56 : nodeHeight
                        return abs(world.x - c.x) <= w * 0.5 && abs(world.y - c.y) <= h * 0.5
                    }) {
                        onSelectNode(hit.id)
                    }
                }
            }
            .frame(height: max(260, CGFloat(slice.lanes.count) * laneHeight + 56))
            .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous)
                    .strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth)
            )
            .accessibilityIdentifier("hpm.railmap.canvas")
            .accessibilityLabel("Execution Rail Map DAG with \(visibleNodes.count) steps across \(slice.lanes.count) chains")

            // Synchronized accessible Steps Grid (SPEC-16 §5.3 #5 & §7.2 `hpm.railmap.steps-grid`)
            VStack(alignment: .leading, spacing: 0) {
                Text("Execution steps")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)
                    .padding(.bottom, GlacierSpacing.xs)

                ForEach(visibleNodes) { node in
                    let selected = node.id == slice.selectedNodeId
                    Button {
                        onSelectNode(node.id)
                    } label: {
                        HStack(spacing: GlacierSpacing.sm) {
                            GlacierStatusGlyphView(node.symbol, size: theme.isCvdPlus ? 20 : 16)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(node.title)
                                    .glacierText(.bodyMedium)
                                    .foregroundStyle(theme.ink)
                                Text("\(node.chainName) · \(node.protocolName) · \(node.selectorHex)")
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink3)
                            }
                            Spacer()
                            if let bundleId = node.bundleId {
                                Text(bundleId)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink2)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(RoundedRectangle(cornerRadius: 4).fill(theme.well))
                                    .accessibilityIdentifier("hpm.railmap.bundle.\(bundleId)")
                            }
                            Text(displayAmount(for: node))
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink)
                            Text(node.gasEstimate)
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                                .frame(minWidth: 72, alignment: .trailing)
                        }
                        .padding(.horizontal, GlacierSpacing.sm)
                        .padding(.vertical, 10)
                        .frame(minHeight: 44)
                        .background(selected ? theme.signalWash : theme.surface)
                    }
                    .buttonStyle(.plain)
                    .glacierHairlineTop()
                    .accessibilityIdentifier("hpm.railmap.node.\(node.id)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous)
                    .strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth)
            )
            .accessibilityIdentifier("hpm.railmap.steps-grid")
        }
    }

    private func zoomButton(label: String, accessibility: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .glacierText(.label)
                .foregroundStyle(theme.ink)
                .padding(.horizontal, 9)
                .frame(minWidth: 28, minHeight: 28)
                .background(RoundedRectangle(cornerRadius: GlacierRadius.badge).fill(theme.well))
                .overlay(RoundedRectangle(cornerRadius: GlacierRadius.badge).strokeBorder(theme.lineHair, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(accessibility)
    }
}
