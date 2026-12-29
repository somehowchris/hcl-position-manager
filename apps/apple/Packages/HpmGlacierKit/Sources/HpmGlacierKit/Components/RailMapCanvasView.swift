import SwiftUI

/// Resolved Rail Map edge pairing an edge directly with its O(1)-indexed visible endpoint nodes.
public struct RailMapResolvedEdge: Equatable, Sendable {
    public let edge: RailMapEdge
    public let fromNode: RailMapNode
    public let toNode: RailMapNode

    public init(edge: RailMapEdge, fromNode: RailMapNode, toNode: RailMapNode) {
        self.edge = edge
        self.fromNode = fromNode
        self.toNode = toNode
    }
}

/// Precomputed O(N + E) visible DAG lookup bundle built once outside the `Canvas` edge loop
/// (eliminates O(E * N) per-edge `visibleNodes.first(where:)` re-filtering at 120 Hz).
public struct RailMapVisibleGraph: Equatable, Sendable {
    public let visibleNodes: [RailMapNode]
    public let nodesById: [String: RailMapNode]
    public let visibleBundleIds: Set<String>
    public let resolvedEdges: [RailMapResolvedEdge]
    public let maxColumnIndex: Int

    public init(
        visibleNodes: [RailMapNode],
        nodesById: [String: RailMapNode],
        visibleBundleIds: Set<String>,
        resolvedEdges: [RailMapResolvedEdge],
        maxColumnIndex: Int
    ) {
        self.visibleNodes = visibleNodes
        self.nodesById = nodesById
        self.visibleBundleIds = visibleBundleIds
        self.resolvedEdges = resolvedEdges
        self.maxColumnIndex = maxColumnIndex
    }
}

/// Main-actor memoization cache for `RailMapVisibleGraph` so node-selection ticks, redaction toggles,
/// or unrelated parent updates reuse the resolved visible graph without reallocating `[String: RailMapNode]`,
/// `Set<String>`, or `[RailMapResolvedEdge]`.
@MainActor
private final class RailMapGraphCache {
    private var cachedLayoutHash: String?
    private var cachedChainFilter: String?
    private var cachedNodes: [RailMapNode] = []
    private var cachedEdges: [RailMapEdge] = []
    private var cachedGraph: RailMapVisibleGraph?

    nonisolated init() {}

    func visibleGraph(for slice: RailMapSlice) -> RailMapVisibleGraph {
        if let existing = cachedGraph,
           cachedLayoutHash == slice.layoutHash,
           cachedChainFilter == slice.chainFilter,
           cachedNodes == slice.nodes,
           cachedEdges == slice.edges {
            return existing
        }
        let resolved = RailMapCanvasView.resolveVisibleGraph(for: slice)
        cachedLayoutHash = slice.layoutHash
        cachedChainFilter = slice.chainFilter
        cachedNodes = slice.nodes
        cachedEdges = slice.edges
        cachedGraph = resolved
        return resolved
    }
}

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

    @State private var graphCache = RailMapGraphCache()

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

    /// Precomputes visible nodes, `nodesById` dictionary, visible bundles, and O(1)-resolved edges
    /// in a single O(N + E) pass outside the 120 Hz `Canvas` draw loop.
    public nonisolated static func resolveVisibleGraph(for slice: RailMapSlice) -> RailMapVisibleGraph {
        let visible: [RailMapNode]
        if slice.chainFilter == "All" {
            visible = slice.nodes
        } else {
            visible = slice.nodes.filter { $0.chainName.caseInsensitiveCompare(slice.chainFilter) == .orderedSame }
        }

        var maxCol = 2
        for node in slice.nodes where node.columnIndex > maxCol {
            maxCol = node.columnIndex
        }

        var nodesById: [String: RailMapNode] = [:]
        nodesById.reserveCapacity(visible.count)
        var visibleBundleIds: Set<String> = []
        for node in visible {
            if nodesById[node.id] == nil {
                nodesById[node.id] = node
            }
            if let bid = node.bundleId {
                visibleBundleIds.insert(bid)
            }
        }

        var resolvedEdges: [RailMapResolvedEdge] = []
        resolvedEdges.reserveCapacity(slice.edges.count)
        for edge in slice.edges {
            guard let fromNode = nodesById[edge.fromNodeId],
                  let toNode = nodesById[edge.toNodeId] else {
                continue
            }
            resolvedEdges.append(RailMapResolvedEdge(edge: edge, fromNode: fromNode, toNode: toNode))
        }

        return RailMapVisibleGraph(
            visibleNodes: visible,
            nodesById: nodesById,
            visibleBundleIds: visibleBundleIds,
            resolvedEdges: resolvedEdges,
            maxColumnIndex: maxCol
        )
    }

    public var body: some View {
        let graph = graphCache.visibleGraph(for: slice)

        return VStack(alignment: .leading, spacing: GlacierSpacing.md) {
            // Pan/zoom gesture @State is strictly isolated inside `RailMapInteractiveCanvasSection`
            // so 120 Hz drags and pinches never re-resolve `graph` or re-diff the Steps Grid below.
            RailMapInteractiveCanvasSection(
                slice: slice,
                graph: graph,
                redacted: redacted,
                onSelectNode: onSelectNode
            )

            // Synchronized accessible Steps Grid (SPEC-16 §5.3 #5 & §7.2 `hpm.railmap.steps-grid`)
            LazyVStack(alignment: .leading, spacing: 0) {
                Text("Execution steps")
                    .glacierText(.title)
                    .foregroundStyle(theme.ink)
                    .padding(.bottom, GlacierSpacing.xs)

                ForEach(graph.visibleNodes) { node in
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
}

/// Gesture-isolated 120 Hz interactive Rail Map toolbar and batched `SwiftUI Canvas`.
/// Owns `@State` pan/zoom offsets locally and batches lane dividers, bundle brackets,
/// sync/async edges, port dots, and unselected node pills into O(1) GPU draw calls per frame.
private struct RailMapInteractiveCanvasSection: View {
    @Environment(\.glacierTheme) private var theme

    let slice: RailMapSlice
    let graph: RailMapVisibleGraph
    let redacted: Bool
    let onSelectNode: (String) -> Void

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

    var body: some View {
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
                    baseZoomScale = zoomScale
                }
                Text("\(Int(round(zoomScale * 100)))%")
                    .glacierText(.axisTick)
                    .monospacedDigit()
                    .foregroundStyle(theme.ink2)
                    .frame(width: 40)
                zoomButton(label: "+", accessibility: "Zoom in") {
                    zoomScale = min(1.6, zoomScale + 0.15)
                    baseZoomScale = zoomScale
                }
                zoomButton(label: "Reset", accessibility: "Reset pan and zoom") {
                    zoomScale = 1.0
                    baseZoomScale = 1.0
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

                    let totalWidth = max(size.width / zoomScale + 200, CGFloat(max(3, graph.maxColumnIndex) + 1) * columnSpacing + 180)

                    // 1. Chain swimlanes (batched divider path)
                    var laneDividers = Path()
                    for (idx, laneName) in slice.lanes.enumerated() {
                        let y = originY + CGFloat(idx) * laneHeight
                        let laneRect = CGRect(x: 0, y: y, width: totalWidth, height: laneHeight)
                        ctx.fill(Path(laneRect), with: .color(idx % 2 == 0 ? theme.laneTintA : theme.laneTintB))

                        laneDividers.move(to: CGPoint(x: 0, y: y + laneHeight))
                        laneDividers.addLine(to: CGPoint(x: totalWidth, y: y + laneHeight))

                        let resolvedLabel = ctx.resolve(
                            Text(laneName)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(theme.ink2)
                        )
                        ctx.draw(resolvedLabel, at: CGPoint(x: 16, y: y + 18), anchor: .leading)
                    }
                    if !laneDividers.isEmpty {
                        ctx.stroke(laneDividers, with: .color(theme.lineHair), lineWidth: 1)
                    }

                    // 2. Atomic bundle corner-tick brackets (batched into 1 path, filtered to visible nodes)
                    let visibleBundleIds = graph.visibleBundleIds
                    var bundleBrackets = Path()
                    let tick: CGFloat = 10
                    for bundle in slice.bundles where slice.chainFilter == "All" || visibleBundleIds.contains(bundle.id) {
                        let x0 = originX + CGFloat(bundle.startColumn) * columnSpacing - 12
                        let x1 = originX + CGFloat(bundle.endColumn) * columnSpacing + nodeWidth + 12
                        let y0 = originY + CGFloat(bundle.laneIndex) * laneHeight + 12
                        let y1 = y0 + laneHeight - 24

                        bundleBrackets.move(to: CGPoint(x: x0 + tick, y: y0))
                        bundleBrackets.addLine(to: CGPoint(x: x0, y: y0))
                        bundleBrackets.addLine(to: CGPoint(x: x0, y: y1))
                        bundleBrackets.addLine(to: CGPoint(x: x0 + tick, y: y1))
                        bundleBrackets.move(to: CGPoint(x: x1 - tick, y: y0))
                        bundleBrackets.addLine(to: CGPoint(x: x1, y: y0))
                        bundleBrackets.addLine(to: CGPoint(x: x1, y: y1))
                        bundleBrackets.addLine(to: CGPoint(x: x1 - tick, y: y1))

                        if zoomScale >= 0.55 {
                            let tag = ctx.resolve(
                                Text(bundle.label)
                                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                                    .foregroundStyle(theme.ink3)
                            )
                            ctx.draw(tag, at: CGPoint(x: x0 + 6, y: y0 - 2), anchor: .bottomLeading)
                        }
                    }
                    if !bundleBrackets.isEmpty {
                        ctx.stroke(bundleBrackets, with: .color(theme.lineControl), style: StrokeStyle(lineWidth: 1.4, lineCap: .square))
                    }

                    // 3. Orthogonal 90/45 edges + circular port dots (batched into 4 paths: O(1) GPU commands)
                    var syncEdgesPath = Path()
                    var asyncEdgesPath = Path()
                    var neutralDotsPath = Path()
                    var asyncDotsPath = Path()

                    for resolved in graph.resolvedEdges {
                        let edge = resolved.edge
                        let fromNode = resolved.fromNode
                        let toNode = resolved.toNode
                        let fromCenter = center(for: fromNode)
                        let toCenter = center(for: toNode)
                        let p1 = CGPoint(x: fromCenter.x + (fromNode.isAsyncBoundary ? 24 : nodeWidth * 0.5), y: fromCenter.y)
                        let p2 = CGPoint(x: toCenter.x - (toNode.isAsyncBoundary ? 24 : nodeWidth * 0.5), y: toCenter.y)
                        let midX = (p1.x + p2.x) * 0.5

                        if edge.isAsync {
                            asyncEdgesPath.move(to: p1)
                            asyncEdgesPath.addLine(to: CGPoint(x: midX, y: p1.y))
                            asyncEdgesPath.addLine(to: CGPoint(x: midX, y: p2.y))
                            asyncEdgesPath.addLine(to: p2)
                            neutralDotsPath.addEllipse(in: CGRect(x: p1.x - 3, y: p1.y - 3, width: 6, height: 6))
                            asyncDotsPath.addEllipse(in: CGRect(x: p2.x - 3, y: p2.y - 3, width: 6, height: 6))
                        } else {
                            syncEdgesPath.move(to: p1)
                            syncEdgesPath.addLine(to: CGPoint(x: midX, y: p1.y))
                            syncEdgesPath.addLine(to: CGPoint(x: midX, y: p2.y))
                            syncEdgesPath.addLine(to: p2)
                            neutralDotsPath.addEllipse(in: CGRect(x: p1.x - 3, y: p1.y - 3, width: 6, height: 6))
                            neutralDotsPath.addEllipse(in: CGRect(x: p2.x - 3, y: p2.y - 3, width: 6, height: 6))
                        }
                    }
                    if !syncEdgesPath.isEmpty {
                        ctx.stroke(syncEdgesPath, with: .color(theme.lineControl), style: StrokeStyle(lineWidth: 1.2))
                    }
                    if !asyncEdgesPath.isEmpty {
                        ctx.stroke(asyncEdgesPath, with: .color(theme.signalInk), style: StrokeStyle(lineWidth: 1.4, dash: [4, 3]))
                    }
                    if !neutralDotsPath.isEmpty {
                        ctx.fill(neutralDotsPath, with: .color(theme.ink2))
                    }
                    if !asyncDotsPath.isEmpty {
                        ctx.fill(asyncDotsPath, with: .color(theme.signalInk))
                    }

                    // 4. Pill nodes & 45-degree Async Bridge diamonds (batch unselected pill geometry)
                    var unselectedPillsPath = Path()
                    for node in graph.visibleNodes where !node.isAsyncBoundary && node.id != slice.selectedNodeId {
                        let c = center(for: node)
                        let rect = CGRect(x: c.x - nodeWidth * 0.5, y: c.y - nodeHeight * 0.5, width: nodeWidth, height: nodeHeight)
                        unselectedPillsPath.addRoundedRect(
                            in: rect,
                            cornerSize: CGSize(width: GlacierRadius.card, height: GlacierRadius.card)
                        )
                    }
                    if !unselectedPillsPath.isEmpty {
                        ctx.fill(unselectedPillsPath, with: .color(theme.raised))
                        ctx.stroke(
                            unselectedPillsPath,
                            with: .color(theme.isIncreasedContrast ? theme.lineControl : theme.lineHair),
                            lineWidth: 1.0
                        )
                    }

                    for node in graph.visibleNodes {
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
                            if isSelected {
                                let pill = Path(roundedRect: rect, cornerRadius: GlacierRadius.card)
                                ctx.fill(pill, with: .color(theme.signalWash))
                                ctx.stroke(pill, with: .color(theme.signalInk), lineWidth: 1.8)
                            }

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
                    if let hit = graph.visibleNodes.first(where: { node in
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
            .accessibilityLabel("Execution Rail Map DAG with \(graph.visibleNodes.count) steps across \(slice.lanes.count) chains")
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
