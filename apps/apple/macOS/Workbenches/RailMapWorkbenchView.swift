import HpmGlacierKit
import SwiftUI

/// macOS Lonser Rail Map workbench hosting the 120Hz pan/zoom DAG + synchronized accessible Steps Grid.
struct RailMapWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Lonser rail map")
                            .glacierText(.pageTitle)
                            .foregroundStyle(theme.ink)
                        Text("Deterministic content-addressed DAG (0px drift on status tick) · Select any node to inspect lowered ABI.")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                    StatusPillView(
                        symbol: .atomicBundle,
                        label: "\(store.railMap.bundles.count) atomic bundles",
                        compact: false
                    )
                }

                // Chain filter placed directly above the Rail Map DAG it filters
                HStack {
                    Picker(
                        "Chain",
                        selection: Binding(
                            get: { store.railMap.chainFilter },
                            set: { store.dispatch(.setRailChainFilter($0)) }
                        )
                    ) {
                        Text("All").tag("All")
                        Text("Ethereum L1").tag("Ethereum L1")
                        Text("Base L2").tag("Base L2")
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 280)
                    Spacer()
                }

                RailMapCanvasView(
                    slice: store.railMap,
                    redacted: store.shell.privacyMode.isRedacted
                ) { nodeId in
                    store.dispatch(.selectRailNode(nodeId))
                    GlacierHaptics.shared.play(.tick, disabled: store.testConfig.disableMotion)
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }
}
