import SwiftUI

/// Pure-SwiftUI watchOS companion app (`NAT-007` / `ADR-031`).
/// - ZERO Rust toolchain linkage (consumes `WatchSnapshotV1 <= 16,384 bytes` over `WatchConnectivity` / App Group).
/// - ZERO EVM private keys, seeds, or signing/broadcast UI (`INV-CLI-06`).
/// - True `#000000` outer bezel ground housing `#21151e` (`glacierSurface`) cards.
/// - Instrument Serif is intentionally omitted on watchOS (uses `SF Compact` per SPEC-16 §4.1).
@main
struct HpmWatchApp: App {
    @State private var store = WatchConnectivityStore()

    var body: some Scene {
        WindowGroup {
            WatchRootView(store: store)
                .task {
                    store.activate()
                }
        }
    }
}
