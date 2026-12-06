import SwiftUI
import WidgetKit

/// Entrypoint for both `HpmWidgetsExtension` (iOS/iPadOS + Live Activities) and
/// `HpmMacWidgetsExtension` (macOS Desktop Widgets).
/// Strictly zero Rust FFI linked — reads atomic `WidgetSnapshotV1` JSON (`<= 32 KiB`, `< 18 MiB` RAM).
@main
struct HpmWidgetsBundle: WidgetBundle {
    var body: some Widget {
        ShieldHealthWidget()
        FleetNavWidget()
        DeskDigestWidget()
        #if os(iOS) && canImport(ActivityKit)
        HpmExecutionActivity()
        BridgeSagaLiveActivity()
        PendingTxLiveActivity()
        SigningHandoffLiveActivity()
        SentinelThreatLiveActivity()
        #endif
    }
}
