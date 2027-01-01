import XCTest
@testable import HpmGlacierKit

final class FleetSilenceTests: XCTestCase {
    func testForegroundTickRestoresOnlyDueRowsInPortfolioOrder() throws {
        var reducer = HpmStateReducer(config: TestHarnessConfig(fixtureMode: true))
        let start = reducer.snapshot.shell.nowUnixMs
        let queue = reducer.snapshot.fleet.needsYouRows
        let renewed = try XCTUnwrap(queue.dropFirst().first)
        XCTAssertGreaterThanOrEqual(queue.count, 3)

        for row in queue.reversed() {
            _ = reducer.reduce(.silenceFleetRow(row.id))
        }
        _ = reducer.reduce(.tick(nowUnixMs: start + 1_000))
        _ = reducer.reduce(.silenceFleetRow(renewed.id))
        let before = reducer.snapshot
        XCTAssertTrue(before.fleet.needsYouRows.isEmpty)

        let (due, effects) = reducer.reduce(.tick(nowUnixMs: start + 3_600_000))
        XCTAssertTrue(effects.isEmpty)
        XCTAssertEqual(due.sliceRevs.fleetRev, before.sliceRevs.fleetRev + 1)
        XCTAssertEqual(due.fleet.silencedRowIds, [renewed.id])
        XCTAssertEqual(due.fleet.silencedRowExpiries, [renewed.id: start + 3_601_000])
        XCTAssertEqual(due.fleet.needsYouRows, queue.filter { $0.id != renewed.id })
        XCTAssertEqual(due.fleet.filteredRows, before.fleet.filteredRows)
        XCTAssertTrue(before.fleet.needsYouRows.isEmpty)

        let (early, _) = reducer.reduce(.tick(nowUnixMs: start + 3_600_999))
        XCTAssertEqual(early.sliceRevs.fleetRev, due.sliceRevs.fleetRev)
        XCTAssertEqual(early.fleet.needsYouRows, due.fleet.needsYouRows)

        let (restored, _) = reducer.reduce(.tick(nowUnixMs: start + 3_601_000))
        XCTAssertEqual(restored.sliceRevs.fleetRev, due.sliceRevs.fleetRev + 1)
        XCTAssertTrue(restored.fleet.silencedRowIds.isEmpty)
        XCTAssertTrue(restored.fleet.silencedRowExpiries.isEmpty)
        XCTAssertEqual(restored.fleet.needsYouRows, queue)
    }
}
