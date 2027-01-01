import Foundation
import XCTest
@testable import HpmGlacierKit

final class FleetTableSortTests: XCTestCase {
    private struct MagnitudeComparator: SortComparator {
        var order: SortOrder = .forward

        func compare(_ lhs: Int64, _ rhs: Int64) -> ComparisonResult {
            if lhs.magnitude == rhs.magnitude { return .orderedSame }
            return (lhs.magnitude < rhs.magnitude) == (order == .forward) ? .orderedAscending : .orderedDescending
        }
    }

    func testNumericOrderAndFallbacksMatchFoundationOnFilteredRows() {
        let values: [Int64] = [0, .max, -4, .min, 4, -4, 0, 1]
        let rows = values.enumerated().map { index, value in
            FleetPositionRow(
                id: "pos-\(index)", name: "Pool \(values.count - index)",
                protocolName: "Aave", chainName: index == 0 ? "Base" : "Ethereum",
                holderShort: "holder", markUnits: 0, realizableUnits: value,
                delta24hUnits: values[values.count - index - 1],
                exitGapBps: Int64(index % 3), healthFactorBps: index == 3 ? 15_000 : 0,
                statusSymbol: .succeeded, statusLabel: "Verified",
                needsAttention: false, attentionReason: nil
            )
        }
        var fleet = FleetSlice(
            totalMarkUnits: 0, totalRealizableUnits: 0, inTransitUnits: 0, awaitingWave1Units: 0,
            totalDelta24hUnits: 0, fleetGapBps: 0, minHealthFactorBps: 0, baseCurrency: "USDC",
            searchQuery: "", chainFilter: "Ethereum", rows: rows, selectedRowId: nil,
            silencedRowIds: [], silencedRowExpiries: [:], isPartialTotal: false,
            isFixtureData: true, lastObservedAtUnixMs: nil
        )

        typealias Comparator = KeyPathComparator<FleetPositionRow>
        let sorts: [[Comparator]] = [
            [Comparator(\.realizableUnits)], [Comparator(\.delta24hUnits)],
            [Comparator(\.exitGapBps)], [Comparator(\.healthFactorBps)],
            [Comparator(\.name)], [Comparator(\.exitGapBps), Comparator(\.realizableUnits)],
            [Comparator(\.realizableUnits, comparator: MagnitudeComparator())], [],
        ]
        for sort in sorts {
            for order in [SortOrder.forward, .reverse] {
                var comparators = sort
                if !comparators.isEmpty { comparators[0].order = order }
                XCTAssertEqual(fleet.sortedFilteredRows(using: comparators), fleet.filteredRows.sorted(using: comparators))
            }
        }

        let defaultSort = [Comparator(\.realizableUnits, order: .reverse)]
        XCTAssertEqual(fleet.sortedFilteredRows(using: defaultSort).map(\.id),
                       ["pos-1", "pos-4", "pos-7", "pos-6", "pos-2", "pos-5", "pos-3"])
        fleet.searchQuery = "No matches"
        XCTAssertTrue(fleet.sortedFilteredRows(using: defaultSort).isEmpty)
    }
}
