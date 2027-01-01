import Foundation
import XCTest
@testable import HpmGlacierKit

final class FleetSearchTests: XCTestCase {
    func testFleetSearchMatchesFoundationAcrossFieldsAndChains() {
        let repeated = String(repeating: "A", count: 40)
        let names = ["USDC / WETH #20", "AaAaB", "Pool [v2]", "Cafe\u{301}", "Straße", "Kelvin", repeated + "Z", ""]
        let rows = names.enumerated().map { index, name in
            FleetPositionRow(
                id: "row-\(index)", name: name, protocolName: index == 2 ? "Aave v3" : "Morpho",
                chainName: index.isMultiple(of: 2) ? "Base" : "Ethereum", holderShort: "holder",
                markUnits: 0, realizableUnits: 0, delta24hUnits: 0, exitGapBps: 0, healthFactorBps: 0,
                statusSymbol: .succeeded, statusLabel: index == 1 ? "Check HF" : "Verified",
                needsAttention: false, attentionReason: nil
            )
        }
        let searches = [
            "", " \n ", " wEth ", "#20", "aab", "[V2]", "{v2}", "AaVe", "EThEREUM", "CHECK HF", "v3\0", "aab\0",
            "k", "cafe", "CAFÉ", "strasse", "no match", "e", "A", String(repeated.suffix(31)) + "z",
            String(repeated.suffix(32)) + "z", repeated + "x",
        ]
        for chain in ["All", "base", "Ethereum"] {
            for search in searches {
                let query = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let expected = rows.filter { row in
                    guard chain == "All" || row.chainName.caseInsensitiveCompare(chain) == .orderedSame else {
                        return false
                    }
                    return query.isEmpty || [row.name, row.protocolName, row.chainName, row.statusLabel].contains {
                        $0.range(of: query, options: .caseInsensitive) != nil
                    }
                }
                XCTAssertEqual(
                    FleetSlice.computeFilteredRows(rows: rows, searchQuery: search, chainFilter: chain),
                    expected, "query=\(search), chain=\(chain)"
                )
            }
        }
    }
}
