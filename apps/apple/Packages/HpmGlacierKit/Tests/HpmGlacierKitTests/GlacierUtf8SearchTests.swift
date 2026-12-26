import Foundation
import XCTest
@testable import HpmGlacierKit

final class GlacierUtf8SearchTests: XCTestCase {
    private func makeRows(count: Int) -> [FleetPositionRow] {
        let protocols = ["Aave v3", "Aerodrome", "Morpho Blue", "Pendle v4", "Uniswap v4", "Curve NG"]
        let chains = ["Ethereum", "Base", "Optimism", "Arbitrum"]
        let assets = ["WETH/USDC", "wstETH/ETH", "cbBTC/USDC", "PT-wstETH", "Café Vault"]
        return (0..<count).map { i in
            let name: String
            if i == count - 3 {
                name = "Makina Rare Vault #\(i)"
            } else if i == count - 2 {
                name = "İstanbul \u{212A}elvin Pool #\(i)"
            } else {
                name = "\(assets[i % assets.count]) #\(i)"
            }
            // Include negative, zero, and positive exitGapBps values.
            let gapBps: Int64 = Int64((i % 300) - 25)
            return FleetPositionRow(
                id: "pos-\(i)",
                name: name,
                protocolName: protocols[i % protocols.count],
                chainName: chains[i % chains.count],
                holderShort: "0x1111…2222",
                markUnits: 1_000_000,
                realizableUnits: 995_000,
                delta24hUnits: 1_200,
                exitGapBps: gapBps,
                healthFactorBps: 0,
                statusSymbol: .finalSealed,
                statusLabel: "Nominal",
                needsAttention: false,
                attentionReason: nil
            )
        }
    }

    func testEmptyAsciiUnicodeAndGlueQueriesMatchReferenceVerbatimAcross1000Rows() {
        let rows = makeRows(count: 1_000)
        let queries = [
            "",
            "   \t\n  ",
            "a",
            "g",
            "p",
            "s",
            "ap",
            "ps",
            "gap",
            "BPS",
            "·",
            "gap 42 bps",
            "gap -15 bps",
            "gap 0 bps",
            "-10",
            "aave · base",
            "aave",
            "PENDLE",
            "Makina",
            "997",
            "zzzz_none",
            "café",
            "CAFÉ",
            "kelvin",
            "istanbul",
        ]

        for rawQuery in queries {
            let trimmedLower = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let query = GlacierUtf8Query(rawQuery)

            let expectedMacIds: [String]
            let expectedIosIds: [String]
            if trimmedLower.isEmpty {
                expectedMacIds = rows.map(\.id)
                expectedIosIds = rows.map(\.id)
            } else {
                expectedMacIds = rows.compactMap { row in
                    let subtitle = "\(row.protocolName) · \(row.chainName) · gap \(row.exitGapBps) bps"
                    let hit = row.name.lowercased().contains(trimmedLower)
                        || subtitle.lowercased().contains(trimmedLower)
                    return hit ? row.id : nil
                }
                expectedIosIds = rows.compactMap { row in
                    let hit = row.name.lowercased().contains(trimmedLower)
                        || row.protocolName.lowercased().contains(trimmedLower)
                        || row.chainName.lowercased().contains(trimmedLower)
                    return hit ? row.id : nil
                }
            }

            let actualMacIds = rows.filter { query.matchesMacPalettePositionRow($0) }.map(\.id)
            let actualIosIds = rows.filter { query.matchesFleetSearchRow($0) }.map(\.id)

            XCTAssertEqual(actualMacIds, expectedMacIds, "Mac parity mismatch for query='\(rawQuery)'")
            XCTAssertEqual(actualIosIds, expectedIosIds, "iOS parity mismatch for query='\(rawQuery)'")
        }
    }

    func testStandaloneMatchesHandlesBoundariesAndUnicodeCaseFolding() {
        XCTAssertTrue(GlacierUtf8Query("").matches("Anything"))
        XCTAssertTrue(GlacierUtf8Query("  ").matches(""))
        XCTAssertTrue(GlacierUtf8Query("SIG").matches("Review & Sign"))
        XCTAssertFalse(GlacierUtf8Query("sentinel").matches("Rail Map"))
        XCTAssertTrue(GlacierUtf8Query("kelvin").matches("\u{212A}elvin"))
        XCTAssertTrue(GlacierUtf8Query("CAFÉ").matches("Café Vault"))
        XCTAssertFalse(GlacierUtf8Query("longer_than_haystack").matches("short"))
    }
}
