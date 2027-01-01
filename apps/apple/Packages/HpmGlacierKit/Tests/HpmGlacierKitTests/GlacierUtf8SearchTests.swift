import Foundation
import XCTest
@testable import HpmGlacierKit

final class GlacierUtf8SearchTests: XCTestCase {
    private func makeRows(count: Int) -> [FleetPositionRow] {
        let protocols = ["Aave v3", "Aerodrome", "Morpho Blue", "Pendle v4", "Uniswap v4", "Curve NG"]
        let chains = ["Ethereum", "Base", "Optimism", "Arbitrum"]
        let assets = ["WETH/USDC", "wstETH/ETH", "cbBTC/USDC", "PT-wstETH", "Café Vault", "Cafe\u{301} Vault"]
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
            "cafe",
            "CAFE",
            "cafe\u{301}",
            "e",
            "E",
            "vault",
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

    func testDecomposedUnicodeMatchesSwiftReferenceSemanticsExactly() {
        let decomposed = "Cafe\u{301} Vault"
        let precomposed = "Café Vault"
        let trailingDecomposed = "Vault Cafe\u{301}"

        // Decomposed and precomposed forms must agree identically with String.lowercased().contains(...)
        XCTAssertFalse(GlacierUtf8Query("cafe").matches(decomposed))
        XCTAssertFalse(GlacierUtf8Query("CAFE").matches(decomposed))
        XCTAssertFalse(GlacierUtf8Query("e").matches(decomposed))
        XCTAssertFalse(GlacierUtf8Query("E").matches(decomposed))

        XCTAssertFalse(GlacierUtf8Query("cafe").matches(precomposed))
        XCTAssertFalse(GlacierUtf8Query("CAFE").matches(precomposed))
        XCTAssertFalse(GlacierUtf8Query("e").matches(precomposed))
        XCTAssertFalse(GlacierUtf8Query("E").matches(precomposed))

        XCTAssertTrue(GlacierUtf8Query("café").matches(decomposed))
        XCTAssertTrue(GlacierUtf8Query("CAFÉ").matches(decomposed))
        XCTAssertTrue(GlacierUtf8Query("cafe\u{301}").matches(precomposed))
        XCTAssertTrue(GlacierUtf8Query("vault").matches(decomposed))
        XCTAssertTrue(GlacierUtf8Query("vault").matches(trailingDecomposed))
        XCTAssertFalse(GlacierUtf8Query("cafe").matches(trailingDecomposed))
        XCTAssertFalse(GlacierUtf8Query("ab").matches("ab\u{301}c"))

        let haystacks = [
            decomposed,
            precomposed,
            trailingDecomposed,
            "ab\u{301}c",
            "A\u{301}B",
            "Pure ASCII Vault",
            "\u{212A}elvin Pool",
            "İstanbul Vault",
        ]
        let probeQueries = [
            "cafe", "CAFE", "café", "CAFÉ", "cafe\u{301}",
            "e", "E", "a", "ab", "vault", "kelvin", "istanbul",
        ]
        for h in haystacks {
            for q in probeQueries {
                let expected = h.lowercased().contains(q.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
                let actual = GlacierUtf8Query(q).matches(h)
                XCTAssertEqual(actual, expected, "Unicode parity mismatch for haystack='\(h)' query='\(q)'")
            }
        }

        // Verify row-level Mac Command Palette and iOS Search parity for decomposed vs precomposed names.
        // Use protocol/chain names without "e" so single-character query "e" exercises `name` directly.
        let decomposedRow = FleetPositionRow(
            id: "pos-decomposed",
            name: decomposed,
            protocolName: "Morpho",
            chainName: "OP",
            holderShort: "0x1111…2222",
            markUnits: 1_000_000,
            realizableUnits: 995_000,
            delta24hUnits: 1_200,
            exitGapBps: 12,
            healthFactorBps: 0,
            statusSymbol: .finalSealed,
            statusLabel: "Nominal",
            needsAttention: false,
            attentionReason: nil
        )
        let precomposedRow = FleetPositionRow(
            id: "pos-precomposed",
            name: precomposed,
            protocolName: "Morpho",
            chainName: "OP",
            holderShort: "0x1111…2222",
            markUnits: 1_000_000,
            realizableUnits: 995_000,
            delta24hUnits: 1_200,
            exitGapBps: 12,
            healthFactorBps: 0,
            statusSymbol: .finalSealed,
            statusLabel: "Nominal",
            needsAttention: false,
            attentionReason: nil
        )

        for q in ["cafe", "CAFE", "café", "CAFÉ", "cafe\u{301}", "e", "vault"] {
            let query = GlacierUtf8Query(q)
            let expectedIos = q == "café" || q == "CAFÉ" || q == "cafe\u{301}" || q == "vault"
            XCTAssertEqual(
                query.matchesFleetSearchRow(decomposedRow),
                expectedIos,
                "iOS decomposed mismatch for query='\(q)'"
            )
            XCTAssertEqual(
                query.matchesFleetSearchRow(precomposedRow),
                expectedIos,
                "iOS precomposed mismatch for query='\(q)'"
            )
            XCTAssertEqual(
                query.matchesMacPalettePositionRow(decomposedRow),
                expectedIos,
                "Mac decomposed mismatch for query='\(q)'"
            )
            XCTAssertEqual(
                query.matchesMacPalettePositionRow(precomposedRow),
                expectedIos,
                "Mac precomposed mismatch for query='\(q)'"
            )
        }
    }

    func testPaletteProtocolVersionsAndGapFragmentsMatchWholeSubtitle() {
        for gap in [Int64.min, -42, 0, 123, Int64.max] {
            for (proto, chain) in [("Aave v3", "Base"), ("Pool-42", "Layer 2"), ("Café v3", "Bäse")] {
                let row = FleetPositionRow(
                    id: "vault", name: "WETH", protocolName: proto, chainName: chain,
                    holderShort: "holder", markUnits: 0, realizableUnits: 0, delta24hUnits: 0,
                    exitGapBps: gap, healthFactorBps: 0, statusSymbol: .succeeded,
                    statusLabel: "Verified", needsAttention: false, attentionReason: nil
                )
                let subtitle = "\(proto) · \(chain) · gap \(gap) bps".lowercased()
                for raw in [
                    "AAVE V3", "v3", "v4", "3 · Base", "Base · gap 1", "Layer 2", "2 gap",
                    "Pool-42", "CAFÉ V3", "äse · GAP", " · gap \(gap)", " - ", "42", "0", "23 b",
                    "gap -4", "p 12", "gap \(gap) bps", "\(gap) bp", "  \(gap) BPS \n", "gap  1",
                ] {
                    let needle = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    XCTAssertEqual(
                        GlacierUtf8Query(raw).matchesMacPalettePositionRow(row),
                        row.name.lowercased().contains(needle) || subtitle.contains(needle),
                        "query = \(raw), subtitle = \(subtitle)"
                    )
                }
            }
        }
    }
}
