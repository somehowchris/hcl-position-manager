import Foundation
import SwiftUI
import XCTest
#if canImport(CoreGraphics)
import CoreGraphics
#endif
@testable import HpmGlacierKit

private struct StillWaterTestRow: Identifiable, Equatable {
    let id: String
    let value: Int
}

final class GlacierWave18HotpathTests: XCTestCase {
    // MARK: - StillWaterController

    @MainActor
    func testStillWaterSteadyReorderedAdditionsRemovalsAndDuplicates() {
        let controller = StillWaterController()
        let initial = [
            StillWaterTestRow(id: "r1", value: 10),
            StillWaterTestRow(id: "r2", value: 20),
            StillWaterTestRow(id: "r3", value: 30),
        ]

        // Unfrozen passes live rows through verbatim.
        XCTAssertEqual(controller.stabilizedRows(initial), initial)

        controller.beginInteraction(currentRowIds: initial.map(\.id))
        XCTAssertTrue(controller.isFrozen)
        XCTAssertFalse(controller.isAmbientIdle)

        // Steady-order fast path preserves updated live values in-place.
        let updatedSteady = [
            StillWaterTestRow(id: "r1", value: 11),
            StillWaterTestRow(id: "r2", value: 22),
            StillWaterTestRow(id: "r3", value: 33),
        ]
        XCTAssertEqual(controller.stabilizedRows(updatedSteady), updatedSteady)

        // Reordered + removed ("r2") + added ("r4", "r5") keeps frozen order then appends additions in live order.
        let reorderedWithChanges = [
            StillWaterTestRow(id: "r3", value: 300),
            StillWaterTestRow(id: "r4", value: 400),
            StillWaterTestRow(id: "r1", value: 100),
            StillWaterTestRow(id: "r5", value: 500),
        ]
        XCTAssertEqual(
            controller.stabilizedRows(reorderedWithChanges),
            [
                StillWaterTestRow(id: "r1", value: 100),
                StillWaterTestRow(id: "r3", value: 300),
                StillWaterTestRow(id: "r4", value: 400),
                StillWaterTestRow(id: "r5", value: 500),
            ]
        )

        // Empty live rows return empty cleanly.
        XCTAssertEqual(controller.stabilizedRows([StillWaterTestRow]()), [])

        // Duplicate live IDs never trap (unlike Dictionary(uniqueKeysWithValues:)).
        let withDupLive = [
            StillWaterTestRow(id: "r3", value: 1),
            StillWaterTestRow(id: "r1", value: 2),
            StillWaterTestRow(id: "r1", value: 3),
        ]
        XCTAssertEqual(
            controller.stabilizedRows(withDupLive),
            [
                StillWaterTestRow(id: "r1", value: 2),
                StillWaterTestRow(id: "r3", value: 1),
                StillWaterTestRow(id: "r1", value: 3),
            ]
        )

        controller.commitPendingMoves()
        XCTAssertFalse(controller.isFrozen)
        XCTAssertEqual(controller.pendingMovesCount, 0)
        XCTAssertEqual(controller.stabilizedRows(reorderedWithChanges), reorderedWithChanges)
    }

    @MainActor
    func testStillWaterBeginInteractionIdempotencyAndObserveLiveOrder() {
        let controller = StillWaterController()
        controller.beginInteraction(currentRowIds: ["a", "b", "c", "d"])
        XCTAssertTrue(controller.isFrozen)

        // Repeated beginInteraction during drag must NOT overwrite frozen order.
        controller.beginInteraction(currentRowIds: ["d", "c", "b", "a"])
        controller.observeLiveOrder(["a", "b", "c", "d"])
        XCTAssertEqual(controller.pendingMovesCount, 0)

        // Swap "a" and "c": 2 rows moved relative to frozen rank.
        controller.observeLiveOrder(["c", "b", "a", "d"])
        XCTAssertEqual(controller.pendingMovesCount, 2)

        // Removal + addition: "c" moved from 2->0, "a" moved from 0->1, "e" is new -> 2 moves.
        controller.observeLiveOrder(["c", "a", "e"])
        XCTAssertEqual(controller.pendingMovesCount, 2)

        // Re-evaluating identical live order stays idempotent.
        controller.observeLiveOrder(["c", "a", "e"])
        XCTAssertEqual(controller.pendingMovesCount, 2)

        // Ending interaction with disableMotion commits immediately and resets pending moves.
        controller.endInteraction(disableMotion: true)
        XCTAssertFalse(controller.isFrozen)
        XCTAssertEqual(controller.pendingMovesCount, 0)

        controller.observeLiveOrder(["d", "c", "b", "a"])
        XCTAssertEqual(controller.pendingMovesCount, 0)
    }

    // MARK: - HoldToArmButton Fingerprint Normalization

    func testHoldToArmNormalizeFingerprintCharsParity() {
        let samples = [
            "0x39B4F2",
            "0x",
            "",
            "39b",
            "00x123456",
            "0X39B4",
            "0xabcdef1234",
            "0xAB0xCD",
            "0xé12345",
        ]
        for raw in samples {
            let expected = Array(
                String(
                    (raw.replacingOccurrences(of: "0x", with: "").lowercased() + "000000")
                        .prefix(GlacierMotion.holdToArmCharCount)
                )
            )
            XCTAssertEqual(
                HoldToArmButton.normalizeFingerprintChars(raw),
                expected,
                "Mismatch for raw fingerprint '\(raw)'"
            )
        }
    }

    // MARK: - GlacierNumberFormatter UTF-8 Buffer Parity

    func testFormatSignedScaledExhaustiveByteParity() {
        let values: [Int64] = [
            Int64.min,
            Int64.min + 1,
            -999_999_999_999,
            -5_000_000,
            -1_000,
            -999,
            -100,
            -5,
            -1,
            0,
            1,
            5,
            99,
            100,
            999,
            1_000,
            124_015,
            999_999_999_999,
            Int64.max,
        ]
        let scales = [-1, 0, 1, 2, 3, 6, 8]
        let symbols: [String?] = [nil, "", "USDC", "€"]

        for raw in values {
            for scale in scales {
                for locale in GlacierLocale.allCases {
                    for showPlus in [false, true] {
                        for incomplete in [false, true] {
                            for symbol in symbols {
                                let actual = GlacierNumberFormatter.formatSignedScaled(
                                    raw,
                                    scale: scale,
                                    symbol: symbol,
                                    showPlus: showPlus,
                                    incomplete: incomplete,
                                    locale: locale
                                )
                                let expected = Self.referenceFormatSignedScaled(
                                    raw,
                                    scale: scale,
                                    symbol: symbol,
                                    showPlus: showPlus,
                                    incomplete: incomplete,
                                    locale: locale
                                )
                                XCTAssertEqual(
                                    actual,
                                    expected,
                                    "raw=\(raw) scale=\(scale) locale=\(locale) plus=\(showPlus) inc=\(incomplete) sym=\(String(describing: symbol))"
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    func testFormatCountdownBlockPinHexAndLocalizeParity() {
        // formatCountdown
        let countdownCases: [(Int, String)] = [
            (-42, "00:00"),
            (0, "00:00"),
            (5, "00:05"),
            (59, "00:59"),
            (60, "01:00"),
            (61, "01:01"),
            (3_599, "59:59"),
            (3_600, "01:00:00"),
            (3_661, "01:01:01"),
            (359_999, "99:59:59"),
            (360_000, "100:00:00"),
            (444_306, "123:25:06"),
        ]
        for (secs, expected) in countdownCases {
            XCTAssertEqual(GlacierNumberFormatter.formatCountdown(seconds: secs), expected)
        }

        // formatBlockPin
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(0, locale: .enUS), "#0")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(999, locale: .enUS), "#999")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(1_000, locale: .enUS), "#1,000")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(54_218_400, locale: .enUS), "#54,218,400")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(54_218_400, locale: .deCH), "#54\u{2019}218\u{2019}400")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(54_218_400, locale: .pseudo), "#54,218,400")
        XCTAssertEqual(GlacierNumberFormatter.formatBlockPin(UInt64.max, locale: .enUS), "#18,446,744,073,709,551,615")
        XCTAssertEqual(
            GlacierNumberFormatter.formatBlockPin(UInt64.max, locale: .deCH),
            "#18\u{2019}446\u{2019}744\u{2019}073\u{2019}709\u{2019}551\u{2019}615"
        )

        // groupHexFingerprint
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0x8e4a39b4f201"), "8e4a 39b4 f201")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0x8E4A 39B4 f201"), "8e4a 39b4 f201")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("00xabcd"), "0abc d")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0 xabcd"), "0xab cd")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0Xabcd"), "0xab cd")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0x"), "")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint(""), "")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0xabcdef", groupSize: 2), "ab cd ef")
        XCTAssertEqual(GlacierNumberFormatter.groupHexFingerprint("0xabcdef", groupSize: 1), "ab cd ef")

        // localizePreformatted
        XCTAssertEqual(GlacierNumberFormatter.localizePreformatted("-50,000.00 USDC", locale: .enUS), "\u{2212}50,000.00 USDC")
        XCTAssertEqual(
            GlacierNumberFormatter.localizePreformatted("-50,000.00 USDC", locale: .deCH),
            "\u{2212}50\u{2019}000.00 USDC"
        )
        XCTAssertEqual(
            GlacierNumberFormatter.localizePreformatted("-50,000.00 USDC", locale: .pseudo),
            "[\u{2212}50,000.00 USDC ···]"
        )
        XCTAssertEqual(GlacierNumberFormatter.localizePreformatted("42.00 USDC", locale: .enUS), "42.00 USDC")
        XCTAssertEqual(GlacierNumberFormatter.localizePreformatted("", locale: .deCH), "")
    }

    // MARK: - GlacierTheme 16-Slot Lookup Table

    func testGlacierThemeResolveAll16CombinationsMatchUncached() {
        let schemes: [ColorScheme] = [.light, .dark]
        for scheme in schemes {
            for contrast in GlacierContrastMode.allCases {
                for cvd in GlacierCvdMode.allCases {
                    for reduceTransparency in [false, true] {
                        let cached = GlacierTheme.resolve(
                            colorScheme: scheme,
                            contrast: contrast,
                            cvd: cvd,
                            reduceTransparency: reduceTransparency
                        )
                        let uncachedPalette = GlacierPalette.resolve(
                            appearance: scheme == .dark ? .dark : .light,
                            isIncreasedContrast: contrast == .more,
                            isCvdPlus: cvd == .plus,
                            reduceTransparency: reduceTransparency
                        )
                        let expected = GlacierTheme(
                            palette: uncachedPalette,
                            reduceTransparency: reduceTransparency
                        )
                        XCTAssertEqual(cached, expected)
                        XCTAssertEqual(cached.colorScheme, scheme)
                        XCTAssertEqual(cached.isIncreasedContrast, contrast == .more)
                        XCTAssertEqual(cached.isCvdPlus, cvd == .plus)
                        XCTAssertEqual(cached.reduceTransparency, reduceTransparency)
                    }
                }
            }
        }
    }

    // MARK: - GlacierGlyphTileCache

    #if canImport(CoreGraphics)
    @MainActor
    func testGlyphTileCacheRendersAllSymbolsAndIsolatesExactScales() {
        let cache = GlacierGlyphTileCache(maxEntries: 64)
        let themes: [GlacierTheme] = [
            .resolve(colorScheme: .light, contrast: .standard, cvd: .off),
            .resolve(colorScheme: .dark, contrast: .standard, cvd: .off),
            .resolve(colorScheme: .light, contrast: .more, cvd: .plus),
        ]

        // Every canonical symbol renders a valid non-empty CGImage and hits on repeat.
        for theme in themes {
            for symbol in GlacierSymbol.allCases {
                let first = cache.tile(
                    symbol: symbol,
                    variant: .outlined,
                    size: 16,
                    displayScale: 2,
                    theme: theme,
                    colorOverride: nil
                )
                XCTAssertNotNil(first, "Expected cached tile for \(symbol)")
                XCTAssertEqual(first?.image.width, 32)
                XCTAssertEqual(first?.image.height, 32)
            }
        }

        let hitsBefore = cache.hitCount
        let missesBefore = cache.missCount
        let repeatTile = cache.tile(
            symbol: .critical,
            variant: .outlined,
            size: 16,
            displayScale: 2,
            theme: themes[2],
            colorOverride: nil
        )
        XCTAssertNotNil(repeatTile)
        XCTAssertEqual(cache.hitCount, hitsBefore + 1)
        XCTAssertEqual(cache.missCount, missesBefore)

        // Bounded eviction holds strictly under maxEntries.
        XCTAssertLessThanOrEqual(cache.entryCount, 64)
        let tinyCache = GlacierGlyphTileCache(maxEntries: 4)
        for symbol in GlacierSymbol.allCases.prefix(6) {
            XCTAssertNotNil(
                tinyCache.tile(
                    symbol: symbol,
                    variant: .outlined,
                    size: 16,
                    displayScale: 2,
                    theme: themes[0],
                    colorOverride: nil
                )
            )
        }
        XCTAssertEqual(tinyCache.entryCount, 4)
        XCTAssertEqual(tinyCache.missCount, 6)

        // Nearby fractional sizes must not collide in key identity.
        let keyA = cache.makeKey(symbol: .caution, variant: .outlined, size: 14.0, displayScale: 2.0, theme: themes[0], colorOverride: nil)
        let keyB = cache.makeKey(symbol: .caution, variant: .outlined, size: 14.004, displayScale: 2.0, theme: themes[0], colorOverride: nil)
        XCTAssertNotNil(keyA)
        XCTAssertNotNil(keyB)
        XCTAssertNotEqual(keyA, keyB)

        // -0.0 and +0.0 canonicalize identically.
        XCTAssertEqual(
            GlacierGlyphTileCache.canonicalBitPattern(-0.0),
            GlacierGlyphTileCache.canonicalBitPattern(0.0)
        )

        // Non-finite, non-positive, and oversized requests fall back cleanly to Canvas (nil).
        XCTAssertNil(cache.tile(symbol: .live, variant: .outlined, size: .nan, displayScale: 2, theme: themes[0], colorOverride: nil))
        XCTAssertNil(cache.tile(symbol: .live, variant: .outlined, size: .infinity, displayScale: 2, theme: themes[0], colorOverride: nil))
        XCTAssertNil(cache.tile(symbol: .live, variant: .outlined, size: 0, displayScale: 2, theme: themes[0], colorOverride: nil))
        XCTAssertNil(cache.tile(symbol: .live, variant: .outlined, size: 200, displayScale: 2, theme: themes[0], colorOverride: nil))
    }
    #endif

    // MARK: - Reference Helper

    private static func referenceFormatSignedScaled(
        _ rawUnits: Int64,
        scale: Int,
        symbol: String?,
        showPlus: Bool,
        incomplete: Bool,
        locale: GlacierLocale
    ) -> String {
        let isNegative = rawUnits < 0
        let magnitude: UInt64 = rawUnits == Int64.min
            ? UInt64(Int64.max) &+ 1
            : UInt64(isNegative ? -rawUnits : rawUnits)
        let sign = isNegative ? "\u{2212}" : ((showPlus && magnitude > 0) ? "+" : "")
        let digits = String(magnitude)
        let wholePart: String
        let fracPart: String
        if scale <= 0 {
            wholePart = digits
            fracPart = ""
        } else if digits.count <= scale {
            wholePart = "0"
            fracPart = String(repeating: "0", count: scale - digits.count) + digits
        } else {
            let splitIndex = digits.index(digits.endIndex, offsetBy: -scale)
            wholePart = String(digits[..<splitIndex])
            fracPart = String(digits[splitIndex...])
        }
        let sep = (locale == .deCH) ? "\u{2019}" : ","
        var grouped = ""
        for (idx, ch) in wholePart.enumerated() {
            if idx > 0 && (wholePart.count - idx) % 3 == 0 {
                grouped.append(sep)
            }
            grouped.append(ch)
        }
        let prefix = incomplete ? "\u{2265} " : ""
        let number = fracPart.isEmpty ? "\(prefix)\(sign)\(grouped)" : "\(prefix)\(sign)\(grouped).\(fracPart)"
        let decorated = (symbol.map { !$0.isEmpty } ?? false) ? "\(number) \(symbol ?? "")" : number
        return locale == .pseudo ? "[\(decorated)]" : decorated
    }
}
