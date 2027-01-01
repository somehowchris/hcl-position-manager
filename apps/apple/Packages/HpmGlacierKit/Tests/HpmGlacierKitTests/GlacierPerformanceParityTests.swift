import Foundation
import SwiftUI
import XCTest
#if canImport(CoreGraphics)
import CoreGraphics
#endif
#if canImport(CoreImage)
import CoreImage
#endif
@testable import HpmGlacierKit

final class GlacierPerformanceParityTests: XCTestCase {
    // MARK: - 1. GlacierQrRenderer Cache, Key Isolation & Bit-Exact Pixel Parity

    func testQrCacheKeyDistinguishesPayloadScaleAndCorrectionLevel() {
        let base = GlacierQrCodeView.cacheKey(payload: "hpm:intent:1", scale: 10, correctionLevel: "M")
        let diffPayload = GlacierQrCodeView.cacheKey(payload: "hpm:intent:2", scale: 10, correctionLevel: "M")
        let diffScale = GlacierQrCodeView.cacheKey(payload: "hpm:intent:1", scale: 8, correctionLevel: "M")
        let nearbyFractionalScale = GlacierQrCodeView.cacheKey(payload: "hpm:intent:1", scale: 10.004, correctionLevel: "M")
        let diffLevel = GlacierQrCodeView.cacheKey(payload: "hpm:intent:1", scale: 10, correctionLevel: "Q")
        let delimiterCheckA = GlacierQrCodeView.cacheKey(payload: "a|b", scale: 10, correctionLevel: "M")
        let delimiterCheckB = GlacierQrCodeView.cacheKey(payload: "a", scale: 10, correctionLevel: "M")
        let posZero = GlacierQrCodeView.cacheKey(payload: "p", scale: 0.0, correctionLevel: "M")
        let negZero = GlacierQrCodeView.cacheKey(payload: "p", scale: -0.0, correctionLevel: "M")

        XCTAssertNotEqual(base, diffPayload)
        XCTAssertNotEqual(base, diffScale)
        XCTAssertNotEqual(base, nearbyFractionalScale)
        XCTAssertNotEqual(base, diffLevel)
        XCTAssertNotEqual(delimiterCheckA, delimiterCheckB)
        XCTAssertEqual(posZero, negZero)
    }

    #if canImport(CoreImage)
    func testQrImageCacheHitsEvictionResetAndBitExactPixels() throws {
        let localCache = GlacierQrImageCache(countLimit: 4, totalCostLimit: 4 * 1024 * 1024)
        XCTAssertNil(localCache.image(for: ""))
        XCTAssertNil(localCache.image(for: "hpm:payload", scale: 0))
        XCTAssertNil(localCache.image(for: "hpm:payload", scale: .infinity))
        XCTAssertNil(localCache.image(for: "hpm:payload", scale: .nan))

        let payload = #"{"v":1,"execution_id":"exec_8a12","approval_digest":"0x39b4f2"}"#
        let first = try XCTUnwrap(localCache.image(for: payload))
        let second = try XCTUnwrap(localCache.image(for: payload))
        let statsAfterHit = localCache.stats()
        XCTAssertEqual(statsAfterHit.misses, 1)
        XCTAssertEqual(statsAfterHit.hits, 1)
        XCTAssertTrue(first === second, "Repeated QR render for same payload must hit NSCache")

        // Distinct scale must miss and produce different pixel dimensions.
        let smaller = try XCTUnwrap(localCache.image(for: payload, scale: 5, correctionLevel: "M"))
        XCTAssertLessThan(smaller.width, first.width)
        XCTAssertEqual(localCache.stats().misses, 2)

        // Nearby fractional scale (10 vs 10.004) must miss and match uncached rasterization bit-for-bit.
        let fractional = try XCTUnwrap(localCache.image(for: payload, scale: 10.004, correctionLevel: "M"))
        XCTAssertFalse(first === fractional, "10.004 scale must not collide with 10.0 cache entry")
        XCTAssertEqual(localCache.stats().misses, 3)
        let uncachedFractional = try XCTUnwrap(
            localCache.generateUncached(from: payload, scale: 10.004, correctionLevel: "M")
        )
        XCTAssertEqual(fractional.width, uncachedFractional.width)
        XCTAssertEqual(fractional.height, uncachedFractional.height)
        let fracCachedData = try XCTUnwrap(fractional.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        let fracUncachedData = try XCTUnwrap(uncachedFractional.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        XCTAssertEqual(fracCachedData, fracUncachedData)

        // Bit-exact pixel parity against uncached CoreImage render.
        let uncached = try XCTUnwrap(localCache.generateUncached(from: payload, scale: 10, correctionLevel: "M"))
        XCTAssertEqual(first.width, uncached.width)
        XCTAssertEqual(first.height, uncached.height)
        XCTAssertEqual(first.bitsPerPixel, uncached.bitsPerPixel)
        XCTAssertEqual(first.bytesPerRow, uncached.bytesPerRow)
        let cachedData = try XCTUnwrap(first.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        let uncachedData = try XCTUnwrap(uncached.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        XCTAssertEqual(cachedData, uncachedData)

        // Reset clears cache and counters, forcing a fresh miss.
        localCache.reset()
        XCTAssertEqual(localCache.stats().hits, 0)
        XCTAssertEqual(localCache.stats().misses, 0)
        let afterReset = try XCTUnwrap(localCache.image(for: payload))
        XCTAssertEqual(localCache.stats().misses, 1)
        XCTAssertEqual(afterReset.width, first.width)

        // Public static API returns identical pixels on repeated invocations.
        let pubA = try XCTUnwrap(GlacierQrCodeView.generateCGImage(from: payload))
        let pubB = try XCTUnwrap(GlacierQrCodeView.generateCGImage(from: payload))
        XCTAssertEqual(pubA.width, uncached.width)
        XCTAssertEqual(pubB.width, uncached.width)
        let pubAData = try XCTUnwrap(pubA.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        let pubBData = try XCTUnwrap(pubB.dataProvider?.data.map { Data(referencing: $0 as NSData) })
        XCTAssertEqual(pubAData, pubBData)
    }
    #endif

    // MARK: - 2. FirnStippleRect Batched Path Point Parity & C12 Anti-Moiré Guard

    func testFirnStipplePathMatchesLegacyPerDotGeometryAndRespectsC12Guard() {
        // C12 anti-moiré guard: below 14pt height or zero width must emit an empty path.
        XCTAssertTrue(FirnStippleRect.stippleDotRects(in: CGSize(width: 400, height: 10)).isEmpty)
        XCTAssertTrue(FirnStippleRect.makeStipplePath(in: CGSize(width: 400, height: 10)).isEmpty)
        XCTAssertTrue(FirnStippleRect.makeStipplePath(in: CGSize(width: 400, height: 13.9)).isEmpty)
        XCTAssertTrue(FirnStippleRect.makeStipplePath(in: CGSize(width: 0, height: 28)).isEmpty)

        for (size, expectedCount) in [
            (CGSize(width: 400, height: 28), 405),
            (CGSize(width: 600, height: 28), 606),
            (CGSize(width: 120, height: 14), 63),
        ] {
            let rects = FirnStippleRect.stippleDotRects(in: size, cellSize: 6.0)
            XCTAssertEqual(rects.count, expectedCount, "Unexpected dot count for \(size)")

            // Reference legacy per-dot loop accumulated into a path must match makeStipplePath identically.
            let step: CGFloat = 6.0
            let radius: CGFloat = 0.95
            var legacyRects: [CGRect] = []
            var legacyPath = Path()
            var row = 0
            var y: CGFloat = (step * 0.5).rounded()
            while y < size.height + step {
                let xOffset: CGFloat = (row % 2 == 0) ? 0 : (step * 0.5).rounded()
                var x: CGFloat = xOffset + (step * 0.25).rounded()
                while x < size.width + step {
                    let rect = CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)
                    legacyRects.append(rect)
                    legacyPath.addEllipse(in: rect)
                    x += step
                }
                row += 1
                y += step
            }

            XCTAssertEqual(rects, legacyRects)
            let batchedPath = FirnStippleRect.makeStipplePath(in: size, cellSize: 6.0)
            XCTAssertEqual(batchedPath, legacyPath)
            XCTAssertEqual(batchedPath.boundingRect, legacyPath.boundingRect)
        }
    }

    // MARK: - 3. Score Workbench Highlighter Run Parity, Coalescing & O(1) Caching

    private static let legacyKeywords: Set<String> = [
        "workspace", "module", "provider", "strategy", "recipe", "intent", "guard",
        "protect", "return_allocation", "for_each", "invariants", "locals", "policy",
        "position", "action", "read", "use", "discovery", "true", "false", "null",
    ]

    private static func legacyHighlight(line: String, theme: GlacierTheme) -> AttributedString {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("#") || trimmed.hasPrefix("//") {
            var attr = AttributedString(line)
            attr.foregroundColor = theme.ink3
            return attr
        }

        func legacyStringColor(for literal: String) -> Color {
            let inner = literal.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            if inner.hasPrefix("sha256:") {
                let hex = String(inner.dropFirst("sha256:".count))
                let isVerifiedHex = hex.count >= 32 && hex.unicodeScalars.allSatisfy {
                    ("0"..."9").contains($0) || ("a"..."f").contains($0)
                }
                return isVerifiedHex ? theme.lagoonInk : theme.ink2
            }
            return theme.lagoonInk
        }

        var output = AttributedString()
        var current = ""
        var inString = false

        func flushWord(_ word: String) {
            guard !word.isEmpty else { return }
            var piece = AttributedString(word)
            if legacyKeywords.contains(word) {
                piece.foregroundColor = theme.hclKeyword
                piece.font = .system(size: 13, weight: .medium, design: .monospaced)
            } else {
                piece.foregroundColor = theme.ink
            }
            output.append(piece)
        }

        for ch in line {
            if ch == "\"" {
                if inString {
                    current.append(ch)
                    var piece = AttributedString(current)
                    piece.foregroundColor = legacyStringColor(for: current)
                    output.append(piece)
                    current = ""
                    inString = false
                } else {
                    flushWord(current)
                    current = "\""
                    inString = true
                }
            } else if inString {
                current.append(ch)
            } else if ch.isLetter || ch.isNumber || ch == "_" {
                current.append(ch)
            } else {
                flushWord(current)
                current = ""
                var punct = AttributedString(String(ch))
                punct.foregroundColor = theme.ink2
                output.append(punct)
            }
        }
        if inString {
            var piece = AttributedString(current)
            piece.foregroundColor = legacyStringColor(for: current)
            output.append(piece)
        } else {
            flushWord(current)
        }
        return output
    }

    @MainActor
    func testScoreHighlighterBitExactParityRunCoalescingAndDocumentCache() {
        let sampleLines: [String] = [
            "",
            "# Top-level archival HCL comment",
            "   // Indented slash comment",
            "workspace \"glacier_prod\" {",
            "  policy \"protect\" \"clmm_shield\" {",
            "    max_exit_cost_bps = bps(200)",
            "    pin = \"sha256:0123456789abcdef0123456789abcdef\"",
            "    unverified = \"sha256:TODO_unpinned\"",
            "    uppercase_hex = \"sha256:0123456789ABCDEF0123456789ABCDEF\"",
            "    enabled = true",
            "    note = \"café — 🚀\"",
            "    unclosed = \"trailing literal",
            "  }",
            "}",
        ]

        let lightTheme = GlacierTheme.resolve(colorScheme: .light)
        let darkTheme = GlacierTheme.resolve(colorScheme: .dark)

        for theme in [lightTheme, darkTheme] {
            for line in sampleLines {
                let actual = GlacierHclSyntaxHighlighter.highlight(line: line, theme: theme)
                let expected = Self.legacyHighlight(line: line, theme: theme)
                XCTAssertEqual(actual, expected, "AttributedString mismatch on line: \(line)")
            }
        }

        // Verify punctuation/whitespace coalescing reduces runs versus per-character emission.
        let indentedLine = "    max_exit_cost_bps = bps(200) # trailing"
        let coalescedRuns = GlacierHclSyntaxHighlighter.tokenize(line: indentedLine)
        XCTAssertLessThan(coalescedRuns.count, 16)
        XCTAssertEqual(coalescedRuns.first?.role, .punctuation)
        XCTAssertEqual(coalescedRuns.first?.charEnd, 4)

        // Verify O(1) document cache reuse on focus moves, incremental single-line edit, and theme change.
        let docLines = (0..<80).map { idx in
            "  position \"pos_\(idx)\" { protocol = \"aerodrome\" }"
        }
        let doc = docLines.joined(separator: "\n")
        let cache = GlacierHclDocumentCache()

        let initial = cache.highlightedLines(for: doc, theme: lightTheme)
        XCTAssertEqual(initial.count, 80)
        XCTAssertEqual(cache.linesHighlightedCount, 80)
        XCTAssertEqual(cache.fullDocumentHits, 0)

        // Focus move / unrelated redraw: O(1) cache hit, zero lines re-highlighted.
        let afterFocusMove = cache.highlightedLines(for: doc, theme: lightTheme)
        XCTAssertEqual(afterFocusMove.count, 80)
        XCTAssertEqual(cache.fullDocumentHits, 1)
        XCTAssertEqual(cache.linesHighlightedCount, 80)

        // Incremental single-line edit: only 1 of 80 lines re-highlighted.
        var editedLines = docLines
        editedLines[12] = "  position \"pos_12_edited\" { protocol = \"morpho\" }"
        let editedDoc = editedLines.joined(separator: "\n")
        let afterEdit = cache.highlightedLines(for: editedDoc, theme: lightTheme)
        XCTAssertEqual(afterEdit.count, 80)
        XCTAssertEqual(cache.linesHighlightedCount, 81)
        XCTAssertEqual(afterEdit[12], Self.legacyHighlight(line: editedLines[12], theme: lightTheme))

        // Theme switch invalidates and re-highlights all 80 lines for Dark mode.
        let darkRendered = cache.highlightedLines(for: editedDoc, theme: darkTheme)
        XCTAssertEqual(darkRendered.count, 80)
        XCTAssertEqual(cache.linesHighlightedCount, 161)
        XCTAssertEqual(darkRendered[12], Self.legacyHighlight(line: editedLines[12], theme: darkTheme))

        // O(1) diagnostic line indexing preserves first-diagnostic-per-line parity.
        let diags: [HclDiagnosticItem] = [
            HclDiagnosticItem(id: "d1", code: "E1201", severity: .error, line: 5, column: 3, message: "first on line 5"),
            HclDiagnosticItem(id: "d2", code: "W1002", severity: .warning, line: 5, column: 9, message: "second on line 5"),
            HclDiagnosticItem(id: "d3", code: "E9101", severity: .error, line: 12, column: 1, message: "line 12"),
        ]
        let byLine = cache.diagnosticsByLine(for: diags)
        XCTAssertEqual(byLine[5]?.id, "d1")
        XCTAssertEqual(byLine[12]?.id, "d3")
        XCTAssertNil(byLine[99])
        XCTAssertEqual(cache.diagnosticIndexBuilds, 1)

        // Repeated query with identical diagnostics hits cache without rebuilding dictionary.
        let byLineCached = cache.diagnosticsByLine(for: diags)
        XCTAssertEqual(byLineCached[5]?.id, "d1")
        XCTAssertEqual(cache.diagnosticIndexBuilds, 1)
    }

    @MainActor
    func testScorePreviewStylesOnlyRequestedRowsAndRetainsOlderVersions() {
        let cache = GlacierHclDocumentCache()
        let light = GlacierTheme.resolve(colorScheme: .light)
        let dark = GlacierTheme.resolve(colorScheme: .dark)
        let raw = ["", "  enabled = true", "  # Zürich 🚀", "}", ""]
        let source = raw.joined(separator: "\n")
        let original = cache.previewLines(for: source, theme: light)
        XCTAssertEqual(original.count, raw.count)
        XCTAssertEqual(cache.linesHighlightedCount, 0)
        XCTAssertEqual(original[1], Self.legacyHighlight(line: raw[1], theme: light))
        XCTAssertEqual(original[1], Self.legacyHighlight(line: raw[1], theme: light))
        XCTAssertEqual(cache.linesHighlightedCount, 1)
        XCTAssertTrue(original === cache.previewLines(for: source, theme: light))

        let edited = cache.previewLines(for: "# new\n  enabled = true", theme: light)
        XCTAssertEqual(edited.count, 2)
        XCTAssertEqual(edited[1], original[1])
        XCTAssertEqual(cache.linesHighlightedCount, 1)
        XCTAssertEqual(edited[0], Self.legacyHighlight(line: "# new", theme: light))
        XCTAssertEqual(cache.linesHighlightedCount, 2)

        let latest = cache.previewLines(for: "# new\n  enabled = true", theme: dark)
        XCTAssertEqual(latest[1], Self.legacyHighlight(line: raw[1], theme: dark))
        XCTAssertEqual(cache.linesHighlightedCount, 3)
        // Old row closures can still run after the document shrank and the theme changed.
        XCTAssertEqual(original[2], Self.legacyHighlight(line: raw[2], theme: light))
        XCTAssertEqual(original[4], AttributedString())
        XCTAssertEqual(edited[0], Self.legacyHighlight(line: "# new", theme: light))
    }

    @MainActor
    func testScorePreviewPreservesFoundationLinesAndEagerResults() {
        let cache = GlacierHclDocumentCache()
        let theme = GlacierTheme.resolve(colorScheme: .light)
        for source in ["", "\n", "a\n\nb\n", "\r\n\n", "a\r\nb\n\r", "👩‍💻\n\u{301}\n# café\n"] {
            let raw = source.components(separatedBy: "\n")
            let expected = raw.map { GlacierHclSyntaxHighlighter.highlight(line: $0, theme: theme) }
            let preview = cache.previewLines(for: source, theme: theme)
            XCTAssertEqual(preview.count, raw.count)
            for index in raw.indices.reversed() {
                XCTAssertEqual(preview[index], expected[index])
                XCTAssertEqual(Array(String(preview[index].characters).utf8), Array(raw[index].utf8))
            }
            XCTAssertEqual(cache.highlightedLines(for: source, theme: theme), expected)
        }
    }

    // MARK: - 4. GlacierShimmerModifier 30 Hz Cadence & Pause Policy

    func testShimmerCadence30HzAndPausePolicy() {
        XCTAssertEqual(GlacierShimmerModifier.shimmerFrameInterval, 1.0 / 30.0, accuracy: 1e-9)
        XCTAssertEqual(GlacierShimmerModifier.shimmerCycleSeconds, 1.2, accuracy: 1e-9)

        // Active, armed, foreground scene, no forced phase, motion allowed -> animates at 30 Hz.
        XCTAssertTrue(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true,
                shimmerArmed: true,
                forcedPhase: nil,
                reduceMotion: false,
                disableMotion: false,
                scenePhaseIsActive: true
            )
        )

        // Paused whenever inactive, unarmed, forced phase pinned, reduced motion, disabled motion, or backgrounded.
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: false, shimmerArmed: true, forcedPhase: nil,
                reduceMotion: false, disableMotion: false, scenePhaseIsActive: true
            )
        )
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true, shimmerArmed: false, forcedPhase: nil,
                reduceMotion: false, disableMotion: false, scenePhaseIsActive: true
            )
        )
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true, shimmerArmed: true, forcedPhase: 0.5,
                reduceMotion: false, disableMotion: false, scenePhaseIsActive: true
            )
        )
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true, shimmerArmed: true, forcedPhase: nil,
                reduceMotion: true, disableMotion: false, scenePhaseIsActive: true
            )
        )
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true, shimmerArmed: true, forcedPhase: nil,
                reduceMotion: false, disableMotion: true, scenePhaseIsActive: true
            )
        )
        XCTAssertFalse(
            GlacierShimmerModifier.shouldAnimateTimeline(
                active: true, shimmerArmed: true, forcedPhase: nil,
                reduceMotion: false, disableMotion: false, scenePhaseIsActive: false
            )
        )

        // Deterministic normalized phase in [0, 1).
        XCTAssertEqual(GlacierShimmerModifier.phase(forReferenceSeconds: 0.0), 0.0, accuracy: 1e-5)
        XCTAssertEqual(GlacierShimmerModifier.phase(forReferenceSeconds: 0.6), 0.5, accuracy: 1e-5)
        XCTAssertEqual(GlacierShimmerModifier.phase(forReferenceSeconds: 1.2), 0.0, accuracy: 1e-5)
        XCTAssertEqual(GlacierShimmerModifier.phase(forReferenceSeconds: 1.8), 0.5, accuracy: 1e-5)
        XCTAssertEqual(GlacierShimmerModifier.phase(forReferenceSeconds: -0.3), 0.75, accuracy: 1e-5)
    }
}
