import Foundation
import XCTest
@testable import HpmGlacierKit

final class HclOfflineUtf8AnalyzerTests: XCTestCase {
    private func referenceAnalyze(_ source: String) -> (diagnostics: [HclDiagnosticItem], outline: [String]) {
        let lines = source.components(separatedBy: "\n")
        var diagnostics: [HclDiagnosticItem] = []
        var outline: [String] = []
        var braceBalance = 0
        let blockPrefixes = [
            "workspace ", "provider ", "module ", "strategy ", "position ", "intent ",
            "guard ", "policy ", "protect ", "locals ", "action ", "invariants ",
        ]

        for (zeroIdx, rawLine) in lines.enumerated() {
            let lineNo = zeroIdx + 1
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            for ch in trimmed {
                if ch == "{" { braceBalance += 1 }
                else if ch == "}" { braceBalance -= 1 }
            }
            if blockPrefixes.contains(where: { trimmed.hasPrefix($0) }) {
                let header = trimmed.replacingOccurrences(of: "{", with: "").trimmingCharacters(in: .whitespaces)
                outline.append("L\(lineNo) · \(header)")
            }
            if trimmed.contains("type(uint256).max") || trimmed.contains("unlimited_approval = true") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-e8104-\(lineNo)",
                    code: "E8104",
                    severity: .error,
                    line: lineNo,
                    column: 1,
                    message: "Unlimited ERC-20 allowance violates risk_mandate exact-approval invariant.",
                    quickFixLabel: "Use exact_amount allowance",
                    quickFixReplacement: "  allowance_mode = \"exact_amount\""
                ))
            }
            if trimmed.contains("sha256:TODO") || trimmed.contains("sha256:unpinned") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-e2108-\(lineNo)",
                    code: "E2108",
                    severity: .error,
                    line: lineNo,
                    column: 1,
                    message: "ADR-025 protocol module pin must declare an immutable sha256 digest.",
                    quickFixLabel: "Pin verified sha256 digest",
                    quickFixReplacement: "  pin = \"sha256:4a9c7e2f81b3d05e9c21a4b6d8e0f123\""
                ))
            }
            if trimmed.contains("max_slippage_bps = 150") || trimmed.contains("max_slippage_bps = 200") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-w4012-\(lineNo)",
                    code: "W4012",
                    severity: .warning,
                    line: lineNo,
                    column: 1,
                    message: "Slippage ceiling exceeds 50 bps soft desk guideline.",
                    quickFixLabel: "Tighten ceiling to 35 bps",
                    quickFixReplacement: "  max_slippage_bps = 35"
                ))
            }
        }

        if braceBalance != 0 {
            diagnostics.append(HclDiagnosticItem(
                id: "diag-e1002-eof",
                code: "E1002",
                severity: .error,
                line: max(1, lines.count),
                column: 1,
                message: braceBalance > 0
                    ? "Unclosed block brace '{' (\(braceBalance) remaining)."
                    : "Unexpected closing brace '}'."
            ))
        }
        return (diagnostics, outline)
    }

    func testQuickFixReplacesOnlyTheSelectedLineAndRefreshesDiagnostics() throws {
        let drafts = [
            "max_slippage_bps = 150",
            "unlimited_approval = true\n# keep 🚀\n\n",
            "position \"re\u{301}serve\" {\n\n  pin = \"sha256:TODO\"\n}\n",
            "# 先頭\nmax_slippage_bps = 200\nmax_slippage_bps = 150",
            "position \"crlf\" {\r\n  pin = \"sha256:unpinned\"\r\n}\r\n",
        ]
        var reducer = HpmStateReducer(config: TestHarnessConfig())
        for draft in drafts {
            let (initial, _) = reducer.reduce(.updateHclSource(draft))
            let fix = try XCTUnwrap(initial.score.diagnostics.last)
            var lines = draft.components(separatedBy: "\n")
            lines[min(lines.count - 1, fix.line - 1)] = try XCTUnwrap(fix.quickFixReplacement)
            let expected = lines.joined(separator: "\n")
            let analysis = HpmStateReducer.analyzeHclOffline(expected)

            let (updated, effects) = reducer.reduce(.applyQuickFix(diagnosticId: fix.id))
            XCTAssertEqual(Array(updated.score.source.utf8), Array(expected.utf8))
            XCTAssertEqual(updated.score.diagnostics, analysis.diagnostics)
            XCTAssertEqual(updated.score.symbolOutline, analysis.outline)
            XCTAssertEqual(updated.sliceRevs.scoreRev, initial.sliceRevs.scoreRev + 1)
            XCTAssertTrue(effects.isEmpty)
            XCTAssertTrue(updated.review.sourceStale)
            XCTAssertFalse(updated.review.signGate.isArmed)
        }
    }

    func testAll12PrefixesAll4DiagnosticCodesUnicodeWhitespaceCrlfAndNestedBraces() {
        let samples = [
            "",
            "\n",
            "{\n",
            "}\n",
            """
            workspace "glacier" {
              provider "base" {
                module "aave_v3" {
                  pin = "sha256:TODO"
                }
                strategy "delta_neutral" {
                  position "vault_1" {
                    intent "rebalance" {
                      guard "slippage" {
                        max_slippage_bps = 150
                      }
                      policy "risk" {
                        allowance = type(uint256).max
                      }
                      protect "unwind" {
                        unlimited_approval = true
                      }
                      locals {
                        pin = "sha256:unpinned"
                      }
                      action "swap" {
                        max_slippage_bps = 200
                      }
                      invariants {
                        ok = true
                      }
                    }
                  }
                }
              }
            }
            """,
            "  position \"crlf_case\" {\r\n\tmax_slippage_bps = 150\r\n  }\r\n",
            "\u{00A0}\u{2003}policy \"unicode_ws\" { note = \"ok\" }\n\u{3000}pin = \"sha256:TODO\"\n",
            "guard \u{0301}combining_space {\n}\n",
            "position \"a\" {\u{0301}\n}\n",
            "position \"inline\" { a = 1; b = { c = 2 }; unlimited_approval = true; max_slippage_bps = 200; pin = \"sha256:TODO\" }\n",
        ]

        for (idx, doc) in samples.enumerated() {
            let expected = referenceAnalyze(doc)
            let actual = HpmStateReducer.analyzeHclOffline(doc)
            XCTAssertEqual(actual.diagnostics, expected.diagnostics, "diagnostics mismatch on sample #\(idx)")
            XCTAssertEqual(actual.outline, expected.outline, "outline mismatch on sample #\(idx)")
        }
    }

    func testDifferentialParityAcross2000DeterministicRandomizedDocumentsAndLargeFile() {
        let fragments = [
            "workspace \"w\" {",
            "  position \"p\" {",
            "\tprovider \"eth\" {",
            "\u{00A0}policy \"x\" {",
            "\u{2003}module \"aave\" {",
            "  strategy \"s\" {",
            "  intent \"i\" {",
            "  guard \"g\" {",
            "  protect \"pr\" {",
            "  locals {",
            "  action \"a\" {",
            "  invariants {",
            "  allowance = type(uint256).max",
            "  unlimited_approval = true",
            "  a = 1; unlimited_approval = true",
            "  pin = \"sha256:TODO\"",
            "  pin = \"sha256:unpinned\"",
            "  k = \"a:b\" # sha256:TODO",
            "  max_slippage_bps = 150",
            "  max_slippage_bps = 200",
            "  x = 1; max_slippage_bps = 200",
            "  position \"crlf\" {\r",
            "  }",
            "  { }",
            "  # comment",
            "",
            "  foo = \"bar\"",
            "  positions_count = 5",
        ]

        var state: UInt64 = 0xC5_5EA1_2026_0001
        func nextIndex(_ bound: Int) -> Int {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int((state >> 32) % UInt64(bound))
        }

        for caseIdx in 0..<2_000 {
            let lineCount = 1 + nextIndex(20)
            var parts: [String] = []
            parts.reserveCapacity(lineCount)
            for _ in 0..<lineCount {
                parts.append(fragments[nextIndex(fragments.count)])
            }
            let doc = parts.joined(separator: "\n")
            let expected = referenceAnalyze(doc)
            let actual = HpmStateReducer.analyzeHclOffline(doc)
            XCTAssertEqual(actual.diagnostics, expected.diagnostics, "fuzz diag mismatch at #\(caseIdx)")
            XCTAssertEqual(actual.outline, expected.outline, "fuzz outline mismatch at #\(caseIdx)")
        }

        // Large 5,000-line HCL document stress parity check
        var bigLines: [String] = ["workspace \"desk\" {"]
        bigLines.reserveCapacity(5_002)
        for i in 1...5_000 {
            switch i % 10 {
            case 0: bigLines.append("  position \"v_\(i)\" {")
            case 1: bigLines.append("    protocol = \"aave_v3\"")
            case 2: bigLines.append(i % 500 == 2 ? "    max_slippage_bps = 150" : "    max_slippage_bps = 35")
            case 3: bigLines.append(i % 1_000 == 3 ? "    pin = \"sha256:TODO\"" : "    pin = \"sha256:4a9c7e2f\"")
            case 4: bigLines.append("  }")
            default: bigLines.append("  # desk line \(i)")
            }
        }
        bigLines.append("}")
        let bigDoc = bigLines.joined(separator: "\n")
        let bigExpected = referenceAnalyze(bigDoc)
        let bigActual = HpmStateReducer.analyzeHclOffline(bigDoc)
        XCTAssertEqual(bigActual.diagnostics, bigExpected.diagnostics)
        XCTAssertEqual(bigActual.outline, bigExpected.outline)
    }
}
