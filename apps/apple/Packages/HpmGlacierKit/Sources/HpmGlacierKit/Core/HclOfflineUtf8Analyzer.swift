import Foundation
#if canImport(Dispatch)
import Dispatch
#endif

/// Single-pass contiguous UTF-8 byte scanner for `HpmStateReducer.analyzeHclOffline(_:)`.
///
/// Eliminates per-document `components(separatedBy: "\n")` splitting, per-line
/// `trimmingCharacters(in: .whitespaces)` Foundation bridging, ICU grapheme-cluster brace loops,
/// 12 Unicode `hasPrefix` checks, and 6 full-line Unicode `contains` scans on ASCII HCL documents
/// while preserving 100% bit-exact parity on non-ASCII Unicode whitespace and CRLF line endings.
internal enum HclOfflineUtf8Analyzer: Sendable {
    // Pre-encoded ASCII block prefixes (12 exact literals)
    private static let pWorkspace = Array("workspace ".utf8)
    private static let pProvider = Array("provider ".utf8)
    private static let pModule = Array("module ".utf8)
    private static let pStrategy = Array("strategy ".utf8)
    private static let pPosition = Array("position ".utf8)
    private static let pIntent = Array("intent ".utf8)
    private static let pGuard = Array("guard ".utf8)
    private static let pPolicy = Array("policy ".utf8)
    private static let pProtect = Array("protect ".utf8)
    private static let pLocals = Array("locals ".utf8)
    private static let pAction = Array("action ".utf8)
    private static let pInvariants = Array("invariants ".utf8)

    // Exact Swift String prefixes for the rare non-ASCII Unicode grapheme-cluster fallback path
    private static let blockPrefixStrings = [
        "workspace ", "provider ", "module ", "strategy ", "position ", "intent ",
        "guard ", "policy ", "protect ", "locals ", "action ", "invariants ",
    ]

    // Pre-encoded ASCII diagnostic needles
    private static let nTypeUint256Max = Array("type(uint256).max".utf8)
    private static let nUnlimitedApproval = Array("unlimited_approval = true".utf8)
    private static let nSha256Prefix = Array("sha256".utf8)
    private static let nSha256Todo = Array("sha256:TODO".utf8)
    private static let nSha256Unpinned = Array("sha256:unpinned".utf8)
    private static let nTodo = Array("TODO".utf8)
    private static let nUnpinned = Array("unpinned".utf8)
    private static let nSlippagePrefix = Array("max_slippage_bps ".utf8)
    private static let nSlippage150 = Array("max_slippage_bps = 150".utf8)
    private static let nSlippage200 = Array("max_slippage_bps = 200".utf8)
    private static let nVal150 = Array(" 150".utf8)
    private static let nVal200 = Array(" 200".utf8)

    static func analyze(_ source: String) -> (diagnostics: [HclDiagnosticItem], outline: [String], latencyUs: UInt64) {
        let start = DispatchTime.now().uptimeNanoseconds
        let bytes = Array(source.utf8)
        let total = bytes.count

        var diagnostics: [HclDiagnosticItem] = []
        var outline: [String] = []
        var braceBalance = 0
        var lineNo = 0
        var pos = 0

        while true {
            lineNo &+= 1
            let lineStart = pos
            var lineEnd = pos
            var sawNewline = false
            var hasNonAscii = false
            var hasLBrace = false
            var hasCr = false
            var lineLBraces = 0
            var lineRBraces = 0
            var firstEq = -1
            var multiEq = false
            var firstColon = -1
            var multiColon = false
            var hasLParen = false

            // Single contiguous UTF-8 byte pass per line: locates '\n', counts braces, pins trigger offsets.
            while lineEnd < total {
                let b = bytes[lineEnd]
                if b == 0x0A { // '\n'
                    sawNewline = true
                    break
                }
                if b == 0x7B { // '{'
                    lineLBraces &+= 1
                    hasLBrace = true
                } else if b == 0x7D { // '}'
                    lineRBraces &+= 1
                } else if b == 0x3D { // '='
                    if firstEq < 0 { firstEq = lineEnd } else { multiEq = true }
                } else if b == 0x3A { // ':'
                    if firstColon < 0 { firstColon = lineEnd } else { multiColon = true }
                } else if b == 0x28 { // '('
                    hasLParen = true
                } else if b == 0x0D { // '\r'
                    hasCr = true
                } else if b >= 0x80 {
                    hasNonAscii = true
                }
                lineEnd &+= 1
            }

            if !hasNonAscii {
                braceBalance += lineLBraces - lineRBraces

                // Trim strictly ASCII CharacterSet.whitespaces (' ' = 0x20, '\t' = 0x09; preserves '\r').
                var ts = lineStart
                var te = lineEnd
                while ts < te && (bytes[ts] == 0x20 || bytes[ts] == 0x09) {
                    ts &+= 1
                }
                while te > ts && (bytes[te &- 1] == 0x20 || bytes[te &- 1] == 0x09) {
                    te &-= 1
                }
                let tLen = te &- ts

                if tLen > 0 {
                    if hasBlockPrefix(bytes, start: ts, end: te) {
                        let header = extractAsciiOutlineHeader(
                            bytes,
                            start: ts,
                            end: te,
                            hasLBrace: hasLBrace,
                            hasCr: hasCr
                        )
                        outline.append("L\(lineNo) · \(header)")
                    }

                    // O(1) anchored E8104 check
                    var e8104 = hasLParen && tLen >= 17 && bytesContain(bytes, start: ts, end: te, needle: nTypeUint256Max)
                    if !e8104 && firstEq >= 0 && tLen >= 25 {
                        if !multiEq {
                            let rel = firstEq &- ts
                            if rel >= 19 && rel &+ 6 <= tLen
                                && bytesEqualAt(bytes, at: firstEq &- 19, needle: nUnlimitedApproval)
                            {
                                e8104 = true
                            }
                        } else if bytesContain(bytes, start: ts, end: te, needle: nUnlimitedApproval) {
                            e8104 = true
                        }
                    }
                    if e8104 {
                        diagnostics.append(makeE8104(lineNo: lineNo))
                    }

                    // O(1) anchored E2108 check
                    if firstColon >= 0 && tLen >= 11 {
                        let e2108: Bool
                        if !multiColon {
                            let rel = firstColon &- ts
                            if rel >= 6 && bytesEqualAt(bytes, at: firstColon &- 6, needle: nSha256Prefix) {
                                e2108 = (rel &+ 5 <= tLen && bytesEqualAt(bytes, at: firstColon &+ 1, needle: nTodo))
                                    || (rel &+ 9 <= tLen && bytesEqualAt(bytes, at: firstColon &+ 1, needle: nUnpinned))
                            } else {
                                e2108 = false
                            }
                        } else {
                            e2108 = bytesContain(bytes, start: ts, end: te, needle: nSha256Todo)
                                || bytesContain(bytes, start: ts, end: te, needle: nSha256Unpinned)
                        }
                        if e2108 {
                            diagnostics.append(makeE2108(lineNo: lineNo))
                        }
                    }

                    // O(1) anchored W4012 check
                    if firstEq >= 0 && tLen >= 22 {
                        let w4012: Bool
                        if !multiEq {
                            let rel = firstEq &- ts
                            if rel >= 17 && rel &+ 5 <= tLen
                                && bytesEqualAt(bytes, at: firstEq &- 17, needle: nSlippagePrefix)
                            {
                                w4012 = bytesEqualAt(bytes, at: firstEq &+ 1, needle: nVal150)
                                    || bytesEqualAt(bytes, at: firstEq &+ 1, needle: nVal200)
                            } else {
                                w4012 = false
                            }
                        } else {
                            w4012 = bytesContain(bytes, start: ts, end: te, needle: nSlippage150)
                                || bytesContain(bytes, start: ts, end: te, needle: nSlippage200)
                        }
                        if w4012 {
                            diagnostics.append(makeW4012(lineNo: lineNo))
                        }
                    }
                }
            } else if hasLBrace || lineRBraces > 0 || hasLParen || firstColon >= 0
                || multiEq || firstEq - lineStart >= nSlippagePrefix.count
                || mayStartUnicodeHeader(bytes, start: lineStart, end: lineEnd)
            {
                // Every diagnostic needs a literal '(', ':' or '='. The shortest diagnostic
                // prefix before '=' is "max_slippage_bps ", even before counting indentation.
                // Keep the full Unicode checks for any possible hit, including inside comments.
                // Exact Unicode fallback for lines containing non-ASCII bytes (e.g. U+00A0, U+2003, combining marks).
                let rawLine = String(decoding: bytes[lineStart..<lineEnd], as: UTF8.self)
                let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
                if lineLBraces > 0 || lineRBraces > 0 {
                    for ch in trimmed {
                        if ch == "{" { braceBalance += 1 }
                        else if ch == "}" { braceBalance -= 1 }
                    }
                }
                if !trimmed.isEmpty {
                    if blockPrefixStrings.contains(where: { trimmed.hasPrefix($0) }) {
                        let header = trimmed.replacingOccurrences(of: "{", with: "").trimmingCharacters(in: .whitespaces)
                        outline.append("L\(lineNo) · \(header)")
                    }
                    if trimmed.contains("type(uint256).max") || trimmed.contains("unlimited_approval = true") {
                        diagnostics.append(makeE8104(lineNo: lineNo))
                    }
                    if trimmed.contains("sha256:TODO") || trimmed.contains("sha256:unpinned") {
                        diagnostics.append(makeE2108(lineNo: lineNo))
                    }
                    if trimmed.contains("max_slippage_bps = 150") || trimmed.contains("max_slippage_bps = 200") {
                        diagnostics.append(makeW4012(lineNo: lineNo))
                    }
                }
            }

            if sawNewline {
                pos = lineEnd &+ 1
            } else {
                break
            }
        }

        if braceBalance != 0 {
            diagnostics.append(HclDiagnosticItem(
                id: "diag-e1002-eof",
                code: "E1002",
                severity: .error,
                line: max(1, lineNo),
                column: 1,
                message: braceBalance > 0
                    ? "Unclosed block brace '{' (\(braceBalance) remaining)."
                    : "Unexpected closing brace '}'."
            ))
        }

        let elapsedUs = max(120, (DispatchTime.now().uptimeNanoseconds - start) / 1_000)
        return (diagnostics, outline, elapsedUs)
    }

    private static func makeE8104(lineNo: Int) -> HclDiagnosticItem {
        HclDiagnosticItem(
            id: "diag-e8104-\(lineNo)",
            code: "E8104",
            severity: .error,
            line: lineNo,
            column: 1,
            message: "Unlimited ERC-20 allowance violates risk_mandate exact-approval invariant.",
            quickFixLabel: "Use exact_amount allowance",
            quickFixReplacement: "  allowance_mode = \"exact_amount\""
        )
    }

    private static func makeE2108(lineNo: Int) -> HclDiagnosticItem {
        HclDiagnosticItem(
            id: "diag-e2108-\(lineNo)",
            code: "E2108",
            severity: .error,
            line: lineNo,
            column: 1,
            message: "ADR-025 protocol module pin must declare an immutable sha256 digest.",
            quickFixLabel: "Pin verified sha256 digest",
            quickFixReplacement: "  pin = \"sha256:4a9c7e2f81b3d05e9c21a4b6d8e0f123\""
        )
    }

    private static func makeW4012(lineNo: Int) -> HclDiagnosticItem {
        HclDiagnosticItem(
            id: "diag-w4012-\(lineNo)",
            code: "W4012",
            severity: .warning,
            line: lineNo,
            column: 1,
            message: "Slippage ceiling exceeds 50 bps soft desk guideline.",
            quickFixLabel: "Tighten ceiling to 35 bps",
            quickFixReplacement: "  max_slippage_bps = 35"
        )
    }

    private static func extractAsciiOutlineHeader(
        _ bytes: [UInt8],
        start: Int,
        end: Int,
        hasLBrace: Bool,
        hasCr: Bool
    ) -> String {
        if !hasLBrace {
            return String(decoding: bytes[start..<end], as: UTF8.self)
        }
        // Fast path: strip trailing '{' + ASCII spaces without allocating an intermediate String
        // whenever there is no trailing '\r' and no interior '{'.
        if !hasCr {
            var he = end
            while he > start && (bytes[he &- 1] == 0x7B || bytes[he &- 1] == 0x20 || bytes[he &- 1] == 0x09) {
                he &-= 1
            }
            var hasInteriorBrace = false
            var idx = start
            while idx < he {
                if bytes[idx] == 0x7B {
                    hasInteriorBrace = true
                    break
                }
                idx &+= 1
            }
            if !hasInteriorBrace {
                return String(decoding: bytes[start..<he], as: UTF8.self)
            }
        }
        var filtered: [UInt8] = []
        filtered.reserveCapacity(end &- start)
        var idx = start
        while idx < end {
            let b = bytes[idx]
            if b != 0x7B { filtered.append(b) }
            idx &+= 1
        }
        var hs = 0
        var he = filtered.count
        while hs < he && (filtered[hs] == 0x20 || filtered[hs] == 0x09) { hs &+= 1 }
        while he > hs && (filtered[he &- 1] == 0x20 || filtered[he &- 1] == 0x09) { he &-= 1 }
        return String(decoding: filtered[hs..<he], as: UTF8.self)
    }

    /// A line starting with e.g. '#' or 'note' cannot be a block header. Leave
    /// Unicode indentation and all possible block initials to String.hasPrefix.
    private static func mayStartUnicodeHeader(_ bytes: [UInt8], start: Int, end: Int) -> Bool {
        var i = start
        while i < end && (bytes[i] == 0x20 || bytes[i] == 0x09) {
            i += 1
        }
        guard i < end, (0x21...0x7E).contains(bytes[i]) else { return true }
        return blockPrefixStrings.contains { $0.utf8.first == bytes[i] }
    }

    private static func hasBlockPrefix(_ bytes: [UInt8], start: Int, end: Int) -> Bool {
        let len = end &- start
        if len < 6 { return false } // shortest prefix is "guard " (6 bytes)
        switch bytes[start] {
        case 0x77: // 'w'
            return len >= pWorkspace.count && bytesEqualAt(bytes, at: start, needle: pWorkspace)
        case 0x70: // 'p'
            return (len >= pProvider.count && bytesEqualAt(bytes, at: start, needle: pProvider))
                || (len >= pPosition.count && bytesEqualAt(bytes, at: start, needle: pPosition))
                || (len >= pPolicy.count && bytesEqualAt(bytes, at: start, needle: pPolicy))
                || (len >= pProtect.count && bytesEqualAt(bytes, at: start, needle: pProtect))
        case 0x6D: // 'm'
            return len >= pModule.count && bytesEqualAt(bytes, at: start, needle: pModule)
        case 0x73: // 's'
            return len >= pStrategy.count && bytesEqualAt(bytes, at: start, needle: pStrategy)
        case 0x69: // 'i'
            return (len >= pIntent.count && bytesEqualAt(bytes, at: start, needle: pIntent))
                || (len >= pInvariants.count && bytesEqualAt(bytes, at: start, needle: pInvariants))
        case 0x67: // 'g'
            return len >= pGuard.count && bytesEqualAt(bytes, at: start, needle: pGuard)
        case 0x6C: // 'l'
            return len >= pLocals.count && bytesEqualAt(bytes, at: start, needle: pLocals)
        case 0x61: // 'a'
            return len >= pAction.count && bytesEqualAt(bytes, at: start, needle: pAction)
        default:
            return false
        }
    }

    private static func bytesEqualAt(_ bytes: [UInt8], at offset: Int, needle: [UInt8]) -> Bool {
        let nLen = needle.count
        var j = 0
        while j < nLen {
            if bytes[offset &+ j] != needle[j] { return false }
            j &+= 1
        }
        return true
    }

    private static func bytesContain(_ bytes: [UInt8], start: Int, end: Int, needle: [UInt8]) -> Bool {
        let nLen = needle.count
        if nLen == 0 { return true }
        let len = end &- start
        if len < nLen { return false }
        let first = needle[0]
        let limit = end &- nLen
        var i = start
        while i <= limit {
            if bytes[i] == first && bytesEqualAt(bytes, at: i, needle: needle) {
                return true
            }
            i &+= 1
        }
        return false
    }
}
