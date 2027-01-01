import Foundation
import SwiftUI

/// Semantic monochrome-by-weight HCL token roles (SPEC-16 §4.4 — upright comments, zero italics, zero rainbow).
public enum GlacierHclTokenRole: Equatable, Hashable, Sendable {
    case comment
    case keyword
    case identifier
    case punctuation
    case stringLiteral
    case unverifiedSha256String
}

/// Coalesced character-offset token run produced by `GlacierHclSyntaxHighlighter.tokenize(line:)`.
public struct GlacierHclTokenRun: Equatable, Sendable {
    public let charStart: Int
    public let charEnd: Int
    public let role: GlacierHclTokenRole

    public init(charStart: Int, charEnd: Int, role: GlacierHclTokenRole) {
        self.charStart = charStart
        self.charEnd = charEnd
        self.role = role
    }
}

/// Hashable theme identity key capturing every palette dimension that affects HCL syntax colors.
public struct GlacierHclThemeKey: Equatable, Hashable, Sendable {
    public let isDark: Bool
    public let isIncreasedContrast: Bool
    public let isCvdPlus: Bool

    public init(isDark: Bool, isIncreasedContrast: Bool, isCvdPlus: Bool) {
        self.isDark = isDark
        self.isIncreasedContrast = isIncreasedContrast
        self.isCvdPlus = isCvdPlus
    }

    public init(theme: GlacierTheme) {
        self.isDark = (theme.colorScheme == .dark)
        self.isIncreasedContrast = theme.isIncreasedContrast
        self.isCvdPlus = theme.isCvdPlus
    }
}

/// Single-allocation, run-coalesced monochrome-by-weight HCL syntax highlighter (`SPEC-16 §4.4`).
///
/// Coalesces consecutive punctuation/whitespace characters into a single run (`~34 -> 20` runs/line)
/// and styles ONE `AttributedString(line)` sequentially via `AttributedString.characters` indices
/// instead of allocating and appending a separate `AttributedString` per character.
public enum GlacierHclSyntaxHighlighter {
    private static let keywordFont: Font = .system(size: 13, weight: .medium, design: .monospaced)

    /// Returns `true` when `word` is an HCL strategy keyword (zero-allocation `Substring` match).
    public static func isKeyword(_ word: Substring) -> Bool {
        switch word {
        case "workspace", "module", "provider", "strategy", "recipe", "intent", "guard",
             "protect", "return_allocation", "for_each", "invariants", "locals", "policy",
             "position", "action", "read", "use", "discovery", "true", "false", "null":
            return true
        default:
            return false
        }
    }

    /// Classifies a quoted HCL string literal: reserves `lagoonInk` (`stringLiteral`) for normal strings
    /// and verified `sha256:` pins (>= 32 lowercase hex chars); unverified `sha256:` strings render in
    /// calm `ink2` (`unverifiedSha256String`, Fable 5.2 Sample 1 P2).
    public static func stringRole(for literal: Substring) -> GlacierHclTokenRole {
        var inner = literal
        while inner.first == "\"" {
            inner = inner.dropFirst()
        }
        while inner.last == "\"" {
            inner = inner.dropLast()
        }
        if inner.hasPrefix("sha256:") {
            let hex = inner.dropFirst(7)
            let isVerifiedHex = hex.count >= 32 && hex.unicodeScalars.allSatisfy {
                ("0"..."9").contains($0) || ("a"..."f").contains($0)
            }
            return isVerifiedHex ? .stringLiteral : .unverifiedSha256String
        }
        return .stringLiteral
    }

    /// Tokenizes a single HCL line into contiguous coalesced character-offset runs with zero `String` copies.
    public static func tokenize(line: String) -> [GlacierHclTokenRun] {
        guard !line.isEmpty else { return [] }

        var scan = line.startIndex
        while scan < line.endIndex {
            let ch = line[scan]
            if ch == " " || ch == "\t" || (ch.isWhitespace && !ch.isNewline) {
                scan = line.index(after: scan)
            } else {
                break
            }
        }
        let trimmedRest = line[scan...]
        if trimmedRest.hasPrefix("#") || trimmedRest.hasPrefix("//") {
            return [GlacierHclTokenRun(charStart: 0, charEnd: line.count, role: .comment)]
        }

        var runs: [GlacierHclTokenRun] = []
        runs.reserveCapacity(24)

        func appendRun(start: Int, end: Int, role: GlacierHclTokenRole) {
            guard end > start else { return }
            if let last = runs.last, last.role == role, last.charEnd == start {
                runs[runs.count - 1] = GlacierHclTokenRun(
                    charStart: last.charStart,
                    charEnd: end,
                    role: role
                )
            } else {
                runs.append(GlacierHclTokenRun(charStart: start, charEnd: end, role: role))
            }
        }

        var idx = line.startIndex
        var charPos = 0
        var tokenStartIdx = idx
        var tokenStartChar = 0
        var inString = false
        var inWord = false

        while idx < line.endIndex {
            let ch = line[idx]
            let nextIdx = line.index(after: idx)
            let nextChar = charPos + 1

            if ch == "\"" {
                if inString {
                    let literal = line[tokenStartIdx..<nextIdx]
                    appendRun(start: tokenStartChar, end: nextChar, role: stringRole(for: literal))
                    inString = false
                } else {
                    if inWord {
                        let word = line[tokenStartIdx..<idx]
                        let role: GlacierHclTokenRole = isKeyword(word) ? .keyword : .identifier
                        appendRun(start: tokenStartChar, end: charPos, role: role)
                        inWord = false
                    }
                    tokenStartIdx = idx
                    tokenStartChar = charPos
                    inString = true
                }
            } else if inString {
                // Consume quoted literal characters without splitting.
            } else if ch.isLetter || ch.isNumber || ch == "_" {
                if !inWord {
                    tokenStartIdx = idx
                    tokenStartChar = charPos
                    inWord = true
                }
            } else {
                if inWord {
                    let word = line[tokenStartIdx..<idx]
                    let role: GlacierHclTokenRole = isKeyword(word) ? .keyword : .identifier
                    appendRun(start: tokenStartChar, end: charPos, role: role)
                    inWord = false
                }
                appendRun(start: charPos, end: nextChar, role: .punctuation)
            }

            idx = nextIdx
            charPos = nextChar
        }

        if inString {
            let literal = line[tokenStartIdx..<line.endIndex]
            appendRun(start: tokenStartChar, end: charPos, role: stringRole(for: literal))
        } else if inWord {
            let word = line[tokenStartIdx..<line.endIndex]
            let role: GlacierHclTokenRole = isKeyword(word) ? .keyword : .identifier
            appendRun(start: tokenStartChar, end: charPos, role: role)
        }

        return runs
    }

    /// Maps a semantic token role to its Glacier Ink foreground `Color`.
    public static func color(for role: GlacierHclTokenRole, theme: GlacierTheme) -> Color {
        switch role {
        case .comment:
            return theme.ink3
        case .keyword:
            return theme.hclKeyword
        case .identifier:
            return theme.ink
        case .punctuation, .unverifiedSha256String:
            return theme.ink2
        case .stringLiteral:
            return theme.lagoonInk
        }
    }

    /// Produces a monochrome-by-weight `AttributedString` for `line` using a single backing allocation
    /// and linear `AttributedString.characters` cursor styling over coalesced token runs.
    public static func highlight(line: String, theme: GlacierTheme) -> AttributedString {
        guard !line.isEmpty else { return AttributedString() }
        let runs = tokenize(line: line)
        var output = AttributedString(line)

        if runs.count == 1, let only = runs.first {
            output.foregroundColor = color(for: only.role, theme: theme)
            if only.role == .keyword {
                output.font = keywordFont
            }
            return output
        }

        var cursor = output.startIndex
        var prevChar = 0
        for run in runs {
            let gap = run.charStart - prevChar
            if gap > 0 {
                cursor = output.characters.index(cursor, offsetBy: gap)
            }
            let len = run.charEnd - run.charStart
            let endCursor = output.characters.index(cursor, offsetBy: len)
            let range = cursor..<endCursor
            output[range].foregroundColor = color(for: run.role, theme: theme)
            if run.role == .keyword {
                output[range].font = keywordFont
            }
            cursor = endCursor
            prevChar = run.charEnd
        }
        return output
    }

    /// Pre-indexes diagnostics by 1-based line number, preserving first-diagnostic-per-line semantics
    /// (`diagnostics.first(where: { $0.line == lineNo })`) for O(1) lookup during row rendering.
    public static func indexDiagnosticsByLine(
        _ diagnostics: [HclDiagnosticItem]
    ) -> [Int: HclDiagnosticItem] {
        var map: [Int: HclDiagnosticItem] = [:]
        map.reserveCapacity(diagnostics.count)
        for diag in diagnostics where map[diag.line] == nil {
            map[diag.line] = diag
        }
        return map
    }
}

/// One version of the editor's preview. LazyVStack requests rows as they become
/// visible. Retain their styling for scrolling and for reuse in subsequent edits.
@MainActor
public final class GlacierHclPreview {
    private let raw: [String]
    private let theme: GlacierTheme
    fileprivate private(set) var styled: [AttributedString?]
    fileprivate private(set) var newlyHighlighted = 0

    fileprivate init(raw: [String], theme: GlacierTheme, styled: [AttributedString?]) {
        self.raw = raw
        self.theme = theme
        self.styled = styled
    }

    public var count: Int { raw.count }

    public subscript(index: Int) -> AttributedString {
        if let line = styled[index] { return line }
        let line = GlacierHclSyntaxHighlighter.highlight(line: raw[index], theme: theme)
        styled[index] = line
        newlyHighlighted += 1
        return line
    }

    fileprivate lazy var allLines = raw.indices.map { self[$0] }
}

/// Main-actor memoization cache for monochrome HCL syntax views (`ScoreWorkbenchView`).
///
/// - Identical `(source, themeKey)` (e.g. `focusLine` jumps or unrelated store updates): O(1) hit,
///   zero line splitting, zero tokenization, zero `AttributedString` allocations.
/// - Edited `source` under the same `themeKey`: reuses unchanged lines by index so live keystrokes
///   re-highlight only modified lines.
/// - Diagnostics lookup: O(1) `[Int: HclDiagnosticItem]` rebuilt only when `diagnostics` changes.
@MainActor
public final class GlacierHclDocumentCache {
    private var cachedSource: String?
    private var cachedThemeKey: GlacierHclThemeKey?
    private var cachedRawLines: [String] = []
    private var cachedPreview: GlacierHclPreview?

    private var cachedDiagnostics: [HclDiagnosticItem] = []
    private var hasCachedDiagnostics: Bool = false
    private var cachedDiagnosticsByLine: [Int: HclDiagnosticItem] = [:]

    internal private(set) var fullDocumentHits: Int = 0
    private var previousLinesHighlighted = 0
    internal var linesHighlightedCount: Int {
        previousLinesHighlighted + (cachedPreview?.newlyHighlighted ?? 0)
    }
    internal private(set) var diagnosticIndexBuilds: Int = 0

    public nonisolated init() {}

    public func highlightedLines(
        for source: String,
        theme: GlacierTheme
    ) -> [AttributedString] {
        previewLines(for: source, theme: theme).allLines
    }

    /// Capture source and palette for this redraw. A deferred row from an older view
    /// must never index into a newer, possibly shorter document.
    public func previewLines(for source: String, theme: GlacierTheme) -> GlacierHclPreview {
        let themeKey = GlacierHclThemeKey(theme: theme)
        if let cachedPreview, cachedThemeKey == themeKey, cachedSource == source {
            fullDocumentHits += 1
            return cachedPreview
        }

        let newRawLines = Self.splitLines(source)
        let previous = cachedThemeKey == themeKey ? cachedPreview : nil
        var rebuilt: [AttributedString?] = []
        rebuilt.reserveCapacity(newRawLines.count)

        for idx in 0..<newRawLines.count {
            let line = newRawLines[idx]
            if let previous,
               idx < cachedRawLines.count,
               cachedRawLines[idx] == line {
                rebuilt.append(previous.styled[idx])
            } else {
                rebuilt.append(nil)
            }
        }

        cachedSource = source
        cachedThemeKey = themeKey
        cachedRawLines = newRawLines
        previousLinesHighlighted = linesHighlightedCount
        let preview = GlacierHclPreview(raw: newRawLines, theme: theme, styled: rebuilt)
        cachedPreview = preview
        return preview
    }

    // An LF byte always separates lines except in CRLF. Keep Foundation's
    // platform-specific behavior for CR, and its fallback for bridged strings.
    private static func splitLines(_ source: String) -> [String] {
        let lines = source.utf8.withContiguousStorageIfAvailable { bytes in
            var result: [String] = []
            var start = 0
            for index in bytes.indices {
                switch bytes[index] {
                case 0x0D:
                    return source.components(separatedBy: "\n")
                case 0x0A:
                    result.append(String(decoding: bytes[start..<index], as: UTF8.self))
                    start = index + 1
                default: continue
                }
            }
            result.append(String(decoding: bytes[start...], as: UTF8.self))
            return result
        }
        return lines ?? source.components(separatedBy: "\n")
    }

    public func diagnosticsByLine(
        for diagnostics: [HclDiagnosticItem]
    ) -> [Int: HclDiagnosticItem] {
        if hasCachedDiagnostics, cachedDiagnostics == diagnostics {
            return cachedDiagnosticsByLine
        }
        let indexed = GlacierHclSyntaxHighlighter.indexDiagnosticsByLine(diagnostics)
        cachedDiagnostics = diagnostics
        cachedDiagnosticsByLine = indexed
        hasCachedDiagnostics = true
        diagnosticIndexBuilds += 1
        return indexed
    }
}
