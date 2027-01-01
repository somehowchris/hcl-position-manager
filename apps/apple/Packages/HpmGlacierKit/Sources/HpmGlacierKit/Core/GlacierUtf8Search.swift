import Foundation

/// Zero-allocation UTF-8 case-insensitive query matcher for macOS Command Palette and iOS Search.
///
/// Precomputes normalized ASCII bytes once per query and scans native `String.UTF8View` bytes
/// without `Unsafe*` pointers, Foundation bridging, or per-row `.lowercased()` allocations,
/// falling back to `lowercased().contains(...)` whenever a haystack or query contains non-ASCII
/// bytes so results stay 100% bit-exact with `String.lowercased().contains(q)`.
public struct GlacierUtf8Query: Sendable, Equatable {
    public let isEmpty: Bool

    private let lowerString: String
    private let lowerAsciiBytes: [UInt8]
    private let isAscii: Bool
    private let firstLo: UInt8
    private let firstHi: UInt8
    private let alwaysMatchesPaletteSubtitleGlue: Bool
    private let needsPaletteSubtitleFallback: Bool
    private let isPrintableAscii: Bool
    private let canMatchGap: Bool

    public init(_ rawQuery: String) {
        let trimmed = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            self.isEmpty = true
            self.lowerString = ""
            self.lowerAsciiBytes = []
            self.isAscii = true
            self.firstLo = 0
            self.firstHi = 0
            self.alwaysMatchesPaletteSubtitleGlue = true
            self.isPrintableAscii = true
            self.canMatchGap = false
            self.needsPaletteSubtitleFallback = false
            return
        }

        let lowered = trimmed.lowercased()
        let utf8Bytes = Array(lowered.utf8)
        let ascii = utf8Bytes.allSatisfy { $0 < 0x80 }
        let fLo: UInt8 = ascii ? (utf8Bytes.first ?? 0) : 0
        let fHi: UInt8 = (fLo >= 0x61 && fLo <= 0x7A) ? (fLo &- 32) : fLo

        self.isEmpty = false
        self.lowerString = lowered
        self.lowerAsciiBytes = ascii ? utf8Bytes : []
        self.isAscii = ascii
        self.firstLo = fLo
        self.firstHi = fHi

        // Every macOS Command Palette position subtitle has the exact shape:
        // `"\(row.protocolName) · \(row.chainName) · gap \(row.exitGapBps) bps"`.
        // Substrings contained in `" · gap "` or `" bps"` match every position row unconditionally.
        self.alwaysMatchesPaletteSubtitleGlue =
            " · gap ".contains(lowered) || " bps".contains(lowered)

        // Protocol versions such as "v3" contain digits but cannot occur in "gap <Int64> bps".
        self.isPrintableAscii = utf8Bytes.allSatisfy { (32...126).contains($0) }
        self.canMatchGap = isPrintableAscii && utf8Bytes.allSatisfy { "gap -0123456789bs".utf8.contains($0) }

        // Any match crossing a component boundary or hitting `<exitGapBps>` / `"·"` must contain
        // a digit (`0`-`9`), minus sign (`-`), ASCII space (` `), or non-ASCII byte.
        self.needsPaletteSubtitleFallback = !ascii || utf8Bytes.contains { byte in
            (byte >= 0x30 && byte <= 0x39) || byte == 0x20 || byte == 0x2D
        }
    }

    /// Returns `true` iff `haystack.lowercased().contains(q)` (or `isEmpty`).
    public func matches(_ haystack: String) -> Bool {
        if isEmpty { return true }
        if !isAscii {
            return haystack.lowercased().contains(lowerString)
        }
        return Self.containsAsciiIgnoreCase(
            haystack,
            needleLowerBytes: lowerAsciiBytes,
            needleLowerString: lowerString,
            firstLo: firstLo,
            firstHi: firstHi
        )
    }

    /// Returns `true` iff `row` matches iOS `IOSSearchHubScreen` (`name`, `protocolName`, or `chainName`).
    public func matchesFleetSearchRow(_ row: FleetPositionRow) -> Bool {
        if isEmpty { return true }
        return matches(row.name) || matches(row.protocolName) || matches(row.chainName)
    }

    /// Returns `true` iff `row` matches macOS `MacCommandPaletteView` (`title == row.name` or
    /// `subtitle == "\(row.protocolName) · \(row.chainName) · gap \(row.exitGapBps) bps"`),
    /// pre-filtering raw fields before allocating any `PaletteItem`, subtitle string, or closure.
    public func matchesMacPalettePositionRow(_ row: FleetPositionRow) -> Bool {
        if alwaysMatchesPaletteSubtitleGlue { return true }
        if matches(row.name) || matches(row.protocolName) || matches(row.chainName) {
            return true
        }
        if !needsPaletteSubtitleFallback {
            return false
        }
        // An ASCII query cannot span the middle dot between the three subtitle fields.
        // Its trimmed ends cannot match the padding, so only the gap remains unchecked.
        // Retain the full subtitle for Unicode or control characters.
        if isPrintableAscii,
           row.protocolName.utf8.allSatisfy({ (32...126).contains($0) }),
           row.chainName.utf8.allSatisfy({ (32...126).contains($0) }) {
            return canMatchGap && matches("gap \(row.exitGapBps) bps")
        }
        let subtitle = "\(row.protocolName) · \(row.chainName) · gap \(row.exitGapBps) bps"
        return matches(subtitle)
    }

    private static func containsAsciiIgnoreCase(
        _ haystack: String,
        needleLowerBytes: [UInt8],
        needleLowerString: String,
        firstLo: UInt8,
        firstHi: UInt8
    ) -> Bool {
        let nLen = needleLowerBytes.count
        if nLen == 0 { return true }
        let utf8 = haystack.utf8
        let hLen = utf8.count
        if hLen < nLen { return false }

        var i = utf8.startIndex

        if nLen == 1 {
            while i < utf8.endIndex {
                let b = utf8[i]
                if b >= 0x80 {
                    return haystack.lowercased().contains(needleLowerString)
                }
                if b == firstLo || b == firstHi {
                    // Gate byte-level hit strictly on pure-ASCII haystack so decomposed Unicode
                    // (e.g. "Cafe\u{301} Vault" vs "e") uses exact Swift grapheme-cluster semantics.
                    var tail = utf8.index(after: i)
                    while tail < utf8.endIndex {
                        if utf8[tail] >= 0x80 {
                            return haystack.lowercased().contains(needleLowerString)
                        }
                        tail = utf8.index(after: tail)
                    }
                    return true
                }
                i = utf8.index(after: i)
            }
            return false
        }

        var remaining = hLen
        while remaining >= nLen {
            let b0 = utf8[i]
            if b0 >= 0x80 {
                return haystack.lowercased().contains(needleLowerString)
            }
            if b0 == firstLo || b0 == firstHi {
                var k = utf8.index(after: i)
                var j = 1
                var allMatched = true
                while j < nLen {
                    let hb = utf8[k]
                    if hb >= 0x80 {
                        return haystack.lowercased().contains(needleLowerString)
                    }
                    let folded: UInt8 = (hb >= 0x41 && hb <= 0x5A) ? (hb &+ 32) : hb
                    if folded != needleLowerBytes[j] {
                        allMatched = false
                        break
                    }
                    k = utf8.index(after: k)
                    j &+= 1
                }
                if allMatched {
                    // Every byte before `k` is already verified < 0x80. Verify the remaining
                    // suffix is also pure ASCII before accepting a byte-level hit, preserving
                    // exact Swift String semantics on decomposed Unicode (e.g. "Cafe\u{301}" vs "cafe").
                    while k < utf8.endIndex {
                        if utf8[k] >= 0x80 {
                            return haystack.lowercased().contains(needleLowerString)
                        }
                        k = utf8.index(after: k)
                    }
                    return true
                }
            }
            i = utf8.index(after: i)
            remaining &-= 1
        }

        while i < utf8.endIndex {
            if utf8[i] >= 0x80 {
                return haystack.lowercased().contains(needleLowerString)
            }
            i = utf8.index(after: i)
        }
        return false
    }
}
