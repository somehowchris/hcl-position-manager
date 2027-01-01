package dev.hpm.glacier.ui

import dev.hpm.glacier.bridge.FleetPositionRow

private const val SEARCH_LIMIT = 5

/**
 * Search one immutable Fleet snapshot. An ASCII extension can only drop hits. Reuse the prefix
 * when the original scan was exhaustive or all five suggestions still match. If any of the five
 * disappears, scan the original list again so later suggestions can take its place.
 * Unicode queries use the full search because lowercasing can depend on adjacent characters.
 */
internal class PositionSearch(private val positions: List<FleetPositionRow>) {
    private var prefix: Pair<String, List<FleetPositionRow>>? = null

    fun find(queryTrimmed: String): List<FleetPositionRow> {
        val cached = prefix
        if (cached != null && queryTrimmed.startsWith(cached.first) && isAllAscii(queryTrimmed)) {
            val narrowed = findTopMatchingPositions(cached.second, queryTrimmed)
            if (cached.second.size < SEARCH_LIMIT || narrowed.size == SEARCH_LIMIT) return narrowed
        }
        val hits = findTopMatchingPositions(positions, queryTrimmed)
        prefix = if (queryTrimmed.isNotEmpty() && isAllAscii(queryTrimmed)) {
            queryTrimmed to hits
        } else {
            null
        }
        return hits
    }
}

/**
 * Early-exit `O(limit)` position search for `SearchAndSettingsSheet`:
 * avoids full-fleet `.filter { ... }.take(limit)` list materialization and eliminates
 * `3 * N` temporary `.lowercase()` string allocations via a zero-allocation ASCII fast path
 * with exact `Locale.ROOT` Unicode fallback.
 */
internal fun findTopMatchingPositions(
    positions: List<FleetPositionRow>,
    queryTrimmed: String,
    limit: Int = SEARCH_LIMIT,
): List<FleetPositionRow> {
    if (queryTrimmed.isEmpty() || positions.isEmpty() || limit <= 0) {
        return emptyList()
    }
    val out = ArrayList<FleetPositionRow>(minOf(limit, positions.size))
    if (isAllAscii(queryTrimmed)) {
        val qLower = queryTrimmed.lowercase()
        val firstLo = qLower[0]
        val firstHi = if (firstLo in 'a'..'z') (firstLo.code - 32).toChar() else firstLo
        for (i in positions.indices) {
            val row = positions[i]
            if (containsAsciiIgnoreCase(row.label, qLower, firstLo, firstHi) ||
                containsAsciiIgnoreCase(row.protocol, qLower, firstLo, firstHi) ||
                containsAsciiIgnoreCase(row.chainLabel, qLower, firstLo, firstHi)
            ) {
                out.add(row)
                if (out.size == limit) break
            }
        }
    } else {
        val qLower = queryTrimmed.lowercase()
        for (i in positions.indices) {
            val row = positions[i]
            if (row.label.lowercase().contains(qLower) ||
                row.protocol.lowercase().contains(qLower) ||
                row.chainLabel.lowercase().contains(qLower)
            ) {
                out.add(row)
                if (out.size == limit) break
            }
        }
    }
    return out
}

/**
 * Case-insensitive substring check matching `haystack.lowercase().contains(queryTrimmed.lowercase())`
 * with zero temporary string allocations on ASCII haystacks and exact Unicode fallback.
 */
internal fun containsQueryIgnoreCase(haystack: String, queryTrimmed: String): Boolean {
    if (queryTrimmed.isEmpty()) return true
    val qLower = queryTrimmed.lowercase()
    if (isAllAscii(queryTrimmed)) {
        val firstLo = qLower[0]
        val firstHi = if (firstLo in 'a'..'z') (firstLo.code - 32).toChar() else firstLo
        return containsAsciiIgnoreCase(haystack, qLower, firstLo, firstHi)
    }
    return haystack.lowercase().contains(qLower)
}

private fun isAllAscii(s: String): Boolean {
    for (i in s.indices) {
        if (s[i].code >= 0x80) return false
    }
    return true
}

/**
 * Zero-allocation ASCII case-insensitive substring matcher with exact Unicode fallback when
 * `haystack` contains any non-ASCII code unit (e.g. `U+0130` or `U+212A`) that could fold to
 * an ASCII character under `Locale.ROOT`.
 */
private fun containsAsciiIgnoreCase(
    haystack: String,
    needleLower: String,
    firstLo: Char,
    firstHi: Char,
): Boolean {
    val nLen = needleLower.length
    val hLen = haystack.length
    val limit = hLen - nLen
    if (limit < 0) return false
    var sawNonAscii = false
    if (nLen == 1) {
        for (i in 0 until hLen) {
            val c = haystack[i]
            if (c == firstLo || c == firstHi) return true
            if (c.code >= 0x80) sawNonAscii = true
        }
        return sawNonAscii && haystack.lowercase().contains(needleLower)
    }
    outer@ for (i in 0..limit) {
        val c0 = haystack[i]
        if (c0.code >= 0x80) sawNonAscii = true
        if (c0 != firstLo && c0 != firstHi) continue
        for (j in 1 until nLen) {
            var hc = haystack[i + j]
            val qc = needleLower[j]
            if (hc != qc) {
                if (hc in 'A'..'Z') {
                    hc = (hc.code + 32).toChar()
                } else if (hc.code >= 0x80) {
                    sawNonAscii = true
                }
                if (hc != qc) continue@outer
            }
        }
        return true
    }
    if (!sawNonAscii) {
        for (i in (limit + 1) until hLen) {
            if (haystack[i].code >= 0x80) {
                sawNonAscii = true
                break
            }
        }
    }
    return sawNonAscii && haystack.lowercase().contains(needleLower)
}
