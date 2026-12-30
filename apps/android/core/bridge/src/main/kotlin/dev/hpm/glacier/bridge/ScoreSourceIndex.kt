package dev.hpm.glacier.bridge

/**
 * Index the UTF-16 offset after each CR, LF or CRLF, matching String.lines().
 * Pages avoid boxing offsets or copying a growing array for a large source.
 */
internal class ScoreSourceIndex(private val source: String) {
    private val offsets = ArrayList<IntArray>()
    private val breakCount: Int

    init {
        var count = 0
        // Advance the searches independently so an absent separator is scanned for only once.
        var cr = source.indexOf('\r')
        var lf = source.indexOf('\n')
        while (cr >= 0 || lf >= 0) {
            val next: Int
            if (cr >= 0 && (lf < 0 || cr < lf)) {
                next = if (lf == cr + 1) lf + 1 else cr + 1
                cr = source.indexOf('\r', next)
            } else {
                next = lf + 1
            }
            if (lf == next - 1) lf = source.indexOf('\n', next)
            if (count % PAGE_SIZE == 0) offsets.add(IntArray(PAGE_SIZE))
            offsets.last()[count % PAGE_SIZE] = next
            count++
        }
        breakCount = count
    }

    private fun afterBreak(index: Int): Int = offsets[index / PAGE_SIZE][index % PAGE_SIZE]

    private fun lineAt(index: Int): String {
        val start = if (index == 0) 0 else afterBreak(index - 1)
        var end = if (index == breakCount) source.length else afterBreak(index) - 1
        if (end > start && source[end - 1] == '\r') end--
        return source.substring(start, end)
    }

    fun openLines(): List<String> = if (breakCount == 0) listOf(source) else Lines()

    // Only the viewer owns these pages. Revisiting a row while scrolling reuses its text.
    private inner class Lines : AbstractList<String>(), RandomAccess {
        override val size = breakCount + 1
        private val pages = arrayOfNulls<Array<String?>>(breakCount / PAGE_SIZE + 1)

        override fun get(index: Int): String {
            if (index !in indices) throw IndexOutOfBoundsException("line $index, size $size")
            val pageIndex = index / PAGE_SIZE
            val slot = index % PAGE_SIZE
            val page = pages[pageIndex] ?: arrayOfNulls<String>(minOf(PAGE_SIZE, size - pageIndex * PAGE_SIZE))
                .also { pages[pageIndex] = it }
            return page[slot] ?: lineAt(index).also { page[slot] = it }
        }
    }

    private companion object {
        const val PAGE_SIZE = 64
    }
}
