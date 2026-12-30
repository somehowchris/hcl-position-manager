package dev.hpm.glacier.bridge

import java.util.concurrent.atomic.AtomicIntegerArray

/** Per-bridge memoization of Rust's pure gap-to-ruler mapping. */
internal class ExitGapPositionCache(private val nativePosition: (UInt) -> UShort) {
    // 2 KiB covers common Fleet gaps and mandate caps. Larger inputs go straight to Rust.
    private val positions = AtomicIntegerArray(512)

    fun positionBps(gapBps: Int): Int {
        val gap = gapBps.coerceAtLeast(0)
        if (gap >= positions.length()) return nativePosition(gap.toUInt()).toInt()

        // Store position + 1 because zero is a valid native result.
        val cached = positions[gap]
        if (cached != 0) return cached - 1

        // Concurrent misses may compute the same value. Publish only after a successful call.
        val position = nativePosition(gap.toUInt()).toInt()
        positions[gap] = position + 1
        return position
    }
}
