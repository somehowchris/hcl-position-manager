package dev.hpm.glacier.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.concurrent.Executors

class ExitGapPositionCacheTest {
    @Test
    fun clampsNegativesAndReusesExactResultsIncludingZero() {
        val calls = mutableListOf<UInt>()
        val cache = ExitGapPositionCache { gap ->
            calls.add(gap)
            (gap * 7u).toUShort()
        }
        repeat(2) {
            assertEquals(0, cache.positionBps(Int.MIN_VALUE))
            assertEquals(0, cache.positionBps(0))
            assertEquals(840, cache.positionBps(120))
            assertEquals(3_577, cache.positionBps(511))
        }
        assertEquals(listOf(0u, 120u, 511u), calls)
    }

    @Test
    fun passesLargeGapsThroughUnchangedEveryTime() {
        val calls = mutableListOf<UInt>()
        val cache = ExitGapPositionCache { gap ->
            calls.add(gap)
            10_000u
        }
        val gaps = listOf(512, 10_000, 10_001, Int.MAX_VALUE)
        repeat(2) {
            for (gap in gaps) assertEquals(10_000, cache.positionBps(gap))
        }
        assertEquals((gaps + gaps).map { it.toUInt() }, calls)
    }

    @Test
    fun retriesAfterFailureAndKeepsResultsLocalToOneBridge() {
        var calls = 0
        val cache = ExitGapPositionCache {
            if (++calls == 1) error("native call failed")
            123u
        }
        assertThrows(IllegalStateException::class.java) { cache.positionBps(41) }
        repeat(2) { assertEquals(123, cache.positionBps(41)) }
        assertEquals(2, calls)
        assertEquals(456, ExitGapPositionCache { 456u }.positionBps(41))
    }

    @Test
    fun concurrentReadersSeeOnlyTheResultForTheirGap() {
        val cache = ExitGapPositionCache { (it * 7u).toUShort() }
        val pool = Executors.newFixedThreadPool(4)
        try {
            val readers = List(4) {
                pool.submit {
                    repeat(4_096) { i ->
                        val gap = i % 512
                        assertEquals(gap * 7, cache.positionBps(gap))
                    }
                }
            }
            readers.forEach { it.get() }
        } finally {
            pool.shutdownNow()
        }
    }
}
