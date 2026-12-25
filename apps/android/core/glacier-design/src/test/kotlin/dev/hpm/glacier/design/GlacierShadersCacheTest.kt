package dev.hpm.glacier.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Unit tests verifying AGSL shader compilation caching ([ThreadLocalShaderCache]) so draw frames
 * never recompile SkSL/AGSL programs and concurrent threads never share mutable uniform state.
 */
class GlacierShadersCacheTest {

    private class FakeShaderHandle(
        val program: GlacierShaderProgram,
        val compileId: Int,
    )

    @Test
    fun reusesCompiledShaderAcrossRepeatedCallsWithZeroRecompilation() {
        val nextId = AtomicInteger(0)
        val cache = ThreadLocalShaderCache { program ->
            FakeShaderHandle(program, nextId.incrementAndGet())
        }

        val firstFirn = cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE)
        val firstShimmer = cache.getOrCompile(GlacierShaderProgram.GLACIER_SHIMMER)
        val firstHatch = cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH)
        assertEquals(3, cache.compilationCount())

        repeat(500) {
            assertSame(firstFirn, cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE))
            assertSame(firstShimmer, cache.getOrCompile(GlacierShaderProgram.GLACIER_SHIMMER))
            assertSame(firstHatch, cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH))
        }

        assertEquals(
            "Expected strictly 1 compilation per shader program across 1,500 repeated draws",
            3,
            cache.compilationCount(),
        )
    }

    @Test
    fun isolatesShaderInstancesPerThreadToPreventConcurrentUniformMutation() {
        val nextId = AtomicInteger(0)
        val cache = ThreadLocalShaderCache { program ->
            FakeShaderHandle(program, nextId.incrementAndGet())
        }

        val mainHandle = cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE)
        val workerHandleRef = AtomicReference<FakeShaderHandle?>()
        val workerSecondRef = AtomicReference<FakeShaderHandle?>()
        val done = CountDownLatch(1)

        val worker = Thread {
            try {
                val first = cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE)
                workerHandleRef.set(first)
                var latest = first
                repeat(100) {
                    latest = cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE)
                }
                workerSecondRef.set(latest)
            } finally {
                cache.clearCurrentThread()
                done.countDown()
            }
        }
        worker.start()
        assertTrue("Worker thread timed out", done.await(5, TimeUnit.SECONDS))

        val workerHandle = workerHandleRef.get()
        assertNotSame("Distinct threads must not share mutable RuntimeShader uniforms", mainHandle, workerHandle)
        assertSame("Repeated draws on worker thread must reuse worker's cached shader", workerHandle, workerSecondRef.get())
        assertEquals(2, cache.compilationCount())
    }

    @Test
    fun clearCurrentThreadResetsAndFailedCompilationIsNotCached() {
        val attempts = AtomicInteger(0)
        val cache = ThreadLocalShaderCache { program ->
            val attempt = attempts.incrementAndGet()
            if (attempt == 1) {
                throw IllegalStateException("Simulated transient shader compiler failure")
            }
            FakeShaderHandle(program, attempt)
        }

        try {
            cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH)
            fail("Expected first attempt to propagate RuntimeException")
        } catch (_: IllegalStateException) {
            // Expected; failed compile must not poison the cache or increment compilationCount
        }
        assertEquals(0, cache.compilationCount())

        val recovered = cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH)
        assertEquals(1, cache.compilationCount())
        assertSame(recovered, cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH))

        cache.clearCurrentThread()
        val recompiled = cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH)
        assertNotSame(recovered, recompiled)
        assertEquals(2, cache.compilationCount())
    }

    @Test
    fun allAgslProgramsDeclareExpectedUniformsAndMainEntrypoint() {
        for (program in GlacierShaderProgram.entries) {
            assertTrue(
                "Missing AGSL main entrypoint in ${program.name}",
                program.agslSource.contains("half4 main(float2 fragCoord)"),
            )
        }
        assertTrue(GlacierShaders.FIRN_STIPPLE_AGSL.contains("uniform float2 uCellSize"))
        assertTrue(GlacierShaders.FIRN_STIPPLE_AGSL.contains("uniform float2 uOrigin"))
        assertTrue(GlacierShaders.FIRN_STIPPLE_AGSL.contains("uniform float uDotRadius"))
        assertTrue(GlacierShaders.GLACIER_SHIMMER_AGSL.contains("uniform float uWidth"))
        assertTrue(GlacierShaders.GLACIER_SHIMMER_AGSL.contains("uniform float uPhase"))
        assertTrue(GlacierShaders.DIAGONAL_HATCH_AGSL.contains("uniform float uPeriodPx"))
        assertTrue(GlacierShaders.DIAGONAL_HATCH_AGSL.contains("uniform float uStrokePx"))
        assertTrue(GlacierShaders.DIAGONAL_HATCH_AGSL.contains("uniform float uDirection"))
    }
}
