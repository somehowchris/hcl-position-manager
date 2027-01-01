package dev.hpm.glacier

import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.FixtureHpmCoreClient
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.runtime.HpmEffectCoordinator
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.system.measureTimeMillis
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Unit tests verifying [HpmEffectCoordinator] networking & SSE invariants:
 * - Per-route read timeouts (`20_000ms` socket read timeout for SSE `/v1/events` matching 15s
 *   server keepalives, `>= 120s` for `/v1/analyze` & `/v1/simulate`, `15s` for fast routes).
 * - Non-blocking conflated SSE refresh coalescing a 50-event burst into `<= 2` HTTP fetches.
 * - Active SSE keepalives within the read timeout keep the stream open past `2x` timeout, while
 *   stalled/silent streams time out and reconnect cleanly preserving `Last-Event-ID`.
 * - SSE `id:` tracking, backend-scoped `Last-Event-ID` isolation across backend switches, and
 *   immediate socket disconnect when a stalled SSE stream is cancelled/resynced.
 * - `/v1/positions` fetch with `ETag` / `If-None-Match` -> `304 Not Modified` and zero unused
 *   `/v1/sagas` network requests.
 */
class HpmEffectCoordinatorTest {

    private val baseNowMs = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS

    @Test
    fun routeTimeoutsEnforce20sSseAndLongAnalyzeSimulateAndFastDefault() {
        assertEquals(20_000, HpmEffectCoordinator.SSE_READ_TIMEOUT_MS)
        assertEquals(20_000L, HpmEffectCoordinator.DEFAULT_SSE_READ_TIMEOUT_MS)
        assertEquals(20_000, HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/events"))
        assertEquals(20_000, HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/events?plan_id=0x1234"))
        assertTrue(
            "/v1/analyze read timeout must be >= 120s for archive RPC backfill",
            HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/analyze") >= 120_000,
        )
        assertTrue(
            "/v1/simulate read timeout must be >= 120s for local REVM fork sims",
            HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/simulate") >= 120_000,
        )
        assertEquals(15_000, HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/positions"))
        assertEquals(15_000, HpmEffectCoordinator.readTimeoutMsForRoute("http://127.0.0.1:8787/v1/health"))
    }

    @Test
    fun repeatPairsBatchWithoutHoldingQueuedSignalsOrSlowingIdleReads() {
        val pacer = HpmEffectCoordinator.SseRefreshPacer(250L)
        assertEquals(8L, pacer.delayMs(signalMs = 0L, nowMs = 0L))
        pacer.started(firstSignalMs = 0L, lastSignalMs = 0L, startMs = 8L)
        // A second event arrived during a 320 ms read. It still needs a follow-up request.
        assertEquals(8L, pacer.delayMs(signalMs = 150L, nowMs = 328L))
        pacer.started(firstSignalMs = 150L, lastSignalMs = 150L, startMs = 336L)
        // The next pair can share a request, including its 150 ms gap and a short burst window.
        assertEquals(158L, pacer.delayMs(signalMs = 1_200L, nowMs = 1_200L))
        pacer.started(firstSignalMs = 1_200L, lastSignalMs = 1_350L, startMs = 1_358L)
        assertEquals(158L, pacer.delayMs(signalMs = 2_400L, nowMs = 2_400L))
        assertEquals(8L, pacer.delayMs(signalMs = 1_650L, nowMs = 1_950L))
        assertEquals(8L, pacer.delayMs(signalMs = 3_000L, nowMs = 3_000L))
        assertEquals(8L, HpmEffectCoordinator.SseRefreshPacer(8L).delayMs(0L, 0L))
        assertEquals(0L, HpmEffectCoordinator.SseRefreshPacer(0L).delayMs(0L, 0L))
    }

    @Test
    fun missedPairAfterBurstDoesNotDelayTheNextSignal() {
        val pacer = HpmEffectCoordinator.SseRefreshPacer(250L)
        pacer.started(firstSignalMs = 0L, lastSignalMs = 0L, startMs = 8L)
        pacer.started(firstSignalMs = 20L, lastSignalMs = 240L, startMs = 258L)
        pacer.started(firstSignalMs = 260L, lastSignalMs = 500L, startMs = 508L)
        assertEquals(28L, pacer.delayMs(signalMs = 900L, nowMs = 900L))
        // The second signal of the next pair arrived during a slow read.
        pacer.started(firstSignalMs = 900L, lastSignalMs = 900L, startMs = 928L)
        pacer.started(firstSignalMs = 1_050L, lastSignalMs = 1_050L, startMs = 1_256L)
        assertEquals(8L, pacer.delayMs(signalMs = 1_800L, nowMs = 1_800L))
        // Another pair restores batching, even when each pair needed two reads.
        pacer.started(firstSignalMs = 1_800L, lastSignalMs = 1_800L, startMs = 1_808L)
        val firstReadDoneMs = 1_808L + 320L
        val followUpMs = firstReadDoneMs + pacer.delayMs(signalMs = 1_950L, nowMs = firstReadDoneMs)
        assertEquals(2_136L, followUpMs)
        pacer.started(firstSignalMs = 1_950L, lastSignalMs = 1_950L, startMs = followUpMs)

        // The next pair can start during the slow follow-up. Keep its second signal
        // in the same GET without waiting again for time already spent in the queue.
        val followUpDoneMs = followUpMs + 320L
        for (queuedMs in 0L until 150L) {
            val signalMs = followUpDoneMs - queuedMs
            val nextStartMs = followUpDoneMs + pacer.delayMs(signalMs, nowMs = followUpDoneMs)
            assertEquals("Queued for $queuedMs ms", signalMs + 150L + 8L, nextStartMs)
        }
        assertEquals(158L, pacer.delayMs(signalMs = 3_000L, nowMs = 3_000L))
    }

    @Test
    fun matchedPairAfterBurstKeepsBatching() {
        val pacer = HpmEffectCoordinator.SseRefreshPacer(250L)
        pacer.started(firstSignalMs = 0L, lastSignalMs = 0L, startMs = 8L)
        pacer.started(firstSignalMs = 20L, lastSignalMs = 240L, startMs = 258L)
        assertEquals(28L, pacer.delayMs(signalMs = 600L, nowMs = 600L))
        pacer.started(firstSignalMs = 600L, lastSignalMs = 620L, startMs = 628L)
        assertEquals(28L, pacer.delayMs(signalMs = 950L, nowMs = 950L))
    }

    @Test
    fun idleGapClearsSustainedTrafficHistory() {
        val pacer = HpmEffectCoordinator.SseRefreshPacer(250L)
        pacer.started(firstSignalMs = 0L, lastSignalMs = 0L, startMs = 8L)
        pacer.started(firstSignalMs = 20L, lastSignalMs = 250L, startMs = 258L)
        assertEquals(8L, pacer.delayMs(signalMs = 2_000L, nowMs = 2_000L))
        pacer.started(firstSignalMs = 2_000L, lastSignalMs = 2_000L, startMs = 2_008L)
        assertEquals(170L, pacer.delayMs(signalMs = 2_088L, nowMs = 2_088L))
        pacer.started(firstSignalMs = 2_088L, lastSignalMs = 2_088L, startMs = 2_258L)
        assertEquals(96L, pacer.delayMs(signalMs = 2_600L, nowMs = 2_600L))
    }

    @Test
    fun idleStreamRefreshesPromptlyAndRetainsTheNextSignal() {
        val firstSent = CountDownLatch(1)
        val firstRead = CountDownLatch(1)
        val secondRead = CountDownLatch(1)
        val release = CountDownLatch(1)
        val fetches = AtomicInteger()
        val server = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/events" -> {
                    writeSseHeaders(out)
                    out.write("id: 1\ndata: {\"event\":\"portfolio.updated\"}\n\n".toByteArray())
                    out.flush()
                    firstSent.countDown()
                    firstRead.await(5, TimeUnit.SECONDS)
                    out.write("id: 2\ndata: {\"event\":\"portfolio.updated\"}\n\n".toByteArray())
                    out.flush()
                    release.await(10, TimeUnit.SECONDS)
                }
                "/v1/positions" -> {
                    val fetch = fetches.incrementAndGet()
                    if (fetch == 1) firstRead.countDown() else secondRead.countDown()
                    writeJsonResponse(out, 200, "OK", samplePositionsJson(blockNumber = 100L + fetch))
                }
                else -> writeJsonResponse(out, 404, "Not Found", "{}")
            }
        }
        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(null, repo, cfg, sseRefreshCoalesceMs = 2_000L)
        try {
            // Connect before subscribing so only stream events initiate reads.
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${server.port}"))
            coordinator.start()
            coordinator.startSseStream(null)
            assertTrue(firstSent.await(5, TimeUnit.SECONDS))
            assertTrue("Idle refresh waited a full interval", firstRead.await(1, TimeUnit.SECONDS))
            assertTrue("Consecutive reads must be paced", !secondRead.await(500, TimeUnit.MILLISECONDS))
            assertTrue("Second signal was lost", secondRead.await(5, TimeUnit.SECONDS))
            assertEquals(2, fetches.get())
        } finally {
            release.countDown()
            coordinator.stop()
            server.close()
        }
    }

    @Test
    fun sseBurstOfFiftyEventsCoalescesRefreshAndTracksLastEventIdAcrossReconnect() {
        val positionsFetches = AtomicInteger(0)
        val sseConnections = AtomicInteger(0)
        val reconnectLastEventId = AtomicReference<String?>()
        val firstPositionsLatch = CountDownLatch(1)
        val reconnectObservedLatch = CountDownLatch(1)
        val startBurstLatch = CountDownLatch(1)
        val burstDoneLatch = CountDownLatch(1)
        val releaseSecondSse = CountDownLatch(1)

        val positionsBody = samplePositionsJson(blockNumber = 54_218_500L)
        val server = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> {
                    positionsFetches.incrementAndGet()
                    firstPositionsLatch.countDown()
                    writeJsonResponse(out, 200, "OK", positionsBody, etag = "\"pos-burst-v1\"")
                }
                "/v1/sagas" -> {
                    writeJsonResponse(out, 200, "OK", """{"sagas":[]}""", etag = "\"sagas-burst-v1\"")
                }
                "/v1/events" -> {
                    val connNum = sseConnections.incrementAndGet()
                    writeSseHeaders(out)
                    if (connNum == 1) {
                        // Emit initial id: 10 frame and close connection to verify Last-Event-ID reconnect.
                        out.write("id: 10\ndata: {\"type\":\"heartbeat\",\"observed_at_unix_ms\":$baseNowMs}\n\n".toByteArray(StandardCharsets.UTF_8))
                        out.flush()
                    } else {
                        reconnectLastEventId.set(req.headers["last-event-id"])
                        reconnectObservedLatch.countDown()
                        // Wait until test thread has captured baseline fetch count after initial connect.
                        startBurstLatch.await(5, TimeUnit.SECONDS)
                        // Stream 50 rapid block_head events (ids 11..60) with zero delay between frames.
                        val sb = StringBuilder()
                        for (seq in 11..60) {
                            sb.append("id: ").append(seq).append('\n')
                            sb.append("data: {\"type\":\"block_head\"}\n\n")
                        }
                        out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
                        out.flush()
                        burstDoneLatch.countDown()
                        releaseSecondSse.await(5, TimeUnit.SECONDS)
                    }
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(
            appContext = null,
            repository = repo,
            testConfig = cfg,
            sseRefreshCoalesceMs = 150L,
            sseReconnectInitialBackoffMs = 40L,
        )

        try {
            coordinator.start()
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${server.port}"))

            assertTrue("Expected initial /v1/positions fetch on connect", firstPositionsLatch.await(5, TimeUnit.SECONDS))
            assertTrue("Expected SSE reconnect after first stream close", reconnectObservedLatch.await(5, TimeUnit.SECONDS))
            assertEquals("10", reconnectLastEventId.get())

            val fetchesBeforeBurst = positionsFetches.get()
            startBurstLatch.countDown()
            assertTrue("Expected 50-event burst to be written", burstDoneLatch.await(5, TimeUnit.SECONDS))

            // Wait for coalesced refresh to run and settle.
            val deadline = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < deadline && positionsFetches.get() <= fetchesBeforeBurst) {
                Thread.sleep(25L)
            }
            Thread.sleep(300L)

            val burstFetches = positionsFetches.get() - fetchesBeforeBurst
            assertEquals("60", coordinator.currentLastEventId())
            assertTrue(
                "50-event SSE burst must coalesce to 1..2 HTTP fetches instead of 50 (observed $burstFetches)",
                burstFetches in 1..2,
            )
        } finally {
            startBurstLatch.countDown()
            releaseSecondSse.countDown()
            coordinator.stop()
            server.close()
        }
    }

    @Test
    fun failedPositionsRefreshUpdatesConnectivityBeforeErrorBodyCompletes() {
        val headersSent = CountDownLatch(1)
        val releaseBody = CountDownLatch(1)
        val server = LoopbackTestServer { _, out ->
            val headers = "HTTP/1.1 503 Service Unavailable\r\n" +
                "Content-Length: 4\r\nETag: \"failed\"\r\nConnection: close\r\n\r\n"
            out.write(headers.toByteArray())
            out.flush()
            headersSent.countDown()
            releaseBody.await(10, TimeUnit.SECONDS)
        }
        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val base = "http://127.0.0.1:${server.port}"
        val coordinator = HpmEffectCoordinator(null, repo, cfg)
        val worker = Executors.newSingleThreadExecutor()
        try {
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend(base))
            val before = repo.fleet.value
            val request = worker.submit { runBlocking { coordinator.executeRefreshPortfolioSnapshot() } }
            assertTrue(headersSent.await(5, TimeUnit.SECONDS))
            request.get(3, TimeUnit.SECONDS)
            assertEquals(ConnectivityState.OFFLINE_503, repo.shell.value.connectivity)
            assertEquals(before, repo.fleet.value)
            assertNull(coordinator.cachedEtagFor("$base/v1/positions"))
        } finally {
            releaseBody.countDown()
            coordinator.stop()
            worker.shutdownNow()
            server.close()
        }
    }

    @Test
    fun refreshFetchesPositionsWithEtag304AndIssuesNoUnusedSagasFetch() = runBlocking {
        val positionsCalls = AtomicInteger(0)
        val sagasCalls = AtomicInteger(0)
        val secondPosIfNoneMatch = AtomicReference<String?>()

        val positionsBody = samplePositionsJson(blockNumber = 54_218_999L)
        val server = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> {
                    val call = positionsCalls.incrementAndGet()
                    if (call == 1) {
                        writeJsonResponse(out, 200, "OK", positionsBody, etag = "\"pos-etag-1\"")
                    } else {
                        secondPosIfNoneMatch.set(req.headers["if-none-match"])
                        if (req.headers["if-none-match"] == "\"pos-etag-1\"") {
                            writeNotModifiedResponse(out, etag = "\"pos-etag-1\"")
                        } else {
                            writeJsonResponse(out, 200, "OK", positionsBody, etag = "\"pos-etag-1\"")
                        }
                    }
                }
                "/v1/sagas" -> {
                    sagasCalls.incrementAndGet()
                    writeJsonResponse(out, 200, "OK", """{"sagas":[]}""", etag = "\"sagas-etag-1\"")
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        // Do not call coordinator.start() so ConnectLiveBackend effects don't race our explicit calls.
        repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${server.port}"))
        val coordinator = HpmEffectCoordinator(
            appContext = null,
            repository = repo,
            testConfig = cfg,
        )

        try {
            // 1. First refresh: fetches /v1/positions only -> caches ETag and hydrates fleet
            coordinator.executeRefreshPortfolioSnapshot()
            assertEquals(1, positionsCalls.get())
            assertEquals("Unused /v1/sagas fetch must NOT be issued", 0, sagasCalls.get())
            assertEquals("\"pos-etag-1\"", coordinator.cachedEtagFor("http://127.0.0.1:${server.port}/v1/positions"))
            assertNull(coordinator.cachedEtagFor("http://127.0.0.1:${server.port}/v1/sagas"))
            assertEquals(1, repo.fleet.value.rows.size)
            assertEquals(54_218_999L, repo.shell.value.snapshotPin.blockNumber)

            // 2. Second refresh: sends If-None-Match -> receives 304 Not Modified cleanly without degrading connectivity
            coordinator.executeRefreshPortfolioSnapshot()
            assertEquals(2, positionsCalls.get())
            assertEquals("Unused /v1/sagas fetch must NOT be issued on ETag refresh", 0, sagasCalls.get())
            assertEquals("\"pos-etag-1\"", secondPosIfNoneMatch.get())
            assertEquals(ConnectivityState.ONLINE, repo.shell.value.connectivity)
            assertEquals(1, repo.fleet.value.rows.size)
        } finally {
            coordinator.stop()
            server.close()
        }
    }

    @Test
    fun sseKeepalivesSurvivePastDoubleReadTimeoutAndStalledStreamReconnectsCleanly() {
        val sseConnections = AtomicInteger(0)
        val firstConnStartedAtMs = AtomicLong(0L)
        val secondConnStartedAtMs = AtomicLong(0L)
        val reconnectLastEventId = AtomicReference<String?>()
        val reconnectObservedLatch = CountDownLatch(1)
        val releaseServerLatch = CountDownLatch(1)

        val positionsBody = samplePositionsJson(blockNumber = 54_219_111L)
        val server = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> writeJsonResponse(out, 200, "OK", positionsBody, etag = "\"pos-timeout-v1\"")
                "/v1/events" -> {
                    val connNum = sseConnections.incrementAndGet()
                    writeSseHeaders(out)
                    if (connNum == 1) {
                        firstConnStartedAtMs.set(System.currentTimeMillis())
                        // Drip 7 keepalives spaced 55ms apart (~385ms > 2.1x the 180ms read timeout)
                        // to prove active streams never drop while keepalives arrive within the window.
                        for (i in 0 until 7) {
                            Thread.sleep(55L)
                            out.write(": keepalive-$i\n\n".toByteArray(StandardCharsets.UTF_8))
                            out.flush()
                        }
                        out.write(
                            "id: 42\ndata: {\"type\":\"heartbeat\",\"observed_at_unix_ms\":$baseNowMs}\n\n"
                                .toByteArray(StandardCharsets.UTF_8),
                        )
                        out.flush()
                        // Now go silent on the half-open socket without closing it so readTimeout fires.
                        releaseServerLatch.await(15, TimeUnit.SECONDS)
                    } else if (connNum == 2) {
                        secondConnStartedAtMs.set(System.currentTimeMillis())
                        reconnectLastEventId.set(req.headers["last-event-id"])
                        out.write(
                            "id: 43\ndata: {\"type\":\"heartbeat\",\"observed_at_unix_ms\":$baseNowMs}\n\n"
                                .toByteArray(StandardCharsets.UTF_8),
                        )
                        out.flush()
                        reconnectObservedLatch.countDown()
                        releaseServerLatch.await(15, TimeUnit.SECONDS)
                    }
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(
            appContext = null,
            repository = repo,
            testConfig = cfg,
            sseRefreshCoalesceMs = 100L,
            sseReconnectInitialBackoffMs = 30L,
            sseReadTimeoutMs = 180L,
        )

        try {
            coordinator.start()
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${server.port}"))

            assertTrue(
                "Expected stalled SSE stream to time out and reconnect automatically",
                reconnectObservedLatch.await(5, TimeUnit.SECONDS),
            )
            assertEquals("42", reconnectLastEventId.get())
            val elapsedBeforeReconnectMs = secondConnStartedAtMs.get() - firstConnStartedAtMs.get()
            assertTrue(
                "Keepalives must keep connection #1 open past 2x readTimeout before silent stall triggers reconnect (elapsed=${elapsedBeforeReconnectMs}ms)",
                elapsedBeforeReconnectMs >= 500L,
            )
            val deadline = System.currentTimeMillis() + 2_000L
            while (System.currentTimeMillis() < deadline && coordinator.currentLastEventId() != "43") {
                Thread.sleep(20L)
            }
            assertEquals("43", coordinator.currentLastEventId())
        } finally {
            releaseServerLatch.countDown()
            coordinator.stop()
            server.close()
        }
    }

    @Test
    fun stalledSseStreamUnblocksImmediatelyOnResyncAndStop() {
        val sseConnections = AtomicInteger(0)
        val firstStallLatch = CountDownLatch(1)
        val secondStallLatch = CountDownLatch(1)
        val releaseServerLatch = CountDownLatch(1)

        val positionsBody = samplePositionsJson(blockNumber = 54_219_001L)
        val server = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> writeJsonResponse(out, 200, "OK", positionsBody, etag = "\"pos-stall-v1\"")
                "/v1/sagas" -> writeJsonResponse(out, 200, "OK", """{"sagas":[]}""", etag = "\"sagas-stall-v1\"")
                "/v1/events" -> {
                    val connNum = sseConnections.incrementAndGet()
                    // Send 200 OK SSE headers then stall indefinitely without sending bytes or closing socket.
                    writeSseHeaders(out)
                    if (connNum == 1) {
                        firstStallLatch.countDown()
                    } else if (connNum == 2) {
                        secondStallLatch.countDown()
                    }
                    releaseServerLatch.await(30, TimeUnit.SECONDS)
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(
            appContext = null,
            repository = repo,
            testConfig = cfg,
            sseRefreshCoalesceMs = 100L,
            sseReconnectInitialBackoffMs = 50L,
        )

        try {
            coordinator.start()
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${server.port}"))

            assertTrue("Expected first stalled SSE connection", firstStallLatch.await(5, TimeUnit.SECONDS))
            Thread.sleep(60L) // Ensure reader.readLine() is actively blocked waiting on SSE stream
            val firstJob = coordinator.currentSseJob()
            assertNotNull("Expected active SSE job", firstJob)

            // 1. Trigger SSE resync while connection 1 is stalled forever — old coroutine must exit in < 1s.
            val resyncStopMs = measureTimeMillis {
                coordinator.startSseStream(null)
                runBlocking {
                    withTimeout(1_000L) {
                        firstJob!!.join()
                    }
                }
            }
            assertTrue(
                "Stalled SSE job must terminate within < 1s on resync (took ${resyncStopMs}ms)",
                resyncStopMs < 1_000L,
            )

            // 2. Wait for second stalled SSE connection, then stop coordinator — must also exit in < 1s.
            assertTrue("Expected second stalled SSE connection after resync", secondStallLatch.await(5, TimeUnit.SECONDS))
            Thread.sleep(60L)
            val secondJob = coordinator.currentSseJob()
            assertNotNull("Expected replacement SSE job", secondJob)

            val shutdownStopMs = measureTimeMillis {
                coordinator.stop()
                runBlocking {
                    withTimeout(1_000L) {
                        secondJob!!.join()
                    }
                }
            }
            assertTrue(
                "Stalled SSE job must terminate within < 1s on stop() (took ${shutdownStopMs}ms)",
                shutdownStopMs < 1_000L,
            )
        } finally {
            releaseServerLatch.countDown()
            coordinator.stop()
            server.close()
        }
    }

    @Test
    fun pendingRefreshFromOldBackendDoesNotRefetchAnInstalledSnapshot() {
        val release = CountDownLatch(1)
        val firstRead = CountDownLatch(1)
        val secondSent = CountDownLatch(1)
        val extraRead = CountDownLatch(1)
        val calls = AtomicInteger()
        val a = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/events" -> {
                    writeSseHeaders(out)
                    out.write("id: 1\ndata: {\"event\":\"portfolio.updated\"}\n\n".toByteArray())
                    out.flush()
                    firstRead.await(5, TimeUnit.SECONDS)
                    out.write("id: 2\ndata: {\"event\":\"portfolio.updated\"}\n\n".toByteArray())
                    // Reading the next id confirms the preceding frame has been handled.
                    out.write("id: 3\n: keepalive\n\n".toByteArray())
                    out.flush()
                    secondSent.countDown()
                    release.await(10, TimeUnit.SECONDS)
                }
                "/v1/positions" -> {
                    writeJsonResponse(out, 200, "OK", samplePositionsJson(100L))
                    firstRead.countDown()
                }
            }
        }
        val b = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/events" -> {
                    writeSseHeaders(out)
                    release.await(10, TimeUnit.SECONDS)
                }
                "/v1/positions" -> {
                    if (calls.incrementAndGet() > 1) extraRead.countDown()
                    writeJsonResponse(out, 200, "OK", samplePositionsJson(200L))
                }
            }
        }
        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(null, repo, cfg, sseRefreshCoalesceMs = 1_000L)
        try {
            val urlA = "http://127.0.0.1:${a.port}"
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend(urlA))
            coordinator.start()
            coordinator.startSseStream(null)
            assertTrue(secondSent.await(5, TimeUnit.SECONDS))
            runBlocking {
                withTimeout(3_000L) {
                    while (coordinator.currentLastEventId(urlA) != "3" ||
                        repo.shell.value.snapshotPin.blockNumber != 100L
                    ) kotlinx.coroutines.delay(5L)
                }
            }
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:${b.port}"))
            assertTrue("An old signal triggered a second request on B", !extraRead.await(1_500L, TimeUnit.MILLISECONDS))
            assertEquals(1, calls.get())
            assertEquals(200L, repo.shell.value.snapshotPin.blockNumber)
        } finally {
            release.countDown()
            coordinator.stop()
            a.close()
            b.close()
        }
    }

    @Test
    fun switchingBackendDoesNotLeakPreviousBackendLastEventIdOrEtag() {
        val releaseServers = CountDownLatch(1)
        val serverASseReady = CountDownLatch(1)
        val serverBSseConnected = CountDownLatch(1)
        val serverBPositionsHit = CountDownLatch(1)
        val serverBLastEventId = AtomicReference<String?>("UNSET")
        val serverBPosIfNoneMatch = AtomicReference<String?>("UNSET")

        val positionsA = samplePositionsJson(blockNumber = 54_220_000L)
        val positionsB = samplePositionsJson(blockNumber = 100L)

        val serverA = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> writeJsonResponse(out, 200, "OK", positionsA, etag = "\"pos-backend-a\"")
                "/v1/sagas" -> writeJsonResponse(out, 200, "OK", """{"sagas":[]}""", etag = "\"sagas-backend-a\"")
                "/v1/events" -> {
                    writeSseHeaders(out)
                    out.write("id: 1000\ndata: {\"type\":\"heartbeat\",\"observed_at_unix_ms\":$baseNowMs}\n\n".toByteArray(StandardCharsets.UTF_8))
                    out.flush()
                    serverASseReady.countDown()
                    releaseServers.await(15, TimeUnit.SECONDS)
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val serverB = LoopbackTestServer { req, out ->
            when (req.path) {
                "/v1/positions" -> {
                    serverBPosIfNoneMatch.set(req.headers["if-none-match"])
                    serverBPositionsHit.countDown()
                    writeJsonResponse(out, 200, "OK", positionsB, etag = "\"pos-backend-b\"")
                }
                "/v1/sagas" -> writeJsonResponse(out, 200, "OK", """{"sagas":[]}""", etag = "\"sagas-backend-b\"")
                "/v1/events" -> {
                    serverBLastEventId.set(req.headers["last-event-id"])
                    writeSseHeaders(out)
                    out.write("id: 10\ndata: {\"type\":\"heartbeat\",\"observed_at_unix_ms\":$baseNowMs}\n\n".toByteArray(StandardCharsets.UTF_8))
                    out.flush()
                    serverBSseConnected.countDown()
                    releaseServers.await(15, TimeUnit.SECONDS)
                }
                else -> writeJsonResponse(out, 404, "Not Found", """{"error":"not_found"}""")
            }
        }

        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(FixtureHpmCoreClient(cfg))
        val coordinator = HpmEffectCoordinator(
            appContext = null,
            repository = repo,
            testConfig = cfg,
            sseRefreshCoalesceMs = 100L,
            sseReconnectInitialBackoffMs = 50L,
        )

        val urlA = "http://127.0.0.1:${serverA.port}"
        val urlB = "http://127.0.0.1:${serverB.port}"

        try {
            coordinator.start()
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend(urlA))

            assertTrue("Expected Backend A SSE event to be delivered", serverASseReady.await(5, TimeUnit.SECONDS))
            val deadlineA = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < deadlineA && coordinator.currentLastEventId() != "1000") {
                Thread.sleep(20L)
            }
            assertEquals("1000", coordinator.currentLastEventId())
            val jobA = coordinator.currentSseJob()
            assertNotNull(jobA)

            // Switch to Backend B (ConnectLiveBackend emits ResyncSseStream(lastEventId = null))
            repo.dispatchImmediate(AppCommand.ConnectLiveBackend(urlB))

            runBlocking {
                withTimeout(1_000L) {
                    jobA!!.join()
                }
            }
            assertTrue("Expected Backend B SSE connection", serverBSseConnected.await(5, TimeUnit.SECONDS))
            assertTrue("Expected Backend B /v1/positions fetch", serverBPositionsHit.await(5, TimeUnit.SECONDS))

            assertNull(
                "Backend B must NOT receive Backend A's Last-Event-ID: 1000",
                serverBLastEventId.get(),
            )
            assertNull(
                "Backend B must NOT receive Backend A's cached ETag",
                serverBPosIfNoneMatch.get(),
            )

            // Verify Backend B independently tracks its own lower sequence cursor ("10") without overwriting A ("1000").
            val deadlineB = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < deadlineB && coordinator.currentLastEventId() != "10") {
                Thread.sleep(20L)
            }
            assertEquals("10", coordinator.currentLastEventId())
            assertEquals("10", coordinator.currentLastEventId(urlB))
            assertEquals("1000", coordinator.currentLastEventId(urlA))
        } finally {
            releaseServers.countDown()
            coordinator.stop()
            serverA.close()
            serverB.close()
        }
    }

    private fun samplePositionsJson(blockNumber: Long): String = """
        {
          "server_now_unix_ms": $baseNowMs,
          "block_pin": {
            "chain_id": 8453,
            "chain_label": "Base",
            "block_number": $blockNumber,
            "block_hash": "0x${"ab".repeat(32)}"
          },
          "positions": [
            {
              "id": "pos_aave_base",
              "label": "Aave v3 USDC",
              "protocol": "Aave v3",
              "chain": "Base",
              "firn_mark_raw": 10000000000,
              "ice_realizable_raw": 9960000000,
              "delta_24h_raw": 12000000,
              "exit_gap_bps": 40,
              "health_factor_bps": 21400,
              "needs_attention": false
            }
          ]
        }
    """.trimIndent()

    private data class IncomingRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
    )

    private class LoopbackTestServer(
        private val handler: (IncomingRequest, OutputStream) -> Unit,
    ) : AutoCloseable {
        private val serverSocket = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        private val executor: ExecutorService = Executors.newCachedThreadPool()
        private val running = AtomicBoolean(true)

        val port: Int get() = serverSocket.localPort

        init {
            executor.submit {
                while (running.get()) {
                    val client: Socket = try {
                        serverSocket.accept()
                    } catch (_: Exception) {
                        break
                    }
                    executor.submit {
                        client.use { sock ->
                            sock.soTimeout = 5_000
                            val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                            val requestLine = reader.readLine() ?: return@use
                            val parts = requestLine.split(' ')
                            if (parts.size < 2) return@use
                            val headers = HashMap<String, String>()
                            while (true) {
                                val hLine = reader.readLine() ?: break
                                if (hLine.isEmpty()) break
                                val colon = hLine.indexOf(':')
                                if (colon > 0) {
                                    headers[hLine.substring(0, colon).trim().lowercase()] =
                                        hLine.substring(colon + 1).trim()
                                }
                            }
                            handler(
                                IncomingRequest(
                                    method = parts[0],
                                    path = parts[1].substringBefore('?'),
                                    headers = headers,
                                ),
                                sock.getOutputStream(),
                            )
                        }
                    }
                }
            }
        }

        override fun close() {
            running.set(false)
            runCatching { serverSocket.close() }
            executor.shutdownNow()
        }
    }

    private fun writeJsonResponse(
        out: OutputStream,
        status: Int,
        reason: String,
        body: String,
        etag: String? = null,
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val headers = buildString {
            append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n")
            append("Content-Type: application/json\r\n")
            if (etag != null) append("ETag: ").append(etag).append("\r\n")
            append("Content-Length: ").append(bytes.size).append("\r\n")
            append("Connection: close\r\n\r\n")
        }
        out.write(headers.toByteArray(StandardCharsets.UTF_8))
        out.write(bytes)
        out.flush()
    }

    private fun writeNotModifiedResponse(out: OutputStream, etag: String) {
        val headers = buildString {
            append("HTTP/1.1 304 Not Modified\r\n")
            append("ETag: ").append(etag).append("\r\n")
            append("Connection: close\r\n\r\n")
        }
        out.write(headers.toByteArray(StandardCharsets.UTF_8))
        out.flush()
    }

    private fun writeSseHeaders(out: OutputStream) {
        val headers = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/event-stream\r\n" +
            "Cache-Control: no-cache\r\n" +
            "Connection: close\r\n\r\n"
        out.write(headers.toByteArray(StandardCharsets.UTF_8))
        out.flush()
    }
}
