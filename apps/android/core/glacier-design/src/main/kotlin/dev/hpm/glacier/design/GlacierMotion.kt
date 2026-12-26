package dev.hpm.glacier.design

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.compose.animation.core.AnimationSpec
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.hapticfeedback.HapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import dev.hpm.glacier.tokens.GlacierMotion as GeneratedGlacierMotion
import kotlinx.coroutines.delay
import kotlin.math.roundToInt

/**
 * Deterministic motion preferences resolved from OS `ANIMATOR_DURATION_SCALE`
 * and `TestHarnessConfig` (`HPM_TEST_DISABLE_MOTION` / `HPM_TEST_MOTION_PHASE`).
 */
@Immutable
data class GlacierMotionConfig(
    val reducedMotion: Boolean = false,
    val frozenPhase: Float? = null,
)

/**
 * Canonical physics spring & easing parameters matching SPEC-16 §6.1 verbatim,
 * upgraded with explicit Compose springs and the 3 Signature Interactions:
 *
 * - `motion.snappy`: `spring(0.95f, 685.4f)` (duration 0.24s, bounce 0.05)
 * - `motion.smooth`: `spring(1.0f, 304.6f)` (duration 0.36s, bounce 0.00)
 * - `motion.bouncy`: `spring(0.78f, 223.8f)` (duration 0.42s, bounce 0.22, rationed)
 * - **The Latch**: `340ms` clockwise Seal draw (`CubicBezierEasing(0.33f, 0f, 0.25f, 1f)`)
 *   + `120ms` latch stroke pulse synced to `VibrationEffect` at `t=340ms` -> counterclockwise
 *   TTL countdown (`20s` saffron, `0s` open/dim) -> incremental re-seal (`120 + 220 * gapFraction` ms).
 * - **Hold to Arm**: `720ms` continuous press illuminating 6 fingerprint chars (`120ms` each)
 *   with rising `VibrationEffect` amplitude ramp; early release springs back (`Snappy`).
 * - **Still Water**: freezes `FleetScreen` `LazyColumn` reorders & wash flashes during touch/scroll,
 *   settles `800ms` after release via `spring(1.0f, 304.6f)`, fades ambient motion after `20s` idle.
 * - `motion.reduced`: `120ms` opacity crossfade (`0.dp` translation) when `ANIMATOR_DURATION_SCALE == 0`.
 */
object GlacierMotionSpecs {
    const val SNAPPY_DURATION_S: Float = 0.24f
    const val SNAPPY_BOUNCE: Float = 0.05f
    const val SNAPPY_DAMPING_RATIO: Float = 0.95f
    const val SNAPPY_STIFFNESS: Float = 685.4f
    const val SNAPPY_DAMPING: Float = 49.7f

    const val SMOOTH_DURATION_S: Float = 0.36f
    const val SMOOTH_BOUNCE: Float = 0.00f
    const val SMOOTH_DAMPING_RATIO: Float = 1.00f
    const val SMOOTH_STIFFNESS: Float = 304.6f
    const val SMOOTH_DAMPING: Float = 34.9f

    const val BOUNCY_DURATION_S: Float = 0.42f
    const val BOUNCY_BOUNCE: Float = 0.22f
    const val BOUNCY_DAMPING_RATIO: Float = 0.78f
    const val BOUNCY_STIFFNESS: Float = 223.8f
    const val BOUNCY_DAMPING: Float = 23.3f

    // --- Signature Interaction 1: The Latch ---
    const val LATCH_SEAL_DRAW_MS: Int = GeneratedGlacierMotion.LATCH_SEAL_DRAW_MS
    const val LATCH_PULSE_MS: Int = 120
    const val LATCH_RESEAL_BASE_MS: Int = 120
    const val LATCH_RESEAL_GAP_MS: Int = 220
    const val LATCH_TTL_SAFFRON_WARNING_S: Long = 20L
    val LatchSealEasing: CubicBezierEasing = CubicBezierEasing(0.33f, 0f, 0.25f, 1f)

    /** Incremental re-seal duration (`120 + 220 * gapFraction` ms) closing only the elapsed open arc. */
    fun latchResealDurationMs(gapFraction: Float): Int {
        val clamped = gapFraction.coerceIn(0f, 1f)
        return LATCH_RESEAL_BASE_MS + (LATCH_RESEAL_GAP_MS * clamped).roundToInt()
    }

    // --- Signature Interaction 2: Hold to Arm ---
    const val HOLD_TO_ARM_TOTAL_MS: Long = GeneratedGlacierMotion.HOLD_TO_ARM_MS.toLong()
    const val HOLD_TO_ARM_CHAR_STEP_MS: Long = 120L
    const val HOLD_TO_ARM_CHAR_COUNT: Int = 6

    // --- Signature Interaction 3: Still Water ---
    const val STILL_WATER_SETTLE_DELAY_MS: Long = GeneratedGlacierMotion.STILL_WATER_SETTLE_MS.toLong()
    const val STILL_WATER_IDLE_FADE_MS: Long = GeneratedGlacierMotion.STILL_WATER_IDLE_FADE_MS.toLong()

    // --- Legacy token aliases preserved from generated constants ---
    const val SEAL_DRAW_MS: Int = LATCH_SEAL_DRAW_MS
    const val SEAL_SETTLE_DELAY_MS: Int = GeneratedGlacierMotion.SEAL_SETTLE_DELAY_MS
    const val SEAL_SETTLE_FADE_MS: Int = GeneratedGlacierMotion.SEAL_SETTLE_FADE_MS
    const val REDUCED_MOTION_FADE_MS: Int = GeneratedGlacierMotion.REDUCED_MOTION_FADE_MS

    // --- Stream budgets & anti-flash floors ---
    /** Hard-cut sub-second (`200ms`) block/sub-block ticks; roll numeric text ONLY for `>= 1,000ms` updates. */
    const val MIN_NUMERIC_ROLL_INTERVAL_MS: Long = GeneratedGlacierMotion.NUMERIC_ROLL_MIN_INTERVAL_MS.toLong()

    /** Delay tonal skeleton shimmer by `250ms` (`180ms` fade-in) so fast local REVM sims never flash. */
    const val MIN_SHIMMER_DELAY_MS: Long = GeneratedGlacierMotion.SHIMMER_DELAY_MS.toLong()
    const val SHIMMER_FADE_IN_MS: Int = 180

    /** Haptic tick throttle floor (`>= 45ms`, `>= 6dp`, muted above `800dp/s` scroll fling). */
    const val HAPTIC_TICK_MIN_INTERVAL_MS: Long = GeneratedGlacierMotion.HAPTIC_TICK_MIN_INTERVAL_MS.toLong()
    const val HAPTIC_TICK_MIN_DISTANCE_DP: Float = 6f
    const val HAPTIC_TICK_MAX_VELOCITY_DP_PER_S: Float = 800f

    /** Fleet row wash concurrency budget (`<= 3` concurrent, `<= 2` new/s, materiality `>= 0.25%` = 25 bps). */
    const val MAX_CONCURRENT_FLEET_WASHES: Int = 3
    const val MAX_NEW_FLEET_WASHES_PER_S: Int = 2
    const val FLEET_WASH_MATERIALITY_BPS: Int = 25

    fun shouldAnimateNumericRoll(intervalMs: Long, config: GlacierMotionConfig): Boolean =
        !config.reducedMotion && intervalMs >= MIN_NUMERIC_ROLL_INTERVAL_MS

    fun shouldTriggerFleetWash(deltaBps: Int, riskBandChanged: Boolean, activeWashes: Int): Boolean =
        activeWashes < MAX_CONCURRENT_FLEET_WASHES &&
            (riskBandChanged || kotlin.math.abs(deltaBps) >= FLEET_WASH_MATERIALITY_BPS)

    val sealEnterEasing: CubicBezierEasing = LatchSealEasing
    val sealExitEasing: CubicBezierEasing = GeneratedGlacierMotion.SealExitEasing

    /** Explicit Compose Snappy spring (`spring(0.95f, 685.4f)`). */
    fun <T> snappySpring(visibilityThreshold: T? = null): SpringSpec<T> =
        spring(dampingRatio = 0.95f, stiffness = 685.4f, visibilityThreshold = visibilityThreshold)

    /** Explicit Compose Smooth spring (`spring(1.0f, 304.6f)`). */
    fun <T> smoothSpring(visibilityThreshold: T? = null): SpringSpec<T> =
        spring(dampingRatio = 1.0f, stiffness = 304.6f, visibilityThreshold = visibilityThreshold)

    /**
     * Explicit Compose Bouncy spring (`spring(0.78f, 223.8f)`).
     * Strictly rationed to Live Chip morphs and freshly settled Saga badge arrival —
     * NEVER apply to monetary tables or Hazard Slabs (SPEC-16 §6.1).
     */
    fun <T> bouncySpring(visibilityThreshold: T? = null): SpringSpec<T> =
        spring(dampingRatio = 0.78f, stiffness = 223.8f, visibilityThreshold = visibilityThreshold)

    fun <T> reducedFade(): TweenSpec<T> = tween(durationMillis = REDUCED_MOTION_FADE_MS)

    fun <T> snappyOrReduced(config: GlacierMotionConfig): AnimationSpec<T> =
        if (config.reducedMotion) reducedFade() else snappySpring()

    fun <T> smoothOrReduced(config: GlacierMotionConfig): AnimationSpec<T> =
        if (config.reducedMotion) reducedFade() else smoothSpring()

    fun <T> bouncyOrReduced(config: GlacierMotionConfig): AnimationSpec<T> =
        if (config.reducedMotion) reducedFade() else bouncySpring()

    fun sealDrawSpec(config: GlacierMotionConfig, gapFraction: Float = 1f): TweenSpec<Float> =
        if (config.reducedMotion) {
            tween(durationMillis = 0)
        } else {
            val ms = if (gapFraction >= 0.999f) LATCH_SEAL_DRAW_MS else latchResealDurationMs(gapFraction)
            tween(durationMillis = ms, easing = LatchSealEasing)
        }

    fun latchPulseSpec(config: GlacierMotionConfig): TweenSpec<Float> =
        if (config.reducedMotion) {
            tween(durationMillis = 0)
        } else {
            tween(durationMillis = LATCH_PULSE_MS, easing = LatchSealEasing)
        }

    /** Reads Android global `ANIMATOR_DURATION_SCALE` and returns true when equal to `0f`. */
    fun isSystemAnimatorDisabled(context: Context): Boolean {
        return try {
            val scale = Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1.0f,
            )
            scale == 0.0f
        } catch (_: SecurityException) {
            false
        }
    }
}

/** Pure, immutable output of Still Water row ordering derivation. */
@Immutable
data class StillWaterDisplayResult<T>(
    val rows: List<T>,
    val pendingMoveCount: Int,
)

/**
 * **Still Water** list stability controller (`SPEC-16 §6.2`).
 *
 * Freezes `FleetScreen` `LazyColumn` row reorders and wash flashes while the operator is
 * touching or scrolling so values stay under their finger and hard-cut cleanly in place.
 * Tracks `"N moves pending"` while frozen, settles `800ms` after pointer/scroll release in a
 * single `spring(1.0f, 304.6f)` pass, and fades ambient motion after `20s` of idle time.
 */
@Stable
class StillWaterListState(
    private val reducedMotion: Boolean = false,
) {
    /** Whether row ordering and live wash flashes are currently frozen. */
    var isFrozen: Boolean by mutableStateOf(false)
        private set

    /** True while a touch gesture or scroll drag is actively held. */
    var isInteracting: Boolean by mutableStateOf(false)
        private set

    /** Number of live row order changes queued while frozen. */
    var pendingMoveCount: Int by mutableIntStateOf(0)
        private set

    /** True after `20s` with no user interaction so ambient live indicators fade down. */
    var isAmbientIdle: Boolean by mutableStateOf(false)
        private set

    /** Last committed stable order of row IDs shown while frozen. */
    var frozenOrderIds: List<String> by mutableStateOf(emptyList())
        private set

    /** Monotonic epoch used to drive `800ms` post-release settle & `20s` idle fade coroutines. */
    internal var releaseEpoch: Long by mutableLongStateOf(0L)
        private set

    internal var interactionEpoch: Long by mutableLongStateOf(0L)
        private set

    /** Freeze list order on touch-down or scroll start. */
    fun beginInteraction(currentVisibleIds: List<String>) {
        if (!isFrozen && currentVisibleIds.isNotEmpty()) {
            frozenOrderIds = currentVisibleIds
        }
        isInteracting = true
        isFrozen = true
        isAmbientIdle = false
        interactionEpoch += 1L
    }

    /** Mark interaction ended; caller's `LaunchedEffect` settles after `800ms`. */
    fun endInteraction() {
        if (!isInteracting) return
        isInteracting = false
        releaseEpoch += 1L
    }

    /** Immediately unfreeze and apply the latest live ordering (e.g., tapping `"N moves pending"`). */
    fun settleNow(latestIds: List<String>) {
        frozenOrderIds = latestIds
        pendingMoveCount = 0
        isFrozen = false
        isInteracting = false
        interactionEpoch += 1L
    }

    /**
     * Pure, side-effect-free derivation of displayed rows and pending move count.
     * Safe to invoke inside `remember(...)` during composition without mutating Compose state;
     * commit [StillWaterDisplayResult.pendingMoveCount] via [syncPendingMoveCount] inside
     * `SideEffect` or `LaunchedEffect`.
     */
    fun <T> computeDisplayedRows(
        liveRows: List<T>,
        keySelector: (T) -> String,
    ): StillWaterDisplayResult<T> = deriveDisplayedRows(
        liveRows = liveRows,
        isFrozen = isFrozen,
        frozenOrderIds = frozenOrderIds,
        keySelector = keySelector,
    )

    /** Commits a derived pending-move count outside composition (`SideEffect` / `LaunchedEffect`). */
    fun syncPendingMoveCount(count: Int) {
        val normalized = count.coerceAtLeast(0)
        if (pendingMoveCount != normalized) {
            pendingMoveCount = normalized
        }
    }

    /**
     * Convenience wrapper preserving legacy non-Compose callers/tests: derives displayed rows and
     * synchronously updates [pendingMoveCount]. Inside `@Composable` functions, prefer
     * [computeDisplayedRows] + `SideEffect { syncPendingMoveCount(...) }`.
     */
    fun <T> resolveDisplayedRows(
        liveRows: List<T>,
        keySelector: (T) -> String,
    ): List<T> {
        val result = computeDisplayedRows(liveRows, keySelector)
        syncPendingMoveCount(result.pendingMoveCount)
        return result.rows
    }

    /** Whether a row wash flash may run right now (suppressed during freeze, idle, or reduced motion). */
    fun allowWashFlash(): Boolean = !reducedMotion && !isFrozen && !isAmbientIdle

    internal fun markAmbientIdle() {
        isAmbientIdle = true
    }

    companion object {
        /** Pure helper deriving frozen/live row ordering and pending move count with zero state writes. */
        fun <T> deriveDisplayedRows(
            liveRows: List<T>,
            isFrozen: Boolean,
            frozenOrderIds: List<String>,
            keySelector: (T) -> String,
        ): StillWaterDisplayResult<T> {
            if (!isFrozen || frozenOrderIds.isEmpty()) {
                return StillWaterDisplayResult(rows = liveRows, pendingMoveCount = 0)
            }
            val liveIds = ArrayList<String>(liveRows.size)
            val byId = HashMap<String, T>((liveRows.size * 4) / 3 + 1)
            for (row in liveRows) {
                val id = keySelector(row)
                liveIds.add(id)
                byId[id] = row
            }
            val preserved = ArrayList<T>(liveRows.size)
            val preservedIds = ArrayList<String>(liveRows.size)
            val seen = HashSet<String>((liveRows.size * 4) / 3 + 1)
            for (id in frozenOrderIds) {
                val fresh = byId[id]
                if (fresh != null && seen.add(id)) {
                    preserved.add(fresh)
                    preservedIds.add(id)
                }
            }
            for (i in liveRows.indices) {
                val id = liveIds[i]
                if (seen.add(id)) {
                    preserved.add(liveRows[i])
                    preservedIds.add(id)
                }
            }
            return StillWaterDisplayResult(
                rows = preserved,
                pendingMoveCount = countOrderMoves(preservedIds, liveIds),
            )
        }

        /** Computes how many rows differ in rank between [displayedIds] and [liveIds]. */
        fun countOrderMoves(displayedIds: List<String>, liveIds: List<String>): Int {
            if (displayedIds.size != liveIds.size) {
                return kotlin.math.abs(displayedIds.size - liveIds.size).coerceAtLeast(1)
            }
            var moved = 0
            for (i in displayedIds.indices) {
                if (displayedIds[i] != liveIds[i]) {
                    moved += 1
                }
            }
            // Pairwise swap counts as 1 logical move when exactly 2 indices shifted.
            return if (moved == 2) 1 else (moved + 1) / 2
        }
    }
}

/**
 * Remembers a [StillWaterListState] wired to automatic `800ms` post-release settlement and
 * `20s` idle ambient-motion fade (skipped deterministically when `frozenPhase != null`).
 */
@Composable
fun rememberStillWaterListState(
    latestRowIds: List<String>,
    config: GlacierMotionConfig = LocalGlacierMotionConfig.current,
): StillWaterListState {
    val state = remember(config.reducedMotion) { StillWaterListState(reducedMotion = config.reducedMotion) }
    val latestRowIdsState = rememberUpdatedState(latestRowIds)

    // Settle 800ms after interaction release
    LaunchedEffect(state.releaseEpoch, state.isInteracting, state.isFrozen) {
        if (!state.isInteracting && state.isFrozen) {
            delay(GlacierMotionSpecs.STILL_WATER_SETTLE_DELAY_MS)
            if (!state.isInteracting) {
                state.settleNow(latestRowIdsState.value)
            }
        }
    }

    // Fade ambient motion after 20s idle (never flips when test harness freezes motion phase)
    LaunchedEffect(state.interactionEpoch, config.frozenPhase) {
        if (config.frozenPhase == null && !config.reducedMotion) {
            delay(GlacierMotionSpecs.STILL_WATER_IDLE_FADE_MS)
            if (!state.isInteracting) {
                state.markAmbientIdle()
            }
        }
    }

    return state
}

/** Semantic haptic vocabulary matching SPEC-16 §6.3 verbatim. */
enum class GlacierHaptic {
    /** Crosshair checkpoint snap, segmented filter toggle (throttled `>= 45ms`). */
    TICK,
    /** Verification confirmed, unsigned payload copied, pin locked. */
    CONFIRM,
    /** Local REVM issues verified SimulationCertificate (synced with `340ms` "The Latch"). */
    APPROVAL_SEALED,
    /** Caution verdict surfaced, TTL crosses T-20s, Sentinel elevated alert. */
    SENTINEL_WARNING,
    /** Critical Hazard Slab (`blocks_approval == true`) or active exploit threat. */
    URGENT_THREAT,
    /** Cross-chain Saga Wave 1 or final on-chain inclusion confirmed (`final-sealed`). */
    SETTLEMENT_COMPLETE,
}

/**
 * Semantic haptic dispatcher combining Compose [HapticFeedbackType] with Android
 * `VibrationEffect.Composition` primitives (API 30+/31+), safe fallback on API 28–29,
 * mandatory `>= 45ms` tick throttling, `340ms` Latch pulse sync, and 6-step Hold-to-Arm ramp.
 */
class GlacierHapticEngine(
    private val context: Context,
    private val composeHaptic: HapticFeedback,
    private val reducedMotion: Boolean,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private var lastTickAtMs: Long = Long.MIN_VALUE / 2

    fun trigger(haptic: GlacierHaptic) {
        if (reducedMotion) return
        if (haptic == GlacierHaptic.TICK && !shouldEmitTick(distanceDp = GlacierMotionSpecs.HAPTIC_TICK_MIN_DISTANCE_DP, velocityDpPerSec = 0f)) {
            return
        }
        val vibrator = resolveVibrator(context)
        if (vibrator != null && vibrator.hasVibrator() && triggerComposition(vibrator, haptic)) {
            return
        }
        when (haptic) {
            GlacierHaptic.TICK -> composeHaptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            GlacierHaptic.CONFIRM,
            GlacierHaptic.APPROVAL_SEALED,
            GlacierHaptic.SETTLEMENT_COMPLETE,
            GlacierHaptic.SENTINEL_WARNING,
            GlacierHaptic.URGENT_THREAT,
            -> composeHaptic.performHapticFeedback(HapticFeedbackType.LongPress)
        }
    }

    /** Velocity- and interval-throttled tick (`>= 45ms`, `>= 6dp`, muted above `800dp/s`). */
    fun triggerThrottledTick(
        distanceDp: Float = GlacierMotionSpecs.HAPTIC_TICK_MIN_DISTANCE_DP,
        velocityDpPerSec: Float = 0f,
    ): Boolean {
        if (reducedMotion) return false
        if (!shouldEmitTick(distanceDp, velocityDpPerSec)) return false
        val vibrator = resolveVibrator(context)
        if (vibrator != null && vibrator.hasVibrator() && triggerComposition(vibrator, GlacierHaptic.TICK)) {
            return true
        }
        composeHaptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
        return true
    }

    /** Crisp latch impulse fired at `t = 340ms` when The Latch clockwise ring closes into countdown. */
    fun triggerLatchPulse() {
        if (reducedMotion) return
        val vibrator = resolveVibrator(context)
        if (vibrator != null && vibrator.hasVibrator()) {
            val ok = runCatching {
                val effect = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    VibrationEffect.startComposition()
                        .addPrimitive(VibrationEffect.Composition.PRIMITIVE_CLICK, 0.88f, 0)
                        .compose()
                } else {
                    VibrationEffect.createOneShot(22L, 210)
                }
                vibrator.vibrate(effect)
                true
            }.getOrDefault(false)
            if (ok) return
        }
        composeHaptic.performHapticFeedback(HapticFeedbackType.LongPress)
    }

    /**
     * Rising amplitude ramp for **Hold to Arm** (`720ms` total, 6 fingerprint chars at `120ms` each).
     * Maps `stepIndex` `0..5` across intensity `0.15f -> 0.50f` (API 31+) or amplitude `38 -> 128` (API 28–30),
     * firing a crisp completion click when `stepIndex == 5`.
     */
    fun triggerHoldArmStep(stepIndex: Int) {
        if (reducedMotion) return
        val clamped = stepIndex.coerceIn(0, GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1)
        val fraction = clamped.toFloat() / (GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1).toFloat()
        val intensity = 0.15f + fraction * 0.35f // 0.15 -> 0.50
        val vibrator = resolveVibrator(context)
        if (vibrator != null && vibrator.hasVibrator()) {
            val ok = runCatching {
                val effect = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val primitive = if (clamped == GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1) {
                        VibrationEffect.Composition.PRIMITIVE_CLICK
                    } else {
                        VibrationEffect.Composition.PRIMITIVE_TICK
                    }
                    val scale = if (clamped == GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1) 0.85f else intensity
                    VibrationEffect.startComposition()
                        .addPrimitive(primitive, scale, 0)
                        .compose()
                } else {
                    val amp = if (clamped == GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1) {
                        216
                    } else {
                        (38 + (fraction * 90f).roundToInt()).coerceIn(1, 255)
                    }
                    VibrationEffect.createOneShot(if (clamped == 5) 24L else 14L, amp)
                }
                vibrator.vibrate(effect)
                true
            }.getOrDefault(false)
            if (ok) return
        }
        composeHaptic.performHapticFeedback(
            if (clamped == GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1) {
                HapticFeedbackType.LongPress
            } else {
                HapticFeedbackType.TextHandleMove
            },
        )
    }

    private fun shouldEmitTick(distanceDp: Float, velocityDpPerSec: Float): Boolean {
        if (distanceDp < GlacierMotionSpecs.HAPTIC_TICK_MIN_DISTANCE_DP) return false
        if (kotlin.math.abs(velocityDpPerSec) > GlacierMotionSpecs.HAPTIC_TICK_MAX_VELOCITY_DP_PER_S) return false
        val now = clockMs()
        if ((now - lastTickAtMs) < GlacierMotionSpecs.HAPTIC_TICK_MIN_INTERVAL_MS) return false
        lastTickAtMs = now
        return true
    }

    private fun triggerComposition(vibrator: Vibrator, haptic: GlacierHaptic): Boolean {
        return try {
            val effect = buildVibrationEffect(haptic)
            if (effect != null) {
                vibrator.vibrate(effect)
                true
            } else {
                false
            }
        } catch (_: SecurityException) {
            false
        }
    }

    private fun buildVibrationEffect(haptic: GlacierHaptic): VibrationEffect? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (haptic) {
                GlacierHaptic.TICK -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_TICK, 0.4f)
                    .compose()
                GlacierHaptic.CONFIRM -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_CLICK, 0.7f)
                    .compose()
                GlacierHaptic.APPROVAL_SEALED -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_LOW_TICK, 0.55f, 0)
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_CLICK, 0.9f, GlacierMotionSpecs.LATCH_SEAL_DRAW_MS)
                    .compose()
                GlacierHaptic.SENTINEL_WARNING -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_THUD, 0.65f, 0)
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_TICK, 0.6f, 140)
                    .compose()
                GlacierHaptic.URGENT_THREAT -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_THUD, 1.0f, 0)
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_CLICK, 1.0f, 110)
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_THUD, 1.0f, 110)
                    .compose()
                GlacierHaptic.SETTLEMENT_COMPLETE -> VibrationEffect.startComposition()
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_QUICK_RISE, 0.7f, 0)
                    .addPrimitive(VibrationEffect.Composition.PRIMITIVE_CLICK, 0.85f, 200)
                    .compose()
            }
        }
        return when (haptic) {
            GlacierHaptic.TICK -> VibrationEffect.createOneShot(12L, 64)
            GlacierHaptic.CONFIRM -> VibrationEffect.createOneShot(20L, 140)
            GlacierHaptic.APPROVAL_SEALED -> VibrationEffect.createWaveform(
                longArrayOf(0L, 18L, (GlacierMotionSpecs.LATCH_SEAL_DRAW_MS - 18).toLong(), 28L),
                intArrayOf(0, 120, 0, 220),
                -1,
            )
            GlacierHaptic.SENTINEL_WARNING -> VibrationEffect.createWaveform(
                longArrayOf(0L, 24L, 116L, 20L),
                intArrayOf(0, 160, 0, 140),
                -1,
            )
            GlacierHaptic.URGENT_THREAT -> VibrationEffect.createWaveform(
                longArrayOf(0L, 35L, 75L, 35L, 75L, 45L),
                intArrayOf(0, 255, 0, 255, 0, 255),
                -1,
            )
            GlacierHaptic.SETTLEMENT_COMPLETE -> VibrationEffect.createWaveform(
                longArrayOf(0L, 25L, 155L, 24L),
                intArrayOf(0, 130, 0, 210),
                -1,
            )
        }
    }

    private fun resolveVibrator(context: Context): Vibrator? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.getSystemService(VibratorManager::class.java)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
    }
}

@Composable
fun rememberGlacierHaptics(config: GlacierMotionConfig = LocalGlacierMotionConfig.current): GlacierHapticEngine {
    val context = LocalContext.current
    val composeHaptic = LocalHapticFeedback.current
    return remember(context, composeHaptic, config.reducedMotion) {
        GlacierHapticEngine(context, composeHaptic, config.reducedMotion)
    }
}
