package dev.hpm.glacier.design

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.tokens.GlacierDarkColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Canonical 16 operational status glyph states matching `SPEC-16 §5.1` (`hpm.status.*`).
 *
 * Strictly zero Unicode pictographs or emojis in GUI trees.
 */
enum class GlacierStatusGlyph(
    val symbolId: String,
    val defaultDescription: String,
) {
    NOT_STARTED("hpm.status.not-started", "Not started"),
    SIMULATED("hpm.status.simulated", "Simulated"),
    QUEUED("hpm.status.queued", "Queued"),
    LIVE("hpm.status.live", "Live"),
    AWAITING_APPROVAL("hpm.status.awaiting-approval", "Awaiting approval"),
    SUCCEEDED("hpm.status.succeeded", "Succeeded"),
    FINAL_SEALED("hpm.status.final-sealed", "Final sealed"),
    CAUTION("hpm.status.caution", "Caution"),
    FAILED("hpm.status.failed", "Failed"),
    CRITICAL("hpm.status.critical", "Critical hazard"),
    INCOMPLETE("hpm.status.incomplete", "Incomplete"),
    SKIPPED("hpm.status.skipped", "Skipped"),
    BRIDGE_PENDING("hpm.status.bridge-pending", "Bridge pending"),
    BRIDGE_ATTESTED("hpm.status.bridge-attested", "Bridge attested"),
    BRIDGE_FINALIZED("hpm.status.bridge-finalized", "Bridge finalized"),
    ATOMIC_BUNDLE("hpm.status.atomic-bundle", "Atomic bundle");

    companion object {
        fun fromSymbolId(id: String): GlacierStatusGlyph =
            entries.firstOrNull { it.symbolId == id } ?: NOT_STARTED
    }
}

/**
 * Custom `ImageVector` icon definitions on a crisp `20x20` grid (`1.5pt` stroke) for all 16
 * `hpm.status.*` icons, `hpm.brand.alpine-peak`, and core Glacier navigation chrome.
 */
object GlacierIcons {
    const val BRAND_ALPINE_PEAK_ID: String = "hpm.brand.alpine-peak"

    val allStatusSymbolIds: List<String> = GlacierStatusGlyph.entries.map { it.symbolId }

    fun statusVector(glyph: GlacierStatusGlyph): ImageVector = when (glyph) {
        GlacierStatusGlyph.NOT_STARTED -> StatusNotStarted
        GlacierStatusGlyph.SIMULATED -> StatusSimulated
        GlacierStatusGlyph.QUEUED -> StatusQueued
        GlacierStatusGlyph.LIVE -> StatusLive
        GlacierStatusGlyph.AWAITING_APPROVAL -> StatusAwaitingApproval
        GlacierStatusGlyph.SUCCEEDED -> StatusSucceeded
        GlacierStatusGlyph.FINAL_SEALED -> StatusFinalSealed
        GlacierStatusGlyph.CAUTION -> StatusCaution
        GlacierStatusGlyph.FAILED -> StatusFailed
        GlacierStatusGlyph.CRITICAL -> StatusCritical
        GlacierStatusGlyph.INCOMPLETE -> StatusIncomplete
        GlacierStatusGlyph.SKIPPED -> StatusSkipped
        GlacierStatusGlyph.BRIDGE_PENDING -> StatusBridgePending
        GlacierStatusGlyph.BRIDGE_ATTESTED -> StatusBridgeAttested
        GlacierStatusGlyph.BRIDGE_FINALIZED -> StatusBridgeFinalized
        GlacierStatusGlyph.ATOMIC_BUNDLE -> StatusAtomicBundle
    }

    /** `hpm.brand.alpine-peak` — faceted glacier peak over 3 compressed firn strata bars. */
    val BrandAlpinePeak: ImageVector by lazy {
        vector20(BRAND_ALPINE_PEAK_ID) {
            path(fill = SolidColor(Color.Black)) {
                moveTo(10f, 2.5f)
                lineTo(3f, 12.2f)
                lineTo(17f, 12.2f)
                close()
            }
            path(fill = SolidColor(Color.Black), fillAlpha = 0.85f) {
                moveTo(3f, 13.8f); lineTo(17f, 13.8f); lineTo(17f, 15.0f); lineTo(3f, 15.0f); close()
            }
            path(fill = SolidColor(Color.Black), fillAlpha = 0.65f) {
                moveTo(4.5f, 15.9f); lineTo(15.5f, 15.9f); lineTo(15.5f, 17.0f); lineTo(4.5f, 17.0f); close()
            }
            path(fill = SolidColor(Color.Black), fillAlpha = 0.45f) {
                moveTo(6.2f, 17.9f); lineTo(13.8f, 17.9f); lineTo(13.8f, 18.9f); lineTo(6.2f, 18.9f); close()
            }
        }
    }

    /** 1. `hpm.status.not-started`: Hollow circle (r = 6.5). */
    val StatusNotStarted: ImageVector by lazy {
        vector20("hpm.status.not-started") {
            strokeCircle(cx = 10f, cy = 10f, r = 6.5f, strokeWidth = 1.5f)
        }
    }

    /** 2. `hpm.status.simulated`: Hollow circle (r = 6.8) + crisp inner diamond. */
    val StatusSimulated: ImageVector by lazy {
        vector20("hpm.status.simulated") {
            strokeCircle(cx = 10f, cy = 10f, r = 6.8f, strokeWidth = 1.5f)
            path(fill = SolidColor(Color.Black)) {
                moveTo(10f, 6.8f); lineTo(13.2f, 10f); lineTo(10f, 13.2f); lineTo(6.8f, 10f); close()
            }
        }
    }

    /** 3. `hpm.status.queued`: Dashed circle (8 crisp segments, r = 6.8). */
    val StatusQueued: ImageVector by lazy {
        vector20("hpm.status.queued") {
            val r = 6.8f
            for (i in 0 until 8) {
                val a0 = (i * 45.0) * PI / 180.0
                val a1 = (i * 45.0 + 24.0) * PI / 180.0
                val x0 = (10.0 + r * cos(a0)).toFloat()
                val y0 = (10.0 + r * sin(a0)).toFloat()
                val x1 = (10.0 + r * cos(a1)).toFloat()
                val y1 = (10.0 + r * sin(a1)).toFloat()
                path(
                    stroke = SolidColor(Color.Black),
                    strokeLineWidth = 1.5f,
                    strokeLineCap = StrokeCap.Round,
                ) {
                    moveTo(x0, y0)
                    lineTo(x1, y1)
                }
            }
        }
    }

    /** 4. `hpm.status.live`: Outer ring (r = 7) + solid core (r = 3.4). */
    val StatusLive: ImageVector by lazy {
        vector20("hpm.status.live") {
            strokeCircle(cx = 10f, cy = 10f, r = 7f, strokeWidth = 1.5f)
            fillCircle(cx = 10f, cy = 10f, r = 3.4f)
        }
    }

    /** 5. `hpm.status.awaiting-approval`: Circle (r = 7) + two vertical pause bars. */
    val StatusAwaitingApproval: ImageVector by lazy {
        vector20("hpm.status.awaiting-approval") {
            strokeCircle(cx = 10f, cy = 10f, r = 7f, strokeWidth = 1.5f)
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.6f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(8.1f, 7.2f); lineTo(8.1f, 12.8f)
                moveTo(11.9f, 7.2f); lineTo(11.9f, 12.8f)
            }
        }
    }

    /** 6. `hpm.status.succeeded`: Circle (r = 7) + crisp checkmark. */
    val StatusSucceeded: ImageVector by lazy {
        vector20("hpm.status.succeeded") {
            strokeCircle(cx = 10f, cy = 10f, r = 7f, strokeWidth = 1.5f)
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.6f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(6.8f, 10.2f); lineTo(9.1f, 12.5f); lineTo(13.4f, 7.7f)
            }
        }
    }

    /** 7. `hpm.status.final-sealed`: Outer seal ring (r = 8) + inner core ring (r = 4.8) + check. */
    val StatusFinalSealed: ImageVector by lazy {
        vector20("hpm.status.final-sealed") {
            strokeCircle(cx = 10f, cy = 10f, r = 8f, strokeWidth = 1.4f)
            strokeCircle(cx = 10f, cy = 10f, r = 4.8f, strokeWidth = 1.4f)
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(7.8f, 10.1f); lineTo(9.4f, 11.7f); lineTo(12.3f, 8.4f)
            }
        }
    }

    /** 8. `hpm.status.caution`: Equilateral triangle + `!`. */
    val StatusCaution: ImageVector by lazy {
        vector20("hpm.status.caution") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(10f, 3.0f); lineTo(17.2f, 16.2f); lineTo(2.8f, 16.2f); close()
            }
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.6f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(10f, 7.8f); lineTo(10f, 11.6f)
            }
            fillCircle(cx = 10f, cy = 13.9f, r = 0.9f)
        }
    }

    /** 9. `hpm.status.failed`: Rounded square + diagonal x. */
    val StatusFailed: ImageVector by lazy {
        vector20("hpm.status.failed") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(5.5f, 3.2f); lineTo(14.5f, 3.2f)
                quadTo(16.8f, 3.2f, 16.8f, 5.5f)
                lineTo(16.8f, 14.5f)
                quadTo(16.8f, 16.8f, 14.5f, 16.8f)
                lineTo(5.5f, 16.8f)
                quadTo(3.2f, 16.8f, 3.2f, 14.5f)
                lineTo(3.2f, 5.5f)
                quadTo(3.2f, 3.2f, 5.5f, 3.2f)
                close()
            }
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.6f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(7.3f, 7.3f); lineTo(12.7f, 12.7f)
                moveTo(12.7f, 7.3f); lineTo(7.3f, 12.7f)
            }
        }
    }

    /** 10. `hpm.status.critical`: True regular 8-vertex octagon + `!` (Garnet ONLY). */
    val StatusCritical: ImageVector by lazy {
        vector20("hpm.status.critical") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.6f,
                strokeLineJoin = StrokeJoin.Miter,
            ) {
                moveTo(6.9f, 2.5f); lineTo(13.1f, 2.5f)
                lineTo(17.5f, 6.9f); lineTo(17.5f, 13.1f)
                lineTo(13.1f, 17.5f); lineTo(6.9f, 17.5f)
                lineTo(2.5f, 13.1f); lineTo(2.5f, 6.9f)
                close()
            }
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(10f, 6.2f); lineTo(10f, 10.9f)
            }
            fillCircle(cx = 10f, cy = 13.7f, r = 1.0f)
        }
    }

    /** 11. `hpm.status.incomplete`: Half-filled circle (left semicircle solid). */
    val StatusIncomplete: ImageVector by lazy {
        vector20("hpm.status.incomplete") {
            strokeCircle(cx = 10f, cy = 10f, r = 6.8f, strokeWidth = 1.5f)
            path(fill = SolidColor(Color.Black)) {
                moveTo(10f, 3.2f)
                arcTo(6.8f, 6.8f, 0f, isMoreThanHalf = false, isPositiveArc = false, 10f, 16.8f)
                close()
            }
        }
    }

    /** 12. `hpm.status.skipped`: Circle + 45-degree slash. */
    val StatusSkipped: ImageVector by lazy {
        vector20("hpm.status.skipped") {
            strokeCircle(cx = 10f, cy = 10f, r = 6.8f, strokeWidth = 1.5f)
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(5.4f, 14.6f); lineTo(14.6f, 5.4f)
            }
        }
    }

    /** 13. `hpm.status.bridge-pending`: Hollow 45-degree diamond. */
    val StatusBridgePending: ImageVector by lazy {
        vector20("hpm.status.bridge-pending") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineJoin = StrokeJoin.Miter,
            ) {
                moveTo(10f, 2.6f); lineTo(17.4f, 10f); lineTo(10f, 17.4f); lineTo(2.6f, 10f); close()
            }
        }
    }

    /** 14. `hpm.status.bridge-attested`: Hollow outer 45-degree diamond + solid inner diamond (disambiguated from `incomplete`). */
    val StatusBridgeAttested: ImageVector by lazy {
        vector20("hpm.status.bridge-attested") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.5f,
                strokeLineJoin = StrokeJoin.Miter,
            ) {
                moveTo(10f, 2.6f); lineTo(17.4f, 10f); lineTo(10f, 17.4f); lineTo(2.6f, 10f); close()
            }
            path(fill = SolidColor(Color.Black)) {
                moveTo(10f, 6.2f); lineTo(13.8f, 10f); lineTo(10f, 13.8f); lineTo(6.2f, 10f); close()
            }
        }
    }

    /** 15. `hpm.status.bridge-finalized`: Solid 45-degree diamond. */
    val StatusBridgeFinalized: ImageVector by lazy {
        vector20("hpm.status.bridge-finalized") {
            path(fill = SolidColor(Color.Black)) {
                moveTo(10f, 2.6f); lineTo(17.4f, 10f); lineTo(10f, 17.4f); lineTo(2.6f, 10f); close()
            }
        }
    }

    /** 16. `hpm.status.atomic-bundle`: Double lock brackets (1.4pt stroke). */
    val StatusAtomicBundle: ImageVector by lazy {
        vector20("hpm.status.atomic-bundle") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.4f,
                strokeLineCap = StrokeCap.Square,
            ) {
                // Left double bracket
                moveTo(7.4f, 3.8f); lineTo(3.2f, 3.8f); lineTo(3.2f, 16.2f); lineTo(7.4f, 16.2f)
                moveTo(5.6f, 3.8f); lineTo(5.6f, 16.2f)
                // Right double bracket
                moveTo(12.6f, 3.8f); lineTo(16.8f, 3.8f); lineTo(16.8f, 16.2f); lineTo(12.6f, 16.2f)
                moveTo(14.4f, 3.8f); lineTo(14.4f, 16.2f)
            }
        }
    }

    // --- Navigation & chrome utility vectors (single outlined variant discipline) ---

    val NavReview: ImageVector by lazy {
        vector20("hpm.nav.review") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(4f, 3f); lineTo(16f, 3f); lineTo(16f, 17f); lineTo(4f, 17f); close()
                moveTo(7f, 8f); lineTo(13f, 8f)
                moveTo(7f, 11.5f); lineTo(10.5f, 11.5f)
            }
        }
    }

    val NavFleet: ImageVector by lazy {
        vector20("hpm.nav.fleet") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round) {
                moveTo(3.5f, 5.5f); lineTo(16.5f, 5.5f)
                moveTo(3.5f, 10f); lineTo(16.5f, 10f)
                moveTo(3.5f, 14.5f); lineTo(16.5f, 14.5f)
            }
        }
    }

    val NavSagas: ImageVector by lazy {
        vector20("hpm.nav.sagas") {
            strokeCircle(4.5f, 10f, 2f, 1.4f)
            strokeCircle(15.5f, 10f, 2f, 1.4f)
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.4f) {
                moveTo(6.5f, 10f); lineTo(8.2f, 10f)
                moveTo(10f, 7.8f); lineTo(12.2f, 10f); lineTo(10f, 12.2f); lineTo(7.8f, 10f); close()
                moveTo(11.8f, 10f); lineTo(13.5f, 10f)
            }
        }
    }

    val NavSentinel: ImageVector by lazy {
        vector20("hpm.nav.sentinel") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(10f, 2.8f)
                lineTo(16.2f, 5.4f)
                lineTo(16.2f, 10.4f)
                quadTo(16.2f, 14.8f, 10f, 17.5f)
                quadTo(3.8f, 14.8f, 3.8f, 10.4f)
                lineTo(3.8f, 5.4f)
                close()
            }
        }
    }

    val NavRailMap: ImageVector by lazy {
        vector20("hpm.nav.railmap") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(3f, 5f); lineTo(7.5f, 5f); lineTo(7.5f, 8.5f); lineTo(3f, 8.5f); close()
                moveTo(12.5f, 11.5f); lineTo(17f, 11.5f); lineTo(17f, 15f); lineTo(12.5f, 15f); close()
                moveTo(7.5f, 6.75f); lineTo(10f, 6.75f); lineTo(10f, 13.25f); lineTo(12.5f, 13.25f)
            }
        }
    }

    val NavStrata: ImageVector by lazy {
        vector20("hpm.nav.strata") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round) {
                moveTo(3f, 5f); lineTo(17f, 5f)
                moveTo(5.5f, 9f); lineTo(17f, 9f)
                moveTo(8f, 13f); lineTo(17f, 13f)
                moveTo(10.5f, 17f); lineTo(17f, 17f)
            }
        }
    }

    val NavHistory: ImageVector by lazy {
        vector20("hpm.nav.history") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(3f, 15.5f); lineTo(17f, 15.5f)
                moveTo(4f, 12.5f); lineTo(7.8f, 9.0f); lineTo(11.4f, 10.8f); lineTo(16f, 5.5f)
            }
        }
    }

    val NavScore: ImageVector by lazy {
        vector20("hpm.nav.score") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(7.2f, 6f); lineTo(3.5f, 10f); lineTo(7.2f, 14f)
                moveTo(12.8f, 6f); lineTo(16.5f, 10f); lineTo(12.8f, 14f)
                moveTo(11f, 4.5f); lineTo(9f, 15.5f)
            }
        }
    }

    val NavMore: ImageVector by lazy {
        vector20("hpm.nav.more") {
            fillCircle(5f, 10f, 1.3f)
            fillCircle(10f, 10f, 1.3f)
            fillCircle(15f, 10f, 1.3f)
        }
    }

    val NavSearch: ImageVector by lazy {
        vector20("hpm.nav.search") {
            strokeCircle(8.8f, 8.8f, 5.1f, 1.5f)
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.6f, strokeLineCap = StrokeCap.Round) {
                moveTo(12.6f, 12.6f); lineTo(16.8f, 16.8f)
            }
        }
    }

    val NavPreferences: ImageVector by lazy {
        vector20("hpm.nav.preferences") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round) {
                moveTo(3.5f, 6f); lineTo(16.5f, 6f)
                moveTo(3.5f, 10f); lineTo(16.5f, 10f)
                moveTo(3.5f, 14f); lineTo(16.5f, 14f)
            }
            fillCircle(7.2f, 6f, 1.6f)
            fillCircle(12.8f, 10f, 1.6f)
            fillCircle(8.6f, 14f, 1.6f)
        }
    }

    val ShareBrief: ImageVector by lazy {
        vector20("hpm.ui.share-brief") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(10f, 12.5f); lineTo(10f, 3.8f)
                moveTo(6.8f, 6.8f); lineTo(10f, 3.5f); lineTo(13.2f, 6.8f)
                moveTo(4.5f, 10.5f); lineTo(4.5f, 16.2f); lineTo(15.5f, 16.2f); lineTo(15.5f, 10.5f)
            }
        }
    }

    val EyeVisible: ImageVector by lazy {
        vector20("hpm.ui.eye-visible") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(2.5f, 10f)
                quadTo(10f, 3.8f, 17.5f, 10f)
                quadTo(10f, 16.2f, 2.5f, 10f)
                close()
            }
            strokeCircle(10f, 10f, 2.3f, 1.4f)
        }
    }

    val EyeRedacted: ImageVector by lazy {
        vector20("hpm.ui.eye-redacted") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(2.5f, 10f)
                quadTo(10f, 3.8f, 17.5f, 10f)
                quadTo(10f, 16.2f, 2.5f, 10f)
                close()
                moveTo(4f, 16f); lineTo(16f, 4f)
            }
        }
    }

    val LinkDevice: ImageVector by lazy {
        vector20("hpm.ui.link-device") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(2.8f, 4.5f); lineTo(12.2f, 4.5f); lineTo(12.2f, 12.2f); lineTo(2.8f, 12.2f); close()
                moveTo(5.5f, 14.6f); lineTo(9.5f, 14.6f)
                moveTo(11.5f, 8.2f); lineTo(17.2f, 8.2f); lineTo(17.2f, 16.8f); lineTo(11.5f, 16.8f); close()
            }
        }
    }

    val QrCode: ImageVector by lazy {
        vector20("hpm.ui.qr-code") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.4f) {
                moveTo(3f, 3f); lineTo(8.5f, 3f); lineTo(8.5f, 8.5f); lineTo(3f, 8.5f); close()
                moveTo(11.5f, 3f); lineTo(17f, 3f); lineTo(17f, 8.5f); lineTo(11.5f, 8.5f); close()
                moveTo(3f, 11.5f); lineTo(8.5f, 11.5f); lineTo(8.5f, 17f); lineTo(3f, 17f); close()
                moveTo(11.5f, 11.5f); lineTo(14.5f, 11.5f)
                moveTo(14.5f, 14.5f); lineTo(17f, 14.5f); lineTo(17f, 17f)
                moveTo(11.5f, 14.5f); lineTo(11.5f, 17f)
            }
        }
    }

    val Copy: ImageVector by lazy {
        vector20("hpm.ui.copy") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineJoin = StrokeJoin.Round) {
                moveTo(7f, 7f); lineTo(16.5f, 7f); lineTo(16.5f, 16.5f); lineTo(7f, 16.5f); close()
                moveTo(13f, 7f); lineTo(13f, 3.5f); lineTo(3.5f, 3.5f); lineTo(3.5f, 13f); lineTo(7f, 13f)
            }
        }
    }

    val ExternalLaunch: ImageVector by lazy {
        vector20("hpm.ui.external-launch") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(11f, 3.5f); lineTo(16.5f, 3.5f); lineTo(16.5f, 9f)
                moveTo(9.5f, 10.5f); lineTo(16.5f, 3.5f)
                moveTo(14f, 12f); lineTo(14f, 16.5f); lineTo(3.5f, 16.5f); lineTo(3.5f, 6f); lineTo(8f, 6f)
            }
        }
    }

    val Refresh: ImageVector by lazy {
        vector20("hpm.ui.refresh") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.5f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
                moveTo(15.8f, 8.2f)
                arcTo(6.1f, 6.1f, 0f, isMoreThanHalf = true, isPositiveArc = false, 15.4f, 13.0f)
                moveTo(13.2f, 8.2f); lineTo(16.2f, 8.2f); lineTo(16.2f, 5.2f)
            }
        }
    }

    val Close: ImageVector by lazy {
        vector20("hpm.ui.close") {
            path(stroke = SolidColor(Color.Black), strokeLineWidth = 1.6f, strokeLineCap = StrokeCap.Round) {
                moveTo(5f, 5f); lineTo(15f, 15f)
                moveTo(15f, 5f); lineTo(5f, 15f)
            }
        }
    }

    private inline fun vector20(
        name: String,
        build: ImageVector.Builder.() -> Unit,
    ): ImageVector = ImageVector.Builder(
        name = name,
        defaultWidth = 20.dp,
        defaultHeight = 20.dp,
        viewportWidth = 20f,
        viewportHeight = 20f,
    ).apply(build).build()

    private fun ImageVector.Builder.strokeCircle(
        cx: Float,
        cy: Float,
        r: Float,
        strokeWidth: Float,
    ) {
        path(stroke = SolidColor(Color.Black), strokeLineWidth = strokeWidth) {
            moveTo(cx + r, cy)
            arcTo(r, r, 0f, isMoreThanHalf = true, isPositiveArc = false, cx - r, cy)
            arcTo(r, r, 0f, isMoreThanHalf = true, isPositiveArc = false, cx + r, cy)
            close()
        }
    }

    private fun ImageVector.Builder.fillCircle(
        cx: Float,
        cy: Float,
        r: Float,
    ) {
        path(fill = SolidColor(Color.Black)) {
            moveTo(cx + r, cy)
            arcTo(r, r, 0f, isMoreThanHalf = true, isPositiveArc = false, cx - r, cy)
            arcTo(r, r, 0f, isMoreThanHalf = true, isPositiveArc = false, cx + r, cy)
            close()
        }
    }
}

/**
 * Multi-tone semantic status glyph painter honouring `SPEC-16 §5.1` fill + outline pairings
 * (`caution` triangle fill `saffronMark` / stroke `saffronInk`, `critical` octagon fill
 * `garnetWash` / stroke `garnetInk`, `live` outer `signalInk` / inner `signalCore`, etc.)
 * and automatically scaling to `20.dp` in `CVD+` mode.
 */
@Composable
fun GlacierStatusGlyphView(
    glyph: GlacierStatusGlyph,
    modifier: Modifier = Modifier,
    size: Dp? = null,
    contentDesc: String? = glyph.defaultDescription,
) {
    val colors = LocalGlacierColors.current
    val resolvedSize = size ?: colors.statusGlyphSizeDp.dp
    val density = LocalDensity.current
    val scalePx = remember(resolvedSize, density) { with(density) { resolvedSize.toPx() } / 20f }
    val stroke15 = remember(scalePx) { Stroke(width = 1.5f * scalePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }
    val stroke16 = remember(scalePx) { Stroke(width = 1.6f * scalePx, cap = StrokeCap.Round, join = StrokeJoin.Round) }
    val strokeLiveInner = remember(scalePx) { Stroke(width = 0.75f * scalePx) }
    val strokeFinalOuter = remember(scalePx) { Stroke(width = 1.4f * scalePx) }
    val strokeCaution = remember(scalePx, density, colors.isDark) {
        val w = if (!colors.isDark) maxOf(1.5f * scalePx, with(density) { 1.5.dp.toPx() }) else 1.5f * scalePx
        Stroke(width = w, join = StrokeJoin.Round)
    }
    val strokeCritCompact = remember(scalePx) { Stroke(width = 1.2f * scalePx, join = StrokeJoin.Miter) }
    val strokeCritRegular = remember(scalePx) { Stroke(width = 1.6f * scalePx, join = StrokeJoin.Miter) }
    val strokeBridgeMiter = remember(scalePx) { Stroke(width = 1.5f * scalePx, join = StrokeJoin.Miter) }
    val strokeAtomic = remember(scalePx) { Stroke(width = 1.4f * scalePx, cap = StrokeCap.Square) }
    val scratchPath = remember { Path() }
    val secondaryPath = remember { Path() }

    Canvas(
        modifier = modifier
            .size(resolvedSize)
            .then(
                if (contentDesc != null) {
                    Modifier.semantics { contentDescription = contentDesc }
                } else {
                    Modifier
                },
            ),
    ) {
        val s = this.size.minDimension / 20f
        val center = Offset(10f * s, 10f * s)

        when (glyph) {
            GlacierStatusGlyph.NOT_STARTED -> {
                drawCircle(colors.ink3, radius = 6.5f * s, center = center, style = stroke15)
            }
            GlacierStatusGlyph.SIMULATED -> {
                drawCircle(colors.ink2, radius = 6.8f * s, center = center, style = stroke15)
                scratchPath.rewind()
                scratchPath.moveTo(10f * s, 6.8f * s)
                scratchPath.lineTo(13.2f * s, 10f * s)
                scratchPath.lineTo(10f * s, 13.2f * s)
                scratchPath.lineTo(6.8f * s, 10f * s)
                scratchPath.close()
                drawPath(scratchPath, color = colors.ink2)
            }
            GlacierStatusGlyph.QUEUED -> {
                val r = 6.8f * s
                for (i in 0 until 8) {
                    drawArc(
                        color = colors.ink2,
                        startAngle = i * 45f,
                        sweepAngle = 24f,
                        useCenter = false,
                        topLeft = Offset(center.x - r, center.y - r),
                        size = Size(r * 2f, r * 2f),
                        style = stroke15,
                    )
                }
            }
            GlacierStatusGlyph.LIVE -> {
                drawCircle(colors.signalInk, radius = 7f * s, center = center, style = stroke15)
                drawCircle(colors.signalCore, radius = 3.4f * s, center = center)
                drawCircle(colors.signalInk, radius = 3.4f * s, center = center, style = strokeLiveInner)
            }
            GlacierStatusGlyph.AWAITING_APPROVAL -> {
                drawCircle(colors.signalInk, radius = 7f * s, center = center, style = stroke15)
                drawLine(colors.signalInk, Offset(8.1f * s, 7.2f * s), Offset(8.1f * s, 12.8f * s), 1.6f * s, StrokeCap.Round)
                drawLine(colors.signalInk, Offset(11.9f * s, 7.2f * s), Offset(11.9f * s, 12.8f * s), 1.6f * s, StrokeCap.Round)
            }
            GlacierStatusGlyph.SUCCEEDED -> {
                drawCircle(colors.lagoonInk, radius = 7f * s, center = center, style = stroke15)
                scratchPath.rewind()
                scratchPath.moveTo(6.8f * s, 10.2f * s)
                scratchPath.lineTo(9.1f * s, 12.5f * s)
                scratchPath.lineTo(13.4f * s, 7.7f * s)
                drawPath(scratchPath, color = colors.lagoonInk, style = stroke16)
            }
            GlacierStatusGlyph.FINAL_SEALED -> {
                drawCircle(colors.lagoonInk, radius = 8f * s, center = center, style = strokeFinalOuter)
                drawCircle(colors.lagoonInk, radius = 4.8f * s, center = center)
                scratchPath.rewind()
                scratchPath.moveTo(7.8f * s, 10.1f * s)
                scratchPath.lineTo(9.4f * s, 11.7f * s)
                scratchPath.lineTo(12.3f * s, 8.4f * s)
                drawPath(scratchPath, color = colors.surface, style = stroke15)
            }
            GlacierStatusGlyph.CAUTION -> {
                scratchPath.rewind()
                scratchPath.moveTo(10f * s, 2.8f * s)
                scratchPath.lineTo(17.3f * s, 16.4f * s)
                scratchPath.lineTo(2.7f * s, 16.4f * s)
                scratchPath.close()
                drawPath(scratchPath, color = colors.saffronMark)
                // Mandatory >= 1.5.dp saffronInk outline in Light mode (1.73:1 on cream rule)
                drawPath(scratchPath, color = colors.saffronInk, style = strokeCaution)
                drawLine(colors.ink, Offset(10f * s, 7.6f * s), Offset(10f * s, 11.6f * s), 1.6f * s, StrokeCap.Round)
                drawCircle(colors.ink, radius = 0.9f * s, center = Offset(10f * s, 13.9f * s))
            }
            GlacierStatusGlyph.FAILED -> {
                drawRoundRect(
                    color = colors.emberInk,
                    topLeft = Offset(3.2f * s, 3.2f * s),
                    size = Size(13.6f * s, 13.6f * s),
                    cornerRadius = CornerRadius(2.5f * s, 2.5f * s),
                    style = stroke15,
                )
                drawLine(colors.emberInk, Offset(7.3f * s, 7.3f * s), Offset(12.7f * s, 12.7f * s), 1.6f * s, StrokeCap.Round)
                drawLine(colors.emberInk, Offset(12.7f * s, 7.3f * s), Offset(7.3f * s, 12.7f * s), 1.6f * s, StrokeCap.Round)
            }
            GlacierStatusGlyph.CRITICAL -> {
                scratchPath.rewind()
                scratchPath.moveTo(6.9f * s, 2.5f * s)
                scratchPath.lineTo(13.1f * s, 2.5f * s)
                scratchPath.lineTo(17.5f * s, 6.9f * s)
                scratchPath.lineTo(17.5f * s, 13.1f * s)
                scratchPath.lineTo(13.1f * s, 17.5f * s)
                scratchPath.lineTo(6.9f * s, 17.5f * s)
                scratchPath.lineTo(2.5f * s, 13.1f * s)
                scratchPath.lineTo(2.5f * s, 6.9f * s)
                scratchPath.close()
                // Filled octagon with knocked-out `!` at <= 14dp for small-badge legibility
                val compactFilled = resolvedSize <= 14.dp
                if (compactFilled) {
                    drawPath(scratchPath, color = colors.garnetMark)
                    drawPath(scratchPath, color = colors.garnetInk, style = strokeCritCompact)
                    drawLine(colors.onGlacier, Offset(10f * s, 6.0f * s), Offset(10f * s, 11.0f * s), 2.0f * s, StrokeCap.Round)
                    drawCircle(colors.onGlacier, radius = 1.15f * s, center = Offset(10f * s, 13.9f * s))
                } else {
                    drawPath(scratchPath, color = colors.garnetWash)
                    drawPath(scratchPath, color = colors.garnetInk, style = strokeCritRegular)
                    drawLine(colors.garnetInk, Offset(10f * s, 6.2f * s), Offset(10f * s, 10.9f * s), 1.8f * s, StrokeCap.Round)
                    drawCircle(colors.garnetInk, radius = 1.0f * s, center = Offset(10f * s, 13.7f * s))
                }
            }
            GlacierStatusGlyph.INCOMPLETE -> {
                val r = 6.8f * s
                drawArc(
                    color = colors.ink3,
                    startAngle = 90f,
                    sweepAngle = 180f,
                    useCenter = true,
                    topLeft = Offset(center.x - r, center.y - r),
                    size = Size(r * 2f, r * 2f),
                )
                drawCircle(colors.ink3, radius = r, center = center, style = stroke15)
            }
            GlacierStatusGlyph.SKIPPED -> {
                drawCircle(colors.ink3, radius = 6.8f * s, center = center, style = stroke15)
                drawLine(colors.ink3, Offset(5.4f * s, 14.6f * s), Offset(14.6f * s, 5.4f * s), 1.5f * s, StrokeCap.Round)
            }
            GlacierStatusGlyph.BRIDGE_PENDING -> {
                writeDiamondPath(scratchPath, s)
                drawPath(scratchPath, color = colors.ink2, style = strokeBridgeMiter)
            }
            GlacierStatusGlyph.BRIDGE_ATTESTED -> {
                writeDiamondPath(scratchPath, s)
                secondaryPath.rewind()
                secondaryPath.moveTo(10f * s, 6.2f * s)
                secondaryPath.lineTo(13.8f * s, 10f * s)
                secondaryPath.lineTo(10f * s, 13.8f * s)
                secondaryPath.lineTo(6.2f * s, 10f * s)
                secondaryPath.close()
                drawPath(scratchPath, color = colors.signalInk, style = strokeBridgeMiter)
                drawPath(secondaryPath, color = colors.signalInk)
            }
            GlacierStatusGlyph.BRIDGE_FINALIZED -> {
                writeDiamondPath(scratchPath, s)
                drawPath(scratchPath, color = colors.lagoonInk)
            }
            GlacierStatusGlyph.ATOMIC_BUNDLE -> {
                scratchPath.rewind()
                scratchPath.moveTo(7.4f * s, 3.8f * s); scratchPath.lineTo(3.2f * s, 3.8f * s); scratchPath.lineTo(3.2f * s, 16.2f * s); scratchPath.lineTo(7.4f * s, 16.2f * s)
                scratchPath.moveTo(5.6f * s, 3.8f * s); scratchPath.lineTo(5.6f * s, 16.2f * s)
                scratchPath.moveTo(12.6f * s, 3.8f * s); scratchPath.lineTo(16.8f * s, 3.8f * s); scratchPath.lineTo(16.8f * s, 16.2f * s); scratchPath.lineTo(12.6f * s, 16.2f * s)
                scratchPath.moveTo(14.4f * s, 3.8f * s); scratchPath.lineTo(14.4f * s, 16.2f * s)
                drawPath(scratchPath, color = colors.ink2, style = strokeAtomic)
            }
        }
    }
}

private fun writeDiamondPath(path: Path, s: Float) {
    path.rewind()
    path.moveTo(10f * s, 2.6f * s)
    path.lineTo(17.4f * s, 10f * s)
    path.lineTo(10f * s, 17.4f * s)
    path.lineTo(2.6f * s, 10f * s)
    path.close()
}

/** Faceted Glacier Alpine Peak brand mark (`hpm.brand.alpine-peak`). */
@Composable
fun GlacierBrandMark(
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    onDarkField: Boolean = false,
) {
    val colors = LocalGlacierColors.current
    val peakPrimary = if (onDarkField) colors.onGlacierField else colors.glacier
    val peakFacet = if (onDarkField) GlacierDarkColors.Glacier else colors.ink
    val barTop = if (onDarkField) colors.onGlacierField else colors.ink
    val barMid = if (onDarkField) GlacierDarkColors.Glacier else colors.glacier
    val barBot = if (onDarkField) colors.onGlacierField.copy(alpha = 0.72f) else colors.ink3
    val peakPath = remember { Path() }
    val facetPath = remember { Path() }

    Canvas(
        modifier = modifier
            .size(size)
            .semantics { contentDescription = "Glacier Ledger" },
    ) {
        val s = this.size.minDimension / 24f
        peakPath.rewind()
        peakPath.moveTo(12f * s, 3f * s)
        peakPath.lineTo(3.5f * s, 14.5f * s)
        peakPath.lineTo(20.5f * s, 14.5f * s)
        peakPath.close()

        facetPath.rewind()
        facetPath.moveTo(12f * s, 3f * s)
        facetPath.lineTo(15.6f * s, 14.5f * s)
        facetPath.lineTo(20.5f * s, 14.5f * s)
        facetPath.close()

        drawPath(peakPath, color = peakPrimary)
        drawPath(facetPath, color = peakFacet.copy(alpha = 0.28f))
        drawRect(barTop, Offset(3.5f * s, 16.3f * s), Size(17f * s, 1.3f * s))
        drawRect(barMid, Offset(5.4f * s, 18.4f * s), Size(13.2f * s, 1.2f * s))
        drawRect(barBot, Offset(7.6f * s, 20.4f * s), Size(8.8f * s, 1.1f * s))
    }
}
