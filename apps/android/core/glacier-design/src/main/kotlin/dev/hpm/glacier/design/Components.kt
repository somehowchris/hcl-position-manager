package dev.hpm.glacier.design

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.design.GlacierShaders.drawDiagonalHatchRect
import dev.hpm.glacier.design.GlacierShaders.drawFirnStippleRect
import dev.hpm.glacier.design.GlacierShaders.drawGlacierShimmerRect
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.abs

/**
 * Attaches canonical `hpm.<surface>.<element>` test tag exposed as Android `resource-id`
 * for `uiautomator` and `AndroidEmulatorDriver` (`SPEC-16 §7.2`, `SPEC-18`).
 */
fun Modifier.glacierTestTag(
    tag: String,
    description: String? = null,
    isHeading: Boolean = false,
): Modifier = this.semantics {
    testTagsAsResourceId = true
    testTag = tag
    if (description != null) {
        contentDescription = description
    }
    if (isHeading) {
        heading()
    }
}

/** Enforces Android Material 3 / WCAG minimum interactive touch target (`>= 48.dp`). */
fun Modifier.glacierMinTouchTarget(
    minWidth: Dp = 48.dp,
    minHeight: Dp = 48.dp,
): Modifier = this.defaultMinSize(minWidth = minWidth, minHeight = minHeight)

/**
 * Semantic tone for [StatusPill].
 * Note: [CRITICAL] (Garnet) is strictly reserved for `blocks_approval == true` hazards,
 * expired `SimulationCertificate`s, and active Sentinel exploit threats.
 */
enum class GlacierPillTone { NEUTRAL, ACTIVE, SEALED, CAUTION, COST_ERROR, CRITICAL, INCENTIVE }

/**
 * Outlined status pill honoring IBM Carbon's 3-of-4 rule (`shape + color + label`)
 * with full 4-sided border and zero emojis.
 */
@Composable
fun StatusPill(
    glyph: GlacierStatusGlyph,
    label: String,
    tone: GlacierPillTone = GlacierPillTone.NEUTRAL,
    modifier: Modifier = Modifier,
    testTagId: String? = null,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val radii = LocalGlacierRadii.current

    val (bg, fg, border) = when (tone) {
        GlacierPillTone.NEUTRAL -> Triple(colors.well, colors.ink2, colors.lineHair)
        GlacierPillTone.ACTIVE -> Triple(colors.signalWash, colors.signalInk, colors.signalInk)
        GlacierPillTone.SEALED -> Triple(colors.lagoonWash, colors.lagoonInk, colors.lagoonInk)
        GlacierPillTone.CAUTION -> Triple(
            colors.saffronWash,
            colors.saffronInk,
            if (!colors.isDark) colors.saffronInk else colors.cautionBorder,
        )
        GlacierPillTone.COST_ERROR -> Triple(colors.emberWash, colors.emberInk, colors.emberInk)
        GlacierPillTone.CRITICAL -> Triple(colors.garnetWash, colors.garnetInk, colors.garnetInk)
        GlacierPillTone.INCENTIVE -> Triple(colors.lilacWash, colors.lilacInk, colors.lilacInk)
    }

    val borderWidth = if (tone == GlacierPillTone.CAUTION && !colors.isDark) {
        maxOf(1.5f, colors.controlBorderWidthDp).dp
    } else {
        colors.controlBorderWidthDp.dp
    }

    val shape = RoundedCornerShape(radii.badge)
    Row(
        modifier = modifier
            .then(if (testTagId != null) Modifier.glacierTestTag(testTagId, label) else Modifier)
            .clip(shape)
            .background(bg)
            .border(borderWidth, border, shape)
            .padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        GlacierStatusGlyphView(glyph = glyph, size = 14.dp, contentDesc = null)
        Text(
            text = label,
            style = type.label,
            color = fg,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Deterministic financial text respecting the Ink Amount Rule (`ink` >= 14:1 AAA),
 * tabular lining numerals (`tnum, lnum`), Unicode LRI/PDI RTL isolation, and
 * privacy redaction (`••••`) (`SPEC-16 §4.3`, `INV-NAT-08`).
 */
@Composable
fun PrivacyRedactedText(
    value: String,
    redacted: Boolean,
    modifier: Modifier = Modifier,
    style: TextStyle = LocalGlacierType.current.figure,
    onDarkField: Boolean = false,
    explicitPlus: Boolean = false,
    maxLines: Int = 1,
    accessibleLabel: String? = null,
) {
    val colors = LocalGlacierColors.current
    val inkColor = if (onDarkField) colors.onGlacierField else colors.ink
    val normalized = if (redacted) {
        GlacierAmountFormatter.PRIVACY_MASK
    } else {
        GlacierAmountFormatter.isolateLtr(
            GlacierAmountFormatter.normalizeSignedDisplay(value, explicitPlus = explicitPlus),
        )
    }
    val semanticsText = if (redacted) {
        accessibleLabel?.let { "$it redacted" } ?: "Amount redacted"
    } else {
        accessibleLabel?.let { "$it $value" } ?: value
    }

    Text(
        text = normalized,
        style = style.copy(fontFeatureSettings = GlacierTypographyDefaults.UI_NUMERIC_FEATURES),
        color = inkColor,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier.semantics { contentDescription = semanticsText },
    )
}

/**
 * Renders the canonical `ui-v3` stippled concentric monolith horizon (`review_contour_field.webp`
 * in Light, `review_contour_field_dark.webp` in Dark).
 *
 * Automatically omitted under High Contrast, `CVD+`, or reduced transparency (`!colors.showBrandArt`).
 */
@Composable
fun BrandContourHorizon(
    modifier: Modifier = Modifier,
    height: Dp = 204.dp,
) {
    val colors = LocalGlacierColors.current
    if (!colors.showBrandArt) {
        if (colors.isDark) {
            HorizontalDivider(thickness = 1.dp, color = colors.glacier)
        } else {
            HorizontalDivider(thickness = colors.controlBorderWidthDp.dp, color = colors.lineControl)
        }
        return
    }
    val drawableId = if (colors.isDark) {
        R.drawable.review_contour_field_dark
    } else {
        R.drawable.review_contour_field
    }
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .background(colors.canvas)
            .glacierTestTag("hpm.brand.contour-horizon", null),
    ) {
        Image(
            painter = painterResource(id = drawableId),
            contentDescription = null,
            contentScale = ContentScale.Crop,
            alignment = Alignment.Center,
            modifier = Modifier.matchParentSize(),
        )
        // Soft seam blending top edge into lifted glacierField (#211120 Light / #381e31 Dark)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(34.dp)
                .align(Alignment.TopCenter)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(colors.glacierField, colors.glacierField.copy(alpha = 0f)),
                    ),
                ),
        )
        // Soft seam blending bottom edge into editorial canvas ground
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(30.dp)
                .align(Alignment.BottomCenter)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(colors.canvas.copy(alpha = 0f), colors.canvas),
                    ),
                ),
        )
    }
}

/**
 * Renders the panoramic `terrain_at_dusk.webp` ridge backdrop for first-run onboarding or
 * calm empty states. Automatically omitted under High Contrast / `CVD+` / reduced transparency.
 */
@Composable
fun TerrainAtDuskBanner(
    modifier: Modifier = Modifier,
    height: Dp = 152.dp,
) {
    val colors = LocalGlacierColors.current
    if (!colors.showBrandArt) return
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .background(colors.glacierField)
            .glacierTestTag("hpm.brand.terrain-at-dusk", null),
    ) {
        Image(
            painter = painterResource(id = R.drawable.terrain_at_dusk),
            contentDescription = null,
            contentScale = ContentScale.Crop,
            alignment = Alignment.Center,
            modifier = Modifier.matchParentSize(),
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(32.dp)
                .align(Alignment.BottomCenter)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(Color.Transparent, colors.canvas),
                    ),
                ),
        )
    }
}

/**
 * Horizontal protocol provenance strip matching `ui-v3` (`review-1440.png`):
 * `REVM 43 · Aave v3 · Pendle v4 · Across v3 · Uniswap v4 · Safe 1.4.1`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProtocolProvenanceStrip(
    protocols: List<String> = DEFAULT_PROVENANCE_PROTOCOLS,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val density = LocalDensity.current
    val diamondStroke = remember(density) { Stroke(width = with(density) { 1.1.dp.toPx() }) }
    FlowRow(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag("hpm.review.provenance-strip", "Verified engines: ${protocols.joinToString(", ")}")
            .padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterHorizontally),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        protocols.forEach { label ->
            val diamondPath = remember { Path() }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Canvas(modifier = Modifier.size(8.dp)) {
                    val r = size.minDimension * 0.42f
                    diamondPath.rewind()
                    diamondPath.moveTo(center.x, center.y - r)
                    diamondPath.lineTo(center.x + r, center.y)
                    diamondPath.lineTo(center.x, center.y + r)
                    diamondPath.lineTo(center.x - r, center.y)
                    diamondPath.close()
                    drawPath(diamondPath, color = colors.ink2, style = diamondStroke)
                }
                Text(
                    text = label,
                    style = type.label.copy(fontWeight = FontWeight.Medium),
                    color = colors.ink2,
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }
}

val DEFAULT_PROVENANCE_PROTOCOLS: List<String> = listOf(
    "REVM 43",
    "Aave v3",
    "Pendle v4",
    "Across v3",
    "Uniswap v4",
    "Safe 1.4.1",
)

/**
 * Subtle diagonal hairline connector strip anchoring the seated `Unsigned export` focal card
 * to pinned block provenance (left) and gas & L1 cost (right), matching `ui-v3` (`review-1440.png`).
 */
@Composable
fun SeatedCardConnectorRules(
    leftLabel: String,
    rightLabel: String,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Canvas(modifier = Modifier.weight(0.32f).height(16.dp)) {
            drawLine(
                color = colors.lineHair,
                start = Offset(0f, 3.dp.toPx()),
                end = Offset(size.width, size.height - 2.dp.toPx()),
                strokeWidth = 1.dp.toPx(),
            )
            drawCircle(
                color = if (colors.isDark) colors.glacier else colors.ink2,
                radius = 2.2.dp.toPx(),
                center = Offset(size.width * 0.55f, size.height * 0.54f),
            )
        }
        Text(
            text = leftLabel,
            style = type.axisTick,
            color = colors.ink3,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(text = "\u00b7", style = type.axisTick, color = colors.lineControl)
        Text(
            text = rightLabel,
            style = type.axisTick,
            color = colors.ink3,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Canvas(modifier = Modifier.weight(0.32f).height(16.dp)) {
            drawLine(
                color = colors.lineHair,
                start = Offset(0f, size.height - 2.dp.toPx()),
                end = Offset(size.width, 3.dp.toPx()),
                strokeWidth = 1.dp.toPx(),
            )
            drawCircle(
                color = if (colors.isDark) colors.glacier else colors.ink2,
                radius = 2.2.dp.toPx(),
                center = Offset(size.width * 0.45f, size.height * 0.54f),
            )
        }
    }
}

/**
 * **Signature Interaction 1 — The Latch** (`SPEC-16 §6.2`).
 *
 * 1. `340ms` clockwise Seal draw (`CubicBezierEasing(0.33f, 0f, 0.25f, 1f)`).
 * 2. `120ms` latch stroke pulse synced to `VibrationEffect` (`haptics.triggerLatchPulse()`) at `t = 340ms`.
 * 3. Morphs directly into the counterclockwise TTL countdown arc (`remainingSeconds / totalSeconds`):
 *    - Rest (`> 20s`): `lagoonInk` / `ttlFillRest`
 *    - Warning (`1..20s`): `saffronMark` with mandatory `1.5.dp` `saffronInk` outline in Light mode
 *    - Expired (`0s`): open/dim ring (`garnetInk` low alpha)
 * 4. Incremental re-seal (`120 + 220 * gapFraction` ms) when [sealEpoch] advances from an open gap!
 */
@Composable
fun TheLatchRing(
    certificateSealed: Boolean,
    remainingSeconds: Long,
    totalSeconds: Long,
    sealEpoch: Int = 0,
    onDarkField: Boolean = false,
    modifier: Modifier = Modifier,
    size: Dp = 32.dp,
) {
    val colors = LocalGlacierColors.current
    val motionConfig = LocalGlacierMotionConfig.current
    val haptics = rememberGlacierHaptics(motionConfig)

    val safeTotal = totalSeconds.coerceAtLeast(1L)
    val clampedRem = remainingSeconds.coerceIn(0L, safeTotal)
    val ttlFraction = if (certificateSealed) clampedRem.toFloat() / safeTotal.toFloat() else 0f
    val isExpired = certificateSealed && clampedRem == 0L
    val isSaffronWarn = certificateSealed && clampedRem in 1L..GlacierMotionSpecs.LATCH_TTL_SAFFRON_WARNING_S

    val sweepAnim = remember(motionConfig.frozenPhase) {
        Animatable(
            when {
                !certificateSealed -> 0f
                motionConfig.frozenPhase != null -> motionConfig.frozenPhase.coerceIn(0f, 1f)
                motionConfig.reducedMotion -> ttlFraction
                else -> 0f
            },
        )
    }
    val pulseAnim = remember { Animatable(0f) }
    var isLatched by remember { mutableStateOf(motionConfig.reducedMotion || motionConfig.frozenPhase != null) }

    // Initial 340ms clockwise Seal draw OR incremental re-seal closing only the open gap
    LaunchedEffect(certificateSealed, sealEpoch, motionConfig.reducedMotion, motionConfig.frozenPhase) {
        if (!certificateSealed) {
            isLatched = false
            sweepAnim.snapTo(0f)
            pulseAnim.snapTo(0f)
            return@LaunchedEffect
        }
        if (motionConfig.frozenPhase != null) {
            isLatched = true
            sweepAnim.snapTo(motionConfig.frozenPhase.coerceIn(0f, 1f))
            return@LaunchedEffect
        }
        if (motionConfig.reducedMotion) {
            isLatched = true
            sweepAnim.snapTo(ttlFraction)
            return@LaunchedEffect
        }
        val currentOpenGap = (1f - sweepAnim.value).coerceIn(0f, 1f)
        val isIncrementalReseal = sealEpoch > 0 && sweepAnim.value > 0.02f && currentOpenGap < 0.99f
        val startFrac = if (isIncrementalReseal) sweepAnim.value else 0f
        val gapFrac = (1f - startFrac).coerceIn(0f, 1f)
        isLatched = false
        sweepAnim.snapTo(startFrac)
        sweepAnim.animateTo(
            targetValue = 1f,
            animationSpec = GlacierMotionSpecs.sealDrawSpec(motionConfig, gapFraction = gapFrac),
        )
        // t = 340ms (or 120 + 220*gapFraction ms): sync latch stroke pulse + VibrationEffect!
        isLatched = true
        haptics.triggerLatchPulse()
        pulseAnim.snapTo(1f)
        pulseAnim.animateTo(0f, animationSpec = GlacierMotionSpecs.latchPulseSpec(motionConfig))
    }

    // Track counterclockwise TTL countdown after latching
    LaunchedEffect(ttlFraction, isLatched, motionConfig.frozenPhase) {
        if (isLatched && certificateSealed && motionConfig.frozenPhase == null) {
            sweepAnim.snapTo(ttlFraction)
        }
    }

    val ringColor = when {
        !certificateSealed -> if (onDarkField) colors.fieldRule else colors.lineHair
        isExpired -> if (onDarkField) colors.garnetInk.copy(alpha = 0.72f) else colors.garnetInk.copy(alpha = 0.55f)
        isSaffronWarn -> if (colors.isCvdPlus) colors.ink else colors.saffronMark
        onDarkField -> colors.lagoonMark
        else -> colors.lagoonInk
    }
    val checkColor = if (onDarkField) colors.onGlacierField else colors.ink
    val needsSaffronLightOutline = isSaffronWarn && !colors.isDark && !colors.isCvdPlus && !onDarkField

    val desc = when {
        !certificateSealed -> "Certificate not yet sealed"
        isExpired -> "Certificate expired, seal open"
        isSaffronWarn -> "Certificate expiring in ${clampedRem}s"
        else -> "Certificate latched, ${clampedRem}s remaining"
    }

    val density = LocalDensity.current
    val baseStrokePx = remember(density) { with(density) { 2.2.dp.toPx() } }
    val pulseExtraMaxPx = remember(density) { with(density) { 1.6.dp.toPx() } }
    val outlineExtraPx = remember(density) { with(density) { 3.dp.toPx() } }
    val trackStroke = remember(baseStrokePx) { Stroke(width = baseStrokePx * 0.8f) }
    val restingRingStroke = remember(baseStrokePx) { Stroke(width = baseStrokePx, cap = StrokeCap.Round) }
    val restingOutlineStroke = remember(baseStrokePx, outlineExtraPx) {
        Stroke(width = baseStrokePx + outlineExtraPx, cap = StrokeCap.Round)
    }
    val expiredStroke = remember(baseStrokePx) {
        Stroke(
            width = baseStrokePx,
            cap = StrokeCap.Round,
            pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f), 0f),
        )
    }
    val checkStroke = remember(density) {
        Stroke(width = with(density) { 1.7.dp.toPx() }, cap = StrokeCap.Round, join = StrokeJoin.Round)
    }
    val checkPath = remember { Path() }

    Canvas(
        modifier = modifier
            .size(size)
            .glacierTestTag("hpm.review.latch-ring", desc),
    ) {
        val pulseVal = pulseAnim.value
        val activeRingStroke = if (pulseVal <= 0.001f) {
            restingRingStroke
        } else {
            Stroke(width = baseStrokePx + pulseExtraMaxPx * pulseVal, cap = StrokeCap.Round)
        }
        val activeOutlineStroke = if (pulseVal <= 0.001f) {
            restingOutlineStroke
        } else {
            Stroke(width = baseStrokePx + pulseExtraMaxPx * pulseVal + outlineExtraPx, cap = StrokeCap.Round)
        }
        val inset = 3.dp.toPx()
        val arcSize = Size(
            width = (this.size.width - inset * 2f).coerceAtLeast(1f),
            height = (this.size.height - inset * 2f).coerceAtLeast(1f),
        )

        // Resting track ring
        drawArc(
            color = if (onDarkField) colors.onGlacierField.copy(alpha = 0.18f) else colors.lineHair,
            startAngle = -90f,
            sweepAngle = 360f,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = arcSize,
            style = trackStroke,
        )

        val frac = sweepAnim.value.coerceIn(0f, 1f)
        if (frac > 0.005f && !isExpired) {
            // Clockwise during Seal draw; counterclockwise drain once latched (remaining anchored at 12 o'clock)
            val sweepAngle = if (isLatched) -360f * frac else 360f * frac
            if (needsSaffronLightOutline) {
                drawArc(
                    color = colors.saffronInk,
                    startAngle = -90f,
                    sweepAngle = sweepAngle,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = activeOutlineStroke,
                )
            }
            drawArc(
                color = ringColor,
                startAngle = -90f,
                sweepAngle = sweepAngle,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = activeRingStroke,
            )
        } else if (isExpired) {
            // Open dim ring communicating expiry at 0s
            drawArc(
                color = ringColor,
                startAngle = -72f,
                sweepAngle = 324f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = expiredStroke,
            )
        }

        // Crisp inner checkmark once sealed and not expired
        if (certificateSealed && !isExpired && (isLatched || frac >= 0.78f)) {
            val checkAlpha = if (isLatched) 1f else ((frac - 0.78f) / 0.22f).coerceIn(0f, 1f)
            val s = this.size.minDimension / 20f
            checkPath.rewind()
            checkPath.moveTo(6.6f * s, 10.2f * s)
            checkPath.lineTo(9.1f * s, 12.7f * s)
            checkPath.lineTo(13.6f * s, 7.6f * s)
            drawPath(
                path = checkPath,
                color = checkColor.copy(alpha = checkAlpha),
                style = checkStroke,
            )
        }
    }
}

/** Backwards-compatible static progress ring helper delegating crisp geometry. */
@Composable
fun TheSealRing(
    progress: Float,
    ringColor: Color,
    coreColor: Color,
    modifier: Modifier = Modifier,
    size: Dp = 28.dp,
) {
    val density = LocalDensity.current
    val stroke = remember(density) {
        Stroke(width = with(density) { 2.dp.toPx() }, cap = StrokeCap.Round, join = StrokeJoin.Round)
    }
    val checkPath = remember { Path() }
    Canvas(modifier = modifier.size(size)) {
        val inset = 2.dp.toPx()
        val arcSize = Size(this.size.width - inset * 2f, this.size.height - inset * 2f)
        drawArc(
            color = ringColor.copy(alpha = 0.25f),
            startAngle = -90f,
            sweepAngle = 360f,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = arcSize,
            style = stroke,
        )
        val clamped = progress.coerceIn(0f, 1f)
        drawArc(
            color = ringColor,
            startAngle = -90f,
            sweepAngle = 360f * clamped,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = arcSize,
            style = stroke,
        )
        if (clamped >= 0.78f) {
            val checkAlpha = ((clamped - 0.78f) / 0.22f).coerceIn(0f, 1f)
            val s = this.size.minDimension / 20f
            checkPath.rewind()
            checkPath.moveTo(6.6f * s, 10.2f * s)
            checkPath.lineTo(9.1f * s, 12.7f * s)
            checkPath.lineTo(13.6f * s, 7.6f * s)
            drawPath(checkPath, color = coreColor.copy(alpha = checkAlpha), style = stroke)
        }
    }
}

/**
 * **Signature Interaction 2 — Hold to Arm** (`SPEC-16 §6.2`).
 *
 * - `720ms` continuous press illuminating the 6 fingerprint chars (`120ms` each) with a rising
 *   `VibrationEffect` amplitude ramp (`0.15 -> 0.50` + crisp completion click on char 6).
 * - Early release springs back smoothly using `GlacierMotion.Snappy` (`spring(0.95f, 685.4f)`).
 * - Uses semantic `colors.action` / `colors.onAction` (`#4a1d3e`/`#fcf8f2` Light, `#f7f2eb`/`#150c13`
 *   luminous parchment Dark — ZERO coral/ember collision!).
 * - Accessible TalkBack / Switch Access / keyboard single-click confirmation action (`onClick`)
 *   preserved alongside tactile hold-to-arm so assistive tech never gets trapped by press duration.
 */
@Composable
fun HoldToArmButton(
    label: String,
    fingerprint6: String,
    enabled: Boolean,
    onArmed: () -> Unit,
    modifier: Modifier = Modifier,
    isGarnetLocked: Boolean = false,
    onDarkField: Boolean = false,
    lockReason: String? = null,
    recoveryHint: String? = null,
    testTagId: String = "hpm.review.handoff-wallet-btn",
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val motionConfig = LocalGlacierMotionConfig.current
    val haptics = rememberGlacierHaptics(motionConfig)
    val claimant = LocalGlacierGlowClaimant.current
    val activeGlowTarget = LocalGlacierActiveGlowTarget.current

    val fpChars = remember(fingerprint6) {
        val clean = fingerprint6.trim().removePrefix("0x").removePrefix("0X").lowercase()
        clean.takeLast(GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT)
            .padStart(GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT, '0')
    }

    val holdProgress = remember { Animatable(0f) }
    var isHolding by remember { mutableStateOf(false) }
    var illuminatedCount by remember { mutableIntStateOf(0) }

    val targetMatches = activeGlowTarget == null || activeGlowTarget == testTagId
    val hasGlow = enabled && claimant == GlacierGlowClaimant.ARMED_SIGN && targetMatches
    val shape = RoundedCornerShape(10.dp)

    val containerBg = when {
        enabled -> colors.action
        isGarnetLocked -> colors.garnetWash
        onDarkField -> colors.fieldWash
        else -> colors.well
    }
    val contentFg = when {
        enabled -> colors.onAction
        isGarnetLocked -> colors.garnetInk
        onDarkField -> colors.fieldInk2
        else -> colors.ink3
    }
    val fillOverlay = if (colors.isDark) {
        colors.signalCore.copy(alpha = 0.28f)
    } else {
        colors.signalCore.copy(alpha = 0.26f)
    }

    // Per-scheme glow halo (Fable 5.2 C1 fix: flat ice ring in Light, cerulean glow in Dark — zero orange smudge!)
    val hostDark = colors.isHostDark
    val outerGlowModifier = when {
        hasGlow && !hostDark && !onDarkField ->
            Modifier.border(3.dp, colors.signalWash, RoundedCornerShape(13.dp)).padding(2.dp)
        hasGlow && hostDark ->
            Modifier.shadow(
                elevation = 8.dp,
                shape = shape,
                ambientColor = colors.signalCore,
                spotColor = colors.signalCore,
            )
        else -> Modifier
    }
    val innerBorderColor = when {
        !enabled && isGarnetLocked -> colors.garnetInk
        !enabled -> if (onDarkField) colors.onGlacierField.copy(alpha = 0.45f) else colors.lineControl
        hasGlow && hostDark -> colors.signalCore
        hasGlow && !hostDark -> colors.signalInk
        else -> Color.Transparent
    }
    val innerBorderWidth = when {
        !enabled && isGarnetLocked -> 1.5.dp
        hasGlow -> 1.5.dp
        !enabled -> 1.dp
        else -> 0.dp
    }

    val accessibleDesc = if (enabled) {
        "$label. Hold to arm plan $fpChars, or activate for immediate confirmation."
    } else {
        "$label disabled. ${lockReason.orEmpty()} ${recoveryHint.orEmpty()}".trim()
    }

    Box(
        modifier = modifier
            .then(outerGlowModifier)
            .heightIn(min = 50.dp)
            .defaultMinSize(minWidth = 48.dp, minHeight = 50.dp)
            .clip(shape)
            .background(containerBg)
            .then(
                if (innerBorderWidth > 0.dp) {
                    Modifier.border(innerBorderWidth, innerBorderColor, shape)
                } else {
                    Modifier
                },
            )
            .focusable(enabled = enabled)
            .onPreviewKeyEvent { keyEvent ->
                if (enabled &&
                    keyEvent.type == KeyEventType.KeyUp &&
                    (keyEvent.key == Key.Enter || keyEvent.key == Key.Spacebar || keyEvent.key == Key.NumPadEnter)
                ) {
                    haptics.trigger(GlacierHaptic.CONFIRM)
                    onArmed()
                    true
                } else {
                    false
                }
            }
            .pointerInput(enabled, fpChars, motionConfig.reducedMotion) {
                if (!enabled) return@pointerInput
                coroutineScope {
                    val gestureScope = this
                    awaitEachGesture {
                        awaitFirstDown(requireUnconsumed = false)
                        isHolding = true
                        var completed = false
                        val animJob = gestureScope.launch {
                            holdProgress.snapTo(0f)
                            illuminatedCount = 0
                            if (motionConfig.reducedMotion) {
                                delay(120L)
                                illuminatedCount = GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT
                                holdProgress.snapTo(1f)
                                completed = true
                                haptics.triggerHoldArmStep(GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT - 1)
                                onArmed()
                            } else {
                                launch {
                                    holdProgress.animateTo(
                                        targetValue = 1f,
                                        animationSpec = tween(
                                            durationMillis = GlacierMotionSpecs.HOLD_TO_ARM_TOTAL_MS.toInt(),
                                            easing = GlacierMotionSpecs.LatchSealEasing,
                                        ),
                                    )
                                }
                                for (step in 0 until GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT) {
                                    delay(GlacierMotionSpecs.HOLD_TO_ARM_CHAR_STEP_MS)
                                    illuminatedCount = step + 1
                                    haptics.triggerHoldArmStep(step)
                                }
                                completed = true
                                onArmed()
                            }
                        }
                        waitForUpOrCancellation()
                        isHolding = false
                        if (!completed) {
                            animJob.cancel()
                            illuminatedCount = 0
                            gestureScope.launch {
                                // Early release springs back silently via GlacierMotion.Snappy
                                holdProgress.animateTo(
                                    targetValue = 0f,
                                    animationSpec = GlacierMotionSpecs.snappySpring(),
                                )
                            }
                        } else {
                            gestureScope.launch {
                                delay(160L)
                                holdProgress.snapTo(0f)
                                illuminatedCount = 0
                            }
                        }
                    }
                }
            }
            .semantics(mergeDescendants = true) {
                testTagsAsResourceId = true
                testTag = testTagId
                role = Role.Button
                contentDescription = accessibleDesc
                if (!enabled) {
                    disabled()
                    stateDescription = "${lockReason ?: "Locked"}. ${recoveryHint.orEmpty()}".trim()
                } else {
                    stateDescription = if (isHolding) {
                        "Arming $illuminatedCount of ${GlacierMotionSpecs.HOLD_TO_ARM_CHAR_COUNT}"
                    } else {
                        "Ready to hold or tap"
                    }
                    // Accessible TalkBack / keyboard / single-click confirmation action
                    onClick(label = "$label ($fpChars)") {
                        haptics.trigger(GlacierHaptic.CONFIRM)
                        onArmed()
                        true
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        // Horizontal tactile progress fill sweep
        if (holdProgress.value > 0.005f) {
            Canvas(modifier = Modifier.matchParentSize()) {
                drawRect(
                    color = fillOverlay,
                    topLeft = Offset.Zero,
                    size = Size(size.width * holdProgress.value.coerceIn(0f, 1f), size.height),
                )
            }
        }

        Row(
            modifier = Modifier.padding(horizontal = 18.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = if (isHolding) "Hold to arm" else label,
                style = type.bodyMediumWeight,
                color = contentFg,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (enabled) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(1.5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    fpChars.forEachIndexed { idx, ch ->
                        val lit = isHolding && idx < illuminatedCount
                        Text(
                            text = ch.toString(),
                            style = type.hash.copy(
                                fontWeight = if (lit) FontWeight.Bold else FontWeight.Normal,
                            ),
                            color = when {
                                lit && (hostDark || onDarkField) -> colors.onAction
                                lit -> colors.signalCore
                                else -> contentFg.copy(alpha = 0.78f)
                            },
                        )
                    }
                }
            }
        }
    }
}

/**
 * Full-bleed dark `glacierField` Verdict Panorama (`ui-v3` `review-1440.png` & `review-1440-dark-cvd.png`).
 *
 * - Light: `#211120` deep dusk-plum sky seamlessly transitioning into `review_contour_field.webp`.
 * - Dark: lifted `#381e31` velvet-plum panorama (`14.06:1` AAA w/ `onGlacierField`) framed by
 *   `1.dp` non-interactive poppy (`#fa9073`) top & bottom horizon rules + `review_contour_field_dark.webp`.
 * - Automatically omits decorative WebP art under High Contrast / `CVD+` / reduced transparency.
 * - For `blocks_approval == true`, replace this band at top level with [HazardSlab] — NEVER nest!
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VerdictBand(
    headline: String,
    summary: String,
    isCaution: Boolean,
    cautionReasons: List<String> = emptyList(),
    certificateSealed: Boolean = false,
    executionIdShort: String? = null,
    provenanceLine: String? = null,
    remainingSeconds: Long = 120L,
    totalSeconds: Long = 120L,
    sealEpoch: Int = 0,
    primaryCtaLabel: String = "Export unsigned payload",
    fingerprint6: String = "39b4f2",
    primaryCtaEnabled: Boolean = false,
    isGarnetLocked: Boolean = false,
    lockReason: String? = null,
    recoveryHint: String? = null,
    onArmPrimaryCta: (() -> Unit)? = null,
    onViewCertificate: (() -> Unit)? = null,
    showContourHorizon: Boolean = true,
    showProvenanceStrip: Boolean = true,
    privacyRedacted: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val outerColors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val bandDesc = if (privacyRedacted) "$headline. Summary redacted for privacy." else "$headline. $summary"

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag("hpm.review.verdict-band", bandDesc),
    ) {
        // Dark lifted glacierField gets crisp 1.dp poppy top accent rule (Fable 5.2 C6)
        if (outerColors.isDark) {
            HorizontalDivider(thickness = 1.dp, color = outerColors.glacier)
        }

        // Render verdict sky subtree with dark-field AAA semantic inks in BOTH Light & Dark schemes
        ProvideDarkFieldGlacierColors {
            val fieldColors = LocalGlacierColors.current
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(outerColors.glacierField)
                    .padding(horizontal = spacing.md, vertical = spacing.xl),
                contentAlignment = Alignment.Center,
            ) {
                val useCompactTitle = maxWidth < 380.dp || headline.length > 22
                Column(
                    modifier = Modifier.widthIn(max = 640.dp).fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(spacing.sm),
                ) {
                    // The Latch signature ring centered calmly above / beside headline
                    if (isCaution) {
                        GlacierStatusGlyphView(glyph = GlacierStatusGlyph.CAUTION, size = 26.dp)
                    } else if (certificateSealed) {
                        TheLatchRing(
                            certificateSealed = true,
                            remainingSeconds = remainingSeconds,
                            totalSeconds = totalSeconds,
                            sealEpoch = sealEpoch,
                            onDarkField = true,
                            size = 34.dp,
                        )
                    }

                    Text(
                        text = headline,
                        style = if (useCompactTitle) type.verdictCompact else type.verdict,
                        color = outerColors.onGlacierField,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.glacierTestTag("hpm.review.verdict-heading", headline, isHeading = true),
                    )

                    Text(
                        text = summary,
                        style = type.bodyLg,
                        color = outerColors.onGlacierField.copy(alpha = 0.86f),
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )

                    val resolvedProvenance = provenanceLine ?: executionIdShort?.let { "Plan $it" }
                    if (!resolvedProvenance.isNullOrBlank()) {
                        Text(
                            text = resolvedProvenance,
                            style = type.hash,
                            color = outerColors.onGlacierField.copy(alpha = 0.68f),
                            textAlign = TextAlign.Center,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }

                    if (isCaution && cautionReasons.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(fieldColors.saffronWash.copy(alpha = 0.92f))
                                .border(1.5.dp, fieldColors.saffronInk, RoundedCornerShape(8.dp))
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            cautionReasons.take(3).forEach { reason ->
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    GlacierStatusGlyphView(
                                        glyph = GlacierStatusGlyph.CAUTION,
                                        size = 14.dp,
                                        contentDesc = null,
                                    )
                                    Text(text = reason, style = type.body, color = fieldColors.saffronInk)
                                }
                            }
                        }
                    }

                    if (onArmPrimaryCta != null || onViewCertificate != null) {
                        Spacer(modifier = Modifier.height(4.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            if (onArmPrimaryCta != null) {
                                HoldToArmButton(
                                    label = primaryCtaLabel,
                                    fingerprint6 = fingerprint6,
                                    enabled = primaryCtaEnabled,
                                    isGarnetLocked = isGarnetLocked,
                                    onDarkField = true,
                                    lockReason = lockReason,
                                    recoveryHint = recoveryHint,
                                    onArmed = onArmPrimaryCta,
                                    testTagId = "hpm.review.hero-arm-cta",
                                )
                            }
                            if (onViewCertificate != null) {
                                Surface(
                                    onClick = onViewCertificate,
                                    shape = RoundedCornerShape(10.dp),
                                    color = outerColors.glacierField,
                                    contentColor = outerColors.onGlacierField,
                                    border = BorderStroke(1.dp, outerColors.onGlacierField.copy(alpha = 0.46f)),
                                    modifier = Modifier
                                        .heightIn(min = 50.dp)
                                        .glacierMinTouchTarget(minHeight = 50.dp)
                                        .glacierTestTag("hpm.review.view-certificate-btn", "View certificate"),
                                ) {
                                    Box(
                                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 12.dp),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Text(
                                            text = "View certificate",
                                            style = type.bodyMediumWeight,
                                            color = outerColors.onGlacierField,
                                            maxLines = 1,
                                            softWrap = false,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Seamless concentric monolith horizon (omitted under HC / CVD+ / reduced transparency)
        if (showContourHorizon) {
            BrandContourHorizon(height = 196.dp)
        } else if (outerColors.isDark) {
            HorizontalDivider(thickness = 1.dp, color = outerColors.glacier)
        }

        if (outerColors.isDark && showContourHorizon && outerColors.showBrandArt) {
            HorizontalDivider(thickness = 1.dp, color = outerColors.glacier.copy(alpha = 0.65f))
        }

        if (showProvenanceStrip) {
            ProtocolProvenanceStrip()
        }
    }
}

/**
 * 4-Sided Garnet Hazard Slab (`SPEC-16 §5.4`).
 *
 * **Garnet Authority Law:** Shown strictly when `blocks_approval == true`. Replaces
 * [VerdictBand] at top level (never nested inside a card). Uses a full 4-sided `2.dp`
 * `garnetInk` border, top `6.dp` 45-degree `garnetMark` hazard hatch, and true regular
 * 8-vertex octagon (`hpm.status.critical`).
 */
@Composable
fun HazardSlab(
    headline: String = "Do not sign.",
    guardCode: String,
    decodedCall: String,
    counterfactualLossDisplay: String,
    explanation: String,
    privacyRedacted: Boolean,
    onOpenStepInScore: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current

    Column(
        modifier = modifier
            .fillMaxWidth()
            .semantics {
                testTagsAsResourceId = true
                testTag = "hpm.review.hazard-slab"
                liveRegion = LiveRegionMode.Assertive
                contentDescription = "Critical hazard blocking approval: $headline $explanation"
            }
            .background(colors.garnetWash)
            .border(2.dp, colors.garnetInk),
    ) {
        // Top 6dp 45-degree Garnet hazard hatch bar
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp),
        ) {
            drawDiagonalHatchRect(
                topLeft = Offset.Zero,
                rectSize = size,
                groundColor = colors.garnetWash,
                stripeColor = colors.garnetMark,
                periodPx = 8.dp.toPx(),
                strokePx = 2.5.dp.toPx(),
                reverseSlope = false,
            )
        }

        Column(
            modifier = Modifier.padding(spacing.md),
            verticalArrangement = Arrangement.spacedBy(spacing.sm),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                GlacierStatusGlyphView(glyph = GlacierStatusGlyph.CRITICAL, size = 24.dp)
                Text(
                    text = headline,
                    style = type.verdict,
                    color = colors.garnetInk,
                    modifier = Modifier.glacierTestTag("hpm.review.verdict-heading", headline, isHeading = true),
                )
            }

            Text(
                text = explanation,
                style = type.bodyLg,
                color = colors.ink,
            )

            // Counterfactual loss readout (Ink Amount Rule)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.surface)
                    .border(1.dp, colors.garnetInk)
                    .padding(horizontal = spacing.sm, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "If signed, you lose:",
                    style = type.bodyMediumWeight,
                    color = colors.garnetInk,
                )
                PrivacyRedactedText(
                    value = counterfactualLossDisplay,
                    redacted = privacyRedacted,
                    style = type.title,
                    accessibleLabel = "Counterfactual loss",
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "Guard $guardCode",
                    style = type.label,
                    color = colors.garnetInk,
                )
                Text(
                    text = decodedCall,
                    style = type.code,
                    color = colors.ink,
                )
            }

            Text(
                text = "Export is locked. Resolve the blocking guard condition and re-simulate before opening your wallet.",
                style = type.body,
                color = colors.garnetInk,
            )

            OutlinedButton(
                onClick = onOpenStepInScore,
                border = BorderStroke(1.5.dp, colors.garnetInk),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.garnetInk),
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.review.open-step-score-btn", "Open step in Score"),
            ) {
                Text(text = "Open step in Score", style = type.bodyMediumWeight)
            }
        }
    }
}

/**
 * SimulationCertificate TTL Meter (`SPEC-16 §5.4`, `NAT-005`).
 *
 * - Rest (`> 20s`): `action` / `ttlFillRest` fill (`ink` in `CVD+`)
 * - Warning (`1..20s`): `saffronMark` fill strictly at `<= 20s` with mandatory `1.5.dp` `saffronInk` outline in Light!
 * - Expired (`0s`): `garnetMark` fill & `"Expired — Do not sign"`
 */
@Composable
fun TtlMeter(
    remainingSeconds: Long,
    totalSeconds: Long,
    modifier: Modifier = Modifier,
    testTagId: String = "hpm.review.ttl-meter",
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val clampedRem = remainingSeconds.coerceAtLeast(0L)
    val safeTotal = totalSeconds.coerceAtLeast(1L)
    val fraction = (clampedRem.toFloat() / safeTotal.toFloat()).coerceIn(0f, 1f)

    val isExpired = clampedRem == 0L
    val isCaution = clampedRem in 1L..GlacierMotionSpecs.LATCH_TTL_SAFFRON_WARNING_S

    val fillColor = when {
        isExpired -> colors.ttlFillExpired
        isCaution -> colors.ttlFillWarn
        else -> if (colors.isCvdPlus) colors.ink else colors.signalInk
    }
    val textColor = when {
        isExpired -> colors.garnetInk
        isCaution -> colors.saffronInk
        else -> colors.ink2
    }
    val labelText = when {
        isExpired -> "Expired \u2014 Do not sign"
        isCaution -> "Expiring in ${GlacierAmountFormatter.formatCountdownSeconds(clampedRem)}"
        else -> "Valid ${GlacierAmountFormatter.formatCountdownSeconds(clampedRem)}"
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag(testTagId, labelText),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "Certificate TTL", style = type.label, color = colors.ink2)
            Text(
                text = labelText,
                style = type.hash,
                color = textColor,
            )
        }
        val trackShape = RoundedCornerShape(3.dp)
        val density = LocalDensity.current
        val cautionOutlineStroke = remember(density) { Stroke(width = with(density) { 1.5.dp.toPx() }) }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(7.dp)
                .clip(trackShape)
                .border(
                    width = if (isCaution && !colors.isDark) 1.5.dp else 1.dp,
                    color = when {
                        isExpired -> colors.garnetInk
                        isCaution && !colors.isDark -> colors.saffronInk
                        else -> colors.lineHair
                    },
                    shape = trackShape,
                ),
        ) {
            drawRect(color = colors.well, size = size)
            val fillWidth = if (isExpired) size.width else size.width * fraction
            if (fillWidth > 0f) {
                drawRect(color = fillColor, size = Size(fillWidth, size.height))
                if (isCaution && !colors.isDark && !colors.isCvdPlus) {
                    drawRect(
                        color = colors.saffronInk,
                        size = Size(fillWidth, size.height),
                        style = cautionOutlineStroke,
                    )
                }
            }
        }
    }
}

/**
 * UI projection of the single authoritative fail-closed 6-state `SignGateState`.
 * Shells NEVER recompute signing eligibility locally (`NAT-002`).
 */
@Immutable
data class SignGateUiModel(
    val isArmed: Boolean,
    val stateName: String,
    val primaryLabel: String,
    val lockReason: String? = null,
    val recoveryHint: String? = null,
    val digestFingerprint6: String? = null,
    val isGarnetAuthority: Boolean = false,
)

/**
 * Single-predicate fail-closed signing CTA (`>= 48.dp` touch target, `GlowArbitrator` compliant).
 * Uses `colors.action` / `colors.onAction` (`#4a1d3e`/`#fcf8f2` Light, `#f7f2eb`/`#150c13` Dark parchment)
 * and ice glow halo (zero coral/ember collision!).
 */
@Composable
fun SignGateButton(
    gate: SignGateUiModel,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    useHoldToArm: Boolean = true,
    testTagId: String = "hpm.review.handoff-wallet-btn",
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val claimant = LocalGlacierGlowClaimant.current
    val activeGlowTarget = LocalGlacierActiveGlowTarget.current
    val targetMatches = activeGlowTarget == null || activeGlowTarget == testTagId
    val hasGlow = gate.isArmed && claimant == GlacierGlowClaimant.ARMED_SIGN && targetMatches

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (useHoldToArm) {
            HoldToArmButton(
                label = gate.primaryLabel,
                fingerprint6 = gate.digestFingerprint6.orEmpty(),
                enabled = gate.isArmed,
                isGarnetLocked = gate.isGarnetAuthority,
                lockReason = gate.lockReason,
                recoveryHint = gate.recoveryHint,
                onArmed = onClick,
                modifier = Modifier.fillMaxWidth(),
                testTagId = testTagId,
            )
            if (gate.isArmed) {
                TextButton(
                    onClick = onClick,
                    modifier = Modifier
                        .align(Alignment.End)
                        .glacierMinTouchTarget()
                        .glacierTestTag("$testTagId.single-press", "Single-press confirm ${gate.primaryLabel}"),
                ) {
                    Text(
                        text = "Single-press confirm",
                        style = type.label,
                        color = colors.ink2,
                    )
                }
            }
        } else {
            val shape = RoundedCornerShape(10.dp)
            val desc = if (gate.isArmed) {
                val planNote = gate.digestFingerprint6?.let { ", plan ID $it" }.orEmpty()
                "${gate.primaryLabel}$planNote"
            } else {
                "${gate.primaryLabel} disabled. ${gate.lockReason.orEmpty()} ${gate.recoveryHint.orEmpty()}".trim()
            }
            Button(
                onClick = onClick,
                enabled = gate.isArmed,
                shape = shape,
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.action,
                    contentColor = colors.onAction,
                    disabledContainerColor = if (gate.isGarnetAuthority) colors.garnetWash else colors.well,
                    disabledContentColor = if (gate.isGarnetAuthority) colors.garnetInk else colors.ink3,
                ),
                border = when {
                    hasGlow && colors.isDark -> BorderStroke(1.5.dp, colors.signalCore)
                    hasGlow -> BorderStroke(1.5.dp, colors.signalInk)
                    !gate.isArmed && gate.isGarnetAuthority -> BorderStroke(1.5.dp, colors.garnetInk)
                    !gate.isArmed -> BorderStroke(1.dp, colors.lineControl)
                    else -> null
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .then(
                        when {
                            hasGlow && !colors.isDark ->
                                Modifier.border(3.dp, colors.signalWash, RoundedCornerShape(13.dp)).padding(2.dp)
                            hasGlow && colors.isDark ->
                                Modifier.shadow(
                                    elevation = 8.dp,
                                    shape = shape,
                                    ambientColor = colors.signalCore,
                                    spotColor = colors.signalCore,
                                )
                            else -> Modifier
                        },
                    )
                    .semantics {
                        testTagsAsResourceId = true
                        testTag = testTagId
                        contentDescription = desc
                        if (!gate.isArmed) {
                            stateDescription = "${gate.lockReason ?: gate.stateName}. ${gate.recoveryHint.orEmpty()}".trim()
                        }
                    },
            ) {
                Text(
                    text = gate.primaryLabel,
                    style = type.bodyMediumWeight,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (!gate.isArmed && (!gate.lockReason.isNullOrBlank() || !gate.recoveryHint.isNullOrBlank())) {
            val message = listOfNotNull(gate.lockReason, gate.recoveryHint)
                .filter { it.isNotBlank() }
                .joinToString(" ")
            Text(
                text = message,
                style = type.label,
                color = if (gate.isGarnetAuthority) colors.garnetInk else colors.ink2,
            )
        }
    }
}

/**
 * Pure integer (zero-float!) logarithmic exit-gap axis mapper matching
 * `hpm_app_core::format::log_exit_gap_position_bps` (`1bp -> 0`, `10bp -> 2500`,
 * `100bp (1%) -> 5000`, `1000bp (10%) -> 7500`, `10000bp (100%) -> 10000`).
 */
object LogExitGapScale {
    const val AXIS_MAX_BPS: Int = 10_000
    val TICK_LABELS: List<String> = listOf("1bp", "10bp", "1%", "10%", "100%")
    val TICK_POSITIONS_BPS: IntArray = intArrayOf(0, 2_500, 5_000, 7_500, 10_000)

    // Exact 91-entry decade LUT matching crates/hpm-app-core/src/format.rs::LOG10_MANTISSA_2500 verbatim
    private val DECADE_LUT: IntArray = intArrayOf(
        0, 103, 198, 285, 365, 440, 510, 576, 638, 697, 753, 806, 856, 904, 951, 995, 1037, 1078, 1118,
        1156, 1193, 1228, 1263, 1296, 1329, 1360, 1391, 1421, 1449, 1478, 1505, 1532, 1558, 1584, 1609,
        1633, 1657, 1680, 1703, 1725, 1747, 1769, 1790, 1811, 1831, 1851, 1870, 1890, 1909, 1927, 1945,
        1963, 1981, 1998, 2015, 2032, 2049, 2065, 2081, 2097, 2113, 2128, 2143, 2158, 2173, 2188, 2202,
        2216, 2230, 2244, 2258, 2271, 2285, 2298, 2311, 2324, 2336, 2349, 2361, 2373, 2386, 2398, 2409,
        2421, 2433, 2444, 2456, 2467, 2478, 2489, 2500,
    )

    /**
     * Maps raw `gapBps` (`0..10_000+`) strictly via integer arithmetic to `0..10_000` ruler bps.
     * Exact 0-bps parity with `hpm_app_core::format::log_exit_gap_position_bps`.
     */
    fun positionBps(gapBps: Int): Int {
        if (gapBps <= 1) return 0
        if (gapBps >= 10_000) return AXIS_MAX_BPS
        val decade: Int
        val mantissa: Long
        when {
            gapBps < 10 -> {
                decade = 0
                mantissa = gapBps.toLong() * 1_000L
            }
            gapBps < 100 -> {
                decade = 1
                mantissa = gapBps.toLong() * 100L
            }
            gapBps < 1_000 -> {
                decade = 2
                mantissa = gapBps.toLong() * 10L
            }
            else -> {
                decade = 3
                mantissa = gapBps.toLong()
            }
        }
        val k = (mantissa / 100L).toInt() // 10..99
        val rem = (mantissa % 100L).toInt()
        val idx = (k - 10).coerceIn(0, 89)
        val lo = DECADE_LUT[idx]
        val hi = DECADE_LUT[idx + 1]
        val interp = lo + ((hi - lo) * rem + 50) / 100
        return (decade * 2_500 + interp).coerceIn(0, AXIS_MAX_BPS)
    }
}

/** Shared column header printing the fixed `1bp | 10bp | 1% | 10% | 100%` log ticks once above tables. */
@Composable
fun LogExitGapAxisHeader(
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        LogExitGapScale.TICK_LABELS.forEach { tick ->
            Text(text = tick, style = type.axisTick, color = colors.ink3)
        }
    }
}

/**
 * **Shared Log Exit-Gap Ruler** (`1bp | 10bp | 1% | 10% | 100%`, replacing broken-axis `GapLens`!).
 *
 * Plots:
 * - Filled circle marker at [gapBps] (solid `lagoonMark` below cap, `saffronMark` with mandatory
 *   `1.5.dp` `saffronInk` outline in Light when near/at cap, `garnetMark` if critical above cap).
 * - Crisp dashed vertical `risk_mandate` cap marker at [mandateCapBps].
 * - Zero dual-scale / zero broken-axis distortion so every row across Review & Fleet compares 1:1.
 */
@Composable
fun LogExitGapRuler(
    gapBps: Int,
    mandateCapBps: Int = 120,
    exitUnavailable: Boolean = false,
    gapPositionBpsOverride: Int? = null,
    mandatePositionBpsOverride: Int? = null,
    compact: Boolean = false,
    localeTag: String = "en-US",
    modifier: Modifier = Modifier,
    testTagId: String = "hpm.review.log-exit-gap-ruler",
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    val gapPosBps = (gapPositionBpsOverride ?: LogExitGapScale.positionBps(gapBps)).coerceIn(0, LogExitGapScale.AXIS_MAX_BPS)
    val capPosBps = (mandatePositionBpsOverride ?: LogExitGapScale.positionBps(mandateCapBps)).coerceIn(0, LogExitGapScale.AXIS_MAX_BPS)
    val gapFrac = gapPosBps.toFloat() / LogExitGapScale.AXIS_MAX_BPS.toFloat()
    val capFrac = capPosBps.toFloat() / LogExitGapScale.AXIS_MAX_BPS.toFloat()

    val isCritical = !exitUnavailable && gapBps > mandateCapBps * 2
    val isCaution = !exitUnavailable && !isCritical && gapBps >= (mandateCapBps * 7) / 10
    val dotFill = when {
        exitUnavailable -> colors.ink3
        isCritical -> colors.garnetMark
        isCaution -> colors.saffronMark
        else -> colors.lagoonMark
    }
    val dotStroke = when {
        exitUnavailable -> colors.ink2
        isCritical -> colors.garnetInk
        isCaution && !colors.isDark -> colors.saffronInk
        isCaution -> colors.saffronInk
        else -> colors.lagoonInk
    }

    val desc = if (exitUnavailable) {
        "Exit gap unavailable on shared 1bp to 100% log scale"
    } else {
        "Exit gap ${GlacierAmountFormatter.formatBps(gapBps.toLong(), localeTag)} versus mandate cap ${mandateCapBps} bps on 1bp to 100% log ruler"
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag(testTagId, desc),
        verticalArrangement = Arrangement.spacedBy(if (compact) 2.dp else 4.dp),
    ) {
        if (!compact) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (exitUnavailable) {
                        "Exit unavailable"
                    } else {
                        "Exit gap ${GlacierAmountFormatter.formatBps(gapBps.toLong(), localeTag)}"
                    },
                    style = type.label,
                    color = when {
                        exitUnavailable -> colors.saffronInk
                        isCritical -> colors.garnetInk
                        isCaution -> colors.saffronInk
                        else -> colors.ink2
                    },
                )
                Text(
                    text = "Mandate cap ${GlacierAmountFormatter.formatBps(mandateCapBps.toLong(), localeTag)}",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }
        }

        val density = LocalDensity.current
        val capDashEffect = remember(density) {
            PathEffect.dashPathEffect(
                floatArrayOf(with(density) { 3.dp.toPx() }, with(density) { 2.dp.toPx() }),
                0f,
            )
        }
        val dotOutlineStroke = remember(density, isCaution, colors.isDark) {
            val widthPx = with(density) { if (isCaution && !colors.isDark) 1.5.dp.toPx() else 1.2.dp.toPx() }
            Stroke(width = widthPx)
        }

        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(if (compact) 16.dp else 22.dp),
        ) {
            val padX = 5.dp.toPx()
            val span = (size.width - padX * 2f).coerceAtLeast(1f)
            val cy = size.height * 0.5f

            // Shared baseline rule
            drawLine(
                color = colors.lineControl.copy(alpha = 0.55f),
                start = Offset(padX, cy),
                end = Offset(padX + span, cy),
                strokeWidth = 1.dp.toPx(),
            )

            // Five decade ticks (1bp | 10bp | 1% | 10% | 100%)
            val tickH = if (compact) 3.dp.toPx() else 4.5.dp.toPx()
            for (tickBps in LogExitGapScale.TICK_POSITIONS_BPS) {
                val tx = padX + span * (tickBps.toFloat() / LogExitGapScale.AXIS_MAX_BPS.toFloat())
                drawLine(
                    color = colors.lineHair,
                    start = Offset(tx, cy - tickH),
                    end = Offset(tx, cy + tickH),
                    strokeWidth = 1.dp.toPx(),
                )
            }

            // Shaded span from 1bp up to observed gap
            if (!exitUnavailable && gapPosBps > 0) {
                val gx = padX + span * gapFrac
                drawLine(
                    color = dotFill.copy(alpha = 0.45f),
                    start = Offset(padX, cy),
                    end = Offset(gx, cy),
                    strokeWidth = if (compact) 2.5.dp.toPx() else 3.dp.toPx(),
                    cap = StrokeCap.Round,
                )
            }

            // Dashed vertical `risk_mandate` cap marker (`╎`)
            val capX = padX + span * capFrac
            drawLine(
                color = colors.ink,
                start = Offset(capX, 1.dp.toPx()),
                end = Offset(capX, size.height - 1.dp.toPx()),
                strokeWidth = 1.5.dp.toPx(),
                pathEffect = capDashEffect,
            )

            // Gap position marker (`●`) — hollow ring if exit unavailable
            if (!exitUnavailable) {
                val gx = padX + span * gapFrac
                val r = if (compact) 3.8.dp.toPx() else 4.8.dp.toPx()
                val center = Offset(gx, cy)
                drawCircle(color = dotFill, radius = r, center = center)
                // Mandatory 1.5.dp saffronInk stroke in Light mode for saffronMark markers
                drawCircle(color = dotStroke, radius = r, center = center, style = dotOutlineStroke)
            }
        }

        if (!compact) {
            LogExitGapAxisHeader()
        }
    }
}

/**
 * Dual-Valuation Comparator paired with the **Shared Log Exit-Gap Ruler** (`1bp–100%`).
 *
 * Replaces the legacy broken-axis `GapLens` zoom box (`Fable 5.2 Sample 2 P0`) while keeping
 * pixel-snapped Firn (accounting mark) stipple, solid Ice (realizable exit), and explicit
 * `"Exit unavailable"` honesty rule.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FirnIceBar(
    markDisplay: String,
    realizableDisplay: String,
    gapBps: Int,
    realizableRatioBps: Int,
    exitUnavailable: Boolean,
    privacyRedacted: Boolean,
    mandateCapBps: Int = 120,
    gapPositionBpsOverride: Int? = null,
    localeTag: String = "en-US",
    title: String = "Mark vs Realizable exit",
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val fontScale = LocalDensity.current.fontScale
    val reflow = GlacierTypographyDefaults.requiresVerticalReflow(fontScale)

    val safeRatio = (realizableRatioBps.coerceIn(0, 10_000)) / 10_000f

    val firnIceSemanticDesc = if (privacyRedacted) {
        "$title. Monetary amounts redacted. Exit gap $gapBps bps."
    } else {
        "$title. Accounting mark $markDisplay, realizable exit ${if (exitUnavailable) "unavailable" else realizableDisplay}, gap $gapBps bps."
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag(
                "hpm.review.firn-ice-comparator",
                firnIceSemanticDesc,
            ),
        verticalArrangement = Arrangement.spacedBy(spacing.xs),
    ) {
        if (reflow) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(text = "Realizable exit", style = type.label, color = colors.ink2)
                PrivacyRedactedText(
                    value = if (exitUnavailable) "Exit unavailable" else realizableDisplay,
                    redacted = privacyRedacted && !exitUnavailable,
                    style = type.figure,
                )
                Text(text = "Accounting mark", style = type.label, color = colors.ink3)
                PrivacyRedactedText(
                    value = markDisplay,
                    redacted = privacyRedacted,
                    style = type.title,
                )
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Bottom,
            ) {
                Column {
                    Text(text = "Realizable exit", style = type.label, color = colors.ink2)
                    PrivacyRedactedText(
                        value = if (exitUnavailable) "Exit unavailable" else realizableDisplay,
                        redacted = privacyRedacted && !exitUnavailable,
                        style = type.figure,
                    )
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text(text = "Accounting mark", style = type.label, color = colors.ink3)
                    PrivacyRedactedText(
                        value = markDisplay,
                        redacted = privacyRedacted,
                        style = type.title,
                    )
                }
            }
        }

        // Accounting mark baseline (100%, pixel-snapped stipple >= 14dp)
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(14.dp)
                .clip(RoundedCornerShape(3.dp))
                .border(1.dp, colors.lineControl, RoundedCornerShape(3.dp)),
        ) {
            drawFirnStippleRect(
                topLeft = Offset.Zero,
                rectSize = size,
                baseColor = colors.surface,
                dotColor = colors.dotGridInk,
                cellSizePx = 6.dp.toPx(),
                dotRadiusPx = 1.1.dp.toPx(),
            )
        }

        // Solid realizable bar + diagonal exit friction hatch
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(16.dp)
                .clip(RoundedCornerShape(3.dp))
                .border(1.dp, colors.lineHair, RoundedCornerShape(3.dp)),
        ) {
            if (exitUnavailable) {
                drawDiagonalHatchRect(
                    topLeft = Offset.Zero,
                    rectSize = size,
                    groundColor = colors.well,
                    stripeColor = colors.ink3,
                    periodPx = 7.dp.toPx(),
                    strokePx = 1.5.dp.toPx(),
                    reverseSlope = true,
                )
            } else {
                val iceWidth = size.width * safeRatio
                drawRect(
                    color = colors.lagoonMark,
                    topLeft = Offset.Zero,
                    size = Size(iceWidth, size.height),
                )
                val gapWidth = (size.width - iceWidth).coerceAtLeast(0f)
                if (gapWidth > 0.5f) {
                    drawDiagonalHatchRect(
                        topLeft = Offset(iceWidth, 0f),
                        rectSize = Size(gapWidth, size.height),
                        groundColor = colors.well,
                        stripeColor = colors.ink3,
                        periodPx = 6.dp.toPx(),
                        strokePx = 1.4.dp.toPx(),
                        reverseSlope = true,
                    )
                }
                drawLine(
                    color = colors.lagoonInk,
                    start = Offset(iceWidth, 0f),
                    end = Offset(iceWidth, size.height),
                    strokeWidth = 1.5.dp.toPx(),
                )
            }
        }

        // Shared Log Exit-Gap Ruler (replaces legacy broken-axis GapLens!)
        LogExitGapRuler(
            gapBps = gapBps,
            mandateCapBps = mandateCapBps,
            exitUnavailable = exitUnavailable,
            gapPositionBpsOverride = gapPositionBpsOverride,
            compact = false,
            localeTag = localeTag,
            testTagId = "hpm.review.log-exit-gap-ruler",
        )
    }
}

/**
 * **3-Segment Strata Return Microbar** around a fixed zero tick (`Fable 5.2 Sample 2 P1`).
 *
 * Replaces the legacy 6-texture `StrataCompositionBar`:
 * 1. Left of zero: **costs / fees / borrow drag** (`emberMark` hatch).
 * 2. Right of zero: **earned return** (native yield + swap fees, solid `lagoonMark`).
 * 3. Right of earned: **hollow incentives** (protocol emissions, hollow outlined `lilacInk`).
 *
 * Strictly omits any segment narrower than `2.dp` so sub-pixel slivers never create visual noise!
 */
@Composable
fun StrataReturnMicrobar(
    costBps: Int,
    earnedBps: Int,
    incentiveBps: Int,
    maxScaleBps: Int = 5_000,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val density = LocalDensity.current
    val incentiveStroke = remember(density) { Stroke(width = with(density) { 1.2.dp.toPx() }) }
    val safeMax = maxScaleBps.coerceAtLeast(100).toFloat()
    val safeCost = costBps.coerceAtLeast(0)
    val safeEarned = earnedBps.coerceAtLeast(0)
    val safeIncentive = incentiveBps.coerceAtLeast(0)

    Canvas(
        modifier = modifier
            .width(132.dp)
            .height(12.dp)
            .clip(RoundedCornerShape(2.dp))
            .background(colors.well)
            .border(1.dp, colors.lineHair, RoundedCornerShape(2.dp))
            .glacierTestTag(
                "hpm.strata.return-microbar",
                "Return microbar: costs $safeCost bps, earned $safeEarned bps, incentives $safeIncentive bps",
            ),
    ) {
        val minSliverPx = 2.dp.toPx()
        val zeroX = size.width * 0.30f
        val leftSpan = zeroX
        val rightSpan = size.width - zeroX

        // Segment 1 (left of zero): costs / fees / debt drag
        val costW = leftSpan * (safeCost / safeMax).coerceIn(0f, 1f)
        if (costW >= minSliverPx) {
            drawDiagonalHatchRect(
                topLeft = Offset(zeroX - costW, 0f),
                rectSize = Size(costW, size.height),
                groundColor = colors.emberWash,
                stripeColor = colors.emberMark,
                periodPx = 4.dp.toPx(),
                strokePx = 1.2.dp.toPx(),
                reverseSlope = true,
            )
        }

        // Segment 2 (right of zero): solid earned yield + swap fees
        val earnedW = rightSpan * (safeEarned / safeMax).coerceIn(0f, 1f)
        val renderedEarnedW = if (earnedW >= minSliverPx) earnedW else 0f
        if (renderedEarnedW > 0f) {
            drawRect(
                color = colors.lagoonMark,
                topLeft = Offset(zeroX, 0f),
                size = Size(renderedEarnedW, size.height),
            )
        }

        // Segment 3 (right of earned): hollow outlined protocol incentives
        val remainingRight = (rightSpan - renderedEarnedW).coerceAtLeast(0f)
        val incentiveW = (rightSpan * (safeIncentive / safeMax).coerceIn(0f, 1f)).coerceAtMost(remainingRight)
        if (incentiveW >= minSliverPx) {
            val inset = 1.dp.toPx()
            val topLeft = Offset(zeroX + renderedEarnedW, inset * 0.5f)
            val rectSize = Size(incentiveW, (size.height - inset).coerceAtLeast(1f))
            drawRect(color = colors.surface, topLeft = topLeft, size = rectSize)
            drawRect(
                color = colors.lilacInk,
                topLeft = topLeft,
                size = rectSize,
                style = incentiveStroke,
            )
        }

        // Fixed zero baseline tick
        drawLine(colors.ink, Offset(zeroX, 0f), Offset(zeroX, size.height), 1.4.dp.toPx())
    }
}

/**
 * Crisp Canvas-drawn `●○` threshold pips + shelf-life progress bar for Safe multi-sig
 * `CollectingSignatures` state (`Fable 5.2 C4`). Zero emoji / Unicode pictographs.
 */
@Composable
fun MultiSigSignaturePips(
    signedCount: Int,
    threshold: Int,
    shelfLifeRemainingSeconds: Long,
    shelfLifeTotalSeconds: Long = 86_400L,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val density = LocalDensity.current
    val signedPipStroke = remember(density) { Stroke(width = with(density) { 1.2.dp.toPx() }) }
    val pendingPipStroke = remember(density) { Stroke(width = with(density) { 1.4.dp.toPx() }) }
    val expiringBarStroke = remember(density) { Stroke(width = with(density) { 1.5.dp.toPx() }) }
    val safeThreshold = threshold.coerceAtLeast(1)
    val safeSigned = signedCount.coerceIn(0, safeThreshold)
    val shelfFrac = (shelfLifeRemainingSeconds.coerceAtLeast(0L).toFloat() /
        shelfLifeTotalSeconds.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
    val isExpiring = shelfLifeRemainingSeconds in 1L..3_600L
    val isExpired = shelfLifeRemainingSeconds <= 0L

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag(
                "hpm.signing.multisig-pips",
                "$safeSigned of $safeThreshold co-signer signatures collected",
            ),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Canvas(
                    modifier = Modifier
                        .width((safeThreshold * 18).coerceAtMost(144).dp)
                        .height(14.dp),
                ) {
                    val step = 16.dp.toPx()
                    val r = 5.dp.toPx()
                    val cy = size.height * 0.5f
                    for (i in 0 until safeThreshold.coerceAtMost(8)) {
                        val cx = r + 1.dp.toPx() + i * step
                        val center = Offset(cx, cy)
                        if (i < safeSigned) {
                            drawCircle(color = colors.lagoonMark, radius = r, center = center)
                            drawCircle(color = colors.lagoonInk, radius = r, center = center, style = signedPipStroke)
                        } else {
                            drawCircle(color = colors.surface, radius = r, center = center)
                            drawCircle(color = colors.lineControl, radius = r, center = center, style = pendingPipStroke)
                        }
                    }
                }
                Text(
                    text = "$safeSigned of $safeThreshold signed",
                    style = type.bodyMediumWeight,
                    color = if (safeSigned >= safeThreshold) colors.lagoonInk else colors.ink,
                )
            }
            Text(
                text = if (isExpired) {
                    "Shelf-life expired"
                } else {
                    "Shelf ${GlacierAmountFormatter.formatCountdownSeconds(shelfLifeRemainingSeconds)}"
                },
                style = type.axisTick,
                color = when {
                    isExpired -> colors.garnetInk
                    isExpiring -> colors.saffronInk
                    else -> colors.ink3
                },
            )
        }
        val barShape = RoundedCornerShape(3.dp)
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
                .clip(barShape)
                .border(
                    width = if (isExpiring && !colors.isDark) 1.5.dp else 1.dp,
                    color = when {
                        isExpired -> colors.garnetInk
                        isExpiring -> colors.saffronInk
                        else -> colors.lineHair
                    },
                    shape = barShape,
                ),
        ) {
            drawRect(colors.well, Offset.Zero, size)
            val fillColor = when {
                isExpired -> colors.garnetMark
                isExpiring -> colors.saffronMark
                safeSigned >= safeThreshold -> colors.lagoonMark
                else -> colors.signalInk
            }
            val fillW = size.width * shelfFrac
            if (fillW > 0f) {
                drawRect(fillColor, Offset.Zero, Size(fillW, size.height))
                if (isExpiring && !colors.isDark) {
                    drawRect(colors.saffronInk, Offset.Zero, Size(fillW, size.height), style = expiringBarStroke)
                }
            }
        }
    }
}

/**
 * Interactive **Still Water** banner chip shown when `FleetScreen` freezes row reorders
 * during touch/scroll (`"N moves pending"` — tap to settle immediately via `spring(1.0f, 304.6f)`).
 */
@Composable
fun StillWaterPendingPill(
    pendingMoveCount: Int,
    onSettleNow: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val label = if (pendingMoveCount == 1) "1 move pending \u00b7 Tap to settle" else "$pendingMoveCount moves pending \u00b7 Tap to settle"
    Surface(
        onClick = onSettleNow,
        shape = RoundedCornerShape(999.dp),
        color = colors.signalWash,
        border = BorderStroke(1.5.dp, colors.signalInk),
        modifier = modifier
            .glacierMinTouchTarget()
            .glacierTestTag("hpm.fleet.still-water-pill", label),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            GlacierStatusGlyphView(glyph = GlacierStatusGlyph.AWAITING_APPROVAL, size = 14.dp, contentDesc = null)
            Text(text = label, style = type.label, color = colors.signalInk)
        }
    }
}

/**
 * Tonal loading skeleton respecting the mandatory **`250ms` shimmer delay** + `180ms` fade-in
 * (`GlacierMotionSpecs.MIN_SHIMMER_DELAY_MS`) so sub-250ms local REVM sims never flash placeholders.
 */
@Composable
fun DelayedShimmerBar(
    isLoading: Boolean,
    modifier: Modifier = Modifier,
    height: Dp = 14.dp,
) {
    val colors = LocalGlacierColors.current
    val motionConfig = LocalGlacierMotionConfig.current
    val visibilityAlpha = remember { Animatable(0f) }
    val phase = remember { Animatable(motionConfig.frozenPhase ?: 0f) }

    LaunchedEffect(isLoading, motionConfig.reducedMotion, motionConfig.frozenPhase) {
        if (!isLoading) {
            visibilityAlpha.snapTo(0f)
            return@LaunchedEffect
        }
        if (motionConfig.frozenPhase != null) {
            visibilityAlpha.snapTo(1f)
            phase.snapTo(motionConfig.frozenPhase.coerceIn(0f, 1f))
            return@LaunchedEffect
        }
        delay(GlacierMotionSpecs.MIN_SHIMMER_DELAY_MS)
        visibilityAlpha.animateTo(1f, animationSpec = tween(GlacierMotionSpecs.SHIMMER_FADE_IN_MS))
        if (!motionConfig.reducedMotion) {
            while (true) {
                phase.snapTo(0f)
                phase.animateTo(1f, animationSpec = tween(1_200))
            }
        }
    }

    if (visibilityAlpha.value > 0.01f) {
        Canvas(
            modifier = modifier
                .fillMaxWidth()
                .height(height)
                .alpha(visibilityAlpha.value)
                .clip(RoundedCornerShape(4.dp)),
        ) {
            drawGlacierShimmerRect(
                topLeft = Offset.Zero,
                rectSize = size,
                wellColor = colors.well,
                highlightColor = colors.surface,
                phase = phase.value,
                reducedMotion = motionConfig.reducedMotion,
            )
        }
    }
}

/** Node descriptor for [RailMapCanvas] emitted by `hpm-app-core::RailMapSlice`. */
@Immutable
data class RailMapNodeUi(
    val stepId: String,
    val label: String,
    val chainLabel: String,
    val laneIndex: Int,
    val columnIndex: Int,
    val glyph: GlacierStatusGlyph,
    val isBridgeBoundary: Boolean = false,
    val bundleId: String? = null,
    val summary: String = "",
)

/** Edge descriptor for [RailMapCanvas]. */
@Immutable
data class RailMapEdgeUi(
    val fromStepId: String,
    val toStepId: String,
    val isAsyncBridge: Boolean = false,
)

/** Atomic bundle bracket descriptor (`ATOMIC · WEIROLL`). */
@Immutable
data class RailMapBundleUi(
    val bundleId: String,
    val label: String,
    val laneIndex: Int,
    val startColumn: Int,
    val endColumn: Int,
)

private class CompiledRailMapGraph(
    val edgeFromIdx: IntArray,
    val edgeToIdx: IntArray,
    val edgeIsAsync: BooleanArray,
    val edgeCount: Int,
    val nodeCenterX: FloatArray,
    val nodeCenterY: FloatArray,
)

private fun compileRailMapGraph(
    nodes: List<RailMapNodeUi>,
    edges: List<RailMapEdgeUi>,
): CompiledRailMapGraph {
    val idToIndex = HashMap<String, Int>((nodes.size * 4) / 3 + 1)
    for (i in nodes.indices) {
        idToIndex[nodes[i].stepId] = i
    }
    val edgeFromIdx = IntArray(edges.size)
    val edgeToIdx = IntArray(edges.size)
    val edgeIsAsync = BooleanArray(edges.size)
    var validCount = 0
    for (edge in edges) {
        val fromIdx = idToIndex[edge.fromStepId] ?: continue
        val toIdx = idToIndex[edge.toStepId] ?: continue
        edgeFromIdx[validCount] = fromIdx
        edgeToIdx[validCount] = toIdx
        edgeIsAsync[validCount] = edge.isAsyncBridge
        validCount += 1
    }
    return CompiledRailMapGraph(
        edgeFromIdx = edgeFromIdx,
        edgeToIdx = edgeToIdx,
        edgeIsAsync = edgeIsAsync,
        edgeCount = validCount,
        nodeCenterX = FloatArray(nodes.size),
        nodeCenterY = FloatArray(nodes.size),
    )
}

@Composable
private fun RailMapZoomHeader(
    zoomProvider: () -> Float,
    onResetView: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val zoomPct by remember(zoomProvider) { derivedStateOf { (zoomProvider() * 100f).toInt() } }
    val isCompact by remember(zoomProvider) { derivedStateOf { zoomProvider() < 0.5f } }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val semanticHint = if (isCompact) "Compact silhouette" else "Full labels"
        Text(
            text = "Route DAG $zoomPct% \u00b7 $semanticHint",
            style = type.axisTick,
            color = colors.ink2,
        )
        OutlinedButton(
            onClick = onResetView,
            border = BorderStroke(1.dp, colors.lineControl),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            modifier = Modifier
                .glacierMinTouchTarget()
                .glacierTestTag("hpm.railmap.reset-zoom-btn", "Reset Rail Map zoom"),
        ) {
            Text("Reset view", style = type.label, color = colors.ink)
        }
    }
}

/**
 * Hardware-accelerated Execution Rail Map DAG (`SPEC-16 §5.3`).
 *
 * Supports pinch-to-zoom and drag-pan via `detectTransformGestures`, whisper-tinted
 * chain swimlanes, atomic corner-tick brackets, 45-degree async bridge diamonds,
 * a strict `>= 11.sp` semantic zoom floor (labels hidden when `zoom < 0.5f`), and
 * accessible `>= 48.dp` node selectors exposing `hpm.railmap.node.<step_id>`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RailMapCanvas(
    lanes: List<String>,
    nodes: List<RailMapNodeUi>,
    edges: List<RailMapEdgeUi>,
    bundles: List<RailMapBundleUi>,
    selectedStepId: String?,
    onSelectStep: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val claimant = LocalGlacierGlowClaimant.current
    val density = LocalDensity.current

    // Pre-index node->edge endpoints once when topology changes (zero HashMap lookups or Offset boxing in DrawScope).
    val compiledGraph = remember(nodes, edges) { compileRailMapGraph(nodes, edges) }

    // Hoist reusable batched Paths and Strokes out of DrawScope (zero pan/zoom allocs; O(1) GPU commands for bundles & edges).
    val diamondPath = remember { Path() }
    val bundlesPath = remember { Path() }
    val syncEdgesPath = remember { Path() }
    val asyncEdgesPath = remember { Path() }
    val syncDotsPath = remember { Path() }
    val asyncDotsPath = remember { Path() }
    val stroke12 = remember(density) { Stroke(width = with(density) { 1.2.dp.toPx() }) }
    val stroke14 = remember(density) { Stroke(width = with(density) { 1.4.dp.toPx() }) }
    val stroke15 = remember(density) { Stroke(width = with(density) { 1.5.dp.toPx() }) }
    val stroke20 = remember(density) { Stroke(width = with(density) { 2.dp.toPx() }) }

    var zoom by remember { mutableFloatStateOf(1.0f) }
    var panOffset by remember { mutableStateOf(Offset.Zero) }
    // Isolate zoom threshold flips so 120 Hz pinch/pan gestures never recompose the N-node FlowRow below.
    val isCompactSilhouette by remember { derivedStateOf { zoom < 0.5f } }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(spacing.sm),
    ) {
        RailMapZoomHeader(
            zoomProvider = { zoom },
            onResetView = {
                zoom = 1.0f
                panOffset = Offset.Zero
            },
        )

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(240.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(colors.surface)
                .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(8.dp))
                .glacierTestTag("hpm.railmap.canvas", "Execution Rail Map DAG with ${nodes.size} steps")
                .pointerInput(Unit) {
                    detectTransformGestures { _, pan, gestureZoom, _ ->
                        zoom = (zoom * gestureZoom).coerceIn(0.38f, 2.2f)
                        panOffset = Offset(
                            x = (panOffset.x + pan.x).coerceIn(-600f, 600f),
                            y = (panOffset.y + pan.y).coerceIn(-300f, 300f),
                        )
                    }
                },
        ) {
            Canvas(modifier = Modifier.matchParentSize()) {
                val currentZoom = zoom
                val currentPan = panOffset
                val laneCount = lanes.size.coerceAtLeast(1)
                val baseLaneH = (size.height / laneCount) * currentZoom
                val baseColW = 112.dp.toPx() * currentZoom
                val nodeW = 72.dp.toPx() * currentZoom
                val nodeH = 34.dp.toPx() * currentZoom
                val halfNodeW = nodeW * 0.5f
                val halfNodeH = nodeH * 0.5f
                val leftPad = 24.dp.toPx() * currentZoom + currentPan.x
                val topPad = currentPan.y
                val hairlinePx = 1.dp.toPx()

                for (laneIdx in 0 until laneCount) {
                    val yTop = topPad + laneIdx * baseLaneH
                    drawRect(
                        color = if (laneIdx % 2 == 0) colors.laneTintA else colors.laneTintB,
                        topLeft = Offset(0f, yTop),
                        size = Size(size.width, baseLaneH),
                    )
                    if (laneIdx > 0) {
                        drawLine(
                            color = colors.lineHair,
                            start = Offset(0f, yTop),
                            end = Offset(size.width, yTop),
                            strokeWidth = hairlinePx,
                        )
                    }
                }

                val centerX = compiledGraph.nodeCenterX
                val centerY = compiledGraph.nodeCenterY
                for (i in nodes.indices) {
                    val node = nodes[i]
                    centerX[i] = leftPad + node.columnIndex * baseColW + halfNodeW
                    centerY[i] = topPad + (node.laneIndex + 0.5f) * baseLaneH
                }

                if (bundles.isNotEmpty()) {
                    val pad8 = 8.dp.toPx() * currentZoom
                    val bracketHalfH = nodeH * 0.78f
                    bundlesPath.rewind()
                    for (bundle in bundles) {
                        val x0 = leftPad + bundle.startColumn * baseColW - pad8
                        val x1 = leftPad + bundle.endColumn * baseColW + nodeW + pad8
                        val cy = topPad + (bundle.laneIndex + 0.5f) * baseLaneH
                        val y0 = cy - bracketHalfH
                        val y1 = cy + bracketHalfH
                        bundlesPath.moveTo(x0 + pad8, y0)
                        bundlesPath.lineTo(x0, y0)
                        bundlesPath.lineTo(x0, y1)
                        bundlesPath.lineTo(x0 + pad8, y1)
                        bundlesPath.moveTo(x1 - pad8, y0)
                        bundlesPath.lineTo(x1, y0)
                        bundlesPath.lineTo(x1, y1)
                        bundlesPath.lineTo(x1 - pad8, y1)
                    }
                    drawPath(bundlesPath, color = colors.lineControl, style = stroke14)
                }

                val edgeCount = compiledGraph.edgeCount
                if (edgeCount > 0) {
                    val fromIndices = compiledGraph.edgeFromIdx
                    val toIndices = compiledGraph.edgeToIdx
                    val asyncFlags = compiledGraph.edgeIsAsync
                    val portR = 2.6.dp.toPx()
                    var hasSync = false
                    var hasAsync = false
                    syncEdgesPath.rewind()
                    asyncEdgesPath.rewind()
                    syncDotsPath.rewind()
                    asyncDotsPath.rewind()

                    for (e in 0 until edgeCount) {
                        val fi = fromIndices[e]
                        val ti = toIndices[e]
                        val sx = centerX[fi] + halfNodeW
                        val sy = centerY[fi]
                        val ex = centerX[ti] - halfNodeW
                        val ey = centerY[ti]
                        val edgePath: Path
                        val dotPath: Path
                        if (asyncFlags[e]) {
                            hasAsync = true
                            edgePath = asyncEdgesPath
                            dotPath = asyncDotsPath
                        } else {
                            hasSync = true
                            edgePath = syncEdgesPath
                            dotPath = syncDotsPath
                        }
                        edgePath.moveTo(sx, sy)
                        if (abs(sy - ey) < 1f) {
                            edgePath.lineTo(ex, ey)
                        } else {
                            val midX = (sx + ex) * 0.5f
                            edgePath.lineTo(midX, sy)
                            edgePath.lineTo(midX, ey)
                            edgePath.lineTo(ex, ey)
                        }
                        dotPath.addOval(Rect(sx - portR, sy - portR, sx + portR, sy + portR))
                        dotPath.addOval(Rect(ex - portR, ey - portR, ex + portR, ey + portR))
                    }
                    if (hasSync) {
                        drawPath(syncEdgesPath, color = colors.lineControl, style = stroke14)
                        drawPath(syncDotsPath, color = colors.lineControl)
                    }
                    if (hasAsync) {
                        drawPath(asyncEdgesPath, color = colors.signalInk, style = stroke14)
                        drawPath(asyncDotsPath, color = colors.signalInk)
                    }
                }

                val diamondR = 18.dp.toPx() * currentZoom
                val cornerPx = 10.dp.toPx() * currentZoom
                val corner = CornerRadius(cornerPx, cornerPx)
                val nodeSize = Size(nodeW, nodeH)
                val dotR = 4.dp.toPx() * currentZoom.coerceAtLeast(0.75f)

                for (i in nodes.indices) {
                    val node = nodes[i]
                    val cx = centerX[i]
                    val cy = centerY[i]
                    val center = Offset(cx, cy)
                    val isSelected = node.stepId == selectedStepId
                    val isLiveGlowing = node.glyph == GlacierStatusGlyph.LIVE &&
                        claimant == GlacierGlowClaimant.LIVE_NODE
                    val strokeColor = when {
                        node.glyph == GlacierStatusGlyph.CRITICAL -> colors.garnetInk
                        isLiveGlowing -> colors.signalCore
                        isSelected -> colors.signalInk
                        node.glyph == GlacierStatusGlyph.FINAL_SEALED || node.glyph == GlacierStatusGlyph.SUCCEEDED -> colors.lagoonInk
                        node.glyph == GlacierStatusGlyph.CAUTION -> colors.saffronInk
                        else -> colors.lineControl
                    }
                    val fillColor = when {
                        node.glyph == GlacierStatusGlyph.CRITICAL -> colors.garnetWash
                        isSelected -> colors.signalWash
                        else -> colors.raised
                    }
                    val nodeStroke = if (isSelected || isLiveGlowing) stroke20 else stroke12

                    if (node.isBridgeBoundary) {
                        diamondPath.rewind()
                        diamondPath.moveTo(cx, cy - diamondR)
                        diamondPath.lineTo(cx + diamondR, cy)
                        diamondPath.lineTo(cx, cy + diamondR)
                        diamondPath.lineTo(cx - diamondR, cy)
                        diamondPath.close()
                        drawPath(diamondPath, color = fillColor)
                        drawPath(diamondPath, color = strokeColor, style = nodeStroke)
                    } else {
                        val topLeft = Offset(cx - halfNodeW, cy - halfNodeH)
                        drawRoundRect(
                            color = fillColor,
                            topLeft = topLeft,
                            size = nodeSize,
                            cornerRadius = corner,
                        )
                        drawRoundRect(
                            color = strokeColor,
                            topLeft = topLeft,
                            size = nodeSize,
                            cornerRadius = corner,
                            style = nodeStroke,
                        )
                    }
                    val dotColor = when (node.glyph) {
                        GlacierStatusGlyph.LIVE -> colors.signalCore
                        GlacierStatusGlyph.SUCCEEDED,
                        GlacierStatusGlyph.FINAL_SEALED,
                        GlacierStatusGlyph.BRIDGE_FINALIZED,
                        -> colors.lagoonInk
                        GlacierStatusGlyph.CAUTION -> colors.saffronMark
                        GlacierStatusGlyph.CRITICAL -> colors.garnetInk
                        GlacierStatusGlyph.FAILED -> colors.emberInk
                        else -> colors.ink2
                    }
                    drawCircle(dotColor, radius = dotR, center = center)
                    // Mandatory Light-mode 1.5.dp outlines on signalCore & saffronMark
                    if (!colors.isDark && node.glyph == GlacierStatusGlyph.CAUTION) {
                        drawCircle(colors.saffronInk, radius = dotR, center = center, style = stroke15)
                    } else if (!colors.isDark && node.glyph == GlacierStatusGlyph.LIVE) {
                        drawCircle(colors.signalInk, radius = dotR, center = center, style = stroke15)
                    }
                }
            }

            Column(
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                lanes.forEachIndexed { idx, laneName ->
                    Text(
                        text = "${idx + 1}. $laneName",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
            }
        }

        if (bundles.isNotEmpty()) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                bundles.forEach { bundle ->
                    StatusPill(
                        glyph = GlacierStatusGlyph.ATOMIC_BUNDLE,
                        label = bundle.label,
                        tone = GlacierPillTone.NEUTRAL,
                        testTagId = "hpm.railmap.bundle.${bundle.bundleId}",
                    )
                }
            }
        }

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            nodes.forEach { node ->
                val selected = node.stepId == selectedStepId
                val chipShape = RoundedCornerShape(8.dp)
                Row(
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .clip(chipShape)
                        .background(if (selected) colors.signalWash else colors.surface)
                        .border(
                            width = if (selected) 1.5.dp else colors.controlBorderWidthDp.dp,
                            color = if (selected) colors.signalInk else colors.lineHair,
                            shape = chipShape,
                        )
                        .clickable { onSelectStep(node.stepId) }
                        .semantics {
                            testTagsAsResourceId = true
                            testTag = "hpm.railmap.node.${node.stepId}"
                            role = Role.Button
                            contentDescription = "${node.label} on ${node.chainLabel}, status ${node.glyph.defaultDescription}"
                        }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    GlacierStatusGlyphView(glyph = node.glyph, size = 16.dp, contentDesc = null)
                    Column {
                        Text(
                            text = if (isCompactSilhouette) node.stepId else node.label,
                            style = type.label,
                            color = colors.ink,
                        )
                        Text(
                            text = node.chainLabel,
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }
                }
            }
        }
    }
}

/**
 * Horizontal Health Factor threshold bar (`SPEC-16 §5.3`).
 * Enforces mandatory `1.5.dp` `saffronInk` stroke on `saffronMark` fill in Light mode.
 */
@Composable
fun HealthFactorGauge(
    healthFactorBps: Int?,
    policyFloorBps: Int = 15_000,
    liquidationDistancePctText: String,
    modifier: Modifier = Modifier,
    testTagId: String? = null,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val display = GlacierAmountFormatter.formatHealthFactorBps(healthFactorBps)
    val clamped = (healthFactorBps ?: 0).coerceIn(10_000, 35_000)
    val ratio = ((clamped - 10_000).toFloat() / 25_000f).coerceIn(0f, 1f)
    val policyRatio = ((policyFloorBps.coerceIn(10_000, 35_000) - 10_000).toFloat() / 25_000f).coerceIn(0f, 1f)

    val isSaffron = healthFactorBps != null && healthFactorBps >= 11_000 && healthFactorBps < policyFloorBps
    val zoneColor = when {
        healthFactorBps == null -> colors.ink3
        healthFactorBps < 11_000 -> colors.garnetMark
        isSaffron -> colors.saffronMark
        else -> colors.lagoonMark
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(
                if (testTagId != null) {
                    Modifier.glacierTestTag(testTagId, "Health factor $display, liquidation buffer $liquidationDistancePctText")
                } else {
                    Modifier
                },
            ),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "Health factor", style = type.label, color = colors.ink2)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(text = display, style = type.title, color = colors.ink)
                Text(text = liquidationDistancePctText, style = type.axisTick, color = colors.ink3)
            }
        }
        val gaugeShape = RoundedCornerShape(4.dp)
        val density = LocalDensity.current
        val saffronOutlineStroke = remember(density) { Stroke(width = with(density) { 1.5.dp.toPx() }) }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
                .clip(gaugeShape)
                .border(
                    width = if (isSaffron && !colors.isDark) 1.5.dp else 1.dp,
                    color = if (isSaffron && !colors.isDark) colors.saffronInk else colors.lineHair,
                    shape = gaugeShape,
                ),
        ) {
            drawRect(colors.well, Offset.Zero, size)
            if (healthFactorBps != null) {
                val fillW = size.width * ratio
                drawRect(zoneColor, Offset.Zero, Size(fillW, size.height))
                if (isSaffron && !colors.isDark) {
                    drawRect(colors.saffronInk, Offset.Zero, Size(fillW, size.height), style = saffronOutlineStroke)
                }
            }
            val policyX = size.width * policyRatio
            drawLine(colors.ink, Offset(policyX, 0f), Offset(policyX, size.height), 1.5.dp.toPx())
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Liq 1.00", style = type.axisTick, color = colors.ink3)
            Text("Mandate ${GlacierAmountFormatter.formatHealthFactorBps(policyFloorBps)}", style = type.axisTick, color = colors.ink3)
            Text("3.50+", style = type.axisTick, color = colors.ink3)
        }
    }
}

/**
 * Signed Proceeds Bridge waterfall row on `1.dp` `lineHair` rules (`SPEC-16 §5.3`).
 */
@Composable
fun ProceedsWaterfallRow(
    label: String,
    amountDisplay: String,
    bpsDisplay: String?,
    barFraction: Float,
    isDeduction: Boolean,
    isNetTotal: Boolean,
    privacyRedacted: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = label,
                style = if (isNetTotal) type.bodyMediumWeight else type.body,
                color = if (isNetTotal) colors.ink else colors.ink2,
                modifier = Modifier.weight(1f),
                maxLines = 2,
            )
            Canvas(
                modifier = Modifier
                    .width(56.dp)
                    .height(8.dp),
            ) {
                drawRect(colors.well, Offset.Zero, size)
                val w = (size.width * barFraction.coerceIn(0f, 1f)).coerceAtLeast(if (barFraction > 0f) 2.dp.toPx() else 0f)
                if (isDeduction) {
                    drawDiagonalHatchRect(
                        topLeft = Offset(size.width - w, 0f),
                        rectSize = Size(w, size.height),
                        groundColor = colors.emberWash,
                        stripeColor = colors.emberMark,
                        periodPx = 4.dp.toPx(),
                        strokePx = 1.2.dp.toPx(),
                        reverseSlope = true,
                    )
                } else {
                    drawRect(
                        color = if (isNetTotal) colors.lagoonMark else colors.slateMark,
                        topLeft = Offset.Zero,
                        size = Size(w, size.height),
                    )
                }
            }
            Column(horizontalAlignment = Alignment.End) {
                PrivacyRedactedText(
                    value = amountDisplay,
                    redacted = privacyRedacted,
                    style = if (isNetTotal) type.bodyMediumWeight else type.body,
                )
                if (!bpsDisplay.isNullOrBlank()) {
                    Text(
                        text = bpsDisplay,
                        style = type.axisTick,
                        color = if (isDeduction) colors.emberInk else colors.ink3,
                    )
                }
            }
        }
        HorizontalDivider(thickness = if (isNetTotal) 1.5.dp else 1.dp, color = colors.lineHair)
    }
}

/**
 * Calm inline Block-Pin Freshness indicator (zero-pill editorial chrome matching `ui-v3`):
 * neutral `< 30s`, quiet `30..119s`, `saffronInk` `>= 120s`, `garnetInk` when Offline 503.
 */
@Composable
fun SnapshotPinPill(
    chainLabel: String,
    blockNumberDisplay: String,
    ageSeconds: Long,
    isOffline: Boolean,
    isRefreshing: Boolean,
    onDarkField: Boolean = false,
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    val (glyph, fg, underline, _, text) = when {
        isOffline -> SnapshotVisual(
            glyph = GlacierStatusGlyph.INCOMPLETE,
            fg = colors.garnetInk,
            border = colors.garnetInk,
            bg = Color.Transparent,
            text = "Offline \u00b7 $blockNumberDisplay",
        )
        ageSeconds >= 120L -> SnapshotVisual(
            glyph = GlacierStatusGlyph.CAUTION,
            fg = colors.saffronInk,
            border = colors.saffronInk,
            bg = Color.Transparent,
            text = "$chainLabel $blockNumberDisplay \u00b7 ${ageSeconds}s stale",
        )
        isRefreshing -> SnapshotVisual(
            glyph = GlacierStatusGlyph.LIVE,
            fg = colors.signalInk,
            border = colors.signalInk,
            bg = Color.Transparent,
            text = "$chainLabel $blockNumberDisplay \u00b7 Syncing",
        )
        else -> SnapshotVisual(
            glyph = GlacierStatusGlyph.LIVE,
            fg = if (onDarkField) colors.onGlacierField.copy(alpha = 0.86f) else colors.ink2,
            border = Color.Transparent,
            bg = Color.Transparent,
            text = "$chainLabel $blockNumberDisplay \u00b7 ${ageSeconds}s",
        )
    }

    Column(
        modifier = modifier
            .then(
                if (onClick != null) {
                    Modifier
                        .glacierMinTouchTarget(minHeight = 48.dp)
                        .clickable(onClick = onClick)
                } else {
                    Modifier
                },
            )
            .glacierTestTag("hpm.shell.snapshot-pin", text)
            .padding(horizontal = 8.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            GlacierStatusGlyphView(glyph = glyph, size = 14.dp, contentDesc = null)
            Text(
                text = text,
                style = type.hash,
                color = fg,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (underline != Color.Transparent) {
            Spacer(modifier = Modifier.height(2.dp))
            Box(modifier = Modifier.width(64.dp).height(1.5.dp).background(underline))
        }
    }
}

private data class SnapshotVisual(
    val glyph: GlacierStatusGlyph,
    val fg: Color,
    val border: Color,
    val bg: Color,
    val text: String,
)

/** Checkpoint model for [PearlChainTimeline]. */
@Immutable
data class PearlChainStepUi(
    val id: String,
    val title: String,
    val subtitle: String,
    val glyph: GlacierStatusGlyph,
    val isCurrent: Boolean,
    val isReorgWarning: Boolean = false,
)

/**
 * Vertical progress timeline for Cross-Chain Sagas & OP Stack 3-step withdrawals (`SPEC-17 §2.4`).
 */
@Composable
fun PearlChainTimeline(
    steps: List<PearlChainStepUi>,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    Column(
        modifier = modifier
            .fillMaxWidth()
            .glacierTestTag("hpm.saga.pearl-chain", "Cross-chain bridge timeline with ${steps.size} phases"),
    ) {
        steps.forEachIndexed { index, step ->
            val isLast = index == steps.lastIndex
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.saga.bridge-checkpoint.${step.id}", "${step.title}: ${step.subtitle}")
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    GlacierStatusGlyphView(glyph = step.glyph, size = 20.dp)
                    if (!isLast) {
                        Box(
                            modifier = Modifier
                                .width(1.5.dp)
                                .height(28.dp)
                                .background(
                                    if (step.isReorgWarning) colors.saffronInk else colors.lineHair,
                                ),
                        )
                    }
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = step.title,
                        style = if (step.isCurrent) type.bodyMediumWeight else type.body,
                        color = when {
                            step.isReorgWarning -> colors.saffronInk
                            step.isCurrent -> colors.ink
                            else -> colors.ink2
                        },
                    )
                    Text(
                        text = step.subtitle,
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
            }
        }
    }
}
