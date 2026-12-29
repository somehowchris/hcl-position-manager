package dev.hpm.glacier.design

import android.graphics.Paint
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb

private val batchedShaderPaint: ThreadLocal<Paint> = ThreadLocal.withInitial {
    Paint(Paint.ANTI_ALIAS_FLAG).apply {
        isAntiAlias = true
        style = Paint.Style.STROKE
    }
}

/**
 * Emits the entire API 28–32 Firn stipple field in a single `Canvas.drawPoints` call
 * (`Paint.Cap.ROUND`, `strokeWidth = dotRadiusPx * 2f`) instead of `rows * cols` `drawCircle` calls.
 */
internal fun DrawScope.drawBatchedFirnStippleDots(
    topLeft: Offset,
    rectSize: Size,
    snappedCellPx: Float,
    dotRadiusPx: Float,
    dotColor: Color,
) {
    val batch = GlacierShaderBatchGeometry.buildFirnStipplePoints(
        topLeftX = topLeft.x,
        topLeftY = topLeft.y,
        width = rectSize.width,
        height = rectSize.height,
        snappedCellPx = snappedCellPx,
    )
    if (batch.floatCount <= 0) return
    val paint = batchedShaderPaint.get() ?: Paint(Paint.ANTI_ALIAS_FLAG)
    paint.isAntiAlias = true
    paint.style = Paint.Style.STROKE
    paint.strokeCap = Paint.Cap.ROUND
    paint.strokeWidth = dotRadiusPx * 2f
    paint.color = dotColor.toArgb()
    drawIntoCanvas { canvas ->
        canvas.nativeCanvas.drawPoints(batch.coords, 0, batch.floatCount, paint)
    }
}

/**
 * Emits all API 28–32 diagonal hatch stripes in a single `Canvas.drawLines` call instead of
 * issuing one JNI/Skia `drawLine` call per stripe.
 */
internal fun DrawScope.drawBatchedDiagonalHatchLines(
    topLeft: Offset,
    rectSize: Size,
    periodPx: Float,
    strokePx: Float,
    reverseSlope: Boolean,
    stripeColor: Color,
) {
    val batch = GlacierShaderBatchGeometry.buildDiagonalHatchLines(
        topLeftX = topLeft.x,
        topLeftY = topLeft.y,
        width = rectSize.width,
        height = rectSize.height,
        periodPx = periodPx,
        reverseSlope = reverseSlope,
    )
    if (batch.floatCount <= 0) return
    val paint = batchedShaderPaint.get() ?: Paint(Paint.ANTI_ALIAS_FLAG)
    paint.isAntiAlias = true
    paint.style = Paint.Style.STROKE
    paint.strokeCap = Paint.Cap.BUTT
    paint.strokeWidth = strokePx
    paint.color = stripeColor.toArgb()
    drawIntoCanvas { canvas ->
        canvas.nativeCanvas.drawLines(batch.coords, 0, batch.floatCount, paint)
    }
}
