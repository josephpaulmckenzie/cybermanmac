package com.joseph.cybermanmac

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.ViewGroup
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.math.abs
import kotlin.math.hypot

// ---------- Dark theme palette ----------
private val BG = Color.parseColor("#070B12")
private val SURFACE = Color.parseColor("#101925")
private val SURFACE2 = Color.parseColor("#192638")
private val TEXT = Color.parseColor("#F2F7FF")
private val MUTED = Color.parseColor("#91A2B8")
private val ACCENT = Color.parseColor("#18B9FF")
private val GOLD = Color.parseColor("#F2BD55")
private val GREEN = Color.parseColor("#32D583")
private val RED = Color.parseColor("#FF647C")

private fun rounded(color: Int, radiusPx: Float, strokeColor: Int = 0): GradientDrawable =
    GradientDrawable().apply {
        setColor(color)
        cornerRadius = radiusPx
        if (strokeColor != 0) setStroke(2, strokeColor)
    }

/**
 * Screenshot view. View mode: pinch-zoom + pan (1.0 behaviour).
 * Control mode: tap = click, long-press = right click, 1-finger drag = mouse
 * drag, 2-finger drag = scroll. Callbacks report image fractions (0..1 across
 * the screenshot) and fraction deltas; the activity maps them to Mac points.
 */
class ZoomImageView(context: Context) : ImageView(context) {
    var controlMode = false
    var onControlTap: ((fx: Float, fy: Float) -> Unit)? = null
    var onControlRightClick: ((fx: Float, fy: Float) -> Unit)? = null
    var onControlDragStart: ((fx: Float, fy: Float) -> Unit)? = null
    var onControlDragMove: ((dfx: Float, dfy: Float) -> Unit)? = null
    var onControlDragEnd: (() -> Unit)? = null
    var onControlScroll: ((scrollY: Int) -> Unit)? = null

    private val matrix = Matrix()
    private var scale = 1f
    private var lastX = 0f
    private var lastY = 0f
    private var currentBitmap: Bitmap? = null
    private val handler = Handler(Looper.getMainLooper())

    // Control-mode gesture state
    private var downX = 0f; private var downY = 0f; private var downTime = 0L
    private var dragging = false
    private var longPressed = false
    private var twoFinger = false
    private var gestureDone = false
    private var centroidY = 0f
    private var pendingDfx = 0f; private var pendingDfy = 0f
    private var pendingScroll = 0f
    private var lastFlush = 0L
    private val longPressRunnable = Runnable {
        if (!dragging && !twoFinger && !gestureDone) {
            longPressed = true
            val (fx, fy) = fractionAt(downX, downY)
            onControlRightClick?.invoke(fx, fy)
        }
    }

    private val detector = ScaleGestureDetector(context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScale(d: ScaleGestureDetector): Boolean {
                if (controlMode) return false
                scale = (scale * d.scaleFactor).coerceIn(1f, 6f)
                applyMatrix(d.focusX, d.focusY)
                return true
            }
        })

    init { scaleType = ScaleType.MATRIX }

    fun showBitmap(bmp: Bitmap, keepTransform: Boolean = false) {
        val old = currentBitmap
        val hadImage = drawable != null
        setImageBitmap(bmp)
        currentBitmap = bmp
        if (old != null && old !== bmp && !old.isRecycled) old.recycle()
        if (!keepTransform || !hadImage) {
            scale = 1f
            post { fit() }
        }
    }

    fun resetZoom() { scale = 1f; fit() }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (scale == 1f) fit()
    }

    private fun fit() {
        val d = drawable ?: return
        if (width == 0 || d.intrinsicWidth == 0) return
        val s = minOf(width.toFloat() / d.intrinsicWidth, height.toFloat() / d.intrinsicHeight)
        matrix.reset()
        matrix.postScale(s, s)
        matrix.postTranslate(
            (width - d.intrinsicWidth * s) / 2f,
            (height - d.intrinsicHeight * s) / 2f
        )
        imageMatrix = matrix
    }

    private fun applyMatrix(fx: Float, fy: Float) {
        val d = drawable ?: return
        val fitS = minOf(width.toFloat() / d.intrinsicWidth, height.toFloat() / d.intrinsicHeight)
        val cur = FloatArray(9); matrix.getValues(cur)
        val target = fitS * scale
        val factor = target / cur[Matrix.MSCALE_X]
        matrix.postScale(factor, factor, fx, fy)
        imageMatrix = matrix
    }

    /** View coords -> fraction (0..1) across the screenshot image. */
    private fun fractionAt(vx: Float, vy: Float): Pair<Float, Float> {
        val d = drawable ?: return 0f to 0f
        val inv = Matrix()
        if (!matrix.invert(inv)) return 0f to 0f
        val pts = floatArrayOf(vx, vy)
        inv.mapPoints(pts)
        val fx = (pts[0] / d.intrinsicWidth).coerceIn(0f, 1f)
        val fy = (pts[1] / d.intrinsicHeight).coerceIn(0f, 1f)
        return fx to fy
    }

    /** View-pixel delta -> fraction-of-image delta. */
    private fun fractionDelta(dxPx: Float, dyPx: Float): Pair<Float, Float> {
        val d = drawable ?: return 0f to 0f
        val v = FloatArray(9); matrix.getValues(v)
        val dispW = d.intrinsicWidth * v[Matrix.MSCALE_X]
        val dispH = d.intrinsicHeight * v[Matrix.MSCALE_Y]
        if (dispW == 0f || dispH == 0f) return 0f to 0f
        return (dxPx / dispW) to (dyPx / dispH)
    }

    private fun flushDrag(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastFlush < 40) return
        if (pendingDfx == 0f && pendingDfy == 0f) return
        lastFlush = now
        onControlDragMove?.invoke(pendingDfx, pendingDfy)
        pendingDfx = 0f; pendingDfy = 0f
    }

    private fun flushScroll(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastFlush < 50) return
        // Agent scrollY is in lines (positive = up); convert px at ~36px/line.
        val amt = (pendingScroll / 36f).toInt()
        if (amt == 0) return
        lastFlush = now
        pendingScroll -= amt * 36f
        onControlScroll?.invoke(amt)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        parent?.requestDisallowInterceptTouchEvent(true)
        if (!controlMode) {
            detector.onTouchEvent(event)
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> { lastX = event.x; lastY = event.y }
                MotionEvent.ACTION_MOVE -> {
                    if (event.pointerCount == 1 && scale > 1f) {
                        matrix.postTranslate(event.x - lastX, event.y - lastY)
                        imageMatrix = matrix
                    }
                    lastX = event.x; lastY = event.y
                }
            }
            return true
        }
        // ----- Control mode -----
        val slop = 24f
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = event.x; downY = event.y; lastX = event.x; lastY = event.y
                downTime = System.currentTimeMillis()
                dragging = false; longPressed = false; twoFinger = false; gestureDone = false
                pendingDfx = 0f; pendingDfy = 0f; pendingScroll = 0f
                handler.postDelayed(longPressRunnable, 500)
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                handler.removeCallbacks(longPressRunnable)
                if (dragging) { flushDrag(true); onControlDragEnd?.invoke(); dragging = false }
                twoFinger = true
                centroidY = (event.getY(0) + event.getY(1)) / 2f
            }
            MotionEvent.ACTION_MOVE -> {
                if (gestureDone || longPressed) return true
                if (twoFinger && event.pointerCount >= 2) {
                    val cy = (event.getY(0) + event.getY(1)) / 2f
                    // Fingers up (dy<0) => scrollY negative => page scrolls down,
                    // matching macOS natural scrolling. scrollY positive = up.
                    pendingScroll += (cy - centroidY)
                    centroidY = cy
                    flushScroll(false)
                } else if (event.pointerCount == 1) {
                    if (!dragging && hypot(event.x - downX, event.y - downY) > slop) {
                        handler.removeCallbacks(longPressRunnable)
                        dragging = true
                        val (fx, fy) = fractionAt(downX, downY)
                        onControlDragStart?.invoke(fx, fy)
                        lastX = downX; lastY = downY
                    }
                    if (dragging) {
                        val (dfx, dfy) = fractionDelta(event.x - lastX, event.y - lastY)
                        pendingDfx += dfx; pendingDfy += dfy
                        flushDrag(false)
                    }
                    lastX = event.x; lastY = event.y
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                flushScroll(true)
                gestureDone = true // ignore the remaining finger
            }
            MotionEvent.ACTION_UP -> {
                handler.removeCallbacks(longPressRunnable)
                when {
                    longPressed || gestureDone || twoFinger -> { /* already handled */ }
                    dragging -> { flushDrag(true); onControlDragEnd?.invoke(); dragging = false }
                    System.currentTimeMillis() - downTime < 500 -> {
                        val (fx, fy) = fractionAt(event.x, event.y)
                        onControlTap?.invoke(fx, fy)
                    }
                }
            }
            MotionEvent.ACTION_CANCEL -> {
                handler.removeCallbacks(longPressRunnable)
                if (dragging) { onControlDragEnd?.invoke(); dragging = false }
            }
        }
        return true
    }
}

/**
 * Trackpad surface. 1-finger drag = relative mouse move, tap = click
 * (delayed ~280 ms so a double-tap can cancel it), double-tap = double
 * click, double-tap-and-drag = drag start/move/end, 2-finger tap = right
 * click, 2-finger drag = scroll. Moves/scrolls are accumulated and flushed
 * at most every ~40–50 ms.
 */
class TrackpadView(context: Context) : View(context) {
    var sensitivity = 1.8f
    var onMove: ((dx: Int, dy: Int) -> Unit)? = null
    var onTap: (() -> Unit)? = null
    var onDoubleTap: (() -> Unit)? = null
    var onRightClick: (() -> Unit)? = null
    var onScroll: ((scrollY: Int) -> Unit)? = null
    var onDragStart: (() -> Unit)? = null
    var onDragMove: ((dx: Int, dy: Int) -> Unit)? = null
    var onDragEnd: (() -> Unit)? = null

    private val handler = Handler(Looper.getMainLooper())
    private val hintPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = MUTED; textAlign = Paint.Align.CENTER
    }
    private var downX = 0f; private var downY = 0f; private var downTime = 0L
    private var lastX = 0f; private var lastY = 0f
    private var moving = false
    private var twoFinger = false
    private var gestureDone = false
    private var centroidY = 0f
    private var centroidStartY = 0f
    private var scrollMoved = 0f
    private var doubleTapCandidate = false
    private var dragging = false
    private var lastTapUpTime = 0L
    private var lastTapX = 0f; private var lastTapY = 0f
    private var pendingDx = 0f; private var pendingDy = 0f
    private var pendingScroll = 0f
    private var lastFlush = 0L
    private var pendingTap: Runnable? = null

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val density = resources.displayMetrics.density
        val centerX = width / 2f
        val centerY = height / 2f
        hintPaint.color = Color.parseColor("#D6E9FA")
        hintPaint.textSize = 30f * density
        canvas.drawText("◉", centerX, centerY - 24f * density, hintPaint)
        hintPaint.color = TEXT
        hintPaint.textSize = 17f * density
        canvas.drawText("Touchpad", centerX, centerY + 4f * density, hintPaint)
        hintPaint.color = MUTED
        hintPaint.textSize = 12f * density
        canvas.drawText("Touch to move  ·  Tap to click", centerX, centerY + 29f * density, hintPaint)
        canvas.drawText("Two fingers to scroll", centerX, centerY + 49f * density, hintPaint)
    }

    private fun flushMove(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastFlush < 40) return
        val dx = pendingDx.toInt(); val dy = pendingDy.toInt()
        if (dx == 0 && dy == 0) return
        lastFlush = now
        pendingDx -= dx; pendingDy -= dy
        if (dragging) onDragMove?.invoke(dx, dy) else onMove?.invoke(dx, dy)
    }

    private fun flushScroll(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastFlush < 50) return
        // Agent scrollY is in lines (positive = up); convert px at ~36px/line.
        val amt = (pendingScroll / 36f).toInt()
        if (amt == 0) return
        lastFlush = now
        pendingScroll -= amt * 36f
        onScroll?.invoke(amt)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        parent?.requestDisallowInterceptTouchEvent(true)
        val slop = 24f
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = event.x; downY = event.y; lastX = event.x; lastY = event.y
                downTime = System.currentTimeMillis()
                moving = false; twoFinger = false; gestureDone = false; dragging = false
                pendingDx = 0f; pendingDy = 0f; pendingScroll = 0f
                // Second tap soon after the first => double-tap (or drag) candidate;
                // cancel the delayed single click.
                doubleTapCandidate =
                    downTime - lastTapUpTime < 350 &&
                        hypot(event.x - lastTapX, event.y - lastTapY) < 120f
                if (doubleTapCandidate) {
                    pendingTap?.let { handler.removeCallbacks(it) }
                    pendingTap = null
                }
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                pendingTap?.let { handler.removeCallbacks(it) }; pendingTap = null
                if (dragging) { flushMove(true); onDragEnd?.invoke(); dragging = false }
                twoFinger = true
                centroidY = (event.getY(0) + event.getY(1)) / 2f
                centroidStartY = centroidY
                scrollMoved = 0f
            }
            MotionEvent.ACTION_MOVE -> {
                if (gestureDone) return true
                if (twoFinger && event.pointerCount >= 2) {
                    val cy = (event.getY(0) + event.getY(1)) / 2f
                    val dy = cy - centroidY
                    centroidY = cy
                    scrollMoved += abs(dy)
                    if (abs(cy - centroidStartY) > slop) {
                        // Natural scrolling: fingers up => scrollY negative (page down).
                        pendingScroll += dy
                        flushScroll(false)
                    }
                } else if (event.pointerCount == 1) {
                    if (!moving && hypot(event.x - downX, event.y - downY) > slop) {
                        moving = true
                        lastX = downX; lastY = downY
                        if (doubleTapCandidate) {
                            dragging = true
                            onDragStart?.invoke()
                        }
                    }
                    if (moving) {
                        pendingDx += (event.x - lastX) * sensitivity
                        pendingDy += (event.y - lastY) * sensitivity
                        flushMove(false)
                    }
                    lastX = event.x; lastY = event.y
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                if (twoFinger) {
                    flushScroll(true)
                    val quick = System.currentTimeMillis() - downTime < 400
                    if (quick && scrollMoved < slop) onRightClick?.invoke()
                }
                gestureDone = true
            }
            MotionEvent.ACTION_UP -> {
                val quick = System.currentTimeMillis() - downTime < 400
                when {
                    gestureDone || twoFinger -> { /* handled */ }
                    dragging -> { flushMove(true); onDragEnd?.invoke(); dragging = false }
                    moving -> flushMove(true)
                    quick && doubleTapCandidate -> {
                        onDoubleTap?.invoke()
                        lastTapUpTime = 0L
                    }
                    quick -> {
                        lastTapUpTime = System.currentTimeMillis()
                        lastTapX = event.x; lastTapY = event.y
                        val r = Runnable { onTap?.invoke(); pendingTap = null }
                        pendingTap = r
                        handler.postDelayed(r, 280)
                    }
                }
            }
            MotionEvent.ACTION_CANCEL -> {
                pendingTap?.let { handler.removeCallbacks(it) }; pendingTap = null
                if (dragging) { onDragEnd?.invoke(); dragging = false }
            }
        }
        return true
    }
}

private class CircularGaugeView(context: Context) : View(context) {
    var value: Float = 0f
        set(newValue) { field = newValue.coerceIn(0f, 100f); invalidate() }
    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#263D53")
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val valuePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#18B9FF")
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#F2F7FF")
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    private val bounds = RectF()
    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val stroke = width.coerceAtMost(height) * 0.105f
        val inset = stroke / 2f + dp(2).toFloat()
        bounds.set(inset, inset, width - inset, height - inset)
        trackPaint.strokeWidth = stroke
        valuePaint.strokeWidth = stroke
        canvas.drawArc(bounds, -90f, 360f, false, trackPaint)
        canvas.drawArc(bounds, -90f, value * 3.6f, false, valuePaint)
        textPaint.textSize = width * 0.22f
        val baseline = height / 2f - (textPaint.ascent() + textPaint.descent()) / 2f
        canvas.drawText("${value.toInt()}%", width / 2f, baseline, textPaint)
    }
    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}

data class Automation(var name: String, var type: String, var value: String)

data class FsEntry(
    val name: String, val path: String, val isDir: Boolean,
    val bytes: Long, val modified: String
)

class MainActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var api: Api
    private lateinit var networkRoutes: NetworkRoutes
    private var networkCallbacks: List<ConnectivityManager.NetworkCallback> = emptyList()
    private val connectionEpoch = AtomicLong(0)
    private val pingInFlight = AtomicBoolean(false)
    private val monitorInFlight = AtomicBoolean(false)
    private val testInFlight = AtomicBoolean(false)
    private var cmdPassword: String = "" // session only, never stored
    private val handler = Handler(Looper.getMainLooper())
    // Ordered single thread for mouse/key sends so dragstart/move/end and
    // moveto+click sequences arrive in order.
    private val inputExecutor = Executors.newSingleThreadExecutor()
    private var lastInputErrorToast = 0L

    private val tabNames = listOf("Home", "Control", "Files", "Screen", "Terminal", "Auto")
    private val tabIcons = listOf("⌂", "⌖", "▤", "▣", ">_", "⚡")
    private var currentTab = 0
    private var resumed = false
    private val sections = mutableListOf<View>()
    private val tabButtons = mutableListOf<Button>()

    // Dashboard refs
    private lateinit var statusDot: View
    private lateinit var statusText: TextView
    private lateinit var dashboardHostLabel: TextView
    private lateinit var dashboardModeLabel: TextView
    private lateinit var cpuCard: Pair<TextView, CircularGaugeView>
    private lateinit var memCard: Pair<TextView, CircularGaugeView>
    private lateinit var diskCard: Pair<TextView, CircularGaugeView>
    private lateinit var battCard: Pair<TextView, CircularGaugeView>
    private lateinit var monitorInfo: TextView
    private lateinit var dashAutoGrid: LinearLayout

    // Control refs
    private lateinit var trackpad: TrackpadView
    private lateinit var clipText: EditText
    private var sensitivitySeekControl: SeekBar? = null
    private var sensitivitySeekSettings: SeekBar? = null
    private var sensitivityLabelControl: TextView? = null
    private var sensitivityLabelSettings: TextView? = null
    private val activeModifiers = linkedSetOf<String>()
    private val modifierButtons = mutableMapOf<String, Button>()

    // Files state
    private lateinit var filesPathText: TextView
    private lateinit var filesListBox: LinearLayout
    private var fsRoot = ""
    private var fsPath = ""       // current dir ("" = home root, before first load)
    private var fsParent: String? = null
    private var fsLoadedOnce = false
    private var pendingUploadDir: String? = null // null = 1.0 drop folder

    // Screen state
    private lateinit var shotView: ZoomImageView
    private lateinit var shotHint: TextView
    private lateinit var autoRefreshSwitch: Switch
    private val intervalButtons = mutableMapOf<Int, Button>()
    private val settingsIntervalButtons = mutableMapOf<Int, Button>()
    private var screenControlMode = false
    private var displayW = 0.0  // Mac display size in points
    private var displayH = 0.0
    private var origW = 0       // screenshot original pixels (fallback mapping)
    private var origH = 0
    private val shotInFlight = AtomicBoolean(false)
    private var shotLoadedOnce = false

    // Terminal refs
    private lateinit var pwField: EditText

    // Automations
    private val automations = mutableListOf<Automation>()
    private lateinit var autoListBox: LinearLayout

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    // ---------- UI helpers ----------
    private fun label(parent: LinearLayout, text: String, size: Float = 14f,
                      color: Int = TEXT, bold: Boolean = false): TextView {
        val t = TextView(this).apply {
            this.text = text; textSize = size; setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(2), 0, dp(2))
        }
        parent.addView(t)
        return t
    }

    private fun sectionTitle(parent: LinearLayout, title: String) {
        label(parent, title, 16f, TEXT, bold = true).apply {
            setPadding(dp(2), dp(18), 0, dp(8))
        }
    }

    private fun card(parent: LinearLayout): LinearLayout {
        val c = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(SURFACE, dp(12).toFloat())
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        parent.addView(c)
        return c
    }

    private fun styledButton(text: String, accent: Boolean = false): Button =
        Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 14f
            setTextColor(if (accent) Color.WHITE else TEXT)
            background = if (accent) GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(Color.parseColor("#087DEB"), ACCENT)
            ).apply { cornerRadius = dp(12).toFloat() }
            else rounded(Color.parseColor("#1B2A3D"), dp(12).toFloat(), Color.parseColor("#30445D"))
            minHeight = dp(48)
            elevation = if (accent) dp(3).toFloat() else 0f
            setPadding(dp(8), dp(8), dp(8), dp(8))
        }

    private fun btn(parent: LinearLayout, text: String, accent: Boolean = false,
                    onClick: () -> Unit): Button {
        val b = styledButton(text, accent).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
            setOnClickListener { onClick() }
        }
        parent.addView(b)
        return b
    }

    /** Row of equal-width buttons. */
    private fun row(parent: LinearLayout, vararg items: Pair<String, () -> Unit>) {
        val r = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        for ((i, item) in items.withIndex()) {
            val b = styledButton(item.first).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                    .apply { if (i < items.size - 1) marginEnd = dp(6) }
                setOnClickListener { item.second() }
            }
            r.addView(b)
        }
        parent.addView(r)
    }

    /** Grid of buttons, [cols] per row. */
    private fun buttonGrid(parent: LinearLayout, cols: Int,
                           items: List<Pair<String, () -> Unit>>) {
        var i = 0
        while (i < items.size) {
            val chunk = items.subList(i, minOf(i + cols, items.size))
            val r = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
            }
            for (j in 0 until cols) {
                if (j < chunk.size) {
                    val item = chunk[j]
                    val b = styledButton(item.first).apply {
                        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                            .apply { if (j < cols - 1) marginEnd = dp(6) }
                        setOnClickListener { item.second() }
                    }
                    r.addView(b)
                } else {
                    r.addView(View(this).apply {
                        layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
                    })
                }
            }
            parent.addView(r)
            i += cols
        }
    }

    private fun field(parent: LinearLayout, hint: String, password: Boolean = false,
                      multiline: Boolean = false): EditText {
        val e = EditText(this).apply {
            this.hint = hint
            setTextColor(TEXT)
            setHintTextColor(MUTED)
            background = rounded(SURFACE2, dp(8).toFloat())
            setPadding(dp(10), dp(10), dp(10), dp(10))
            if (password) inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            if (multiline) { minLines = 3; gravity = Gravity.TOP }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        parent.addView(e)
        return e
    }

    private fun toast(msg: String) = runOnUiThread {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
    }

    /** Run network work off the UI thread; toast the returned message / error. */
    private fun async(work: () -> String) {
        if (!prefs.isConfigured()) {
            toast("⚠ Set up your Mac in Settings first")
            return
        }
        thread {
            try {
                val msg = work()
                if (msg.isNotEmpty()) toast(msg)
            } catch (e: Exception) {
                toast("⚠ ${e.message}")
            }
        }
    }

    // ---------- Shared actions (1.0) ----------
    private fun mediaAction(action: String, value: Int = 0) = async {
        val r = api.post("/api/media", JSONObject().put("action", action).put("value", value))
        if (r.has("volume") && !r.isNull("volume")) "Volume ${r.optInt("volume")}" else "Done: $action"
    }

    private fun powerAction(action: String) = async {
        val r = api.post("/api/power", JSONObject().put("action", action))
        r.optString("note", "Done: $action")
    }

    private fun clipboardGet() = async {
        val text = api.get("/api/clipboard").optString("text")
        runOnUiThread {
            clipText.setText(text)
            getSystemService(ClipboardManager::class.java)
                .setPrimaryClip(ClipData.newPlainText("CybermanMac", text))
        }
        "Mac clipboard copied to phone (${text.length} chars)"
    }

    // ---------- Input sending (mouse / keys) ----------
    private fun sendInput(path: String, body: JSONObject, quiet: Boolean = false) {
        if (!prefs.isConfigured()) {
            if (!quiet) toast("⚠ Set up your Mac in Settings first")
            return
        }
        inputExecutor.execute {
            try {
                api.post(path, body)
            } catch (e: Exception) {
                if (!quiet) {
                    val now = System.currentTimeMillis()
                    if (now - lastInputErrorToast > 5000) {
                        lastInputErrorToast = now
                        toast("⚠ ${e.message}")
                    }
                }
            }
        }
    }

    private fun mouse(action: String, dx: Int = 0, dy: Int = 0,
                      x: Double? = null, y: Double? = null, scrollY: Int = 0,
                      quiet: Boolean = false) {
        val body = JSONObject().put("action", action)
            .put("dx", dx).put("dy", dy).put("scrollY", scrollY)
        if (x != null) body.put("x", x)
        if (y != null) body.put("y", y)
        sendInput("/api/input/mouse", body, quiet)
    }

    private fun sendKey(key: String) {
        val mods = JSONArray()
        for (m in activeModifiers) mods.put(m)
        sendInput("/api/input/key", JSONObject()
            .put("type", "key").put("key", key).put("modifiers", mods))
        clearModifiers()
    }

    private fun sendShortcut(keys: String) {
        // Merge any toggled modifier chips into the shortcut, then clear them.
        val parts = keys.split("+").map { it.trim().lowercase() }.toMutableList()
        for (m in activeModifiers) if (m !in parts) parts.add(0, m)
        sendInput("/api/input/key", JSONObject()
            .put("type", "shortcut").put("keys", parts.joinToString("+")))
        clearModifiers()
    }

    private fun clearModifiers() {
        if (activeModifiers.isEmpty()) return
        activeModifiers.clear()
        runOnUiThread { refreshModifierChips() }
    }

    private fun refreshModifierChips() {
        for ((mod, b) in modifierButtons) {
            val on = mod in activeModifiers
            b.background = rounded(if (on) ACCENT else SURFACE2, dp(10).toFloat())
            b.setTextColor(if (on) Color.BLACK else TEXT)
        }
    }

    /** Ask for the session command password; remember it app-wide. */
    private fun promptCommandPassword(title: String, onGot: (String) -> Unit) {
        val input = EditText(this).apply {
            hint = "Command password (set on Mac agent)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setTextColor(TEXT); setHintTextColor(MUTED)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(input)
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(box)
            .setPositiveButton("OK") { _, _ ->
                val pw = input.text.toString()
                if (pw.isEmpty()) { toast("No password entered"); return@setPositiveButton }
                cmdPassword = pw
                if (::pwField.isInitialized) pwField.setText(pw)
                onGot(pw)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = Prefs(this)
        networkRoutes = NetworkRoutes(this)
        api = Api(prefs, networkRoutes::networkFor)
        loadAutomations()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(BG)
        }
        window.statusBarColor = Color.parseColor("#05080E")
        window.navigationBarColor = Color.parseColor("#080E17")
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = 0

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(12))
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(Color.parseColor("#111F32"), BG)
            )
        }
        val brand = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val heading = TextView(this).apply {
            text = "◉  CYBERMANMAC"
            textSize = 18f
            letterSpacing = 0.06f
            setTextColor(TEXT)
            setTypeface(typeface, Typeface.BOLD)
        }
        val subheading = TextView(this).apply {
            text = "REMOTE MAC CONTROL  ·  2.3"
            textSize = 9f
            letterSpacing = 0.14f
            setTextColor(MUTED)
        }
        brand.addView(heading); brand.addView(subheading)
        header.addView(brand, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val settingsShortcut = TextView(this).apply {
            text = "⚙"
            textSize = 22f
            gravity = Gravity.CENTER
            setTextColor(ACCENT)
            background = rounded(SURFACE2, dp(12).toFloat(), Color.parseColor("#30445D"))
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setOnClickListener { showTab(6) }
        }
        header.addView(settingsShortcut)
        root.addView(header)

        val content = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
        }
        root.addView(content)

        val builders: List<(LinearLayout) -> Unit> = listOf(
            { buildDashboard(it) }, { buildControl(it) }, { buildFiles(it) },
            { buildScreen(it) }, { buildTerminal(it) }, { buildAutomations(it) },
            { buildSettings(it) }
        )
        for (build in builders) {
            val inner = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(4), dp(16), dp(24))
            }
            build(inner)
            val scroll = ScrollView(this).apply {
                setBackgroundColor(BG)
                addView(inner)
                visibility = View.GONE
            }
            sections.add(scroll)
            content.addView(scroll)
        }

        // Bottom tab bar
        val tabBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(Color.parseColor("#111C2A"), Color.parseColor("#080E17"))
            ).apply { setStroke(dp(1), Color.parseColor("#24374E")) }
            setPadding(dp(3), dp(6), dp(3), dp(6))
        }
        for (i in tabNames.indices) {
            val b = Button(this).apply {
                text = "${tabIcons[i]}\n${tabNames[i]}"
                isAllCaps = false
                textSize = 9f
                minHeight = dp(54)
                setPadding(dp(1), dp(5), dp(1), dp(5))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener { showTab(i) }
            }
            tabButtons.add(b)
            tabBar.addView(b)
        }
        root.addView(tabBar)
        setContentView(root)

        renderAutomationGrids()
        showTab(if (prefs.isConfigured()) 0 else 6)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        if (networkCallbacks.isEmpty()) {
            networkCallbacks = networkRoutes.register {
                runOnUiThread {
                    if (resumed) onNetworkChanged()
                }
            }
        }
        onNetworkChanged()
        startPollersForTab()
    }

    override fun onPause() {
        super.onPause()
        resumed = false
        connectionEpoch.incrementAndGet()
        stopAllPollers()
    }

    override fun onDestroy() {
        super.onDestroy()
        stopAllPollers()
        networkRoutes.unregister(networkCallbacks)
        networkCallbacks = emptyList()
        inputExecutor.shutdown()
    }

    private fun showTab(index: Int) {
        currentTab = index
        for ((i, s) in sections.withIndex()) {
            s.visibility = if (i == index) View.VISIBLE else View.GONE
        }
        for ((i, b) in tabButtons.withIndex()) {
            val selected = i == index
            b.background = if (selected) rounded(Color.parseColor("#12365A"), dp(11).toFloat(), ACCENT)
                else rounded(Color.TRANSPARENT, dp(11).toFloat())
            b.setTextColor(if (selected) ACCENT else MUTED)
        }
        stopAllPollers()
        when (index) {
            1 -> syncSensitivityUi()
            2 -> if (!fsLoadedOnce && prefs.isConfigured()) loadFiles("")
            3 -> {
                if (prefs.isConfigured()) fetchScreenInfo()
                if (!shotLoadedOnce && prefs.isConfigured()) refreshScreenshot(auto = false)
            }
            5 -> renderAutomationGrids()
            6 -> { syncSensitivityUi(); syncIntervalUi() }
        }
        startPollersForTab()
    }

    // ---------- Pollers (only the visible tab's run) ----------
    private val pingRunnable = object : Runnable {
        override fun run() {
            if (currentTab != 0 || !resumed) return
            fetchPing()
            handler.postDelayed(this, 5000)
        }
    }
    private val monitorRunnable = object : Runnable {
        override fun run() {
            if (currentTab != 0 || !resumed) return
            fetchMonitor()
            handler.postDelayed(this, 2500)
        }
    }
    private val screenRunnable = object : Runnable {
        override fun run() {
            if (currentTab != 3 || !resumed) return
            if (autoRefreshSwitch.isChecked) refreshScreenshot(auto = true)
            handler.postDelayed(this, prefs.screenIntervalSec * 1000L)
        }
    }

    private fun startPollersForTab() {
        if (!resumed) return
        stopAllPollers()
        when (currentTab) {
            0 -> { handler.post(pingRunnable); handler.post(monitorRunnable) }
            3 -> handler.post(screenRunnable)
        }
    }

    private fun stopAllPollers() {
        handler.removeCallbacks(pingRunnable)
        handler.removeCallbacks(monitorRunnable)
        handler.removeCallbacks(screenRunnable)
    }

    private fun setStatus(
        connected: Boolean?,
        text: String,
        expectedEpoch: Long? = null,
        expectedMode: ConnectionMode? = null
    ) {
        runOnUiThread {
            if (expectedEpoch != null && connectionEpoch.get() != expectedEpoch) return@runOnUiThread
            if (expectedMode != null && prefs.connectionMode != expectedMode) return@runOnUiThread
            val color = when (connected) { true -> GREEN; false -> RED; null -> MUTED }
            statusDot.background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(color)
            }
            statusText.text = text
        }
    }

    private fun modeLabel(mode: ConnectionMode): String =
        if (mode == ConnectionMode.TAILSCALE) "Tailscale VPN" else "Local Wi-Fi · unencrypted HTTP"

    private fun onNetworkChanged() {
        if (!::statusText.isInitialized) return
        val mode = prefs.connectionMode
        val epoch = connectionEpoch.incrementAndGet()
        if (networkRoutes.networkFor(mode, prefs.hostFor(mode)) == null) {
            val message = when {
                mode == ConnectionMode.TAILSCALE ->
                    "Tailscale disconnected — no request will use Wi-Fi fallback"
                networkRoutes.trustedLocalWifiAvailable() &&
                    !networkRoutes.localWifiAcknowledged() ->
                    "Acknowledge unencrypted HTTP for this Wi-Fi network in Settings"
                mode == ConnectionMode.LOCAL_WIFI ->
                    "No current Wi-Fi route to the Mac IP — check the address and reconnect Wi-Fi."
                else -> "No trusted local Wi-Fi route — no request was sent."
            }
            setStatus(false, message, epoch, mode)
        } else {
            setStatus(null, "${modeLabel(mode)} route available; checking Mac…", epoch, mode)
            if (currentTab == 0) fetchPing()
        }
    }

    private fun fetchPing() {
        val mode = prefs.connectionMode
        val epoch = connectionEpoch.get()
        if (!prefs.isConfigured()) {
            val message = if (mode == ConnectionMode.LOCAL_WIFI) {
                "Acknowledge unencrypted local Wi-Fi in Settings to connect"
            } else {
                "Not set up — add a Tailscale IP and pairing token in Settings"
            }
            setStatus(false, message, epoch, mode)
            return
        }
        if (!pingInFlight.compareAndSet(false, true)) return
        val host = prefs.host
        val port = prefs.port
        thread {
            try {
                val response = api.get("/api/ping")
                val agentHost = response.optString("host", host)
                val version = response.optString("version")
                setStatus(
                    true,
                    "${modeLabel(mode)} · connected to $agentHost" +
                        if (version.isNotEmpty()) " · agent $version" else "",
                    epoch,
                    mode
                )
            } catch (e: Exception) {
                setStatus(false, "${modeLabel(mode)} · $host:$port — ${e.message}", epoch, mode)
            } finally {
                pingInFlight.set(false)
            }
        }
    }

    private fun fetchMonitor() {
        if (!prefs.isConfigured() || !monitorInFlight.compareAndSet(false, true)) return
        thread {
            try {
                val response = api.get("/api/monitor")
                runOnUiThread { updateMonitor(response) }
            } catch (_: Exception) {
                // The connection status poller reports agent reachability.
            } finally {
                monitorInFlight.set(false)
            }
        }
    }

    private fun fmt1(v: Double): String = "%.1f".format(v)

    private fun updateMonitor(m: JSONObject) {
        val cpu = m.optDouble("cpuPercent", 0.0).coerceIn(0.0, 100.0)
        cpuCard.first.text = "CPU\n${fmt1(cpu)}% used"
        cpuCard.second.value = cpu.toFloat()
        val memUsed = m.optDouble("memUsedGB", 0.0)
        val memTotal = m.optDouble("memTotalGB", 0.0)
        val memPct = if (memTotal > 0) (memUsed / memTotal * 100).coerceIn(0.0, 100.0) else 0.0
        memCard.first.text = "MEMORY\n${fmt1(memUsed)} / ${fmt1(memTotal)} GB"
        memCard.second.value = memPct.toFloat()
        val diskFree = m.optDouble("diskFreeGB", 0.0)
        val diskTotal = m.optDouble("diskTotalGB", 0.0)
        val diskUsedPct = if (diskTotal > 0) ((diskTotal - diskFree) / diskTotal * 100).coerceIn(0.0, 100.0) else 0.0
        diskCard.first.text = "DISK\n${fmt1(diskFree)} GB free"
        diskCard.second.value = diskUsedPct.toFloat()
        if (m.has("batteryPercent") && !m.isNull("batteryPercent")) {
            val pct = m.optInt("batteryPercent").coerceIn(0, 100)
            val charging = m.optBoolean("batteryCharging")
            battCard.first.text = "BATTERY\n${if (charging) "Charging" else "On battery"}"
            battCard.second.value = pct.toFloat()
        } else {
            battCard.first.text = "BATTERY\nTelemetry unavailable"
            battCard.second.value = 0f
        }
        val wifi = m.optString("wifi").takeIf { it.isNotBlank() && it != "null" } ?: "Unavailable"
        val ip = m.optString("localIP").takeIf { it.isNotBlank() && it != "null" } ?: "Unavailable"
        val uptime = m.optString("uptimeText").takeIf { it.isNotBlank() && it != "null" } ?: "—"
        val tx = fmt1(m.optDouble("netTxKBps", 0.0))
        val rx = fmt1(m.optDouble("netRxKBps", 0.0))
        val volume = if (m.has("volume") && !m.isNull("volume")) "    •    Volume ${m.optInt("volume")}" else ""
        monitorInfo.text = "Wi-Fi   $wifi\nLocal IP   $ip\nUptime   $uptime\n↑  $tx KB/s upload       ↓  $rx KB/s download$volume"
    }

        private fun monitorCard(parent: LinearLayout): Pair<TextView, CircularGaugeView> {
        val c = card(parent)
        c.orientation = LinearLayout.HORIZONTAL
        c.gravity = Gravity.CENTER_VERTICAL
        c.layoutParams = LinearLayout.LayoutParams(0, dp(116), 1f).apply {
            marginEnd = dp(6); bottomMargin = dp(8)
        }
        c.background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
            intArrayOf(Color.parseColor("#102B43"), Color.parseColor("#0B1726"))).apply {
            cornerRadius = dp(18).toFloat()
            setStroke(dp(1), Color.parseColor("#24577D"))
        }
        c.setPadding(dp(12), dp(10), dp(10), dp(10))
        val t = TextView(this).apply {
            text = "—"
            textSize = 13f
            setTextColor(TEXT)
            setTypeface(typeface, Typeface.BOLD)
            minLines = 2
            setLineSpacing(dp(3).toFloat(), 1f)
            gravity = Gravity.CENTER_VERTICAL
        }
        c.addView(t, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))
        val gauge = CircularGaugeView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(76), dp(76)).apply {
                marginStart = dp(5)
            }
            contentDescription = "System health percentage"
        }
        c.addView(gauge)
        return t to gauge
    }

        // ---------- Dashboard ----------
    private fun buildDashboard(root: LinearLayout) {
        val hero = card(root)
        hero.background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
            intArrayOf(Color.parseColor("#123E68"), Color.parseColor("#0D2035"),
                Color.parseColor("#081522"))).apply {
            cornerRadius = dp(23).toFloat()
            setStroke(dp(1), Color.parseColor("#08BDFB"))
        }
        hero.elevation = dp(4).toFloat()
        hero.setPadding(dp(17), dp(16), dp(17), dp(17))
        label(hero, "◈  CYBERMANMAC  /  SECURE MAC LINK", 11f,
            Color.parseColor("#75D8FF"), bold = true).apply { letterSpacing = 0.06f }
        dashboardHostLabel = label(hero, prefs.host.ifBlank { "Your Mac" }, 22f, TEXT, bold = true)
            .apply { setPadding(0, dp(9), 0, dp(3)) }
        dashboardModeLabel = label(
            hero,
            modeLabel(prefs.connectionMode).uppercase(Locale.ROOT),
            10f,
            MUTED,
            bold = true
        ).apply { letterSpacing = 0.12f }
        val connectionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(13), 0, 0)
        }
        statusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(10), dp(10)).apply {
                gravity = Gravity.CENTER_VERTICAL; marginEnd = dp(9)
            }
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(MUTED) }
        }
        connectionRow.addView(statusDot)
        statusText = TextView(this).apply {
            text = "Checking connection…"; textSize = 13f
            setTextColor(TEXT); setTypeface(typeface, Typeface.BOLD); maxLines = 2
        }
        connectionRow.addView(statusText, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        hero.addView(connectionRow)

        sectionTitle(root, "⌁  SYSTEM HEALTH")
        val firstMetricsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        cpuCard = monitorCard(firstMetricsRow); memCard = monitorCard(firstMetricsRow)
        root.addView(firstMetricsRow)
        val secondMetricsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        diskCard = monitorCard(secondMetricsRow); battCard = monitorCard(secondMetricsRow)
        root.addView(secondMetricsRow)

        sectionTitle(root, "⌁  NETWORK & ACTIVITY")
        val infoCard = card(root)
        infoCard.background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
            intArrayOf(Color.parseColor("#102A42"), Color.parseColor("#0A1726"))).apply {
            cornerRadius = dp(18).toFloat(); setStroke(dp(1), Color.parseColor("#087FB7"))
        }
        infoCard.setPadding(dp(15), dp(14), dp(15), dp(14))
        monitorInfo = label(infoCard, "Waiting for live Mac telemetry…", 13f, MUTED)
        monitorInfo.setLineSpacing(dp(5).toFloat(), 1f)

        sectionTitle(root, "ϟ  QUICK ACTIONS")
        val actions = listOf(
            "🔒\nLock" to { powerAction("lock") },
            "🌙\nSleep" to { powerAction("sleep") },
            "☀\nWake display" to { powerAction("wake") },
            "⏯\nMedia" to { mediaAction("playpause") },
            "▣\nScreenshot" to { showTab(3); refreshScreenshot(auto = false) },
            "▤\nClipboard" to { clipboardGet() },
            "＋\nVolume up" to { mediaAction("volumeUp") },
            "－\nVolume down" to { mediaAction("volumeDown") }
        )
        var actionIndex = 0
        while (actionIndex < actions.size) {
            val rowView = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(8) }
            }
            for (column in 0 until 4) {
                if (actionIndex < actions.size) {
                    val item = actions[actionIndex++]
                    val button = styledButton(item.first).apply {
                        textSize = 11f; minHeight = dp(76)
                        layoutParams = LinearLayout.LayoutParams(0, dp(76), 1f).apply {
                            if (column < 3) marginEnd = dp(6)
                        }
                        background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                            intArrayOf(Color.parseColor("#193653"), Color.parseColor("#0D1A2A"))).apply {
                            cornerRadius = dp(15).toFloat(); setStroke(dp(1), Color.parseColor("#28618A"))
                        }
                        elevation = dp(2).toFloat()
                        setOnClickListener { item.second() }
                    }
                    rowView.addView(button)
                } else {
                    rowView.addView(View(this).apply { layoutParams = LinearLayout.LayoutParams(0, dp(76), 1f) })
                }
            }
            root.addView(rowView)
        }
        sectionTitle(root, "ϟ  AUTOMATIONS")
        dashAutoGrid = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(dashAutoGrid)
        label(root, "Your saved Mac shortcuts", 12f, MUTED)
    }

        private fun sensitivitySeek(parent: LinearLayout, isSettings: Boolean) {
        val lbl = label(parent, "", 13f, MUTED)
        val seek = SeekBar(this).apply {
            max = 35 // 0.5 .. 4.0 in 0.1 steps
            progress = ((prefs.sensitivity - 0.5f) * 10).toInt().coerceIn(0, 35)
            progressTintList = ColorStateList.valueOf(ACCENT)
            thumbTintList = ColorStateList.valueOf(ACCENT)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                    val v = 0.5f + progress / 10f
                    if (abs(v - prefs.sensitivity) > 0.001f) prefs.sensitivity = v
                    if (::trackpad.isInitialized) trackpad.sensitivity = v
                    syncSensitivityUi()
                }
                override fun onStartTrackingTouch(sb: SeekBar?) {}
                override fun onStopTrackingTouch(sb: SeekBar?) {}
            })
        }
        parent.addView(seek)
        if (isSettings) {
            sensitivitySeekSettings = seek; sensitivityLabelSettings = lbl
        } else {
            sensitivitySeekControl = seek; sensitivityLabelControl = lbl
        }
    }

    private fun syncSensitivityUi() {
        val v = prefs.sensitivity
        val progress = ((v - 0.5f) * 10).toInt().coerceIn(0, 35)
        for (seek in listOfNotNull(sensitivitySeekControl, sensitivitySeekSettings)) {
            if (seek.progress != progress) seek.progress = progress
        }
        val text = "Trackpad sensitivity: ${"%.1f".format(v)}×"
        sensitivityLabelControl?.text = text
        sensitivityLabelSettings?.text = text
        if (::trackpad.isInitialized) trackpad.sensitivity = v
    }

    // ---------- Control ----------
    private fun buildControl(root: LinearLayout) {
        fun panel(parent: LinearLayout, title: String, subtitle: String? = null): LinearLayout {
            val p = card(parent)
            p.background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(Color.parseColor("#142F49"), Color.parseColor("#091827"))).apply {
                cornerRadius = dp(18).toFloat()
                setStroke(dp(1), Color.parseColor("#2875A5"))
            }
            p.setPadding(dp(13), dp(12), dp(13), dp(12))
            if (title.isNotBlank()) {
                val heading = label(p, title, 15f, TEXT, bold = true)
                heading.setPadding(0, 0, 0, if (subtitle.isNullOrBlank()) dp(8) else dp(4))
            }
            if (!subtitle.isNullOrBlank()) {
                label(p, subtitle, 11f, MUTED).setPadding(0, 0, 0, dp(7))
            }
            return p
        }
        fun section(parent: LinearLayout, title: String) {
            sectionTitle(parent, title)
        }
        fun shortcutGrid(parent: LinearLayout, items: List<Pair<String, () -> Unit>>) {
            var index = 0
            while (index < items.size) {
                val line = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(5) }
                }
                for (column in 0 until 5) {
                    if (index < items.size) {
                        val item = items[index++]
                        val button = styledButton(item.first).apply {
                            textSize = 9f
                            minHeight = dp(43)
                            setPadding(dp(2), dp(3), dp(2), dp(3))
                            layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f).apply {
                                if (column < 4) marginEnd = dp(4)
                            }
                            setOnClickListener { item.second() }
                        }
                        line.addView(button)
                    } else {
                        line.addView(View(this).apply {
                            layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f)
                        })
                    }
                }
                parent.addView(line)
            }
        }

        section(root, "⌖  PRECISION TRACKPAD")
        val trackpadCard = panel(root, "", null)
        trackpad = TrackpadView(this).apply {
            sensitivity = prefs.sensitivity
            background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(Color.parseColor("#0B1A2B"), Color.parseColor("#102C45"))).apply {
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), Color.parseColor("#08BDEB"))
            }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(145)
            ).apply { bottomMargin = dp(8) }
            onMove = { dx, dy -> mouse("move", dx, dy, quiet = true) }
            onTap = { mouse("click") }
            onDoubleTap = { mouse("doubleclick") }
            onRightClick = { mouse("rightclick") }
            onScroll = { amt -> mouse("scroll", scrollY = amt, quiet = true) }
            onDragStart = { mouse("dragstart") }
            onDragMove = { dx, dy -> mouse("dragmove", dx, dy, quiet = true) }
            onDragEnd = { mouse("dragend") }
        }
        trackpadCard.addView(trackpad)
        sensitivitySeek(trackpadCard, isSettings = false)

        section(root, "⌨  KEYBOARD & SHORTCUTS")
        val kbCard = panel(root, "", null)
        val typeField = field(kbCard, "Type text to send to Mac…")
        row(kbCard,
            "⌨  Type on Mac" to {
                val t = typeField.text.toString()
                if (t.isEmpty()) toast("Type something first")
                else {
                    sendInput("/api/input/key", JSONObject().put("type", "text").put("text", t))
                    typeField.setText("")
                }
            },
            "↵  Type + Enter" to {
                val t = typeField.text.toString()
                if (t.isNotEmpty()) {
                    sendInput("/api/input/key", JSONObject().put("type", "text").put("text", t))
                    typeField.setText("")
                }
                sendKey("return")
            }
        )
        label(kbCard, "MODIFIER KEYS", 10f, Color.parseColor("#24D5F4"), bold = true)
            .setPadding(0, dp(5), 0, dp(5))
        val modRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) }
        }
        for ((mod, text) in listOf("cmd" to "⌘ Cmd", "ctrl" to "⌃ Ctrl",
            "option" to "⌥ Option", "shift" to "⇧ Shift")) {
            val button = styledButton(text).apply {
                textSize = 10f
                minHeight = dp(40)
                layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f)
                    .apply { marginEnd = dp(5) }
                setOnClickListener {
                    if (mod in activeModifiers) activeModifiers.remove(mod) else activeModifiers.add(mod)
                    refreshModifierChips()
                }
            }
            modifierButtons[mod] = button
            modRow.addView(button)
        }
        kbCard.addView(modRow)
        label(kbCard, "COMMON SHORTCUTS", 10f, Color.parseColor("#24D5F4"), bold = true)
            .setPadding(0, dp(3), 0, dp(5))
        shortcutGrid(kbCard, listOf(
            "⌘N  New" to { sendShortcut("cmd+n") },
            "⌘O  Open" to { sendShortcut("cmd+o") },
            "⌘S  Save" to { sendShortcut("cmd+s") },
            "⌘Z  Undo" to { sendShortcut("cmd+z") },
            "⇧⌘Z  Redo" to { sendShortcut("shift+cmd+z") },
            "⌘X  Cut" to { sendShortcut("cmd+x") },
            "⌘C  Copy" to { sendShortcut("cmd+c") },
            "⌘V  Paste" to { sendShortcut("cmd+v") },
            "⌘F  Find" to { sendShortcut("cmd+f") },
            "⌘Space" to { sendShortcut("cmd+space") }
        ))
        label(kbCard, "NAVIGATION", 10f, Color.parseColor("#24D5F4"), bold = true)
            .setPadding(0, dp(2), 0, dp(5))
        row(kbCard,
            "Enter" to { sendKey("return") },
            "Esc" to { sendKey("escape") },
            "Tab" to { sendKey("tab") },
            "Space" to { sendKey("space") },
            "⌫" to { sendKey("delete") }
        )
        row(kbCard,
            "←" to { sendKey("left") },
            "↑" to { sendKey("up") },
            "↓" to { sendKey("down") },
            "→" to { sendKey("right") }
        )

        section(root, "♫  MEDIA & MAC POWER")
        val dualPanels = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val mediaCard = panel(dualPanels, "▶  MEDIA")
        mediaCard.layoutParams = LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(5) }
        buttonGrid(mediaCard, 3, listOf(
            "⏮" to { mediaAction("previous") },
            "⏯" to { mediaAction("playpause") },
            "⏭" to { mediaAction("next") }
        ))
        row(mediaCard,
            "− Vol" to { mediaAction("volumeDown") },
            "+ Vol" to { mediaAction("volumeUp") },
            "Mute" to { mediaAction("mute") }
        )
        val powerCard = panel(dualPanels, "⏻  MAC POWER")
        powerCard.layoutParams = LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(5) }
        val powerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(62)
            )
        }
        for ((caption, action) in listOf(
            "🔒 Lock" to { powerAction("lock") },
            "🌙 Sleep" to { powerAction("sleep") },
            "☀ Wake" to { powerAction("wake") }
        )) {
            val control = styledButton(caption).apply {
                textSize = 9f
                isSingleLine = true
                maxLines = 1
                includeFontPadding = false
                setPadding(0, dp(4), 0, dp(4))
                layoutParams = LinearLayout.LayoutParams(0, dp(58), 1f).apply {
                    marginEnd = dp(3)
                }
                setOnClickListener { action() }
            }
            powerRow.addView(control)
        }
        powerCard.addView(powerRow)
        root.addView(dualPanels)

        section(root, "▤  CLIPBOARD BRIDGE")
        val clipCard = panel(root, "PHONE ↔ MAC",
            "Transfer text between your Android device and Mac.")
        clipText = field(clipCard, "Text to send to Mac…")
        row(clipCard,
            "⬆  Send to Mac" to {
                val text = clipText.text.toString()
                if (text.isBlank()) toast("Enter text to send")
                else async {
                    api.post("/api/clipboard", JSONObject().put("text", text))
                    "Sent to Mac clipboard"
                }
            },
            "⬇  Get from Mac" to { clipboardGet() }
        )
        btn(clipCard, "Send phone clipboard to Mac", accent = true) {
            val cm = getSystemService(ClipboardManager::class.java)
            val text = cm.primaryClip?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)?.coerceToText(this)?.toString() ?: ""
            if (text.isEmpty()) { toast("Phone clipboard is empty"); return@btn }
            clipText.setText(text)
            async {
                api.post("/api/clipboard", JSONObject().put("text", text))
                "Phone clipboard → Mac (${text.length} chars)"
            }
        }

        section(root, "＋  MORE MAC TOOLS")
        val toolsCard = panel(root, "LAUNCH, NOTIFY & VOICE",
            "Additional controls kept available without crowding the main workspace.")
        val urlField = field(toolsCard, "Open URL on Mac (https://…)")
        row(toolsCard,
            "↗  Open URL" to {
                val url = urlField.text.toString().trim()
                if (url.isEmpty()) toast("Enter a URL first")
                else async { api.post("/api/open", JSONObject().put("url", url)); "Opened on Mac" }
            },
            "Load Mac apps" to {
                async {
                    val arr = api.get("/api/apps").optJSONArray("apps")
                    val names = if (arr == null) emptyList() else
                        (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotBlank() }
                    runOnUiThread {
                        if (names.isEmpty()) toast("No Mac apps returned")
                        else AlertDialog.Builder(this).setTitle("Launch Mac app")
                            .setItems(names.toTypedArray()) { _, which ->
                                val app = names[which]
                                async {
                                    api.post("/api/open", JSONObject().put("app", app))
                                    "Launched $app"
                                }
                            }.show()
                    }
                    "Mac apps loaded"
                }
            }
        )
        val sayField = field(toolsCard, "Text for Mac to say / notification body")
        row(toolsCard,
            "◖  Say it" to {
                val t = sayField.text.toString()
                if (t.isBlank()) toast("Enter a message first")
                else async { api.post("/api/say", JSONObject().put("text", t)); "Mac is talking" }
            },
            "◉  Notify Mac" to {
                val t = sayField.text.toString()
                if (t.isBlank()) toast("Enter a message first")
                else async {
                    api.post("/api/notify", JSONObject()
                        .put("title", "CybermanMac").put("body", t))
                    "Notification sent"
                }
            }
        )
    }

        // ---------- Files ----------
    private fun buildFiles(root: LinearLayout) {
        sectionTitle(root, "📁 Files on Mac")
        val headCard = card(root)
        filesPathText = label(headCard, "🏠 Home", 14f, TEXT, bold = true)
        row(headCard,
            "⬆ Up" to {
                val p = fsParent
                if (p != null) loadFiles(p) else toast("Already at the top")
            },
            "🏠 Home" to { loadFiles("") },
            "📥 Drop folder" to { goDropFolder() }
        )
        row(headCard,
            "⬆ Upload here" to { pickFileToUpload(fsPath) },
            "📁 New folder" to { mkdirDialog() },
            "🔄 Refresh" to { loadFiles(fsPath) }
        )
        filesListBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(filesListBox)
        label(root, "Tap a folder to open it. Tap a file (or long-press anything) for options. " +
            "Drop folder = ~/Downloads/CybermanMac.", 12f, MUTED)
    }

    private fun goDropFolder() {
        if (fsRoot.isNotEmpty()) {
            loadFiles("$fsRoot/Downloads/CybermanMac")
        } else {
            // Need the home root first to build the absolute drop path.
            loadFiles("") {
                if (fsRoot.isNotEmpty()) loadFiles("$fsRoot/Downloads/CybermanMac")
            }
        }
    }

    private fun loadFiles(path: String, after: (() -> Unit)? = null) {
        if (!prefs.isConfigured()) {
            toast("⚠ Set up your Mac in Settings first")
            return
        }
        thread {
            try {
                val r = api.get("/api/fs/list?path=" + api.enc(path))
                val rootPath = r.optString("root")
                val curPath = r.optString("path", path)
                val parent = if (r.has("parent") && !r.isNull("parent"))
                    r.optString("parent").ifEmpty { null } else null
                val arr = r.optJSONArray("entries")
                val entries = mutableListOf<FsEntry>()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val e = arr.optJSONObject(i) ?: continue
                        entries.add(FsEntry(
                            name = e.optString("name"),
                            path = e.optString("path"),
                            isDir = e.optBoolean("isDir"),
                            bytes = e.optLong("bytes"),
                            modified = formatModified(e.opt("modified"))
                        ))
                    }
                }
                entries.sortWith(compareByDescending<FsEntry> { it.isDir }
                    .thenBy { it.name.lowercase() })
                runOnUiThread {
                    fsRoot = rootPath
                    fsPath = curPath
                    fsParent = parent
                    fsLoadedOnce = true
                    filesPathText.text = displayPath(curPath)
                    renderFiles(entries)
                    after?.invoke()
                }
            } catch (e: Exception) {
                toast("⚠ ${e.message}")
            }
        }
    }

    private fun displayPath(path: String): String = when {
        path.isEmpty() -> "🏠 Home"
        fsRoot.isNotEmpty() && path == fsRoot -> "🏠 ~ (home)"
        fsRoot.isNotEmpty() && path.startsWith("$fsRoot/") -> "🏠 ~" + path.removePrefix(fsRoot)
        else -> path
    }

    private fun formatModified(raw: Any?): String {
        if (raw == null || raw == JSONObject.NULL) return ""
        val asLong = when (raw) {
            is Number -> raw.toLong()
            is String -> raw.toLongOrNull()
            else -> null
        }
        if (asLong != null && asLong > 0) {
            // Accept epoch seconds or milliseconds.
            val millis = if (asLong < 100_000_000_000L) asLong * 1000 else asLong
            return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(millis))
        }
        val s = raw.toString()
        return if (s.length >= 16) s.substring(0, 16).replace('T', ' ') else s
    }

    private fun formatSize(bytes: Long): String = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "${bytes / 1024} KB"
        bytes < 1024L * 1024 * 1024 -> "${"%.1f".format(bytes / 1048576.0)} MB"
        else -> "${"%.2f".format(bytes / 1073741824.0)} GB"
    }

    private fun fileIcon(entry: FsEntry): String {
        if (entry.isDir) return "📁"
        return when (entry.name.substringAfterLast('.', "").lowercase()) {
            "jpg", "jpeg", "png", "gif", "heic", "webp", "bmp", "svg" -> "🖼"
            "mp3", "wav", "m4a", "aac", "flac", "ogg" -> "🎵"
            "mp4", "mov", "mkv", "avi", "webm" -> "🎬"
            "pdf" -> "📕"
            "zip", "tar", "gz", "rar", "7z", "dmg" -> "📦"
            "txt", "md", "rtf" -> "📄"
            "doc", "docx", "pages" -> "📘"
            "xls", "xlsx", "csv", "numbers" -> "📗"
            "ppt", "pptx", "key" -> "📙"
            "swift", "kt", "java", "py", "js", "ts", "go", "c", "cpp", "h", "sh", "json", "html", "css" -> "💻"
            "app" -> "🚀"
            else -> "🗎"
        }
    }

    private fun renderFiles(entries: List<FsEntry>) {
        filesListBox.removeAllViews()
        if (entries.isEmpty()) {
            label(filesListBox, "This folder is empty.", 14f, MUTED)
            return
        }
        for (entry in entries) {
            val rowView = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                background = rounded(SURFACE, dp(10).toFloat())
                setPadding(dp(12), dp(10), dp(12), dp(10))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
                isClickable = true
                setOnClickListener {
                    if (entry.isDir) loadFiles(entry.path) else fileOptions(entry)
                }
                setOnLongClickListener { fileOptions(entry); true }
            }
            val icon = TextView(this).apply {
                text = fileIcon(entry); textSize = 22f
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { marginEnd = dp(10); gravity = Gravity.CENTER_VERTICAL }
            }
            rowView.addView(icon)
            val texts = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            texts.addView(TextView(this).apply {
                text = entry.name; textSize = 15f; setTextColor(TEXT)
                maxLines = 2
            })
            val sub = buildString {
                if (!entry.isDir) append(formatSize(entry.bytes))
                if (entry.modified.isNotEmpty()) {
                    if (isNotEmpty()) append(" · ")
                    append(entry.modified)
                }
            }
            if (sub.isNotEmpty()) {
                texts.addView(TextView(this).apply {
                    text = sub; textSize = 12f; setTextColor(MUTED)
                })
            }
            rowView.addView(texts)
            filesListBox.addView(rowView)
        }
    }

    private fun fileOptions(entry: FsEntry) {
        val options = mutableListOf<String>()
        if (entry.isDir) options.add("📂 Open folder")
        else options.add("⬇ Download to phone")
        options.add("🖥 Open on Mac")
        options.add("✏ Rename")
        options.add("🗑 Delete")
        AlertDialog.Builder(this)
            .setTitle("${fileIcon(entry)} ${entry.name}")
            .setItems(options.toTypedArray()) { _, which ->
                when (options[which]) {
                    "📂 Open folder" -> loadFiles(entry.path)
                    "⬇ Download to phone" -> downloadEntry(entry)
                    "🖥 Open on Mac" -> async {
                        api.post("/api/fs/open", JSONObject().put("path", entry.path))
                        "Opened ${entry.name} on Mac"
                    }
                    "✏ Rename" -> renameDialog(entry)
                    "🗑 Delete" -> deleteConfirm(entry)
                }
            }
            .show()
    }

    private fun downloadEntry(entry: FsEntry) {
        async {
            val dir = getExternalFilesDir(null) ?: filesDir
            val safeName = entry.name.replace(Regex("[/\\\\]"), "_")
            val dest = File(dir, safeName)
            api.downloadPath(entry.path, dest)
            "Downloaded to ${dest.absolutePath}"
        }
    }

    private fun inputDialog(title: String, initial: String, hint: String,
                            positive: String, onOk: (String) -> Unit) {
        val input = EditText(this).apply {
            setText(initial)
            this.hint = hint
            setTextColor(TEXT); setHintTextColor(MUTED)
            setSelection(text.length)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(input)
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(box)
            .setPositiveButton(positive) { _, _ ->
                val v = input.text.toString().trim()
                if (v.isEmpty()) toast("Nothing entered") else onOk(v)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun renameDialog(entry: FsEntry) {
        inputDialog("Rename", entry.name, "New name", "Rename") { newName ->
            async {
                api.post("/api/fs/rename", JSONObject()
                    .put("path", entry.path).put("newName", newName))
                runOnUiThread { loadFiles(fsPath) }
                "Renamed to $newName"
            }
        }
    }

    private fun mkdirDialog() {
        inputDialog("New folder", "", "Folder name", "Create") { name ->
            async {
                api.post("/api/fs/mkdir", JSONObject()
                    .put("path", fsPath).put("name", name))
                runOnUiThread { loadFiles(fsPath) }
                "Created folder $name"
            }
        }
    }

    private fun deleteConfirm(entry: FsEntry) {
        AlertDialog.Builder(this)
            .setTitle("Delete ${entry.name}?")
            .setMessage(if (entry.isDir)
                "This deletes the folder on your Mac. This can't be undone from the phone."
            else
                "This deletes the file on your Mac. This can't be undone from the phone.")
            .setPositiveButton("Delete") { _, _ -> deleteEntry(entry, cmdPassword) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun deleteEntry(entry: FsEntry, password: String) {
        if (!prefs.isConfigured()) { toast("⚠ Set up your Mac in Settings first"); return }
        thread {
            try {
                api.post("/api/fs/delete", JSONObject()
                    .put("path", entry.path).put("password", password))
                toast("Deleted ${entry.name}")
                runOnUiThread { loadFiles(fsPath) }
            } catch (e: Exception) {
                val msg = e.message ?: ""
                if (msg.contains("command password", ignoreCase = true)) {
                    runOnUiThread {
                        promptCommandPassword("Command password needed to delete") { pw ->
                            deleteEntry(entry, pw)
                        }
                    }
                } else {
                    toast("⚠ $msg")
                }
            }
        }
    }

    private fun pickFileToUpload(dir: String?) {
        if (!prefs.isConfigured()) { toast("⚠ Set up your Mac in Settings first"); return }
        pendingUploadDir = dir
        val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
        startActivityForResult(intent, 42)
    }

    // ---------- Screen ----------
    private fun buildScreen(root: LinearLayout) {
        sectionTitle(root, "🖥 Mac screen")
        shotView = ZoomImageView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(340)
            ).apply { bottomMargin = dp(6) }
            background = rounded(SURFACE, dp(12).toFloat())
            onControlTap = { fx, fy -> screenClick(fx, fy, right = false) }
            onControlRightClick = { fx, fy -> screenClick(fx, fy, right = true) }
            onControlDragStart = { fx, fy ->
                val (x, y) = fractionToPoints(fx, fy)
                mouse("moveto", x = x, y = y)
                mouse("dragstart", x = x, y = y)
            }
            onControlDragMove = { dfx, dfy ->
                val (dw, dh) = displayPoints()
                mouse("dragmove",
                    dx = (dfx * dw).toInt(), dy = (dfy * dh).toInt(), quiet = true)
            }
            onControlDragEnd = {
                mouse("dragend")
            }
            onControlScroll = { amt -> mouse("scroll", scrollY = amt, quiet = true) }
        }
        root.addView(shotView)
        shotHint = label(root, "View mode: pinch to zoom, drag to pan.", 12f, MUTED)

        // View / Control mode toggle
        val modeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        lateinit var viewBtn: Button
        lateinit var controlBtn: Button
        fun refreshModeButtons() {
            viewBtn.background = rounded(if (!screenControlMode) ACCENT else SURFACE2, dp(10).toFloat())
            viewBtn.setTextColor(if (!screenControlMode) Color.BLACK else TEXT)
            controlBtn.background = rounded(if (screenControlMode) ACCENT else SURFACE2, dp(10).toFloat())
            controlBtn.setTextColor(if (screenControlMode) Color.BLACK else TEXT)
            shotView.controlMode = screenControlMode
            shotHint.text = if (screenControlMode)
                "Control mode: tap = click · long-press = right click · drag = drag · 2-finger drag = scroll."
            else
                "View mode: pinch to zoom, drag to pan."
        }
        viewBtn = styledButton("👁 View").apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                .apply { marginEnd = dp(6) }
            setOnClickListener { screenControlMode = false; refreshModeButtons() }
        }
        controlBtn = styledButton("🖱 Control").apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener {
                screenControlMode = true
                refreshModeButtons()
                fetchScreenInfo()
                if (!shotLoadedOnce) refreshScreenshot(auto = false)
            }
        }
        modeRow.addView(viewBtn); modeRow.addView(controlBtn)
        root.addView(modeRow)
        refreshModeButtons()

        row(root,
            "📸 Screenshot" to { refreshScreenshot(auto = false) },
            "🔄 Refresh" to { refreshScreenshot(auto = false) },
            "⤢ Reset zoom" to { shotView.resetZoom() }
        )
        row(root,
            "⬆ Scroll up" to { mouse("scroll", scrollY = 6); refreshScreenshotSoon() },
            "⬇ Scroll down" to { mouse("scroll", scrollY = -6); refreshScreenshotSoon() }
        )

        val autoCard = card(root)
        val autoRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        autoRow.addView(TextView(this).apply {
            text = "Auto-refresh"
            textSize = 15f; setTextColor(TEXT)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                .apply { gravity = Gravity.CENTER_VERTICAL }
        })
        autoRefreshSwitch = Switch(this).apply {
            isChecked = false
            setOnCheckedChangeListener { _, checked ->
                if (checked) {
                    refreshScreenshot(auto = true)
                    startPollersForTab()
                }
            }
        }
        autoRow.addView(autoRefreshSwitch)
        autoCard.addView(autoRow)
        label(autoCard, "Refresh every:", 12f, MUTED)
        intervalRow(autoCard, intervalButtons)
    }

    /** Segmented 1s/2s/5s interval picker, persisted in Prefs. */
    private fun intervalRow(parent: LinearLayout, registry: MutableMap<Int, Button>) {
        val r = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        for (sec in listOf(1, 2, 5)) {
            val b = styledButton("${sec}s").apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                    .apply { marginEnd = dp(6) }
                setOnClickListener {
                    prefs.screenIntervalSec = sec
                    syncIntervalUi()
                    if (currentTab == 3) startPollersForTab()
                }
            }
            registry[sec] = b
            r.addView(b)
        }
        parent.addView(r)
        syncIntervalUi()
    }

    private fun syncIntervalUi() {
        for (registry in listOf(intervalButtons, settingsIntervalButtons)) {
            for ((sec, b) in registry) {
                val selected = sec == prefs.screenIntervalSec
                b.background = rounded(if (selected) ACCENT else SURFACE2, dp(10).toFloat())
                b.setTextColor(if (selected) Color.BLACK else TEXT)
            }
        }
    }

    private fun fetchScreenInfo() {
        if (!prefs.isConfigured()) return
        thread {
            try {
                val r = api.get("/api/screen/info")
                val w = r.optDouble("displayWidth", 0.0)
                val h = r.optDouble("displayHeight", 0.0)
                if (w > 0 && h > 0) { displayW = w; displayH = h }
            } catch (e: Exception) {
                // Fall back to screenshot original pixels / 2 (Retina scale).
            }
        }
    }

    /**
     * Mac display size in points. Prefers /api/screen/info; fallback is the
     * screenshot's original pixel size divided by 2 (typical Retina scale),
     * and finally the bitmap size / 2.
     */
    private fun displayPoints(): Pair<Double, Double> {
        if (displayW > 0 && displayH > 0) return displayW to displayH
        if (origW > 0 && origH > 0) return (origW / 2.0) to (origH / 2.0)
        return 960.0 to 600.0
    }

    private fun fractionToPoints(fx: Float, fy: Float): Pair<Double, Double> {
        val (dw, dh) = displayPoints()
        return (fx * dw) to (fy * dh)
    }

    private fun screenClick(fx: Float, fy: Float, right: Boolean) {
        val (x, y) = fractionToPoints(fx, fy)
        mouse("moveto", x = x, y = y)
        mouse(if (right) "rightclick" else "click", x = x, y = y)
        refreshScreenshotSoon()
    }

    private fun refreshScreenshotSoon() {
        handler.postDelayed({
            if (currentTab == 3 && resumed) refreshScreenshot(auto = true)
        }, 450)
    }

    private fun refreshScreenshot(auto: Boolean) {
        if (!prefs.isConfigured()) {
            if (!auto) toast("⚠ Set up your Mac in Settings first")
            return
        }
        if (!shotInFlight.compareAndSet(false, true)) return
        thread {
            try {
                // Auto refresh is lighter; manual grab is sharper.
                val r = if (auto) api.screenshot2(1600, 75) else api.screenshot2(2000, 85)
                if (r.origWidth > 0) { origW = r.origWidth; origH = r.origHeight }
                runOnUiThread {
                    shotView.showBitmap(r.bitmap, keepTransform = auto || shotLoadedOnce)
                    shotLoadedOnce = true
                }
                if (!auto) toast("Screenshot updated (${r.bitmap.width}×${r.bitmap.height})")
            } catch (e: Exception) {
                if (!auto) toast("⚠ ${e.message}")
            } finally {
                shotInFlight.set(false)
            }
        }
    }

    // ---------- Terminal (1.0, dark) ----------
    private fun buildTerminal(root: LinearLayout) {
        sectionTitle(root, "💻 Terminal")
        val termCard = card(root)
        pwField = field(termCard, "Command password (set on Mac agent)", password = true)
        pwField.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {
                cmdPassword = s?.toString() ?: ""
            }
            override fun afterTextChanged(s: Editable?) {}
        })
        label(termCard, "Session only — shared with automations & file delete, never stored.",
            12f, MUTED)
        val cmdField = field(termCard, "Command, e.g. ls ~/Downloads")
        val output = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setTextColor(GREEN)
            background = rounded(Color.BLACK, dp(8).toFloat())
            setPadding(dp(8), dp(8), dp(8), dp(8))
            text = "$ ready"
        }
        val outScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(260)
            ).apply { bottomMargin = dp(6) }
            addView(output)
        }
        termCard.addView(outScroll)
        val historyBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        fun renderHistory() {
            historyBox.removeAllViews()
            for (h in prefs.commandHistory.take(8)) {
                val tv = TextView(this).apply {
                    text = "↺ $h"; textSize = 13f; setTextColor(MUTED)
                    setPadding(dp(4), dp(6), dp(4), dp(6))
                    setOnClickListener { cmdField.setText(h) }
                }
                historyBox.addView(tv)
            }
        }
        fun runCommand() {
            val cmd = cmdField.text.toString().trim()
            if (cmd.isEmpty()) return
            cmdPassword = pwField.text.toString()
            if (cmdPassword.isEmpty()) { toast("Enter the command password first"); return }
            if (!prefs.isConfigured()) { toast("⚠ Set up your Mac in Settings first"); return }
            output.text = "$ $cmd\nrunning…"
            thread {
                try {
                    val r = api.post("/api/shell", JSONObject()
                        .put("command", cmd).put("password", cmdPassword))
                    val out = r.optString("stdout")
                    val err = r.optString("stderr")
                    runOnUiThread {
                        output.text = buildString {
                            append("$ $cmd\n")
                            if (out.isNotEmpty()) append(out)
                            if (err.isNotEmpty()) append(if (out.endsWith("\n") || out.isEmpty()) err else "\n$err")
                            append("\n[exit ${r.optInt("exitCode")}]")
                        }
                        outScroll.post { outScroll.fullScroll(View.FOCUS_DOWN) }
                        prefs.commandHistory = (listOf(cmd) + prefs.commandHistory.filter { it != cmd })
                        renderHistory()
                    }
                } catch (e: Exception) {
                    runOnUiThread { output.text = "$ $cmd\n⚠ ${e.message}" }
                }
            }
        }
        btn(termCard, "▶ Run command", accent = true) { runCommand() }
        label(termCard, "Recent commands (tap to reuse):", 12f, MUTED)
        termCard.addView(historyBox)
        renderHistory()
    }

    // ---------- Automations ----------
    private fun loadAutomations() {
        automations.clear()
        if (!prefs.automationsSeeded) {
            automations.addAll(listOf(
                Automation("🔒 Lock Mac", "shortcut", "ctrl+cmd+q"),
                Automation("🌑 Display Off", "shell", "pmset displaysleepnow"),
                Automation("📥 Open Downloads", "shell", "open ~/Downloads"),
                Automation("🗣 Say hello", "say", "Hello Joseph, CybermanMac is online.")
            ))
            prefs.automationsSeeded = true
            saveAutomations()
            return
        }
        try {
            val arr = JSONArray(prefs.automationsJson)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                automations.add(Automation(
                    o.optString("name"), o.optString("type"), o.optString("value")))
            }
        } catch (e: Exception) {
            // Corrupt JSON: start empty rather than crash.
        }
    }

    private fun saveAutomations() {
        val arr = JSONArray()
        for (a in automations) {
            arr.put(JSONObject().put("name", a.name).put("type", a.type).put("value", a.value))
        }
        prefs.automationsJson = arr.toString()
    }

    private fun buildAutomations(root: LinearLayout) {
        sectionTitle(root, "⚡ Automations")
        label(root, "Tap to run. Long-press (or ✏) to edit, reorder or delete. " +
            "Shell automations use the session command password from the Terminal tab.",
            12f, MUTED)
        autoListBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(autoListBox)
        btn(root, "＋ Add automation", accent = true) { automationDialog(null) }
    }

    private fun renderAutomationGrids() {
        // Dashboard grid (tap to run)
        if (::dashAutoGrid.isInitialized) {
            dashAutoGrid.removeAllViews()
            if (automations.isEmpty()) {
                label(dashAutoGrid, "No automations yet — add some in the Auto tab.", 13f, MUTED)
            } else {
                buttonGrid(dashAutoGrid, 2, automations.map { a ->
                    a.name to { runAutomation(a) }
                })
            }
        }
        // Auto tab list
        if (::autoListBox.isInitialized) {
            autoListBox.removeAllViews()
            if (automations.isEmpty()) {
                label(autoListBox, "No automations yet.", 14f, MUTED)
            }
            for ((index, a) in automations.withIndex()) {
                val rowView = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    background = rounded(SURFACE, dp(10).toFloat())
                    setPadding(dp(12), dp(10), dp(8), dp(10))
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(6) }
                    isClickable = true
                    setOnClickListener { runAutomation(a) }
                    setOnLongClickListener { automationDialog(index); true }
                }
                val texts = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                texts.addView(TextView(this).apply {
                    text = a.name; textSize = 16f; setTextColor(TEXT)
                    setTypeface(typeface, Typeface.BOLD)
                })
                texts.addView(TextView(this).apply {
                    text = "${a.type}: ${a.value}"; textSize = 12f; setTextColor(MUTED)
                    maxLines = 2
                })
                rowView.addView(texts)
                val edit = styledButton("✏").apply {
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { gravity = Gravity.CENTER_VERTICAL }
                    setOnClickListener { automationDialog(index) }
                }
                rowView.addView(edit)
                autoListBox.addView(rowView)
            }
        }
    }

    private fun runAutomation(a: Automation) {
        if (!prefs.isConfigured()) { toast("⚠ Set up your Mac in Settings first"); return }
        if (a.type == "shell" && cmdPassword.isEmpty()) {
            promptCommandPassword("Command password for “${a.name}”") { runAutomation(a) }
            return
        }
        thread {
            try {
                val r = api.post("/api/automation/run", JSONObject()
                    .put("type", a.type)
                    .put("value", a.value)
                    .put("password", cmdPassword))
                if (a.type == "shell") {
                    val firstLine = (r.optString("stdout").ifEmpty { r.optString("stderr") })
                        .lineSequence().firstOrNull { it.isNotBlank() } ?: ""
                    toast("▶ ${a.name}: exit ${r.optInt("exitCode")}" +
                        if (firstLine.isNotEmpty()) " · $firstLine" else "")
                } else {
                    toast("▶ ${a.name} done")
                }
            } catch (e: Exception) {
                toast("⚠ ${a.name}: ${e.message}")
            }
        }
    }

    private fun automationDialog(index: Int?) {
        val existing = index?.let { automations.getOrNull(it) }
        val types = listOf("shell", "app", "url", "shortcut", "say", "notify")
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
        }
        val nameField = EditText(this).apply {
            hint = "Name, e.g. 🔒 Lock Mac"
            setText(existing?.name ?: "")
            setTextColor(TEXT); setHintTextColor(MUTED)
        }
        box.addView(nameField)
        val typeSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity,
                android.R.layout.simple_spinner_item, types).apply {
                setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
            }
            setSelection(types.indexOf(existing?.type ?: "shell").coerceAtLeast(0))
        }
        box.addView(typeSpinner)
        val valueField = EditText(this).apply {
            hint = "Value: shell command / app name / URL / shortcut (cmd+c) / text"
            setText(existing?.value ?: "")
            setTextColor(TEXT); setHintTextColor(MUTED)
            minLines = 2
            gravity = Gravity.TOP
        }
        box.addView(valueField)
        if (existing != null) {
            val moveRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val up = styledButton("⬆ Move up").apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                    .apply { marginEnd = dp(6) }
            }
            val down = styledButton("⬇ Move down").apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            moveRow.addView(up); moveRow.addView(down)
            box.addView(moveRow)
            // Wired after dialog creation so they can dismiss it.
            up.tag = "up"; down.tag = "down"
            box.tag = listOf(up, down)
        }
        val builder = AlertDialog.Builder(this)
            .setTitle(if (existing == null) "Add automation" else "Edit automation")
            .setView(box)
            .setPositiveButton("Save") { _, _ ->
                val name = nameField.text.toString().trim()
                val value = valueField.text.toString().trim()
                val type = types[typeSpinner.selectedItemPosition]
                if (name.isEmpty() || value.isEmpty()) {
                    toast("Name and value are both needed")
                    return@setPositiveButton
                }
                if (existing == null) {
                    automations.add(Automation(name, type, value))
                } else {
                    existing.name = name; existing.type = type; existing.value = value
                }
                saveAutomations()
                renderAutomationGrids()
                toast("Saved “$name”")
            }
            .setNegativeButton("Cancel", null)
        if (existing != null) {
            builder.setNeutralButton("🗑 Delete") { _, _ ->
                automations.removeAt(index)
                saveAutomations()
                renderAutomationGrids()
                toast("Deleted “${existing.name}”")
            }
        }
        val dialog = builder.show()
        // Reorder buttons (edit dialog only)
        @Suppress("UNCHECKED_CAST")
        val moveButtons = box.tag as? List<Button>
        if (moveButtons != null && index != null) {
            moveButtons[0].setOnClickListener {
                if (index > 0) {
                    val tmp = automations[index - 1]
                    automations[index - 1] = automations[index]
                    automations[index] = tmp
                    saveAutomations(); renderAutomationGrids()
                }
                dialog.dismiss()
            }
            moveButtons[1].setOnClickListener {
                if (index < automations.size - 1) {
                    val tmp = automations[index + 1]
                    automations[index + 1] = automations[index]
                    automations[index] = tmp
                    saveAutomations(); renderAutomationGrids()
                }
                dialog.dismiss()
            }
        }
    }

    // ---------- Settings ----------
    private fun testConnection(mode: ConnectionMode, host: String, port: Int, token: String) {
        val addressError = ConnectionPolicy.validateAddress(mode, host)
        if (addressError != null) { toast(addressError); return }
        val portError = ConnectionPolicy.validatePort(port)
        if (portError != null) { toast(portError); return }
        if (token.isBlank()) { toast("Enter the pairing token shown by the Mac agent."); return }

        prefs.setHostFor(mode, host)
        prefs.setPortFor(mode, port)
        prefs.token = token
        if (mode == ConnectionMode.LOCAL_WIFI && !networkRoutes.trustedLocalWifiAvailable()) {
            toast("Connect to a trusted Wi-Fi network before enabling local HTTP.")
            return
        }
        if (mode == ConnectionMode.LOCAL_WIFI &&
            (!prefs.localWifiAcknowledged || !networkRoutes.localWifiAcknowledged())
        ) {
            AlertDialog.Builder(this)
                .setTitle("Enable unencrypted local Wi-Fi?")
                .setMessage(
                    "This legacy connection uses plain HTTP. Anyone able to observe this Wi-Fi " +
                        "network could capture the pairing token and command password. Use it " +
                        "only on a trusted network. CybermanMac will never fall back to this mode."
                )
                .setPositiveButton("Acknowledge and test") { _, _ ->
                    prefs.localWifiAcknowledged = true
                    if (networkRoutes.acknowledgeCurrentLocalWifi()) {
                        activateAndTest(mode)
                    } else {
                        toast("Wi-Fi changed. Review the warning again before connecting.")
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        } else {
            activateAndTest(mode)
        }
    }

    private fun activateAndTest(mode: ConnectionMode) {
        if (!testInFlight.compareAndSet(false, true)) {
            toast("A connection test is already running.")
            return
        }
        prefs.connectionMode = mode
        val epoch = connectionEpoch.incrementAndGet()
        dashboardHostLabel.text = prefs.host.ifBlank { "Your Mac" }
        dashboardModeLabel.text = modeLabel(mode).uppercase(Locale.ROOT)
        thread {
            try {
                val response = api.get("/api/ping")
                val host = response.optString("host", prefs.host)
                val version = response.optString("version")
                val status = "${modeLabel(mode)} · connected to $host" +
                    if (version.isNotEmpty()) " · agent $version" else ""
                setStatus(true, status, epoch, mode)
                toast("Connected: $status")
                runOnUiThread {
                    if (connectionEpoch.get() == epoch && prefs.connectionMode == mode) showTab(0)
                }
            } catch (e: Exception) {
                setStatus(false, "${modeLabel(mode)} · ${prefs.host}:${prefs.port} — ${e.message}", epoch, mode)
                toast("Connection test failed: ${e.message}")
            } finally {
                testInFlight.set(false)
            }
        }
    }

    private fun buildSettings(root: LinearLayout) {
        sectionTitle(root, "⚙ Secure Mac connection")
        label(root, "Choose a route explicitly. The pairing token is shared by both profiles.", 13f, MUTED)

        val tokenCard = card(root)
        label(tokenCard, "Pairing token", 14f, TEXT, bold = true)
        val tokenField = field(tokenCard, "Token shown during Mac-agent pairing", password = true)
            .apply { if (prefs.token.isNotEmpty()) setText(prefs.token) }

        val tailscaleCard = card(root)
        label(tailscaleCard, "🔒 Tailscale · preferred", 15f, TEXT, bold = true)
        label(
            tailscaleCard,
            "Uses the active Android VPN route to the Mac's Tailscale IP. Requests stop if that route disappears.",
            12f,
            MUTED
        )
        val tailscaleHostField = field(tailscaleCard, "Mac Tailscale IP (100.x or fd7a:…)")
            .apply { setText(prefs.tailscaleHost) }
        val tailscalePortField = field(tailscaleCard, "Tailscale agent port").apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setText(prefs.tailscalePort.toString())
        }
        btn(tailscaleCard, "Use & test Tailscale", accent = true) {
            testConnection(
                ConnectionMode.TAILSCALE,
                tailscaleHostField.text.toString(),
                tailscalePortField.text.toString().toIntOrNull() ?: 0,
                tokenField.text.toString()
            )
        }

        val localCard = card(root)
        label(localCard, "⚠ Local Wi-Fi · unencrypted HTTP", 15f, GOLD, bold = true)
        label(
            localCard,
            "Optional legacy mode. Use only on a trusted home network. It is never an automatic fallback.",
            12f,
            MUTED
        )
        val localHostField = field(localCard, "Mac local IP (for example 192.168.1.20)")
            .apply { setText(prefs.localHost) }
        val localPortField = field(localCard, "Local agent port").apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setText(prefs.localPort.toString())
        }
        btn(localCard, "Use & test local Wi-Fi", accent = false) {
            testConnection(
                ConnectionMode.LOCAL_WIFI,
                localHostField.text.toString(),
                localPortField.text.toString().toIntOrNull() ?: 0,
                tokenField.text.toString()
            )
        }

        sectionTitle(root, "🖱 Trackpad")
        val sensCard = card(root)
        sensitivitySeek(sensCard, isSettings = true)

        sectionTitle(root, "🖥 Screen")
        val screenCard = card(root)
        label(screenCard, "Default auto-refresh interval:", 13f, MUTED)
        intervalRow(screenCard, settingsIntervalButtons)

        sectionTitle(root, "ℹ About")
        val aboutCard = card(root)
        label(aboutCard, "CybermanMac 2.3", 16f, TEXT, bold = true)
        label(aboutCard,
            "Control your Mac from your phone over your home Wi-Fi: live monitor, " +
                "trackpad & keyboard, file manager, screen view/control, terminal " +
                "and one-tap automations.", 13f, MUTED)
        label(aboutCard, "🔐 Security", 15f, TEXT, bold = true)
        label(aboutCard,
            "• Tailscale mode binds requests to the active VPN network and requires a Tailscale IP. " +
                "There is no HTTP fallback.\n" +
                "• Local Wi-Fi uses unencrypted HTTP and requires a separate acknowledgement. " +
                "Use it only on a trusted network.\n" +
                "• The pairing token is encrypted on this phone with Android Keystore; the agent " +
                "stores only its hash after migrating an existing config.\n" +
                "• Shell commands and protected file deletion also require the Mac command password. " +
                "It remains session-only in the app.", 13f, MUTED)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 42 || resultCode != RESULT_OK) return
        val uri: Uri = data?.data ?: return
        val targetDir = pendingUploadDir
        thread {
            try {
                var name = "upload.bin"
                contentResolver.query(uri, null, null, null, null)?.use { c ->
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && c.moveToFirst()) name = c.getString(idx) ?: name
                }
                val tmp = File(cacheDir, "upload.tmp")
                contentResolver.openInputStream(uri)?.use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                } ?: throw RuntimeException("Could not read file")
                val r = if (targetDir == null) api.upload(tmp, name)
                        else api.uploadTo(targetDir, tmp, name)
                toast("Uploaded ${r.optString("name", name)} to Mac")
                if (targetDir != null) runOnUiThread { loadFiles(fsPath) }
            } catch (e: Exception) {
                toast("⚠ Upload failed: ${e.message}")
            }
        }
    }
}