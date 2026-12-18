package dev.privacyshield

import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.TextView
import kotlin.math.abs

/** Tiny draggable floating badge: shows the blocked counter, tap toggles the shield. */
class OverlayController(private val ctx: Context) {
    private val wm = ctx.getSystemService(WindowManager::class.java)
    private val bg = GradientDrawable().apply { cornerRadius = 40f; setColor(Color.argb(220, 27, 30, 36)) }
    private val view = TextView(ctx).apply {
        setTextColor(Color.WHITE)
        textSize = 13f
        setPadding(28, 14, 28, 14)
        background = bg
        text = "🛡 …"
    }
    private val params = WindowManager.LayoutParams(
        WindowManager.LayoutParams.WRAP_CONTENT,
        WindowManager.LayoutParams.WRAP_CONTENT,
        WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
        PixelFormat.TRANSLUCENT
    ).apply { gravity = Gravity.TOP or Gravity.START; x = 24; y = 200 }
    private var enabled = true

    fun show() {
        var sx = 0; var sy = 0; var tx = 0f; var ty = 0f; var moved = false
        view.setOnTouchListener { v, e ->
            when (e.action) {
                MotionEvent.ACTION_DOWN -> { sx = params.x; sy = params.y; tx = e.rawX; ty = e.rawY; moved = false }
                MotionEvent.ACTION_MOVE -> {
                    val dx = e.rawX - tx; val dy = e.rawY - ty
                    if (abs(dx) + abs(dy) > 12) moved = true
                    params.x = sx + dx.toInt(); params.y = sy + dy.toInt()
                    wm.updateViewLayout(view, params)
                }
                MotionEvent.ACTION_UP -> if (!moved) {
                    ShieldNative.cmd("set_enabled", "enabled" to !enabled); v.performClick()
                }
            }
            true
        }
        wm.addView(view, params)
    }

    fun update(on: Boolean, blocked: Long) {
        enabled = on
        view.text = "🛡 ${if (on) blocked.toString() else "OFF"}"
        bg.setStroke(4, if (on) Color.rgb(46, 204, 113) else Color.rgb(231, 76, 60))
    }

    fun hide() {
        runCatching { wm.removeView(view) }
    }
}
