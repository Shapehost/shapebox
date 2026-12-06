package com.agentscloud.kotlindurable

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.view.MotionEvent
import android.view.View

/**
 * AC durable screen v1: four equal bands of height H/4 (the last takes the
 * remainder). Band 0 is the app identity colour and the write target, band 1
 * the state colour, band 2 sixteen equal cells (bits, most significant
 * first), band 3 the identity colour again with a small label at its foot.
 */
class DurableScreen(context: Context, private val identity: Int, private val label: String, private val onWrite: () -> Unit) : View(context) {
    var model: DurableRecord.Model = DurableRecord.Model(DurableRecord.NONE, 0, 0)
        set(value) { field = value; contentDescription = describe(value); invalidate() }
    private val paint = Paint()
    private var downInWrite = false

    private fun describe(m: DurableRecord.Model): String =
        "state " + STATE_NAMES[m.state] + " generation " + m.generation + " check " + m.check

    override fun onDraw(canvas: Canvas) {
        val w = width
        val h = height
        val band = h / 4
        paint.isAntiAlias = false
        paint.color = identity
        canvas.drawRect(0f, 0f, w.toFloat(), band.toFloat(), paint)
        paint.color = STATE_COLORS[model.state]
        canvas.drawRect(0f, band.toFloat(), w.toFloat(), (2 * band).toFloat(), paint)
        val bits = model.bits()
        for (i in 0 until 16) {
            paint.color = if ((bits shr (15 - i)) and 1 == 1) BIT_ON else BIT_OFF
            canvas.drawRect((i * w / 16).toFloat(), (2 * band).toFloat(), ((i + 1) * w / 16).toFloat(), (3 * band).toFloat(), paint)
        }
        paint.color = identity
        canvas.drawRect(0f, (3 * band).toFloat(), w.toFloat(), h.toFloat(), paint)
        paint.isAntiAlias = true
        paint.color = Color.BLACK
        paint.textSize = 24f
        paint.textAlign = Paint.Align.CENTER
        canvas.drawText(label, w / 2f, h - 24f, paint)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val inWrite = event.y >= 0 && event.y < height / 4
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> downInWrite = inWrite
            MotionEvent.ACTION_UP -> {
                if (downInWrite && inWrite) onWrite()
                downInWrite = false
                performClick()
            }
            MotionEvent.ACTION_CANCEL, MotionEvent.ACTION_POINTER_DOWN -> downInWrite = false
        }
        return true
    }

    override fun performClick(): Boolean = super.performClick()

    companion object {
        val STATE_NAMES = arrayOf("none", "ok", "bad")
        val STATE_COLORS = intArrayOf(Color.rgb(120, 140, 160), Color.rgb(60, 180, 75), Color.rgb(220, 50, 50))
        val BIT_ON = Color.rgb(250, 250, 250)
        val BIT_OFF = Color.rgb(20, 20, 20)
    }
}
