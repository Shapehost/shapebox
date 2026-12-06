package com.agentscloud.jnidurable;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.MotionEvent;
import android.view.View;

/** AC durable screen v1; the same layout as the Kotlin fixture's DurableScreen. */
final class DurableScreen extends View {
    static final String[] STATE_NAMES = {"none", "ok", "bad"};
    static final int[] STATE_COLORS = {Color.rgb(120, 140, 160), Color.rgb(60, 180, 75), Color.rgb(220, 50, 50)};
    static final int BIT_ON = Color.rgb(250, 250, 250), BIT_OFF = Color.rgb(20, 20, 20);
    interface Writer { void write(); }
    private final int identity;
    private final String label;
    private final Writer writer;
    private final Paint paint = new Paint();
    private DurableModel model = new DurableModel(DurableModel.NONE, 0, 0);
    private boolean downInWrite;

    DurableScreen(Context context, int identity, String label, Writer writer) {
        super(context);
        this.identity = identity; this.label = label; this.writer = writer;
    }

    void setModel(DurableModel m) {
        model = m;
        setContentDescription("state " + STATE_NAMES[m.state] + " generation " + m.generation + " check " + m.check);
        invalidate();
    }

    DurableModel model() { return model; }

    @Override protected void onDraw(Canvas canvas) {
        int w = getWidth(), h = getHeight(), band = h / 4;
        paint.setAntiAlias(false);
        paint.setColor(identity);
        canvas.drawRect(0, 0, w, band, paint);
        paint.setColor(STATE_COLORS[model.state]);
        canvas.drawRect(0, band, w, 2 * band, paint);
        int bits = model.bits();
        for (int i = 0; i < 16; i++) {
            paint.setColor(((bits >> (15 - i)) & 1) == 1 ? BIT_ON : BIT_OFF);
            canvas.drawRect(i * w / 16, 2 * band, (i + 1) * w / 16, 3 * band, paint);
        }
        paint.setColor(identity);
        canvas.drawRect(0, 3 * band, w, h, paint);
        paint.setAntiAlias(true);
        paint.setColor(Color.BLACK);
        paint.setTextSize(24);
        paint.setTextAlign(Paint.Align.CENTER);
        canvas.drawText(label, w / 2f, h - 24, paint);
    }

    @Override public boolean onTouchEvent(MotionEvent event) {
        boolean inWrite = event.getY() >= 0 && event.getY() < getHeight() / 4;
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN: downInWrite = inWrite; break;
            case MotionEvent.ACTION_UP:
                if (downInWrite && inWrite) writer.write();
                downInWrite = false; performClick(); break;
            case MotionEvent.ACTION_CANCEL:
            case MotionEvent.ACTION_POINTER_DOWN: downInWrite = false; break;
            default: break;
        }
        return true;
    }

    @Override public boolean performClick() { return super.performClick(); }
}
