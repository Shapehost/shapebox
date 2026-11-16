package com.agentscloud.apiprobe;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.view.MotionEvent;
import android.view.Gravity;
import android.view.ViewGroup;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private final ProbeState state = new ProbeState();
    private float startX, startY;
    private boolean touching;
    private Button tap;
    private TextView swipe;
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(32, 48, 32, 32);
        column.setBackgroundColor(Color.rgb(245, 248, 252));
        TextView title = new TextView(this);
        title.setText("Agents Cloud API Probe"); title.setTextSize(26); title.setTextColor(Color.BLACK);
        column.addView(title);
        TextView hint = new TextView(this);
        hint.setText("Normal launcher. No permissions or launch extras.\nTap the button, then swipe the blue area horizontally.");
        hint.setTextSize(18); hint.setTextColor(Color.DKGRAY); column.addView(hint);
        tap = new Button(this); tap.setTextSize(22); tap.setAllCaps(false);
        tap.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { state.tap(); render(); } });
        column.addView(tap, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 120));
        swipe = new TextView(this); swipe.setTextSize(24); swipe.setGravity(Gravity.CENTER);
        swipe.setTextColor(Color.BLACK);
        swipe.setOnTouchListener(new View.OnTouchListener() { public boolean onTouch(View v, MotionEvent event) {
            switch (event.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    touching = true; startX = event.getX(); startY = event.getY(); return true;
                case MotionEvent.ACTION_UP:
                    if (touching) state.swipe(event.getX() - startX, event.getY() - startY);
                    touching = false; render(); v.performClick(); return true;
                case MotionEvent.ACTION_CANCEL:
                case MotionEvent.ACTION_POINTER_DOWN:
                    touching = false; return true;
                default: return true;
            }
        }});
        column.addView(swipe, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(column); render();
    }
    private void render() {
        tap.setText("Tap count: " + state.taps()); tap.setContentDescription(tap.getText());
        swipe.setText("Swipe: " + state.swipe()); swipe.setContentDescription(swipe.getText());
        swipe.setBackgroundColor(state.swipe().equals("left") ? Color.rgb(170, 225, 190) : state.swipe().equals("right") ? Color.rgb(255, 220, 160) : Color.rgb(170, 205, 245));
    }
}
