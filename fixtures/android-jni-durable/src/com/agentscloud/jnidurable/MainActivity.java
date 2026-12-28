package com.agentscloud.jnidurable;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.view.WindowManager;
import java.io.File;

/**
 * x86_64 JNI durable-data fixture. A tap on the top band asks native code to
 * write the next generation (temporary file, fsync, rename, directory fsync);
 * a failed write overrides the native read-back of files/ac-durable/record.
 */
public final class MainActivity extends Activity {
    static { System.loadLibrary("jnidurable"); }
    private DurableScreen screen;
    private final DurableModel.WriteStatus writes = new DurableModel.WriteStatus();

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        screen = new DurableScreen(this, Color.rgb(60, 170, 170), "JNI x86_64 durable: tap the top band to write", new DurableScreen.Writer() {
            public void write() { MainActivity.this.write(); }
        });
        setContentView(screen);
    }

    @Override protected void onResume() {
        super.onResume();
        screen.setModel(read());
    }

    private String dir() { return new File(getFilesDir(), "ac-durable").getPath(); }

    private DurableModel read() { return writes.read(Native.read(dir(), getPackageName())); }

    private void write() {
        int next = read().next();
        if (next > 0) writes.record(Native.write(dir(), getPackageName(), next));
        screen.setModel(read());
    }
}
