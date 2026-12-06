package com.agentscloud.armonly;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/**
 * Negative fixture: native code only for arm64-v8a and armeabi-v7a. The x86_64
 * Android runtime has no ARM translation, so this package must be refused
 * before installation (apk_native_abi_unsupported); it must never run there.
 */
public final class MainActivity extends Activity {
    static { System.loadLibrary("armonly"); }
    private static native int marker();
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView view = new TextView(this);
        view.setText("ARM-only fixture marker " + marker());
        setContentView(view);
    }
}
