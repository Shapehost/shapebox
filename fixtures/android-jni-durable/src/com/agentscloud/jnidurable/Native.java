package com.agentscloud.jnidurable;

/** x86_64 native durable store (jni/durable.c). Every value shown is computed natively. */
final class Native {
    private Native() {}
    /** Packed (state << 16) | (generation << 8) | check of the stored record. */
    static native int read(String dir, String pkg);
    /** Writes generation durably; 0 on success, a negative errno otherwise. */
    static native int write(String dir, String pkg, int generation);
}
