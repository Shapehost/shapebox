package com.agentscloud.jnidurable;

/** Decoded native read result; AC durable screen v1 states and bits. */
final class DurableModel {
    static final int NONE = 0, OK = 1, BAD = 2;
    static final int MAX_GENERATION = 255;
    final int state, generation, check;

    DurableModel(int state, int generation, int check) { this.state = state; this.generation = generation; this.check = check; }

    /** Any packed value outside the native contract is shown as BAD. */
    static DurableModel decode(int packed) {
        int state = packed >>> 16, generation = (packed >>> 8) & 0xff, check = packed & 0xff;
        if (state == NONE && generation == 0 && check == 0) return new DurableModel(NONE, 0, 0);
        if (state == OK && generation >= 1) return new DurableModel(OK, generation, check);
        return new DurableModel(BAD, 0, 0);
    }

    // A rename can make a record readable even when directory fsync fails.
    // Share only the failure flag across activities on the main thread.
    // Generation and check bytes must always come from storage.
    static final WriteStatus PROCESS_WRITES = new WriteStatus();

    static final class WriteStatus {
        private boolean failed;

        boolean failed() { return failed; }

        // An older activity can restore a clean snapshot after a failure.
        void restoreFailure(boolean saved) { if (saved) failed = true; }

        void record(int result) { if (result != 0) failed = true; }

        DurableModel read(int packed) {
            DurableModel model = decode(packed);
            if (model.state == BAD) failed = true;
            return failed ? new DurableModel(BAD, 0, 0) : model;
        }
    }

    int bits() { return (generation << 8) | check; }

    int next() { return state == BAD || generation >= MAX_GENERATION ? -1 : generation + 1; }

    /** Reference FNV-1a 32 for the JVM test; the app never calls it. */
    static int fnv1a(byte[] data) {
        int h = 0x811c9dc5;
        for (byte b : data) { h ^= b & 0xff; h *= 0x01000193; }
        return h;
    }
}
