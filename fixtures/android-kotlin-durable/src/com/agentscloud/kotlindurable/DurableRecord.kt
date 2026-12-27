package com.agentscloud.kotlindurable

/**
 * Pure durable-record rules shared by the activity and the JVM test. The
 * driver (internal/androidacceptance/durable.go) applies the same rules to the
 * screen: AC durable screen v1.
 */
object DurableRecord {
    const val NONE = 0
    const val OK = 1
    const val BAD = 2
    const val MAX_GENERATION = 255
    const val MAX_RECORD_BYTES = 128

    class Model(val state: Int, val generation: Int, val check: Int) {
        /** 16 visible bits, most significant first: generation then check. */
        fun bits(): Int = (generation shl 8) or check
    }

    // SharedPreferences can return the new value even when commit fails.
    // Share only the failure flag across activities on the main thread.
    // Generation and check bytes must always come from storage.
    val processWrites = WriteStatus()

    class WriteStatus {
        var failed = false
            private set

        // An older activity can restore a clean snapshot after a failure.
        fun restoreFailure(saved: Boolean) {
            if (saved) failed = true
        }

        fun record(committed: Boolean) {
            if (!committed) failed = true
        }

        fun read(pkg: String, file: ByteArray?, prefs: Int?): Model =
            if (failed) Model(BAD, 0, 0) else evaluate(pkg, file, prefs)
    }

    fun content(pkg: String, generation: Int): ByteArray {
        require(generation in 1..MAX_GENERATION)
        return ("AC_DURABLE_V1 " + pkg + " " + generation + "\n").toByteArray(Charsets.US_ASCII)
    }

    fun fnv1a(data: ByteArray): Int {
        var h = 0x811c9dc5.toInt()
        for (b in data) {
            h = h xor (b.toInt() and 0xff)
            h *= 0x01000193
        }
        return h
    }

    fun check(pkg: String, generation: Int): Int = fnv1a(content(pkg, generation)) and 0xff

    /**
     * The visible state of one record: NONE only when both stores are absent,
     * OK only when the file holds exactly the canonical content of the
     * generation SharedPreferences holds, BAD for anything else.
     */
    fun evaluate(pkg: String, file: ByteArray?, prefs: Int?): Model {
        if (file == null && prefs == null) return Model(NONE, 0, 0)
        if (file == null || prefs == null || prefs < 1 || prefs > MAX_GENERATION) return Model(BAD, 0, 0)
        if (!file.contentEquals(content(pkg, prefs))) return Model(BAD, 0, 0)
        return Model(OK, prefs, check(pkg, prefs))
    }

    /** The next generation to write, or -1 when writing must not happen. */
    fun next(m: Model): Int = if (m.state == BAD || m.generation >= MAX_GENERATION) -1 else m.generation + 1
}
