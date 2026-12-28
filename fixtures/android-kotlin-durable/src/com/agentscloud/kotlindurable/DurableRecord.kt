package com.agentscloud.kotlindurable

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

/**
 * Durable-record rules shared by the activity and the JVM test. The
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

        // The fixture creates ac-durable only when writing. Once present,
        // a missing record or leftover temporary file is an incomplete write.
        fun observe(pkg: String, directory: () -> Path, preference: () -> Int?): Model {
            if (failed) return Model(BAD, 0, 0)
            val model = try {
                read(pkg, readRecord(directory()), preference())
            } catch (_: Exception) {
                // Includes access errors and SharedPreferences type mismatches.
                Model(BAD, 0, 0)
            }
            if (model.state == BAD) failed = true
            return model
        }
    }

    private fun attributes(path: Path): BasicFileAttributes? = try {
        Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    } catch (_: NoSuchFileException) {
        null
    }

    private fun readRecord(dir: Path): ByteArray? {
        val folder = attributes(dir) ?: return null
        if (!folder.isDirectory || attributes(dir.resolve("record.tmp")) != null) {
            throw IOException("invalid durable directory")
        }
        val record = dir.resolve("record")
        if (attributes(record)?.isRegularFile != true) throw IOException("invalid durable record")
        Files.newInputStream(record, LinkOption.NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(MAX_RECORD_BYTES + 1)
            var total = 0
            while (total < buffer.size) {
                val n = input.read(buffer, total, buffer.size - total)
                if (n < 0) break
                if (n == 0) throw IOException("short record read")
                total += n
            }
            if (total > MAX_RECORD_BYTES) throw IOException("record too large")
            return buffer.copyOf(total)
        }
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
