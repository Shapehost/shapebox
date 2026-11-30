package com.agentscloud.kotlindurable

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.os.Bundle
import android.system.Os
import android.system.OsConstants
import android.view.WindowManager
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

/**
 * Kotlin durable-data fixture. A tap on the top band writes the next
 * generation to files/ac-durable/record (temporary file, fsync, rename,
 * directory fsync) and then to SharedPreferences with a synchronous commit.
 * The screen always shows what was read back from storage, never RAM state.
 */
class MainActivity : Activity() {
    private lateinit var screen: DurableScreen

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        screen = DurableScreen(this, IDENTITY, "Kotlin durable: tap the top band to write") { write() }
        setContentView(screen)
    }

    override fun onResume() {
        super.onResume()
        screen.model = read()
    }

    private fun dir(): File = File(filesDir, "ac-durable")

    private fun read(): DurableRecord.Model {
        val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val generation = if (prefs.contains(KEY)) prefs.getInt(KEY, -1) else null
        val file = File(dir(), "record")
        val bytes: ByteArray? = try {
            if (file.exists()) readBounded(file) else null
        } catch (e: IOException) {
            return DurableRecord.Model(DurableRecord.BAD, 0, 0)
        }
        return DurableRecord.evaluate(packageName, bytes, generation)
    }

    private fun readBounded(file: File): ByteArray {
        FileInputStream(file).use { input ->
            val buffer = ByteArray(DurableRecord.MAX_RECORD_BYTES + 1)
            var total = 0
            while (total < buffer.size) {
                val n = input.read(buffer, total, buffer.size - total)
                if (n < 0) break
                total += n
            }
            if (total > DurableRecord.MAX_RECORD_BYTES) throw IOException("record too large")
            return buffer.copyOf(total)
        }
    }

    private fun write() {
        val next = DurableRecord.next(read())
        if (next < 0) return
        try {
            val dir = dir()
            if (!dir.isDirectory && !dir.mkdir()) throw IOException("mkdir")
            val tmp = File(dir, "record.tmp")
            FileOutputStream(tmp).use { out ->
                out.write(DurableRecord.content(packageName, next))
                out.fd.sync()
            }
            if (!tmp.renameTo(File(dir, "record"))) throw IOException("rename")
            val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
            try { Os.fsync(fd) } finally { Os.close(fd) }
            if (!getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY, next).commit()) throw IOException("commit")
        } catch (e: Exception) {
            // The read-back below shows BAD for a partial write.
        }
        screen.model = read()
    }

    companion object {
        const val PREFS = "ac_durable"
        const val KEY = "generation"
        val IDENTITY = Color.rgb(150, 110, 210)
    }
}
