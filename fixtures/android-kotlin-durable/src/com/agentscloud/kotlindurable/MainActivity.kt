package com.agentscloud.kotlindurable

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.os.Bundle
import android.system.Os
import android.system.OsConstants
import android.view.WindowManager
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/**
 * Kotlin durable-data fixture. A tap on the top band writes the next
 * generation to files/ac-durable/record (temporary file, fsync, rename,
 * directory fsync) and then to SharedPreferences with a synchronous commit.
 * A failed write overrides the file and preference read-back.
 */
class MainActivity : Activity() {
    private lateinit var screen: DurableScreen
    private val writes = DurableRecord.processWrites

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        writes.restoreFailure(saved?.getBoolean(WRITE_FAILED, false) == true)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        screen = DurableScreen(this, IDENTITY, "Kotlin durable: tap the top band to write") { write() }
        setContentView(screen)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(WRITE_FAILED, writes.failed)
    }

    override fun onResume() {
        super.onResume()
        screen.model = read()
    }

    private fun dir(): File = File(filesDir, "ac-durable")

    private fun read(): DurableRecord.Model = writes.observe(packageName, { dir().toPath() }) {
        val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.contains(KEY)) prefs.getInt(KEY, -1) else null
    }

    private fun write() {
        val current = read()
        val next = DurableRecord.next(current)
        if (next < 0) {
            screen.model = current
            return
        }
        val committed = try {
            val dir = dir()
            if (next == 1 && !dir.mkdir()) throw IOException("mkdir")
            val tmp = File(dir, "record.tmp")
            val output = Os.open(tmp.path, OsConstants.O_WRONLY or OsConstants.O_CREAT or
                OsConstants.O_EXCL or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, 384) // 0600
            try {
                FileOutputStream(output).use { out ->
                    out.write(DurableRecord.content(packageName, next))
                    out.fd.sync()
                }
            } finally { Os.close(output) }
            if (!tmp.renameTo(File(dir, "record"))) throw IOException("rename")
            val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
            try { Os.fsync(fd) } finally { Os.close(fd) }
            getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY, next).commit()
        } catch (e: Exception) {
            false
        }
        writes.record(committed)
        screen.model = read()
    }

    companion object {
        private const val WRITE_FAILED = "write_failed"
        const val PREFS = "ac_durable"
        const val KEY = "generation"
        val IDENTITY = Color.rgb(150, 110, 210)
    }
}
