import com.agentscloud.kotlindurable.DurableRecord
import java.nio.file.AccessDeniedException
import java.nio.file.Files

private fun check(value: Boolean, what: String) { if (!value) throw AssertionError(what) }

private fun checkStorage(pkg: String) {
    val root = Files.createTempDirectory("durable-model-")
    val dir = root.resolve("ac-durable")
    val path = dir.resolve("record")
    val tmp = dir.resolve("record.tmp")
    fun refused(model: DurableRecord.Model, label: String) {
        check(model.state == DurableRecord.BAD && DurableRecord.next(model) == -1, label)
    }
    fun observe(prefs: Int?) = DurableRecord.WriteStatus().observe(pkg, { dir }) { prefs }
    try {
        check(observe(null).state == DurableRecord.NONE, "fresh")
        val denied = DurableRecord.WriteStatus()
        refused(denied.observe(pkg, { throw AccessDeniedException("fixture") }) { null }, "unreadable directory")
        refused(denied.observe(pkg, { dir }) { null }, "retry after access failure")
        Files.createDirectory(dir)
        refused(observe(null), "missing after directory creation")
        Files.createSymbolicLink(path, root.resolve("absent"))
        refused(observe(null), "dangling record")
        Files.delete(path)
        Files.write(path, DurableRecord.content(pkg, 1))
        check(observe(1).state == DurableRecord.OK, "canonical record")
        refused(DurableRecord.WriteStatus().observe(pkg, { dir }) { throw ClassCastException() }, "wrong preference type")
        Files.write(tmp, DurableRecord.content(pkg, 2))
        refused(observe(1), "interrupted second write")
        Files.delete(tmp)
        Files.write(path, ByteArray(DurableRecord.MAX_RECORD_BYTES + 1))
        refused(observe(1), "oversized record")
    } finally {
        for (entry in listOf(tmp, path, dir, root)) Files.deleteIfExists(entry)
    }
}

fun main() {
    val pkg = "com.agentscloud.kotlindurable"
    checkStorage(pkg)
    // Golden vectors shared with internal/androidacceptance durable tests.
    check(DurableRecord.content(pkg, 1).toString(Charsets.US_ASCII) == "AC_DURABLE_V1 com.agentscloud.kotlindurable 1\n", "content")
    check(DurableRecord.fnv1a(ByteArray(0)) == 0x811c9dc5.toInt(), "fnv empty")
    check(DurableRecord.fnv1a("a".toByteArray()) == 0xe40c292c.toInt(), "fnv a")
    check(DurableRecord.check(pkg, 1) == GOLDEN_CHECK_1, "golden check 1")
    check(DurableRecord.check(pkg, 2) == GOLDEN_CHECK_2, "golden check 2")
    val none = DurableRecord.evaluate(pkg, null, null)
    check(none.state == DurableRecord.NONE && none.bits() == 0, "none")
    val ok = DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1), 1)
    check(ok.state == DurableRecord.OK && ok.generation == 1 && ok.bits() == (1 shl 8) or GOLDEN_CHECK_1, "ok")
    val writes = DurableRecord.processWrites
    writes.record(true)
    val clean = writes.failed
    check(!clean, "successful commit saved as failure")
    check(DurableRecord.next(writes.read(pkg, DurableRecord.content(pkg, 1), 1)) == 2, "successful commit")
    writes.record(false)
    val renamed = DurableRecord.content(pkg, 2)
    check(writes.read(pkg, renamed, 2).state == DurableRecord.BAD, "cached value after failed commit")
    check(DurableRecord.next(writes.read(pkg, renamed, 2)) == -1, "failed commit stays visible on resume")
    val recreated = DurableRecord.processWrites
    recreated.restoreFailure(clean)
    check(recreated.read(pkg, renamed, 2).state == DurableRecord.BAD, "clean snapshot cleared process failure")
    val restored = DurableRecord.WriteStatus()
    restored.restoreFailure(clean)
    check(restored.read(pkg, renamed, 2).generation == 2, "clean restore reads current storage")
    restored.restoreFailure(writes.failed)
    restored.record(true)
    val blocked = restored.read(pkg, renamed, 2)
    check(blocked.state == DurableRecord.BAD && DurableRecord.next(blocked) == -1, "restored failure must refuse further writes")
    check(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1), null).state == DurableRecord.BAD, "file only")
    check(DurableRecord.evaluate(pkg, null, 1).state == DurableRecord.BAD, "prefs only")
    check(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1), 2).state == DurableRecord.BAD, "generation mismatch")
    check(DurableRecord.evaluate("other", DurableRecord.content(pkg, 1), 1).state == DurableRecord.BAD, "foreign package")
    check(DurableRecord.evaluate(pkg, ByteArray(0), 1).state == DurableRecord.BAD, "empty file")
    check(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1) + byteArrayOf(10), 1).state == DurableRecord.BAD, "trailing byte")
    check(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1), 0).state == DurableRecord.BAD, "generation zero")
    check(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 1), 256).state == DurableRecord.BAD, "generation above bound")
    check(DurableRecord.next(none) == 1 && DurableRecord.next(ok) == 2, "next")
    check(DurableRecord.next(DurableRecord.Model(DurableRecord.BAD, 0, 0)) == -1, "no write over BAD")
    check(DurableRecord.next(DurableRecord.evaluate(pkg, DurableRecord.content(pkg, 255), 255)) == -1, "saturates")
    var threw = false
    try { DurableRecord.content(pkg, 0) } catch (e: IllegalArgumentException) { threw = true }
    check(threw, "content bounds")
    println("DurableRecord golden vectors, states and bounds PASS")
}

private const val GOLDEN_CHECK_1 = 32
private const val GOLDEN_CHECK_2 = 231
