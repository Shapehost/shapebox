package com.agentscloud.jnidurable;

import java.nio.file.Files;
import java.nio.file.Path;

/** Host JNI test in two fresh JVMs. Excluded from the APK and its builder. */
public final class NativeStoreTest {
    private static final String PKG = "com.agentscloud.jnidurable";
    private static final String PREFIX = "AC_DURABLE_V1 " + PKG + " ";

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    private static DurableModel read(Path dir) {
        return DurableModel.decode(Native.read(dir.toString(), PKG));
    }

    private static void verify(Path dir, int generation, int expectedCheck) throws Exception {
        DurableModel m = read(dir);
        check(m.state == DurableModel.OK && m.generation == generation && m.check == expectedCheck,
              "native read-back at generation " + generation);
        check(Files.readString(dir.resolve("record")).equals(PREFIX + generation + "\n"), "canonical bytes");
        check(!Files.exists(dir.resolve("record.tmp")), "temporary file left behind");
    }

    public static void main(String[] args) throws Exception {
        System.loadLibrary("jnidurable");
        Path root = Path.of(args[0]);
        Path source = root.resolve("source");
        if (args[1].equals("write")) {
            check(read(source).state == DurableModel.NONE, "fresh state");
            check(Native.write(source.toString(), PKG, 2) < 0, "skipped initial generation");
            check(read(source).state == DurableModel.NONE, "created record after refusal");
            Path empty = Files.createDirectory(root.resolve("empty"));
            check(read(empty).state == DurableModel.BAD, "incomplete initial write");
            check(Native.write(empty.toString(), PKG, 1) < 0, "reused empty directory");
            check(Native.write(source.toString(), PKG, 1) == 0, "write generation one");
            verify(source, 1, 220);
            return;
        }
        check(args[1].equals("reopen"), "unknown phase");
        verify(source, 1, 220);
        Path copy = Files.createDirectory(root.resolve("copy"));
        Path record = copy.resolve("record");
        Files.copy(source.resolve("record"), record);
        verify(copy, 1, 220);
        check(Native.write(copy.toString(), PKG, read(copy).next()) == 0, "advance copy");
        verify(copy, 2, 115);
        for (int bad : new int[]{0, 1, 2, 4, 256}) {
            check(Native.write(copy.toString(), PKG, bad) < 0, "invalid generation accepted");
            verify(copy, 2, 115);
        }
        Path link = Files.createLink(root.resolve("linked-record"), record);
        check(read(copy).state == DurableModel.BAD, "read shared inode");
        check(Native.write(copy.toString(), PKG, 3) < 0, "advanced shared inode");
        Files.delete(link);
        verify(copy, 2, 115);
        Path tmp = copy.resolve("record.tmp");
        Files.writeString(tmp, "interrupted");
        check(read(copy).state == DurableModel.BAD, "accepted interrupted write");
        check(Native.write(copy.toString(), PKG, 3) < 0, "overwrote interrupted write");
        check(Files.readString(tmp).equals("interrupted"), "truncated preexisting temporary");
        Files.delete(tmp);
        verify(copy, 2, 115);
        Path alias = Files.createSymbolicLink(root.resolve("alias"), copy);
        check(read(alias).state == DurableModel.BAD, "read through directory symlink");
        check(Native.write(alias.toString(), PKG, 3) < 0, "wrote through directory symlink");
        verify(copy, 2, 115);
        for (String invalid : new String[]{"", PREFIX + "2", PREFIX + "02\n", PREFIX + "256\n",
                                         PREFIX + "2\nextra", "AC_DURABLE_V1 other 2\n", "x".repeat(129)}) {
            Files.writeString(record, invalid);
            DurableModel m = read(copy);
            check(m.state == DurableModel.BAD && m.next() == -1, "damaged record accepted");
            check(Native.write(copy.toString(), PKG, 1) < 0, "overwrote damaged record");
            check(Native.write(copy.toString(), PKG, 3) < 0, "advanced damaged record");
            check(Files.readString(record).equals(invalid) && !Files.exists(tmp), "changed damaged state");
        }
        verify(source, 1, 220);
        System.out.println("Host JNI reopen, copy isolation and invalid records PASS");
    }
}
