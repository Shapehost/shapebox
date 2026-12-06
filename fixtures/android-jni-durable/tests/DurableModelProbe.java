package com.agentscloud.jnidurable;

import java.nio.charset.StandardCharsets;

/** Package-private access for DurableModelTest (JVM only; not in the APK). */
public final class DurableModelProbe {
    private static void check(boolean value, String what) { if (!value) throw new AssertionError(what); }
    public static void run() {
        byte[] one = "AC_DURABLE_V1 com.agentscloud.jnidurable 1\n".getBytes(StandardCharsets.US_ASCII);
        // Golden vectors shared with the Kotlin fixture and internal/androidacceptance.
        check((DurableModel.fnv1a(one) & 0xff) == 220, "golden check 1");
        check((DurableModel.fnv1a("AC_DURABLE_V1 com.agentscloud.jnidurable 2\n".getBytes(StandardCharsets.US_ASCII)) & 0xff) == 115, "golden check 2");
        check(DurableModel.fnv1a("a".getBytes(StandardCharsets.US_ASCII)) == 0xe40c292c, "fnv a");
        DurableModel none = DurableModel.decode(0);
        check(none.state == DurableModel.NONE && none.bits() == 0 && none.next() == 1, "none");
        DurableModel ok = DurableModel.decode((1 << 16) | (1 << 8) | 220);
        check(ok.state == DurableModel.OK && ok.generation == 1 && ok.check == 220 && ok.bits() == 0x01dc && ok.next() == 2, "ok");
        check(DurableModel.decode(2 << 16).state == DurableModel.BAD, "bad");
        check(DurableModel.decode(2 << 16).next() == -1, "no write over BAD");
        check(DurableModel.decode((1 << 16) | 7).state == DurableModel.BAD, "ok with generation 0");
        check(DurableModel.decode(5).state == DurableModel.BAD, "none with stray check");
        check(DurableModel.decode(3 << 16).state == DurableModel.BAD, "unknown state");
        check(DurableModel.decode(-1).state == DurableModel.BAD, "negative");
        check(DurableModel.decode((1 << 16) | (255 << 8) | 1).next() == -1, "saturates");
    }
}
