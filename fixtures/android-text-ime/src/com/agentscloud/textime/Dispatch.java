package com.agentscloud.textime;
import java.util.concurrent.atomic.AtomicInteger;
// A timeout before claim prevents injection; a timeout after claim is unknown.
public final class Dispatch {
    public interface Target { boolean commit(String text); }
    private final AtomicInteger state = new AtomicInteger();
    public Protocol.Outcome commit(boolean editor, Target target, String text) {
        if (!state.compareAndSet(0, 1)) return Protocol.Outcome.UNKNOWN;
        if (!editor || target == null) return Protocol.Outcome.NO_EDITOR;
        // A failed call may already have reached the application.
        return target.commit(text) ? Protocol.Outcome.COMMITTED : Protocol.Outcome.UNKNOWN;
    }
    public void cancel() { state.compareAndSet(0, 2); }
}
