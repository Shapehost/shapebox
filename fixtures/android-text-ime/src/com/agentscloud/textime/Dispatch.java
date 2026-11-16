package com.agentscloud.textime;
import java.util.concurrent.atomic.AtomicInteger;
// A timeout before claim prevents injection; a timeout after claim is unknown.
public final class Dispatch {
    public interface Target { boolean commit(String text); }
    private final AtomicInteger state = new AtomicInteger();
    public boolean commit(Target target, String text) {
        return target != null && state.compareAndSet(0, 1) && target.commit(text);
    }
    public void cancel() { state.compareAndSet(0, 2); }
}
