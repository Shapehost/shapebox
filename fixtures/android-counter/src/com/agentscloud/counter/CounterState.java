package com.agentscloud.counter;

/** Process-owned counter. There is intentionally no state deserializer. */
public final class CounterState {
    public static final long MAX_SEQUENCE = 200000;
    public final String runID, bootID, canary;
    public final long pid, startTicks;
    private long ram, durable, inputs;
    public CounterState(String runID, String bootID, String canary, long pid, long startTicks) {
        if (!runID.matches("[0-9a-f]{32}") || !bootID.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}") || !canary.matches("[0-9a-f]{64}") || pid <= 1 || startTicks <= 0) throw new IllegalArgumentException("identity");
        this.runID=runID; this.bootID=bootID; this.canary=canary; this.pid=pid; this.startTicks=startTicks;
    }
    public synchronized long advance() {
        if (ram != durable || ram >= MAX_SEQUENCE) throw new IllegalStateException("counter fenced");
        return ++ram;
    }
    public synchronized void committed(long sequence) {
        if (sequence != ram || sequence != durable+1) throw new IllegalStateException("commit mismatch");
        durable=sequence;
    }
    public synchronized String receipt(long sequence) {
        if (sequence != ram || sequence != durable+1) throw new IllegalStateException("receipt mismatch");
        return "{\"version\":1,\"run_id\":\""+runID+"\",\"boot_id\":\""+bootID+"\",\"pid\":"+pid+",\"start_ticks\":"+startTicks+",\"canary\":\""+canary+"\",\"sequence\":"+sequence+"}\n";
    }
    public synchronized String memoryReceipt() {
        return "{\"version\":1,\"run_id\":\""+runID+"\",\"boot_id\":\""+bootID+"\",\"pid\":"+pid+",\"start_ticks\":"+startTicks+",\"canary\":\""+canary+"\",\"ram_sequence\":"+ram+",\"durable_sequence\":"+durable+"}";
    }
    public synchronized void input() {
        if (inputs >= 100) throw new IllegalStateException("input cap");
        inputs++;
    }
    public synchronized long inputSequence() {return inputs;}
    public synchronized String inputReceipt() {
        return "{\"version\":1,\"run_id\":\""+runID+"\",\"boot_id\":\""+bootID+"\",\"pid\":"+pid+",\"start_ticks\":"+startTicks+",\"canary\":\""+canary+"\",\"input_sequence\":"+inputs+"}";
    }
    public synchronized long ramSequence() {return ram;}
    public synchronized long durableSequence() {return durable;}
}
