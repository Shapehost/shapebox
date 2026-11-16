package com.agentscloud.apiprobe;

/** Bounded visible interaction state; no storage, network or launch extras. */
public final class ProbeState {
    public static final int MAX_TAPS = 1000000;
    private int taps;
    private String swipe = "none";
    public int taps() { return taps; }
    public String swipe() { return swipe; }
    public void tap() { if (taps < MAX_TAPS) taps++; }
    public boolean swipe(float dx, float dy) {
        if (Float.isNaN(dx) || Float.isNaN(dy) || Float.isInfinite(dx) || Float.isInfinite(dy)) return false;
        if (Math.abs(dx) < 48 || Math.abs(dx) <= Math.abs(dy)) return false;
        swipe = dx < 0 ? "left" : "right";
        return true;
    }
}
