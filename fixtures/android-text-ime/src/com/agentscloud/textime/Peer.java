package com.agentscloud.textime;
public final class Peer {
    public static boolean root(int uid) { return uid == 0; }
    public static boolean helper(int actual, int expected) { return expected >= 10000 && expected <= 199999 && actual == expected; }
    private Peer() {}
}
