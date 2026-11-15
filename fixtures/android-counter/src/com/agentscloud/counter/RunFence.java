package com.agentscloud.counter;

import java.io.File;
import java.io.IOException;

/** Filesystem existence fences a fresh process; no state bytes are read. */
public final class RunFence {
    private RunFence() {}
    public static File claim(File files) throws IOException {
        File directory=new File(files,"counter");
        if(!directory.mkdir())throw new IOException("existing or unavailable run");
        return directory;
    }
}
