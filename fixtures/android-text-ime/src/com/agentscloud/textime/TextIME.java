package com.agentscloud.textime;

import android.inputmethodservice.InputMethodService;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import java.io.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public final class TextIME extends InputMethodService {
    private volatile boolean closed;
    private LocalServerSocket server;
    private volatile LocalSocket client;
    private final Handler main = new Handler(Looper.getMainLooper());
    @Override public void onCreate() {
        super.onCreate();
        try { server = new LocalServerSocket(Protocol.SOCKET); }
        catch (IOException e) { closed = true; return; }
        Thread worker = new Thread(new Runnable() { public void run() { serve(); } }, "managed-text");
        worker.setDaemon(true); worker.start();
    }
    private void serve() {
        while (!closed) {
            try (LocalSocket socket = server.accept()) {
                client = socket; socket.setSoTimeout(2000);
                if (!Peer.root(socket.getPeerCredentials().getUid())) continue;
                final Protocol.Request request = Protocol.read(socket.getInputStream());
                // Persist an operation marker before touching input. A lost ACK must
                // never allow the same operation to inject twice across IME restart.
                File journal = new File(getFilesDir(), "operations");
                if (!journal.exists()) {
                    if (!journal.mkdir()) continue;
                    java.io.FileDescriptor parent = android.system.Os.open(getFilesDir().getAbsolutePath(), android.system.OsConstants.O_RDONLY, 0);
                    try { android.system.Os.fsync(parent); } finally { android.system.Os.close(parent); }
                }
                String[] entries = journal.list();
                if (entries == null || entries.length >= 4096) continue;
                File marker = new File(journal, request.operation);
                if (!marker.createNewFile()) continue;
                try (FileOutputStream file = new FileOutputStream(marker)) { file.getFD().sync(); }
                java.io.FileDescriptor directory = android.system.Os.open(journal.getAbsolutePath(), android.system.OsConstants.O_RDONLY, 0);
                try { android.system.Os.fsync(directory); } finally { android.system.Os.close(directory); }
                final CountDownLatch done = new CountDownLatch(1);
                final Protocol.Outcome[] outcome = {Protocol.Outcome.UNKNOWN};
                final Dispatch dispatch = new Dispatch();
                main.post(new Runnable() { public void run() {
                    try {
                        if (closed) return;
                        EditorInfo info = getCurrentInputEditorInfo();
                        // A fallback connection or a key-event-only target cannot
                        // accept this managed literal-text operation.
                        boolean editor = getCurrentInputStarted() && info != null && info.inputType != InputType.TYPE_NULL;
                        final InputConnection connection = getCurrentInputConnection();
                        outcome[0] = dispatch.commit(editor, connection == null ? null : new Dispatch.Target() {
                            public boolean commit(String text) { return connection.commitText(text, 1); }
                        }, request.text);
                    } catch (Exception ignored) {
                        outcome[0] = Protocol.Outcome.UNKNOWN;
                    } finally {
                        done.countDown();
                    }
                }});
                if (!done.await(3000, TimeUnit.MILLISECONDS)) {
                    dispatch.cancel();
                    continue;
                }
                if (closed || outcome[0] == Protocol.Outcome.UNKNOWN) continue;
                Protocol.writeReply(socket.getOutputStream(), request.operation, outcome[0]);
            } catch (Exception ignored) { /* No request data or exception logging. */ }
            finally { client = null; }
        }
    }
    @Override public void onDestroy() {
        closed = true;
        try { if (client != null) client.close(); } catch (IOException ignored) {}
        try { if (server != null) server.close(); } catch (IOException ignored) {}
        super.onDestroy();
    }
}
