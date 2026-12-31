package com.agentscloud.textime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import java.io.*;

// Fixed root-only app_process entrypoint. Payload is stdin, never argv or logs.
public final class Client {
    public static void main(String[] args) {
        try {
            if (!Peer.root(android.os.Process.myUid()) || args.length != 1 || !args[0].matches("[1-9][0-9]{4,5}")) throw new IOException("identity");
            int expectedUid = Integer.parseInt(args[0]);
            if (expectedUid < 10000 || expectedUid > 199999) throw new IOException("identity");
            Protocol.Request request = Protocol.read(System.in);
            if (System.in.read() != -1) throw new IOException("trailing input");
            try (LocalSocket socket = new LocalSocket()) {
                socket.connect(new LocalSocketAddress(Protocol.SOCKET, LocalSocketAddress.Namespace.ABSTRACT));
                socket.setSoTimeout(5000);
                if (!Peer.helper(socket.getPeerCredentials().getUid(), expectedUid)) throw new IOException("peer");
                Protocol.write(socket.getOutputStream(), request);
                Protocol.Outcome reply = Protocol.readReply(socket.getInputStream(), request.operation);
                if (reply == Protocol.Outcome.COMMITTED) System.out.print("AC_TEXT_COMMITTED\n");
                else if (reply == Protocol.Outcome.NO_EDITOR) System.out.print("AC_TEXT_NO_EDITOR\n");
                else throw new IOException("unconfirmed");
            }
        } catch (Exception failure) {
            // Deliberately omit exception details and all payload bytes.
            System.exit(1);
        }
    }
}
