package com.agentscloud.textime;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.*;

public final class Protocol {
    public static final int MAGIC = 0x41435431, MAX_BYTES = 4096;
    public static final String SOCKET = "agents-cloud-managed-text-v1";
    public static final class Request {
        public final String operation, text;
        Request(String op, String value) { operation = op; text = value; }
    }
    public static Request read(InputStream stream) throws IOException {
        DataInputStream in = new DataInputStream(stream);
        if (in.readInt() != MAGIC) throw new IOException("protocol");
        byte[] id = new byte[32]; in.readFully(id);
        String operation = new String(id, StandardCharsets.US_ASCII);
        if (!operation.matches("[0-9a-f]{32}")) throw new IOException("operation");
        int length = in.readInt();
        if (length < 1 || length > MAX_BYTES) throw new IOException("length");
        byte[] raw = new byte[length]; in.readFully(raw);
        try {
            String text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString();
            if (text.indexOf('\0') >= 0) throw new IOException("text");
            return new Request(operation, text);
        } catch (CharacterCodingException e) { throw new IOException("encoding"); }
    }
    public static void write(OutputStream stream, Request request) throws IOException {
        byte[] raw = request.text.getBytes(StandardCharsets.UTF_8);
        DataOutputStream out = new DataOutputStream(stream);
        out.writeInt(MAGIC); out.write(request.operation.getBytes(StandardCharsets.US_ASCII));
        out.writeInt(raw.length); out.write(raw); out.flush();
    }
    public enum Outcome { UNKNOWN, COMMITTED, NO_EDITOR }

    public static void writeReply(OutputStream stream, String operation, Outcome outcome) throws IOException {
        if (outcome != Outcome.COMMITTED && outcome != Outcome.NO_EDITOR) throw new IOException("unconfirmed");
        DataOutputStream reply = new DataOutputStream(stream);
        reply.writeInt(MAGIC);
        reply.writeByte(outcome == Outcome.COMMITTED ? 1 : 2);
        reply.write(operation.getBytes(StandardCharsets.US_ASCII));
        reply.flush();
    }
    public static Outcome readReply(InputStream input, String operation) throws IOException {
        DataInputStream reply = new DataInputStream(input);
        if (reply.readInt() != MAGIC) throw new IOException("protocol");
        int status = reply.readUnsignedByte();
        if (status != 1 && status != 2) throw new IOException("unconfirmed");
        byte[] id = new byte[32]; reply.readFully(id);
        if (!operation.equals(new String(id, StandardCharsets.US_ASCII)) || reply.read() != -1) {
            throw new IOException("operation");
        }
        return status == 1 ? Outcome.COMMITTED : Outcome.NO_EDITOR;
    }
    private Protocol() {}
}
