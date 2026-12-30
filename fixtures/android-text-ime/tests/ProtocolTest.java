import com.agentscloud.textime.Protocol;
import com.agentscloud.textime.Dispatch;
import com.agentscloud.textime.Peer;
import java.io.*;
import java.nio.charset.StandardCharsets;
public class ProtocolTest {
    static byte[] frame(String id, byte[] text) throws Exception {
        ByteArrayOutputStream b=new ByteArrayOutputStream(); DataOutputStream d=new DataOutputStream(b);
        d.writeInt(Protocol.MAGIC);d.write(id.getBytes(StandardCharsets.US_ASCII));d.writeInt(text.length);d.write(text);return b.toByteArray();
    }
    static void bad(byte[] raw) throws Exception {try{Protocol.read(new ByteArrayInputStream(raw));throw new AssertionError("accepted");}catch(IOException expected){}}
    public static void main(String[] args)throws Exception{
        String id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for(String text:new String[]{"100% literal%s ; $(id)","Română 中文 😀\nnext\tline", "é"}){
            byte[] raw=frame(id,text.getBytes(StandardCharsets.UTF_8));Protocol.Request q=Protocol.read(new ByteArrayInputStream(raw));
            if(!q.text.equals(text)||!q.operation.equals(id))throw new AssertionError("literal changed");
            ByteArrayOutputStream copy=new ByteArrayOutputStream();Protocol.write(copy,q);if(!java.util.Arrays.equals(raw,copy.toByteArray()))throw new AssertionError("roundtrip");
        }
        bad(frame(id,new byte[]{(byte)0xc3}));bad(frame(id,new byte[]{0}));bad(frame(id,new byte[0]));bad(frame(id,new byte[4097]));bad(frame(id.substring(1)+"g",new byte[]{65}));
        byte[] full=frame(id,"hello".getBytes(StandardCharsets.UTF_8));for(int n=0;n<full.length;n++)bad(java.util.Arrays.copyOf(full,n));
        final String[] received = new String[1];
        Dispatch.Target target = text -> { received[0] = text; return true; };
        Dispatch noFocus = new Dispatch();
        if (noFocus.commit(false, target, "x") != Protocol.Outcome.NO_EDITOR || received[0] != null ||
            noFocus.commit(true, target, "x") != Protocol.Outcome.UNKNOWN || received[0] != null ||
            new Dispatch().commit(true, null, "x") != Protocol.Outcome.NO_EDITOR) throw new AssertionError("no editor");
        Dispatch canceled = new Dispatch();
        canceled.cancel();
        if (canceled.commit(true, target, "x") != Protocol.Outcome.UNKNOWN || received[0] != null ||
            canceled.commit(false, null, "x") != Protocol.Outcome.UNKNOWN) throw new AssertionError("late dispatch");
        Dispatch once = new Dispatch();
        if (once.commit(true, target, "literal %s 😀") != Protocol.Outcome.COMMITTED ||
            once.commit(true, target, "second") != Protocol.Outcome.UNKNOWN ||
            !received[0].equals("literal %s 😀")) throw new AssertionError("duplicate or changed text");
        if (new Dispatch().commit(true, text -> false, "x") != Protocol.Outcome.UNKNOWN) throw new AssertionError("commit not proven");
        if(!Peer.root(0)||Peer.root(2000)||Peer.root(10001)||!Peer.helper(10001,10001)||Peer.helper(10002,10001)||Peer.helper(0,0))throw new AssertionError("peer identity");
        for (Protocol.Outcome kind : new Protocol.Outcome[]{Protocol.Outcome.COMMITTED, Protocol.Outcome.NO_EDITOR}) {
            ByteArrayOutputStream reply = new ByteArrayOutputStream();
            Protocol.writeReply(reply, id, kind);
            byte[] raw = reply.toByteArray();
            if (raw.length != 37 || raw[4] != (kind == Protocol.Outcome.COMMITTED ? 1 : 2) ||
                Protocol.readReply(new ByteArrayInputStream(raw), id) != kind) throw new AssertionError("outcome");
            badReply(raw, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
            for (int n = 0; n < raw.length; n++) badReply(java.util.Arrays.copyOf(raw, n), id);
            badReply(java.util.Arrays.copyOf(raw, raw.length + 1), id);
            byte[] wrong = raw.clone();
            wrong[0] ^= 1;
            badReply(wrong, id);
            for (int code : new int[]{0, 3, 255}) {
                wrong = raw.clone();
                wrong[4] = (byte) code;
                badReply(wrong, id);
            }
        }
        try {
            Protocol.writeReply(new ByteArrayOutputStream(), id, Protocol.Outcome.UNKNOWN);
            throw new AssertionError("acknowledged unknown outcome");
        } catch (IOException expected) {}
        System.out.println("ProtocolTest PASS literal UTF8, bounds, peer, single dispatch, no editor, acknowledgements and truncation");
    }

    private static void badReply(byte[] raw, String id) throws Exception {
        try {
            Protocol.readReply(new ByteArrayInputStream(raw), id);
            throw new AssertionError("accepted invalid reply");
        } catch (IOException expected) {}
    }
}
