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
        Dispatch noFocus=new Dispatch();if(noFocus.commit(null,"x"))throw new AssertionError("no focus accepted");
        final String[] received=new String[1];Dispatch.Target target=new Dispatch.Target(){public boolean commit(String text){received[0]=text;return true;}};
        Dispatch canceled=new Dispatch();canceled.cancel();if(canceled.commit(target,"x")||received[0]!=null)throw new AssertionError("late injection");
        Dispatch once=new Dispatch();if(!once.commit(target,"literal %s 😀")||!received[0].equals("literal %s 😀")||once.commit(target,"second"))throw new AssertionError("duplicate or changed text");
        if(!Peer.root(0)||Peer.root(2000)||Peer.root(10001)||!Peer.helper(10001,10001)||Peer.helper(10002,10001)||Peer.helper(0,0))throw new AssertionError("peer identity");
        ByteArrayOutputStream reply=new ByteArrayOutputStream();DataOutputStream rd=new DataOutputStream(reply);rd.writeInt(Protocol.MAGIC);rd.writeByte(1);rd.write(id.getBytes(StandardCharsets.US_ASCII));Protocol.readReply(new ByteArrayInputStream(reply.toByteArray()),id);
        try{Protocol.readReply(new ByteArrayInputStream(reply.toByteArray()),"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");throw new AssertionError("foreign result");}catch(IOException expected){}
        System.out.println("ProtocolTest PASS: literal Unicode/percent, bounds, malformed UTF8 and every truncation");
    }
}
