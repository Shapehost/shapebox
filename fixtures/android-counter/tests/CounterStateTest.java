import com.agentscloud.counter.CounterState;
import com.agentscloud.counter.RunFence;
import java.nio.file.*;
import java.io.*;
public final class CounterStateTest {
 static CounterState fresh(){return new CounterState("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","11111111-2222-3333-4444-555555555555","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",42,100);}
 static void check(boolean ok){if(!ok)throw new AssertionError();}
 static void rejected(Runnable f){try{f.run();throw new AssertionError("accepted");}catch(IllegalStateException expected){}}
 public static void main(String[] args)throws Exception{
  if(args.length==1){try{RunFence.claim(new File(args[0]));System.exit(0);}catch(IOException refused){System.exit(23);}return;}
  Path directory=Files.createTempDirectory("android-counter-fence-");
  String javaCommand=new File(System.getProperty("java.home"),"bin/java").getAbsolutePath();
  Process first=new ProcessBuilder(javaCommand,"-cp",System.getProperty("java.class.path"),"CounterStateTest",directory.toString()).inheritIO().start();check(first.waitFor()==0);
  Path persisted=directory.resolve("counter/state.json");byte[] sentinel="durable=12345".getBytes("UTF-8");Files.write(persisted,sentinel);
  Process restarted=new ProcessBuilder(javaCommand,"-cp",System.getProperty("java.class.path"),"CounterStateTest",directory.toString()).inheritIO().start();check(restarted.waitFor()==23);check(java.util.Arrays.equals(sentinel,Files.readAllBytes(persisted)));
  Files.delete(persisted);Files.delete(directory.resolve("counter"));Files.delete(directory);

  CounterState input=fresh();check(input.inputSequence()==0);for(int i=1;i<=100;i++){input.input();check(input.inputSequence()==i);check(input.inputReceipt().contains("\"input_sequence\":"+i));}rejected(()->input.input());check(fresh().inputSequence()==0);
  CounterState c=fresh();check(c.advance()==1);check(c.memoryReceipt().contains("\"ram_sequence\":1"));check(c.memoryReceipt().contains("\"durable_sequence\":0"));rejected(()->c.advance());rejected(()->c.committed(2));check(c.receipt(1).contains("\"sequence\":1"));c.committed(1);check(c.ramSequence()==1&&c.durableSequence()==1);rejected(()->c.committed(1));
  for(long i=2;i<=CounterState.MAX_SEQUENCE;i++){check(c.advance()==i);c.committed(i);}rejected(()->c.advance());check(fresh().ramSequence()==0);
  System.out.println("CounterState: commit fence, monotonicity, fresh RAM and exact cap passed");
 }
}
