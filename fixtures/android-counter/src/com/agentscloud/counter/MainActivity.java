package com.agentscloud.counter;

import android.app.Activity;
import android.os.Bundle;
import android.view.KeyEvent;
import android.system.Os;
import android.system.OsConstants;
import android.widget.TextView;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class MainActivity extends Activity {
    private static Engine engine;
    private TextView status;
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        status=new TextView(this);status.setTextSize(20);status.setPadding(24,24,24,24);setContentView(status);
        final String run=getIntent().getStringExtra("run_id");
        try {
            synchronized(MainActivity.class) {
                if (engine == null) engine=new Engine(getFilesDir(),run);
                if (!engine.state.runID.equals(run)) throw new IllegalStateException("foreign run");
            }
            status.post(new Runnable(){public void run(){
                if (isDestroyed()) return;
                Engine current=engine;
                status.setText("Agents Cloud Android RAM Counter\nRun: "+current.state.runID+"\nPID: "+current.state.pid+"\nRAM: "+current.state.ramSequence()+"\nSynced: "+current.state.durableSequence()+"\nInputs: "+current.state.inputSequence()+"\nState: "+current.outcome);
                status.postDelayed(this,250);
            }});
        } catch(Exception refused) {status.setText("REFUSED: startup identity or existing state");}
    }
    @Override public boolean onKeyDown(int code, KeyEvent event) {
        if (code == KeyEvent.KEYCODE_F8 && event.getRepeatCount() == 0) {
            Engine current=engine;
            if (current == null) return false;
            current.state.input();
            return true;
        }
        return super.onKeyDown(code,event);
    }
    @Override public boolean onKeyUp(int code, KeyEvent event) {
        return code == KeyEvent.KEYCODE_F8 || super.onKeyUp(code,event);
    }
    @Override public void dump(String prefix,FileDescriptor fd,PrintWriter writer,String[] args) {
        super.dump(prefix,fd,writer,args);
        Engine current=engine;
        if(current!=null) {
            writer.println(prefix+"AC_RAM_V1 "+current.state.memoryReceipt());
            writer.println(prefix+"AC_INPUT_V1 "+current.state.inputReceipt());
        }
    }
    static final class Engine {
        final CounterState state;
        final File directory;
        volatile String outcome="running";
        final ScheduledExecutorService worker=Executors.newSingleThreadScheduledExecutor();
        Engine(File files,String run) throws Exception {
            if(run==null||!run.matches("[0-9a-f]{32}"))throw new IllegalArgumentException("run");
            String boot=new String(Files.readAllBytes(new File("/proc/sys/kernel/random/boot_id").toPath()),StandardCharsets.US_ASCII).trim();
            String proc=new String(Files.readAllBytes(new File("/proc/self/stat").toPath()),StandardCharsets.US_ASCII);
            long ticks=Long.parseLong(proc.substring(proc.lastIndexOf(')')+2).trim().split("\\s+")[19]);
            byte[] random=new byte[32];new SecureRandom().nextBytes(random);StringBuilder canary=new StringBuilder();for(byte value:random)canary.append(String.format(java.util.Locale.ROOT,"%02x",value&255));
            state=new CounterState(run,boot,canary.toString(),android.os.Process.myPid(),ticks);
            // Existing state is a fence, never a source for reconstructing RAM.
            directory=RunFence.claim(files);
            syncDirectory(files);
            File marker=new File(directory,"started");
            if(!marker.createNewFile())throw new IllegalStateException("existing marker");
            try(FileOutputStream out=new FileOutputStream(marker)){out.write(run.getBytes(StandardCharsets.US_ASCII));out.getFD().sync();}
            syncDirectory(directory);
            worker.scheduleWithFixedDelay(new Runnable(){public void run(){tick();}},0,250,TimeUnit.MILLISECONDS);
        }
        void tick(){
            try {
                long sequence=state.advance();
                byte[] receipt=state.receipt(sequence).getBytes(StandardCharsets.US_ASCII);
                if(receipt.length>1024)throw new IllegalStateException("receipt bound");
                File next=new File(directory,"state.next");
                if(!next.createNewFile())throw new IllegalStateException("partial previous write");
                try(FileOutputStream out=new FileOutputStream(next)){out.write(receipt);out.getFD().sync();}
                Os.rename(next.getAbsolutePath(),new File(directory,"state.json").getAbsolutePath());
                syncDirectory(directory);
                state.committed(sequence);
                if(sequence==CounterState.MAX_SEQUENCE){outcome="limit reached";worker.shutdown();}
            } catch(Exception failure){outcome="fenced after write failure";worker.shutdown();}
        }
    }
    static void syncDirectory(File directory)throws Exception{
        FileDescriptor fd=Os.open(directory.getAbsolutePath(),OsConstants.O_RDONLY,0);
        try{if(!OsConstants.S_ISDIR(Os.fstat(fd).st_mode))throw new IllegalStateException("not directory");Os.fsync(fd);}finally{Os.close(fd);}
    }
}
