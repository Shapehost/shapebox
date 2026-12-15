import json
import unittest
from android_counter_collector import collect, memory_marker, WarmCounter, PACKAGE, input_probe
from android_persistent_acceptance import counter_observation, IMAGE_ID

BOOT='11111111-2222-3333-4444-555555555555'
class Guest:
    def __init__(self):self.calls=[];self.pid_calls=0;self.change=False;self.duplicate=False;self.n=1;self.failed=None
    def command(self,*args):
        self.calls.append(args);a=args[4:]
        if a[0]=='pidof':
            self.pid_calls+=1;value='43' if self.change and self.pid_calls==2 else '42'
        elif a[0]=='cat' and a[1].endswith('/stat'):value=a[1].split('/')[2]+' (app with ) parens) S '+'0 '*18+'100 0'
        elif a[0]=='cat':value=BOOT
        else:
            value=dict(version=1,run_id='a'*32,boot_id=BOOT,pid=42,start_ticks=100,canary='b'*64)
            if a[0]=='dumpsys':
                value.update(ram_sequence=self.n,durable_sequence=self.n)
                value='ACTIVITY '+PACKAGE+'/.MainActivity 123 pid=42\n  AC_RAM_V1 '+json.dumps(value)
                if self.duplicate:value+='\n'+value
            else:value['sequence']=self.n;value=json.dumps(value)
        return dict(exit_code=0,stdout=value,timed_out=False,truncated=self.failed=='truncated')

class CollectorTests(unittest.TestCase):
    def test_bracket_and_fixed_commands(self):
        g=Guest();v=collect(g.command,run_id='a'*32,guest_boot_id=BOOT)
        self.assertEqual(v['observed_disk_sequence'],1)
        self.assertEqual([a[4] for a in g.calls],['pidof','cat','cat','dumpsys','run-as','dumpsys','pidof','cat','cat'])
        self.assertTrue(all(a[:4]==('/usr/bin/adb','-s','127.0.0.1:5555','shell') for a in g.calls))
    def test_restart_duplicate_and_truncation_refuse(self):
        for flag in ('change','duplicate','failed'):
            g=Guest();setattr(g,flag,'truncated' if flag=='failed' else True)
            with self.assertRaises(ValueError):collect(g.command,run_id='a'*32,guest_boot_id=BOOT)
    def test_marker_authority(self):
        for raw in ['AC_RAM_V1 {}','ACTIVITY foreign/.MainActivity h pid=42\n AC_RAM_V1 {}',
                    'ACTIVITY '+PACKAGE+'/.MainActivity h pid=43\n AC_RAM_V1 {}', 'x'*8193]:
            with self.assertRaises(ValueError):memory_marker(raw,42)
    def test_cycle_order_progress_and_failure_retention(self):
        g=Guest();s=WarmCounter(lambda:collect(g.command,run_id='a'*32,guest_boot_id=BOOT))
        with self.assertRaises(ValueError):s.after_resume()
        s.before_suspend()
        with self.assertRaises(ValueError):s.before_suspend()
        with self.assertRaises(ValueError):s.after_resume()
        self.assertIsNotNone(s.pending);self.assertEqual(s.completed_cycles,0)
        g.n=2;s.after_resume();self.assertEqual(s.completed_cycles,1)
    def test_adapter_requires_typed_ready_both_sides(self):
        g=Guest();binding={'guest_boot_id':BOOT};g.alive=lambda:None;seen=[]
        def request(q):
            seen.append(q)
            return {'android':{'version':1,'binding':binding,'image_id':IMAGE_ID,'stage':'ready','ready':True,'width':720,'height':1280}}
        g.request=request
        self.assertEqual(counter_observation(g,binding,'a'*32)['pid'],42)
        self.assertEqual(len(seen),2)
        g.request=lambda q:{'error':'android_observation_unconfirmed'}
        with self.assertRaises(RuntimeError):counter_observation(g,binding,'a'*32)


    def test_input_response_once_and_refusal_boundaries(self):
        identity=dict(run_id='a'*32,boot_id=BOOT,pid=42,start_ticks=100,canary='b'*64)
        class InputGuest(Guest):
            def __init__(self,mode):super().__init__();self.mode=mode;self.inputs=0
            def command(self,*args):
                a=args[4:]
                if a[0]=='input':
                    self.inputs+=1
                    return dict(exit_code=0,stdout='',timed_out=False,truncated=False)
                if a[0]=='dumpsys':
                    n=self.inputs
                    if self.mode=='missing':n=0
                    if self.mode=='prior':n=1
                    if self.mode=='extra' and n:n=2
                    v=dict(version=1,**identity,input_sequence=n)
                    if self.mode=='canary' and n:v['canary']='c'*64
                    if self.mode=='restart' and n:v['pid']=43
                    if self.mode=='prior_float_pid' and not n:v['pid']=42.0
                    if self.mode=='float_ticks' and n:v['start_ticks']=100.0
                    component='foreign/.MainActivity' if self.mode=='foreign' else PACKAGE+'/.MainActivity'
                    return dict(exit_code=0,stdout='ACTIVITY '+component+' h pid=42\n AC_INPUT_V1 '+json.dumps(v),timed_out=False,truncated=False)
                return super().command(*args)
        good=InputGuest('good')
        self.assertEqual(input_probe(good.command,identity=identity,expected_sequence=1,sleep=lambda _:None)['input_sequence'],1)
        self.assertEqual(good.inputs,1)
        for mode in ('missing','prior','extra','canary','restart','foreign','prior_float_pid','float_ticks'):
            with self.subTest(mode=mode):
                guest=InputGuest(mode)
                with self.assertRaises(ValueError):input_probe(guest.command,identity=identity,expected_sequence=1,sleep=lambda _:None)
                self.assertEqual(guest.inputs,0 if mode in ('prior','foreign','prior_float_pid') else 1)
        for count in (0,101,True):
            with self.assertRaises(ValueError):input_probe(good.command,identity=identity,expected_sequence=count)

if __name__=='__main__':unittest.main()
