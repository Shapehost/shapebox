"""Fixed loopback-ADB app collector; no installation, launch, reset or shell script."""
import re
import json
import time
from android_counter_contract import observe, warm_progress, IDENTITY, unique

PACKAGE = 'com.agentscloud.counter'
COMPONENTS = (PACKAGE+'/.MainActivity', PACKAGE+'/'+PACKAGE+'.MainActivity')
ADB = ('/usr/bin/adb', '-s', '127.0.0.1:5555', 'shell')
MAX_OUTPUT = 8192


def output(command, *argv):
    result = command(*argv)
    if (not isinstance(result, dict) or type(result.get('exit_code')) is not int or
            result['exit_code'] != 0 or any(result.get(k) for k in ('timed_out', 'truncated', 'canceled'))):
        raise ValueError('counter command failed or incomplete')
    value = result.get('stdout')
    if not isinstance(value, str) or len(value.encode()) > MAX_OUTPUT or '\ufffd' in value:
        raise ValueError('counter output bound or decoding failure')
    return value


def memory_marker(raw, pid, marker="AC_RAM_V1"):
    """Only the sole marker inside the exact target Activity/PID is accepted."""
    if len(raw.encode()) > MAX_OUTPUT: raise ValueError('Activity dump bound')
    current = None
    markers = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith('ACTIVITY '):
            fields = stripped.split()
            matches = re.findall(r'\bpid=([0-9]+)\b', stripped)
            current = (len(fields) >= 3 and fields[1] in COMPONENTS and
                       len(matches) == 1 and int(matches[0]) == pid)
        if marker in line:
            if not current or not stripped.startswith(marker+' '):
                raise ValueError('foreign or malformed RAM marker')
            markers.append(stripped[len(marker+' '):])
    if len(markers) != 1: raise ValueError('expected exactly one current RAM marker')
    return markers[0]


def process_identity(command, guest_boot_id):
    pid_text = output(command, *ADB, 'pidof', PACKAGE).strip()
    if not re.fullmatch(r'[1-9][0-9]{0,9}', pid_text) or int(pid_text) <= 1:
        raise ValueError('ambiguous Android PID')
    stat = output(command, *ADB, 'cat', '/proc/'+pid_text+'/stat').strip()
    closing = stat.rfind(')')
    if not stat.startswith(pid_text+' (') or closing < 0: raise ValueError('foreign process stat')
    fields = stat[closing+1:].split()
    if len(fields) < 20 or not re.fullmatch(r'[1-9][0-9]*', fields[19]):
        raise ValueError('invalid process start ticks')
    boot = output(command, *ADB, 'cat', '/proc/sys/kernel/random/boot_id').strip()
    if boot != guest_boot_id: raise ValueError('Android guest boot differs')
    return {'pid': int(pid_text), 'start_ticks': int(fields[19]), 'boot_id': boot}


def collect(command, *, run_id, guest_boot_id):
    if not re.fullmatch(r'[0-9a-f]{32}', run_id): raise ValueError('invalid run ID')
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', guest_boot_id):
        raise ValueError('invalid typed guest boot identity')
    before_process = process_identity(command, guest_boot_id)
    before = memory_marker(output(command, *ADB, 'dumpsys', 'activity', PACKAGE), before_process['pid'])
    disk = output(command, *ADB, 'run-as', PACKAGE, 'cat', 'files/counter/state.json')
    after = memory_marker(output(command, *ADB, 'dumpsys', 'activity', PACKAGE), before_process['pid'])
    after_process = process_identity(command, guest_boot_id)
    if before_process != after_process: raise ValueError('process changed during observation')
    return observe(before, disk, after, run_id=run_id, process=before_process)


class WarmCounter:
    """Caller owns managed Suspend/Resume; this owns only validated app continuity."""
    def __init__(self, sample):
        self.sample = sample
        self.previous = None
        self.pending = None
        self.completed_cycles = 0

    def before_suspend(self):
        if self.pending is not None: raise ValueError('cycle already pending')
        value = self.sample()
        if self.previous is not None: warm_progress(self.previous, value)
        self.pending = value
        return value

    def after_resume(self):
        if self.pending is None: raise ValueError('no pending cycle')
        value = self.sample()
        warm_progress(self.pending, value)
        self.previous = value
        self.pending = None
        self.completed_cycles += 1
        return value


def input_probe(command, *, identity, expected_sequence, sleep=time.sleep):
    """One F8 input per warm resume; observe its RAM response without app restart."""
    if type(expected_sequence) is not int or not 1 <= expected_sequence <= 100:
        raise ValueError('input cycle bound')
    def sample():
        process=process_identity(command,identity['boot_id'])
        if any(process[k]!=identity[k] for k in ('boot_id','pid','start_ticks')):
            raise ValueError('input target process changed')
        raw=memory_marker(output(command,*ADB,'dumpsys','activity',PACKAGE),process['pid'],'AC_INPUT_V1')
        if len(raw.encode())>1024:raise ValueError('input receipt bound')
        value=json.loads(raw,object_pairs_hook=unique)
        if not isinstance(value,dict) or set(value)!={'version',*IDENTITY,'input_sequence'} or type(value['version']) is not int or value['version']!=1:
            raise ValueError('input receipt schema')
        if any(type(value[k]) is not int for k in ('pid','start_ticks','input_sequence')):
            raise ValueError('input receipt number')
        if any(value[k]!=identity[k] for k in IDENTITY):
            raise ValueError('input receipt identity differs')
        if process_identity(command,identity['boot_id'])!=process:raise ValueError('input process changed during sample')
        return value
    before=sample()
    if before['input_sequence']!=expected_sequence-1:raise ValueError('stale or extra input before injection')
    output(command,*ADB,'input','keyevent','KEYCODE_F8')
    # Poll only the receipt; never retransmit an ambiguous input or recreate the app.
    for attempt in range(10):
        after=sample()
        if after['input_sequence']==expected_sequence:return after
        if after['input_sequence']!=expected_sequence-1:raise ValueError('unexpected input response')
        if attempt<9:sleep(.1)
    raise ValueError('input response not observed; retained without retry')
