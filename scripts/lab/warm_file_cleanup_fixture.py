"""Real partial staging across two warm checkpoints; no injected guest records."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import selectors
import secrets
import shutil
import subprocess
import time

from managed_checkpoint_fixture import check, owned_id
from file_stream_fixture import profile_request
from file_stream_fault_fixture import terminal

PARTIAL_BYTES = 65536
PARTIAL_SHA = hashlib.sha256(b'A' * PARTIAL_BYTES).hexdigest()


WRITER_SCRIPT = 'set -eu; echo $$ >/run/warm-io.pid; n=0; while :; do n=$((n+1)); printf "%s\\n" "$n" >>/data/warm-io.log; sync -f /data/warm-io.log; printf "%s\\n" "$n" >/run/warm-io.next; mv /run/warm-io.next /run/warm-io.ack; sleep 1; done'

# Diagnostics contain only fixed labels, hashes and original transfer metadata;
# never print payload bytes, environment, session files or arbitrary paths.
STAGE_SCRIPT = r'''set -eu
fail() { printf 'warm_stage:%s\n' "$1" >&2; exit 1; }
d=/data/.agents-cloud-file-stream/$1
n=0
while test "$(stat -c %s "$d/payload" 2>/dev/null || true)" != 65536; do
 n=$((n+1)); test "$n" -lt 30 || fail payload_size_timeout; sleep 0.1
done
for record in prepared commit committed release released; do
 test ! -e "$d/$record.json" || fail unexpected_terminal_record
done
test ! -e /data/workspace/"$2" || fail destination_present
stat -c "%d %i %s %h %a %u" "$d/payload" || fail payload_stat
sha256sum "$d/payload" || fail payload_hash
cat "$d/allocated.json" || fail allocated_metadata
printf '\n'
cat "$d/intent.json" || fail intent_metadata
printf '\n'
'''


def event(process, expected, seconds=45):
    raw = bytearray()
    end = time.monotonic() + seconds
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while len(raw) <= 32768:
            check(selector.select(max(0, end-time.monotonic())), 'Warm client event deadline')
            byte = os.read(process.stdout.fileno(), 1)
            check(byte, 'Warm client ended before expected event')
            if byte == b'\n':
                value = json.loads(raw)
                check(value.get('event') == expected, 'Unexpected warm client event')
                return value
            raw.extend(byte)
    raise RuntimeError('Warm client event exceeds bound')


def parse_stage(output, identifier):
    lines = output.strip().splitlines()
    check(len(lines) == 4, 'Incomplete private-stage observation')
    dev, inode, size, links, mode, uid = lines[0].split()
    check(int(size) == PARTIAL_BYTES and int(links) == 1 and mode == '600' and uid == '0', 'Unsafe or unexpected private stage')
    check(lines[1].split()[0] == PARTIAL_SHA, 'Partial stage bytes differ')
    allocated, intent = json.loads(lines[2]), json.loads(lines[3])
    check(allocated['identity'] == {'device': int(dev), 'inode': int(inode)}, 'Allocated stage inode differs')
    # Records must retain the original command; they are never synthesized here.
    check(intent['command']['transfer_id'] == identifier and allocated['command'] == intent['command'], 'Stage command identity differs')
    return dict(device=int(dev), inode=int(inode), size=int(size), sha256=PARTIAL_SHA, command=intent['command'])


def validate_closure(closed, transfer_id, started, expires, opened_at):
    check(closed.get('remote') is True and closed.get('terminal_status_received') is False and closed.get('transfer_id')==transfer_id, 'Partial stream did not close remotely')
    check(closed.get('opened_at')==opened_at and type(closed.get('elapsed_ms')) is int and 0<=closed['elapsed_ms']<180000,'Closure belongs to wrong socket or client deadline')
    closed_at=datetime.datetime.fromisoformat(closed['closed_at'].replace('Z','+00:00')).timestamp()
    check(closed.get('client_timeout') is False and started<=closed_at<expires, 'Stream closure outside signed Suspend/live lease window')


class WarmFileCycles:
    cycles = 2

    def __init__(self, *, work, binary, vmctl, origin, ca_file, password, project, first, peer, execute, sql, progress):
        self.work, self.binary = Path(work), Path(binary)
        self.project, self.mid = owned_id(project), owned_id(first['id'])
        self.peer = owned_id(peer['id'])
        self.execute, self.sql, self.progress = execute, sql, progress
        self.private = self.work/'warm-file-private'
        self.private.mkdir(mode=0o700)
        self.profile = self.private/'issuer'
        self.common = ['--origin', origin, '--ca-file', str(ca_file), '--state-dir', str(self.profile), '--project', self.project, '--machine', self.mid]
        login = subprocess.run([str(vmctl),'user','login','--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(self.profile),'--email','node-lab@example.test','--password-stdin'], input=(password+'\n').encode(), capture_output=True, timeout=20)
        check(login.returncode == 0, 'Warm file issuer login failed')
        self.request = profile_request(self.profile, origin, ca_file)
        self.base = '/v1/projects/'+self.project+'/machines/'+self.mid+'/file-transfers/'
        self.process = None
        self.progress.update(completed=False, lost_reply_injected=False, successor_replay_scope='CP terminal receipt replay; helper busy protection is source-tested')

    def start(self, replay=None):
        flags = [str(self.binary), *self.common, '--request', secrets.token_hex(16), '--name', self.original['input']['name'] if replay else 'warm-owned-'+secrets.token_hex(8)+'.bin']
        if replay:
            flags += ['--replay-release-id', replay]
        self.process = subprocess.Popen(flags, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        admitted = event(self.process, 'admitted')['transfer']
        sent = event(self.process, 'partial_sent')
        check(sent['bytes'] == PARTIAL_BYTES and sent['sha256'] == PARTIAL_SHA, 'Client partial boundary differs')
        check(sent['transfer']['id']==admitted['id'],'Partial transfer admission changed')
        self.opened_at=sent['opened_at']
        return sent['transfer']

    def stage(self, transfer):
        identifier = owned_id(transfer['id'])
        return parse_stage(self.execute(['/bin/sh','-c',STAGE_SCRIPT,'sh',identifier,transfer['input']['name']], package_diagnostics=True), identifier)

    def writer(self):
        output = self.execute(['/bin/sh','-c','set -eu; p=$(cat /run/warm-io.pid); echo "$p"; awk \'{print $22}\' /proc/$p/stat; cat /proc/sys/kernel/random/boot_id; cat /run/warm-io.ack; awk \'BEGIN{n=0} {if($0!=++n)exit 1} END{print n}\' /data/warm-io.log'])
        lines = output.strip().splitlines()
        check(len(lines)==5 and int(lines[3])>0 and int(lines[4])>=int(lines[3]), 'Fsync acknowledgement missing from disk sequence')
        return dict(pid=int(lines[0]),start_ticks=int(lines[1]),boot=lines[2],ack=int(lines[3]),disk_sequence=int(lines[4]))

    def suspend(self, cycle, cli, current):
        if cycle == 0:
            for mid in (self.mid,self.peer):
                check(self.execute(['/bin/systemctl','is-active','guest-file-stream.service'],machine_id=mid).strip()=='active', 'Guest file-stream bridge inactive before I/O')
            script = WRITER_SCRIPT
            self.execute(['/bin/sh','-c',"set -eu; test ! -e /data/warm-io.log; umask 077; cat >/run/warm-io.sh <<'SCRIPT'\n"+script+"\nSCRIPT\nsystemd-run --quiet --collect --unit=agents-cloud-warm-io --property=RuntimeMaxSec=1200 --property=MemoryMax=16777216 --property=TasksMax=16 --property=NoNewPrivileges=yes /bin/sh /run/warm-io.sh; sleep 2"])
            self.original = self.start()
            self.stage_before = self.stage(self.original)
            check(self.stage_before['command']==self.original['command'], 'Observed stage differs from admitted command')
            check(self.process.poll() is None, 'Partial stream closed before suspend')
            self.progress['partial_stage_before'] = self.stage_before
        self.before = self.writer()
        if cycle == 0:
            raw=self.sql("SELECT json_build_object('expires_at',attachment_expires_at,'observed_at',clock_timestamp())::text FROM file_transfers WHERE id='"+owned_id(self.original['id'])+"';")
            lease=json.loads(raw.strip())
            self.lease_expiry=datetime.datetime.fromisoformat(lease['expires_at'].replace('Z','+00:00')).timestamp()
            observed=datetime.datetime.fromisoformat(lease['observed_at'].replace('Z','+00:00')).timestamp()
            check(self.lease_expiry-observed>=10 and self.process.poll() is None,'Insufficient live lease before Suspend')
            self.suspend_started=time.time()
            self.progress['lease_before_suspend']=lease
        key = secrets.token_hex(16)
        row = cli('suspend', key)['checkpoint']
        check(cli('suspend',key)['checkpoint']['id']==row['id'], 'Suspend key replay differs')
        return row

    def resume(self, cycle, cli, suspended):
        if cycle == 0:
            closed = event(self.process,'stream_closed')
            validate_closure(closed,self.original['id'],self.suspend_started,self.lease_expiry,self.opened_at)
            self.progress['partial_stream_closure']=closed
            check(self.process.wait(timeout=10)==0, 'Partial client failed')
            self.process = None
            self.progress['suspend_closed_partial_stream'] = True
        key = secrets.token_hex(16)
        row = cli('resume',key)['checkpoint']
        check(cli('resume',key)['checkpoint']['resume_command']==row['resume_command'],'Resume replay differs')
        return row

    def after_resume(self, cycle, current):
        after = self.writer()
        until=time.monotonic()+10
        while after['ack']<=self.before['ack'] and time.monotonic()<until:
            time.sleep(0.2);after=self.writer()
        check(all(after[k]==self.before[k] for k in ('pid','start_ticks','boot')) and after['ack']>self.before['ack'] and after['disk_sequence']>=self.before['ack'], 'Writer process or fsynced prefix lost')
        check(self.stage(self.original)==self.stage_before,'Partial staging ownership changed across warm resume')
        check(self.request(self.base+self.original['id']+'/tickets',{})[0]==409,'Old data ticket authorized after resume')
        self.progress.setdefault('writer_cycles',[]).append(dict(before=self.before,after=after))
        if cycle != 1:
            return
        check(time.time()+30<datetime.datetime.fromisoformat(self.original['command']['expires_at'].replace('Z','+00:00')).timestamp(),'Transfer expiry could race explicit warm release')
        result = subprocess.run([str(self.binary),*self.common,'--mode','release','--transfer-id',self.original['id']],capture_output=True,timeout=45)
        check(result.returncode==0 and len(result.stdout)<=32768,'Warm release failed')
        check(time.time()<datetime.datetime.fromisoformat(self.original['command']['expires_at'].replace('Z','+00:00')).timestamp()+900,'Natural retention could mask explicit release')
        released = json.loads(result.stdout)['transfer']
        receipt = terminal(released,self.original['id'],'released')
        check(released['command']==self.original['command'],'Release changed original command')
        self.execute(['/bin/sh','-c','set -eu; test ! -e /data/.agents-cloud-file-stream/"$1"/payload; test ! -e /data/workspace/"$2"','sh',self.original['id'],self.original['input']['name']])
        successor = self.start(replay=self.original['id'])
        check(successor['input']['name']==self.original['input']['name'],'Successor basename differs')
        newer_before = self.stage(successor)
        check(newer_before['command']==successor['command'],'Successor stage command differs')
        self.process.stdin.write(b'replay\n');self.process.stdin.flush()
        replay = event(self.process,'release_replayed')['transfer']
        check(replay['receipt']==receipt and self.stage(successor)==newer_before and self.process.poll() is None,'Old receipt replay damaged successor')
        self.process.stdin.write(b'cancel\n');self.process.stdin.flush()
        canceled = event(self.process,'released')['transfer']
        terminal(canceled,successor['id'],'released')
        check(self.process.wait(timeout=10)==0,'Successor client did not join');self.process=None
        for transfer in (self.original,successor):
            tid=owned_id(transfer['id'])
            self.execute(['/bin/sh','-c','set -eu; test ! -e /data/.agents-cloud-file-stream/"$1"/payload; test ! -e /data/workspace/"$2"','sh',tid,transfer['input']['name']])
            self.sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM file_transfers WHERE id='"+tid+"' AND body->>'phase'='released') THEN RAISE EXCEPTION 'transfer hold remains'; END IF; END $$")
        self.progress.update(file_cleanup_completed=True,original_receipt=receipt,two_hop_original_stage_preserved=True,successor_partial_preserved=True,stale_tickets_denied=True)

    def cleanup(self):
        if self.process is not None:
            self.process.terminate()
            try:self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=5)
            self.process=None
        if self.private.exists():shutil.rmtree(self.private)
