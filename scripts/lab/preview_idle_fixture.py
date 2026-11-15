"""One natural idle checkpoint with warm private-preview browser wake.

The application is started exactly once. Browser receipts establish browser
behavior; signed guest exec and checkpoint results independently establish RAM,
process, disk and ownership continuity. No activity or clock is fabricated.
"""
import datetime
import json
import os
from pathlib import Path
import secrets
import stat
import re
import time
from urllib.parse import urlsplit

from browser_machine_fixture import _Relay, _route, _read_private, _write_private, _require, HEX32
from preview_gateway_fixture import DASHBOARD, validate_receipt
from idle_wake_fixture import IdleCycles, timestamp

INITIAL=frozenset(('http_guest_marker','ws_echo','unused_old_ticket_retained','desktop','mobile','console_clean'))
SUSPENDED=frozenset(('old_ws_closed','old_route_ticket_denied','old_cookie_http_denied','old_cookie_ws_denied','old_bootstrap_denied','viewer_denied','foreign_project_denied','still_suspended','same_auth_context'))
WAKE=frozenset(('dashboard_prepare_woke','same_key_retry','current_generation_route','new_bootstrap','current_http_guest_marker','current_ws_echo','old_route_still_denied','mobile','console_clean','same_auth_context'))


def app_identity(raw):
    values=raw.strip().splitlines()
    _require(len(values)==3 and values[0].isdigit() and values[1].isdigit() and int(values[0])>1 and int(values[1])>0,'Invalid warm app process metadata')
    import uuid
    _require(str(uuid.UUID(values[2]))==values[2],'Invalid warm app boot')
    return dict(pid=int(values[0]),start_ticks=int(values[1]),boot_id=values[2])


def validate_warm_receipt(receipt,binding,required,initial=None):
    _require(isinstance(receipt,dict) and 'ws_observation' in receipt,'Missing passive websocket observation')
    core={key:value for key,value in receipt.items() if key!='ws_observation'}
    validate_receipt(core,binding,required)
    validate_ws_observation(receipt['ws_observation'],binding['phase'],initial.get('ws_observation') if initial else None)
    phase=binding['phase']
    if phase=='suspended':
        _require(initial is not None and receipt['route_id']==initial['route_id'],'Suspended proof substituted old route')
    if phase=='wake':
        _require(initial is not None and receipt['route_id']!=initial['route_id'],'Wake reused old route')


def utc_timestamp(value):
    _require(isinstance(value,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z',value) is not None,'Invalid browser UTC timestamp')
    return timestamp(value)


def validate_ws_observation(value,phase,initial=None):
    keys={'opened_at','last_echo_at','closed_at','echo_count','close_code','close_reason_class','client_timeout','client_max_ms','path'}
    _require(isinstance(value,dict) and set(value)==keys and value['path']=='/idle-ws' and type(value['client_max_ms']) is int and value['client_max_ms']==480000 and value['client_timeout'] is False and type(value['echo_count']) is int and 1<=value['echo_count']<=128,'Invalid bounded passive websocket observation')
    opened,last=utc_timestamp(value['opened_at']),utc_timestamp(value['last_echo_at'])
    _require(opened<=last and last-opened<480,'Passive websocket exceeded client bound')
    if phase=='suspended':
        _require(initial is not None and value['opened_at']==initial['opened_at'] and value['echo_count']>=max(2,initial['echo_count']),'Old websocket identity changed')
        closed=utc_timestamp(value['closed_at'])
        _require(last<=closed and closed-last<=15 and closed-opened<480 and type(value['close_code']) is int and 1000<=value['close_code']<=4999 and value['close_reason_class'] in ('empty','nonempty_redacted'),'Websocket closure may be idle/lifetime expiration')
    else:
        _require(value['closed_at'] is None and value['close_code'] is None and value['close_reason_class'] is None,'Fresh websocket already closed')


class PreviewIdleCycle(IdleCycles):
    cycles=1

    def __init__(self, *, work, origin, password, project, first, peer, execute,
                 request, wait, state, sql, endpoint, progress, parent_deadline,
                 preview_base_origin):
        super().__init__(request=request,wait=wait,state=state,sql=sql,endpoint=endpoint,
            machine=first['id'],template_id=None,progress=progress,terminal_wake=None)
        self.work=Path(work)
        info=self.work.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700,'Unsafe warm preview workspace')
        dashboard,preview=urlsplit(origin),urlsplit(preview_base_origin)
        _require(dashboard.scheme==preview.scheme=='https' and dashboard.hostname==DASHBOARD and preview.hostname=='preview.test' and dashboard.port and preview.port and dashboard.port!=preview.port and not any((dashboard.username,preview.username,dashboard.path,preview.path,dashboard.query,preview.query,dashboard.fragment,preview.fragment)),'Invalid warm preview origins')
        _require(HEX32.fullmatch(project) and HEX32.fullmatch(first['id']) and HEX32.fullmatch(peer['id']),'Invalid warm preview identity')
        self.origin,self.preview_origin,self.password=origin,preview_base_origin,password
        self.project,self.first,self.peer,self.execute=project,first,peer,execute
        self.deadline=parent_deadline
        self.browser_deadline=min(parent_deadline-125,time.monotonic()+1100)
        self.relays=[]
        self.progress.update(scope='local_https_warm_preview_idle_wake',public_dns_verified=False,
            completed=False,old_bootstrap_expiry_also_applies=True)
        viewer,self.foreign=secrets.token_hex(16),secrets.token_hex(16)
        sql("INSERT INTO auth_users(id,email,password_hash) SELECT '"+viewer+"','preview-browser-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('"+project+"','"+viewer+"','viewer'); INSERT INTO projects(id,name) VALUES('"+self.foreign+"','Warm preview foreign project'); INSERT INTO project_memberships(project_id,user_id,role) SELECT '"+self.foreign+"',id,'owner' FROM auth_users WHERE email='node-lab@example.test'")
        self.source,gateway=_route()
        try:
            for port in (dashboard.port,preview.port):
                self.relays.append(_Relay(self.source,gateway,('127.0.0.1',port),idle_seconds=90,max_bytes=128*1024*1024,lifetime_seconds=1200))
        except BaseException:
            self.cleanup()
            raise

    def verify_preview_bridges(self):
        # Inspect each installed guest through the signed exec path; image
        # metadata alone does not establish an operational preview listener.
        for machine in (self.first,self.peer):
            observed=self.execute(['/bin/systemctl','is-active','guest-preview.service'],machine_id=machine['id'])
            _require(observed.strip()=='active','Installed guest preview service is not active')
        self.progress['both_guest_preview_services_active']=True

    def start_app(self,machine):
        unit='ac-preview-idle-'+secrets.token_hex(8)
        marker='warm-preview-'+secrets.token_hex(12)
        script='set -eu; [ "$(systemctl show "$1" -p LoadState --value)" = not-found ]; systemd-run --quiet --collect --unit="$1" --property=RuntimeMaxSec=2400 --property=KillMode=control-group --property=MemoryMax=64M --property=TasksMax=32 --property=NoNewPrivileges=yes /usr/local/bin/preview-http-fixture --marker "$2" --idle-ws-lifetime=600s; for n in $(seq 1 10); do if value=$(/usr/bin/busybox wget -T 1 -q -O - http://127.0.0.1:8080/); then [ "$value" = "$2" ]; exit 0; fi; sleep 1; done; exit 1'
        self.execute(['/bin/sh','-c',script,'sh',unit,marker],machine_id=machine['id'],timeout=30000)
        return unit,marker

    def observe_app(self,machine,unit,marker):
        probe='set -eu; p=$(systemctl show "$1" -p MainPID --value); [ "$p" -gt 1 ]; printf "%s\\n" "$p"; awk \'{print $22}\' /proc/$p/stat; cat /proc/sys/kernel/random/boot_id'
        observed=app_identity(self.execute(['/bin/sh','-c',probe,'sh',unit],machine_id=machine['id']))
        actual=self.execute(['/usr/bin/busybox','wget','-T','2','-q','-O','-','http://127.0.0.1:8080/'],machine_id=machine['id'])
        _require(actual==marker+'\n','Warm preview guest marker changed')
        return observed

    def hold(self,phase,machine):
        required={'initial':INITIAL,'suspended':SUSPENDED,'wake':WAKE}[phase]
        binding=dict(project_id=self.project,machine_id=machine['id'],generation=machine['generation'],phase=phase,receipt_id=secrets.token_hex(16))
        connection=self.work/'preview-idle-connection.json'
        done=self.work/('preview-idle-'+phase+'-done.json')
        _require(not connection.exists() and not done.exists(),'Warm preview handoff already exists')
        self.progress.update(stage='awaiting_browser_'+phase,credentials_removed=False)
        try:
            _write_private(connection,dict(binding,origin=self.origin,preview_base_origin=self.preview_origin,password=self.password,email='node-lab@example.test',viewer_email='preview-browser-viewer@example.test',other_project_id=self.foreign,peer_machine_id=self.peer['id'],marker=self.marker,peer_marker=self.peer_marker,relay_ip=self.source,dashboard_relay_port=self.relays[0].port,preview_relay_port=self.relays[1].port,required_checks=sorted(required),completion_file=str(done),previous_route=self.progress.get('initial')))
            end=min(self.browser_deadline,time.monotonic()+400)
            while time.monotonic()<end:
                receipt=_read_private(done)
                if receipt is not None:
                    validate_warm_receipt(receipt,binding,required,self.progress.get('initial'))
                    if phase=='suspended':
                        closed=utc_timestamp(receipt['ws_observation']['closed_at'])
                        _require(timestamp(self.progress['idle_deadline'])-3<=closed<=timestamp(self.progress['suspended_observed_at'])+10,'Websocket closure outside natural suspend window')
                        self.progress['websocket_clock_slack_seconds']={'before_deadline':3,'after_suspend_observation':10}
                    self.progress[phase]=receipt
                    return receipt
                time.sleep(.25)
            raise RuntimeError('Warm preview browser deadline')
        finally:
            connection.unlink(missing_ok=True);done.unlink(missing_ok=True)
            self.progress['credentials_removed']=not connection.exists() and not done.exists()

    def suspend(self,cycle,cli,current):
        self.verify_preview_bridges()
        self.unit,self.marker=self.start_app(self.first)
        self.peer_unit,self.peer_marker=self.start_app(self.peer)
        self.hold('initial',current)
        self.before=self.observe_app(self.first,self.unit,self.marker)
        self.peer_before=self.observe_app(self.peer,self.peer_unit,self.peer_marker)
        policy=self.policy(idle=60)
        deadline=timestamp(policy['idle_deadline'])
        self.progress['idle_deadline']=policy['idle_deadline']
        self.wait(lambda:self.state('suspended'),'Natural preview idle suspend did not complete',seconds=360)
        _require(time.time()>=deadline and self.status()['suspension_reason']=='idle','Preview suspension did not follow natural idle deadline')
        self.progress['suspended_observed_at']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        return self.checkpoint()

    def resume(self,cycle,cli,suspended):
        self.hold('suspended',self.first)
        _require(self.state('suspended') is not None and self.checkpoint()['id']==suspended['id'],'Unauthorized preview request woke machine')
        # Natural idle is already proven. Avoid a second automatic suspend while
        # the human browser operator verifies the resumed application.
        self.policy()
        expected=dict(self.first,generation=self.first['generation']+1)
        self.hold('wake',expected)
        current=self.wait(lambda:self.state('running'),'Preview wake did not run',seconds=180)
        _require(current['generation']==expected['generation'],'Preview wake generation differs')
        code,row=self.request(self.endpoint.rsplit('/machines',1)[0]+'/checkpoints/'+suspended['id'])
        _require(code==200 and row['state']=='running' and row['resume_command']['operation_id']==current['current_operation_id'],'Preview wake did not use exact checkpoint resume')
        self.progress['wake_operation_id']=current['current_operation_id']
        return row

    def after_resume(self,cycle,current):
        after=self.observe_app(current,self.unit,self.marker)
        peer_after=self.observe_app(self.peer,self.peer_unit,self.peer_marker)
        _require(after==self.before and peer_after==self.peer_before,'Warm preview restarted application or peer')
        self.progress.update(app_before=self.before,app_after=after,peer_before=self.peer_before,peer_after=peer_after,warm_application_preserved=True,guest_markers_verified=True)

    def cleanup(self):
        failures=[]
        for relay in self.relays:
            try:relay.close()
            except BaseException as error:failures.append(error)
        self.progress['relays_closed']=not failures
        if failures:raise RuntimeError('Warm preview relay cleanup failed') from failures[0]
