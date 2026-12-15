#!/usr/bin/env python3
"""Opt-in memory regression probe for the Mac UID501/Colima browser executor.

Runs the repository's executor.py, guardian.py, entry.mjs and browser adapter,
unmodified, in a new private directory under HOME (select a shared subtree with --temp-parent).
The adapter runs against memory_probe_fake.mjs, a loopback synthetic control
plane that serves the shipped dashboard. While it runs, the probe samples the
executor container's cgroup. Two scenarios run:

- workflow: the initial, cold_restart and deleted phases with every browser
  stage (terminal, 64 KiB file upload/download, desktop control and renewal,
  viewer refusal, revocation, cross-project denial, lifecycle probe). The
  scenario must complete with no OOM event, and the container's peak memory
  that page reclaim cannot free (anon + shmem + kernel) must stay at or below
  BUDGET_MIB, which is under the executor's 768 MiB limit.
  memory.peak is reported too. It also counts reclaimable page cache, so it
  can legitimately reach the limit without any OOM.
- renderer_kill: one renderer is SIGKILLed once the initial phase reaches
  desktop_control, the way the VM's global OOM killer did on 18 November. The
  adapter must write a failure record within RECORD_SECONDS of the kill,
  classified browser_process_killed, naming that stage and carrying an error
  text, and the guardian must still prove cleanup. Before the crash signal, a
  kill there left a Playwright call hanging until this probe's own timeout.

This is not product acceptance. It contacts no guest or lab host. It creates
only its own labelled executor containers (removed through the guardian) and
deletes its fixture directory. Exit 2, not 1, means the VM decided the
outcome: either the adapter's memory admission refused the run, or the VM's
global OOM killer took executor processes (the 18 November failure mode).
Free VM memory and rerun.
"""
import argparse, hashlib, json, os, secrets, select, shutil, socket, stat, subprocess, sys, tempfile, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
DOCKER = os.path.expanduser('~/.local/bin/docker')  # the supported Mac's Docker client
CAP_MIB = 768
BUDGET_MIB = 600  # measured 383-484 MiB on 18 November 2026; see the runbook
KILL_STAGE = 'desktop_control'
RECORD_SECONDS = 10
PINNED = ['entry.mjs', 'guardian.py', 'persistent_workflow_browser.mjs', 'snapshot_recovery_browser.mjs']
COMMON = ['desktop_rendered', 'control_input', 'viewer_rendered', 'viewer_input_refused', 'renewed_over_40_seconds', 'firefox_launched', 'console_clean',
          'disconnect_closed', 'revocation_closed', 'terminal_authenticated', 'file_upload_download_hash', 'cross_project_attach_denied',
          'cross_project_ticket_denied', 'cross_project_terminal_ticket_denied', 'cross_project_terminal_attach_denied', 'package_version_visible', 'data_marker_visible']
SAMPLE = 'cd /sys/fs/cgroup && cat memory.current memory.peak && grep -E "^(anon|file|shmem|kernel) " memory.stat && grep -E "^(max|oom|oom_kill) " memory.events'
KILL = 'for p in $(ps -eo pid=); do if tr "\\0" " " < /proc/$p/cmdline 2>/dev/null | grep -q -- --type=renderer; then echo $p; fi; done | head -1 | xargs -r kill -9'


def checks(phase):
    if phase == 'deleted':
        return ['lifecycle_stream_closed', 'deleted_machine_attach_denied', 'executor_owned_sessions_closed']
    return COMMON + (['reconnected_stream_active'] if phase == 'initial' else ['lifecycle_stream_closed', 'stale_generation_refused'])


def private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def scenario(name, root, phases, kill_stage=None, kill_after=120, phase_timeout=600):
    base = root / name
    base.mkdir(mode=0o700)
    stage = base / 'stage'
    stage.mkdir(mode=0o700)
    for f in ['executor.py', 'guardian.py', 'entry.mjs']:
        private_file(stage / f, (HERE / f).read_bytes())
    for f in ['persistent_workflow_browser.mjs', 'snapshot_recovery_browser.mjs']:
        private_file(stage / f, (LAB / f).read_bytes())
    (stage / 'executor.py').chmod(0o700)
    ca = base / 'ca'
    ca.mkdir(mode=0o700)
    openssl = lambda *a: subprocess.run(['openssl', *a], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(ca / 'ca.key'), '-out', str(ca / 'ca.pem'), '-days', '1', '-subj', '/CN=Memory probe CA')
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(ca / 'server.key'), '-out', str(ca / 'server.csr'), '-subj', '/CN=memory probe')
    (ca / 'ext').write_text('subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    openssl('x509', '-req', '-in', str(ca / 'server.csr'), '-CA', str(ca / 'ca.pem'), '-CAkey', str(ca / 'ca.key'), '-CAcreateserial', '-out', str(ca / 'server.pem'), '-days', '1', '-extfile', str(ca / 'ext'))
    public = base / 'public-ca'
    public.mkdir(mode=0o700)
    private_file(public / 'ca.pem', (ca / 'ca.pem').read_bytes())
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    origin = 'https://127.0.0.1:%d' % port
    users = {role: secrets.token_hex(16) for role in ('operator', 'viewer', 'foreign')}
    profiles = {}
    for role, user in users.items():
        p = base / ('profile-' + role)
        p.mkdir(mode=0o700)
        expires = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 7200))
        private_file(p / 'session.json', json.dumps(dict(version=1, origin=origin, user_id=user, cookie=role, expires_at=expires)).encode())
        profiles[role] = dict(state_dir=str(p), user_id=user)
    work = base / 'work'
    work.mkdir(mode=0o700)
    project, foreign, machine, marker = (secrets.token_hex(16) for _ in range(4))
    content = secrets.token_bytes(65536)
    fake_config = base / 'fake.json'
    fake_config.write_text(json.dumps(dict(project=project, foreign=foreign, machine=machine, template=secrets.token_hex(16), node=secrets.token_hex(16),
                                           users=users, fb=dict(w=1280, h=800), file_name='workflow-' + marker, file_hex=content.hex())))
    config = dict(version=1, origin=origin, port=port, ca_file=str(public / 'ca.pem'), profiles=[profiles[r]['state_dir'] for r in profiles], work_dir=str(work),
                  pins={n: hashlib.sha256((stage / n).read_bytes()).hexdigest() for n in PINNED})
    private_file(stage / 'config.json', json.dumps(config).encode())

    def request(phase, generation):
        rid = secrets.token_hex(16)
        q = dict(phase=phase, project_id=project, machine_id=machine, receipt_id=rid, foreign_project_id=foreign, marker=marker, generation=generation,
                 origin=origin, ca_file=str(public / 'ca.pem'), file_sha256=hashlib.sha256(content).hexdigest(), file_bytes=65536,
                 file_name='workflow-' + marker, data_path='/data/workflow-' + marker, package='hello', package_version='2.10-3build1',
                 profiles=profiles, required_checks=checks(phase), receipt_path=str(work / (phase + '-receipt.json')))
        private_file(work / (phase + '.json'), json.dumps(q).encode())
        return dict(request=str(work / (phase + '.json')), receipt_id=rid)

    samples, marks, state, stop = [], [], {}, threading.Event()

    def sampler():
        while not stop.is_set():
            ready = list(stage.glob('control-*/*-ready.json'))
            if ready and 'name' not in state:
                state['name'], state['t0'] = ready[0].name.removesuffix('-ready.json'), time.monotonic()
            if 'name' in state:
                try:  # a slow or vanished container only costs a sample
                    r = subprocess.run([DOCKER, 'exec', state['name'], 'sh', '-c', SAMPLE], capture_output=True, text=True, timeout=10)
                    if r.returncode == 0:
                        lines = r.stdout.split('\n')
                        sample = dict(t=round(time.monotonic() - state['t0'], 1), current=int(lines[0]), peak=int(lines[1]))
                        sample.update({k: int(v) for k, v in (line.split() for line in lines[2:] if line)})
                        samples.append(sample)
                    else:
                        state['missed'] = state.get('missed', 0) + 1
                except (subprocess.TimeoutExpired, ValueError, IndexError):
                    state['missed'] = state.get('missed', 0) + 1
                if kill_stage is not None and 'killed' not in state:
                    try:
                        reached = json.loads((work / 'initial-browser-progress.json').read_text()).get('stage') == kill_stage
                    except (OSError, ValueError):
                        reached = False
                    if reached or time.monotonic() - state['t0'] >= kill_after:
                        state['kill_stage_reached'] = reached
                        state['killed'] = subprocess.run([DOCKER, 'exec', state['name'], 'sh', '-c', KILL], capture_output=True, timeout=30).returncode
                        state['killed_at'] = time.monotonic()
            if 'killed_at' in state and 'recorded_at' not in state and (work / 'initial-browser-failure.json').exists():
                state['recorded_at'] = time.monotonic()
            stop.wait(0.25 if 'killed_at' in state and 'recorded_at' not in state else 1.0)

    fake = subprocess.Popen(['node', str(HERE / 'memory_probe_fake.mjs'), str(ca / 'server.key'), str(ca / 'server.pem'), str(port), str(fake_config)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    child = None
    try:
        if 'listening' not in fake.stdout.readline():
            raise RuntimeError('synthetic control plane did not start')

        def control(word):
            fake.stdin.write(word + '\n')
            fake.stdin.flush()
            return json.loads(fake.stdout.readline())

        threading.Thread(target=sampler, daemon=True).start()
        child = subprocess.Popen([str(stage / 'executor.py'), '--serve'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)

        def send(frame):
            started = time.monotonic()
            child.stdin.write((json.dumps(frame) + '\n').encode())
            child.stdin.flush()
            ready, _, _ = select.select([child.stdout], [], [], phase_timeout)
            line = child.stdout.readline() if ready else b''
            state['phase_end'] = time.monotonic()
            ok = bool(line) and json.loads(line) == dict(receipt_id=frame['receipt_id'], completed=True)
            marks.append(dict(frame=frame.get('barrier') or Path(frame['request']).stem, seconds=round(time.monotonic() - started, 1), acknowledged=ok))
            return ok

        for phase in phases:
            if phase == 'initial':
                ok = send(request('initial', 1))
            elif phase == 'cold_restart':
                ok = send(dict(barrier='stop', receipt_id=secrets.token_hex(16)))
                if ok:
                    control('stop')
                    ok = send(request('cold_restart', control('start')['generation']))
            else:
                ok = send(dict(barrier='delete', receipt_id=secrets.token_hex(16)))
                if ok:
                    control('delete')
                    ok = send(request('deleted', 2))
            if not ok:
                break
        child.stdin.close()
        code = child.wait(timeout=120)
        try:  # which desktop launch paths the adapter used, for diagnosis only
            state['desktop'] = control('desktop')
        except (OSError, ValueError):
            pass
        stderr = child.stderr.read().decode()[:2048]
    finally:
        stop.set()
        if child is not None and child.poll() is None:
            os.killpg(child.pid, 9)
            child.wait(timeout=10)
        fake.kill()
        fake.wait(timeout=10)
    end = time.monotonic() + 30
    cleanup = []
    while time.monotonic() < end and not cleanup:
        cleanup = [json.loads(p.read_text()) for p in stage.glob('control-*/*-cleanup.json')]
        time.sleep(.2)
    records = {p.name: json.loads(p.read_text()) for p in work.glob('*-browser-*.json') if p.name.endswith(('-failure.json', '-progress.json'))}
    receipts = sorted(p.name for p in work.glob('*-receipt.json'))
    nonreclaimable = max((s.get('anon', 0) + s.get('shmem', 0) + s.get('kernel', 0) for s in samples), default=0)
    # The adapter writes the record before its phase returns, so when the sampler
    # missed the file, the phase end is an upper bound on the record's latency.
    if 'killed_at' in state and 'recorded_at' not in state and (work / 'initial-browser-failure.json').exists():
        state['recorded_at'] = state.get('phase_end', time.monotonic())
    record_seconds = round(state['recorded_at'] - state['killed_at'], 2) if 'recorded_at' in state else None
    return dict(scenario=name, exit=code, stderr=stderr, marks=marks, receipts=receipts, records=records, cleanup=cleanup, renderer_killed=state.get('killed'),
                kill_stage_reached=state.get('kill_stage_reached'), record_seconds=record_seconds, desktop=state.get('desktop'),
                samples=len(samples), missed_samples=state.get('missed', 0), peak_mib=round(max((s['peak'] for s in samples), default=0) / 2**20, 1),
                nonreclaimable_peak_mib=round(nonreclaimable / 2**20, 1), oom=max((s.get('oom', 0) for s in samples), default=0),
                oom_kill=max((s.get('oom_kill', 0) for s in samples), default=0), max_events=max((s.get('max', 0) for s in samples), default=0))


def environment_refusal(result):
    """The VM, not the executor, decided the outcome: admission refused the run,
    or the VM's global OOM killer took executor processes. memory.events oom_kill
    counts kills by any OOM killer, while oom counts only this cgroup reaching
    its own limit, so oom_kill > 0 with oom == 0 means a global (VM) OOM."""
    if any(r.get('classification') == 'host_memory_unavailable' for r in result['records'].values()):
        return 'host_memory_unavailable'
    if result['oom_kill'] > 0 and result['oom'] == 0:
        return 'vm_global_oom'
    return None


def verify(result):
    clean = len(result['cleanup']) == 1 and result['cleanup'][0]['container_absent'] is True and result['cleanup'][0]['error'] is False
    if result['scenario'] == 'workflow':
        progress = [result['records'].get(p + '-browser-progress.json', {}) for p in ('initial', 'cold_restart', 'deleted')]
        return [('all phases acknowledged', result['exit'] == 0 and len(result['marks']) == 5 and all(m['acknowledged'] for m in result['marks'])),
                ('three receipts', result['receipts'] == ['cold_restart-receipt.json', 'deleted-receipt.json', 'initial-receipt.json']),
                ('no renderer crash recorded', all(p.get('stage') == 'completed' and p.get('renderer_crashes') == 0 for p in progress)),
                ('cgroup sampled', result['samples'] >= 30),
                ('no OOM event or kill', result['oom'] == 0 and result['oom_kill'] == 0),
                ('non-reclaimable peak within budget', 0 < result['nonreclaimable_peak_mib'] <= BUDGET_MIB < CAP_MIB),
                ('guardian cleanup proven', clean)]
    failure = result['records'].get('initial-browser-failure.json', {})
    return [('renderer was killed in ' + KILL_STAGE, result['renderer_killed'] == 0 and result['kill_stage_reached'] is True),
            ('phase not acknowledged', result['exit'] != 0 and not any(m['acknowledged'] for m in result['marks'])),
            ('failure recorded with stage', failure.get('classification') == 'browser_process_killed' and failure.get('stage') == KILL_STAGE and failure.get('renderer_crashes', 0) >= 1),
            ('failure record carries error text', isinstance(failure.get('error'), str) and 'browser process killed' in failure['error']),
            ('failure recorded within %d s of the kill' % RECORD_SECONDS, result['record_seconds'] is not None and result['record_seconds'] <= RECORD_SECONDS),
            ('guardian cleanup proven', clean)]


def private_parent(value):
    path = Path(value)
    try:
        info = path.lstat()
        if (path.is_absolute() and path == path.resolve() and Path.home() in path.parents
                and not any(c in value for c in ',\n\r') and stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700):
            return path
    except (OSError, RuntimeError):
        pass
    raise argparse.ArgumentTypeError('expected a canonical absolute, owned 0700 directory below HOME')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, help='new file for the full JSON result')
    parser.add_argument('--temp-parent', type=private_parent, help='existing private 0700 directory below HOME shared with Colima')
    parser.add_argument('--scenario', choices=['all', 'workflow', 'renderer_kill'], default='all')
    args = parser.parse_args()
    if os.getuid() != 501 or not Path(DOCKER).exists():
        sys.exit('memory_probe.py runs only on the supported Mac (UID 501, Colima Docker)')
    cache = Path.home() / '.cache'
    parent = args.temp_parent or (cache if cache.is_dir() else Path.home())
    root = Path(tempfile.mkdtemp(prefix='m3-memory-probe-', dir=parent)).resolve()
    results = []
    try:
        if args.scenario in ('all', 'workflow'):
            results.append(scenario('workflow', root, ['initial', 'cold_restart', 'deleted']))
        if args.scenario in ('all', 'renderer_kill') and not any(environment_refusal(r) for r in results):
            results.append(scenario('renderer_kill', root, ['initial'], kill_stage=KILL_STAGE))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    report = dict(version=1, cap_mib=CAP_MIB, budget_mib=BUDGET_MIB, fixture_directory_removed=not root.exists(), results=[])
    status = 0
    for result in results:
        refusal = environment_refusal(result)
        if refusal:
            report['results'].append(dict(scenario=result['scenario'], refused=refusal, oom=result['oom'], oom_kill=result['oom_kill'],
                                          nonreclaimable_peak_mib=result['nonreclaimable_peak_mib'], records=result['records']))
            status = max(status, 2)
            continue
        verdicts = verify(result)
        report['results'].append(dict(**{k: v for k, v in result.items() if k != 'stderr'}, checks={k: bool(v) for k, v in verdicts}))
        if not all(v for _, v in verdicts):
            status = 1
    if args.output:
        private_file(args.output, (json.dumps(report, indent=1) + '\n').encode())
    for r in report['results']:
        print(json.dumps({k: r.get(k) for k in ('scenario', 'refused', 'peak_mib', 'nonreclaimable_peak_mib', 'oom', 'oom_kill', 'record_seconds', 'desktop', 'checks') if k in r}))
    if status == 2:
        print('Not a measurement: the Colima VM lacked memory headroom (admission refusal or global OOM kill). Free VM memory (stop unrelated containers) and rerun.', file=sys.stderr)
    sys.exit(status)


if __name__ == '__main__':
    main()
