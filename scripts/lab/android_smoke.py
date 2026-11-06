#!/usr/bin/env python3
"""Disposable, networkless Android-candidate Linux/Docker qualification."""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import struct
import zlib
import time
import uuid

from boot_smoke import BASE, RUNTIME, PINS, digest, run
from checkpoint_smoke import Runtime, FC, UID, require, clone, fsync_path

KERNEL = BASE / 'artifacts/vmlinux-6.1.167-android-nft-candidate'
KERNEL_SHA = '19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f'
IMAGE_ID = 'sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392'
IMAGE_BASE = BASE / 'android-images'
FILES = {'base.tar.gz', 'docker.asc', 'guest-agent', 'packages.tsv', 'build-script.sh', 'root.ext4', 'data.ext4'}


def validate_images(path):
    require(path.parent == IMAGE_BASE and re.fullmatch(r'candidate-[A-Za-z0-9]+', path.name), 'Invalid candidate path')
    require(path.resolve() == path and path.is_dir(), 'Candidate must be a real direct directory')
    manifest_path = path / 'SHA256SUMS'
    require(not manifest_path.is_symlink() and manifest_path.stat().st_size <= 4096, 'Invalid checksum manifest')
    rows = {}
    for line in manifest_path.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+)', line)
        require(match is not None, 'Invalid checksum row')
        checksum, name = match.groups()
        require(name in FILES and name not in rows, 'Unexpected/duplicate checksum file')
        rows[name] = checksum
    require(set(rows) == FILES, 'Incomplete image manifest')
    for name, checksum in rows.items():
        candidate = path / name
        require(candidate.is_file() and not candidate.is_symlink(), 'Invalid candidate file')
        require(digest(candidate) == checksum, 'Candidate checksum mismatch: ' + name)
    require((path / 'root.ext4').stat().st_size == 4 * 1024**3 and
            (path / 'data.ext4').stat().st_size == 8 * 1024**3, 'Unexpected image geometry')
    return rows


def validate_cache(path, images):
    metadata_path = path / 'cached-import.json'
    require(metadata_path.is_file() and not metadata_path.is_symlink() and
            metadata_path.stat().st_size <= 16384, 'Missing/invalid imported cache metadata')
    value = json.loads(metadata_path.read_text())
    require(set(value) == {'version', 'image_id', 'kernel_sha256', 'source_directory',
            'source_sha256', 'cache_sha256', 'source_receipt', 'harness_sha256'}, 'Unexpected cache metadata fields')
    require(value['version'] == 1 and value['image_id'] == IMAGE_ID and
            value['kernel_sha256'] == KERNEL_SHA and value['cache_sha256'] == images,
            'Cache identity/checksums mismatch')
    require(isinstance(value['source_sha256'], dict) and set(value['source_sha256']) == FILES and
            all(isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v)
                for v in value['source_sha256'].values()), 'Invalid cache source hashes')
    require(isinstance(value['source_directory'], str) and
            re.fullmatch(str(IMAGE_BASE) + r'/candidate-[A-Za-z0-9]+', value['source_directory']),
            'Invalid cache source generation')
    require(isinstance(value['source_receipt'], str) and
            re.fullmatch(str(BASE) + r'/reports/android-[a-f0-9]{12}/result.json', value['source_receipt']),
            'Invalid source receipt')
    require(isinstance(value['harness_sha256'], str) and
            re.fullmatch(r'[0-9a-f]{64}', value['harness_sha256']), 'Invalid cache harness digest')
    for candidate in [path, metadata_path, path / 'SHA256SUMS'] + [path / name for name in FILES]:
        state = candidate.stat()
        require(state.st_uid == 0 and state.st_mode & 0o222 == 0, 'Cache must be root-owned read-only')
    return value


def publish_cache(runtime, source, images, report):
    # Called only after clean daemon shutdown, guest sync and verified VMM exit.
    require(runtime.proc is not None and runtime.proc.poll() is not None, 'Source VMM must exit before cache copy')
    require(not runtime.cg.exists() or not (runtime.cg / 'cgroup.procs').read_text().strip(), 'Source cgroup populated')
    final = IMAGE_BASE / ('candidate-imported' + uuid.uuid4().hex[:12])
    stage = IMAGE_BASE / ('.' + final.name + '.partial')
    stage.mkdir(mode=0o700)
    try:
        for name in sorted(FILES):
            if name in ('root.ext4', 'data.ext4'):
                run('cp', '--reflink=always', str(runtime.jail / name), str(stage / name))
            else:
                shutil.copyfile(source / name, stage / name)
                require(digest(stage / name) == images[name], 'Source metadata changed during cache preparation')
            os.chown(stage / name, 0, 0)
            (stage / name).chmod(0o400)
            fsync_path(stage / name)
        hashes = {name: digest(stage / name) for name in sorted(FILES)}
        (stage / 'SHA256SUMS').write_text(''.join(checksum + '  ' + name + '\n' for name, checksum in hashes.items()))
        metadata = {'version': 1, 'image_id': IMAGE_ID, 'kernel_sha256': KERNEL_SHA,
                    'source_directory': str(source), 'source_sha256': images, 'cache_sha256': hashes,
                    'source_receipt': str(report / 'result.json'), 'harness_sha256': digest(__file__)}
        (stage / 'cached-import.json').write_text(json.dumps(metadata, indent=2) + '\n')
        for name in ('SHA256SUMS', 'cached-import.json'):
            (stage / name).chmod(0o400)
            fsync_path(stage / name)
        stage.chmod(0o500)
        fsync_path(stage)
        os.rename(stage, final)
        fsync_path(IMAGE_BASE)
        return {'directory': str(final), 'metadata': metadata}
    finally:
        if stage.exists():
            stage.chmod(0o700)
            shutil.rmtree(stage)


class AndroidRuntime(Runtime):
    def launch(self, boot=True):
        run('ip', 'netns', 'add', self.name)
        self.net_created = True
        args = [str(RUNTIME / 'jailer-v1.16.0-x86_64'), '--id', self.name,
                '--exec-file', str(FC), '--uid', str(UID), '--gid', str(UID),
                '--chroot-base-dir', str(self.work), '--netns', str(self.namespace),
                '--cgroup-version', '2', '--parent-cgroup', 'agents-cloud-m0',
                '--cgroup', 'memory.max=6442450944', '--cgroup', 'memory.swap.max=0',
                '--cgroup', 'cpu.max=200000 100000', '--cgroup', 'pids.max=2048',
                '--', '--api-sock', '/api.socket', '--config-file', '/config.json']
        self.log = open(self.log_path, 'wb')
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            self.alive()
            try:
                ready = self.request({'version': 1, 'id': 'ready', 'op': 'ready'})
                require('exec-v1' in ready.get('capabilities', []), 'Missing exec capability')
                return ready
            except (OSError, RuntimeError):
                self.alive()
                time.sleep(.2)
        raise TimeoutError('Android candidate guest readiness exceeded 120 seconds')

    def command(self, *argv, allow_failure=False, allow_timeout=False):
        response = self.request({'version': 1, 'id': 'exec', 'op': 'exec', 'exec': {
            'argv': list(argv), 'uid': 0, 'gid': 0, 'cwd': '/', 'env': ['PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'HOME=/root', 'USER=root', 'LOGNAME=root'],
            'timeout_ms': 8000, 'max_output_bytes': 8192}})['exec']
        diagnostic = {'argv': list(argv), 'exit_code': response.get('exit_code'), 'timed_out': response.get('timed_out'),
                      'canceled': response.get('canceled'), 'truncated': response.get('truncated'),
                      'stderr': base64.b64decode(response.get('stderr', '')).decode(errors='replace')[-2048:]}
        require(not response.get('canceled') and not response.get('truncated') and
                (allow_timeout or not response.get('timed_out')), 'Guest command exceeded bounds: ' + repr(diagnostic))
        if not allow_failure:
            require(response['exit_code'] == 0, 'Guest command failed: ' + repr(response))
        return {'exit_code': response['exit_code'], 'timed_out': bool(response.get('timed_out')), 'stdout': base64.b64decode(response.get('stdout', '')).decode(errors='replace'),
                'stderr': base64.b64decode(response.get('stderr', '')).decode(errors='replace')}

    def job(self, name, script, seconds, progress=None):
        marker = '/run/' + name + '.exit'
        log = '/run/' + name + '.log'
        self.command('/usr/bin/systemd-run', '--unit=' + name, '--property=RuntimeMaxSec=' + str(seconds),
                     '--property=KillMode=control-group', '--setenv=HOME=/root',
                     '--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin', '/bin/sh', '-c',
                     script + ' >' + log + ' 2>&1; rc=$?; echo "$rc" >' + marker + '; exit "$rc"')
        deadline = time.monotonic() + seconds + 5
        next_observation = time.monotonic()
        while time.monotonic() < deadline:
            if progress is not None and time.monotonic() >= next_observation:
                observation = {'elapsed_seconds': round(time.monotonic() - (deadline - seconds - 5), 3)}
                progress.append(observation)
                observation['disk'] = self.command('/usr/bin/df', '-B1', '/data', allow_failure=True)
                observation['unit'] = self.command('/usr/bin/systemctl', 'show', name + '.service',
                    '--property=CPUUsageNSec', '--property=ActiveState', '--property=SubState', allow_failure=True)
                next_observation = time.monotonic() + 15
            value = self.command('/usr/bin/cat', marker, allow_failure=True)
            if value['exit_code'] == 0:
                tail = self.command('/usr/bin/tail', '-c', '4096', log, allow_failure=True)
                require(value['stdout'].strip() == '0', 'Guest job failed: ' + repr(tail))
                return tail
            self.alive()
            time.sleep(1)
        tail = self.command('/usr/bin/tail', '-c', '4096', log, allow_failure=True)
        if progress is not None:
            progress.append({'timeout_log_tail': tail})
        raise TimeoutError('Guest systemd job exceeded deadline: ' + name + ': ' + repr(tail))



def validate_screen_png(data):
    """Bounded structural PNG validation; visual content is reviewed separately."""
    require(0 < len(data) <= 8 * 1024**2 and data[:8] == b'\x89PNG\r\n\x1a\n', 'Invalid PNG signature/size')
    position, compressed, header, ended = 8, bytearray(), None, False
    while position < len(data):
        require(position + 12 <= len(data), 'Truncated PNG chunk')
        size = struct.unpack('!I', data[position:position + 4])[0]
        kind = data[position + 4:position + 8]
        require(size <= 8 * 1024**2 and position + size + 12 <= len(data), 'PNG chunk exceeds bounds')
        body = data[position + 8:position + 8 + size]
        crc = struct.unpack('!I', data[position + 8 + size:position + 12 + size])[0]
        require(zlib.crc32(kind + body) & 0xffffffff == crc, 'PNG CRC mismatch')
        if header is None:
            require(kind == b'IHDR' and size == 13, 'Missing PNG IHDR')
            header = struct.unpack('!IIBBBBB', body)
            width, height, depth, color, compression, filtering, interlace = header
            require((width, height) == (720, 1280) and depth == 8 and color in (2, 6) and
                    (compression, filtering, interlace) == (0, 0, 0), 'Unsupported screenshot geometry/encoding')
        elif kind == b'IHDR':
            raise RuntimeError('Duplicate PNG header')
        elif kind == b'IDAT':
            compressed.extend(body)
        elif kind == b'IEND':
            require(size == 0 and position + 12 == len(data), 'Invalid PNG end')
            ended = True
            break
        elif kind[:1].isupper() and kind != b'PLTE':
            raise RuntimeError('Unsupported critical PNG chunk')
        position += size + 12
    require(ended and compressed and header, 'Incomplete PNG')
    stride = header[0] * (4 if header[3] == 6 else 3) + 1
    expected = stride * header[1]
    decoder = zlib.decompressobj()
    pixels = decoder.decompress(compressed, expected + 1)
    require(len(pixels) == expected and decoder.eof and not decoder.unused_data and
            not decoder.unconsumed_tail, 'Invalid or oversized PNG pixel stream')
    require(all(pixels[row * stride] <= 4 for row in range(header[1])), 'Invalid PNG scanline filter')
    return {'width': header[0], 'height': header[1], 'pixel_bytes': expected,
            'color_type': header[3], 'png_bytes': len(data)}


def start_adb_server(runtime, result, lifetime=600):
    # A dedicated guest service owns the ADB daemon, so command process-group
    # cleanup cannot kill it between requests. It listens only on guest loopback.
    runtime.command('/usr/bin/systemd-run', '--unit=acm0-adb-server',
                    '--property=RuntimeMaxSec=' + str(lifetime), '--property=KillMode=control-group',
                    '--setenv=HOME=/root', '/usr/bin/adb', '-L', 'tcp:5037', 'server', 'nodaemon')
    deadline = time.monotonic() + 5
    while True:
        listening = runtime.command('/usr/bin/ss', '-H', '-ltn', 'sport = :5037')['stdout']
        active = runtime.command('/usr/bin/systemctl', 'is-active', 'acm0-adb-server', allow_failure=True)
        if '127.0.0.1:5037' in listening and active['exit_code'] == 0:
            break
        if time.monotonic() >= deadline:
            result['adb_server_listen_failure'] = {'listening': listening, 'active': active}
            try:
                result['adb_server_journal'] = runtime.command('/bin/sh', '-c',
                    '/usr/bin/journalctl -u acm0-adb-server.service --no-pager -n 40 | /usr/bin/tail -c 4096',
                    allow_failure=True)
            except BaseException as exc:
                result['adb_server_journal_error'] = repr(exc)
            raise RuntimeError('Service-owned ADB daemon did not listen on loopback')
        time.sleep(.1)
    result['adb_server_ready'] = True


def adb_screen_probe(runtime, report, capture="android-screen", connect=True):
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,40}', capture) is not None, "Invalid capture name")
    if connect:
        runtime.job('acm0-connect-' + capture,
                    '(set -e; /usr/bin/adb connect 127.0.0.1:5555; '
                    '/usr/bin/adb -s 127.0.0.1:5555 wait-for-device)', 30)
    boot = runtime.command('/usr/bin/adb', '-s', '127.0.0.1:5555', 'shell', 'getprop', 'sys.boot_completed')
    require(boot['stdout'].strip() == '1', 'ADB boot handshake failed')
    guest_path = '/run/' + capture + '.png'
    runtime.job('acm0-screen-' + capture,
                '(/usr/bin/adb -s 127.0.0.1:5555 exec-out screencap -p > ' + guest_path + ')', 30)
    size = int(runtime.command('/usr/bin/stat', '-c', '%s', guest_path)['stdout'])
    require(0 < size <= 8 * 1024**2, 'Screenshot exceeds transfer bound')
    deadline, data = time.monotonic() + 90, bytearray()
    for index in range((size + 4095) // 4096):
        require(time.monotonic() < deadline, 'Screenshot transfer deadline exceeded')
        encoded = runtime.command('/bin/sh', '-c',
            '/usr/bin/dd if=' + guest_path + ' bs=4096 skip=' + str(index) +
            ' count=1 status=none | /usr/bin/base64 -w0')['stdout']
        chunk = base64.b64decode(encoded, validate=True)
        require(len(chunk) == min(4096, size - len(data)), 'Screenshot chunk size mismatch')
        data.extend(chunk)
    metadata = validate_screen_png(data)
    artifact = report / (capture + '.png')
    artifact.write_bytes(data)
    metadata.update({'path': str(artifact), 'sha256': digest(artifact), 'visual_reviewed': False})
    return {'adb_boot_response': boot, 'screenshot': metadata}


def input_persistence_probe(runtime, report, ident, result):
    evidence = result['input_persistence'] = {'passed': False, 'scope': 'same container cold restart; not VM or RAM restore'}
    adb = ['/usr/bin/adb', '-s', '127.0.0.1:5555', 'shell']
    def shell(*argv):
        return runtime.command(*(adb + list(argv)))
    # Keep both authoritative focus sources bounded and retain every observation.
    def focused_activity():
        return runtime.command('/bin/sh', '-c',
            "printf 'ACTIVITY\\n'; /usr/bin/adb -s 127.0.0.1:5555 shell dumpsys activity activities | "
            "/usr/bin/grep -E 'mResumedActivity|topResumedActivity' | /usr/bin/head -c 2048; "
            "printf '\\nWINDOW\\n'; /usr/bin/adb -s 127.0.0.1:5555 shell dumpsys window windows | "
            "/usr/bin/grep -E 'mCurrentFocus|mFocusedApp' | /usr/bin/head -c 2048",
            allow_failure=True)
    def wait_focus(package, phase):
        deadline = time.monotonic() + 20
        attempts = evidence.setdefault('focus_attempts', {}).setdefault(phase, [])
        while True:
            response = focused_activity()
            attempts.append(response)
            # A resumed activity or current focused window is direct focus proof.
            # mFocusedApp is diagnostic only: it may lag a different active window.
            matching = [line for line in response['stdout'].splitlines()
                        if re.search(r'(?:mResumedActivity|topResumedActivity|mCurrentFocus)\s*[=:]', line)
                        and re.search(r'(?<![A-Za-z0-9_.])' + re.escape(package) + r'/[A-Za-z0-9_.$]+', line)]
            if response['exit_code'] == 0 and matching:
                return '\n'.join(matching)
            require(time.monotonic() < deadline, 'Focused activity did not become ' + package)
            time.sleep(.5)
    # Keep the disposable guest awake during the bounded interaction experiment.
    marker = 'agents-cloud-' + ident
    evidence['setting_original'] = shell('settings', 'get', 'system', 'screen_off_timeout')['stdout'].strip()
    setting = '600123' if evidence['setting_original'] != '600123' else '600124'
    evidence['setting_expected'] = setting
    shell('settings', 'put', 'system', 'screen_off_timeout', setting)
    evidence['animation_scales'] = {}
    for animation in ('window_animation_scale', 'transition_animation_scale', 'animator_duration_scale'):
        original = shell('settings', 'get', 'global', animation)['stdout'].strip()
        shell('settings', 'put', 'global', animation, '0')
        observed = shell('settings', 'get', 'global', animation)['stdout'].strip()
        require(observed in ('0', '0.0'), 'Animation scale did not disable')
        evidence['animation_scales'][animation] = {'original': original, 'observed': observed}
    shell('input', 'keyevent', 'KEYCODE_WAKEUP')
    runtime.job('acm0-open-settings',
        '/usr/bin/adb -s 127.0.0.1:5555 shell am start -W -a android.settings.SETTINGS', 30)
    evidence['focus_before_input'] = wait_focus('com.android.settings', 'settings')
    evidence['settings_render_settle_seconds'] = 2
    time.sleep(2)
    evidence['focus_before_capture'] = wait_focus('com.android.settings', 'settings_capture')
    evidence['before_input'] = adb_screen_probe(runtime, report, 'input-settings', connect=False)
    evidence['input'] = shell('input', 'keyevent', 'KEYCODE_HOME')
    evidence['focus_after_input'] = wait_focus('com.android.launcher3', 'home')
    require(evidence['focus_before_input'] != evidence['focus_after_input'], 'Input did not change focused activity')
    evidence['home_render_settle_seconds'] = 2
    time.sleep(2)
    evidence['focus_after_settle'] = wait_focus('com.android.launcher3', 'home_capture')
    evidence['after_input'] = adb_screen_probe(runtime, report, 'input-home', connect=False)
    require(evidence['before_input']['screenshot']['sha256'] != evidence['after_input']['screenshot']['sha256'],
            'Settings and home screenshots were identical')
    marker_path = '/data/local/tmp/agents-cloud-m0-marker'
    runtime.job('acm0-persist-write',
        "/usr/bin/adb -s 127.0.0.1:5555 shell 'echo " + marker + ' > ' + marker_path +
        ' && chmod 600 ' + marker_path + " && sync'", 30)
    evidence['marker_before'] = shell('cat', marker_path)['stdout']
    evidence['setting_before'] = shell('settings', 'get', 'system', 'screen_off_timeout')['stdout'].strip()
    require(evidence['marker_before'] == marker + '\n' and evidence['setting_before'] == setting, 'Initial persistent values not recorded')
    inspect_args = ['/usr/bin/docker', 'inspect', '--format', '{{json .State}}', 'acm0-redroid']
    evidence['container_before'] = json.loads(runtime.command(*inspect_args)['stdout'])
    evidence['stop'] = runtime.job('acm0-persist-stop', '/usr/bin/docker stop --time 30 acm0-redroid', 45)
    stopped = json.loads(runtime.command(*inspect_args)['stdout'])
    require(not stopped['Running'] and stopped['Pid'] == 0, 'Container did not stop')
    evidence['container_stopped'] = stopped
    evidence['start'] = runtime.job('acm0-persist-start', '/usr/bin/docker start acm0-redroid', 30)
    deadline = time.monotonic() + 180
    evidence['restart_readiness_attempts'] = []
    while True:
        ready = runtime.command('/usr/bin/docker', 'exec', 'acm0-redroid', '/system/bin/getprop',
                                'sys.boot_completed', allow_failure=True, allow_timeout=True)
        evidence['restart_readiness_attempts'].append(ready)
        if not ready['timed_out'] and ready['exit_code'] == 0 and ready['stdout'].strip() == '1':
            break
        require(time.monotonic() < deadline, 'Restart Android readiness exceeded deadline')
        time.sleep(2)
    evidence['container_after'] = json.loads(runtime.command(*inspect_args)['stdout'])
    require(evidence['container_after']['Running'] and evidence['container_after']['Pid'] > 0 and
            evidence['container_after']['StartedAt'] != evidence['container_before']['StartedAt'],
            'Container restart identity not observed')
    runtime.command('/usr/bin/adb', 'disconnect', '127.0.0.1:5555', allow_failure=True)
    evidence['after_restart'] = adb_screen_probe(runtime, report, 'persistence-restart', connect=True)
    evidence['marker_after'] = shell('cat', marker_path)['stdout']
    evidence['setting_after'] = shell('settings', 'get', 'system', 'screen_off_timeout')['stdout'].strip()
    require(evidence['marker_after'] == marker + '\n' and evidence['setting_after'] == setting, 'Android persistence mismatch after restart')
    evidence['lmkd_status'] = shell('getprop', 'init.svc.lmkd')['stdout'].strip()
    evidence['lmkd_pid'] = shell('pidof', 'lmkd')['stdout'].strip()
    require(evidence['lmkd_status'] == 'running' and
            re.fullmatch(r'[0-9]+(?: [0-9]+)*', evidence['lmkd_pid']), 'LMKD unhealthy after restart')
    evidence['passed'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--android', action='store_true', help='Also launch and probe ReDroid')
    parser.add_argument('--prepare-cache', action='store_true', help='Publish clean offline imported disks after verified import')
    parser.add_argument('--cached-import', action='store_true', help='Require prepared cache and skip archive import')
    parser.add_argument('--input-persistence', action='store_true', help='Verify HOME input and Android data across container restart')
    args = parser.parse_args()
    if args.input_persistence and not args.android:
        parser.error('--input-persistence requires --android')
    if args.prepare_cache and (args.android or args.cached_import):
        parser.error('--prepare-cache cannot be combined with --android or --cached-import')
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    require(run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() == 'xfs', 'XFS required')
    available = next(int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:'))
    require(available >= 8 * 1024**3 and shutil.disk_usage(BASE).free >= 16 * 1024**3, 'Require 8 GiB available RAM and 16 GiB disk headroom')
    locks = []
    for name in ('checkpoint-cycles.lock', 'boot-smoke.lock'):
        lock = open(BASE / name, 'a')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks.append(lock)
    for name, expected in PINS.items():
        require(digest(RUNTIME / name) == expected, 'Runtime checksum mismatch')
    require(digest(KERNEL) == KERNEL_SHA, 'Kernel checksum mismatch')
    images = validate_images(args.image_dir)
    cache_metadata = validate_cache(args.image_dir, images) if args.cached_import else None
    ident = 'android-' + uuid.uuid4().hex[:12]
    work, report = BASE / 'runs' / ident, BASE / 'reports' / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    result = {'id': ident, 'passed': False, 'android_requested': args.android, 'images': images,
              'kernel_sha256': KERNEL_SHA, 'docker_image_id': IMAGE_ID, 'harness_sha256': digest(__file__),
              'scope': 'networkless disposable candidate, no Android snapshot qualification',
              'prepare_cache': args.prepare_cache, 'cached_import': args.cached_import,
              'input_persistence_requested': args.input_persistence}
    if cache_metadata is not None:
        result['cache_metadata'] = cache_metadata
    runtime = None
    started = time.monotonic()
    def interrupted(signum, frame):
        raise RuntimeError('Android smoke interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        for name in ('android_smoke.py', 'checkpoint_smoke.py', 'boot_smoke.py', 'network.py'):
            shutil.copyfile(Path(__file__).with_name(name), report / name)
        runtime = AndroidRuntime(ident, work, report)
        for name in ('root.ext4', 'data.ext4'):
            clone(args.image_dir / name, runtime.jail / name, writable=True)
        shutil.copyfile(KERNEL, runtime.jail / 'vmlinux')
        config = {'boot-source': {'kernel_image_path': '/vmlinux', 'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off psi=1 root=/dev/vda rw init=/sbin/init'},
                  'machine-config': {'vcpu_count': 2, 'mem_size_mib': 4096},
                  'drives': [{'drive_id': 'root', 'path_on_host': '/root.ext4', 'is_root_device': True, 'is_read_only': False},
                             {'drive_id': 'data', 'path_on_host': '/data.ext4', 'is_root_device': False, 'is_read_only': False}],
                  'vsock': {'guest_cid': 3, 'uds_path': '/vsock.sock'}}
        (runtime.jail / 'config.json').write_text(json.dumps(config))
        for path in runtime.jail.iterdir():
            os.chown(path, UID, UID)
        result['ready'] = runtime.launch()
        result['boot_ready_seconds'] = round(time.monotonic() - started, 6)
        result['systemd'] = runtime.command('/usr/bin/systemctl', 'is-active', 'guest-agent.service')
        deadline = time.monotonic() + 60
        while True:
            info = runtime.command('/usr/bin/docker', 'info', '--format', '{"ServerVersion":{{json .ServerVersion}},"Driver":{{json .Driver}},"DockerRootDir":{{json .DockerRootDir}},"CgroupVersion":{{json .CgroupVersion}}}', allow_failure=True, allow_timeout=True)
            result.setdefault('docker_readiness_attempts', []).append(info)
            if info['exit_code'] == 0 and not info['timed_out']:
                result['docker_info'] = json.loads(info['stdout'])
                break
            require(time.monotonic() < deadline, 'Docker daemon did not become ready')
            time.sleep(1)
        mounted = json.loads(runtime.command('/usr/bin/findmnt', '--json', '--mountpoint', '/data', '--output', 'TARGET,SOURCE,FSTYPE')['stdout'])
        filesystems = mounted.get('filesystems', [])
        require(len(filesystems) == 1 and filesystems[0].get('target') == '/data' and
                filesystems[0].get('source') == '/dev/vdb' and filesystems[0].get('fstype') == 'ext4',
                'Persistent data disk is not mounted at /data')
        result['data_mount'] = filesystems[0]
        result['state_paths'] = {}
        for service in ('docker', 'containerd'):
            resolved = runtime.command('/usr/bin/readlink', '-f', '/var/lib/' + service)['stdout'].strip()
            require(resolved == '/data/runtime/' + service, 'Runtime state is not on persistent data disk')
            result['state_paths'][service] = resolved
        require(result['docker_info'].get('DockerRootDir') == '/var/lib/docker' or
                result['docker_info'].get('DockerRootDir') == '/data/runtime/docker', 'Unexpected Docker data root')
        begin = time.monotonic()
        if not args.cached_import:
            result['import_progress'] = []
            result['import'] = runtime.job('acm0-import', '/usr/bin/docker load -i /data/import/redroid.tar', 600,
                                           progress=result['import_progress'])
        else:
            result['import_skipped_verified_cache'] = True
        result['import_seconds'] = round(time.monotonic() - begin, 6)
        imported = runtime.command('/usr/bin/docker', 'image', 'inspect', '--format', '{{.Id}}', IMAGE_ID)['stdout'].strip()
        require(imported == IMAGE_ID, 'Imported image identity mismatch')
        result['offline_import_verified'] = True
        if args.prepare_cache:
            result['daemon_shutdown'] = runtime.job('acm0-cache-stop',
                '/usr/bin/systemctl stop docker.service docker.socket containerd.service', 60)
            result['daemon_states'] = {}
            for service in ('docker.service', 'docker.socket', 'containerd.service'):
                state = runtime.command('/usr/bin/systemctl', 'is-active', service, allow_failure=True)
                require(state['stdout'].strip() == 'inactive', 'Daemon still active before offline cache')
                result['daemon_states'][service] = state
            runtime.command('/usr/bin/rm', '-f', '/data/import/redroid.tar')
            runtime.command('/usr/bin/sync')
            runtime.stop()
            result['prepared_cache'] = publish_cache(runtime, args.image_dir, images, report)
        if args.android:
            result['memory_pressure'] = runtime.command('/usr/bin/cat', '/proc/pressure/memory')
            require('some ' in result['memory_pressure']['stdout'] and 'full ' in result['memory_pressure']['stdout'],
                    'Memory PSI is not available')
            start_adb_server(runtime, result, 1200 if args.input_persistence else 600)
            # Guest-only filter: even a wildcard adbd listener cannot accept non-loopback traffic.
            for firewall in ('iptables', 'ip6tables'):
                runtime.command('/usr/sbin/' + firewall, '-I', 'INPUT', '1', '!', '-i', 'lo', '-p', 'tcp', '--dport', '5555', '-j', 'DROP')
            result['android_launch'] = runtime.job('acm0-android-start',
                '/usr/bin/docker run -d --name acm0-redroid --pull never --privileged --network host '
                '--log-driver local --log-opt max-size=8m --log-opt max-file=2 '
                '-v /data/android:/data ' + IMAGE_ID + ' androidboot.use_memfd=true '
                'androidboot.redroid_gpu_mode=guest androidboot.redroid_width=720 androidboot.redroid_height=1280', 60)
            deadline = time.monotonic() + 180
            result['android_readiness_attempts'] = []
            while True:
                ready = runtime.command('/usr/bin/docker', 'exec', 'acm0-redroid', '/system/bin/getprop', 'sys.boot_completed', allow_failure=True, allow_timeout=True)
                result['android_readiness_attempts'].append(ready)
                if ready['exit_code'] == 0 and ready['stdout'].strip() == '1':
                    break
                require(time.monotonic() < deadline, 'Android boot completion exceeded 180 seconds')
                time.sleep(2)
            health_deadline = time.monotonic() + 60
            result['postboot_health_attempts'] = []
            probes = [
                ('lmkd_status', ['/system/bin/getprop', 'init.svc.lmkd'], lambda text: text.strip() == 'running'),
                ('lmkd_pid', ['/system/bin/pidof', 'lmkd'], lambda text: bool(re.fullmatch(r'[0-9]+(?: [0-9]+)*', text.strip()))),
                ('android_properties', ['/system/bin/getprop', 'ro.build.version.release'], lambda text: text.strip() == '14'),
                ('binder', ['/system/bin/sh', '-c', 'test -c /dev/binder && test -c /dev/hwbinder && test -c /dev/vndbinder && echo binder-devices-ok'], lambda text: text.strip() == 'binder-devices-ok'),
                ('display', ['/system/bin/wm', 'size'], lambda text: '720x1280' in text),
            ]
            for phase, command, accepted in probes:
                while True:
                    require(time.monotonic() < health_deadline, 'Postboot health deadline exceeded at ' + phase)
                    argv = ['/usr/bin/docker', 'exec', 'acm0-redroid'] + command
                    attempt = {'phase': phase, 'argv': argv}
                    result['postboot_health_attempts'].append(attempt)
                    response = runtime.command(*argv, allow_failure=True, allow_timeout=True)
                    attempt['response'] = response
                    if not response['timed_out'] and response['exit_code'] == 0 and accepted(response['stdout']):
                        result[phase] = response
                        break
                    time.sleep(.5)
            result['adb_firewall'] = {}
            for firewall in ('iptables', 'ip6tables'):
                result['adb_firewall'][firewall] = runtime.command('/usr/sbin/' + firewall, '-C', 'INPUT', '!', '-i', 'lo', '-p', 'tcp', '--dport', '5555', '-j', 'DROP')
            result['android_boot_verified'] = True
            result['display_geometry_verified'] = True
            result.update(adb_screen_probe(runtime, report))
            result['display_rendering_verified'] = True
            result['adb_handshake_verified'] = True
            if args.input_persistence:
                input_persistence_probe(runtime, report, ident, result)
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        if runtime is not None and runtime.proc is not None and runtime.proc.poll() is None:
            try:
                result['guest_diagnostics'] = runtime.command('/bin/sh', '-c', 'systemctl --no-pager --failed; journalctl -b -n 35 --no-pager | tail -c 6000', allow_failure=True)
                if args.android:
                    result['container_diagnostics'] = runtime.command('/bin/sh', '-c',
                        "/usr/bin/docker inspect --format='{{json .State}}' acm0-redroid; /usr/bin/docker logs --tail 40 acm0-redroid 2>&1 | tail -c 6000", allow_failure=True)
            except BaseException as diagnostic_error:
                result['diagnostic_error'] = repr(diagnostic_error)
        raise
    finally:
        errors = []
        if runtime is not None:
            try:
                runtime.cleanup()
            except BaseException as exc:
                errors.append(repr(exc))
        if not errors:
            try:
                shutil.rmtree(work)
            except BaseException as exc:
                errors.append(repr(exc))
        result['cleanup_verified'] = not errors and not work.exists()
        result['total_seconds'] = round(time.monotonic() - started, 6)
        if errors:
            result['passed'] = False
            result['cleanup_errors'] = errors
        with open(report / 'result.json', 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps(result, indent=2), flush=True)
        if errors:
            raise RuntimeError('Android cleanup incomplete; retain backing files')


if __name__ == '__main__':
    main()
