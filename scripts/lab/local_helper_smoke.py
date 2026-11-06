#!/usr/bin/env python3
"""Exercise the local Unix boundary with real UIDs only in the isolated VM."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import subprocess
import time

BIN = Path('/opt/agents-cloud-lab/local-helper-bin/node-agent')
DATA = Path('/var/lib/agents-cloud')


def require(value, message):
    if not value:
        raise RuntimeError(message)


def drop(uid):
    def child():
        os.setgroups([65534])
        os.setgid(65534)
        os.setuid(uid)
    return child


def main():
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    ident = 'local-helper-' + secrets.token_hex(6)
    work = Path('/run') / ident
    executable_dir = Path('/opt') / ident
    report = DATA / 'reports' / ident
    work.mkdir(mode=0o750)
    os.chown(work, 0, 65534)
    executable_dir.mkdir(mode=0o750)
    os.chown(executable_dir, 0, 65534)
    report.mkdir(mode=0o700)
    result = {'id': ident, 'passed': False, 'scope': 'Unix peer authentication and fixed read-only observation; no runtime helper operations or Ready qualification',
              'binary_sha256': hashlib.sha256(BIN.read_bytes()).hexdigest(),
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    process, log, fake = None, None, None
    started = time.monotonic()
    try:
        binary = executable_dir / 'node-agent'
        shutil.copyfile(BIN, binary)
        binary.chmod(0o555)
        preflight = work / 'preflight.json'
        preflight.write_text(json.dumps({'data_dir': str(DATA), 'artifacts': [
            {'kind': 'node-agent', 'path': str(binary), 'sha256': result['binary_sha256']}],
            'min_memory_bytes': 1024**3, 'min_disk_bytes': 4 * 1024**3}))
        preflight.chmod(0o600)
        endpoint = work / 'helper.sock'
        config = work / 'helper.json'
        config.write_text(json.dumps({'socket_path': str(endpoint), 'allowed_uid': 65534,
                                      'socket_gid': 65534, 'preflight_config_file': str(preflight)}))
        config.chmod(0o600)
        endpoint.write_text('existing file must survive')
        attempt = subprocess.run([str(binary), 'helper', '--config', str(config)], capture_output=True, timeout=10)
        require(attempt.returncode != 0 and endpoint.read_text() == 'existing file must survive', 'Foreign endpoint was overwritten')
        endpoint.unlink()
        result['existing_path_preserved'] = True
        sentinel = work / 'untouched.txt'
        sentinel.write_text('not a helper resource')
        log = open(report / 'helper.log', 'wb')
        process = subprocess.Popen([str(binary), 'helper', '--config', str(config)], stdout=log,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(process.poll() is None, 'Helper exited during startup')
            if endpoint.exists():
                info = endpoint.stat()
                if stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660 and info.st_gid == 65534:
                    break
            time.sleep(.05)
        else:
            raise RuntimeError('Helper socket readiness timeout')
        def doctor(uid, path=endpoint):
            return subprocess.run([str(binary), 'doctor', '--helper-socket', str(path)],
                                  capture_output=True, timeout=40, preexec_fn=drop(uid))
        allowed = doctor(65534)
        require(allowed.returncode == 0, 'Configured UID could not probe')
        observation = json.loads(allowed.stdout)
        require(observation['version'] == 1 and observation['scope'] == 'observation_only' and
                observation['ready'] is False and observation['snapshot']['status'] == 'PreflightPassed', 'Unexpected qualification response')
        result['allowed_uid'] = 65534
        result['observation'] = observation
        require(doctor(65533).returncode != 0, 'Other UID with socket group access was accepted')
        require(doctor(0).returncode != 0, 'Unconfigured root client was accepted')
        result['other_uid_denied'] = 65533
        result['unconfigured_root_denied'] = True
        # The allowed UID cannot expand the fixed operation into path/command input.
        probe_code = r'''import socket,sys
s=socket.socket(socket.AF_UNIX);s.settimeout(5);s.connect(sys.argv[1]);s.sendall(b'GET /v1/probe?path=/etc/shadow HTTP/1.1\r\nHost: helper.invalid\r\nConnection: close\r\n\r\n');print(s.recv(1024).split(b'\r\n',1)[0].decode());s.close()'''
        compile(probe_code, '<fixed-request-probe>', 'exec')
        invalid = subprocess.run(['/usr/bin/python3', '-c', probe_code, str(endpoint)],
                                 capture_output=True, timeout=10, preexec_fn=drop(65534))
        require(invalid.returncode == 0 and b'400' in invalid.stdout, 'Caller path parameter accepted')
        result['caller_path_parameter_denied'] = True
        # An unprivileged fake server receives zero HTTP bytes: client checks SO_PEERCRED first.
        fake_dir = work / 'fake'
        fake_dir.mkdir(mode=0o700)
        os.chown(fake_dir, 65534, 65534)
        fake_socket = fake_dir / 'fake.sock'
        fake_code = '''import socket,sys,pathlib
p=pathlib.Path(sys.argv[1]);s=socket.socket(socket.AF_UNIX);s.bind(str(p/'fake.sock'));s.listen(1);s.settimeout(10)
c,_=s.accept();c.settimeout(5);data=c.recv(1024);(p/'bytes').write_text(str(len(data)));c.close();s.close()'''
        fake = subprocess.Popen(['/usr/bin/python3', '-c', fake_code, str(fake_dir)],
                                stdout=log, stderr=log, preexec_fn=drop(65534))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not fake_socket.exists():
            require(fake.poll() is None, 'Fake peer exited early')
            time.sleep(.05)
        require(fake_socket.exists(), 'Fake peer did not listen')
        require(doctor(65534, fake_socket).returncode != 0, 'Non-root helper accepted')
        require(fake.wait(timeout=10) == 0 and (fake_dir / 'bytes').read_text() == '0', 'Client sent HTTP before server authentication')
        result['fake_nonroot_helper_denied_before_http'] = True
        process.terminate()
        require(process.wait(timeout=10) == 0, 'Helper did not shut down cleanly')
        require(not endpoint.exists() and sentinel.read_text() == 'not a helper resource', 'Socket cleanup damaged unrelated path')
        result['socket_removed_sentinel_preserved'] = True
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        cleanup_errors = []
        for child in (process, fake):
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                    cleanup_errors.append('Owned process required forced cleanup')
        if log:
            log.close()
        shutil.rmtree(work)
        shutil.rmtree(executable_dir)
        result['cleanup_verified'] = not cleanup_errors and not work.exists() and not executable_dir.exists()
        if cleanup_errors:
            result.update(passed=False, cleanup_errors=cleanup_errors)
        result['total_seconds'] = round(time.monotonic() - started, 6)
        (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified']}), flush=True)
        require(not cleanup_errors, 'Cleanup incomplete')


if __name__ == '__main__':
    main()
