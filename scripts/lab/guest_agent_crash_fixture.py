"""Crash only the supervised agent inside a fresh owned candidate guest."""
import re
import time

PROBE = re.compile(r'/data/guest-crash-[0-9a-f]{32}\.pid\Z')
SNAPSHOT = r'''set -eu
unit=guest-agent.service
p=$(systemctl show "$unit" --property=MainPID --value)
test "$p" -gt 1
test "$(systemctl show "$unit" --property=FragmentPath --value)" = /etc/systemd/system/guest-agent.service
test -z "$(systemctl show "$unit" --property=DropInPaths --value)"
test "$(systemctl show "$unit" --property=Restart --value)" = on-failure
test "$(systemctl show "$unit" --property=RestartUSec --value)" = 1s
test "$(systemctl show "$unit" --property=KillMode --value)" = control-group
test "$(systemctl show "$unit" --property=ActiveState --value)" = active
test "$(readlink /proc/$p/exe)" = /usr/local/bin/guest-agent
test "$(sha256sum /usr/local/bin/guest-agent | cut -d ' ' -f1)" = "$2"
printf 'pid=%s\n' "$p"
printf 'stat='; cat "/proc/$p/stat"
printf 'restarts='; systemctl show "$unit" --property=NRestarts --value
printf 'boot='; cat /proc/sys/kernel/random/boot_id
printf 'unit_hash='; sha256sum /etc/systemd/system/guest-agent.service | cut -d ' ' -f1
printf 'shell_pid='; cat "$1"
sp=$(cat "$1")
case "$sp" in ''|*[!0-9]*) exit 1;; esac
test "$sp" -gt 1
if test -r "/proc/$sp/stat"; then printf 'shell_stat='; cat "/proc/$sp/stat"; else printf 'shell_stat=gone\n'; fi
'''
KILL = r'''set -eu
unit=guest-agent.service
p=$(systemctl show "$unit" --property=MainPID --value)
test "$p" = "$1"
test "$(readlink /proc/$p/exe)" = /usr/local/bin/guest-agent
test "$(sed 's/.*) //' /proc/$p/stat | cut -d ' ' -f20)" = "$2"
test "$(systemctl show "$unit" --property=FragmentPath --value)" = /etc/systemd/system/guest-agent.service
test -z "$(systemctl show "$unit" --property=DropInPaths --value)"
exec systemctl kill --kill-whom=main --signal=SIGKILL "$unit"
'''

def require(value, message):
    if not value:
        raise RuntimeError(message)

def identity(stat):
    # comm can contain spaces or ')'; the rightmost delimiter precedes state.
    pid = int(stat.split(' ', 1)[0])
    fields = stat.rsplit(') ', 1)[1].split()
    require(pid > 1 and len(fields) >= 20, 'Invalid guest process identity')
    return pid, int(fields[19])

def parse_snapshot(raw):
    rows = raw.splitlines()
    data = dict(row.split('=', 1) for row in rows)
    require(len(data) == len(rows) and set(data) == {'pid','stat','restarts','boot','unit_hash','shell_pid','shell_stat'}, 'Unexpected guest snapshot')
    data['pid'] = int(data['pid'])
    data['shell_pid'] = int(data['shell_pid'])
    data['restarts'] = int(data['restarts'])
    data['identity'] = identity(data['stat'])
    require(data['identity'][0] == data['pid'] and data['restarts'] >= 0 and data['shell_pid'] > 1, 'Invalid guest snapshot identity')
    require(re.fullmatch(r'[0-9a-f-]{36}', data['boot']) and re.fullmatch(r'[0-9a-f]{64}', data['unit_hash']), 'Invalid guest snapshot hashes')
    data['shell_identity'] = None if data['shell_stat'] == 'gone' else identity(data['shell_stat'])
    require(data['shell_identity'] is None or data['shell_identity'][0] == data['shell_pid'], 'Shell probe identity differs')
    return data

def restart(execute, probe_path, agent_sha):
    require(PROBE.fullmatch(probe_path) and re.fullmatch(r'[0-9a-f]{64}', agent_sha), 'Invalid owned guest probe')
    before = parse_snapshot(execute(['/bin/sh','-c',SNAPSHOT,'sh',probe_path,agent_sha]))
    require(before['shell_identity'] is not None, 'Original shell already absent')
    # This one command intentionally loses its owner/transport. Never retry it.
    lost = execute(['/bin/sh','-c',KILL,'sh',str(before['pid']),str(before['identity'][1])], allow_owner_loss=True)
    require(lost.get('status') in ('completed','unknown'), 'Unexpected kill command outcome')
    # Give the configured one-second restart delay room before fresh transport.
    # This pause is not readiness evidence; all identities are verified below.
    time.sleep(2)
    # Wait inside one new read-only guest exec for service startup to settle.
    wait = 'set -eu; for n in $(seq 1 20); do p=$(systemctl show guest-agent.service --property=MainPID --value); if test "$p" -gt 1 && test "$p" != "$1" && test "$(readlink /proc/$p/exe)" = /usr/local/bin/guest-agent; then exit 0; fi; sleep 1; done; exit 1'
    execute(['/bin/sh','-c',wait,'sh',str(before['pid'])])
    after = parse_snapshot(execute(['/bin/sh','-c',SNAPSHOT,'sh',probe_path,agent_sha]))
    require(after['pid'] != before['pid'] and after['identity'] != before['identity'], 'Guest agent identity did not change')
    require(after['restarts'] == before['restarts'] + 1, 'Unexpected guest restart count')
    require(after['boot'] == before['boot'] and after['unit_hash'] == before['unit_hash'], 'Guest boot or unit changed')
    require(after['shell_pid'] == before['shell_pid'] and after['shell_identity'] != before['shell_identity'], 'Old shell survived owner loss')
    return dict(old_pid=before['pid'],new_pid=after['pid'],restarts_before=before['restarts'],restarts_after=after['restarts'],old_process_killed=True,automatic_restart=True,old_shell_gone=True)
