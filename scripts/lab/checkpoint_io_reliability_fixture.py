"""Sustained, bounded two-disk writer for managed warm checkpoint cycles.

The writer sequence exists in a live shell, never reconstructed from a file.
Acknowledgments follow successful filesystem sync of both disk records. This
fixture qualifies disk activity only; no tenant-network claim is made.
"""
import hashlib
import re
import secrets
import time

from managed_checkpoint_fixture import check

MAX_RECORDS = 262144
PAYLOAD_WIDTH = 4096
RECORD_BYTES = 8 + 1 + 8 + 1 + PAYLOAD_WIDTH + 1

# Variables are RAM-owned. No retries after an append/sync failure and no
# restart policy: any partial failure must leave the last acknowledgment held.
WRITER_SCRIPT = r'''set -eu
umask 077
root_log=${AC_IO_ROOT_LOG:-/var/lib/agents-cloud-io-root.log}
data_log=${AC_IO_DATA_LOG:-/data/agents-cloud-io-data.log}
control=${AC_IO_CONTROL:-/run/agents-cloud-io}
max_records=${AC_IO_MAX_RECORDS:-262144}
test ! -e "$root_log"; test ! -e "$data_log"
printf '%s\n' "$$" > "$control.pid"
n=0
while test "$n" -lt "$max_records"; do
 n=$((n+1))
 printf '%08d:%08d:%04096d\n' "$n" "$((262144-n))" "$n" >> "$root_log"
 sync -f "$root_log"
 printf '%08d:%08d:%04096d\n' "$n" "$((262144-n))" "$n" >> "$data_log"
 sync -f "$data_log"
 printf '%s\n' "$n" > "$control.next"
 mv "$control.next" "$control.ack"
 sleep 0.1
done
exit 1
'''

PROBE_SCRIPT = r'''set -eu
p=$(cat /run/agents-cloud-io.pid)
printf '%s\n' "$p"
awk '{print $22}' /proc/"$p"/stat
cat /proc/sys/kernel/random/boot_id
n=$(cat /run/agents-cloud-io.ack)
case "$n" in ''|*[!0-9]*) exit 1;; esac
test "$n" -gt 0; test "$n" -lt 262144
printf '%s\n' "$n"
for f in /var/lib/agents-cloud-io-root.log /data/agents-cloud-io-data.log; do
 # The host compares this digest with the complete deterministic sequence,
 # including lengths, delimiters, ordering and payload bytes. A short prefix
 # or read failure cannot match that expected digest.
 head -n "$n" "$f" | sha256sum | cut -d ' ' -f 1
done
date +%s
'''

# The launch heredoc adds one newline after the unchanged writer text.
WRITER_SCRIPT_SHA256 = hashlib.sha256((WRITER_SCRIPT + '\n').encode()).hexdigest()

# Keep the checks in the existing guest exec. Read only the writer's numeric
# limit into the observation and recheck process identity after hashing.
NETWORK_PROBE_SCRIPT = PROBE_SCRIPT + r'''case "$p" in ''|*[!0-9]*) exit 1;; esac
test "$p" -gt 1
awk 'BEGIN { RS="\0" }
     /^AC_IO_MAX_RECORDS=/ { sub(/^AC_IO_MAX_RECORDS=/, ""); limit=$0; count++ }
     END { if (count != 1 || limit !~ /^[1-9][0-9]*$/) exit 1; print limit }' /proc/"$p"/environ
sha256sum < /run/agents-cloud-io.sh | cut -d ' ' -f 1
awk '{print $22}' /proc/"$p"/stat
'''


def record(sequence):
    check(type(sequence) is int and 1 <= sequence <= MAX_RECORDS, 'Invalid I/O record sequence')
    return ('%08d:%08d:%04096d\n' % (sequence, MAX_RECORDS-sequence, sequence)).encode()


def expected_digest(ack):
    check(type(ack) is int and 0 < ack < MAX_RECORDS, 'I/O record budget exhausted or invalid')
    digest = hashlib.sha256()
    for sequence in range(1, ack + 1):
        digest.update(record(sequence))
    return digest.hexdigest()


def observation(output, *, network_limit=None):
    lines = output.strip().splitlines()
    if network_limit is not None:
        check(len(lines) == 10 and lines[7] == str(network_limit) and lines[8] == WRITER_SCRIPT_SHA256
              and lines[9] == lines[1], 'Network I/O writer limit, script or process changed')
        lines = lines[:7]
    check(len(lines) == 7, 'Invalid two-disk I/O observation')
    check(all(re.fullmatch('[0-9]+', lines[i]) for i in (0, 1, 3, 6)), 'Invalid I/O numeric identity')
    check(re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', lines[2]), 'Invalid I/O guest boot identity')
    pid, ticks, ack, unix_time = (int(lines[i]) for i in (0, 1, 3, 6))
    check(pid > 1 and ticks > 0 and unix_time > 0, 'I/O writer is not running')
    if network_limit is not None:
        check(ack < network_limit, 'Network I/O record budget exhausted')
    expected = expected_digest(ack)
    check(lines[4] == expected and lines[5] == expected, 'Acknowledged disk prefix differs from exact sequence')
    result = dict(pid=pid, start_ticks=ticks, boot_id=lines[2], ack=ack,
                  root_sha256=lines[4], data_sha256=lines[5],
                  acknowledged_bytes_per_disk=ack * RECORD_BYTES, unix_time=unix_time)
    if network_limit is not None:
        result.update(max_records=network_limit, writer_script_sha256=WRITER_SCRIPT_SHA256)
    return result


def continuity(before, after):
    check(all(before[k] == after[k] for k in ('pid', 'start_ticks', 'boot_id')), 'I/O writer process identity changed')
    check(after['ack'] > before['ack'], 'I/O writer did not advance after resume')
    check(after['unix_time'] >= before['unix_time'], 'I/O guest clock regressed')


class CheckpointIOCycles:
    collect_historical = True
    def __init__(self, *, cycles, execute, progress):
        check(type(cycles) is int and 1 <= cycles <= 100, 'I/O cycle count must be between 1 and 100')
        self.cycles, self.execute, self.progress = cycles, execute, progress
        self.before = None
        self._network_limit = None
        self._network_devices = None
        self._writer_started = False
        self.progress.update(completed=False, cycles=[], requested_cycles=cycles,
                             disk_activity=True, network_activity=False,
                             max_records=MAX_RECORDS,
                             max_bytes_per_disk=MAX_RECORDS * RECORD_BYTES)

    def configure_network_limit(self, max_records, *, filesystem_devices=None):
        check(type(max_records) is int and 2 <= max_records <= MAX_RECORDS, 'Invalid network I/O record limit')
        check(not self._writer_started and self._network_limit is None, 'I/O writer limit already fixed')
        if filesystem_devices is not None:
            check(type(filesystem_devices) is dict and set(filesystem_devices) == {'root', 'data'}
                  and all(type(value) is int and 0 < value < 2**64 for value in filesystem_devices.values())
                  and filesystem_devices['root'] != filesystem_devices['data'], 'Invalid network I/O devices')
            self._network_devices = filesystem_devices.copy()
        self._network_limit = max_records
        self.progress.update(max_records=max_records, max_bytes_per_disk=max_records * RECORD_BYTES)

    def observe(self):
        start = time.time()
        probe = PROBE_SCRIPT if self._network_limit is None else NETWORK_PROBE_SCRIPT
        result = observation(self.execute(['/bin/sh', '-c', probe]), network_limit=self._network_limit)
        end = time.time()
        check(start - 3 <= result['unix_time'] <= end + 3, 'I/O guest clock outside exec bracket')
        result.update(host_before=start, host_after=end)
        return result

    def suspend(self, cycle, cli, current):
        check(cycle == len(self.progress['cycles']), 'I/O cycle index skipped or repeated')
        if cycle == 0:
            devices = self.execute(['/usr/bin/stat', '-c', '%d', '/var/lib', '/data']).strip().splitlines()
            check(len(devices) == 2 and all(v.isdigit() for v in devices) and devices[0] != devices[1], 'I/O workload requires distinct root and data filesystems')
            self.progress['filesystem_devices'] = dict(root=int(devices[0]), data=int(devices[1]))
            if self._network_devices is not None:
                check(self.progress['filesystem_devices'] == self._network_devices, 'Network I/O devices changed')
            limit_arg = '' if self._network_limit is None else ' --setenv=AC_IO_MAX_RECORDS=' + str(self._network_limit)
            script = "set -eu; test ! -e /run/agents-cloud-io.pid; test ! -e /run/agents-cloud-io.sh; umask 077; cat >/run/agents-cloud-io.sh <<'IO_WRITER'\n" + WRITER_SCRIPT + "\nIO_WRITER\nsystemd-run --quiet" + limit_arg + " --collect --unit=agents-cloud-checkpoint-io --property=RuntimeMaxSec=43200 --property=MemoryMax=16777216 --property=TasksMax=16 --property=NoNewPrivileges=yes /bin/sh /run/agents-cloud-io.sh; sleep 2"
            self._writer_started = True
            self.execute(['/bin/sh', '-c', script])
        self.before = self.observe()
        # Independently establish active writes immediately before admission;
        # retained data alone is not evidence of sustained disk activity.
        self.execute(['/bin/sleep', '1'])
        active = self.observe()
        continuity(self.before, active)
        self.before = active
        self.progress.update(stage='suspend_' + str(cycle + 1), before=self.before)
        key = 'io-suspend-' + secrets.token_hex(8)
        admitted = cli('suspend', key)['checkpoint']
        check(cli('suspend', key)['checkpoint']['id'] == admitted['id'], 'I/O suspend replay changed checkpoint')
        return admitted

    def resume(self, cycle, cli, suspended):
        self.progress['stage'] = 'resume_' + str(cycle + 1)
        key = 'io-resume-' + secrets.token_hex(8)
        admitted = cli('resume', key)['checkpoint']
        check(cli('resume', key)['checkpoint']['resume_command'] == admitted['resume_command'], 'I/O resume replay changed command')
        return admitted

    def after_resume(self, cycle, current):
        after = self.observe()
        continuity(self.before, after)
        self.progress['cycles'].append(dict(cycle=cycle + 1, before=self.before, after=after,
                                            machine_generation=current['generation']))
        self.progress.update(stage='cycle_verified', verified_cycles=len(self.progress['cycles']))
        if cycle + 1 == self.cycles:
            self.progress.update(completed=True, same_writer_all_cycles=True,
                                 acknowledged_prefixes_verified=True)
