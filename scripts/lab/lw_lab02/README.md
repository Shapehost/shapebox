# lab02 LW4, LW6 and LW7 payloads

Used only by [LW4 create-family kills](../../../docs/runbooks/lw4-create-family-kills.md)
(§L LNX-04, §O OPS-10), [LW6 hostile guest network](../../../docs/runbooks/lw6-hostile-guest-network.md)
(gap G2, host reads) and [LW7 OOM drill](../../../docs/runbooks/lw7-oom-drill.md)
(gap G1). All three runbooks are **NOT DRILLED**. No payload here has run on any host.
The LW6 guest-side probe (gap G1) is the Go program `cmd/lab-guest-probe`, not a payload here.

Each host payload is sent once through the UUID-pinned QGA runner, as in the
[M3 fresh cycle conventions](../../../docs/runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
(`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`),
and only while its bytes equal the pin rows in the runbook's "Pins of the LW…
payloads" section (`scripts/lab/test_lw_lab02_pins.py`). Each payload:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83` (the mutating payload also checks `BOOT_ID`);
3. prints one JSON document, bounded, with `observation` (`complete` or
   `refused`, exit 3) for the reads and `verdict` for the writes.

| File | Kind | Runbook step |
| --- | --- | --- |
| `lw6-net-observe.sh` | read-only | LW6 "Host reads": before and after every case |
| `lw7-observe.sh` | read-only | LW7 read set, A.4 fence inputs, A.5 swap pre-check, anon targets, #701/#713 journal lines |
| `lw7-memory-max.sh` | **mutating**, labelled lab fault injection | LW7 B.2, C.2/C.4, D.1/D.3, F.1 |
| `lw7-cp-vmm-exit.sh` | read-only (SQL `READ ONLY`) | LW7 B.4, C.3, E.2, F.5: `machine_vmm_exits` (#713), machine state and reservations |
| `lw7_guest_fill.py` | Mac-side generator; prints exec-job JSON for the guest | LW7 B.1, C.1 (tmpfs fill) and its release |
| `lw4-mem-balloon.sh` | **mutating**, labelled lab fault injection: locked anonymous memory held so `MemAvailable` sits at `LEAVE_MIB` for `HOLD_S`, then freed; `LAB_CONFIRM=--lab-confirm=balloon:<LEAVE_MIB>:<RUN>` | LW4 L.2, L.3 |
| `lw4-ops10-observe.sh` | read-only: node metrics against `/proc`, the helper cgroup and `statvfs` | LW4 §O |

## `lw7-memory-max.sh`

One run writes **one** fixed `memory.max` once, and restores the recorded value
itself before it exits:

| `CASE` | File (`$H` = `/sys/fs/cgroup/system.slice/agents-cloud-helper.service`) | Lowered value | Window, then restore |
| --- | --- | --- | --- |
| `leaf` | `$H/persistent/<VM>/memory.max` | `anon(leaf) − 64 MiB`, page-rounded | up to 30 s for the leaf's `oom_kill` to rise |
| `persistent` | `$H/persistent/memory.max` | `anon(persistent) − 64 MiB` | up to 30 s for `oom_kill` |
| `helper` | `$H/memory.max` | `VALUE` (≥ `memory.current` + 64 MiB) | `HOLD_S` (30–300 s) while VC is started |
| `supervisor` | `$H/supervisor/memory.max` | `memory.current − 4 MiB` | up to 30 s for systemd's SIGKILL proof, then restore **inside the 10 s `RestartSec`**, then up to 60 s for the restart and a re-read |

It refuses (nothing written) unless `LAB_CONFIRM` is exactly
`--lab-confirm=<CASE>:<VM>:<RUN>`, `VMS` is exactly the set of leaves under
`$H/persistent` (each holding a process), no process runs under `$H/smoke`
(P-3), the helper unit is active/running,
the value goes down, no active swap can take the memory (`leaf`, `persistent`:
A.5), and no lowering of that `CASE` is recorded for that `RUN`. The value
before is recorded with `O_EXCL` in
`/run/agents-cloud-lab/lw7/<RUN>/<CASE>.lower.json` **before** the write.
A `SIGHUP`, `SIGINT` or `SIGTERM` after the write (a runner timeout, an
operator's interrupt) restores the recorded value and exits 4; a signal during
the restore is recorded and does not cut it short. Only `SIGKILL` (or a lost
host) needs `MODE=restore`.
`MODE=restore` is the restore path after an interrupted run: once per `CASE`
and `RUN`, ignoring those signals, it writes the recorded value back if the file still exists and
differs. Exit 0: restored and verified; 2: refused; 4: a write or the restore
check failed (a stop condition).

## Tests

```bash
/usr/bin/python3 -B -m unittest discover -s scripts/lab -p 'test_lw_lab02_*.py'
```

The LW4 payloads' tests are `test_lw_lab02_lw4.py`: the balloon's allocation
is replaced by a recorder that moves a fake `MemAvailable`, and the OPS-10
observe reads a fake loopback metrics endpoint.

They run each payload past the host check on a relocated temporary root with
fake `id`, `uname`, `ip`, `nft`, `systemctl`, `journalctl`, `runuser` and a
fake cgroup tree. A watcher thread plays the kernel (the `oom_kill` counter) and
systemd (kill proof, restart).
