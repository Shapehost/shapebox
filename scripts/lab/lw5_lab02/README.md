# lab02 LW5 checkpoint fault-gate tools

Used only by [checkpoint fault gates](../../../docs/runbooks/checkpoint-fault-gates.md)
(LW5: K1, K2, K4, K5 and the I/O writer of K5 and K6; the CKP-03 fsync-error
target). That runbook is **NOT DRILLED**. No tool here has run on lab02 or any
installed host. K1 and K5 need the owner's **CF-H1** before they run.

The host payloads (`.sh`) are sent once through the UUID-pinned QGA runner, as
in the [M3 fresh cycle conventions](../../../docs/runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
(`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`).
The Mac tools (`.py`) run with `/usr/bin/python3 -I` and take their values
from the environment. Every tool is used only while its bytes equal its row in
[Pins of the LW5 tools](#pins-of-the-lw5-tools) (`scripts/lab/test_lw5_lab02_pins.py`).
Each tool:

1. validates every value with a fixed pattern (an unknown `LW5_` name is
   refused) and refuses (`refused: …` or `"verdict":"refused"`, exit 2) before
   anything runs, unless `LAB_CONFIRM=--lab-confirm=…` names exactly its gate,
   target and run;
2. for the host payloads, checks root, the hostname `agents-cloud-m0-02`, the
   SMBIOS UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83` and `BOOT_ID`; the Mac
   tools need the guest boot ID (`LW5_GUEST_BOOT_ID`, G1) and pin the binary
   they drive by SHA-256;
3. records the step `O_EXCL` before it changes anything (so it never runs
   twice), touches only its own target, and prints one JSON document with the
   verdict.

| File | Kind | Gate | Own target |
| --- | --- | --- | --- |
| `lw5_io_writer.py` | Mac; drives `vmctl user exec` | G1: K5, K6 writer | the reviewed writer unit `agents-cloud-checkpoint-io` in the named machine |
| `lw5-helper-kill.sh` | host; **mutating** (CF-H1) | K1, K5 | the helper unit's MainPID, through one gdb breakpoint |
| `lw5-stale-grant.sh` | host; **mutating** | K2 | one captured Resume request for the fenced operation |
| `lw5_helper_busy.py` | Mac; drives `warm-file-client` | K4 | its own transfer (`lw5-busy-<RUN>`) |
| `lw5-dm-fsync.sh` | host; **mutating** | CKP-03 fsync errors | its own loop file, mapping `lw5fsync-<RUN>` (UUID `LW5-FSYNC-<RUN>`) and mount |

## `lw5_io_writer.py` (G1)

Sends the texts of `scripts/lab/checkpoint_io_reliability_fixture.py` through
`vmctl user exec` and holds no copy of them: `start` takes the fixture's own
start command (it drives the fixture's first-cycle code with a recording
executor), `probe` sends `PROBE_SCRIPT` and checks it with `observation`
(`expected_digest` of both logs), `continuity` applies `continuity` to two
recorded probes, `stop` sends `systemctl stop agents-cloud-checkpoint-io`.
`start` refuses unless the guest boot is `LW5_GUEST_BOOT_ID`, root and data are
distinct filesystems and no writer was started. A probe whose boot ID changed
(a cold boot) or whose digest does not match is recorded and exits 4: that is
the K5 finding, never retried. Records: `<LW5_EVIDENCE>/io-writer/<MACHINE>/`.

## `lw5-helper-kill.sh` (K1, K5)

The default helper unit only: it refuses on any drop-in (`DropInPaths`) or a
`KillMode` other than `control-group`, a helper executable other than
`HELPER_SHA256`, a tracer, leaves other than `VMS`, or a process under
`smoke`. gdb resolves the boundary's symbol on the executable **before** it
attaches, so a missing symbol never touches the helper. At the boundary gdb
stops the helper and detaches; the payload checks the stop and, for K1, that
exactly one operation has prepared and containment records written after the
arming and no launched record (names and times only), and only then sends one
SIGKILL to that PID. Otherwise it sends SIGCONT (exit 3). Not reached within
`ARM_S`: gdb is interrupted, deletes the breakpoint and detaches (exit 3).
It never restarts or edits a unit; what systemd's default `Restart=on-failure`
then does to the VMM is what K1 observes (60 s of unit, leaf and VMM
samples). `MODE=continue` after an interrupted run interrupts the run's gdb
and resumes a still-stopped helper.

| `BOUNDARY` | Function (entry) |
| --- | --- |
| `contained-launch` (K1) | `hostruntime.(*persistentSession).recordLaunchedOwnership` |
| `capture` | `hostruntime.(*persistentSession).CaptureCheckpoint` |
| `vmm-exit` | `hostruntime.(*persistentSession).CheckpointExit` |
| `claim` | `checkpoint.(*Store).ClaimResume` |
| `snapshot-load` | `hostruntime.loadCheckpointPausedNetwork` |
| `guest-ready` | `hostruntime.checkpointClockReady` (arm after the suspend completed: its clock probe calls it too) |

## `lw5-stale-grant.sh` (K2)

Presents `/run/agents-cloud-lab/lw5/<RUN>/k2-request.json` (root, 0600, its
SHA-256 given) once to `POST /v1/linux-runtime/checkpoint/resume`, as the
helper's allowed client UID (the helper accepts no other peer). It refuses
unless the request is a version-5 resume of `OPERATION` with a
`linux_checkpoint_resume` grant that still has at least 3 s and was issued
before the fence, the fence (`<OPERATION>.abort-intent.json`) exists, no
resume intent or leaf exists, and the helper is running. It never prints the
command or grant. Exit 0 only for a 409 with nothing changed in the
operation's journal entries, the checkpoint's ownership record and artifact
listing, and the leaf.

**Not built (owner decision, see below):** how the still-valid pre-fence grant
is captured. A Resume grant lives 30 s (`internal/machines/checkpoint_delivery.go`
`SignCheckpoint(..., now.Add(30*time.Second))`) and the node keeps it only in
memory, so capture, fence and presentation must fit in one 30 s window.

## `lw5_helper_busy.py` (K4)

The helper runs one file stream per machine (`beginFileStream`,
`FileStreamOpen`, and warm cleanup return `ErrBusy` while one is live). The
injector runs the reviewed `scripts/lab/warm-file-client -mode hold` for its own
transfer (request `sha256("lw5-k4-busy:<RUN>:<MACHINE>")[:32]`, basename
`lw5-busy-<RUN>`), prints `busy_held` once the stream holds a partial frame,
holds `LW5_HOLD_S` (10–150 s; the client's own bound is 180 s), then sends
`cancel` so the client closes and releases exactly that transfer
(`busy_released`). An early close or a signal releases its own transfer and
exits 4.

## `lw5-dm-fsync.sh` (CKP-03)

`create` makes a backing file, a loop device, the mapping (healthy
`linear`), ext4 and a mount, all named from `RUN`; `arm` and `disarm` switch
the whole table between `linear` and `flakey <dev> 0 0 1 1 error_writes`
(always down: every write and flush fails with EIO, reads pass) with
`dmsetup suspend --nolockfs`, `load`, `resume`; `probe` writes and fsyncs a
4 KiB file on the mount and prints `ok` or the errno; `remove` undoes it (also
after a partial create). Every mode but `create` first proves that the
mapping's name, UUID and table, the loop device's backing file and the mount
are the recorded ones. `create` refuses unless the kernel lists `flakey`
(loading `dm-flakey` is the operator's decision) and 10 GiB stay free.

## Tests

```bash
python3 -B -m unittest discover -s scripts/lab -p 'test_lw5_lab02_*.py'
```

`test_lw5_lab02_payloads.py` runs every tool on a fake tree (relocated root,
fake systemctl, gdb, losetup, dmsetup, mkfs, mount, findmnt, a fake vmctl and
warm-file-client, a fake helper socket, and a real child process as the
helper). `test_lw5_dm_fsync_kernel.py` is the privileged real-kernel test
(`LW5_KERNEL_TEST=1`, root, one `--privileged` container): the dm target's
fsync EIO while armed and nothing left after `remove`, and the real gdb
breakpoint's hit, kill and clean disarm on a Go process with the boundary's
exact symbol.

## Owner questions (not decided here)

1. **K1/K5: gdb on lab02.** The payload needs `gdb` on the installed host
   (`apt install gdb`) and refuses without it. Installing it is a host change.
2. **K2: capturing the stale grant.** The presenter is built; the capture is
   not. Options: (a) a lab call to the CP's `resume-authorize` with the node's
   own credentials just before the abort (uses the node's private key on the
   host); (b) a gdb capture of the request inside the node agent; (c) a
   lab-only build of the node that writes the delivered request to a root-only
   file. Each also needs the refusal probe, the abort and the presentation
   inside one 30 s grant lifetime.
3. **CKP-03: what the dm target sits under.** The target and its probe are
   built and tested on a real kernel; which product path (a helper checkpoint
   store, a guest disk) is placed on it on lab02, and whether loading
   `dm-flakey` there is allowed, is not decided.
4. **K5 boundary edge.** Each boundary is the function's entry (the helper
   dies as that step begins). If "after the step" is also wanted, a second
   symbol per boundary is needed.
5. **Pins location.** The pin rows are in this README, because the runbook
   change was limited to its MISSING markers; #774 put its pins in the runbook.

## Pins of the LW5 tools

Checked by `scripts/lab/test_lw5_lab02_pins.py`: each row equals the SHA-256 of
the file in this checkout. A changed file needs review and a new row before it
is sent or run.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw5_lab02/lw5_io_writer.py` (Mac; G1 exec adapter) | `d9f888539308302dea6ab3ee4aa26f1a5900c4f75fd951109cdb6c7a6228109e` |
| `scripts/lab/lw5_lab02/lw5-helper-kill.sh` (mutating; lab fault injection; CF-H1) | `3b86f6c99b3ec85ca3132200474c75ff91f64512ccb9174d43a3666bbbe6e875` |
| `scripts/lab/lw5_lab02/lw5-stale-grant.sh` (mutating; lab fault injection) | `301fa67114bb2c1cf59f50d0002c4552909847a850af5b777a25e98b8b6df18c` |
| `scripts/lab/lw5_lab02/lw5_helper_busy.py` (Mac; lab fault injection) | `b84b06302fef413ab56d039923ad700494560339b88344c3b1a7ec3a9b42afdd` |
| `scripts/lab/lw5_lab02/lw5-dm-fsync.sh` (mutating; lab fault injection) | `9a0be92b684d166b50fccd5162854972f4dce4e7f238aa91592a946e3382d44c` |
| `scripts/lab/test_lw5_lab02_payloads.py` (tests) | `8c23eecf1a8b8fa9877b0b88d660b62593a1c8561d8a868a87e14ca11c455e50` |
| `scripts/lab/test_lw5_dm_fsync_kernel.py` (privileged real-kernel test) | `8712369195bad33a0cfc73c05f3b0a715936fce5cc82ce709e965c1c1d9ccb14` |
