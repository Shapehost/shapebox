# M5 lab02 node-journal observation, 23 November: H1 confirmed (guest DNS probe failed)

**Result: pass, and the output confirms H1, network sub-cause.** The
read-only `node-journal.sh` was sent **once** at 15:44:01Z. It returned QGA
`exitcode` 0 and `complete=yes`, and lab02 was still on the crash boot
`d7a1d856-0f6c-4926-9782-064907e41b68`. This was route R1 of the M-B
attempt-2 route
([runbook](../runbooks/m5-lab02-installed-transition.md), section "Node agent
journal observation after the M-B.1 stop"). It also settles the unknown cause
left by the [M-B attempt 1 report](m5-lab02-mb-2026-11-23.md).

**What happened.** Challenge `0aff1a8e…` was issued at 10:12:44Z. Its
renewal smoke (10:12:45.93Z to 10:12:56.05Z) failed at its first guest
network probe (`failed_stage=dns-allow`). The
helper returned a clean receipt with `success=no error_code=smoke_failed`,
and the node agent retained it. `run` then exited 1 with "qualification
smoke failed; retained receipt requires recovery". Each restart found the
same receipt and exited the same way, until systemd's start limit stopped
the unit at 10:14:03Z.

Nothing else was sent to lab02: no unit action, no `reset-failed`, no
revoke. lab01, the other VMs and the lab-host containers were not touched.

## Window

| Step | Result |
| --- | --- |
| Payload | Clean checkout `git archive 8973baa7` (#597's merge; it includes #594's merge `12415ec8`). `node-journal.sh` = `5314712cc265d676532bdcdcfe34dde1e6466e0812f43e456d82d92e43e16bc5`, its row. The test file = `be094c58…`, its row |
| Compose | `SINCE=2026-11-23T09:55:00Z UNTIL=2026-11-23T10:25:00Z CHALLENGE=0aff1a8ecdc974dc8bfbc91b2cd375bd`; composed payload `bce32ed0acd46032de4e63f3d316ba9f0f7e9125425d8c303e8659f1d2562927` (equal to the copy the runner stored) |
| Boot pre-check (nothing sent to lab02) | M-B attempt 1's last observation (`runtime-mb1`, 13:16:06Z) printed `boot_id=d7a1d856…`. On the parent at 14:57:30Z, `agents-cloud-m0-02` (UUID `cb9d447f…`) was `running (booted)`, its QEMU process (pid 1197479) had run since 2026-11-16, and the libvirt domain log was unchanged since 2026-11-16. The payload's own `boot_id=` line confirmed the boot |
| Gate | closed `closed m5-nj 2026-11-23T14:57:30Z`; reopened 15:44:07Z |
| A.G drain | **skipped, coordinator decision** (deviation below). Four labci containers were running at the send and were left alone |
| A.1 | 15:43:52Z: on AC power, lid open (`AppleClamshellState=No`), capabilities CPU Graphics Audio Network. The last sleep line is the 12:44:36Z thermal emergency sleep; the Mac booted at 12:45:09Z, about 3 h before. No thermal warning was recorded. `caffeinate -dims` ran for the send |
| Send | `node-journal` sent and returned 15:44:01Z (the same second); runner exit 0; QGA `exited=true exitcode=0`, UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83`; `stderr.txt` empty |
| Output | 254 lines, `complete=yes`, no `refused:` line, `boot_id=d7a1d856-0f6c-4926-9782-064907e41b68` |

**Colima.** The Colima VM was not idle. Another session's containers
(`spd-col-branch` and others) were running, and a Unity JDK was using about
300% CPU on the Mac. This window started nothing on the Mac's Docker.

## Deviation: drain skipped (coordinator decision, verbatim)

> Coordinator decision: do NOT wait for the drain for this send. The four
> labci containers are hours-long test runs (fault rows + #587 review), and
> this is a single read-only journal read on lab02 that changes nothing and
> takes seconds; the drain rule protects state-changing windows from lab-host
> CPU contention, which doesn't matter here. Re-check A.1 (Mac awake, no new
> sleep line) and that the gate still reads `closed m5-nj …`, then send
> node-journal.sh ONCE now, collect the evidence, and immediately write
> `open <UTC> (node-journal send <result>)` to the gate file. Record this
> decision verbatim in the report as a deviation (drain skipped for a
> read-only send; containers named). Leave the labci containers alone.

These containers were running on the lab host at the send (`drain-at-send.txt`):

| Container | Image | Up |
| --- | --- | --- |
| `spd-fbase-go` | `golang:1.27.3` | 53 min |
| `spd-fbranch-go` | `golang:1.27.3` | 53 min |
| `r587-go` | `golang:1.27.3` | about 2 h |
| `r587-pg` | `postgres:16.16-trixie` | about 2 h |

## The deciding lines

These are quoted from `node-journal/output.txt`. The long `unit=` line is
shortened with `…`.

**Node unit (`===UNITS`):**

```
unit=agents-cloud-node.service rc=0 … ActiveState=failed SubState=failed Result=exit-code ExecMainCode=1 ExecMainStatus=1 ExecMainPID=241956 MainPID=0 NRestarts=6 ExecMainStartTimestamp=Mon_2026-11-23_10:13:52_UTC ExecMainExitTimestamp=Mon_2026-11-23_10:13:53_UTC …
```

**Node journal summary (`===SUMMARY unit=agents-cloud-node.service groups=15`):**

```
summary agent_failed count=6 first=2026-11-23T10:12:56.163172+00:00 last=2026-11-23T10:13:53.877292+00:00 value=qualification smoke failed; retained receipt requires recovery
summary exit count=6 first=2026-11-23T10:12:56.165372+00:00 last=2026-11-23T10:13:53.879695+00:00 value=exited 1/FAILURE
summary result count=7 first=2026-11-23T10:12:56.165489+00:00 last=2026-11-23T10:14:03.887839+00:00 value=exit-code
summary start_limit count=1 first=2026-11-23T10:14:03.887834+00:00 last=2026-11-23T10:14:03.887834+00:00
summary failed_to_start count=1 first=2026-11-23T10:14:03.887890+00:00 last=2026-11-23T10:14:03.887890+00:00
```

**The end of the node journal:**

```
2026-11-23T10:12:56.163172+00:00 node-agent[239980] node agent failed: qualification smoke failed; retained receipt requires recovery
2026-11-23T10:12:56.165372+00:00 systemd[1] agents-cloud-node.service: Main process exited, code=exited, status=1/FAILURE
…  (restarts 1–5, each about 1.5 s alive, the same failed line)
2026-11-23T10:14:03.887647+00:00 systemd[1] agents-cloud-node.service: Scheduled restart job, restart counter is at 6.
2026-11-23T10:14:03.887834+00:00 systemd[1] agents-cloud-node.service: Start request repeated too quickly.
2026-11-23T10:14:03.887839+00:00 systemd[1] agents-cloud-node.service: Failed with result 'exit-code'.
2026-11-23T10:14:03.887890+00:00 systemd[1] Failed to start agents-cloud-node.service - Agents Cloud unprivileged inventory agent.
```

**The smoke receipt (`===SMOKE-JOURNAL challenge=0aff1a8ecdc974dc8bfbc91b2cd375bd`):**

```
receipt operation=0aff1a8ecdc974dc8bfbc91b2cd375bd version=2 scope=linux_smoke_only ready=no success=no error_code=smoke_failed started_at=2026-11-23T10:12:45.93383331Z completed_at=2026-11-23T10:12:56.05267939Z
receipt generation_sha256=9d7c63634e82577035fccd16d93710107a74b3dec57446daf5e52b7547deff67 … architecture=amd64 … helper_sha256=cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e
evidence vm_state=empty guest_ready=yes guest_boot_id=1d0a4788-b6d1-4ef3-87ad-c724b4a4c0c1 block_probe_verified=yes cleanup_verified=yes cgroup_verified=no network_namespace_verified=no chroot_verified=no runtime_uid=0 seccomp_mode=0
evidence storage mode=xfs_reflink_v1 probe_bytes=1048576 clone_verified=yes independent_writes=yes reopened_verified=yes root_image_cloned=yes data_image_cloned=yes source_images_unchanged=yes
evidence network mode=restricted_ipv4_egress failed_stage=dns-allow dns=no http=no tcp_443=no private_denied=no metadata_denied=no gateway_denied=no other_port_denied=no spoofed_ip_denied=no spoofed_mac_denied=no ipv6_denied=no
```

**Other sections:**
- The kernel section has `kernel_matches=0`.
- The control-plane journal has `lines=0` in the window.
- The helper summary has `groups=0`: no panic and no OOM.

## Which hypothesis (crash note §5)

| Hypothesis | §5 confirming lines (as written before this PR) | Observed | Verdict |
| --- | --- | --- | --- |
| **H1** | `agent_failed count=6 … value=qualification smoke failed; retained receipt requires recovery` (first about 10:12:5xZ); `exit count=6 … exited 1/FAILURE`; `start_limit count=1`; `result … start-limit-hit`; `Result=start-limit-hit ExecMainCode=1 ExecMainStatus=1 NRestarts=6`; `success=no error_code=smoke_failed` with `cleanup_verified=yes` | All match except systemd's `Result`. The first failure was at 10:12:56.16Z. The start limit was hit ("Start request repeated too quickly", 10:14:03.89Z), but this systemd logs and keeps **`Result=exit-code`**, not `start-limit-hit` | **Confirmed.** The `Result` value is not one of §5's refuters ("any other `agent_failed` value; `success=yes`"). It was a wrong prediction of how systemd reports the start limit, not a different cause |
| H1, network | `failed_stage=dns-allow` (or `http-allow`, `tcp443-allow`, …) with that probe's flag `=no` | `failed_stage=dns-allow`, `dns=no` | **Confirmed.** The first probe (`nslookup example.com 1.1.1.1` from the guest) failed. The later `=no` flags are consistent with probes that did not run after the first failure |
| H1, generation conflict | every evidence flag passes, `failed_stage=none`, `success=no` | a network flag fails | refuted |
| H1, guest/storage/cgroup | `guest_ready=no`, `vm_state≠Running`, a storage flag `=no`, a `cgroup_limits` mismatch | `guest_ready=yes`, every storage flag `yes`, `mode=xfs_reflink_v1`. Also `vm_state=empty`, `cgroup_verified=no` and `cgroup_limits … absent` | **Not the cause.** The stage that failed is network. The empty VM state and missing cgroup fields fit a guest that was already torn down after the network stage failed (`cleanup_verified=yes`). Only a passing receipt could show whether they are the norm, and none is in the window |
| H2 | `agent_failed … value=control-plane request failed`; `success=yes` | `success=no`; the agent_failed value is H1's | refuted |
| H3 | `invalid persisted qualification progress` | absent; same generation `9d7c6363…` | refuted |
| H4 | `summary panic`, exit 2 | no panic group, exits are status 1 | refuted |
| H5 | `summary oom`, `Result=oom-kill`, kernel lines | no oom group, `kernel_matches=0` | refuted |

**Background lines, not the cause.** Each node iteration also logs:
- `Runtime reconciliation incomplete … assignment cc7e8370…: helper probe rejected`, then `control-plane request failed` (33 each);
- the helper's `local runtime /v1/linux-runtime/inspect failed: smoke recovery required`.

These lines run unchanged from the start of the window, 09:55Z. They are the
retained W5/I.2 resume assignment. The same lines were present at 09:58Z, when
that renewal passed. They are retryable and never end `run`, so they are not
the crash.

## What this means

### (a) M-B attempt 2 route (runbook row R2)

R2's two conditions both hold:
- **H1 is confirmed:**
  - the `agent_failed` value is H1's;
  - `success=no`;
  - the start limit was hit;
  - challenge `0aff1a8e…` expired at 10:17:44Z.
- **The literal mismatch:** R2 quotes `Result=start-limit-hit`, and the unit
  shows `Result=exit-code`. The other start-limit evidence is present:
  "Start request repeated too quickly", `failed_to_start`, `NRestarts=6` and
  `failed/failed`. **Coordinator decision: R2 is accepted with
  `Result=exit-code`** (recorded below), not treated as "any other
  hypothesis". The R3
  route-2 payload's pass rows (`active/running`, `NRestarts=0`,
  `Result=success`, deferred heartbeats) do not depend on it.
  `reset-failed` clears `failed` for either `Result`.

**Coordinator decision (23 November, not reopened):** accept R2 with
`Result=exit-code`; fix the runbook R2 row and the crash note §5 to the
observed value. Both are fixed in this PR (and §2's expected sequence).

**Why systemd reports `exit-code` here.** This is systemd behaviour, not a
different cause. In systemd 255 (lab02's major) and 257,
`src/core/service.c`:
- `service_can_start()` (257: `service_test_startable()`) runs the start-limit
  test and, when it is hit, calls
  `service_enter_dead(s, SERVICE_FAILURE_START_LIMIT_HIT, false)`;
- `service_enter_dead()` records the new result only
  `if (s->result == SERVICE_SUCCESS)`, then logs `Failed with result '<result>'`;
- `s->result` goes back to `SERVICE_SUCCESS` only in `service_start()` (which
  runs after the start-limit test passes) and in `service_reset_failed()`.

So when an automatic restart after an `exit-code` failure hits the limit,
the result stays `exit-code`. The journal shows the same thing:
"Start request repeated too quickly." and then "Failed with result
'exit-code'." `start-limit-hit` appears only when the refused start follows a
successful result. That is the control case in
`scripts/lab/test_m5_delivery_systemd.py` (clean stop/start cycles), and
`docs/operator/nodes.md` already records `exit-code` for the revoke-era
crash loop. `service_reset_failed()` also sets `n_restarts = 0`, which R3's
`NRestarts=0` relies on.

**Why route 2 should hold (code check at `8973baa7`):**
- On the same generation, unaccepted progress that has a challenge is kept
  (`prepareQualificationLocked`, `internal/nodeclient/qualification.go:241-293`).
- A kept challenge means no new challenge is requested (`:195`).
- The expiry check returns `errQualificationExpired` (`:204-205`) before the
  smoke or the retained-receipt check (`:207`, `:224`).
- `errQualificationExpired` is deferred, not fatal (`:29-33`).

So after `reset-failed` + `start`, the agent should heartbeat deferred and
**never run another smoke**, until `node-agent qualification-recover`.

That removes the main risk to route 2: a guest DNS failure that is still
present cannot crash the agent again before the revoke, because no new
renewal smoke runs. R3's two deferred heartbeat lines, with no new `node
agent failed` line, remain the gate before the revoke. M-B.2 then follows at
once, as R4 says.

### (b) The product fix in progress (renewal smoke failure non-fatal)

This is the defect in §4 of the crash note, now observed. Within 12 s, one
failed guest DNS lookup on one renewal (about 100 a day) cost the node agent
for good:
- the start limit stopped the unit;
- revoke delivery stopped;
- only an operator `reset-failed` brings the agent back.

The fix (wrapping the recovery-required refusals in `QualificationDeferred`,
so the retained failed receipt withholds readiness but keeps heartbeats,
reconciliation and the revocation exit) is needed before the REV_S3 freeze,
together with #587. Two notes for the fix's tests:
- The failing receipt shape to cover is a network-stage failure:
  `failed_stage=dns-allow`, `guest_ready=yes`, storage passing,
  `cleanup_verified=yes`, `success=no error_code=smoke_failed`.
- The expected systemd signature of the old behaviour is `Result=exit-code`
  with a start-limit line, not `start-limit-hit`.

**Open question, for a separate decision.** The guest's internet egress
(`nslookup example.com 1.1.1.1`) is a hard dependency of every renewal. It
failed once at 10:12:45Z, after passing at 09:58Z. Whether the smoke should
tolerate a transient egress failure (retry within the smoke) is a decision
for the fix's review. It does not affect M-B.

## Evidence

`~/.local/share/agents-cloud-tools/m5-lab02-nj-20261123/` (0700). Every file
is listed in `evidence-sha256.txt` (`find . -type f`, at 15:45Z). The key
hashes:

| File | SHA-256 |
| --- | --- |
| `node-journal.sh` (composed), = `node-journal/payload.sh` | `bce32ed0acd46032de4e63f3d316ba9f0f7e9125425d8c303e8659f1d2562927` |
| `node-journal/output.txt` | `4946c2de9a889b53f94efdccc91c7993b0e6ca5d162a98962a2e2c8ec813e547` |
| `node-journal/qga.json` | `ba107771224f433d091764010571966d4e50caaf24c0d529d4d8dccf517e6502` |
| `node-journal/stderr.txt` (empty) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `node-journal.send.txt` | `57237f099c2f0a276625dc4b11c26d337d2caa7a99feee04d35b798a3d428e25` |
| `node-journal.sent` / `.returned` (both `2026-11-23T15:44:01Z`) | `6be67dfc…` |

The send helper writes `.sent` just before the runner starts and `.returned`
when it exits; both read 15:44:01Z. The gate file's reopen line says "sent
once 15:43:52Z", which is the A.1 time, not the send time. The send time is
15:44:01Z.

Also in the directory:
- `boot-precheck-prior.txt` and `boot-precheck-parent.txt`;
- `a1-start.txt` and `a1-send.txt`;
- `gate-before.txt`, `gate-closed.txt`, `gate-at-send.txt` and `gate-reopened.txt`;
- `drain-0.txt` and `drain-at-send.txt`;
- `decision-drain.txt`, `caffeinate.txt` and `njenv.sh`.

The output is redacted by the payload. The quotes above contain no
credential-like value: they are unit state, hashes of the generation, the
profile and the helper, and timestamps.
