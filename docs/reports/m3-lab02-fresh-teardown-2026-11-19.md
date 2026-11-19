# M3 lab02 fresh cycle, phase B: step-4 teardown APPLIED in B.2r retry 2 (first plan refused; first B.2r stopped at the cgroup observation)

19 November 2026, 09:02–09:11 UTC. Phases A and B of
[the fresh-cycle runbook](../runbooks/m3-lab02-fresh-cycle.md), following
[the teardown runbook](../runbooks/m3-lab02-teardown.md), against the 18 November
installation (release `f0544afa`, node `a29b9f4691c8a799a6e3359ac8bf3351`).

**Retry 2 (11:01–11:06 UTC): B PASSED.** With the corrected observation (PR #463, pins #465), B.2r
matched every expected value (`owned_processes=3`, `other_processes=1` = the object store). The r2
plan (manifest `102d906d…`) passed review, apply completed, and the B.3 observation and parent comparison
pass. See [Retry 2 of B.2r](#rerun-b2r-retry-2). The sections below it record the two earlier stops.

**Rerun window (10:10–10:15 UTC): B STOPPED again, at B.2r step 2**, before
anything was staged. The read-only cgroup observation printed
`owned_processes=4` instead of the expected 3; the extra process is the
preserved local object store. See [Rerun window B.2r](#rerun-b2r).

**Outcome of the first window (09:02–09:11 UTC): B STOPPED at B.2.** The read-only `plan` of `lab-m3-teardown`
(`421c981e…`, built from `2043a18d`) refused:

```
lab-m3-teardown: agents-cloud-helper.service main process 40035 is not the exact service identity
```

- No manifest was written, and nothing was applied.
- Every service, path, account and the database are as they were before.
- lab02 stayed on boot `d7a1d856…`. No reboot was done or needed.
- A read-only observation after the refusal equals the baseline. The parent
  comparison is equal.
- The likely cause is a defect in the teardown tool's expected helper identity,
  shown by reading the source (see [Cause](#cause-from-source)). Every later plan
  on this installation would refuse the same way. The next action is a review
  decision. Under the stop rules nothing was retried, and the helper was not
  stopped by hand.

## Human inputs (verbatim, decided by the user on 2026-11-19)

| ID | Answer |
| --- | --- |
| H1 | `not-reached`: tear down WITHOUT revoking old node a29b9f46…; the decision record must state that M1 revocation is not reached on the old node and will be proved on the fresh node (phase F/C), decided by the user 2026-11-19. |
| H2 | `drop`: drop database ac_m3_fc288b41952c AFTER the verified dump (per the tool). |
| H3 | `retain`: retain archived secrets (no purge). |
| H4 | release source commit REV = the integration tip at the start (d8f4c148 or later), full 40-hex, passing the runbook's merge checks; version v0.0.0-lab+m3.<REV8>. Recorded: `d8f4c14864abab672ba06e3a548d8ac3f9b19c30` (see the [release report](m3-lab02-fresh-release-2026-11-19.md)). |
| H5 | relay_project_percent 50 (recorded for P-7/D; not used in A–C). |
| H6 | the user approved the build window and this cycle; lab windows A, B and C approved. D/E/F NOT approved. |
| H7 | NOT given. |

H3 = `retain` changed nothing in this phase, because no anchors were created.

## Source and pins

- Checkout `K`: a clean worktree at `origin/codex/network-retention-integration`
  `d8f4c14864abab672ba06e3a548d8ac3f9b19c30`, the tip when the cycle started
  (09:02 UTC). It is at or after the P-2 pins merge (`d717e0a3`), and
  `git status --porcelain --ignored` was empty.
- All 18 rows of the fresh-cycle pin table matched, as did the
  `m3_lab02_qga` payload and helper pins in
  [m3-loopback-origin](../runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins).
- `qga.py` was `47478b0b…`, `upload.py` `e0832e63…` and `parent-observe.py`
  `9c2fc155…`, all equal to the runbook.
- Old Mac vmctl `891e5325…` (unchanged).

## A. Pre-checks (09:03 UTC)

| Check | Result |
| --- | --- |
| A.1 power | `Now drawing from 'AC Power'`. `AppleClamshellState = Yes` with `AppleClamshellCausesSleep = No` (external display). `pmset -g systemstate` reported `CPU Graphics Audio Network`. The newest Sleep/DarkWake line was 02:34 +0200 (00:34 UTC), about 8.5 h earlier. **pass** |
| caffeinate | `caffeinate -dims -t 14400`, PID 71438, from 09:03:28Z. Killed at 09:11Z; `pmset -g assertions` no longer listed it |
| A.2 port 18443 | no listener, `lsof_exit=1`. **pass** |
| A.3 Docker | Colima, `golang:1.27.3` (`e519d3b0…`, linux/arm64). See [Gate file note](#gate-file-note) |
| A.4 baseline (`observe-0`, composed `ba5299d2…`) | boot `d7a1d856…`, no `reboot-required`. CP pid 39958, helper 40035 and node 40053 active since 18 Nov 06:34–06:35, `NRestarts=0`. `identity.json` names `a29b9f4691c8a799a6e3359ac8bf3351`. 0 established SSH sessions, `no_vmm`, `ip_forward` 1 (prepared forwarding). **pass** |
| parent before | `parent-before.json` sha256 `fae02220…` |

## B.0 Workload and node preconditions (09:04–09:05 UTC)

- The old tunnel was opened with the committed `tunnel-supervisor.sh`
  (`$I0/tunnel-teardown-20261119.jsonl`, supervisor 77840, ssh 77860).
- The administrator logged in again with the 18 November password file
  (`Signed in.`).

| Query | Result |
| --- | --- |
| `user nodes` | one node, `a29b9f46…`, `state: Ready` (computed), sequence 2804, `certificate_expires_at` 09:53:53Z |
| `node-maintenance-plan` | `machines: []`, `runtime_drained: true`, `retained_disks: 0` |
| `user machines` (project `ab279269…`) | 6 machines (`0fbc8310`, `35719436`, `94c5e927`, `9f38618a`, `aac5b946`, `fffa5178`), each `desired_state` and `observed_state` `deleted` |

**pass.** H1 = `not-reached`, so no `node-revoke` was sent.

- The tunnel was closed by killing supervisor 77840 (it logged `supervisor-exit`
  at 09:05:05Z). After 20 s there was no 18443 listener on the Mac and neither
  process remained.
- `observe-tunnel-closed.sh` (composed `df8f2da5…`): 0 established sessions,
  `no_forward_procs`, no `/run/user/999`. **pass.**

## B.1 Teardown binary

```
git archive 2043a18de000cd2f617fad6e3c7cbe4b1c98c4d7 | docker run -i --rm --memory 2600m golang:1.27.3 … go build -trimpath -buildvcs=false …
421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4  lab-m3-teardown
```

Equal to the pin (built 09:05:36–09:05:59Z).

## B.2 Stage, decision record, plan

| Send | Composed sha256 | Result |
| --- | --- | --- |
| `teardown-stage.sh WHAT=dirs` | `a4a91505…` | `/opt/agents-cloud-lab/m3-teardown-20261118` and `teardown-2043a18de000/` root 0700 |
| `upload.py` binary | — | `uploaded 11535780` |
| `teardown-stage.sh WHAT=binary` | `0a093266…` | `…/lab-m3-teardown: OK`, root:root 500, 1 link |
| `upload.py` decision record | — | `uploaded 488` |
| `teardown-stage.sh WHAT=decision` | `94300b53…` | `decision_record_ok`, root:root 600, sha256 `959743ff…` |
| `teardown-run.sh ACTION=plan REVOCATION=not-reached DATABASE=drop` | `1bbe52f0…` | **refused**, `qga_exit=1` (guest exit 1) at 09:06:24Z |

The decision record, `revocation-decision.json` (sha256
`959743ff29a05dcb34374e040935bcff9e949a6719fe3508ffc93c7a2a89b2c5`), is staged
on lab02 as root 0600:

```json
{"version": 1, "node_id": "a29b9f4691c8a799a6e3359ac8bf3351", "decision": "teardown_without_revocation", "reason": "H1 = not-reached: tear down WITHOUT revoking old node a29b9f4691c8a799a6e3359ac8bf3351. M1 revocation is not reached on the old node and will be proved on the fresh node (fresh-cycle phase F, step C).", "decided_by": "the user (coordinator), decided 2026-11-19", "reference": "docs/runbooks/m3-lab02-fresh-cycle.md H1; docs/reports/m3-lab02-fresh-teardown-2026-11-19.md"}
```

### What the refused plan printed

Before the refusal, the plan printed this:

- the scope (host `agents-cloud-m0-02`, UUID `cb9d447f…`, boot `d7a1d856…`);
- the binding: journal of 57 lines with sha256 `9453a695…`, install tool
  `6754ca3c…`, node `a29b9f46…` pool `lab`;
- the preconditions;
- the full allowlist, steps `01-node-stop` to `12-account-agents-cloud`. It
  matches [the teardown runbook table](../runbooks/m3-lab02-teardown.md#exact-allowlist),
  including the 21 `10-archive-*` moves and the four anchors;
- `step 08-database: keep (default) | drop: …`;
- `state: /opt/agents-cloud-lab/m3-teardown-20261118/state`.

It then refused before it printed the receipt prefixes, `control_plane`, the
holds, `install_secret_inputs_unhashed`, `database` and `revocation`, and before
it wrote a manifest. **There is no manifest SHA-256, and apply was not sent.**

### Cause (from source)

`liveServices` (`internal/m3teardown/teardown.go:316–347` at `2043a18d`) compares
each running service's main process with `serviceIdentities()`. For the helper,
the comparison covers:

- exe and argv `node-agent helper --config /etc/agents-cloud-services/helper.json`;
- UID 0 and GID 61002 for all four IDs;
- **cgroup `/system.slice/agents-cloud-helper.service`**.

The CP and node identities were checked first and passed: the loop order is CP,
node, helper.

The installed helper cannot be in that cgroup:

- The 18 November `helper.json` sets `smoke_profile_file`
  (`m3_lab02_install.py`, frozen copy line 526).
- With that key, `cmd/node-agent/helper.go:53` (release `f0544afa`) calls
  `hostruntime.PrepareDelegatedCgroups` before it serves.
- That function (`internal/hostruntime/cgroup_linux.go:159–207`) writes the
  helper's own PID into `/sys/fs/cgroup/system.slice/agents-cloud-helper.service/supervisor`.
- `verifyDelegatedCgroups` then requires `/proc/self/cgroup` to read
  `0::/system.slice/agents-cloud-helper.service/supervisor`.

So the running helper (40035, started 18 Nov 06:35:27, `NRestarts=0`) sits in
`…/agents-cloud-helper.service/supervisor`, and `sameIdentity` fails on
`p.Cgroup != id.Cgroup`. The fake host in `fixture_linux_test.go:81` builds the
helper process from the same identity map, so the tests could not see this.

**Not established on the host.** No committed read-only payload prints the
helper's `/proc/40035/cgroup`, `status` or `cmdline`, and no unpinned payload
was sent. The argv and GID fields could also differ. A reviewed read-only
observation of those three files should confirm the cause before the fix is
reviewed.

### Proposed next actions (review decisions, not done here)

1. A reviewed read-only QGA payload that prints `/proc/<helper MainPID>/{cgroup,status,cmdline}`
   and the node's.
2. A teardown revision that:
   - expects the helper main process in `…/agents-cloud-helper.service/supervisor`;
   - makes the fixture model this delegated layout, so a test fails on `2043a18d`;
   - re-checks the `02-helper-stop` post-conditions ("no process in that cgroup,
     no cgroup residue") against the delegated child groups.

   It needs new build pins, a new binary pin in both runbooks, a new
   `teardown-stage.sh`/`teardown-run.sh` pin (they hard-code `2043a18de000` and
   `421c981e…`), and independent review.
3. Then repeat B.2 from the plan. A refused plan writes only the empty `state/`
   directory and lock, so it can be repeated once the cause is resolved and
   reviewed. The staged decision record can stay, but the new payloads may name
   a new tool directory.

## Read-only observation after the refusal (09:07:50Z)

`observe-state.sh` (`observe-1`, composed `ba5299d2…`) matched the baseline:

- the same boot, no `reboot-required`;
- the same CP, helper and node main PIDs and start times, `NRestarts=0`;
- node `a29b9f46…`, a CP listener on 127.0.0.1:18443;
- `ip_forward` 1, 0 established SSH sessions, `no_vmm`.

`identity.json`'s hash changed (`f37290e9…` to `6f97075e…`) because the agent
rewrites it on every heartbeat. The node ID inside is unchanged.

Parent comparison (`lab-m3-teardown parent-compare`, `go run` from `git archive 2043a18d`
in `golang:1.27.3`):

```json
{"before_sha256":"fae022201dec3d4b66cf862d292e22326eb70449f3e62c6fc2dd3c08b5cf7089","after_sha256":"e828f944820a2102df6dbd827250582e533dd39b06ddf244ead26d74ab03c598","before_observed_at":"2026-11-19T09:04:07.695308+00:00","after_observed_at":"2026-11-19T09:07:51.394181+00:00","equal_except_observed_at":true}
```

## State left

On lab02, everything from 18 November is unchanged and still running:

- CP enabled and active;
- helper, node and the network oneshot;
- forwarding prepared;
- the three accounts;
- database `ac_m3_fc288b41952c`;
- the sshd fragment.

The node is unrevoked and Ready. The phase added only the stage
`/opt/agents-cloud-lab/m3-teardown-20261118/`, root 0700, which holds:

- `teardown-2043a18de000/lab-m3-teardown` (root 0500);
- `revocation-decision.json` (root 0600);
- the empty `state/` directory with the lock from the refused plan.

These paths are outside the teardown allowlist. Do not delete them to "clean
up": the next reviewed plan will see them.

On the Mac:

- the 18 November tunnel is closed;
- the 18 November task key, `known_hosts` and `task-guest-ssh.conf` are still
  in `$I0/private`. The B.3 retirement was **not** done, because the CP they
  reach still runs;
- the admin session was refreshed at 09:04Z and is valid for 10 h;
- private evidence is in `~/.local/share/agents-cloud-tools/m3-lab02-teardown-20261119/`
  (0700).

<a id="gate-file-note"></a>
**Gate file note.** The task brief told the operator to write
`closed: fresh cycle A–C in progress (…)` to the coordinator's gate file at the
start and `open: …` at the end. Runbook A.3 asks for that file to begin with
`open` before each Docker run. The operator followed the brief and held the
gate closed for its own window, so the B.1, parent-compare and C.1 containers
ran while the gate read `closed` (the operator's own hold). The gate was
reopened at 09:11:33Z.

## What this does not establish

- It establishes no teardown step: no service was stopped, nothing was moved,
  no dump was taken and nothing was dropped.
- The B.3 independent observation and the Mac retirement did not run.
- The cause is derived from source and is not observed on the host.
- M1 revocation stays open for the old node, as H1 decided, and is to be proved
  on the fresh node (F, step C).
- Nothing in `docs/implementation-tracker.md` is updated.

<a id="rerun-b2r"></a>

## Rerun window B.2r: STOPPED at step 2 (10:10–10:15 UTC)

The second window of 19 November followed
[B.2r](../runbooks/m3-lab02-fresh-cycle.md#b2r-rerun-after-the-refused-19-november-plan)
with the r2 teardown (PR #460, merge `fefb1350`; pins PR #461, merge `85718976`).

**Outcome: B STOPPED at B.2r step 2.** The read-only `observe-service-cgroups.sh`
printed `owned_processes=4`. The runbook expects exactly `owned_processes=3`
(the three main processes). The extra process is PID 1011, the pre-existing local
object store (`agents-cloud-local-object-store.service`, UID/GID 61003). Every
helper, CP and node value matched the runbook, including the helper in exactly
`/system.slice/agents-cloud-helper.service/supervisor`.

The runbook and the brief say: anything other than the expected values stops
the phase. So none of these was sent or done:

- `WHAT=bindir`;
- the binary upload;
- `WHAT=binary`;
- the plan;
- the apply;
- the B.3 observation.

The r2 binary was not built (B.1), because the phase stopped before step 3.
Only read-only payloads reached lab02. lab02 is unchanged (the parent
comparison is equal), and the 18 November installation still runs.

### Inputs

- H1–H6: unchanged from the morning (see [Human inputs](#human-inputs-verbatim-decided-by-the-user-on-2026-11-19)),
  with H4 now the tip at this window's start. H7 was not given.
- H1 = `not-reached`. The staged decision record was not re-read in this
  window, because the stop came before `WHAT=bindir`.
- Checkout `K`: a clean worktree at
  `origin/codex/network-retention-integration`
  `857189761865eae23ecc9a50c13922cac2c59feb` (the tip at 10:10 UTC, the merge of
  PR #461). `git status --porcelain --ignored` was empty.
- Pins:
  - All 18 rows of the fresh-cycle pin table matched (teardown-stage.sh
    `cdc1f59b…`, teardown-run.sh `da968fd8…`, test file `7c11faa0…`).
  - Every `m3_lab02_qga` row in
    [m3-loopback-origin](../runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)
    matched, including `observe-service-cgroups.sh` `0c4f5f45…` and the
    operator-helper test file `144adffc…`.
  - `qga.py` was `47478b0b…`, `upload.py` `e0832e63…` and `parent-observe.py`
    `9c2fc155…`.
- Lab gate: `closed: fresh cycle B.2r–C in progress (2026-11-19T10:10:06Z)` at
  the start, and `open: … finished (2026-11-19T10:15:25Z)` at the end.
- Evidence: `~/.local/share/agents-cloud-tools/m3-lab02-teardown-20261119-b2r/`
  (0700). This is a new directory, because the runbook's `m3-lab02-teardown-$DAY`
  already held the morning's evidence and the `send` evidence names
  (`observe-0`, …) must not exist yet. It is a Mac-side naming change only.
- Tunnel name: `teardown-20261119-b2r`. `tunnel-supervisor.sh` refuses an
  existing log, and `tunnel-teardown-20261119.jsonl` was the morning's.

### A. Pre-checks (10:10–10:11 UTC)

| Check | Result |
| --- | --- |
| A.1 power | `Now drawing from 'AC Power'`. `AppleClamshellState = Yes` and `AppleClamshellCausesSleep = No` (external display). `CPU Graphics Audio Network`. The newest Sleep/DarkWake line was 02:34:06 +0200 (00:34 UTC); the later 08:43:56 +0200 line is a FullWake. **pass** |
| caffeinate | `caffeinate -dims -t 10800`, PID 5607, from 10:11:04Z. Killed at 10:15:25Z; `pmset -g assertions` no longer lists it |
| A.2 port 18443 | no listener, `lsof_exit=1`. **pass** |
| A.3 Docker | Colima, `golang:1.27.3` `e519d3b0…` arm64. The gate was held by this operator; its own Docker runs (the parent comparison, C.1) ran under its own hold, as A.3 allows |
| A.4 `observe-0` (composed `ba5299d2…`, equal to the morning's) | boot `d7a1d856…`, no `reboot-required`. CP 39958, helper 40035, node 40053 active, `NRestarts=0`, the same start times. `identity.json` names `a29b9f4691c8a799a6e3359ac8bf3351`. 13 fleet entries, 0 established SSH sessions, `no_vmm`, `ip_forward` 1. **pass** |
| parent before | `parent-before.json` sha256 `1e7a47405d88c1abac0b91e1d4ebcb8554198607104065675d352d667a822e7c` |

### B.0 (10:11–10:12 UTC)

- The tunnel was opened by `tunnel-supervisor.sh` (supervisor 7666, ssh 7675,
  start 10:11:29Z), using the old vmctl `891e5325…`.
- The administrator logged in again: `Signed in.`

| Query | Result |
| --- | --- |
| `user nodes` | `a29b9f46…` `Ready`, sequence 2921, heartbeat 10:11:34Z, certificate until 10:39:06Z |
| `node-maintenance-plan` | `machines: []`, `runtime_drained: true`, `retained_disks: 0` |
| `user machines` (`ab279269…`) | the same 6 machines, each `deleted`/`deleted` |

**pass.** H1 = `not-reached`, so no revoke was sent.

- Supervisor 7666 was killed and logged `supervisor-exit` at 10:11:47Z. After
  20 s there was no 18443 listener and neither process remained.
- `observe-tunnel-closed.sh` (composed `df8f2da5…`, equal to the morning's)
  showed 0 sessions, `no_forward_procs` and no `/run/user/999`. **pass**

### B.2r step 2: `observe-service-cgroups.sh` (10:12:13Z, composed `6cb839bb678d8dce59961efcb7894f5f4bf1f251a5b7f81e3dcf5446b0a1fb24`)

`qga_exit=0`, `observe_service_cgroups_done`, boot `d7a1d856…`.

| Runbook expectation | Observed | |
| --- | --- | --- |
| helper `MainPID` the running helper, `NRestarts=0` | 40035, `NRestarts=0`, started 2026-11-18 06:35:27 UTC | = |
| helper `ControlGroup=/system.slice/agents-cloud-helper.service` | same (`Delegate=yes`, `cpu memory pids`) | = |
| `main_proc_cgroup=0::/system.slice/agents-cloud-helper.service/supervisor;` | same | = |
| `Uid: 0 0 0 0;Gid: 61002 61002 61002 61002;` | same (`PPid: 1`) | = |
| `main_cmdline` `/opt/agents-cloud-services/releases/5a629e1d…/node-agent helper --config /etc/agents-cloud-services/helper.json` | same | = |
| helper `main_exe_sha256` `5a629e1deb65…` | `5a629e1deb65bfcf576a72bfaa056386b4821c01e73a22edbdb2b085572a6318` | = |
| helper tree: unit cgroup `procs_count=0`, `supervisor` exactly the main PID, `smoke` and `persistent` `procs_count=0`, no other child cgroup | unit `procs_count=0 [cpu memory pids]`; `persistent` 0; `smoke` 0; `supervisor` 1 (`pid=40035`); no other cgroup | = |
| CP: `main_proc_cgroup=0::/system.slice/agents-cloud-control-plane.service`, unit holding exactly the main PID, no child, 987 ×4, exe `186efc53…` | same; pid 39958; argv `/opt/agents-cloud/bin/control-plane --config /etc/agents-cloud/control-plane.json --terminal-relay --desktop-relay --file-stream-relay`; exe `186efc53ebe7…` | = |
| node: `0::/system.slice/agents-cloud-node.service`, exactly the main PID, no child, 61002 ×4, exe `5a629e1d…` | same; pid 40053; argv `…/node-agent run --ensure-enrolled --config /run/credentials/agents-cloud-node.service/node.json` | = |
| **`owned_processes=3` (the three main processes)** | **`owned_processes=4`**: 39958, 40035, 40053 **and `pid=1011` in `/system.slice/agents-cloud-local-object-store.service`, `Uid/Gid 61003 ×4`, exe `/usr/local/bin/agents-cloud-local-store-weed`** | **differs** |
| the three runtime roots `absent` | `absent` ×3 | = |

#### Why the count differs (from source only; not a host observation)

The payload counts every process whose first `/proc/<pid>/cgroup` line contains
`agents-cloud` or `user-999.slice`. That pattern is broader than the tool.

The tool's `ownedReason` (`internal/m3teardown/teardown.go:302–343` at
`85718976`) checks four things:

- UIDs 61002, 61001, 987, 999 and the runtime range, and GID 988;
- `firecracker`/`jailer` executables;
- executables under the installation roots;
- the `ownedCgroups` list (`teardown.go:299`): the CP, helper, node and network
  units, the three runtime roots, and `user-999.slice`.

Then, for non-ancestor processes, it looks for `ownedText` in the cmdline.

The object store's UID/GID is `ObjectStoreU` 61003 (`spec.go:114`), which is not
an owned ID. Its cgroup is not in the list, and its exe is under
`/usr/local/bin`. The tool also lists the unit as an unrelated, preserved
service (`plan.go:502`, `knownUnits`). So by source the tool would **probably not**
treat PID 1011 as owned.

Two things are **not established**:

- The process's cmdline was not observed. The payload prints argv only for the
  three main processes, and an `ownedText` substring in it would make the tool
  refuse.
- The payload's own test fixture (`test_m3_lab02_operator_helpers.py:1460`,
  `test_prints_the_lab02_delegated_helper_shape`) models no object-store
  process, so it asserts 3.

The runbook value `owned_processes=3` was most likely derived from that fixture,
not from lab02. The morning's notes said the object store is left in place on
purpose (B.3: "Lab02 now holds … the object store").

### After the stop (read-only)

- `observe-state.sh` (`observe-1`, composed `ba5299d2…`, 10:13:04Z) matched
  `observe-0`: the same boot, PIDs, start times, `NRestarts=0`, node ID,
  listener, `ip_forward` 1, 0 sessions and `no_vmm`. `identity.json`'s hash
  changes on every heartbeat.
- Parent comparison (`go run ./cmd/lab-m3-teardown parent-compare` from
  `git archive fefb1350` in `golang:1.27.3`):

```json
{"before_sha256":"1e7a47405d88c1abac0b91e1d4ebcb8554198607104065675d352d667a822e7c","after_sha256":"76a839537d37687d0edfb829b37854a6b521fd50d948125b3216e4ef341f25d7","before_observed_at":"2026-11-19T10:11:13.917948+00:00","after_observed_at":"2026-11-19T10:13:05.004997+00:00","equal_except_observed_at":true}
```

### Proposed next actions (review decisions, not done here)

1. Decide whether `owned_processes=4`, with the extra process being the
   preserved object store, is acceptable for B.2r. If it is, correct the
   runbook's expected value. Either:
   - expect 3 main processes plus exactly the object-store main process (unit
     `agents-cloud-local-object-store.service`, UID/GID 61003); or
   - narrow the payload's pattern to the tool's `ownedCgroups`, with a new
     payload pin, and add the object store to the payload fixture.

   Then re-send B.2r from step 1 in a new window.
2. Before the plan, a reviewer may want the object store's argv checked against
   `ownedText` (a read-only payload change). The r2 `processGuard` refuses at
   plan time if it matches, so the plan itself would also expose it without
   mutating anything.

### State left

- **lab02:** exactly as after the morning window. The 18 November installation
  is running, and node `a29b9f46…` is unrevoked and Ready. The stage
  `/opt/agents-cloud-lab/m3-teardown-20261118/` holds:
  - `teardown-2043a18de000/lab-m3-teardown`;
  - `revocation-decision.json`;
  - `state/lock`.

  There is no `teardown-r2/`.
- **Mac:** the 18 November tunnel is closed; the admin session was refreshed at
  10:11Z; the task key, `known_hosts` and SSH config are still in `$I0/private`
  (B.3 retirement not done).

<a id="object-store-provenance-and-the-corrected-observation"></a>

## Object store provenance and the corrected observation

This section is follow-up analysis of the B.2r stop. It draws only on source and
committed reports; lab02 was not accessed. It answers the first proposed action
above: the extra process is expected, and the payload was too broad.

### Who installed the object store, and when

- **It is a lab fixture, not part of the M3 installation.** The only repository
  source that writes `agents-cloud-local-object-store.service` is the lab-only
  script `scripts/lab/prepare_local_object_store.py`. In that script:
  - the service is named at `:29` and its unit text written at `:73–107`;
  - `agents-cloud-store` is created as UID/GID 61003 at `:215–216`;
  - only the pinned SeaweedFS 4.53 binary (`SHA`, `:28`) is accepted (`:174`);
  - the binary is exposed read-only as `/usr/local/bin/agents-cloud-local-store-weed` (`:83`);
  - the bucket `ac-snapshot-lab` and the argv are set by `:84`, and the limits
    (one CPU, 1 GiB, 256 tasks) by `:86–88`.

  The script was first run on lab01 on 13 November
  ([publication engine](m4-snapshot-publication-engine-2026-11-13.md), P0-11 in
  [prerequisites](../prerequisites.md)). Commit `81a78124` (16 November) bound it
  and the other lab tools to the reviewed hostname/SMBIOS pairs, which include
  lab02 (`scripts/lab/lab_identity.py:5–6`).
- **On lab02, it was prepared during the lab's own provisioning on 16 November.**
  The [fresh lab02 report](fresh-m0-lab-02-2026-11-16.md#prepared-dependencies-and-local-delivery-bundle)
  (`:84–91`) credits it under private receipts in `fresh-m0-02-33oqxraz`:
  - `storage-auth-check`, an authenticated HEAD of the `ac-snapshot-lab` bucket;
  - `pre-candidate-runtime-check`: PostgreSQL and the object store "each limited
    to one CPU, 1GiB and 256 tasks".

  The same report (`:259–261`) records the separate bind path
  `/var/lib/agents-cloud-local-store` at 61003:61003, mode 0700. The report
  does not name the script; the attribution rests on the matching bucket,
  limits, path and IDs. The lab02 reboot of 17 November restarted it explicitly
  ([reboot report](lab02-reboot-149-2026-11-17.md), `:26–28`).
- **It predates both teardowns and the M3 install.**
  - The d03 teardowns left it untouched as a lab prerequisite:
    PID 1011 in [retained-d03-installation-teardown](retained-d03-installation-teardown-2026-11-17.md) `:64`;
    [retained-d03-peer-cleanup](retained-d03-peer-cleanup-2026-11-17.md) `:91`;
    `internal/d03teardown/spec.go:52`.
  - M3 step 2's starting state, before the install tool ran, already lists it
    as the only loaded `agents-cloud*` unit, with 61003 held by
    `agents-cloud-store` ([step 2](m3-lab02-step2-2026-11-17.md) `:41`, `:43`).
  - `scripts/lab/m3_lab02_install.py` never names the unit. Its only reference
    to it is that 61003 is taken, so the CP account gets an allocated ID (`:409`).
  - The parent did not install it.

### The r2 teardown preserves it on purpose: no scope gap

The r2 tool (`fefb1350`) treats the object store as an **unrelated unit whose
identity must not change** (`internal/m3teardown/spec.go:64–65`):

- plan records it (`plan.go:502–506`);
- every guard re-checks its load state, active state and main PID
  (`teardown.go:650–660`, called at `:678`);
- the plan text lists it as left in place (`spec.go:307`).

The teardown runbook already says the tool never touches it
([m3-lab02-teardown](../runbooks/m3-lab02-teardown.md) `:21`, `:143`, `:248`), and
fresh-cycle B.3 lists it as left in place on purpose.

It stays because it is a shared lab prerequisite:

- the same-VM S3 fixture for M4 publication and restore tests, which "remains
  available for subsequent tests" ([fixture](../local-object-store-fixture.md));
- `scripts/lab/linux_product_fixture.py:69` reads its credentials file.

So B is **not** blocked on the tool. The tool needs no change, and its binary
pin (`2c67f6f2…`) stands.

By source, r2's `processGuard` leaves PID 1011 alone:

- 61003 is not an owned ID;
- its cgroup is not under `ownedCgroups`;
- its exe is outside the installation roots;
- the script's argv contains no `ownedText` substring.

`TestObjectStoreIsNotOwned` (new, test-only) checks that argv, and nine
look-alikes that do carry an owned ID, cgroup, exe or path. The teardown's
fixture process now carries the same argv, so every plan/apply test exercises
it. The process's real argv on lab02 is still unobserved.

### The observation fix

The `0c4f5f45…` payload counted every process whose cgroup line contained
`agents-cloud` or `user-999.slice`. That is broader than the tool, and the
runbook value `owned_processes=3` came from a fixture with no object store. The
fix keeps the most specific, fail-closed evidence:

- **`owned_processes` uses exactly the tool's set.** `OWNED` in the payload
  equals `ownedCgroups` (`teardown.go:299`), each with its subtree, the same
  match as `cgroupUnder`. A test parses the Go line and requires equality. The
  cgroup is the `0::` line wherever it is in `/proc/<pid>/cgroup`, as the tool
  reads it (`host_linux.go:214–219`), not just the first line (review fix). An
  owned extra still shows up in this count and stops the phase.
- **The object store is evidenced, not exempted.** It is printed as a fourth
  unit section: `systemctl show`, main-process cgroup, IDs, argv, exe and exe
  SHA-256, and its cgroup tree. Every other `agents-cloud`/`user-999.slice`
  process is listed and counted as `other_processes`.
- **B.2r now expects** `owned_processes=3`, `other_processes=1`, and the object
  store at its PID with UID/GID 61003 ×4, exe
  `/usr/local/bin/agents-cloud-local-store-weed`, exe SHA-256 `fa936e61…` and
  the script's exact argv.

  The pins come from `prepare_local_object_store.py:28`, `:84` and `:24`. The
  lab02 provisioning recorded neither the hash nor the argv, so the next
  observation is the first to show them. A different value stops the phase.
- **Counts are complete.** They stay exact beyond the print bounds.
- **Tests cover the lab02 four-process shape.** The payload's tests now model
  it, the pre-install shape and the look-alikes. The `0c4f5f45` payload fails
  them.

The new payload was pinned by its pins PR (fresh-cycle P-2c) at merge `19c343e8`
of PR #463: `observe-service-cgroups.sh` `53d38607…`, test file `3f3b61d1…`.
Then B.2r reruns from step 1 in a new window, with new evidence and tunnel
names.

**Fresh installation (D) and its future teardown:**

- D.1 now sends the same payload before the install. It expects:
  - the three installation units `not-found`;
  - `owned_processes=0`;
  - the object store exactly as in B.2r, with the B.3 PID.
- The fresh install leaves 61003 taken, so its CP ID is allocated. It must be
  read from the `cp-prepare` receipt.
- O-6 (the fresh installation's teardown) must preserve the object store as r2
  does, and keep the payload's `OWNED` equal to its own owned set.

<a id="rerun-b2r-retry-2"></a>

## Retry 2 of B.2r: teardown APPLIED and independently observed (11:01–11:06 UTC)

The third window of 19 November reran
[B.2r](../runbooks/m3-lab02-fresh-cycle.md#b2r-rerun-after-the-refused-19-november-plan)
from step 1, after the object-store observation fix (PR #463, merge `19c343e8`)
and its pins (P-2c, PR #465, merge `1d42daba`).

**Outcome: B passed.**

- The cgroup observation matched every runbook value: `owned_processes=3`,
  `other_processes=1`, and that one is the object store with the pinned exe
  hash and argv.
- The r2 binary was built to its pin, staged and planned. The plan review
  passed every checklist item.
- Apply completed in one send, with H1 = `not-reached` and H2 = `drop`.
- The B.3 observation shows `absent_failures=0`, and the parent comparison is
  equal.
- lab02 stayed on boot `d7a1d856…`, with no reboot and no `reboot-required`.

### Inputs

- **Human inputs**: unchanged from the morning (see
  [Human inputs](#human-inputs-verbatim-decided-by-the-user-on-2026-11-19)).
  - H1 = `not-reached`;
  - H2 = `drop`;
  - H3 = `retain`;
  - H4 = REV `857189761865eae23ecc9a50c13922cac2c59feb` (the integration tip
    at the C.1 rebuild; includes #451, #456, #457 and #460);
  - H5 = `50`;
  - H6 = windows A, B and C approved (D, E and F not approved);
  - H7 not given.
- **Checkout `K`**: a clean worktree at
  `origin/codex/network-retention-integration`
  `1d42dabaf84b7a593f22b6209cac63684ee49828`, the tip at 11:01 UTC (the merge of
  PR #465). `git status --porcelain --ignored` was empty.
- **Pins**: all 37 rows matched.
  - The fresh-cycle table has 18 rows, including `teardown-stage.sh`
    `cdc1f59b…`, `teardown-run.sh` `da968fd8…` and `teardown-observe.sh`
    `c4a5ea65…`.
  - The [m3-loopback-origin](../runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)
    table has 19 rows, including `observe-service-cgroups.sh` `53d38607…` and
    the operator-helper test file `3f3b61d1…`.
  - Both teardown payloads carry `TEARDOWN_SHA=2c67f6f2…`.
  - `qga.py` `47478b0b…`, `upload.py` `e0832e63…`, `parent-observe.py`
    `9c2fc155…`.
- **Lab gate**: `closed: fresh cycle B.2r–C (retry 2) in progress (2026-11-19T11:01:43Z)`
  at the start. The operator's own Docker runs (B.1, parent comparison) ran
  under its own hold, as A.3 allows.
- **Evidence**: `~/.local/share/agents-cloud-tools/m3-lab02-teardown-20261119-b2r2/`
  (0700). This is a new directory: the morning's `…-20261119/` and the second
  window's `…-20261119-b2r/` both exist.
- **Tunnel name**: `teardown-20261119-b2r2`. Its log is
  `$I0/tunnel-teardown-20261119-b2r2.jsonl`.

### A. Pre-checks (11:02 UTC)

| Check | Result |
| --- | --- |
| A.1 power | `Now drawing from 'AC Power'`. `AppleClamshellState = Yes` and `AppleClamshellCausesSleep = No` (external display). `CPU Graphics Audio Network`. The newest Sleep/DarkWake line is 02:34:06 +0200 (00:34 UTC). The later 08:43:56 +0200 line is a FullWake. **pass** |
| caffeinate | `caffeinate -dims -t 10800`, PID 93144, from 11:02:14Z (see the [release report](m3-lab02-fresh-release-2026-11-19.md#c2-c5-retry-2) for its end) |
| A.2 port 18443 | no listener, `lsof_exit=1`. **pass** |
| A.3 Docker | Colima 29.2.1, `golang:1.27.3` `e519d3b0…` arm64 |
| A.4 `observe-0` (composed `ba5299d2…`, equal to the earlier windows) | **pass**: boot `d7a1d856…`, no `reboot-required`. CP 39958, helper 40035 and node 40053 active with the same start times and `NRestarts=0`. `identity.json` names `a29b9f4691c8a799a6e3359ac8bf3351`. A listener on 127.0.0.1:18443, 13 fleet entries, `ip_forward` 1, 0 established SSH sessions, `no_vmm` |
| parent before | `parent-before.json` sha256 `7fe0589d89c13e765ad1302cf892958385f3649d236eb071c05e1912d0b8b8e0` |

### B.0 (11:02–11:03 UTC)

- **Tunnel**: opened with `tunnel-supervisor.sh` (supervisor 95379, ssh 95390,
  11:02:39Z). The old vmctl was `891e5325…`. Admin login: `Signed in.`

| Query | Result |
| --- | --- |
| `user nodes` | `a29b9f46…` `Ready` (computed), sequence 3011, certificate until 11:25:17Z |
| `node-maintenance-plan` | `machines: []`, `runtime_drained: true`, `retained_disks: 0` |
| `user machines` (`ab279269…`) | the same 6 machines, each `deleted`/`deleted` |

**pass.** H1 = `not-reached`, so no revoke was sent.

- **Tunnel close**: supervisor 95379 was killed, and `supervisor-exit` was
  logged at 11:03:01Z. After 20 s there was no 18443 listener and neither
  process remained.
- **`observe-tunnel-closed.sh`** (composed `df8f2da5…`): 0 sessions,
  `no_forward_procs`, no `/run/user/999`. **pass**

### B.2r step 2: `observe-service-cgroups.sh` (11:03:26Z)

The composed payload is `4b5fc52bddd660587a6dda4b74b65e70bcfaf84315e991e3b589d8697458f83a`,
and the output (`output.txt`) is `c2a8cc35…`. It printed `qga_exit=0` and
`observe_service_cgroups_done` on boot `d7a1d856…`.

| Runbook expectation | Observed | |
| --- | --- | --- |
| helper `MainPID` the running helper, `NRestarts=0` | 40035, `NRestarts=0`, started 2026-11-18 06:35:27 UTC | = |
| helper `ControlGroup=/system.slice/agents-cloud-helper.service` | same (`Delegate=yes`, `cpu memory pids`) | = |
| `main_proc_cgroup=0::/system.slice/agents-cloud-helper.service/supervisor;` | same | = |
| `Uid: 0 0 0 0;Gid: 61002 61002 61002 61002;` | same (`PPid: 1`) | = |
| helper `main_cmdline` `…/releases/5a629e1d…/node-agent helper --config /etc/agents-cloud-services/helper.json`, exe `5a629e1deb65…` | same; exe `5a629e1deb65bfcf576a72bfaa056386b4821c01e73a22edbdb2b085572a6318` | = |
| helper tree: unit `procs_count=0`, `supervisor` exactly the main PID, `smoke` and `persistent` 0, no other child | unit 0 `[cpu memory pids]`; `persistent` 0; `smoke` 0; `supervisor` 1 (`pid=40035`); nothing else | = |
| CP: `0::/system.slice/agents-cloud-control-plane.service`, unit holding only the main PID, no child, 987 ×4, exe `186efc53…` | pid 39958, same cgroup, `procs_count=1`, `subtree_control=[]`, 987 ×4, exe `186efc53ebe7…`, argv `… --terminal-relay --desktop-relay --file-stream-relay` | = |
| node: `0::/system.slice/agents-cloud-node.service`, only the main PID, no child, 61002 ×4, exe `5a629e1d…` | pid 40053, same, `procs_count=1`, 61002 ×4, `node-agent run --ensure-enrolled --config /run/credentials/agents-cloud-node.service/node.json` | = |
| `owned_processes=3` (the three main PIDs) | `owned_processes=3`: 39958, 40035, 40053 | = |
| object store `ActiveState=active`, `MainPID` 1011 | `active`/`running`, `MainPID=1011`, `NRestarts=0`, started 2026-11-17 07:44:39 UTC | = |
| `ControlGroup=/system.slice/agents-cloud-local-object-store.service`, `main_proc_cgroup=0::…object-store.service;` | same | = |
| `Uid: 61003 ×4;Gid: 61003 ×4;` | same (`PPid: 1`) | = |
| `main_exe=/usr/local/bin/agents-cloud-local-store-weed`, `main_exe_sha256=fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b` | same | = |
| `main_cmdline` exactly the runbook argv plus a trailing space | **byte-equal**, compared by script against runbook line 446 plus `" "` (`ARGV_EQUAL`) | = |
| object store unit cgroup: exactly that PID, no child | `procs_count=1`, `subtree_control=[]`, `pid=1011` | = |
| `other_processes=1`: that PID, `cgroup_line=0::/system.slice/agents-cloud-local-object-store.service`, same IDs and exe | same | = |
| three runtime roots `absent` | `absent agents-cloud-m0`, `agents-cloud-helper-smoke`, `agents-cloud-helper-persistent` | = |

This is the first lab02 observation of the object store's exe hash and argv.
Both equal the values from `prepare_local_object_store.py` (`:28`, `:84`).

### B.1 r2 binary (11:03:47–11:04:01Z)

```
git archive fefb13505019fdd87b7539386129ed80f993a8a8 | docker run -i --rm --memory 2600m golang:1.27.3 … go build -trimpath -buildvcs=false …
build_exit=0
2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e  lab-m3-teardown
```

This equals the pin.

### B.2r step 4: stage

| Send | Composed sha256 | Result |
| --- | --- | --- |
| `teardown-stage.sh WHAT=bindir` (11:04:05Z) | `473ce70553871f25c3f56dabe767bcba8057ceb962b7efc4fbbf36d67bf6ab88` | `teardown_stage_bindir_done`. The stage held exactly the three leftovers (see the list after this table), plus the new root 0700 `teardown-r2/` |
| `upload.py` r2 binary (11:04:14Z) | — | `uploaded 11582782` |
| `teardown-stage.sh WHAT=binary` | `4bdc2c3b1dbf64661a7b9faf4c51ba76fe10d9a6306ce1fa5a4a4c058bff160b` | `…/teardown-r2/lab-m3-teardown: OK`, root:root 500, 1 link, 11582782 bytes |

The three leftovers in the stage:

- `revocation-decision.json`, root 600, 1 link, 488 bytes;
- `state/lock`, root 600, 0 bytes;
- `teardown-2043a18de000/lab-m3-teardown`, root 500, 1 link.

**The decision record** was not re-uploaded and `WHAT=decision` was not sent,
as the B.2r table requires. The staged file is the morning's 488-byte root 0600
record. The plan's `revocation_decision` equals, key for key, the local copy
`m3-lab02-teardown-20261119/revocation-decision.json` (sha256 `959743ff…`, 488
bytes). It has exactly the six keys. The byte hash of the lab02 copy was not
re-read in this window: no pinned read-only payload prints it, and none was
improvised. Its size, mode and content (as parsed by the tool) match.

### B.2r step 5: plan and review (11:04:32Z)

- **Payload**: `teardown-run.sh ACTION=plan REVOCATION=not-reached DATABASE=drop`,
  composed `f66dfd71977978e49865cf5a98c30db0915114cbb50f2912752df750459c89b6`.
- **Result**: `qga_exit=0`, binary hash `OK`.
- **Manifest**: written to `state/manifest.json`, **manifest SHA-256
  `102d906d9c401bd2c68bd715d42838b9e1cfdeda69a3b068ecd08cd6c24db29c`**.

| Checklist item ([teardown runbook](../runbooks/m3-lab02-teardown.md#procedure-for-the-reviewed-lab-run) step 4, fresh-cycle B.2) | Plan output | |
| --- | --- | --- |
| allowlist equals the table | steps `01-node-stop` … `12-account-agents-cloud`. That includes `10-archive-00`…`20` (21 moves, in the table's order, with the same targets and classes) and the four anchors. Left in place: `/run/sshd`, PostgreSQL, the object store, release, candidate and kernel inputs | = |
| `install_journal.sha256` prefix `9453a695`, 57 lines, expected `ticket_source` | `9453a6955b88…`, 57 lines, `ticket_source` `/opt/agents-cloud-lab/m3-install-6754ca3c-20261118/node.ticket`, 06:24:15Z–06:28:13Z | = |
| four receipt prefixes | `route-account` `12048bc9…`, `cp-prepare` `25c39b6e…`, `cp-start` `2e6064c6…`, `node-prepare` `38d86803…` | = |
| `control_plane` exactly node `a29b9f46…`, `machines_not_deleted: 0`, every hold 0 | one node `a29b9f46…` pool `lab`, raw state `Validating`, `revoked: false`. 6 machines, `machines_not_deleted: 0`, every reservation, checkpoint, snapshot, publication and transfer count 0. 93 public tables, schema present | = |
| `install_secret_inputs_unhashed` exactly `["/etc/agents-cloud-services/ticket"]` | same | = |
| `database` = H2, `revocation` = H1 | `drop`, `not-reached` | = |
| `revocation_decision` equals the staged record | equal (see above) | = |
| `helper_delegated_cgroup: true`; helper cgroup `…/supervisor`; CP and node `/system.slice/<unit>`, equal to the step-2 observation | `true` (`helper_config_sha256` `fe4f99c0…`). The `services` exe, exe sha, argv, UID/GID and cgroup of all three equal the step-2 observation | = |
| `orphaned_ownership_after_account_removal` empty | `null` | = |

Nothing else was sent to lab02 between the plan and the apply.

### B.2r step 5: apply (11:05:00–11:05:06Z)

- **Payload**: `teardown-run.sh ACTION=apply MANIFEST_SHA=102d906d…`, composed
  `06688db5efc5ca13b9a9b7125309acf298e52318950f5d700a0b478510bc9594`.
- **Result**: one send, `qga_exit=0`, binary hash `OK`. stderr was empty.

The tool's receipt (its own record, not the absence evidence) contains:

| Field | Value |
| --- | --- |
| `manifest_sha256` / `install_journal_sha256` | `102d906d…` / `9453a695…` |
| `revocation` / `node_revoked` | `not-reached` / `false` |
| `stopped_units` | node, helper, network, control plane (in that order) |
| `database_dump` | `state/database.dump`, sha256 `45bce15c6862a5bac5d6fde6ba450666c24bdf2b0918aa51e80b868214c3b139`, 556,900 bytes, `pg_restore --list` sha256 `74c65de6…`, 93 tables, 93 `TABLE DATA` |
| `database` / `database_present` | `drop` / `false` (database `ac_m3_fc288b41952c` and role `ac_m3_1bb86ccdff71` dropped after the verified dump) |
| sshd | `sshd_reloaded: true`, `sshd_other_accounts_unchanged: true` |
| `archived` | 21 entries, each `present: true`, with inventory sha256 prefixes `873f753d`, `0b65df28`, `8d568d7c`, `6509bdcd`, `f510403c`, `324e4b98`, `229af93e`, `e1d4c03a`, `99e051ba`, `a5879d8c`, `706d04e7`, `4ffc671d`, `75d3cd89`, `a7039522`, `f6adc0af`, `0e438aaa`, `6224fbed`, `81a8fecd`, `fcb2c351`, `eab35cd1`, `87cbe517` (steps 10-archive-00…20 in order) |
| `anchors` | the four `…recovery-m3-20261118` anchors |
| `accounts_removed` | `ac-m3-forward`, `agents-cloud-cp`, `agents-cloud` |
| absences | `services_absent`, `install_paths_absent`, `listener_absent`, `forwarding_removed` all `true` |
| other | `forwarding_snapshot` taken on boot `d7a1d856…` (kernel `6.8.0-149-generic`, `all/forwarding 0` after the rollback). `left_in_place` `/run/sshd`. `unrelated_running_services_added: []`. `independent_observation: required` |

### B.3 independent observation (11:05:16Z) and parent comparison

- **Payload**: `teardown-observe.sh DB=drop`, composed
  `8c6920ef03b0aa2fbf561561d10d6722189fb44add6d67cf59970b6b0e7936c5`.
- **Result**: `qga_exit=0`, boot `d7a1d856…`.

| Runbook pass item | Observed | |
| --- | --- | --- |
| `absent_failures=0` | `absent_failures=0` | = |
| four units `not-found`/`inactive` | CP, node, helper, network: `LoadState=not-found`, `ActiveState=inactive` | = |
| no 18443 listener | none | = |
| paths absent | all 19 listed paths `absent`, including `/run/agents-cloud-helper` and `/run/user/999` | = |
| four anchors root 0700 | `root:root 700` ×4 | = |
| no account or group for the three names or IDs 999/987/61002 | nothing printed | = |
| `ip_forward=0`, empty nft ruleset, 0 iptables rules, no `ac*` namespace | `ip_forward=0`, `iptables_rules=0`, empty ruleset, no namespace | = |
| `sshd_t_ok` | `sshd_t_ok`. `sshd -T` sha256 `3c0ae89a…` | = |
| database listing matches H2 (drop: nothing) | no `ac_m3_*` database listed | = |
| dump hash equals the receipt | `45bce15c…` = the receipt; `dump_table_data=93` | = |
| object store and PostgreSQL main PIDs equal the plan's | object store `MainPID=1011` (= step 2). PostgreSQL `postgresql@16-main.service` `MainPID=878`; see the note after this table | = |
| `/run/sshd` present, `/run/user/999` absent | `drwxr-xr-x root root /run/sshd` (Nov 18 06:24); `/run/user/999` absent | = |
| `no_vmm` | `no_vmm` | = |

**PostgreSQL PID.** The plan's PostgreSQL PID is bound in the private
manifest. The tool's guard re-checked it as unchanged before every mutating
step, and the receipt lists `unrelated_running_services_added: []`. No earlier
public observation in this cycle prints the PostgreSQL PID, so 878 is recorded
here as the post-teardown value.

The parent comparison ran `go run ./cmd/lab-m3-teardown parent-compare` from
`git archive fefb1350` in `golang:1.27.3`, with `parent-after.json` sha256
`a67f518d…`:

```json
{"before_sha256":"7fe0589d89c13e765ad1302cf892958385f3649d236eb071c05e1912d0b8b8e0","after_sha256":"a67f518de86775430f43132a1cf97e954d4cfb0209802ff47a1ab8aacf6c1146","before_observed_at":"2026-11-19T11:02:29.720069+00:00","after_observed_at":"2026-11-19T11:05:27.264672+00:00","equal_except_observed_at":true}
```

**B.3 passes.**

### Mac cleanup (11:06Z)

The 18 November task key (`m3-forward-key` and `.pub`), `m3-guest-known-hosts`
and `task-guest-ssh.conf` were moved with `mv -n`, not deleted, from
`$I0/private` into the new 0700
`~/.local/share/agents-cloud-tools/m3-lab02-install-20261118-retired/`. None of
the four remain in `$I0/private`.

The passwords, sessions, token and ticket copies stay in `$I0/private`. H3 =
`retain` applies to the lab02 anchors, and nothing was purged.

### State left

- **lab02**:
  - Present: PostgreSQL (PID 878), the object store (PID 1011, untouched), the
    old release `release-m3-f0544afa-20261117` and candidate
    `candidate-bXdzgpYY`, the d03d anchors, the four new M3 anchors, `/run/sshd`
    and the pre-existing GID-61002 `/run` entries (now unmapped).
  - The stage `/opt/agents-cloud-lab/m3-teardown-20261118/` holds:
    - `teardown-2043a18de000/` (never run);
    - `teardown-r2/lab-m3-teardown`;
    - `revocation-decision.json`;
    - `state/`: lock, `manifest.json`, step records, `database.dump` (0400)
      and the receipt.
  - Node `a29b9f46…` was never revoked. Its archived identity is in a
    root-only anchor, and the database that held its row is dropped (the dump
    keeps it).
- **Mac**: the 18 November tunnel is closed, and the task SSH material is
  retired as above.

### What this does not establish

- The tool's receipt is not the absence evidence. The B.3 observation and the
  parent comparison are.
- M1 revocation stays **open**: H1 = `not-reached` on the old node. It is to be
  proved on the fresh node (F, step C; H7 not given).
- H3 = `retain`: the archived secrets in the four anchors stay, and no purge
  tool exists.
- Nothing in `docs/implementation-tracker.md` is updated.
