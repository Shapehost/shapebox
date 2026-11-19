# M3 lab02 fresh cycle, phase B: step-4 teardown STOPPED (plan refused; B.2r stopped at the cgroup observation)

19 November 2026, 09:02–09:11 UTC. Phases A and B of
[the fresh-cycle runbook](../runbooks/m3-lab02-fresh-cycle.md), following
[the teardown runbook](../runbooks/m3-lab02-teardown.md), against the 18 November
installation (release `f0544afa`, node `a29b9f4691c8a799a6e3359ac8bf3351`).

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
