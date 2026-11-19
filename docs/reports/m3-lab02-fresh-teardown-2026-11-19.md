# M3 lab02 fresh cycle, phase B: step-4 teardown STOPPED (plan refused)

19 November 2026, 09:02–09:11 UTC. Phases A and B of
[the fresh-cycle runbook](../runbooks/m3-lab02-fresh-cycle.md), following
[the teardown runbook](../runbooks/m3-lab02-teardown.md), against the 18 November
installation (release `f0544afa`, node `a29b9f4691c8a799a6e3359ac8bf3351`).

**Outcome: B STOPPED at B.2.** The read-only `plan` of `lab-m3-teardown`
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
