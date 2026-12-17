# Lab02 M3 fresh cycle: teardown, new release, fresh install, step-3 rerun, M1 B and C

Status: **reviewed source only; not run.** This runbook turns the next lab02
sequence into one ordered, checkable procedure for a lab-operator delegate. It
covers:

- **A.** pre-checks;
- **B.** the [step-4 teardown](m3-lab02-teardown.md) of the persistent M3
  installation from 18 November (release `f0544afa`, node `a29b9f46…`);
- **C.** a new signed lab release, its guest agent and a new desktop candidate;
- **D.** a fresh installation from that release with the
  [installation tool](m3-lab02-installation.md);
- **E.** the M3 step-3 rerun on the fresh installation;
- **F.** persistent M1 follow-on B (live machine across restarts) and step C
  (node revocation);
- **G.** evidence and reports.

It decides nothing that belongs to a human. Every such decision is an explicit
input (**H1–H7**, below). Where a value only exists after a build (artifact
hashes, IDs), the step says exactly which command prints it and where it goes.

Do not edit `docs/implementation-tracker.md`. Do not touch lab01, the witness
endpoint or the parent beyond the SSH jump and the read-only `parent-observe.py`.
Never reboot lab02 in this sequence.

## What the new release must contain

The release source commit `REV` is one reviewed commit of
`codex/network-retention-integration` that contains all of these merges. Check
with `git merge-base --is-ancestor <merge> $REV` for each one:

| PR | Merge | Why it matters here |
| --- | --- | --- |
| #407 relay rotation continuity | `bf5a3752` | make-before-break relays; typed `503 node_relay_reconnecting` and idempotent client retries |
| #410 guest network limits | `19d82574` | default per-guest limits on `restricted_ipv4_egress`; the desktop shape (`35861c6a…`) is unchanged and gets the defaults |
| #434 guest exec jobs | `8e1c13cc` | migration 0066, CP/node/helper job routes, guest protocol v2; needs the rebuilt guest agent in the image |
| #440 typed close reasons | `74fb93ca` | every desktop, terminal and file-stream close carries a code and reason (rerun 8 failed with an untyped close) |
| #442 relay fair shares | `d8d94835` | node `relay_project_percent` (default 50); typed `4429 capacity` |
| #444 lock-free relay identity | `0ef22cd9` | terminal relay no longer waits for `c.mu` per request (rerun-8 cause) |
| #451 node-agent lock holds (F3, F4: `Heartbeat` held `c.mu` across `qualifyLocked`) | `f2c45c73` (PR [#451](https://github.com/Shapehost/shapebox/pull/451), merged after its independent review) | removes the remaining ≤150 s client-lock stall during qualification renewal ([observation](../reports/m3-rerun8-terminal-observation-2026-11-19.md#effect-on-the-plan)); also fixes a #407 regression: the terminal relay did not reconnect after a gateway drop until the next rotation, so without it the B restarts (`m1-restart-cp.sh`) would leave terminals down |

The teardown cgroup fix (P-2b) was reviewed and merged as
`fefb13505019fdd87b7539386129ed80f993a8a8` (PR [#460](https://github.com/Shapehost/shapebox/pull/460), head
`f813b25f` after its review fixes). Its pins PR filled the r2 binary pin in B.1
(`2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e`, two byte-identical builds of that merge
commit) and the changed file rows.

PR #451 was reviewed and merged as `f2c45c73f92d67c8c6d9ae6fc129b0c11ccff786`; that
merge commit replaced the `<NODE_LOCK_FIX_MERGE>` placeholder of the first
revision of this runbook. Do not build a release without it, and do not build
from #451's branch head.

Teardown revision r3 (P-9) merged as
`b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be` (PR #474, head `af32f26a` after its review fixes); its pins PR filled the
r3 binary pin (`ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059`, two byte-identical builds of that merge commit) and the
`teardown-fc2-*.sh` and test-file rows.

The operator runs `scripts/lab` files from a clean checkout `K`:

- phases A–C: any integration commit at or after the P-2 pins merge (the
  payloads below are then pinned);
- phases D–F: `OPS`, a commit at or after the pins merge that follows the
  install-tool pin PR (P-7). `OPS` must also satisfy
  `git diff --quiet $REV $OPS -- internal/httpapi`: `memory_probe.py` serves the
  dashboard from the checkout, so the probe must see the same dashboard that
  the release's control plane serves.

## Human inputs (decide before the phase that needs them)

The delegate records each answer verbatim in the phase's report and stops if
one is missing.

| ID | Decision | Needed by | Form of the answer |
| --- | --- | --- | --- |
| **H1** | Teardown revocation path: `revoked` (revoke node `a29b9f46…` now, with the raw `vmctl user node-revoke` of the teardown runbook) or `not-reached` (tear down without revocation; M1 revocation stays open for the old node and is proved on the fresh node in F/C) | B | `revoked` or `not-reached`. For `not-reached`, also the decision record's `reason`, `decided_by` and `reference` strings (written to `revocation-decision.json` exactly as in [the teardown runbook](m3-lab02-teardown.md#preconditions-before-staging-the-tool)) |
| **H2** | Old database `ac_m3_fc288b41952c`: `keep` (the tool's default; evidence stays queryable, a stale login role stays on the shared PostgreSQL) or `drop` (after the verified dump) | B | `keep` or `drop`, stated explicitly (the payload has no default). Consequence of `keep`: two `ac_m3_*` databases exist after D, so `observe-terminal.sh` (if a terminal diagnosis is needed in E) must be sent with `DB=<database.name of the new cp-prepare receipt>`; without `DB` it refuses (it then requires exactly one) |
| **H3** | Purge of the archived secrets in the four teardown anchors (server CA key, execution key, node issuer and identity, database URL, ticket copies) | after B; does not block C–F | `retain` or `purge`, recorded as given (if no answer was given, record "not decided": the anchors stay as the teardown left them). The teardown takes no H3 input. For the 18 November anchors H3 = `retain`; the 19 November anchors have their own purge tool and section, [Purge archived secrets (H3′)](#purge-archived-secrets-h3-the-19-november-installation), which never touches the 18 November anchors |
| **H4** | The release source commit `REV` and its version `v0.0.0-lab+m3.<REV8>` | C | a full 40-hex commit that passes the merge checks above |
| **H5** | Node `relay_project_percent` for the fresh install | P-7 (install-tool pin PR) | **Recommended: `50`, written explicitly.** See [D.0](#d0-node-configuration-relay_project_percent) |
| **H6** | Approval of each pin PR (P-2, P-7) and of each lab window (B, C, D, E) | each phase | review approval on the PR; window approval in the task brief |
| **H7** | Go-ahead for step C (irreversible node revocation of the **fresh** node) | F step C | explicit "revoke `<new node ID>`" in writing, after B's `b.result` is `pass` |

## Gates that still apply after #407 (answer to "no rotation gate needed?")

**Not confirmed. Keep the post-rotation start slot.** #407 fixes the rerun-3
failure mode: a `prepare` or ticket request in flight during a certificate
rotation no longer hangs for the CP's 15 s deadline; it completes on the
draining connection or gets a typed `503 node_relay_reconnecting` that the
dashboard, vmctl and the user client retry. But by design
([report](../reports/relay-rotation-continuity-2026-11-18.md#idempotent-retries-in-clients)),
desktop and file streams that are **already open** stay on the old connection
and close when the old certificate is retired: after the stream ends, or at the
2-minute drain bound. A rotation during the adapter's desktop sequence (control,
41 s renewal, reconnect, viewer, revocation) would still close the operator's
stream and fail the run. Node certificates still live 1 h and rotate about every
45 min. `run.sh` also enforces the slot unconditionally (`operator_config.py
--helper start`); there is no switch to disable it.

| Gate | After the fresh install | Enforced by |
| --- | --- | --- |
| Post-rotation start slot (60..900 s after a rotation, end ≥ 600 s before the next) | **still required** (open streams end ≤ 2 min after a rotation) | `run.sh` (reviewed values `900 + 900 + 600`) |
| Colima memory headroom (3 × 60 s, ≥ 2048 MiB, PSI `full avg10` 0, `some avg60` < 1.00) | required | `gate-watch.sh` → `gate.passed`, checked by `run.sh` |
| Mac power state (AC, lid open or clamshell with external display, full wake, no sleep in the last 30 min) | required (rerun-8 finding 3) | [A.1](#a1-mac-power-state) (manual) |
| Mac `127.0.0.1:18443` free before the tunnel | required (rerun-7 cause) | [A.2](#a2-port-18443) (manual) |
| Sessions younger than their 10 h absolute lifetime | required | re-login (E.3) |
| Qualification-renewal stall (F4) | not a gate once `f2c45c73` (#451) is deployed; until then it is the residual rerun-8 risk | P-1 |

The typed close codes from #440 are now visible to the adapter's failure record
and screenshot through the dashboard status text. They change no gate. Classify
a failure by the code and reason ([table](../operator/stream-close-reasons.md)):
`4409 attachment_busy`, `4429 capacity`, `4503 node_unavailable`,
`4422 session_unavailable` (a terminal `uncertain` outcome) or `4412
generation_mismatch`.

## What is built where

| Artifact | Built where | How | Pinned by |
| --- | --- | --- | --- |
| Signed lab release `v0.0.0-lab+m3.<REV8>` (archive, manifest, signature, companion `vmctl`; inside: `control-plane`, `control-plane-recovery`, `guest-agent`, `node-agent`, `vmctl`, unit, sysusers, SBOMs) | **Mac, inside one disposable `--network none` `golang:1.27.3` container**, from a git pack of exactly `REV` and a module cache downloaded beforehand | `release-build` (built in the same container) with the container's Go 1.27.3, twice, byte-identical (C.1) | archive and manifest SHA-256 from the build, re-verified on lab02 by `release-verify.sh` |
| Disposable release signing key (Ed25519 PKCS8) | generated, used and discarded inside that same build container (OpenSSL 3.5); only the public key leaves it | `openssl genpkey` (C.1). **Lab-only test key; not a production release** | public key SHA-256 |
| Guest agent for the image | none separately: the release's own `bin/guest-agent` (static, `CGO_ENABLED=0`) | taken from the verified extraction on lab02 (C.4) | the signed manifest's `bin/guest-agent` value |
| Mac `vmctl-darwin` (runner, helpers) | Mac, from the detached worktree at `REV`, darwin Go 1.27.3 toolchain (no key involved) | `go build -trimpath` twice, byte-identical (C.1) | `VMCTL_SHA256` in `operator.conf` and the runner config |
| Desktop candidate (`root.ext4`, `data.ext4`, manifest) | **lab02 only**: the builder refuses any other host, needs root, 12 GiB free, 4 GiB RAM and the pinned Ubuntu snapshot | `build-desktop-rootfs.sh` (`ddb49fc2…`, unchanged since `1801d2a0`) via `desktop-build.sh` (C.4) | values printed by `candidate-verify.sh` |
| Minimal Linux rootfs (`build-linux-rootfs.sh`) | not built in this sequence | M3 uses only the `linux-desktop` template. Rebuild it with the new agent before any workflow that uses the minimal image (deferred) | — |
| Android rootfs | not needed | raw exec and jobs are refused for Android | — |
| Kernel `vmlinux-6.1.155`, Firecracker/jailer v1.16.0 | unchanged on lab02 | — | install-tool pins `e20e46d0…`, `9b15fcdc…`, `86314fcb…` |
| Step-4 teardown binary `lab-m3-teardown`, revision r2 (accepts the helper's delegated `supervisor` cgroup) | Mac, disposable `golang:1.27.3` container, `git archive fefb13505019fdd87b7539386129ed80f993a8a8` | B.1 | `2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e` (two byte-identical builds of the merge commit). The `2043a18d` binary `421c981e…` refused the plan on 19 November and is not used again |
| Step-4 teardown binary `lab-m3-teardown`, revision r3 (the 19 November installation: receipt-bound CP account, revoked node unit down, fresh tool and inputs) | Mac, disposable `golang:1.27.3` container, `git archive b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be`, twice | [Fresh-cycle 2 teardown](#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3), step 4 | `ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059` (P-9) |
| Artifact policy, node capacity, project quota, template | CP API over the tunnel | `vmctl user …-register/-set` (D.7) | the returned IDs |

## Blocking prerequisites

| ID | Prerequisite | Who |
| --- | --- | --- |
| P-1 | Node-agent lock fix PR [#451](https://github.com/Shapehost/shapebox/pull/451) reviewed and merged (done: `f2c45c73`) | independent review, then merge |
| P-2 | This runbook's PR merged, and a pins PR that replaces each `<pinned at merge>` in [the pin table](#pins-of-the-committed-fresh-cycle-files) with the merged file's SHA-256 (done: PR #454, merge `d717e0a3`) | review, then delegate |
| P-2b | The teardown cgroup fix ([report](../reports/m3-lab02-fresh-teardown-2026-11-19.md#cause-from-source)) merged as `fefb13505019fdd87b7539386129ed80f993a8a8`, and its pins PR (done): the r2 binary SHA-256 built from that merge commit replaces `<pinned at merge>` in `TEARDOWN_SHA=` of `teardown-stage.sh` and `teardown-run.sh`, in [B.1](#b1-build-the-teardown-binary-mac-docker) and in [the teardown runbook](m3-lab02-teardown.md#procedure-for-the-reviewed-lab-run); then the file rows of the pin tables (here and the `observe-service-cgroups.sh` row in [m3-loopback-origin](m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)) | independent review, then delegate |
| P-2c | The object-store observation fix ([report](../reports/m3-lab02-fresh-teardown-2026-11-19.md#object-store-provenance-and-the-corrected-observation)) merged as `19c343e865113946a0c1fd152bb836ef6075d53a` (PR #463): `observe-service-cgroups.sh` counts only the r2 tool's `ownedCgroups` and prints the object store separately ([B.2r step 2](#b2r-rerun-after-the-refused-19-november-plan)); then a pins PR (done) that replaces `<pinned at merge>` in its row (`53d38607…`) and the operator test file's row (`3f3b61d1…`) in [m3-loopback-origin](m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins). The teardown binary is unchanged (r2, `2c67f6f2…`) | independent review, then delegate |
| P-3 | H1 and H2 answered | human |
| P-4 | Release built (C.1) from `REV` (H4) | delegate |
| P-5 | Teardown applied and independently observed (B) | delegate |
| P-6 | Candidate built and verified on lab02 (C.2–C.5) | delegate |
| P-7 | **Install-tool pin PR**: `scripts/lab/m3_lab02_install.py`, its tests and the installation runbook bound to the outputs of P-4 and P-6 and to H5 ([exact change list](#p-7-the-install-tool-pin-pr)), reviewed and merged; then a pins PR that records the tool's SHA-256 (done: PR #466 merged as `990e7a1efaa91c1cad7d3a58cf16106dc5609983`; `TOOL_SHA` `f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee`) | delegate drafts, independent review |
| P-8 | Fresh installation Ready (D) | delegate |
| P-9 | Fresh-cycle 2 teardown (r3, [section](#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3)) merged as `b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be`, then a pins PR that fills r3's binary SHA-256 (two byte-identical builds of that merge commit) into `TEARDOWN_SHA=` of `teardown-fc2-stage.sh` and `teardown-fc2-run.sh` and into that section, and replaces `<pinned at merge>` in their rows and the test file's row of [the pin table](#pins-of-the-committed-fresh-cycle-files) | independent review, then delegate |

Phase E needs P-8. Phase F needs a passing E. The release can be built (C.1) as
soon as P-1 and H4 exist, in parallel with B, because it touches only the Mac.

## Conventions for every phase

Run every command block in `/bin/bash`, not zsh (zsh does not word-split flag
arrays and reads `$X:path` as a history modifier). Run every lab02 and parent
command outside any network sandbox (a sandboxed `ssh` reports "No route to
host"). Use absolute paths everywhere.

```bash
TOOLS=$HOME/.local/share/agents-cloud-tools
Q=$TOOLS/fresh-m0-02-33oqxraz/qga.py      # UUID-pinned QGA runner, sha256 47478b0b…
U=$TOOLS/fresh-m0-02-33oqxraz/upload.py   # QGA file upload, sha256 e0832e63… (targets under /opt/agents-cloud-lab/ only)
PO=$TOOLS/parent-observe.py               # parent collector, sha256 9c2fc155…
K=<absolute path of the phase's clean checkout (see above)>   # git status --porcelain --ignored is empty
X=$K/scripts/lab/m3_lab02_fresh
DAY=<YYYYMMDD, UTC day the phase starts>
# compose <out.sh> <payload> KEY=VALUE...: prepend the assignments, print the composed hash.
compose() { local out=$1 p=$2; shift 2; ( umask 077; { printf '%s\n' "$@"; cat "$p"; } > "$out" ); shasum -a 256 "$out"; }
# send <evidence-dir> <composed.sh>: one QGA call; the evidence dir must not exist yet.
send() { /usr/bin/python3 "$Q" "$1" < "$2"; echo "qga_exit=$?"; }
```

Before the first use in a phase, check `shasum -a 256` of `qga.py`, `upload.py`
and `parent-observe.py` against the values above, and of every payload and
helper under `$X` and `$K/scripts/lab/m3_lab02_qga` against [the pin
tables](#pins-of-the-committed-fresh-cycle-files). A mismatch stops the phase.

**Stop conditions that apply everywhere.** Stop, keep every file, and report,
when any of these happens:

- a payload exits non-zero, or prints `refused:`, `check_FAILED`,
  `UNEXPECTED_ACCEPT` or `*_FAILED`;
- lab02's boot ID is not `d7a1d856-0f6c-4926-9782-064907e41b68`, or
  `/var/run/reboot-required` exists;
- the parent comparison is not equal;
- a pin, hash or ID differs from the value recorded earlier in the same phase;
- a product command's outcome is uncertain (timeout, transport error).

Never retry a mutating payload, never delete a path to make a step pass and
never send a payload that is not committed and pinned.

**Allowance: another project's parent change (from the [#469](https://github.com/Shapehost/shapebox/pull/469)
review).** Other projects run Docker work on the parent. In phase D's
comparison, another project's `askio-close06-f3-{h,i}-pg` containers appeared
and the firewall hash changed with them; the operator continued, and the
coordinator accepted that as a deviation and asked for this allowance
([rerun 9, finding 1](../reports/m3-lab02-step3-rerun9-2026-11-19.md#findings-for-review)).
A parent comparison that is not equal does not stop a phase of an installed
run (D, E or F) only when every one of these holds:

- each added or removed container or systemd service carries a name of
  another project. None is an agents-cloud, lab01 or lab02 unit, and none is a
  lab-host test run's `<run>-pg` or `<run>-go` container;
- apart from those names, the only difference is the firewall hash, and it
  changed in the same interval as those containers appeared or went (Docker
  publishes their ports);
- lab01's `vm_uuid` is equal, and lab02 passed this phase's own checks;
- this task sent the parent nothing but the read-only collector and SSH jumps.

Record the names, the interval and both firewall hashes in the report, and list
the delta under findings for the reviewer, who confirms or rejects the
attribution. Attribution here rests on names only: `parent-observe.py` does not
print a rule-level firewall diff. Any other difference stops the phase as
above. This allowance covers this runbook only; it does not change the parent
rule of any other runbook, and it does not apply to the teardowns (B and
fresh-cycle 2), whose own comparison text applies.

## A. Pre-checks (before each lab window)

### A.1 Mac power state

```bash
pmset -g batt | head -1                    # must read: Now drawing from 'AC Power'
ioreg -r -k AppleClamshellState -d 1 | grep -E '"AppleClamshell(State|CausesSleep)"'
#   pass: AppleClamshellState = No (lid open), or
#         AppleClamshellState = Yes AND AppleClamshellCausesSleep = No (external display)
pmset -g systemstate                       # capabilities must include Graphics (full wake; rerun 8 read "CPU Network")
pmset -g log | grep -E '^[0-9-]+ [0-9:]+ [+-][0-9]+ (Sleep|DarkWake|Wake) ' | tail -5
#   pass: the newest Sleep or DarkWake line is more than 30 minutes old
```

If all pass, keep the Mac awake for the window only, with a hard bound equal to
the window's planned length in seconds (`WINDOW_S`, at most 14400):

```bash
caffeinate -dims -t "$WINDOW_S" & echo "caffeinate_pid=$!"
pmset -g assertions | grep -E 'caffeinate|PreventUserIdleSystemSleep|PreventSystemSleep'
```

`caffeinate` changes no `pmset` setting. It holds power assertions only while it
runs: `-i` idle sleep, `-s` system sleep (on AC only), `-m` disk sleep and `-d`
display sleep (the display stays on for the window; rerun 8 lost full wake).
It does not keep a closed lid awake without an external display. At the end of
the window, `kill <caffeinate_pid>`; `-t` ends it anyway if the kill is
forgotten. Check `pmset -g assertions` no longer lists it; the user's own power
settings then apply again unchanged. Record the start, the end and `WINDOW_S`.
If any check fails, do not start the window. Lid and display are a human
action.

### A.2 Port 18443

```bash
lsof -nP -iTCP:18443 -sTCP:LISTEN; echo "lsof_exit=$?"   # pass: no output, lsof_exit=1
```

If another process listens, do not stop it. Wait or report.

### A.3 Docker

Phases B.1, B.3 (parent comparison), C.1, E and the tests use Docker. Cap each
container at `--memory 2600m`. For phase E the reviewed `gate-watch.sh` is the
memory gate.

The coordinator's lab-gate status file (named in the task brief) tells other
agents whether they may start Docker work. While a lab operator is active it is
**closed**: the operator writes `closed: <phase> in progress (<UTC>)` to it at
the start of its window and `open: <outcome> (<UTC>)` at the end, as the brief
says. The operator's own Docker runs inside its window (B.1, the B.3 parent
comparison, C.1, E) are exempt from that hold and run while the file reads the
operator's own `closed:` line. Every other Docker run, including test runs
outside an operator window, needs the file to begin with `open`. If the file
reads `closed` with a hold that is not the operator's own, the operator does
not start Docker work and reports. (The 19 November operator followed the
brief and ran B.1, the parent comparison and C.1 under its own hold; [gate file
note](../reports/m3-lab02-fresh-teardown-2026-11-19.md#gate-file-note).)

### A.4 lab02 and parent baseline (read-only)

```bash
E=$TOOLS/m3-lab02-teardown-$DAY; mkdir -m 0700 "$E"
/usr/bin/python3 "$PO" "$E/parent-before.json"
compose "$E/observe-0.sh" "$K/scripts/lab/m3_lab02_qga/observe-state.sh"
send "$E/observe-0" "$E/observe-0.sh"
```

Expect boot `d7a1d856…`, no `reboot-required`, CP/helper/node active,
`no_vmm`, 0 established SSH sessions and `identity.json` naming
`a29b9f4691c8a799a6e3359ac8bf3351`. Compare the node ID inside
`identity.json`, not its hash: the agent rewrites it on every heartbeat.

## B. Step-4 teardown of the 18 November installation

Authoritative procedure: [m3-lab02-teardown.md](m3-lab02-teardown.md). This
section adds the exact inputs. Needs P-2 and P-3.

### B.0 Workload and node preconditions (over the old tunnel)

The old sessions have expired. Reopen the old tunnel and log in as the
administrator only:

```bash
I0=$TOOLS/m3-lab02-install-20261118
lsof -nP -iTCP:18443 -sTCP:LISTEN || true          # must be empty first
"$X/tunnel-supervisor.sh" "$I0" teardown-$DAY &     # committed supervisor; $I0 has the 0700/0600 layout it requires
V0=$TOOLS/m3-release-f0544afa-20261117/tools/vmctl-darwin   # 891e5325…
C0=(--origin https://127.0.0.1:18443 --ca-file "$I0/private/server-ca.pem" --state-dir "$I0/private/state-admin")
"$V0" user login "${C0[@]}" --email m3-admin@lab02.agents-cloud.test --password-stdin < "$I0/private/admin.password"
"$V0" user nodes "${C0[@]}" > "$E/nodes-before.json"
"$V0" user node-maintenance-plan "${C0[@]}" --node a29b9f4691c8a799a6e3359ac8bf3351 > "$E/plan-before.json"
"$V0" user machines --origin https://127.0.0.1:18443 --ca-file "$I0/private/server-ca.pem" \
  --state-dir "$I0/private/state-admin" --project ab2792698d2f9fd4445f7d2de51f8351 > "$E/machines-before.json"
```

Pass: every machine `deleted`; the plan shows `machines: []`,
`runtime_drained: true`, `retained_disks: 0`. If H1 = `revoked`, now run
exactly once, then confirm `Revoked` in `user nodes`:

```bash
"$V0" user node-revoke "${C0[@]}" --node a29b9f4691c8a799a6e3359ac8bf3351 --confirm a29b9f4691c8a799a6e3359ac8bf3351
"$V0" user nodes "${C0[@]}" > "$E/nodes-revoked.json"
```

Then close the tunnel: kill the supervisor PID recorded in
`$I0/tunnel-teardown-$DAY.jsonl` (`supervisor_pid`), wait 20 s, check that
`lsof` shows no 18443 listener, and send the pinned `observe-tunnel-closed.sh`:

```bash
compose "$E/tunnel-closed.sh" "$K/scripts/lab/m3_lab02_qga/observe-tunnel-closed.sh"; send "$E/tunnel-closed" "$E/tunnel-closed.sh"
```

Expect 0 established SSH sessions, `no_forward_procs` and no `/run/user/999`.
The teardown plan refuses otherwise.

### B.1 Build the teardown binary (Mac, Docker)

Build revision r2: the teardown with the helper cgroup fix, from the full
40-hex merge commit `fefb13505019fdd87b7539386129ed80f993a8a8` (PR #460, P-2b). Both
`teardown-stage.sh WHAT=binary` and `teardown-run.sh` carry the hash below.

```bash
git -C "$K" archive fefb13505019fdd87b7539386129ed80f993a8a8 | docker run -i --rm --memory 2600m golang:1.27.3 sh -c \
  'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
   go build -trimpath -buildvcs=false -o /tmp/lab-m3-teardown ./cmd/lab-m3-teardown && cat /tmp/lab-m3-teardown' > "$E/lab-m3-teardown"
shasum -a 256 "$E/lab-m3-teardown"   # must be 2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e
```

A different hash stops the phase. Do not build from another revision, and
never stage the `2043a18d` binary (`421c981e…`) again: it refuses every plan
while the helper runs.

### B.2 Stage, plan, review, apply

**After the refused 19 November plan, go to [B.2r](#b2r-rerun-after-the-refused-19-november-plan)
instead of the first block below.** The first block is for a stage that does
not exist yet.

```bash
compose "$E/stage-dirs.sh" "$X/teardown-stage.sh" WHAT=dirs;   send "$E/stage-dirs" "$E/stage-dirs.sh"
/usr/bin/python3 "$U" "$E/lab-m3-teardown" /opt/agents-cloud-lab/m3-teardown-20261118/teardown-r2/lab-m3-teardown
compose "$E/stage-binary.sh" "$X/teardown-stage.sh" WHAT=binary; send "$E/stage-binary" "$E/stage-binary.sh"
```

Only for H1 = `not-reached`: write the decision record locally (`umask 077`),
with exactly the keys and the strings from H1:

```bash
( umask 077; /usr/bin/python3 -c 'import json,sys
print(json.dumps({"version":1,"node_id":"a29b9f4691c8a799a6e3359ac8bf3351","decision":"teardown_without_revocation",
 "reason":sys.argv[1],"decided_by":sys.argv[2],"reference":sys.argv[3]}))' "<H1 reason>" "<H1 decided_by>" "<H1 reference>" > "$E/revocation-decision.json" )
/usr/bin/python3 "$U" "$E/revocation-decision.json" /opt/agents-cloud-lab/m3-teardown-20261118/revocation-decision.json
compose "$E/stage-decision.sh" "$X/teardown-stage.sh" WHAT=decision; send "$E/stage-decision" "$E/stage-decision.sh"
```

Plan (read-only; it writes the private manifest under `state/`):

```bash
compose "$E/plan.sh" "$X/teardown-run.sh" ACTION=plan REVOCATION=<H1> DATABASE=<H2>
send "$E/plan" "$E/plan.sh"
```

Review the plan output against [the teardown runbook's
checklist](m3-lab02-teardown.md#procedure-for-the-reviewed-lab-run) (step 4):
the allowlist, `install_journal.sha256` prefix `9453a695` with 57 lines, the
four receipt prefixes, `control_plane` with exactly node `a29b9f46…`,
`machines_not_deleted: 0` and every hold `0`,
`install_secret_inputs_unhashed` exactly `["/etc/agents-cloud-services/ticket"]`,
and `database`/`revocation` equal to H2/H1. Also check
`helper_delegated_cgroup: true` and `services` with the helper cgroup
`/system.slice/agents-cloud-helper.service/supervisor` and the CP and node
cgroups `/system.slice/<unit>`, equal to the B.2r observation. An empty
`orphaned_ownership_after_account_removal` is expected. Record the printed
manifest SHA-256. Any difference stops the phase. A refused plan can be repeated
only after the cause is resolved and reviewed.

**Between plan and apply, send nothing else to lab02.** A new path under
`/opt/agents-cloud-lab` or `/var/lib/agents-cloud` would make apply refuse.

```bash
compose "$E/apply.sh" "$X/teardown-run.sh" ACTION=apply MANIFEST_SHA=<reviewed manifest sha256>
send "$E/apply" "$E/apply.sh"
```

An interrupted or refused apply: follow [Interruption](m3-lab02-teardown.md#interruption)
exactly (re-send the same composed `apply.sh` only for an interruption, never
after a refusal without review).

### B.2r Rerun after the refused 19 November plan

On 19 November the plan of the `2043a18d` binary refused before it wrote a
manifest ([report](../reports/m3-lab02-fresh-teardown-2026-11-19.md)). Nothing on
lab02 changed. The stage `/opt/agents-cloud-lab/m3-teardown-20261118/` (root
`0700`) still holds exactly:

- `teardown-2043a18de000/lab-m3-teardown`, the refused binary (root `0500`);
- `revocation-decision.json` (root `0600`, sha256 `959743ff…`, the H1 =
  `not-reached` record);
- `state/`, root `0700`, holding only the empty root `0600` `lock` that the
  refused plan created.

How each leftover is handled:

| Leftover | Rule |
| --- | --- |
| `state/` and `state/lock` | **Kept.** The tool accepts them: `prepareState` reuses an existing root `0700` `state/`, `lock()` reopens an existing empty root `0600` single-link `lock`, and a plan refuses only if `manifest.json`, `steps`, the dump or `complete.json` exist. `TestPlanRepeatsOnRefusedPlanLeftovers` runs exactly this sequence. Do not delete or recreate them |
| `teardown-2043a18de000/` | **Kept, never run.** It is outside the allowlist and the guarded listings. `teardown-run.sh` names only `teardown-r2/` |
| `revocation-decision.json` | **Kept, not re-uploaded.** The plan reads it as before; its `revocation_decision` output must equal the record above |
| `teardown-stage.sh WHAT=dirs` | **Not sent.** It refuses an existing stage. `WHAT=bindir` adds `teardown-r2/` instead |

`WHAT=bindir` refuses unless the stage is exactly that: root `0700`, only those
three entries (each optional), `teardown-2043a18de000/` a root `0700` directory
holding only `lab-m3-teardown` (root `0500`, one link; it is neither read nor
run), the decision record a root `0600` single-link file, and `state/` holding
nothing but the empty lock. Every name is compared whole, so a name with a space,
newline or glob character is refused. A stage with anything else (for example a
manifest) means a plan got further than the refusal; stop and report.

1. Re-run [A.1–A.4](#a-pre-checks-before-each-lab-window) and [B.0](#b0-workload-and-node-preconditions-over-the-old-tunnel)
   for the new window (the node and machine checks, then the closed tunnel).
2. **Confirm the cause, read-only, before re-planning.** Send the pinned
   `observe-service-cgroups.sh` (no prepended values):

   ```bash
   compose "$E/observe-cgroups.sh" "$K/scripts/lab/m3_lab02_qga/observe-service-cgroups.sh"
   send "$E/observe-cgroups" "$E/observe-cgroups.sh"
   ```

   Expected, matching the r2 tool:

   - helper: `MainPID` the running helper (40035 on 19 November, `NRestarts=0`),
     `ControlGroup=/system.slice/agents-cloud-helper.service`,
     `main_proc_cgroup=0::/system.slice/agents-cloud-helper.service/supervisor;`,
     `Uid: 0 0 0 0;Gid: 61002 61002 61002 61002;`, `main_cmdline` exactly
     `/opt/agents-cloud-services/releases/5a629e1d…/node-agent helper --config /etc/agents-cloud-services/helper.json`
     and `main_exe_sha256` `5a629e1deb65…`;
   - in the helper's tree: the unit cgroup with `procs_count=0`, the
     `supervisor` leaf with exactly the main PID, and `smoke` and `persistent`
     with `procs_count=0` and no child cgroup;
   - CP and node: `main_proc_cgroup` exactly `0::/system.slice/<unit>`, their
     unit cgroup holding exactly the main PID and no child cgroup; the CP as
     `987` and the node as `61002` (all four IDs); exe `186efc53…` and
     `5a629e1d…`;
   - `owned_processes=3`: exactly the three main PIDs. The payload counts only
     processes in the cgroups of the teardown tool's `ownedCgroups` (since
     r4, #501, assigned by `Use`: `internal/m3teardown/spec.go:434`) or below
     them; a test keeps its `OWNED` list equal to that assignment;
   - the unrelated object store (section `== agents-cloud-local-object-store.service`):
     `ActiveState=active`, `MainPID` the object store (1011 on 17 and
     19 November, boot `d7a1d856…`),
     `ControlGroup=/system.slice/agents-cloud-local-object-store.service`,
     `main_proc_cgroup=0::/system.slice/agents-cloud-local-object-store.service;`,
     `Uid: 61003 61003 61003 61003;Gid: 61003 61003 61003 61003;`,
     `main_exe=/usr/local/bin/agents-cloud-local-store-weed`,
     `main_exe_sha256=fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b`,
     `main_cmdline` exactly the argv below (plus a trailing space), and its
     unit cgroup holding exactly that PID with no child cgroup;
   - `other_processes=1`: exactly that PID, with
     `cgroup_line=0::/system.slice/agents-cloud-local-object-store.service` and
     the same IDs and exe; and the three runtime roots `absent`.

   ```text
   /usr/local/bin/agents-cloud-local-store-weed mini -dir=/var/lib/agents-cloud-local-store -ip=127.0.0.1 -ip.bind=127.0.0.1 -bucket=ac-snapshot-lab -webdav=false -admin.ui=false -admin.port=12535 -admin.port.grpc=22535 -admin.port.legacy=0 -metricsPort=0 -master.port=9333 -master.port.grpc=19333 -volume.port=9340 -volume.port.grpc=19340 -volume.port.public=0 -filer.port=8888 -filer.port.grpc=18888 -filer.port.public=0 -s3.port=8333 -s3.port.grpc=18333 -s3.port.https=0 -s3.port.iceberg=0 -s3.port.lance=0 -debug=false
   ```

   Where the object store values come from: lab02's provisioning on 16 November
   ([fresh lab02](../reports/fresh-m0-lab-02-2026-11-16.md#prepared-dependencies-and-local-delivery-bundle))
   prepared it with the reviewed fixture script, which accepts only the
   SeaweedFS 4.53 binary pinned as `SHA` (`scripts/lab/prepare_local_object_store.py:28`,
   checked at `:198`). The script creates `agents-cloud-store` as UID/GID 61003
   (`:250–251`), runs the binary through a read-only bind at
   `/usr/local/bin/agents-cloud-local-store-weed` (`:83`), and writes the argv as
   its `ExecStart` (`:84`, with `BIND` from `:24`). The lab02 report records the
   service's limits and an authenticated bucket check but not this hash or argv,
   so this observation is the first to show them. A test keeps the argv above,
   the payload fixture and the teardown's Go fixture equal to the script's
   `ExecStart`. The argv names no `ownedText` path, so r2's `processGuard` leaves
   the process alone (`TestObjectStoreIsNotOwned`).

   Anything else stops the phase: another PID in any of these cgroups, another
   child cgroup, another cgroup for the CP or node, a different helper argv or
   GID, a second process in the object store's cgroup, any other
   `other_processes` entry, or a different object store PID, IDs, exe hash or
   argv. The r2 tool would refuse an owned extra too; a changed object store is
   a new fact that needs review. In both cases the cause then needs a new
   review. Record the composed hash and the output in the report.
3. Build r2 ([B.1](#b1-build-the-teardown-binary-mac-docker)).
4. Stage it next to the old binary:

   ```bash
   compose "$E/stage-bindir.sh" "$X/teardown-stage.sh" WHAT=bindir;  send "$E/stage-bindir" "$E/stage-bindir.sh"
   /usr/bin/python3 "$U" "$E/lab-m3-teardown" /opt/agents-cloud-lab/m3-teardown-20261118/teardown-r2/lab-m3-teardown
   compose "$E/stage-binary.sh" "$X/teardown-stage.sh" WHAT=binary; send "$E/stage-binary" "$E/stage-binary.sh"
   ```

5. Plan, review and apply exactly as in B.2 from "Plan (read-only …)", with the
   same H1 and H2 (`REVOCATION=not-reached DATABASE=drop` on 19 November).

### B.3 Independent observation and parent comparison

```bash
compose "$E/observe-teardown.sh" "$X/teardown-observe.sh" DB=<H2>; send "$E/observe-teardown" "$E/observe-teardown.sh"
/usr/bin/python3 "$PO" "$E/parent-after.json"
git -C "$K" archive fefb13505019fdd87b7539386129ed80f993a8a8 | docker run -i --rm --memory 2600m -v "$E:/e:ro" golang:1.27.3 sh -c \
  'mkdir /src && cd /src && tar -xf - && go run ./cmd/lab-m3-teardown parent-compare --before /e/parent-before.json --after /e/parent-after.json'
```

Pass: `absent_failures=0`; the four units `not-found`/`inactive`; no 18443
listener; four anchors root `0700`; no account or group for the three names or
IDs 999/987/61002 (`agents-cloud-store`, 61003, is the object store's account
and stays); `ip_forward=0`, empty nft ruleset, 0 iptables rules, no `ac*`
namespace; `sshd_t_ok`; the database listing matches H2; the dump hash equals
the one in `state/complete.json`; object store and PostgreSQL main PIDs equal
the plan's; `/run/sshd` present and `/run/user/999` absent; `no_vmm`; and the
parent comparison is equal. The observation, not the tool's receipt, is the
absence evidence.

Then, on the Mac, move the 18 November task key, `known_hosts` and
`task-guest-ssh.conf` out of `$I0/private` into a new `0700`
`$TOOLS/m3-lab02-install-20261118-retired/` (operator policy: archive, do not
delete; they refer to a CP that no longer runs). H3 stays a separate decision.

Lab02 now holds, left in place on purpose: PostgreSQL, the object store, the
old release (`release-m3-f0544afa-20261117`), the old candidate
(`candidate-bXdzgpYY`), the d03d and M3 anchors, `/run/sshd` and the three
pre-existing GID-61002 `/run` entries.

## C. New release, guest agent and desktop candidate

Needs P-1, P-2 and H4. C.1 runs on the Mac (and its Docker); C.2–C.5 need P-5 (after the
teardown is observed, so the builder cannot run beside the old installation
and the teardown guard never sees new paths).

### C.1 Build the signed lab release and Mac vmctl (Mac)

The release is built and signed inside **one** disposable `--network none`
container. The signing key is generated there, used by `release-build` there
and discarded with the container (`--rm`); it is never written to the Mac, a
volume or the output stream. Only the two builds, their result files and the
public key leave the container. (Before this review the key was generated in a
container but written to `$R/keys` on the Mac.) The container needs the Go
modules offline, so a first container, with network but without any key,
downloads them into a named volume that the build container mounts read-only.

```bash
REV=<H4, 40 hex>; REV8=${REV:0:8}; VER=v0.0.0-lab+m3.$REV8
GO=$HOME/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3.darwin-arm64/bin/go
"$GO" version                                  # go version go1.27.3 darwin/arm64 (Mac vmctl only)
R=$TOOLS/m3-release-$REV8-$DAY; mkdir -m 0700 "$R" "$R/tools"
SRC=$R/src; git -C "$K" worktree add --detach "$SRC" "$REV"
for m in bf5a3752 19d82574 8e1c13cc 74fb93ca d8d94835 0ef22cd9 f2c45c73; do
  git -C "$SRC" merge-base --is-ancestor "$m" HEAD || echo "MISSING $m"; done      # must print nothing
git -C "$SRC" status --porcelain --ignored                                          # must print nothing
( cd "$SRC" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$GO" build -trimpath -o "$R/tools/vmctl-darwin" ./cmd/vmctl \
  && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$GO" build -trimpath -o "$R/tools/vmctl-darwin-2" ./cmd/vmctl )
cmp "$R/tools/vmctl-darwin" "$R/tools/vmctl-darwin-2" && rm "$R/tools/vmctl-darwin-2"
"$GO" version -m "$R/tools/vmctl-darwin" | grep -E 'vcs.revision|vcs.modified'   # = REV, false
# 1. Module cache (network; no key; the source of REV only to resolve the module graph):
MOD=m3-release-$REV8-gomod; docker volume create "$MOD"
git -C "$K" archive "$REV" | docker run -i --rm --memory 2600m -v "$MOD:/root/go/pkg/mod" golang:1.27.3 sh -euc \
  'export GOPATH=/root/go GOTOOLCHAIN=local GOFLAGS=-mod=readonly; mkdir /m && cd /m && tar -xf - && go mod download && go list -deps ./cmd/... >/dev/null && go mod verify'
# 2. Exactly REV's objects (commit, trees, blobs; no history) as a git pack:
git -C "$K" rev-list --objects --no-walk "$REV" | git -C "$K" pack-objects --stdout -q > "$R/src.pack"
# 3. Key, release-build and both builds in one network-less container; stdout is a tar of /out only:
cat > "$R/build.sh" <<'BUILD'
set -eu
umask 077
export GOPATH=/root/go GOTOOLCHAIN=local
git init -q /src && cd /src
git index-pack --stdin >/dev/null
echo "$REV" > .git/shallow
git update-ref refs/heads/release "$REV" && git symbolic-ref HEAD refs/heads/release && git reset -q --hard
test "$(git rev-parse HEAD)" = "$REV" && test -z "$(git status --porcelain --ignored)"
mkdir -m 0700 /k /out
openssl genpkey -algorithm ed25519 -out /k/release-signing-test.key
openssl pkey -in /k/release-signing-test.key -pubout -out /out/release-signing-test.pub.pem
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /k/release-build ./cmd/release-build
for b in a b; do
  /k/release-build --repository /src --output /out/build-$b --version "$VER" \
    --signing-key-file /k/release-signing-test.key --go /usr/local/go/bin/go > /out/build-$b.result.json
done
diff -r /out/build-a /out/build-b >&2
test -z "$(git status --porcelain --ignored)"
go version >&2
tar -C /out -cf - .
BUILD
docker run -i --rm --network none --memory 2600m -e REV="$REV" -e VER="$VER" -v "$MOD:/root/go/pkg/mod:ro" \
  golang:1.27.3 sh -c "$(cat "$R/build.sh")" < "$R/src.pack" > "$R/out.tar"; echo "build_exit=$?"
tar -tvf "$R/out.tar"                         # build-a/, build-b/, build-{a,b}.result.json, release-signing-test.pub.pem; nothing else
( cd "$R" && tar -xf out.tar && diff -r build-a build-b && shasum -a 256 build-a/* release-signing-test.pub.pem build.sh src.pack )
docker volume rm "$MOD"
git -C "$SRC" status --porcelain --ignored                                          # still nothing
```

Pass: no `MISSING`; clean before and after; `build_exit=0` (the container
exits non-zero, and `out.tar` is empty or truncated, if any step fails,
including a difference between the two builds); `go version go1.27.3
linux/arm64` on stderr; the listing holds no private key; the two builds are
identical. Any other result stops C; do not reuse `out.tar` from a failed run.
Record the archive, manifest, signature, companion and public-key hashes and the
`build.sh` and `src.pack` hashes, and read the manifest's file values (they are
the pins for P-7 and for C.4):

```bash
/usr/bin/python3 -c 'import json,sys;m=json.load(open(sys.argv[1]))
print("source_commit", m.get("source_commit"), "go_version", m.get("go_version"))
for f in m["files"]: print(f["sha256"], f["path"])' "$R/build-a/agents-cloud-$VER-linux-amd64.manifest.json"
```

`source_commit` must be `REV`. If the manifest's layout differs from this reader,
stop and report the raw manifest keys; do not guess. Expected:
`share/systemd/agents-cloud-control-plane.service` `6178afe7…` and
`share/sysusers.d/agents-cloud-control-plane.conf` `648519ac…` (`packaging/` is
unchanged since `f0544afa`). A different unit or sysusers hash stops C (the
install tool and the teardown assumptions would need review).

This is a **disposable test key**: the result is a lab release, not a production
one (D-03/D-04 stay open). Its signature is checked on lab02 in C.2, by the
independent `verify-bootstrap.py` and by the authenticated companion's `release
verify` and `release extract`, against the uploaded public key. The install tool
then checks the extracted files against the signed manifest's values (P-7
`RELEASE_PINS`); it does not check the signature itself. This flow (module
volume, pack, network-less build, two identical builds, `vmctl release verify`
of the output with the public key, a wrong version refused) was exercised during
the PR #452 review at `dab40cc7`, without lab access.

### C.2 Deliver and verify the release on lab02

```bash
E=$TOOLS/m3-lab02-fresh-$DAY; mkdir -m 0700 "$E"
/usr/bin/python3 "$PO" "$E/parent-before.json"
compose "$E/release-stage.sh" "$X/release-stage.sh" REL=$REV8 DAY=$DAY; send "$E/release-stage" "$E/release-stage.sh"
T=/opt/agents-cloud-lab/release-m3-$REV8-$DAY; B=agents-cloud-$VER-linux-amd64
for f in tar.gz manifest.json manifest.sig vmctl; do /usr/bin/python3 "$U" "$R/build-a/$B.$f" "$T/dist/$B.$f"; done
/usr/bin/python3 "$U" "$R/release-signing-test.pub.pem" "$T/trust/release-signing-test.pub.pem"
/usr/bin/python3 "$U" "$K/scripts/release/verify-bootstrap.py" "$T/tools/verify-bootstrap.py"
compose "$E/release-verify.sh" "$X/release-verify.sh" REL=$REV8 DAY=$DAY ARCHIVE_SHA=<..> MANIFEST_SHA=<..> \
  SIG_SHA=<..> COMPANION_SHA=<..> KEY_SHA=<..>
send "$E/release-verify" "$E/release-verify.sh"
```

Pass: every `sha256sum -c` line `OK`, `openssl_package_files_unmodified`, the
bootstrap receipt `verified: true` and `executed: false` for the companion hash
(`bootstrap_verified_companion`; the payload stops before the companion runs
otherwise), `refused_as_expected`,
the verify receipt naming `REV` and the archive hash, and the extracted
`bin/*` hashes equal the manifest values. The payload refuses a second time
(extracted exists), and it refuses any file in `dist/`, `trust/` or `tools/`
other than the six uploads; do not resend.

### C.3 Stage the desktop builder

```bash
S=/opt/agents-cloud-lab/desktop-build-$REV8-$DAY
compose "$E/desktop-stage.sh" "$X/desktop-stage.sh" REL=$REV8 DAY=$DAY; send "$E/desktop-stage" "$E/desktop-stage.sh"
/usr/bin/python3 "$U" "$SRC/scripts/lab/build-desktop-rootfs.sh" "$S/build-desktop-rootfs.sh"
/usr/bin/python3 "$U" "$SRC/scripts/lab/normalize-linux-ext4.py" "$S/normalize-linux-ext4.py"
```

### C.4 Admission and the single build

`AGENT=<manifest value of bin/guest-agent>`.

```bash
compose "$E/desktop-admission.sh" "$X/desktop-admission.sh" REL=$REV8 DAY=$DAY AGENT_SHA=$AGENT
send "$E/desktop-admission" "$E/desktop-admission.sh"          # must end ADMISSION_OK
compose "$E/desktop-build.sh" "$X/desktop-build.sh" REL=$REV8 DAY=$DAY AGENT_SHA=$AGENT
send "$E/desktop-build" "$E/desktop-build.sh"                  # one send; about 7–10 min
```

Read `Build directory: /var/lib/agents-cloud/desktop-images/candidate-XXXXXXXX`
from the output; that basename is `CAND`. `builder_exit=0` is required. On any
other exit, keep the candidate directory and `build.log`, and stop. A rebuild
is a new reviewed decision: `desktop-build.sh` creates `build.started` in the
stage before the builder starts and refuses any later send from that stage.

### C.5 Verify the candidate (read-only)

```bash
compose "$E/candidate-verify.sh" "$X/candidate-verify.sh" CANDIDATE=$CAND AGENT_SHA=$AGENT
send "$E/candidate-verify" "$E/candidate-verify.sh"            # must end CANDIDATE_OK
/usr/bin/python3 "$PO" "$E/parent-after.json"                  # compare with parent-before.json: equal
```

The output's `== pins` block gives `root.ext4`, `data.ext4`,
`build-manifest.json` and `SHA256SUMS` for P-7. The candidate is
**unqualified** until D.7. Then remove the release worktree from the Mac
checkout (`git -C "$K" worktree remove "$SRC"`); keep `$R/tools` and the builds.

### P-7: the install-tool pin PR

One PR against integration, drafted by the delegate from C.1 and C.5 outputs,
reviewed independently. It changes only these items:

`scripts/lab/m3_lab02_install.py`:

| Constant | New value | Source |
| --- | --- | --- |
| module docstring "signed release v0.0.0-lab+m3.f0544afa, candidate candidate-bXdzgpYY" | the new version and candidate | C.1, C.4 |
| `CANDIDATE` | `DESKTOP_IMAGES / '<CAND>'` | C.4 |
| `GUEST_AGENT_SHA` | the manifest's `bin/guest-agent` | C.1 |
| `RELEASE_VERSION` | `'v0.0.0-lab+m3.<REV8>'` | H4 |
| `RELEASE_ARCHIVE_SHA` | the archive SHA-256 | C.1 |
| `RELEASE_DIR` | `Path('/opt/agents-cloud-lab/release-m3-<REV8>-<DAY>/extracted')` | C.2 |
| `RELEASE_PINS` | the manifest's `bin/control-plane`, `bin/vmctl`, `bin/node-agent`; unit `6178afe7…` and sysusers `648519ac…` unchanged | C.1 |
| `CANDIDATE_PINS` | `root.ext4`, `data.ext4`, `build-manifest.json`, `SHA256SUMS` | C.5 |
| new `RELAY_PROJECT_PERCENT = 50` and `'relay_project_percent': RELAY_PROJECT_PERCENT` in `node_config()` | H5 | [D.0](#d0-node-configuration-relay_project_percent) |
| the comment above `RELEASE_VERSION` | archive and manifest prefixes of the new release | C.1 |

Nothing else changes: Firecracker, jailer, kernel, `SHAPE`, `CAPACITY`,
`QUALIFICATION_RESERVE`, `MEMORY_POLICY`, `TLS_DAYS`, `ENABLE_SERVICE = False`,
the paths and the journal call sites stay as they are.

`scripts/lab/test_m3_lab02_install.py`: `test_pins_are_the_step2_inputs`
asserts the new prefixes (rename it to `test_pins_are_the_fresh_cycle_inputs`),
and a new test asserts `node_config(...)['relay_project_percent'] == 50`.
`test_node_config_fields_exist_in_go_client` already proves the key exists in
`internal/nodeclient/client.go`. Run
`python3.12 -B -m unittest test_m3_lab02_install` from `scripts/lab`; it must
pass. The tool and its tests need Python 3.11 or later (`hashlib.file_digest`),
so they do not run under the Mac's `/usr/bin/python3` 3.9: there 9 tests error
with `AttributeError` (8 on the base `1d42daba`). That is not a gap: the tool
runs only on lab02, as `python3 -I` in `install-tool.sh` (Ubuntu 24.04's
Python 3.12, the same interpreter that ran the 18 November revision, which
also uses `hashlib.file_digest`), and the Mac only uploads its bytes.

The independent review of P-7 (PR #466) added, beyond this list: the tool
refuses a `RELAY_PROJECT_PERCENT` that is not an integer from 1 to 100 before
any host change, and the `node-prepare` receipt records the value read back
from the written `node.json` as `relay_project_percent`, next to that file's
hash in `inputs`.

`docs/runbooks/m3-lab02-installation.md`: the Pinned inputs table, the tool
directory name (`m3-install-<TOOL8>-<DAY>`) in the teardown checklist, the
Coordinator decisions (add H5), and the Tool pins table set to
a placeholder that the follow-up pins PR filled from merge `990e7a1e`. The step-4 teardown's
tests no longer read these files (they use frozen copies under
`internal/m3teardown/testdata/install-20261118/`), so this PR does not touch
`internal/m3teardown`. A later teardown of the fresh installation needs its own
reviewed teardown revision bound to the new journal and receipts (out of scope
here).

`TOOL_SHA` is the merged tool's SHA-256 from that pins PR; `TOOL8` is its
first 8 hex digits.

## D. Fresh installation

Authoritative procedure: [m3-lab02-installation.md](m3-lab02-installation.md)
at `OPS`. Needs P-7. Use one new private operator directory:

```bash
REV8=<first 8 hex of REV>; DAYC=<DAY of phase C>; R=$TOOLS/m3-release-$REV8-$DAYC
TOOL_SHA=f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee; TOOL8=${TOOL_SHA:0:8}   # P-7, merge 990e7a1e
shasum -a 256 "$K/scripts/lab/m3_lab02_install.py"   # must equal TOOL_SHA
I=$TOOLS/m3-lab02-install-$DAY; P=$I/private; mkdir -m 0700 "$I" "$P"
V=$R/tools/vmctl-darwin                       # the C.1 Mac vmctl; record its sha256 as VMCTL_MAC
VMCTL_LAB=<manifest value of bin/vmctl>
S=/opt/agents-cloud-lab/m3-install-$TOOL8-$DAY
E=$I                                          # QGA evidence lives here; secret-bearing evidence under $P only
```

### D.0 Node configuration: `relay_project_percent`

**Recommendation for H5: `50`, written explicitly in `node.json`.**

- 50 is the product default that the #442 review analysed against exactly this
  adapter's sequences (one machine, one desktop at a time, sequential file
  transfers). With the review's close-ordering fix, the node answers a close
  only after the stream's slot is released, and the adapter waits
  `releaseSettleMs` (4 s) after the previous close before every reattach and
  retries a refused reattach once. At 50 a project holds 1 of the 2 desktop and
  1 of the 2 file-stream slots of a relay connection (`relay_shares.go`), and the
  control plane already allows only one live desktop attachment per machine.
  The M3 acceptance should run on the default that closes SEC-54, not on a
  widened lab-only bound.
- Writing it explicitly (equal to absent) puts the reviewed value in the
  `node-prepare` receipt's input hashes, so the report cannot be misread.
- `100` (the pre-#442 bounds) would hide a share regression and leave SEC-54
  open on this node. Choosing it is the coordinator's decision, with a new tool
  pin.
- **Stop condition**: a stream closed with `4429 capacity` during E is a share
  finding. Record it and stop. Do not switch to 100 inside the run.

The control-plane configuration needs no new key. `exec_job_max_runtime_seconds`,
`request_limits` and `trusted_proxies` keep their defaults. No service-install
key is added either: `reboot_recovery` is optional and stays absent, and the
upgrade preflight does not apply to a fresh install.

### D.1 Pre-install observation

A, then the tool's read-only `preflight`:

```bash
/usr/bin/python3 "$PO" "$E/parent-before.json"
compose "$E/stage-dir.sh" "$X/install-stage.sh" TOOL8=$TOOL8 DAY=$DAY WHAT=dir; send "$E/stage-dir" "$E/stage-dir.sh"
/usr/bin/python3 "$U" "$K/scripts/lab/m3_lab02_install.py" "$S/m3_lab02_install.py"
```

On the Mac, create the task key and SSH configuration:

```bash
( umask 077; ssh-keygen -q -t ed25519 -N '' -C m3-forward -f "$P/m3-forward-key" )
/usr/bin/python3 "$U" "$P/m3-forward-key.pub" "$S/m3-forward.pub"
compose "$E/seal.sh" "$X/install-seal.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA; send "$E/seal" "$E/seal.sh"
compose "$E/preflight.sh" "$X/install-tool.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA STEP=preflight
send "$E/preflight" "$E/preflight.sh"
```

Pass: `tool_exit=0`, `port_free: true`, `paths_present: []`,
`accounts_present: []`, `uid_gid_61002_used: false`, `state_present: false`,
`desktop_disk_budget_ok: true`, PostgreSQL `active`, `ip_forward` `0`, and
`run_gid_61002` equal to the three known `/run` entries.

Then the read-only cgroup observation (nothing prepended), so that the fresh
installation starts from a known process set:

```bash
compose "$E/observe-cgroups.sh" "$K/scripts/lab/m3_lab02_qga/observe-service-cgroups.sh"
send "$E/observe-cgroups" "$E/observe-cgroups.sh"
```

Pass: the CP, node and helper sections each `LoadState=not-found`,
`main_pid_none` and `control_group_unexpected=[] (tree not read)`;
`owned_processes=0`; the object store section and `other_processes=1` exactly as
in [B.2r step 2](#b2r-rerun-after-the-refused-19-november-plan), with the same
`MainPID` as the B.3 observation; the three runtime roots `absent`. The
installation does not create, adopt or change the object store or its account.
UID/GID 61003 stays taken, so the shipped CP sysusers file allocates another
system ID (`scripts/lab/m3_lab02_install.py:412`; 987 on 18 November). Read the
fresh CP ID from the `cp-prepare` receipt; do not assume 987.

### D.2 Route account and tunnel

```bash
compose "$E/route-account.sh" "$X/install-tool.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA STEP=route-account
send "$E/route-account" "$E/route-account.sh"
```

Compare the receipt's `host_ed25519_public_key` fingerprint
(`ssh-keygen -lf`) with `SHA256:YQ9qCagjb5uzCx5PDgekpGD+9oTsTR9D2jPYLJDSqF4`.
Write `"$P/m3-guest-known-hosts"` with that one receipt key for
`192.168.122.45` (the guest address from the
[17 November discovery](../reports/m3-guest-ssh-discovery-2026-11-17.md), used
by every rerun since). Never trust on first use: if `ssh` later fails host-key
verification or cannot connect, stop; do not change the address or the key. Write `"$P/task-guest-ssh.conf"` (`0600`):

```
Host m3-lab02-forward
 HostName 192.168.122.45
 User ac-m3-forward
 IdentityFile <P>/m3-forward-key
 IdentitiesOnly yes
 UserKnownHostsFile <P>/m3-guest-known-hosts
 GlobalKnownHostsFile /dev/null
 StrictHostKeyChecking yes
 ProxyCommand ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -W %h:%p root@192.168.50.141
 ExitOnForwardFailure yes
 ServerAliveInterval 15
 ServerAliveCountMax 3
 BatchMode yes
```

Run the route tests from [the installation runbook](m3-lab02-installation.md#sequence)
(step 2) before the CP exists. `-W` opens the same direct-tcpip channel as
`-L`, so `PermitOpen` governs it, and no background job is needed:

```bash
F=(ssh -F "$P/task-guest-ssh.conf")
"${F[@]}" -W 127.0.0.1:18443 m3-lab02-forward < /dev/null; echo "allowed_exit=$?"   # "connect failed: Connection refused" (open permitted, no CP yet)
"${F[@]}" -W 127.0.0.1:5432  m3-lab02-forward < /dev/null; echo "db_exit=$?"        # "administratively prohibited"
"${F[@]}" -W localhost:18443 m3-lab02-forward < /dev/null; echo "name_exit=$?"      # "administratively prohibited"
"${F[@]}" -N -T -o ExitOnForwardFailure=yes -R 127.0.0.1:18446:127.0.0.1:22 m3-lab02-forward; echo "remote_exit=$?"  # "remote port forwarding failed"
"${F[@]}" -tt m3-lab02-forward; echo "pty_exit=$?"                                  # "PTY allocation request failed"
"${F[@]}" m3-lab02-forward echo SHOULD_NOT_PRINT; echo "cmd_exit=$?"                # SHOULD_NOT_PRINT never appears
sftp -F "$P/task-guest-ssh.conf" -b /dev/null m3-lab02-forward; echo "sftp_exit=$?" # fails
```

If the `-R` command has not exited within 15 s, the remote forward was
accepted: interrupt it and stop. Pass: each line shows the noted result. Any
other result stops D. Then start the owned tunnel:

```bash
lsof -nP -iTCP:18443 -sTCP:LISTEN; echo "lsof_exit=$?"       # 1
"$X/tunnel-supervisor.sh" "$I" install &
sleep 5; lsof -nP -iTCP:18443 -sTCP:LISTEN                    # only the tunnel's ssh, on 127.0.0.1
```

### D.3 Control plane

```bash
compose "$E/cp-prepare.sh" "$X/install-tool.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA STEP=cp-prepare; send "$E/cp-prepare" "$E/cp-prepare.sh"
compose "$E/cp-start.sh" "$X/install-tool.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA STEP=cp-start;     send "$E/cp-start" "$E/cp-start.sh"
compose "$E/fetch-ca.sh" "$X/fetch.sh" WHAT=server-ca; send "$E/fetch-ca" "$E/fetch-ca.sh"
( umask 077; cp "$E/fetch-ca/output.txt" "$P/server-ca.pem" ); shasum -a 256 "$P/server-ca.pem"   # equals cp-prepare's server_ca_sha256
compose "$P/fetch-token.sh" "$X/fetch.sh" WHAT=bootstrap-token; send "$P/fetch-token" "$P/fetch-token.sh" > /dev/null
( umask 077; tr -d '\n' < "$P/fetch-token/output.txt" > "$P/bootstrap.token" ); rm -r "$P/fetch-token"
PY312=$(uv python find 3.12)    # uv CPython 3.12 (TLS 1.3); the Xcode 3.9 build cannot reach the CP
"$PY312" -I -c 'import ssl,sys,urllib.request as u;c=ssl.create_default_context(cafile=sys.argv[1]);print(u.build_opener(u.ProxyHandler({}),u.HTTPSHandler(context=c)).open("https://127.0.0.1:18443/healthz",timeout=10).status)' "$P/server-ca.pem"   # 200 (no proxy)
```

The token expires 15 minutes after `cp-start`. Redeem it once:

```bash
for r in admin owner operator viewer foreign-owner foreign; do
  ( umask 077; /usr/bin/python3 -c 'import secrets;print(secrets.token_urlsafe(24))' > "$P/$r.password" ); done
"$PY312" -I "$X/bootstrap_redeem.py" "$P/bootstrap.token" "$P/admin.password" "$P/server-ca.pem" \
  m3-admin@lab02.agents-cloud.test m3-target > "$E/bootstrap-redeem.json"; echo "redeem_exit=$?"
```

Pass: status 200, the administrator's user ID, `terminal_relay_enabled`,
`desktop_relay_enabled` and `file_stream_relay_enabled` true. If the token
expired before redemption, use only `vmctl bootstrap --renew-expired` with the
same token file as the CP account; that needs its own reviewed payload, so stop
and report instead.

### D.4 Users, projects and sessions

```bash
C=(--origin https://127.0.0.1:18443 --ca-file "$P/server-ca.pem")
for r in admin owner operator viewer foreign-owner foreign; do mkdir -m 0700 "$P/state-$r"; done
"$V" user login "${C[@]}" --state-dir "$P/state-admin" --email m3-admin@lab02.agents-cloud.test --password-stdin < "$P/admin.password"
"$V" user projects "${C[@]}" --state-dir "$P/state-admin" > "$E/projects-admin.json"     # TARGET = the m3-target ID
spec() { ( umask 077; /usr/bin/python3 -c 'import json,sys;print(json.dumps({"email":sys.argv[1],"password":open(sys.argv[2]).read().strip()}))' "$1" "$2" > "$3" ); }
for r in owner operator viewer foreign-owner foreign; do
  spec "m3-$r@lab02.agents-cloud.test" "$P/$r.password" "$P/user-$r.json"
  "$V" user user-create "${C[@]}" --state-dir "$P/state-admin" --request "m3-$DAY-user-$r" --spec-stdin < "$P/user-$r.json" > "$E/user-create-$r.json"
  rm "$P/user-$r.json"
done
```

Read each user ID from its receipt. User creation is one-shot: on an uncertain
outcome, read `admin-users` and try that user's login; never create a
replacement. Then:

```bash
( umask 077; printf '{"name":"m3-foreign","owner_id":"%s"}\n' <FOREIGN_OWNER_ID> > "$P/project-foreign.json" )
"$V" user project-create "${C[@]}" --state-dir "$P/state-admin" --request m3-$DAY-project-foreign --spec-stdin < "$P/project-foreign.json" > "$E/project-create-foreign.json"
role() { ( umask 077; printf '{"role":"%s"}\n' "$1" > "$P/role-$1.json" ); }
for x in owner operator viewer; do role $x; done
"$V" user member-set "${C[@]}" --state-dir "$P/state-admin" --request m3-$DAY-target-owner    --project <TARGET> --user <OWNER_ID>    --spec-stdin < "$P/role-owner.json"
"$V" user member-set "${C[@]}" --state-dir "$P/state-admin" --request m3-$DAY-target-operator --project <TARGET> --user <OPERATOR_ID> --spec-stdin < "$P/role-operator.json"
"$V" user member-set "${C[@]}" --state-dir "$P/state-admin" --request m3-$DAY-target-viewer   --project <TARGET> --user <VIEWER_ID>   --spec-stdin < "$P/role-viewer.json"
"$V" user member-set "${C[@]}" --state-dir "$P/state-admin" --request m3-$DAY-foreign-operator --project <FOREIGN> --user <FOREIGN_ID> --spec-stdin < "$P/role-operator.json"
for r in owner operator viewer foreign-owner foreign; do
  "$V" user login "${C[@]}" --state-dir "$P/state-$r" --email "m3-$r@lab02.agents-cloud.test" --password-stdin < "$P/$r.password"
  "$V" user session  "${C[@]}" --state-dir "$P/state-$r" > "$E/session-$r.json"
  "$V" user projects "${C[@]}" --state-dir "$P/state-$r" > "$E/projects-$r.json"
done
```

Pass: every `session` has `platform_admin: false` and its own ID; operator and
viewer show exactly `operator`/`viewer` on TARGET; foreign has no TARGET
membership. Sessions expire 10 h after login; record the login time.

### D.5 Enrollment ticket and node inputs (complete D.5–D.7 within the 10-minute ticket TTL)

```bash
compose "$E/stage-ticket.sh" "$X/install-stage.sh" TOOL8=$TOOL8 DAY=$DAY WHAT=ticket; send "$E/stage-ticket" "$E/stage-ticket.sh"
"$V" user enrollment-ticket "${C[@]}" --state-dir "$P/state-admin" --pool lab --request m3-$DAY-enroll \
  --ttl-seconds 600 --output "$P/node.ticket" > "$E/enrollment-ticket.json"; date -u +%FT%TZ   # NODE = reserved_node_id
/usr/bin/python3 "$U" "$P/node.ticket" "$S/node.ticket"
compose "$E/node-prepare.sh" "$X/install-tool.sh" TOOL8=$TOOL8 DAY=$DAY TOOL_SHA=$TOOL_SHA STEP=node-prepare NODE=<NODE>
send "$E/node-prepare" "$E/node-prepare.sh"
```

Pass: `tool_exit=0`, receipt `reserved_node_id` = NODE, `guest_agent_sha256` =
the release's agent, `enable_service: false`, `ticket_source_removed` = the
uploaded path. If more than 8 minutes have passed since issuance, stop before
D.6 and report (an expired ticket cannot be replaced without a new review,
because `node-prepare` refuses its own paths).

### D.6 Plan, review, apply

```bash
compose "$E/plan.sh" "$X/node-plan.sh" VMCTL_SHA=$VMCTL_LAB; send "$E/plan" "$E/plan.sh"
```

Review: `PreflightPassed`, `reboot_required: false`, `plan_exit=0`,
`enable_service: false`, agent `sha256` = the release's `bin/node-agent`,
`automatic_qualification: true`, `forwarding: true`, `resource_policy` = the
tool's memory policy (MemoryMax 256 MiB, zero swap), `reboot_recovery: null`,
and no unexpected proposed action. `PLAN_SHA` is the printed `sha256sum`.

```bash
compose "$E/apply.sh" "$X/node-apply.sh" VMCTL_SHA=$VMCTL_LAB PLAN_SHA=$PLAN_SHA ATTEMPT=apply; send "$E/apply" "$E/apply.sh"
```

Pass: `apply_exit=0`, `SplitServicesRunning`, `replayed: false`, helper and
node `active` and `disabled`, network `active`/`exited`.

### D.7 Enrollment, registration and Ready

```bash
"$V" user nodes "${C[@]}" --state-dir "$P/state-admin" > "$E/nodes-1.json"     # NODE present, Validating, heartbeat current
```

Write the four specifications (`0600`) from `examples/linux-onboarding/` with
these values, then register:

| File | Values |
| --- | --- |
| `artifact-policy.json` | pool `lab`; `helper` = `bin/node-agent`; `firecracker` `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61`; `jailer` `86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33`; `kernel` `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`; `rootfs`/`data_disk` from C.5 |
| `node-capacity.json` | 2 vCPU, 2560 MiB, 12288 MiB, `maintenance: false` (unchanged example) |
| `project-quota.json` | pool `lab`, 1 machine, 2 vCPU, 2560 MiB, 12288 MiB (unchanged example) |
| `desktop-template.json` | the example with `artifact_policy_id` = the returned policy ID; shape and `runtime_profile_sha256` `35861c6a…` unchanged |

```bash
A=(--state-dir "$P/state-admin")
"$V" user artifact-policy-register "${C[@]}" "${A[@]}" --request m3-$DAY-policy   --spec-stdin < "$P/artifact-policy.json" > "$E/artifact-policy-register.json"
"$V" user artifact-policies        "${C[@]}" "${A[@]}" > "$E/artifact-policies.json"
"$V" user node-capacity-set        "${C[@]}" "${A[@]}" --node <NODE> --request m3-$DAY-capacity --spec-stdin < "$P/node-capacity.json" > "$E/node-capacity-set.json"
"$V" user project-quota-set        "${C[@]}" "${A[@]}" --project <TARGET> --request m3-$DAY-quota --spec-stdin < "$P/project-quota.json" > "$E/project-quota-set.json"
"$V" user template-register        "${C[@]}" "${A[@]}" --request m3-$DAY-template --spec-stdin < "$P/desktop-template.json" > "$E/template-register.json"
"$V" user nodes "${C[@]}" "${A[@]}" > "$E/nodes-ready.json"
"$V" user templates "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> > "$E/templates-operator.json"
"$V" user templates "${C[@]}" --state-dir "$P/state-viewer"   --project <TARGET> > "$E/templates-viewer.json"
"$V" user templates "${C[@]}" --state-dir "$P/state-foreign"  --project <TARGET> > "$E/templates-foreign.json" 2>&1; echo "foreign_exit=$?"
```

Pass: the node becomes **Ready** (re-read `nodes` up to 5 minutes) with
`artifact_policy_approved` and `linux_smoke_current` true and
`readiness_scope: linux_microvm`; operator `can_manage: true`, viewer `false`;
foreign `API request rejected: unauthorized`. Qualification failure stops D.

### D.8 Completed-plan replay (persistent M1) and state

```bash
compose "$E/replay.sh" "$X/node-apply.sh" VMCTL_SHA=$VMCTL_LAB PLAN_SHA=$PLAN_SHA ATTEMPT=replay; send "$E/replay" "$E/replay.sh"
compose "$E/observe-ready.sh" "$K/scripts/lab/m3_lab02_qga/observe-state.sh"; send "$E/observe-ready" "$E/observe-ready.sh"
/usr/bin/python3 "$PO" "$E/parent-after.json"
```

Pass: `replay_exit=0`, `replayed: true`, the same MainPIDs as after apply; the
node ID in `identity.json` = NODE; `no_vmm`; parent equal. Keep the tunnel open
for E or close it (kill the supervisor) and reopen it with a new name.

## E. Step-3 rerun on the fresh installation (rerun 9)

Authoritative procedure: [How to run rerun N](m3-loopback-origin.md#how-to-run-rerun-n-with-the-operator-helpers)
with the pinned helpers. Rerun 9 used the historical runner `cdfef15d…`,
adapter `e6c1c60d…` and `stage.py` `10c4c857…`. For a new drill, verify the
[runner](m3-loopback-origin.md#current-runner-pins) and
[executor](m3-loopback-origin.md#current-executor-pins)
against their respective current tables. Needs P-8 and A.

1. In `$K`, check the helper and executor pins, then run the suites under the
   run's interpreters (watch the Mac power log if a suite stalls; a stall is
   host sleep, not a flake):
   `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_operator_helpers.py`,
   `-p test_persistent_user_workflow.py`,
   `-p test_m3_lab02_fresh.py` (this sequence's payloads), and from the
   repository root `node --test scripts/lab/persistent_workflow_browser_test.mjs
   scripts/lab/persistent_workflow_browser_signals_test.mjs`.
2. `L=$TOOLS/m3-step3-rerun9-$DAY` (new, `0700`). Stage:
   `python3 $K/scripts/lab/m3_browser_executor/stage.py --output $L/executor`,
   then `python3 $L/executor/validate.py` (7/7) and
   `python3 $K/scripts/lab/m3_browser_executor/memory_probe.py --output $L/memory-probe-1.json`
   (exit 0). The probe serves the dashboard from `$K`; P-7's `git diff --quiet
   $REV $OPS -- internal/httpapi` is what makes it the deployed dashboard.
3. Re-login any session older than about 9 hours (D.4 commands, `state-<role>`).
4. Write `$L/executor/config.json` from `config.template.json` (CA copy
   `$L/ca/server-ca.pem` `0600`, the three profile directories, `work_dir`
   `$L/run-1`), and `$L/workflow.json` (`0600`): `version 2`,
   `browser_protocol stdio-v1`, origin `https://127.0.0.1:18443`, `ca_file`,
   `vmctl` = `$V` with `vmctl_sha256` = `VMCTL_MAC`, `browser_executor` =
   `$L/executor/executor.py` with the staged digest, profiles
   operator/viewer/foreign = `$P/state-<role>` with the D.4 user IDs,
   `project_id` TARGET, `foreign_project_id` FOREIGN, `template_id` from D.7,
   `package hello`, `package_version 2.10-3build1`, `deadline_seconds 3600`.
5. `operator.conf` from the example: `INSTALL_DIR=$P`, `VMCTL=$V`,
   `VMCTL_SHA256=VMCTL_MAC`, `RUNNER_CHECKOUT=$K`, `RUNNER_SHA256=8c7d41bf045426c350b3722d890a921f825d6a31902f3d9748953a35904e438e`,
   `RUNNER_CONFIG=$L/workflow.json`, `STAGE_DIR=$L/executor`, `LOG_DIR=$L`,
   `WORK_DIR=$L/run-1`; the gate and slot values exactly as the example
   (`headroom`, 2048, 3, 60, 1.00, the observed long-lived containers,
   `900`/`900`/`600`); `M1_ROLE=operator`, `M1_PROJECT=TARGET`,
   `M1_TEMPLATE=<template ID>`, `M1_NODE=NODE`, `M1_REQUEST=m3-rerun9-m1`.
   Validate: `/usr/bin/python3 -I $H/operator_config.py --helper run $C`.
6. A.1 and A.2 again; tunnel up (a new supervisor name); `vm.sh` session,
   `nodes`, `node-maintenance-plan`; start `rotation-watch.sh`; at the next
   rotation start `gate-watch.sh`; then `run.sh` once (steps 5–7 of the
   procedure). Never a second `run.sh` on the same config.
7. Settle (procedure step 8). Send `observe-settled.sh` and
   `observe-tunnel-closed.sh` at the end, and `observe-window.sh` for the run
   window.

Stop conditions specific to E: any adapter failure (record the stage, the
dashboard status text and the typed close code and reason); `4429 capacity`
(D.0); a global OOM in the sampler; the Mac sleeping (check `pmset -g log`
after the run). A failed run ends E: settle, report, and do not run F.

## F. Persistent M1 follow-on B and step C

Only after `run.sh` exited 0 with `result.json` complete, cleaned and
accepted, and with the same `operator.conf`.

**B** is exactly [follow-on B](m3-loopback-origin.md#persistent-m1-follow-on-b-one-live-machine-across-restarts):
`m1_live.py precheck`, `create`, `running`, `m1-restart-cp.sh` then
`rediscovered cp --restarted-at T_CP`, `m1-restart-node.sh` (it must print
`helper_restart=skipped_live_vmm`) then `rediscovered node --restarted-at
T_NODE`, `delete`, `settled`, then `observe-settled.sh`. Each restart payload
is sent once.

**C** needs H7 and `b.result` = `pass`. It is exactly
[step C](m3-loopback-origin.md#persistent-m1-step-c-node-revocation-irreversible-performed-once-rerun-9):
`node_revoke.py $C revoke --node NODE --confirm NODE --acknowledge-irreversible`,
`node_revoke.py $C verify`, then `observe-revoked.sh` with `SINCE` =
`requested_at` + 35 s (and `DB` from the `cp-prepare` receipt if the host
holds more than one `ac_m3_` database), sent at least 2 minutes after the
revoke. The payload reports how the agent stopped (`node_agent_behaviour=`):
`stopped_on_revocation` for a release with #472, `exited_until_start_limit` for
an earlier one (the 19 November node). Never recreate the identity. After C the fresh installation has no usable node; M5 needs a
reviewed teardown of this installation first.

## G. Evidence and reports

Private evidence (never in Git; it holds keys, passwords, tokens and session
files):

| Directory (`$TOOLS/…`, `0700`) | Holds |
| --- | --- |
| `m3-lab02-teardown-<DAY>/` | composed payloads, QGA outputs, plan/apply output, manifest SHA, decision record copy, parent before/after, the teardown binary |
| `m3-release-<REV8>-<DAY>/` | worktree, `src.pack`, `build.sh`, `out.tar`, two builds, results, public key, `tools/` (no signing key: it never leaves the build container) |
| `m3-lab02-fresh-<DAY>/` | delivery, admission, build, candidate-verify outputs, parent before/after |
| `m3-lab02-install-<DAY>/` | `private/` (key, SSH config, passwords, sessions, token, ticket), install QGA outputs, receipts copies, tunnel logs |
| `m3-step3-rerun9-<DAY>/` | `LOG_DIR`: executor stage, configs, gate/rotation/sampler logs, `run-1`, `run.pins`, `m1/` |

Reports (one PR each, against integration; record the composed payload hash
next to each file pin, and every outcome separately):

1. `docs/reports/m3-lab02-teardown-<DAY>.md` — H1/H2 verbatim; preconditions
   (B.0); binary hash; plan review checklist with each value; manifest SHA;
   apply result; the B.3 observation table; parent comparison; Mac cleanup;
   state left on lab02; H3 status.
2. `docs/reports/m3-lab02-fresh-build-<DAY>.md` — `REV`, the merge-check
   output, toolchains (container and Mac), `build.sh` and `src.pack` hashes,
   both build hashes and equality, manifest file values, the key's public hash
   (the private key existed only inside the build container), delivery and
   verification receipts,
   admission checks, builder exit and duration, candidate checks and pins,
   parent comparison.
3. `docs/reports/m3-lab02-fresh-install-<DAY>.md` — the per-step table of the
   [18 November report](../reports/m3-lab02-install-2026-11-18.md) (steps 0–15)
   plus the H5 value, plan review fields, the replay, IDs of users, projects,
   node, policy and template, and the parent comparison.
4. `docs/reports/m3-lab02-step3-rerun9-<DAY>.md` — the rerun-8 report's
   sections: source and pins, Mac power state, preparation, port and
   re-login, lab state, gate and slot decision (`run.pins`), the run, any
   diagnosis with typed close codes, settlement proof, closing state, B and C
   (each step's outcome, restart times, revocation evidence), findings.

Each report states what it does **not** establish (for example: one run, one
host, a lab test key) and updates nothing in `docs/implementation-tracker.md`.

## Fresh-cycle 2 teardown: the 19 November installation (O-6, revision r3)

Status: **ran once on 2026-11-19 from 16:42 to 16:46 UTC: pass**
([teardown report](../reports/m3-lab02-fresh-cycle2-teardown-2026-11-19.md),
PR #479). Do not run it again. This section tears down the
installation that phase D made on 19 November
([install report](../reports/m3-lab02-fresh-install-2026-11-19.md)), so that
lab02 is clean for the next milestone step (M5, the installed transition
proof). It uses teardown revision **r3** (`cmd/lab-m3-teardown` and
`internal/m3teardown` at `b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be`, the merge commit of the PR that adds this
section) and the payloads `teardown-fc2-stage.sh`, `teardown-fc2-run.sh` and
`teardown-fc2-observe.sh`. The r2 payloads and binary stay pinned history and
are never sent again. Everything in [Conventions](#conventions-for-every-phase)
applies, including the stop conditions.

### State it starts from

From the [rerun-9 report](../reports/m3-lab02-step3-rerun9-2026-11-19.md#closing-and-final-state)
(closing state at 12:50:35 UTC on 19 November):

- boot `d7a1d856…`; CP active (`MainPID` 85295 after the B restart), helper
  active (`MainPID` 83467), network `active`/`exited`;
- **node `fb235e48527d8c1a2f7c2796216921b7` Revoked** (F/C at 12:47:40Z under
  H7). Its agent exits with `node agent failed: control-plane request failed`,
  and after `StartLimitBurst=5` the unit is **`failed`, `NRestarts=5`,
  `MainPID=0`**. Nobody has touched it since;
- both machines `deleted`/`deleted`, no VMM, no retained disk, no tunnel
  (`rerun9` closed at 12:50:05, `observe-tunnel-closed.sh` clean);
- the object store (`agents-cloud-local-object-store.service`, UID/GID 61003,
  `MainPID` 1011) is a preserved lab fixture, as in r2.

### What r3 binds (and how it differs from r2)

r3 keeps r2's whole procedure (stops, forwarding rollback, verified dump,
`renameat2` archive, sshd check, unit unload, account removal, receipt) and
r2's helper rule (`supervisor` cgroup exactly when `helper.json` names the
smoke profile). The values that belong to one installation now live in one
`Installation` record (`internal/m3teardown/spec.go`). The command binds only
`Install20261119`; the 18 November record stays so that its shape keeps being
tested (every package test runs once per installation).

| Binding | 19 November value (r3) | r2 (18 November) |
| --- | --- | --- |
| Install tool | `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119`: `m3_lab02_install.py` `f18bcf15…` root `0400`, `m3-forward.pub` `b3695e28…` root `0400` (sealed by `install-seal.sh`), optionally the tests `13386d66…`; the uploaded `node.ticket` must be gone | `6754ca3c…`, key `0666`, tests `3b5c99ea…` |
| Frozen test inputs | `internal/m3teardown/testdata/install-20261119/` (tool, tests, installation runbook at `e38e5bd0`, the release's unit and sysusers file at `85718976`) | `testdata/install-20261118/`, kept |
| Install journal | the exact 57 lines, route-account in its **ssh-active** form (no `/run/sshd` line; `reload ssh.service` after the fragment), every time between 2026-11-19 11:41:00 and 11:48:00 UTC, and each command's lines between its own recorded start and the next command's (the guest times the D payloads printed before running the tool: route-account 11:42:39, cp-prepare 11:43:20, cp-start 11:43:38, node-prepare 11:44:49; the last up to 11:48:00). Every line must be byte for byte what the tool writes (`json.dumps(entry, sort_keys=True)`), so the timestamps are its only freedom. Its hash was not recorded during D, so plan prints the full hash for review; apply requires it to be the manifest's own inventory of the file, which is re-taken before every step | `/run/sshd` form, prefix `9453a695` |
| Receipts | full SHA-256: route-account `bd40d0f0…`, cp-prepare `05584b0a…`, cp-start `45a49905…`, node-prepare `57e7f3b2…`; route-account `run_sshd_created: false`, `ssh_service_was: active`, `reloaded: true`; node-prepare `relay_project_percent: 50` | prefixes |
| Control-plane account | **read from the cp-prepare receipt** (987/987 on 19 November): a system ID (100–999), never 61003, never the forwarding IDs; it must equal the NSS account, the running CP's IDs and the owners under `/etc/agents-cloud/private`, and is bound into the manifest (`control_plane_account`) | fixed 987 |
| Relay share | `relay_project_percent` 50 in the receipt and in `/etc/agents-cloud-input/node.json` (that one key is read; nothing is printed) | absent |
| Release and pins | release `85718976` (`control-plane` `9b0be3d4…`, `vmctl` `788aacdb…`, `node-agent` `5081e3da…`), unit `6178afe7…`; service plan file `78498266…`; authorized key `9834482b…` | `f0544afa` |
| Release and candidate inputs | `/opt/agents-cloud-lab/release-m3-85718976-20261119` and `/var/lib/agents-cloud/desktop-images/candidate-tdhzf2wX` must exist; their direct children are recorded at plan and must not change; they stay | listings without them |
| Node unit | running its exact identity, **or (revoked only) down with no process**: `failed`/`failed`, `inactive`/`dead` or `activating`/`auto-restart`, still loaded from exactly `/etc/systemd/system/agents-cloud-node.service`, no drop-in, not enabled, its bytes equal to the install journal's record, and its `/run/credentials` directory already gone. Step 01 stops it (ending any pending restart) and resets a failed unit | stopped or restarting accepted for node and helper alike |
| Helper unit | running its exact identity, or `inactive`/`dead` with no runtime directory; never failed or restarting | as node |
| Revocation | `--revocation revoked`, fixed by `teardown-fc2-run.sh`. The tool never revokes: it reads the node row in its read-only `REPEATABLE READ READ ONLY` snapshot and requires exactly node `fb235e48…`, pool `lab`, state `Revoked` with `revoked_at` set, at plan, before the first stop and again after the CP stop | revoked or not-reached |
| Stage, state, anchors | `/opt/agents-cloud-lab/m3-teardown-20261119/` (`teardown-r3/`, `state/`); anchors `…-recovery-m3-20261119` | `…-20261118` |
| Manifest/receipt | version 2: adds `installation`, `control_plane_account`, `relay_project_percent` | version 1 |

The node-agent unit change for revoked nodes (`RestartPreventExitStatus`) that
another PR makes affects **future** installations only. The 19 November unit
file is bound byte for byte by the install journal's record, so r3 neither
needs nor accepts a changed unit there.

### Human inputs for this teardown

Record each answer verbatim in the report and stop if one is missing. This
section does not decide them.

| ID | Decision | Form of the answer |
| --- | --- | --- |
| **H1** | Revocation path: **`revoked`, already decided by the record.** The node was revoked in F/C under H7. Nothing is revoked here, and no decision record is staged | none (fixed in `teardown-fc2-run.sh`) |
| **H2′** | Database `ac_m3_dcaab8a3b8ff` (role `ac_m3_0efe0a077c80`): `keep` (the evidence stays queryable; a stale login role stays on the shared PostgreSQL) or `drop` (after the verified dump) | `keep` or `drop`, stated explicitly: `teardown-fc2-run.sh` has no default. The 18 November database was dropped (H2 = `drop`), so `keep` leaves exactly one `ac_m3_*` database |
| **H3′** | Purge of the archived secrets in the four `m3-20261119` anchors (server CA key, execution key, node issuer and identity, database URL, ticket copies) | `retain` or `purge`, recorded as given ("not decided" if none). The teardown takes no H3′ input. Given: `purge` (purge-pending in the teardown report); it runs as [Purge archived secrets (H3′)](#purge-archived-secrets-h3-the-19-november-installation) |
| **H6′** | Approval of this PR, of its pins PR, and of the lab window | review approval; window approval in the task brief |

### Procedure

Use a new evidence directory, `E=$TOOLS/m3-lab02-teardown-fc2-$DAY`
(`mkdir -m 0700`), and, only for the optional API cross-check in step 2, the
tunnel name `teardown-fc2-$DAY`. Never reuse `install`, `rerun9` or the
`m3-lab02-teardown-20261119-b2r2` names. `K` is a clean checkout at or after the
pins merge of this section.

1. **Pre-checks.** [A.1](#a1-mac-power-state), [A.3](#a3-docker) and the lab
   gate (it must begin with `open`). Then the baseline:

   ```bash
   E=$TOOLS/m3-lab02-teardown-fc2-$DAY; mkdir -m 0700 "$E"
   /usr/bin/python3 "$PO" "$E/parent-before.json"
   compose "$E/observe-0.sh" "$K/scripts/lab/m3_lab02_qga/observe-state.sh";               send "$E/observe-0" "$E/observe-0.sh"
   compose "$E/tunnel-closed.sh" "$K/scripts/lab/m3_lab02_qga/observe-tunnel-closed.sh";   send "$E/tunnel-closed" "$E/tunnel-closed.sh"
   ```

   Expect boot `d7a1d856…`, no `reboot-required`, CP and helper active, node
   `failed` with `MainPID=0`, `identity.json` naming `fb235e48…`, `no_vmm`,
   0 established SSH sessions, `no_forward_procs` and no `/run/user/999`.
2. **Optional API cross-check (read-only).** Only if the report wants the
   product's view next to the tool's snapshot: A.2, then a tunnel named
   `teardown-fc2-$DAY` from `I1=$TOOLS/m3-lab02-install-20261119` with the
   committed supervisor, the administrator login and `user nodes` (`Revoked`)
   and `user machines --project 5e6d91a24343968d2a3981a205fb6e61` (both
   `deleted`) with `m3-release-85718976-20261119/tools/vmctl-darwin`
   (`63b8f17b…`). Then close the tunnel exactly as in
   [B.0](#b0-workload-and-node-preconditions-over-the-old-tunnel) and resend
   `observe-tunnel-closed.sh`. The plan refuses any forwarding session.
3. **Cgroup observation (read-only).** Send the pinned
   `observe-service-cgroups.sh` (nothing prepended) as in
   [B.2r step 2](#b2r-rerun-after-the-refused-19-november-plan). Expected:
   CP `main_proc_cgroup=0::/system.slice/agents-cloud-control-plane.service;`,
   all four IDs the `cp-prepare` receipt's (`987`), exe `9b0be3d4…`; helper in
   `…/agents-cloud-helper.service/supervisor`, `Uid: 0 0 0 0;Gid: 61002 …`,
   exe `5081e3da…`, `main_cmdline` naming
   `/opt/agents-cloud-services/releases/5081e3da…/node-agent helper --config /etc/agents-cloud-services/helper.json`;
   node `ActiveState=failed`, `main_pid_none`, no process in its unit cgroup
   (an empty `ControlGroup` prints `control_group_unexpected=[] (tree not read)`);
   **`owned_processes=2`** (the CP and helper main PIDs); `other_processes=1`
   (the object store, PID 1011, exe `fa936e61…`, the same argv as B.2r); the
   three runtime roots `absent`. Anything else stops the phase.
4. **Build r3 (Mac, Docker).** From the full 40-hex merge commit `b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be`,
   twice, byte-identical:

   ```bash
   for i in 1 2; do
     git -C "$K" archive b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be | docker run -i --rm --memory 2600m golang:1.27.3 sh -c \
       'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -buildvcs=false -o /tmp/lab-m3-teardown ./cmd/lab-m3-teardown && cat /tmp/lab-m3-teardown' > "$E/lab-m3-teardown.$i"
   done
   cmp "$E/lab-m3-teardown.1" "$E/lab-m3-teardown.2" && mv "$E/lab-m3-teardown.1" "$E/lab-m3-teardown" && rm "$E/lab-m3-teardown.2"
   shasum -a 256 "$E/lab-m3-teardown"   # must be ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059 (r3)
   ```

   r3's binary pin is `ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059` (two byte-identical builds of
   the merge commit, filled by the pins PR together with `TEARDOWN_SHA=` in
   both `teardown-fc2-*.sh` payloads and their rows in
   [the pin table](#pins-of-the-committed-fresh-cycle-files)). A different hash
   stops the phase. Never stage r2 (`2c67f6f2…`) or `2043a18d` (`421c981e…`)
   for this installation: both are bound to the 18 November one.
5. **Stage.**

   ```bash
   compose "$E/stage-dirs.sh" "$X/teardown-fc2-stage.sh" WHAT=dirs;     send "$E/stage-dirs" "$E/stage-dirs.sh"
   /usr/bin/python3 "$U" "$E/lab-m3-teardown" /opt/agents-cloud-lab/m3-teardown-20261119/teardown-r3/lab-m3-teardown
   compose "$E/stage-binary.sh" "$X/teardown-fc2-stage.sh" WHAT=binary; send "$E/stage-binary" "$E/stage-binary.sh"
   ```

   `WHAT=dirs` refuses an existing stage. `WHAT=binary` refuses anything but
   the single-link binary in `teardown-r3/` and checks the pin in the same call.
6. **Plan (read-only; writes the private manifest under `state/`).**

   ```bash
   compose "$E/plan.sh" "$X/teardown-fc2-run.sh" ACTION=plan DATABASE=<H2′>
   send "$E/plan" "$E/plan.sh"
   ```

   Review the output. Every item must hold; any difference stops the phase:

   - `installation: m3-20261119` and the allowlist lines for
     `m3-install-f18bcf15-20261119`, anchors `…-m3-20261119` and state
     `/opt/agents-cloud-lab/m3-teardown-20261119/state`;
   - `install_journal`: 57 lines, `first_time` at or after 11:42:39 and
     `last_time` at or before 11:48:00 on 2026-11-19, `ticket_source`
     `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119/node.ticket`; record its
     `sha256` (first recorded here);
   - `install_receipts_sha256` equal to the four full values above;
   - `control_plane_account` `{"name":"agents-cloud-cp","uid":987,"gid":987,…}`,
     equal to the install report's `cp-prepare` row and to step 3;
     `relay_project_percent: 50`;
   - `control_plane`: `nodes` exactly
     `[{"id":"fb235e48527d8c1a2f7c2796216921b7","pool":"lab","state":"Revoked","revoked":true}]`,
     `machines_not_deleted: 0`, every hold and `checkpoints_open` `0`,
     `schema_present: true`;
   - `revocation: "revoked"`, `revocation_decision: null`, `database` = H2′;
   - `services`: CP UID/GID 987 in `/system.slice/agents-cloud-control-plane.service`,
     node in `/system.slice/agents-cloud-node.service`, helper in
     `/system.slice/agents-cloud-helper.service/supervisor`;
     `helper_delegated_cgroup: true`;
   - `install_secret_inputs_unhashed` exactly
     `["/etc/agents-cloud-services/ticket"]`; an empty
     `orphaned_ownership_after_account_removal`;
   - the `entries` list: 21 rows, `/var/lib/agents-cloud-node` present or not
     (optional), every other row present.

   Record the printed `manifest_sha256`. **Between plan and apply, send
   nothing else to lab02.**
7. **Apply.**

   ```bash
   compose "$E/apply.sh" "$X/teardown-fc2-run.sh" ACTION=apply MANIFEST_SHA=<reviewed manifest sha256>
   send "$E/apply" "$E/apply.sh"
   ```

   Expected: `stopped_units`, `node_revoked: true`, `control_plane_account`
   987, `database_present` matching H2′, `sshd_reloaded: true` (ssh.service is
   active), `runtime_acceptance: false`. An interrupted or refused apply follows
   [Interruption](m3-lab02-teardown.md#interruption) (re-send the same composed
   `apply.sh` only after an interruption, never after a refusal without review).
8. **Independent observation and parent comparison.**

   ```bash
   compose "$E/observe-teardown.sh" "$X/teardown-fc2-observe.sh" DB=<H2′> CP_ID=<control_plane_account.uid from the plan>
   send "$E/observe-teardown" "$E/observe-teardown.sh"
   /usr/bin/python3 "$PO" "$E/parent-after.json"
   git -C "$K" archive b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be | docker run -i --rm --memory 2600m -v "$E:/e:ro" golang:1.27.3 sh -c \
     'mkdir /src && cd /src && tar -xf - && go run ./cmd/lab-m3-teardown parent-compare --before /e/parent-before.json --after /e/parent-after.json'
   ```

   Pass: `absent_failures=0` (including `/run/credentials/agents-cloud-node.service`);
   the four units `not-found`/`inactive`; no 18443 listener; four
   `m3-20261119` anchors root `0700`; the release `extracted/` and the
   candidate directory present; no account or group for the three names or for
   999, `CP_ID` and 61002 (61003 is the object store's and stays);
   `ip_forward=0`, empty nft ruleset, 0 iptables rules, no `ac*` namespace;
   `sshd_t_ok`; the database and role listings empty for `drop`, exactly
   `ac_m3_dcaab8a3b8ff`/`ac_m3_0efe0a077c80` for `keep`; the dump hash equal to
   `state/complete.json`; object store and PostgreSQL main PIDs equal to the
   plan's; `/run/sshd` present (ssh.service owns it) and `/run/user/999`
   absent; `no_vmm`; the parent comparison equal (a difference caused by
   another project's containers is recorded and needs a reviewer's decision,
   as in the install report).
9. **Mac.** Move the 19 November task key, `known_hosts` and
   `task-guest-ssh.conf` out of `$I1/private` into a new `0700`
   `$TOOLS/m3-lab02-install-20261119-retired/` (archive, do not delete). H3′
   stays separate.
10. **Report** `docs/reports/m3-lab02-fc2-teardown-<DAY>.md`: H1 (fixed),
    H2′, H3′ and H6′ verbatim; steps 1–3; both build hashes; the plan review
    with each value; the manifest SHA; the apply output; the observation table;
    the parent comparison; the Mac cleanup; what stays on lab02.

Lab02 then holds, on purpose: PostgreSQL (and, for `keep`, the one
`ac_m3_*` database), the object store, both releases (`release-m3-f0544afa-20261117`,
`release-m3-85718976-20261119`), both candidates (`candidate-bXdzgpYY`,
`candidate-tdhzf2wX`), the d03d, `m3-20261118` and `m3-20261119` anchors, both
teardown stages, `/run/sshd` and the three pre-existing GID-61002 `/run`
entries. The next installation (M5) is a fresh install with its own
`Installation` record and teardown revision.

## Purge archived secrets (H3′): the 19 November installation

Status: **ran once on 2026-11-19: pass**
([purge report](../reports/m3-lab02-secret-purge-2026-11-19.md), PR #488).
Part L ran on lab02 from 18:33 to 18:39 UTC: plan `9e3229d7…`, receipt
`1357283de24dad8d87753d3f7792bbef6c3e592f4a3e1daddc0e7a459bcb9a71`,
`secret_matches=0`. Part M ran on the Mac from 18:42:22 to 18:42:52 UTC: plan
`cdee3f5e…`, receipt
`9eabc21d731408dc259d59b295df8e46e6ebce213dc6382b45dbaf83624e1f59`. Do not
run it again. H3′ = `purge` was given on 2026-11-19 and recorded as purge-pending in the
[fresh-cycle 2 teardown report](../reports/m3-lab02-fresh-cycle2-teardown-2026-11-19.md#archived-secrets-for-the-purge-step).
This section removes the secret files that teardown r3 archived for that
installation, on lab02 (part L, the purge tool) and then on the Mac (part M, a
separate helper). The two parts are separate runs with separate reviews; part M
never touches lab02 and part L never touches the Mac. The 18 November
installation's anchors stay (H3 = `retain`), and so do the d03d anchors.
Everything in [Conventions](#conventions-for-every-phase) applies, including
the stop conditions, with one exception: the purge does not require boot
`d7a1d856…` (see [What unlink does](#what-unlink-does-on-lab02-and-why-there-is-no-overwrite)).

### What the purge takes as input

The teardown report is the input, and the tool binds it in source
(`internal/m3purge/env.go`, `Bound`):

| Input | Value | Where the tool checks it |
| --- | --- | --- |
| Manifest | `0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c` (`state/manifest.json`) | `--manifest-sha256` must equal it; the file's sha256 must equal it |
| Anchors | `/etc/.agents-cloud-recovery-m3-20261119`, `/opt/.agents-cloud-recovery-m3-20261119`, `/var/lib/.agents-cloud-recovery-m3-20261119`, `/var/lib/agents-cloud/.recovery-m3-20261119` | `--anchors` (`ANCHORS=` in `purge-run.sh`) must equal them in this order; the receipt's `anchors` must too |
| Archived inventories | the report's 21 `inventory_sha256` prefixes, by archive target (`10347ae1` control-plane configuration, `43630aee` server CA, `b03a9376` service agent, `84af9a15` services configuration, `3c0b04b4` input configuration, …) | each must prefix the receipt's value **and** the digest the tool recomputes from the manifest (exact entries), the `06-paths-settled` record (service agent, desktop runtime) or the `03-forwarding-rollback` record (network journal) |
| Journal, dump | install journal `d4f14879…`, dump `9dcd9629…` | the receipt's `install_journal_sha256` and `database_dump.sha256` |

**The purge set comes from the manifest's inventory, not from a hand list.**
The tool walks the teardown's recorded inventory of each archived tree. A
recorded regular file is removed only if exactly one row of the reviewed class
table (`internal/m3purge/spec.go`, `Secrets`, printed by `lab-m3-purge
allowlist`) names it, and only if its recorded owner is the class's owner and
its mode is owner-only. Classes marked required must be present, or plan
refuses:

| Class | Archived tree (source) | Path in it | Owner | Required |
| --- | --- | --- | --- | --- |
| `database-url` | `control-plane-configuration` (`/etc/agents-cloud`) | `private/database-url` | CP account (987, bound from the manifest) | yes |
| `server-tls-key` | same | `private/server-key.pem` | CP account | yes |
| `node-issuer-key` | same | `private/node-ca/ca-key.pem` | CP account | yes |
| `execution-signing-key` | same | `private/execution.key` | CP account | yes |
| `bootstrap-token` | same | `private/bootstrap.token` | CP account | yes |
| `server-ca-key` | `server-ca` (`/var/lib/agents-cloud-m3-ca`) | `ca-key.pem` | root | yes |
| `enrollment-ticket` | `input-configuration` and `services-configuration` | `ticket` | root | yes (both) |
| `publication-credentials` | `services-configuration` | `publication-credentials.json` | root | no |
| `node-identity` | `service-agent` (settled) | `identity.json`; `.identity-<digits>` (an interrupted write) | 61002 | `identity.json` yes |
| `node-certificate-recovery` | `service-agent` | `certificate-recovery.json`, `certificate-recovery-<64 hex>.json`, `.certificate-recovery-<digits>` (an interrupted write) | 61002 | no |

Everything else stays: certificates, configuration, binaries, unit files, the
install tool and journal, the receipts, the network and install journals, the
desktop runtime, every directory, each anchor's `owner.json`, and the whole
teardown state (`manifest.json`, `steps/`, `database.dump`, `complete.json`).
Plan also lists recorded files whose names look secret but match no class
(`kept_secret_like_names`). It keeps them; each one needs a reviewer's decision.

### What the tool verifies

Plan writes nothing outside `/opt/agents-cloud-lab/m3-purge-20261119/state/`.
Before it writes `plan.json`, it requires the following:

- **Host.** lab02 by host name and SMBIOS UUID. The teardown is not running
  (its `state/lock` is not flocked).
- **Teardown records.** `complete.json` is version 2, `installation:
  m3-20261119`, completed (services, paths and listener absent, three accounts
  removed) and bound to the reviewed manifest. The manifest's 21 entries equal
  m3teardown's allowlist, and their sources and targets equal the receipt's.
- **Anchors.** Each anchor is a root `0700` directory on ext4 or XFS, with
  nothing mounted at or under it. Its `owner.json` is the `m3-20261119`
  teardown's own record, byte for byte. Its whole tree equals the teardown's
  records path by path: kind, device, inode, owner, mode, size, sha256 and
  link target. It has no symlink except the archived enablement link, no
  hardlink and no special file.
- **Secrets.** No process holds any of them open (file descriptors and
  mappings in `/proc`).
- **Retained anchors.** The four `m3-20261118` anchors are inventoried in full,
  so that apply can prove they are unchanged.
- **Teardown state.** The whole teardown state directory (lock,
  `manifest.json`, `steps/`, `database.dump`, `complete.json`) is inventoried
  with sha256. The manifest, receipt, the two step records it read and the
  dump must be the ones the receipt binds (`database.dump` = the receipt's
  `database_dump.sha256`). Apply requires the directory unchanged before the
  first removal and after the last, so `teardown_state_unchanged: true` in the
  receipt is an observation, not an assumption.

Apply re-derives the removal set from the teardown records and the class
table, and requires it to equal the plan. It re-takes every observation above.
Then, for each file in plan order:

1. It opens the file's directory through descriptors from the anchor down
   (`O_NOFOLLOW|O_DIRECTORY`, each one the inode the plan recorded).
2. It checks the file's inode identity, hashes it through one descriptor, and
   writes an `intent` record (file fsync, then directory fsync).
3. It checks the file again for open holders and for any change since it was
   hashed (ctime/mtime).
4. It calls `unlinkat`, fsyncs the directory, and writes a `done` record.

After the last file it re-takes everything. Each anchor must then equal the
plan minus exactly the removed paths, and the retained anchors and teardown
records must be unchanged. It fsyncs each touched directory once more and
writes `receipt.json`. The receipt holds what was removed (class, path,
recorded identity and sha256), the before and after listings of each directory
that held a removed file, the before and after inventory sha256 of each
anchor, and the full after inventories.

**Resume.** Re-sending the same apply payload continues from the journal:

- a `done` file must be absent;
- a file with only an `intent` is removed if it is still the recorded inode
  with the recorded hash, or recorded as `absent_at_resume` if it is gone (the
  directory fsync is repeated first);
- anything else refuses.

A completed apply re-verifies and returns the same receipt. A torn journal
record refuses. It is never repaired or removed: stop and review.

### What unlink does on lab02, and why there is no overwrite

What unlink provides here:

- **The name goes away.** `unlinkat` removes the file's only directory entry.
  Each removed file has `nlink` 1 and no holder, so the kernel frees the inode
  and its blocks.
- **The filesystems.** The anchors under `/etc`, `/opt` and `/var/lib` are on
  lab02's root filesystem (Ubuntu cloud image, expected ext4; the observation
  prints it). That filesystem sits in a qcow2 image on the parent. The
  `/var/lib/agents-cloud` anchor is on the XFS data filesystem (`reflink=1`),
  which sits in a sparse raw image on the parent. The tool refuses any other
  filesystem type.
- **The bytes stay on disk.** Neither ext4 nor XFS zeroes freed blocks. The
  bytes stay in the guest's free space until reused, unless a discard
  (`fstrim`, or a `discard` mount option) punches them out of the image file.
  They can still be recovered by guest root reading the block device, or by
  anyone who holds the image files, a copy or snapshot of them, or the
  parent's backups. Below that is the parent's own filesystem and its SSD,
  whose flash translation layer keeps old pages until garbage collection.
- **What ext4 and XFS journal.** ext4 in its default `data=ordered` mode
  journals metadata only, and XFS journals metadata only, so file contents
  are not written to either journal. One exception: an ext4 filesystem with
  the `inline_data` feature stores files of up to about 60 bytes (the token
  and ticket sizes) inside the inode, which is metadata and is journaled.
  Ubuntu's default `mke2fs.conf` does not enable `inline_data`; this
  procedure does not observe the feature list.

What purge gives, then, is that no path on lab02 names these files any more.
Nothing that reads the filesystem can reach them: tools, `tar` or `rsync`
backups of the tree, or a later teardown or install. What it does not give is
erasure of the media.

An overwrite before unlink would reduce what is recoverable for some files,
but it would not give erasure either, and the tool does none:

- **Earlier copies are already in free space.** The install tool wrote the TLS
  leaf key to `/var/lib/agents-cloud-m3-ca/server-key.pem` and then unlinked
  it after copying it to the CP (frozen tool, line 441). node-prepare removed
  the uploaded `node.ticket` after copying it. The node agent writes
  `identity.json` through a temporary file and a rename. None of those freed
  blocks can be overwritten by name, so for these secrets an overwrite of the
  archived copy leaves the earlier bytes recoverable.
- **Where an overwrite would help, it guarantees nothing.** For a secret with
  no earlier copy on the root filesystem (ext4, no reflink), an in-place
  overwrite normally rewrites the same guest blocks, and qcow2 without
  snapshots rewrites an allocated cluster in place, so the guest-visible bytes
  would likely be gone. Below that nothing is assured: a qcow2 cluster held by
  a snapshot or a backing file is copied on write, an XFS extent shared by a
  reflink is copied on write, the parent's own filesystem and backups may keep
  old blocks, and the SSD remaps every write.
- **It would break resume.** An overwrite adds a crash state, a file whose name
  remains but whose bytes no longer match the record. The identity check before
  unlink, and the resume model, depend on that never happening.

So the purge removes names, not bytes, and the decision not to overwrite rests
on the control below, not on an overwrite being useless.

**The control is that these credentials no longer authorize anything**:

- node `fb235e48…` is revoked;
- the control plane is stopped and its units are gone;
- the database and its role are dropped (H2′ = `drop`), so the database URL's
  password authenticates nothing;
- the bootstrap token and both ticket copies belonged to that database;
- the server CA, node issuer and execution key are trusted only by this
  installation's archived configuration.

If erasure of the media is ever required, the remedy is to retire lab02's
disk images and their copies on the parent. That is an owner decision outside
this tool.

**Not purged by this section:**

- the teardown's `database.dump` (`9dcd9629…`, root `0400`): kept as evidence.
  It is the dropped database, including whatever credential hashes and public
  keys the schema stores. The tool only hashes it, to prove it unchanged;
- the QGA evidence directories on the Mac (they hold no secret file
  contents);
- the 18 November anchors (H3) and the d03d anchors.

**Boot.** The purge does not bind the boot. Device and inode numbers are
compared with the teardown's records, so a reboot that renumbers a device
makes plan or apply refuse. That is a stop for review, never a retry.

### Human inputs

| ID | Decision | Form |
| --- | --- | --- |
| **H3′** | Purge the `m3-20261119` archived secrets | given: `purge` (2026-11-19, teardown report). Record verbatim |
| **H8** | Approval of this tool's PR and its pins PR, and of the lab window for part L | review approval; window approval in the task brief |
| **H9** | Part M: go-ahead to purge the Mac's retired copies, after reviewing the M.2 plan | explicit "purge the Mac plan `<plan_sha256>`" |
| **H10** | Part M: archive the 14 allowlisted files still in `$I1/private` into the retired directory first (`archive`), or keep them (`keep`: part M is not run). See [Part M](#part-m-mac-separate-after-part-l-passed) | `archive` or `keep` |

### Part L: lab02

`E=$TOOLS/m3-lab02-secret-purge-$DAY` (`mkdir -m 0700`, new). `K` is a clean
checkout at or after the pins merge of this section. Each `compose`/`send` is
one QGA call. Between plan and apply send nothing else to lab02.

1. **Pre-checks.** [A.1](#a1-mac-power-state), [A.3](#a3-docker), and the lab
   gate (it must begin with `open`). Then:

   ```bash
   E=$TOOLS/m3-lab02-secret-purge-$DAY; mkdir -m 0700 "$E"
   /usr/bin/python3 "$PO" "$E/parent-before.json"
   compose "$E/observe-before.sh" "$X/purge-observe.sh" WHEN=before; send "$E/observe-before" "$E/observe-before.sh"
   ```

   The observation prints, for each of the four anchors, every path with its
   kind, `uid:gid`, mode, links, size, inode and sha256. It never prints
   contents, and it withholds the tickets' hashes (the product never publishes
   them). It tags each path the class table names with `class=`.
   Expect:

   - four anchors present, with filesystems `ext2/ext3` (ext4) or `xfs`;
   - path counts that match the report: 13 under `control-plane-configuration`
     including its root, 6 under `server-ca`, 41 under `service-agent`, 10 each
     under the two configuration trees, and 3 under `install-tool`;
   - `class=` tags on the nine required files, plus any optional ones;
   - the teardown state hashes: `manifest.json` `0950696e…`, `database.dump`
     `9dcd9629…`;
   - four `retained=` lines (record their counts and digests);
   - `absent plan.json`.

   Record `secret_matches=<n>`.

2. **Build (Mac, Docker),** twice from the full 40-hex merge commit `0b1efdbf3de38ca213d0cce308820f9c10bd3198` (PR #481), byte-identical:

   ```bash
   for i in 1 2; do
     git -C "$K" archive <merge commit> | docker run -i --rm --memory 2600m golang:1.27.3 sh -c \
       'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -buildvcs=false -o /tmp/lab-m3-purge ./cmd/lab-m3-purge && cat /tmp/lab-m3-purge' > "$E/lab-m3-purge.$i"
   done
   cmp "$E/lab-m3-purge.1" "$E/lab-m3-purge.2" && mv "$E/lab-m3-purge.1" "$E/lab-m3-purge" && rm "$E/lab-m3-purge.2"
   shasum -a 256 "$E/lab-m3-purge"   # must be the pin: d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245
   ```

   The pins PR fills `PURGE_SHA=` in `purge-stage.sh` and `purge-run.sh`, and
   their rows in [the pin table](#pins-of-the-committed-fresh-cycle-files).
   Until then both payloads refuse. A different hash stops the phase.
3. **Stage.**

   ```bash
   compose "$E/stage-dirs.sh" "$X/purge-stage.sh" WHAT=dirs;     send "$E/stage-dirs" "$E/stage-dirs.sh"
   /usr/bin/python3 "$U" "$E/lab-m3-purge" /opt/agents-cloud-lab/m3-purge-20261119/purge-r1/lab-m3-purge
   compose "$E/stage-binary.sh" "$X/purge-stage.sh" WHAT=binary; send "$E/stage-binary" "$E/stage-binary.sh"
   ```

4. **Plan (read-only for the archive; writes `state/plan.json`).** `ANCHORS`
   is the report's anchor list, comma-separated, in the report's order:

   ```bash
   compose "$E/plan.sh" "$X/purge-run.sh" ACTION=plan \
     MANIFEST_SHA=0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c \
     ANCHORS=/etc/.agents-cloud-recovery-m3-20261119,/opt/.agents-cloud-recovery-m3-20261119,/var/lib/.agents-cloud-recovery-m3-20261119,/var/lib/agents-cloud/.recovery-m3-20261119
   send "$E/plan" "$E/plan.sh"
   ```

   Review the output. Every item must hold:

   - **`teardown`.** `manifest_sha256` `0950696e…`, `install_journal_sha256`
     `d4f14879…`, `database_dump_sha256` `9dcd9629…`, `database: drop`,
     `control_plane_uid`/`gid` 987, the four anchors, and 21 `archived` rows.
     Each `inventory_sha256` has the report's prefix and each `paths` count
     equals step 1. Record `receipt_sha256`; it is the teardown's
     `complete.json`.
   - **`removals`.** Exactly the step-1 `class=` lines: the same paths, and for
     each the same owner, mode, links 1, size, inode and sha256 (`withheld` for
     both tickets). That is nine required files (five CP files, `ca-key.pem`,
     two `ticket`s and `identity.json`) plus any optional ones step 1 tagged.
   - **`kept_secret_like_names`.** Empty, or each entry reviewed and named in
     the report. If you are unsure about one, stop.
   - **`anchors`.** Four rows on `ext4` or `xfs`. The path counts equal step 1.
   - **`retained_anchors`.** Four rows `present: true`. The counts equal
     step 1's `retained=` lines.
   - **`teardown_state_paths`.** The number of paths in the teardown state
     directory (its root, the lock, `manifest.json`, `steps/` and each step
     record, `database.dump`, `complete.json`); step 1 prints
     `teardown_steps=<n>`.

   Record `plan_sha256`.
5. **Apply.**

   ```bash
   compose "$E/apply.sh" "$X/purge-run.sh" ACTION=apply PLAN_SHA=<reviewed plan sha256>
   send "$E/apply" "$E/apply.sh"
   ```

   Expected:

   - `removed` equals the plan's removals, each with `absent_at_resume: false`;
   - in `directories`, each file is in `before` and missing from `after`;
   - `retained_anchors_unchanged: true` and `teardown_state_unchanged: true`;
   - `overwrite` reads `none: …`.

   Record `receipt_sha256`. After an interruption (a QGA timeout or a
   transport error), re-send the same composed `apply.sh` once. A `refused:`
   stops the phase: review the journal under `state/steps/` and never delete
   anything to make it pass.
6. **Independent observation and parent comparison.**

   ```bash
   compose "$E/observe-after.sh" "$X/purge-observe.sh" WHEN=after; send "$E/observe-after" "$E/observe-after.sh"
   /usr/bin/python3 "$PO" "$E/parent-after.json"
   ```

   Pass:

   - `secret_matches=0`;
   - each anchor's lines equal step 1's minus exactly the removed paths (diff
     the two outputs; only `when=`, the date, the removed lines and the
     per-anchor counts may differ). One more difference is allowed: the size
     of a directory that directly contained a removed file may change; its
     inode, owner, mode and nlink must not. On XFS the unlink can turn such a
     directory into short form, stored in its inode (the 19 November run saw
     `service-agent` go from 4096 to 183, its eight remaining entries;
     [report](../reports/m3-lab02-secret-purge-2026-11-19.md#the-unlisted-difference));
   - the four `retained=` lines and the teardown state hashes are byte-equal to
     step 1;
   - `plan.json` and `receipt.json` are present, with the receipt's sha256
     equal to apply's `receipt_sha256`;
   - the parent comparison is equal, as in the teardown (`parent-compare` of
     `lab-m3-teardown` at `b9cf99a7`).

### Part M: Mac (separate; after part L passed)

The Mac half is `mac-secret-purge.py` in `$X`, run with `/usr/bin/python3 -I`
(3.9; it refuses without `-I`). It acts only on
`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired`
(`D`), which must be a `0700` directory owned by you with no symlink on its
path. It never moves files. Its state goes in a new `0700` directory outside
`D`. It uses the same plan → review → apply discipline as part L:

- **Plan.** It records each path's device, inode, mode, owner, links, size
  and sha256.
- **Allowlist.** It removes only regular single-link files that its allowlist
  names (`SECRET_RULES`):
  - `<name>.password` (the six account passwords);
  - `bootstrap.token`;
  - `node.ticket`;
  - `m3-forward-key` (the task SSH private key);
  - `state-<name>/session.json` (the CLI sessions: cookie and CSRF token).
- **Kept.** It keeps everything else and lists it: `m3-forward-key.pub`,
  `m3-guest-known-hosts`, `task-guest-ssh.conf`, and in each `state-*`
  directory the `.lock` and the `request-*.json` records (idempotency keys
  and request bodies of a control plane that no longer runs; not
  credentials).
- **`$I1/private`.** Plan and apply refuse while any allowlisted name is still
  in `$I1/private` (`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119/private`);
  observe lists those names (`still_in_i1_private <class> <name>`, then
  `i1_private_matches=<n>`). A purge of `D` alone would leave those copies
  and look complete.
- **Apply.** It re-verifies the whole directory before the first removal. Per
  file it opens the file's directory through `O_NOFOLLOW|O_DIRECTORY`
  descriptors from `D` down (each the inode the plan recorded), re-checks the
  file through that descriptor, writes an fsynced intent record, checks that
  inode, size, links, ctime and mtime are unchanged since the hash, unlinks
  the name through the descriptor, fsyncs the directory and writes a done
  record. It resumes from that journal and writes a receipt.

**Where the files are (read-only listing, 2026-11-19, names, sizes and modes
only).** The review of the tool listed both directories:

- `D` holds only the four files that teardown step 9 moved:
  `m3-forward-key` (399 bytes), `m3-forward-key.pub`, `m3-guest-known-hosts`
  and `task-guest-ssh.conf`, all `0600`.
- `$I1/private` still holds the six `*.password` files, `bootstrap.token`,
  `node.ticket`, `fetch-token.sh`, `server-ca.pem`, the installation's JSON
  inputs (`role-*.json`, `project-*.json`, `node-capacity.json`,
  `artifact-policy.json`, `desktop-template.json`, `project-quota.json`), a
  `.lock`, and the six `state-*` directories (`admin`, `operator`, `owner`,
  `viewer`, `foreign`, `foreign-owner`), each with `.lock`, `session.json`
  and, for `admin` and `operator`, `request-*.json` records.

This matches the teardown report, not the later coordinator note: the
passwords, the token, the ticket and the sessions were never moved into `D`.
As things stand, M.1 shows `secret_matches=1` (the task key) and
`i1_private_matches=14`, and M.2 refuses. Part M therefore needs one more
owner decision first:

| ID | Decision | Form |
| --- | --- | --- |
| **H10** | The 14 allowlisted files still in `$I1/private`: `archive` (move them into `D` with M.0, then purge them with the rest in M.2–M.3) or `keep` (they stay "kept by policy" as the teardown report says; part M is then not run, and the task key stays archived in `D`) | `archive` or `keep`, stated explicitly |

**M.0 (only for H10 = `archive`).** Move, never copy, the 14 files into `D`.
`mv` within one APFS volume is a rename: it writes no second copy of the
bytes. The six `state-*` directories move whole, so their kept request records
and locks come with them:

```bash
I1=$TOOLS/m3-lab02-install-20261119; M=$TOOLS/m3-lab02-install-20261119-retired
ls -la "$I1/private" "$M" > "$E/mac-m0-before.txt"                                                     # names only
for n in admin.password operator.password owner.password viewer.password foreign.password \
         foreign-owner.password bootstrap.token node.ticket state-admin state-operator state-owner \
         state-viewer state-foreign state-foreign-owner; do
  [ -e "$M/$n" ] || [ -L "$M/$n" ] && { echo "refused: $M/$n exists"; break; }
  [ -e "$I1/private/$n" ] && [ ! -L "$I1/private/$n" ] || { echo "refused: $I1/private/$n missing or a symlink"; break; }
  mv -n "$I1/private/$n" "$M/$n" || break
done
ls -la "$I1/private" "$M" > "$E/mac-m0-after.txt"                                                      # names only
```

A `refused:` line stops part M: review, never force. M.1 then shows
`i1_private_matches=0` and 15 `class=` lines in `D`.

```bash
M=$TOOLS/m3-lab02-install-20261119-retired
MS=$TOOLS/m3-lab02-mac-purge-20261119            # new; the helper creates it 0700
/usr/bin/python3 -I "$X/mac-secret-purge.py" observe --dir "$M" | tee "$E/mac-observe-before.txt"     # M.1
ls -la "$TOOLS/m3-lab02-install-20261119/private" > "$E/mac-i1-private.txt"                            # names only
/usr/bin/python3 -I "$X/mac-secret-purge.py" plan --dir "$M" --state "$MS" | tee "$E/mac-plan.txt"     # M.2
# review; H9 names the plan_sha256
/usr/bin/python3 -I "$X/mac-secret-purge.py" apply --dir "$M" --state "$MS" --plan-sha256 <plan_sha256> | tee "$E/mac-apply.txt"   # M.3
/usr/bin/python3 -I "$X/mac-secret-purge.py" observe --dir "$M" | tee "$E/mac-observe-after.txt"      # M.4: secret_matches=0, i1_private_matches=0
tmutil listlocalsnapshots / > "$E/mac-local-snapshots.txt"; tmutil destinationinfo > "$E/mac-tm-destinations.txt" 2>&1
fdesetup status > "$E/mac-filevault.txt"
```

Review M.1 and M.2:

- M.1: `i1_private_matches=0`. Anything else stops part M;
- the `remove` lines are exactly the 15 files above: six passwords,
  `bootstrap.token`, `node.ticket`, `m3-forward-key` and six
  `state-*/session.json` (no ticket hash is printed);
- every other path is a `keep` line, including each `request-*.json` and
  `.lock`;
- `kept_secret_like` is empty (`fetch-token.sh` stays in `$I1/private`; it is
  a composed payload, not a token), or each entry is reviewed one by one.

On the Mac's APFS volume, unlink removes the name. The blocks can survive in
APFS local snapshots and in Time Machine backups taken while the files
existed. FileVault encrypts them at rest. Record those three observations in
the report. Deleting snapshots or backups is outside this step.

**Report** `docs/reports/m3-lab02-archived-secret-purge-<DAY>.md`:

- H3′, H8, H9 and H10 verbatim;
- both build hashes;
- step 1 and step 6 (counts and `secret_matches`);
- the plan review item by item;
- the plan and receipt hashes;
- the apply output;
- the parent comparison;
- H10 verbatim, and part M (M.0 for `archive`, M.1–M.4, the three Mac
  observations), or "not run" for `keep`;
- what remains, by design: the dump, the Mac evidence, and the media-level
  limits above.

## Non-blocking follow-ups found while preparing this runbook

| ID | Item | Effect if not done |
| --- | --- | --- |
| O-1 | Adapter revision: record the close `reason` next to `closeCode`, treat only `4409` as busy, assert the documented codes for viewer input, revocation and lifecycle closes; make `memory_probe_fake.mjs` send the product's close frames ([#440 note](../reports/gateway-close-reasons-2026-11-18.md#m3-browser-adapter-note-only-nothing-changed-in-scriptslab)) | failures stay diagnosable from the status text and screenshot; no new pin needed now |
| O-2 | A reviewed `vm.sh` allowlist entry (or helper) for one `exec-job-start`/`exec-job-wait` smoke on the workflow machine, to give #434 its first lab evidence; optionally switch the runner's detached `systemd-run` install to exec jobs (new runner pin) | the fresh image carries the v2 agent, but no lab job runs in this sequence |
| O-3 | Rebuild the minimal Linux rootfs (and `--network-rebind`/`--preview` variants) with the new agent | only matters for non-M3 workflows |
| O-4 | `observe-terminal.sh`: **done.** The database selection came with PR #452 (optional `DB=` from the `cp-prepare` receipt; see H2). The lab-tooling maintenance after #471/#472 reads the NODE row from `node_inventory` (`inventory_state`, raw `stored_state` beside it) and adds the `node_qualifications` times ([observation report](../reports/m3-rerun8-terminal-observation-2026-11-19.md#effect-on-the-plan)) | none: its rows in [m3-loopback-origin](m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins) were pinned at merge `f01b9f1d` (PR #476) |
| O-5 | Commit a `slot-chain.sh` equivalent (wait for `rotation.last`, then `gate-watch.sh`, then `run.sh` once) | the operator runs E.6 by hand, as the procedure already describes |
| O-6 | **Done in source by teardown revision r3: see [Fresh-cycle 2 teardown](#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3); the lab run waits for its pins PR, H2′, H3′ and H6′.** Original item: a reviewed teardown revision for the fresh installation (new journal, receipts, anchors). Keep the object store (`agents-cloud-local-object-store.service`, `agents-cloud-store` 61003, `/var/lib/agents-cloud-local-store`, `/var/lib/agents-cloud/local-object-store` and its backing file) as an unrelated, preserved lab prerequisite, as r2 does (`internal/m3teardown/plan.go:726`, `checkUnrelated`). Take the CP UID/GID from the fresh `cp-prepare` receipt, not r2's fixed 987. Keep `observe-service-cgroups.sh`'s `OWNED` equal to the new tool's `ownedCgroups`. Bind the fresh install tool, not 18 November's: `internal/m3teardown`'s `ToolSHA256` (`6754ca3c…`), `ToolTestSHA256` and `ToolDir` (`m3-install-6754ca3c-20261118`) describe the torn-down installation only. The fresh tool is `scripts/lab/m3_lab02_install.py` `f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee` (P-7, merge `990e7a1e`), with tests `13386d66164db140dd30b2ce2953c3ae6a9a9b65666349a505bc96c079ef2589`, in `/opt/agents-cloud-lab/m3-install-<TOOL8>-<DAY of D>`; freeze those bytes as new testdata, as `testdata/install-20261118/` does for the old run. Its `node-prepare` receipt adds `relay_project_percent` (`checkReceipts` decodes receipts leniently, so r2 is unaffected; bind the value in the new revision) | needed before M5 reuses the fixed service identity |

## Gap list: human-only vs delegate

**Needs a human:**

- H1–H7 above (revocation path, database, anchor purge, release commit,
  `relay_project_percent`, PR and window approvals, the irreversible step C).
- Release trust: the release is signed with a disposable test key generated
  for this cycle. Production signing-key custody, rotation and public-key
  distribution (D-03/D-04) and the source-publication location for the MPL
  noVNC file stay owner decisions; nothing here makes a production release.
- Physical Mac state: lid open or an external display, AC power, no sleep.
- Purging the archived secrets: the 19 November anchors (H3′ = `purge`) have a
  reviewed tool and section, [Purge archived secrets (H3′)](#purge-archived-secrets-h3-the-19-november-installation),
  which needs its pins PR, H8 and H9 before it runs; the 18 November anchors stay (H3 = `retain`).
- Any lab02 reboot, a failed or uncertain teardown step, an expired enrollment
  ticket, a qualification failure or any stop condition: the next action is a
  review decision.
- Independent review of this PR, of the P-7 pin PR and of the node-agent lock
  fix (P-1).

**A delegate can do, once its inputs exist:**

- all builds (teardown binary, release, Mac vmctl), deliveries and payload
  sends in B–F;
- drafting the P-2 pins PR and the P-7 install-tool pin PR (values come from
  C.1/C.5, H5);
- running the tests, writing the four reports, and settling machines with the
  confirmed `vm.sh` delete.

## Pins of the committed fresh-cycle files

Payloads and helpers added for this sequence (`scripts/lab/m3_lab02_fresh/`)
and the test file. Pinned from merge `a28fd4d6` of PR #452 (head `917b7760`,
after its review fixes) and verified against the files at that merge commit.
The five H3′ purge rows were pinned from merge `0b1efdbf` of PR #481 (head
`fa0f1c93`, after its review fixes): `purge-observe.sh`, `mac-secret-purge.py`
and the test file as at that merge; `purge-stage.sh` and `purge-run.sh` with
`PURGE_SHA` filled by the pins PR (the binary from two byte-identical builds
of that merge, 8,982,218 bytes):
`d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245`.

| File | SHA-256 |
| --- | --- |
| `teardown-stage.sh` (changed: r2 binary, `WHAT=bindir`) | `cdc1f59b1e699b825da6438c2db9dbdbd46a94460cfdf9aa4f36d99355b067a4` |
| `teardown-run.sh` (changed: r2 binary) | `da968fd8a6eb364ea584d1e39609ac7344ac274912cb749a8350cafe355e1e70` |
| `teardown-observe.sh` (read-only) | `c4a5ea65b9feb7666bd687001588bca35d33db3dafd8b99061d2361dd26abf0b` |
| `release-stage.sh` | `8460c6d7e2ac2f375d798ef3687596279abe791d0bb0de1028e4f6db6e977281` |
| `release-verify.sh` | `d61ccf2f826652198ba6fd21ed6b30588e587114680eddad97143d2f8cc7e5ac` |
| `desktop-stage.sh` | `252cccbebcddb3c67db57d82bbfd686b5b272334cc4f7a739fd9ee6af466f23e` |
| `desktop-admission.sh` | `3e6144e70c73943f281a5d4448514d3d8e1180dc946c3b9309827334e440f9f6` |
| `desktop-build.sh` | `e3912dc7278ee418d85811aebab5cf5cd73486104964a119caa17172dbb9a0a5` |
| `candidate-verify.sh` (read-only) | `c6894a0110f2e31095782786b70dda1ced0362f080ff76274631540f0526647e` |
| `install-stage.sh` | `9a391d4a941d77a9b2b343626b4913a5c720d838f54769b47fd75431fab6adca` |
| `install-seal.sh` | `8277857e70d1306b9c5a35e85f9cc67c8e0fcf1feb4a85e801a6aa31116c5a59` |
| `install-tool.sh` | `e30df3e6cd2dcb9adcf5e9509249115a60c1c00b3e5556babd7d3bff306b666f` |
| `fetch.sh` (read-only; secret output for `bootstrap-token`) | `2493f341f6fa291989a7d1c2001982677f73aa3a7e6f7a37e8d12699fa031ab9` |
| `node-plan.sh` | `4c9705496a08f6c722b6ee4c16a7c7e293d4b985cabc1e1af0491dffccb82619` |
| `node-apply.sh` | `90004c6e8585e40349cf3ffa13462d79b3e57dadfc6fb7314c9cb92cab822bea` |
| `tunnel-supervisor.sh` (Mac) | `27d241174c6f688bb998ae61b0a232afcc177f47d2c8a107b9142a77d2977a6a` |
| `bootstrap_redeem.py` (Mac) | `623044933e3440f164233a41806a936ee251f7d30b1739c12c33b04412e55617` |
| `teardown-fc2-stage.sh` (new: r3 stage for the 19 November installation) | `7550b152eadc247e57c9d1f325156a664007d489d7dea28805c070305f567792` |
| `teardown-fc2-run.sh` (new: r3 plan/apply, revocation fixed to `revoked`) | `30ea4b1f62406c5744630a2c79e26d7217644c13efcd1b663465a8840202f27e` |
| `teardown-fc2-observe.sh` (new, read-only) | `bb4be2aa9d72ea093b48b9fc7756232749824622bc6e5fda13635a2b6f249a4e` |
| `purge-stage.sh` (new: H3′ purge stage) | `58a8ee923faabf0bb9bde0f4d7f238ab7724aa62b264d57b116672558716a538` |
| `purge-run.sh` (new: H3′ purge plan/apply) | `8578949e07f2a4d79e7e9f7947e6d45097a0c21cf8c309809282ec7135d6cbe2` |
| `purge-observe.sh` (new, read-only) | `6e5c80ad450d9ccbe02832c5a01d5aff7a267210640dc170a41f5f052988bc56` |
| `mac-secret-purge.py` (new, Mac: H3′ part M) | `472300c239d07e1f8210abe690be4b6f1a52e0464e48a253046c5ced8d69917d` |
| `scripts/lab/test_m3_lab02_fresh.py` (changed: H3′ purge payload and Mac purge tests) | `260fdbce462512f5c32aea9aa9e0180fe4f8769ebf897850289f9f465a2dc719` |

Pins used here from elsewhere: the QGA payloads and operator helpers in
[m3-loopback-origin](m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)
(`observe-revoked.sh`, `observe-terminal.sh` and the operator-helper test file
changed after #471/#472 and were pinned there at merge `f01b9f1d`, PR #476),
the [runner pin](m3-loopback-origin.md#current-runner-pins),
the [executor pins](m3-loopback-origin.md#current-executor-pins),
and the builder `ddb49fc2…`/`a4ac25cb…`. The teardown binary is now r2
(`2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e`, built from `fefb13505019fdd87b7539386129ed80f993a8a8`). The
fresh-cycle 2 teardown uses r3 instead
(`ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059`, built from `b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be`).

The teardown cgroup fix (PR #460, merge `fefb1350`, head
`f813b25f`) changes `teardown-stage.sh`, `teardown-run.sh` and the test file.
Their rows were pinned by its pins PR: the test file's row from the merge commit;
the two payload rows from their bytes with `TEARDOWN_SHA` filled in by that pins
PR (the only change to them after the merge), verified against the files at its
merge commit. Their earlier bytes (`fad90517…`, `c051d7f5…`, `0267dbbb…`), pinned
at merge `a28fd4d6`, stay the 19 November run's provenance (they ran the
`2043a18d` binary) and must not be sent again.

Teardown revision r3 (P-9) adds the three `teardown-fc2-*.sh` payloads and
changes the test file. Their rows were pinned by its pins PR: the test file's
and `teardown-fc2-observe.sh`'s rows from merge `b9cf99a7` (PR #474, head
`af32f26a`, after its review fixes); the two other payload rows from their
bytes with `TEARDOWN_SHA` filled in by that pins PR (the only change to them
after the merge), verified against the files at its merge commit. The previous test-file pin
`7c11faa0…` (from #460's pins PR) describes the r2-era file. The r2 payload
rows above are unchanged.

## Validation of this revision

Author's revision (`dab40cc7`) and the independent review (PR #452 review
commit; no lab access):

- `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_fresh.py`
  under Python 3.9.6 and `/bin/bash` 3.2.57, and under uv Python 3.12: 44 tests
  OK. They prove that each lab02 payload refuses every missing or malformed
  prepended value before anything runs and that well-formed values reach only
  the root/host check. The `Relocated*` tests then run every mutating payload
  past its host check, on a temporary root with lab02's identity files and
  fakes for the GNU-only and root-only tools, and exercise each later refusal:
  existing targets, links and extra files, unsealed or mis-hashed tools and
  binaries, the wrong boot, the decision-record rules, a failed preflight, a
  second builder start, and every way the release bootstrap can fail; they also
  check the exact argv the teardown tool, the install tool and `vmctl` receive,
  and that `teardown-run.sh` execs the tool. The fixed pins equal the
  repository's `verify-bootstrap.py`, builder, normalizer, the builder's host
  pins and the teardown runbook's binary pin; the teardown payloads never name a
  path or account the teardown's process guard refuses; every file here has one
  pin row; and the Mac helpers refuse unsafe inputs without starting `ssh` or
  sending a request. Each review fix was checked against the author's payload:
  the new tests fail there (8 relocated tests, 4 `bootstrap_redeem.py` tests).
- `test_m3_lab02_operator_helpers.py` (`observe-terminal.sh` `DB` selection):
  OK; the two new tests fail on the `0ef22cd9` payload.
- `go test -count=1 ./internal/m3teardown/ ./cmd/lab-m3-teardown/` and `go vet`
  in `golang:1.27.3` (`M3_TEARDOWN_CONTAINER=1`): OK, `gofmt` clean. With the
  live install tool, its tests, the installation runbook and the packaged unit
  and sysusers file each edited, the teardown tests still pass; editing any
  frozen copy (now including the sysusers file, hash-checked) fails
  `TestProductionPins`. `git archive 2043a18d` still builds `421c981e…`.
- C.1 as written here was run on the Mac at `dab40cc7`: two network-less builds
  byte-identical (about 80 s), no private key in the output, and the output
  verified by `vmctl release verify` with the public key (a wrong version is
  refused).
- Teardown cgroup fix (r2, no lab access): `go test`/`go vet`/`gofmt` of
  `internal/m3teardown` and `cmd/lab-m3-teardown` in `golang:1.27.3` as root
  pass; seven targeted mutations of the fix are each caught; the `2043a18d`
  tool fails its own plan/apply tests on the corrected fixture with the lab02
  message. The independent review added an apply-time check that the manifest's
  `helper_config_sha256` and `helper_delegated_cgroup` agree with its own
  inventory of `helper.json` and the smoke profile, an undelegated plan **and
  apply** test, three more look-alikes, and whole-name matching plus the old
  binary directory's exact shape in `WHAT=bindir`; each is revert-sensitive. The fresh-cycle suite (48 tests) and the operator-helper suite (81
  tests, including `observe-service-cgroups.sh`) pass under `/usr/bin/python3`
  3.9 and `/bin/bash` 3.2. The r2 payloads refuse until the pins PR fills
  `TEARDOWN_SHA`.
- Object-store observation fix (no lab access): `test_m3_lab02_operator_helpers.py`
  and `test_m3_lab02_fresh.py` pass under `/usr/bin/python3` 3.9 and
  `/bin/bash` 3.2. The `observe-service-cgroups.sh` fixture now models the lab02
  four-process shape, with the object store at PID 1011, UID/GID 61003 and the
  script's argv. The tests check the following:
  - `owned_processes=3` and `other_processes=1` on the lab02 shape, and `owned_processes=0` on the pre-install shape;
  - the object store section;
  - the cgroup classification, including prefix look-alikes and children, and
    the `0::` line read wherever it is in the file, as the tool reads it;
  - the other-process lines printed as they were classified (no second `/proc` read);
  - complete counts beyond the print bounds;
  - equality of `OWNED` and the Go `ownedCgroups`, and of the script's argv with the Go fixture's.

  The `0c4f5f45` payload fails 9 of these tests, and the PR head `5844a3cf` payload (first line only, `/proc` re-read) fails the 2 review-fix tests. Widening the subtree match to a
  bare prefix match, or dropping an `OWNED` entry, makes the tests fail. Go (test files only,
  so the r2 binary is unchanged): `go test`/`go vet`/`gofmt` of
  `internal/m3teardown` and `cmd/lab-m3-teardown` pass in `golang:1.27.3` as
  root. The fixture's object store now carries its real argv, and
  `TestObjectStoreIsNotOwned` covers it and 9 owned look-alikes.
- Not established: none of these payloads has run on lab02; the real
  `debugfs`, `systemd-run`, `release extract` and teardown behaviour is
  established only by the lab run and its independent observations.
