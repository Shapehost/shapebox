# M5-H9 purge, part L (lab02), for the M-B abandon teardown, 24 November

**Result: part L passed.** `lab-m5-purge --teardown m-b` removed the 9
archived secret files from the `m5-20261122` anchors in one apply.
- Plan `dfff5efbe1796bded10e08dc254a1e76aae9a039160a0c8447529bac9119babc`.
- Receipt `30047db50a918d058df011da9cb400e1b8b99ee100d382489d9a083bd4316336`.
- The removals are exactly `MB.Exact.Removals`: the five CP files, the server
  CA key, the two tickets and the node `identity.json`. No optional class was
  present.
- The independent observation after the apply reads `secret_matches=0`.
- Each anchor's listing equals the one before, minus exactly the 9 removed
  lines.
- The 16 retained anchors (the 12 M3/d03d anchors and the four M-A
  `m5-20261120` anchors) and the teardown state (manifest, receipt, step
  records, database dump) are byte-equal to before.
- The parent comparison is equal.

lab02 stayed on boot `d7a1d856-0f6c-4926-9782-064907e41b68`. lab01, other VMs
and other containers were not touched. **Part M (Mac) was not run.** The W2′
`$P` (`m5-lab02-install-20261122/private`) waits until the W2″ reinstall has
started from fresh keys and sessions
([precondition](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed)).

**Operator takeover.** The first operator (a delegate) built the tool, closed
the gate at 2026-11-23T23:48:49Z and waited for the lab-host drain. Its
session ended at a usage limit at 00:19Z, with **nothing sent to lab02**. A
second operator took over the closed window at **07:16:08Z**. It rewrote the
gate line under its own name and re-derived every time-bound precondition
(below). The lab02 part ran from 07:37:33Z to 07:41:05Z. The gate was
reopened at 07:41:53Z.

## Decisions (verbatim)

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a) and M5-H9(b) (coordinator, under the user's 2026-11-22
  delegation, in the task brief):** "APPROVAL: the coordinator (user's
  2026-11-22 delegation) gives M5-H9(a)/(b) for this m-b part L run IN
  ADVANCE (the advance conditional GO form the runbook allows since #561),
  valid ONLY IF every runbook precondition passes at the moment you act; the
  apply binds the reviewed plan hash; re-check time-bound preconditions right
  before the apply. Any unexpected plan item or output → STOP per the stop
  table; never resend; report."
- **Takeover (coordinator, 2026-11-24 07:12Z):** "The coordinator's advance
  conditional GO stands under the same preconditions as in the brief."
  - M5-H9(a)'s review part: the binding PR #616 (merge `64ebdc32`, #618) and
    its pins PR #619 (merge `40736ab6`) were reviewed and merged before this
    window.
  - M5-H9(b): the runbook's form names the reviewed `plan_sha256`. The GO was
    given in advance, valid only if the conditions held. Every L.4 review item
    held, by script, item by item (`plan-review.txt`, below). The time-bound
    preconditions were re-checked at **07:40:19Z** (`preapply-check.txt`).
    Only then was the apply sent. It names
    **`PLAN_SHA=dfff5efbe1796bded10e08dc254a1e76aae9a039160a0c8447529bac9119babc`**.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at **`40736ab60a6630a8eca7c3a163ce7db8fdcbf7f2`** (#619, the pins merge), sections [M5-H9 for M-B](../runbooks/m5-lab02-installed-transition.md#m5-h9-for-m-b-the-m-b-purge-binding-plan) and [part L](../runbooks/m5-lab02-installed-transition.md#part-l-lab02) |
| `K` | clean checkout of `40736ab6` (`~/.local/share/agents-cloud-tools/k-h9mb-40736ab6`, `git status --porcelain --ignored` empty, re-checked at takeover) |
| Payload pins | `purge-stage.sh` `ed126d70…`, `purge-run.sh` `b7fc9428…`, `purge-observe.sh` `bff22496…` (= the pin rows); `qga.py` `47478b0b…` (UUID-pinned `cb9d447f-…`), `upload.py` `e0832e63…`, `parent-observe.py` `9c2fc155…` |
| Bound teardown | M-B (`--teardown m-b`, abandon `w5-i2`): manifest `1c0565c6…`, receipt `c510f291…` ([M-B attempt-3 report](m5-lab02-mb3-2026-11-23.md)) |
| Evidence | `~/.local/share/agents-cloud-tools/m5-lab02-secret-purge-m-b-20261124/` (`evidence-sha256.txt`, 86 files; no `private/`) |
| Gate | before: `open 2026-11-23T20:59:34Z (M-B attempt 3 APPLIED: …)`. Closed (first operator): `closed m5-h9-mb 2026-11-23T23:48:49Z`. Taken over: `closed m5-h9-mb 2026-11-24T07:16:08Z`. Reopened: `open 2026-11-24T07:41:53Z (M5-H9 part L m-b PASS: plan dfff5efb, receipt 30047db5, 9 removed, secret_matches=0, retained anchors and teardown state unchanged; parent compare equal)` |
| Mac (A.1–A.2) | below |

Every send returned `qga_exit=0` with QGA `exitcode` 0 and an empty
`stderr.txt`. Each saved `payload.sh` is byte-equal to its composed file.
Each step was sent once.

| Send | Sent / returned (UTC) | Composed | Output |
| --- | --- | --- | --- |
| `observe-before` | 07:37:33 / 07:37:43 | `2dacc9fa…` | `6488996f…` |
| `stage-dirs` | 07:38:42 / 07:38:43 | `efc20785…` | `11a835e2…` |
| upload | 07:38:43 | — | `uploaded 9151340` |
| `stage-binary` | 07:38:46 / 07:38:46 | `9cac2c46…` | `2b259549…` |
| `plan` | 07:39:08 / 07:39:11 | `7ba96b70…` | `8e53d8a8…` |
| `apply` | 07:40:30 / 07:40:33 | `2cf3eae4…` | `919aa13f…` |
| `observe-after` | 07:40:55 / 07:41:05 | `9433dd0c…` | `bd64dc9b…` |

## A pre-checks (re-derived at takeover)

**A.1 Mac.** The first operator's A.1 window (full wake 23:47:41Z) does not
carry over: the Mac slept and dark-woke overnight. At takeover the newest
lines were `Sleep … 'Maintenance Sleep'` at 07:05:39Z and a `DarkWake` at
07:05:58Z, then a full wake (`DarkWake to FullWake … HID Activity`) at
07:05:59Z. The runbook's rule counts the newest `Sleep`/`DarkWake`/`Wake`
line, which is that 07:05:59Z `Wake`. So A.1 could pass only from 07:35:59Z.
The operator waited, and sent nothing to lab02 before then. The first send
(07:37:33Z) came 1,894 s after that line.

A scripted check (`precheck.sh`) ran before L.1, L.3, L.4 and the apply.
Each run passed every item:
- the gate reads this window's `closed m5-h9-mb 2026-11-24T07:16:08Z` line;
- AC power;
- lid closed with `AppleClamshellCausesSleep = No` (external display; the
  form the brief accepts);
- `pmset -g systemstate` lists `CPU Graphics Audio Network`;
- the newest Sleep/DarkWake line is more than 30 minutes old (1,833 s at
  07:36:31Z; 2,061 s at the pre-apply check, 07:40:19Z), and no Thermal line
  in that time (the newest is 9.5 h old). The script's pattern left out the
  runbook's `Wake` lines (see Deviations). The 07:05:59Z `Wake` line was
  1,832 s old at 07:36:31Z;
- `caffeinate -dims -t 7200` PID 20089 asserts (07:16:41Z–07:41:53Z,
  `caffeinate-takeover.txt`, killed at the end);
- the parent's `docker ps` lists no `labci-`/`-go`/`-pg` container.

The Mac boot is unchanged since 2026-11-23 12:45:09Z, so there was no reboot,
and `lsof_exit=1` (no 18443 listener). The Mac load average was high at
takeover (76, from another project's Playwright tests) and fell to about 10
by the apply. That is not a runbook item, and only the QGA sends ran in this
window. The first operator's `caffeinate` (PID 41792, 23:47:46Z) had ended
before the takeover.

**Colima.** Only other projects' long-lived containers, as in M-B3, plus
`ux2-previews-pg` (another project's `postgres:18.6-alpine`, started
07:29:06Z, no CPU limit, 0.00 % CPU). That is one idle container, within the
coordinator's "at most one container" rule. No agents-cloud test ran there.
Colima was used once, for the `parent-compare` run after the last lab02 send.

**A.4 tool.** `lab-m5-purge` in the evidence directory re-hashed at takeover:
`711ed625…`, 9,151,340 B (= `PURGE_SHA`).

## A.G drain (operator drain, no coordinator `draining:` line)

The gate file had no `draining:` line, so the first operator took the
runbook's operator path. It wrote its own `closed` line first (23:48:49Z),
then took `parent-drain-check.json` (`5b8348d9…`, 23:48:50Z). That listed
three lab-host test containers: **`mx2-c28cb609-go`, `spd-s4-s3-go` and
`spd-s4-base-go`**. Nothing was touched. A read-only `docker ps` every 60 s
(`drain-wait.log`, 31 rounds to 00:19:12Z) still showed all three when that
operator's session ended.

At takeover the coordinator reported the parent drained (07:12Z). The new
operator confirmed it with its own observation, `parent-drain-check-takeover.json`
(`06c2ebf1…`, 07:16:42Z), and `docker ps`: 8 other-project containers, no
`-go`/`-pg`/`labci-` container, parent load 0.03. The three test runs had
ended on their own while the gate stayed closed. `parent-before.json` lists
the same 8, and so does every pre-step check.

## L.1 observation before (07:37:33Z, read-only)

`parent-before.json` `61fc58d5…` (07:37:33Z): firewall `aa63cc31…`, lab01
`7d884427-4524-4109-a73b-fc847229a72d`, 8 containers, 57 services.

`purge-observe.sh TEARDOWN=m-b WHEN=before`: boot `d7a1d856…`.

| Anchor | Filesystem | Paths | `class=` | `keep=guest-data` |
| --- | --- | --- | --- | --- |
| `/etc/.agents-cloud-recovery-m5-20261122` | ext2/ext3 | 41 | 7 | 0 |
| `/opt/.agents-cloud-recovery-m5-20261122` | ext2/ext3 | 83 | 0 | 0 |
| `/var/lib/.agents-cloud-recovery-m5-20261122` | ext2/ext3 | 19 | 1 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261122` | xfs | 605 | 1 | 6 |

`secret_matches=9`. Checked by script against the M-B expectations:

- **The data anchor.** It holds `owner.json` and `lab-fs` only (no
  `lab-fs.partial`).
- **`lab-fs`.** 603 paths: its root, 561 files and 41 directories. Its
  top-level entries are exactly `abandoned-w5-i2`,
  `firecracker-v1.16.0-x86_64`, `jailer-v1.16.0-x86_64`, `linux-images`,
  `service-agent`, `service-install`, `service-network` and `workspace`.
- **No guest images or special files.** `linux-images/candidate-aXSTmFd4/` is
  empty. No `root.ext4`, `data.ext4`, `memory.bin`, socket or device node is
  listed anywhere in the data anchor, which lists only files and directories.
- **Dead form.** No `revoked.json`, no `certificate-recovery*` and no
  `.identity-*` file.
- **Per-tree counts.** In the `/opt` anchor, `handoff-stage` has 15 paths and
  `delivery-stage` 40 (with `g4-fault` 9, `services-release` 6,
  `install-tool` 5, `control-plane-binaries` 4, `input-binaries` 2, the root
  and `owner.json`). The anchors have 41/83/19/605 paths, as the runbook's
  `inventory_paths`.
- **`class=`.** Exactly the nine files of `MB.Exact.Removals` (the removals
  table below).
- **`keep=guest-data`.** Exactly six: the two `state.bin` under
  `abandoned-w5-i2/fleet/ccd2c3b7…/checkpoint-{artifacts,captures}/c7fdb796…/`
  and the four `service-agent/guest-execs/*.json`.
- **Anchor modes and links.** All four anchor roots are root `0700`. No
  regular file has more than one link. The only symlink is
  `agents-cloud-control-plane.service.enable-link`.
- **Teardown state.** `manifest.json` `1c0565c6…`, `complete.json` `c510f291…`,
  `steps/06-paths-settled.done.json` `948aa1fe…`,
  `steps/09a-lab-fs-archive.done.json` `1b432df7…`, `database.dump`
  `dbadec56…` (`0400`, 583,661 B); `teardown_steps=81`.
- **Purge state.** `absent plan.json`, `absent receipt.json`, `purge_steps=0`.
- **`retained=`.** Sixteen lines. The twelve M3/d03d lines equal M-A's L.1
  values (paths and stat-listing digests) byte for byte. The four M-A anchors
  show M-A's after-purge path counts:

| Retained anchor | Paths | Stat listing SHA-256 |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-d03d` | 15 | `eed52f7c…` |
| `/etc/.agents-cloud-recovery-m3-20261118` | 41 | `d7abf474…` |
| `/etc/.agents-cloud-recovery-m3-20261119` | 34 | `2a795165…` |
| `/etc/.agents-cloud-recovery-m5-20261120` | 34 | `4144e630…` |
| `/opt/.agents-cloud-recovery-d03d` | 371 | `1c8d7c69…` |
| `/opt/.agents-cloud-recovery-m3-20261118` | 15 | `8db16fa0…` |
| `/opt/.agents-cloud-recovery-m3-20261119` | 15 | `1fdbb7c0…` |
| `/opt/.agents-cloud-recovery-m5-20261120` | 46 | `5d47e7c8…` |
| `/var/lib/.agents-cloud-recovery-d03d` | 3 | `3a270e86…` |
| `/var/lib/.agents-cloud-recovery-m3-20261118` | 18 | `fa1810c0…` |
| `/var/lib/.agents-cloud-recovery-m3-20261119` | 17 | `db2fb753…` |
| `/var/lib/.agents-cloud-recovery-m5-20261120` | 18 | `ea536f8b…` |
| `/var/lib/agents-cloud/.recovery-d03d` | 1768 | `f4c7e15e…` |
| `/var/lib/agents-cloud/.recovery-m3-20261118` | 1066 | `bdc0cca7…` |
| `/var/lib/agents-cloud/.recovery-m3-20261119` | 171 | `6bd3195d…` |
| `/var/lib/agents-cloud/.recovery-m5-20261120` | 897 | `c92075b7…` |

## L.2 build (Mac, Colima, 23:48:13–23:48:33Z on 23 November; first operator)

The binary was built twice from `git archive
40736ab60a6630a8eca7c3a163ce7db8fdcbf7f2` (the pins merge), piped into fresh
`golang:1.27.3` containers with no cache volumes (`--memory 2600m`). The
release flags were those of L.2. The two builds are byte-identical
(`cmp`): **`711ed625cdcf0cdcb8fcf8d8e7b81286f3d0f26373836bd428b862fde480e9a1`**,
9,151,340 B, equal to `PURGE_SHA` (`build1.log`, `build2.log`,
`build-sha.txt`). The second operator re-hashed the kept binary at takeover
and got the same value.

## L.3 stage

| Send | Result |
| --- | --- |
| `purge-stage.sh WHAT=dirs` | `root:root 700` for `/opt/agents-cloud-lab/m5-purge-m5-20261122` and its `purge-r1`; `purge_stage_dirs_done` |
| upload | `uploaded 9151340` |
| `purge-stage.sh WHAT=binary` | `lab-m5-purge: OK`, `root:root 500 1 9151340`, `purge_stage_binary_done` |

## L.4 plan (07:39:09Z, exit 0, no stderr)

The allowlist lines came first: the class table, the `exact:` summary ("10
images; special files not copied: 6; removals: exactly 9 files; kept
secret-like names: exactly 0"), the nine `exact removal:` lines, and the keep,
never-touched and removal-method statements. Then came one JSON, with
`plan_sha256`
**`dfff5efbe1796bded10e08dc254a1e76aae9a039160a0c8447529bac9119babc`**,
`plan_boot_id` `d7a1d856…` and `removal_count` 9.

The review was scripted (`plan-review.txt`). It parsed `MB` from
`internal/m5purge/spec.go` at `K`, the M-B3 receipt line
(`m5-lab02-mb3-20261123/apply/output.txt` line 3, whose sha256 with a newline
is `c510f291…`) and L.1's output. Every item held:

- **`teardown`.**
  - It reads `teardown` `m-b`, `abandon` `w5-i2`, and `state_dir`
    `/opt/agents-cloud-lab/m5-teardown-20261122/state`.
  - Hashes: manifest `1c0565c6…`, receipt `c510f291…`, install journal
    `13529c17…` and dump `dbadec56…`. The settled-step and lab-step hashes
    equal L.1's (`948aa1fe…`, `1b432df7…`).
  - `database: drop`; `control_plane_uid`/`gid` 987/987; the four
    `m5-20261122` anchors in r4's order.
  - **21 `archived` rows.** Indexes 0–19 are the 20 renamed trees. Each
    target's `inventory_sha256` equals `MB.Archived` and the receipt's
    `archived[]`. Index 15 is `handoff-stage` `017a41d3…`. Index 20 is
    `lab_fs_copied` with `97a415ff…` (= `MB.LabArchive`), 603 paths.
  - `lab_verified_not_copied` equals `MB.Exact.VerifiedInPlace` exactly: ten
    paths and digests.
  - `lab_special_files_not_copied` lists the six jail entries, in order:
    `api.socket`, `dev/kvm`, `dev/net/tun`, `dev/urandom`, `dev/userfaultfd`,
    `vsock.sock`.
- **`removals`.** Exactly the nine paths and classes of `MB.Exact.Removals`,
  and exactly L.1's nine `class=` lines. Each has the same `uid:gid`, mode,
  size, inode and sha256 (`withheld` for both tickets, and only for them),
  `kind: file`, links 1 in L.1.
- **`kept_secret_like_names`.** Empty.
- **`kept_guest_data`.** L.1's six `keep=guest-data` paths.
- **`anchors`.** Four rows (`ext4` ×3, `xfs`) with 41/83/19/605 paths, as in
  L.1.
- **`retained_anchors`.** L.1's sixteen anchors with the same path counts.
- **`teardown_state_paths`.** 87: the root, the lock, `manifest.json`,
  `steps/` with its 81 records, `database.dump` and `complete.json`.

Nothing was sent to lab02 between the plan and the apply.

## L.5 apply (07:40:30–07:40:33Z, exit 0, no stderr)

**Pre-apply re-check (07:40:19Z, `preapply-check.txt`).** This was the
scripted check above; any failure would have kept the apply unsent. Every
item held. The payload names `PLAN_SHA=dfff5efb…`. Its own check printed
`lab-m5-purge: OK` and boot `d7a1d856…`.

The output was one JSON, reviewed by script (`apply-review.txt`):

- **`removed`.** 9 entries (`removed_count` 9), each with
  `absent_at_resume: false` and each field (class, owner, mode, size, device,
  inode, sha256, kind) equal to its plan row:

| # | Class | Archived path (anchor-relative) | Owner | Mode | Size | Inode |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `enrollment-ticket` | `/etc/…/services-configuration/ticket` | 0:0 | 0600 | 44 | 787714 |
| 2 | `enrollment-ticket` | `/etc/…/input-configuration/ticket` | 0:0 | 0600 | 44 | 787692 |
| 3 | `bootstrap-token` | `/etc/…/control-plane-configuration/private/bootstrap.token` | 987:987 | 0600 | 44 | 787680 |
| 4 | `database-url` | `/etc/…/control-plane-configuration/private/database-url` | 987:987 | 0600 | 124 | 786994 |
| 5 | `execution-signing-key` | `/etc/…/control-plane-configuration/private/execution.key` | 987:987 | 0600 | 119 | 787007 |
| 6 | `node-issuer-key` | `/etc/…/control-plane-configuration/private/node-ca/ca-key.pem` | 987:987 | 0600 | 119 | 787006 |
| 7 | `server-tls-key` | `/etc/…/control-plane-configuration/private/server-key.pem` | 987:987 | 0600 | 241 | 787003 |
| 8 | `server-ca-key` | `/var/lib/…/server-ca/ca-key.pem` | 0:0 | 0600 | 241 | 786996 |
| 9 | `node-identity` | `/var/lib/agents-cloud/…/lab-fs/service-agent/identity.json` | 61002:61002 | 0600 | 6054 | 204087817 |

  The sha256 values are in the plan and the receipt on lab02 and in the
  evidence. They are not repeated here.
- **`directories`.** Six directories. In each, every removed file is in
  `before` and missing from `after`, and nothing was added:

| Directory | Before | After |
| --- | --- | --- |
| `services-configuration` | 9 | 8 |
| `input-configuration` | 9 | 8 |
| `control-plane-configuration/private` | 6 | 2 |
| `control-plane-configuration/private/node-ca` | 2 | 1 |
| `server-ca` | 5 | 4 |
| `lab-fs/service-agent` | 8 | 7 |

- **Other fields.**
  - `retained_anchors_unchanged: true` and `teardown_state_unchanged: true`.
  - `overwrite`: "none: unlink of the single name only; see the runbook's
    threat model".
  - `kept_paths` is 739 (748 − 9).
  - `filesystem_types`: `ext4` ×3 and `xfs`.
  - `apply_boot_id` `d7a1d856…`; `plan_sha256` `dfff5efb…`.
  - `independent_observation`: "required: this receipt is the executor's own
    record, not an independent observation".
- **`receipt_sha256`.**
  **`30047db50a918d058df011da9cb400e1b8b99ee100d382489d9a083bd4316336`**
  (`/opt/agents-cloud-lab/m5-purge-m5-20261122/state/receipt.json`).

There was no interruption, and the apply was sent once.

## L.6 independent observation and parent comparison

`purge-observe.sh TEARDOWN=m-b WHEN=after` (07:40:55Z): boot `d7a1d856…`.

| Anchor | Paths before | Paths after | `secret_matches` after |
| --- | --- | --- | --- |
| `/etc/…-m5-20261122` | 41 | 34 | 0 |
| `/opt/…-m5-20261122` | 83 | 83 | 0 |
| `/var/lib/…-m5-20261122` | 19 | 18 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261122` | 605 | 604 | 0 (`guest_data=6`) |

**`secret_matches=0`.** A scripted diff of the anchor sections of the two
outputs (`l6-diff.txt`) gives:
- 12 lines only in "before": the 9 removed `class=` lines and three per-anchor
  count lines;
- 3 lines only in "after": the three new count lines.

Every other line, directory lines included (kind, owner, mode, nlink and
inode), is byte-equal and in the same order. No unlisted difference occurred.

The retained-anchor and teardown-state sections are byte-equal to L.1's:
16 `retained=` lines, the five teardown hashes and `teardown_steps=81`.

The purge state reads `plan.json` `dfff5efb…` (= `plan_sha256`) and
`receipt.json` `30047db5…` (= apply's `receipt_sha256`), both root `0600`,
with `purge_steps=18`, which is the 9 intent records plus the 9 done records.

**Parent.**
- `parent-after.json` `069fc2af…` (07:41:06Z): firewall `aa63cc31…`, lab01
  `7d884427-…`, 8 containers, 57 services.
- `lab-m3-teardown parent-compare` ran from `git archive fefb1350`, as in
  M-A, in `golang:1.27.3` with `--memory 2600m`, and exited 0
  (`parent-compare-exit.txt`). It wrote
  `{"before_sha256":"61fc58d5…","after_sha256":"069fc2af…",…,"equal_except_observed_at":true}`
  (`parent-compare.json` `90fa0eb7…`). Its stderr holds only module
  downloads.

The gate was reopened at 07:41:53Z.

## Timeline (UTC)

| Time | Step |
| --- | --- |
| 23 Nov 23:47:41 | first operator: Mac woken from DarkWake (`caffeinate -u`), `caffeinate` PID 41792 |
| 23:48:13–23:48:33 | L.2 build ×2 (Mac only) |
| 23:48:49 | gate closed (`closed m5-h9-mb`) |
| 23:48:50 | drain check: `mx2-c28cb609-go`, `spd-s4-s3-go`, `spd-s4-base-go` running; wait |
| 24 Nov 00:19 | first operator's session ends (usage limit); nothing sent to lab02 |
| 07:05:39 / 07:05:58 / 07:05:59 | Mac: Maintenance Sleep / DarkWake / full wake |
| 07:16:08 | takeover: gate line rewritten (`closed m5-h9-mb 2026-11-24T07:16:08Z`) |
| 07:16:15–07:16:42 | A.1 (fails only on the 30-min rule), caffeinate PID 20089, tool and pin re-hash, drain check: drained |
| 07:36:31 | A.1 passes (scripted check) |
| 07:37:33 | `parent-before.json`; L.1 observe-before |
| 07:38:42–07:38:46 | L.3 stage (dirs, upload, binary) |
| 07:39:08 | L.4 plan |
| 07:40:19 | pre-apply re-check |
| 07:40:30–07:40:33 | L.5 apply |
| 07:40:55 / 07:41:06 | L.6 observe-after / `parent-after.json` |
| 07:41:53 | gate reopened; caffeinate stopped |

## What remains by design

- **Kept in the anchors.** Every other archived file stays: the CP's public
  certificates and configuration, unit files, binaries, journals and
  manifests, the handoff and delivery stages, the anchors' `owner.json`, and
  the kept guest and exec data (the two Firecracker `state.bin` copies and the
  four `guest-execs` records). They are listed in the plan's
  `kept_guest_data` and stay root `0700`.
- **The teardown state.** It is kept as evidence, including the dropped
  database's **`database.dump`** (`dbadec56…`). The purge only hashed it.
- **The other recovery anchors.** d03d, `m3-20261118`, `m3-20261119` and the
  M-A `m5-20261120` anchors were not opened. They were verified unchanged,
  stat-only.
- **Media-level limits.** Unlink removes the names; the bytes stay in free
  space on lab02's ext4 root and data XFS. The 64 GiB lab XFS image that held
  the original node identity was already unlinked by r4 at 09d. The threat
  model is the runbook's
  ([What the tool verifies, and how it removes](../runbooks/m5-lab02-installed-transition.md#what-the-tool-verifies-and-how-it-removes)).
  The control is still that nothing authorizes:
  - node `4f11d9de…` is revoked (CP-only, dead form);
  - the CP, its units, the database and its role are gone;
  - the forwarding account is removed.
- **The Mac copies.** They are untouched: the W2′ install's `$P`
  (`m5-lab02-install-20261122/private`), not read or listed. That is part M,
  after W2″ has fresh secrets and M5-H9(c).
- **The staged tool.** It stays on lab02, root `0500`, in
  `/opt/agents-cloud-lab/m5-purge-m5-20261122/`, with the plan, journal and
  receipt in `state/`.

## Deviations and notes

- **Operator takeover inside one closed window.** The first operator closed
  the gate and died before any lab02 send. The second operator rewrote the
  gate line (`closed m5-h9-mb 2026-11-24T07:16:08Z`, `takeover.txt`) and kept
  the first operator's files (`h9env.sh`, `a1-pre-wake.txt`, `caffeinate.txt`,
  `gate-before.txt`, `gate-closed.txt`, `parent-drain-check.json`,
  `drain-wait.sh`, `drain-wait.log`, the build logs and the binary). It
  re-derived A.1, caffeinate, the drain and the tool hash. The gate stayed
  closed from 23:48:49Z to 07:41:53Z, which is longer than a usual window.
- **L.2 ran before L.1**, as in M-A: a Mac-only build during the drain wait.
  The lab02 sends ran in the runbook's order (L.1, L.3, L.4, L.5, L.6).
- **Lid closed.** The Mac ran clamshell with an external display
  (`AppleClamshellCausesSleep = No`), which the brief accepts. The runbook
  advises the lid open. Each scripted check confirmed `CausesSleep = No`,
  Graphics, and no Sleep/DarkWake line. The window's lab02 part took 3.5
  minutes.
- **The first operator woke the Mac with `caffeinate -u -t 5`** from a
  clamshell DarkWake (23:47:41Z). That was a user-activity assertion, and no
  power setting changed. It does not bear on this window's A.1, which was
  measured from the 07:05:58Z `DarkWake` and 07:05:59Z `Wake` lines.
- **`precheck.sh` matched only `Sleep`/`DarkWake` lines.** The runbook's A.1
  rule ([window hygiene](../runbooks/m5-lab02-installed-transition.md#window-hygiene-for-w1w6))
  counts `Sleep`/`DarkWake`/`Wake`, so a `Wake` line inside the window would
  have gone unseen. None occurred. The reviewer re-read the Mac's
  `pmset -g log` after the window: the newest such line is the 07:05:59Z
  `Wake`, and nothing follows it through 07:41:53Z. So A.1 held under the
  full rule at every check, with 30 minutes reached at 07:35:59Z, before the
  first send at 07:37:33Z.
- **One idle Colima container from another project** (`ux2-previews-pg`); see
  A.
- **M5-H9(b) was given in advance, not naming the plan hash**, in the M-A form
  (#561) the runbook allows. See Decisions. The apply payload names the
  reviewed `PLAN_SHA`.
- **Part M is not run**, by instruction. The runbook's M5-H9 status lines now
  record part L for `m-b` as done and part M for `install-20261122/private`
  as waiting for W2″.
