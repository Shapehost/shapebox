# M5-H9 purge, part L (lab02), for the M-A abandon teardown, 22 November

**Result: part L passed.** `lab-m5-purge --teardown m-a` removed the 9
archived secret files from the `m5-20261120` anchors in one apply.
- Plan `96044d39b9e0c3d91d797d0b7b8c17903716cd576e217755c39bbdb0acfbe446`.
- Receipt `b4c1de6fdcb4635eac5fdfd068ce85f9bafa7ff6d66e4c5a5b32f85c6cc4e640`.
- The independent observation after the apply reads `secret_matches=0`.
- Each anchor's listing equals the one before, minus exactly the 9 removed
  lines.
- The 12 retained anchors and the teardown state (manifest, receipt, step
  records, database dump) are byte-equal to before.
- The parent comparison is equal.

lab02 stayed on boot `d7a1d856-0f6c-4926-9782-064907e41b68`. lab01, other VMs
and other containers were not touched. **Part M (Mac) was not run.** It waits
until the W2′ reinstall has started from fresh keys and sessions
([precondition](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed)).

The window ran from 12:25:28Z (gate closed) to 12:37:47Z (gate reopened). The
lab02 part ran from 12:34:42Z to 12:37:00Z, after an 8.5-minute wait for a
lab-host test run to drain (below).

## Decisions (verbatim)

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a) and M5-H9(b) (coordinator, under the user's delegation, in the
  task brief):** "GO is hereby given for M5-H9(a) and M5-H9(b) for this part L
  run, VALID ONLY IF every runbook precondition passes at the moment you are
  about to act (re-check time-bound preconditions immediately before each
  irreversible step). If any precondition fails or any output is not exactly
  what the runbook expects, STOP per the stop table — do not improvise, do not
  retry a payload (payloads refuse a second run), and report."
  - M5-H9(a)'s review part: the tool PR #556 (merge `7dfe1681`) and its pins
    PR #558 (merge `4c8e5e0b`) were both independently reviewed and merged
    before this window.
  - M5-H9(b): the runbook's form names the reviewed `plan_sha256`. The
    coordinator gave the GO in advance, valid only if the conditions held. The
    plan below was reviewed item by item, every item held, and the time-bound
    preconditions were re-checked at 12:36:37Z. Only then was plan `96044d39…`
    applied.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at **`4c8e5e0bf13431bc56603df6594e4578e8b9a149`** (#558, the pins merge), section [M5-H9, part L](../runbooks/m5-lab02-installed-transition.md#part-l-lab02) |
| `K` | clean checkout of `4c8e5e0b` (`git status --porcelain --ignored` empty) |
| Payload pins | `purge-stage.sh` `b9193604…`, `purge-run.sh` `b48edf75…`, `purge-observe.sh` `78a79002…` (= the pin rows); `qga.py` `47478b0b…`, `upload.py` `e0832e63…`, `parent-observe.py` `9c2fc155…` |
| Bound teardown | M-A (`--teardown m-a`): manifest `5f12c26f…`, receipt `daf16f1f…` ([M-A report](m5-lab02-ma2-2026-11-22.md)) |
| Evidence | `~/.local/share/agents-cloud-tools/m5-lab02-secret-purge-m-a-20261122/` (`evidence-sha256.txt`, 54 files; no `private/`) |
| Gate | before: `open 2026-11-22T10:46:24Z (M-A DONE: …)`. Closed: `closed m5-h9-l 2026-11-22T12:25:28Z`. Reopened: `open 2026-11-22T12:37:47Z (M5-H9 part L PASS: M-A archive purge applied, plan 96044d39, receipt b4c1de6f, 9 removed, secret_matches=0, retained anchors and teardown state unchanged; parent compare equal)` |
| Mac (A.1–A.2) | AC power; lid open (`AppleClamshellState = No`, `AppleClamshellCausesSleep = No`); capabilities include Graphics; newest Sleep/DarkWake 06:16Z; `lsof_exit=1`. Re-checked at 12:36:37Z, right before the apply. caffeinate PID 69794, 12:25:32–12:37:48Z (`WINDOW_S=5400`, killed at the end, `caffeinate.txt`) |

Every send returned `qga_exit=0` with QGA `exitcode` 0 and an empty
`stderr.txt`. Each saved `payload.sh` is byte-equal to its composed file.

| Send | Composed | Output |
| --- | --- | --- |
| `observe-before` | `0a057b4a…` | `99fe4202…` |
| `stage-dirs` | `b676656d…` | `587778b1…` |
| `stage-binary` | `ac335517…` | `00863b4d…` |
| `plan` | `2e3b0f5a…` | `62b88f59…` |
| `apply` | `b68dc17f…` | `054a20a1…` |
| `observe-after` | `06ef52f6…` | `12465c6d…` |

## A.G drain (operator drain, no coordinator `draining:` line)

The gate file had no `draining:` line, so the operator followed the runbook's
operator path:
1. It wrote its own `closed` line first (12:25:28Z).
2. It took `parent-drain-check.json` (`cb4076f1…`, 12:25:40Z) and a read-only
   `docker ps` on the parent.

Both listed two lab-host test containers, **`r557-base2-go` and
`r557-head2-go`** (`golang:1.27.3`, up 18 minutes), plus 8 other-project
containers.

Nothing was sent to lab02 while those two were listed, and they were not
touched. A read-only `docker ps` every 30 s showed both gone at **12:34:25Z**
(`drain-wait.txt`). The A.4 check then passed: `parent-before.json` lists no
`-go`/`-pg`/`labci-` container. The same check was repeated before the apply
(`preapply-check.txt`).

## L.1 observation before (12:34:42Z, read-only)

`parent-before.json` `ebfe90d4…` (12:34:41Z): firewall `2d9b4f10…`, lab01
`7d884427-4524-4109-a73b-fc847229a72d`, 8 containers, 57 services.

`purge-observe.sh TEARDOWN=m-a WHEN=before`: boot `d7a1d856…`.

| Anchor | Filesystem | Paths | `class=` | `keep=guest-data` |
| --- | --- | --- | --- | --- |
| `/etc/.agents-cloud-recovery-m5-20261120` | ext2/ext3 | 41 | 7 | 0 |
| `/opt/.agents-cloud-recovery-m5-20261120` | ext2/ext3 | 46 | 0 | 0 |
| `/var/lib/.agents-cloud-recovery-m5-20261120` | ext2/ext3 | 19 | 1 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261120` | xfs | 898 | 1 | 10 |

`secret_matches=9`. The expected items:

- **The data anchor.** It holds `owner.json` and `lab-fs` only; there is no
  `lab-fs.partial`.
- **`lab-fs`.** 896 paths: its root, 844 files and 51 directories. Its
  top-level entries are exactly `abandoned-w3c-f4`,
  `firecracker-v1.16.0-x86_64`, `jailer-v1.16.0-x86_64`, `linux-images`,
  `service-agent`, `service-install`, `service-network` and `workspace`.
- **No guest images.** `linux-images/candidate-aXSTmFd4/` is empty, and no
  `root.ext4`, `data.ext4` or `memory.bin` appears anywhere in `lab-fs`.
- **`class=`.** Exactly the nine required files, with no optional one (the
  removals table below).
- **`keep=guest-data`.** The two `state.bin` copies
  (`abandoned-w3c-f4/…/checkpoint-artifacts/077b6672…/state.bin` and
  `…/checkpoint-captures/077b6672…/state.bin`) and the eight
  `service-agent/guest-execs/*.json` records.
- **Anchor modes.** All four anchor roots are root `0700`.
- **Links and symlinks.** No regular file has more than one link. The only
  symlink is `agents-cloud-control-plane.service.enable-link`, the archived
  enablement link.
- **Teardown state.** `manifest.json` `5f12c26f…`, `complete.json` `daf16f1f…`,
  `steps/06-paths-settled.done.json` `75300991…`,
  `steps/09a-lab-fs-archive.done.json` `169a9be1…`, `database.dump`
  `e2b3a39d…` (`0400`, 655,693 B); `teardown_steps=79`.
- **Purge state.** `absent plan.json`, `absent receipt.json`, `purge_steps=0`.
- **`retained=`.** Twelve lines, recorded here:

| Retained anchor | Paths | Stat listing SHA-256 |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-d03d` | 15 | `eed52f7c…` |
| `/etc/.agents-cloud-recovery-m3-20261118` | 41 | `d7abf474…` |
| `/etc/.agents-cloud-recovery-m3-20261119` | 34 | `2a795165…` |
| `/opt/.agents-cloud-recovery-d03d` | 371 | `1c8d7c69…` |
| `/opt/.agents-cloud-recovery-m3-20261118` | 15 | `8db16fa0…` |
| `/opt/.agents-cloud-recovery-m3-20261119` | 15 | `1fdbb7c0…` |
| `/var/lib/.agents-cloud-recovery-d03d` | 3 | `3a270e86…` |
| `/var/lib/.agents-cloud-recovery-m3-20261118` | 18 | `fa1810c0…` |
| `/var/lib/.agents-cloud-recovery-m3-20261119` | 17 | `db2fb753…` |
| `/var/lib/agents-cloud/.recovery-d03d` | 1768 | `f4c7e15e…` |
| `/var/lib/agents-cloud/.recovery-m3-20261118` | 1066 | `bdc0cca7…` |
| `/var/lib/agents-cloud/.recovery-m3-20261119` | 171 | `6bd3195d…` |

## L.2 build (Mac, Colima, 12:26:00–12:26:30Z)

The binary was built twice from `git archive
4c8e5e0bf13431bc56603df6594e4578e8b9a149` (the pins merge), piped into fresh
`golang:1.27.3` containers with no cache volumes (`--memory 2600m`). The
release flags were those of L.2. The two builds are byte-identical:
**`6a4a30ca15ce2461228daa459d9044b79688acfde9e05ae3e3d49963e2c7102a`**,
9,109,636 B, equal to `PURGE_SHA`.

#558 changed no Go file (only the runbook, the two payloads' `PURGE_SHA` and
the pins test), so the binary equals the pin built from `7dfe1681`.

The build ran during the drain wait, before L.1. It touches only the Mac, and
nothing in L.1 depends on it.

## L.3 stage

| Send | Result |
| --- | --- |
| `purge-stage.sh WHAT=dirs` | `root:root 700` for `/opt/agents-cloud-lab/m5-purge-m5-20261120` and its `purge-r1`; `purge_stage_dirs_done` |
| upload | `uploaded 9109636` |
| `purge-stage.sh WHAT=binary` | `lab-m5-purge: OK`, `root:root 500 1 9109636`, `purge_stage_binary_done` |

## L.4 plan (12:35:38Z, exit 0, no stderr)

The allowlist lines came first: the 16 rows of the class table, the keep and
never-touched statements, and the removal method. Then came one JSON, with
`plan_sha256` **`96044d39b9e0c3d91d797d0b7b8c17903716cd576e217755c39bbdb0acfbe446`**,
`plan_boot_id` `d7a1d856…` and `removal_count` 9.

The review, item by item; every item held:

- **`teardown`.**
  - It reads `teardown` `m-a`, `abandon` `w3c-f4`, and `state_dir`
    `/opt/agents-cloud-lab/m5-teardown-20261120/state`.
  - Hashes: manifest `5f12c26f…`, receipt `daf16f1f…`, install journal
    `bc7cae92…` and dump `e2b3a39d…`, all equal to the M-A report. The
    settled-step and lab-step hashes equal L.1's (`75300991…`, `169a9be1…`).
  - `database: drop`; `control_plane_uid`/`gid` 987/987; the four anchors in
    r4's order.
  - **20 `archived` rows.** Indexes 0–18 are the renamed trees. Their
    `inventory_sha256` values equal `internal/m5purge/spec.go` `MA.Archived`
    and the M-A receipt's `archived[]`, checked by script against
    `m5-lab02-ma2-20261122/apply/output.txt` line 3 (whose sha256 with a
    newline is `daf16f1f…`). Index 19 is `lab_fs_copied` with `61136b71…`,
    896 paths.
  - `lab_verified_not_copied` lists exactly the receipt's ten paths with
    equal digests: the abandoned owner's eight guest images and the
    candidate's two.
  - `lab_special_files_not_copied` lists the six jail entries: `api.socket`,
    `vsock.sock`, `dev/kvm`, `dev/net/tun`, `dev/urandom` and
    `dev/userfaultfd`.
- **`removals`.** Exactly L.1's nine `class=` lines: the same paths, and the
  same class, `uid:gid`, mode, size, inode and sha256 (`withheld` for both
  tickets), all `kind: file`. L.1 shows links 1 for each.
- **`kept_secret_like_names`.** Empty.
- **`kept_guest_data`.** L.1's ten `keep=guest-data` lines.
- **`anchors`.** Four rows (`ext4` ×3, `xfs`) with 41/46/19/898 paths, as in
  L.1.
- **`retained_anchors`.** L.1's twelve anchors with the same path counts.
- **`teardown_state_paths`.** 85: the root, the lock, `manifest.json`,
  `steps/` with its 79 records, `database.dump` and `complete.json`.

Nothing was sent to lab02 between the plan and the apply.

## L.5 apply (12:36:38–12:36:41Z, exit 0, no stderr)

**Pre-apply re-check (12:36:37Z, `preapply-check.txt`).** This was a scripted
gate; any failure would have kept the apply unsent. Every item held:
- the gate still reads this window's `closed m5-h9-l` line;
- AC power, lid open and Graphics, with caffeinate asserting;
- the parent's `docker ps` lists no `labci-`/`-go`/`-pg` container.

The payload's own check printed `lab-m5-purge: OK` and boot `d7a1d856…`.

The output was one JSON:

- **`removed`.** 9 entries (`removed_count` 9), each with
  `absent_at_resume: false` and each field equal to its plan row:

| # | Class | Archived path (anchor-relative) | Owner | Mode | Size | Inode |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `enrollment-ticket` | `/etc/…/services-configuration/ticket` | 0:0 | 0600 | 44 | 787441 |
| 2 | `enrollment-ticket` | `/etc/…/input-configuration/ticket` | 0:0 | 0600 | 44 | 787420 |
| 3 | `bootstrap-token` | `/etc/…/control-plane-configuration/private/bootstrap.token` | 987:987 | 0600 | 44 | 787408 |
| 4 | `database-url` | `/etc/…/control-plane-configuration/private/database-url` | 987:987 | 0600 | 124 | 786816 |
| 5 | `execution-signing-key` | `/etc/…/control-plane-configuration/private/execution.key` | 987:987 | 0600 | 119 | 786829 |
| 6 | `node-issuer-key` | `/etc/…/control-plane-configuration/private/node-ca/ca-key.pem` | 987:987 | 0600 | 119 | 786828 |
| 7 | `server-tls-key` | `/etc/…/control-plane-configuration/private/server-key.pem` | 987:987 | 0600 | 241 | 786825 |
| 8 | `server-ca-key` | `/var/lib/…/server-ca/ca-key.pem` | 0:0 | 0600 | 241 | 786818 |
| 9 | `node-identity` | `/var/lib/agents-cloud/…/lab-fs/service-agent/identity.json` | 61002:61002 | 0600 | 6797 | 69211423 |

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
| `lab-fs/service-agent` | 10 | 9 |

- **Other fields.**
  - `retained_anchors_unchanged: true` and `teardown_state_unchanged: true`.
  - `overwrite`: "none: unlink of the single name only; see the runbook's
    threat model".
  - `kept_paths` is 995 (1,004 − 9).
  - `filesystem_types`: `ext4` ×3 and `xfs`.
  - `apply_boot_id` `d7a1d856…`.
  - `independent_observation`: "required: …".
- **`receipt_sha256`.**
  **`b4c1de6fdcb4635eac5fdfd068ce85f9bafa7ff6d66e4c5a5b32f85c6cc4e640`**
  (`/opt/agents-cloud-lab/m5-purge-m5-20261120/state/receipt.json`).

There was no interruption, and the apply was sent once.

## L.6 independent observation and parent comparison

`purge-observe.sh TEARDOWN=m-a WHEN=after` (12:37:00Z): boot `d7a1d856…`.

| Anchor | Paths before | Paths after | `secret_matches` after |
| --- | --- | --- | --- |
| `/etc/…-m5-20261120` | 41 | 34 | 0 |
| `/opt/…-m5-20261120` | 46 | 46 | 0 |
| `/var/lib/…-m5-20261120` | 19 | 18 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261120` | 898 | 897 | 0 (`guest_data=10`) |

**`secret_matches=0`.** A scripted diff of the anchor sections of the two
outputs gives:
- 12 lines only in "before": the 9 removed `class=` lines and three per-anchor
  count lines;
- 3 lines only in "after": the three new count lines.

Every other line, directory lines included (kind, owner, mode, nlink and
inode), is byte-equal and in the same order. The runbook's allowed
directory-size change cannot show here, because directories print no size.
No unlisted difference occurred.

The retained-anchor and teardown-state sections are byte-equal to L.1's:
12 `retained=` lines, the five teardown hashes and `teardown_steps=79`.

The purge state reads `plan.json` `96044d39…` (= `plan_sha256`) and
`receipt.json` `b4c1de6f…` (= apply's `receipt_sha256`), both root `0600`,
with `purge_steps=18`, which is the 9 intent records plus the 9 done records.

**Parent.**
- `parent-after.json` `389cbb51…` (12:37:10Z): firewall `2d9b4f10…`, lab01
  `7d884427-…`, 8 containers, 57 services.
- `lab-m3-teardown parent-compare` ran from `git archive fefb1350`, as in
  M-A, in `golang:1.27.3` with `--memory 2600m`, and exited 0
  (`parent-compare-exit.txt`). It wrote
  `{"before_sha256":"ebfe90d4…","after_sha256":"389cbb51…",…,"equal_except_observed_at":true}`
  (`parent-compare.json` `acbdaf3c…`). Its stderr holds only module
  downloads.

The gate was reopened at 12:37:47Z.

## Timeline (UTC)

| Time | Step |
| --- | --- |
| 12:25:15 | A.1–A.2 |
| 12:25:28 | gate closed (`closed m5-h9-l`) |
| 12:25:40 | drain check: `r557-base2-go`, `r557-head2-go` running; wait |
| 12:26:00–12:26:30 | L.2 build ×2 (Mac only) |
| 12:34:25 | drained |
| 12:34:41 / 12:34:42 | `parent-before.json` / L.1 observe-before |
| ~12:35 | L.3 stage (dirs, upload, binary) |
| 12:35:38 | L.4 plan |
| 12:36:37 | pre-apply re-check |
| 12:36:38–12:36:41 | L.5 apply |
| 12:37:00 / 12:37:10 | L.6 observe-after / `parent-after.json` |
| 12:37:47 / 12:37:48 | gate reopened / caffeinate stopped |

## What remains by design

- **Kept in the anchors.** Every other archived file stays: the CP's public
  certificates and configuration, unit files, binaries, journals and
  manifests, the anchors' `owner.json`, and the kept guest and exec data (the
  two Firecracker `state.bin` copies and the eight `guest-execs` records).
  They are listed in the plan's `kept_guest_data` and stay root `0700`.
- **The teardown state.** It is kept as evidence, including the dropped
  database's **`database.dump`** (`e2b3a39d…`). The purge only hashed it.
- **The other recovery anchors.** d03d, `m3-20261118` and `m3-20261119` were
  not opened; they were verified unchanged stat-only.
- **Media-level limits.** Unlink removes the names; the bytes stay in free
  space on lab02's ext4 root and data XFS. The 64 GiB lab XFS image that held
  the original node identity was already unlinked by r4 at 09d. The threat
  model is the runbook's
  ([What the tool verifies, and how it removes](../runbooks/m5-lab02-installed-transition.md#what-the-tool-verifies-and-how-it-removes)).
  The control is still that nothing authorizes:
  - node `d4d897ac…` is revoked;
  - the CP, its units, the database and its role are gone;
  - the forwarding account is removed.
- **The Mac copies.** They are untouched: the seven files in
  `m5-lab02-install-20261121/private`. That is part M, after its
  precondition and M5-H9(c).
- **The staged tool.** It stays on lab02, root `0500`, in
  `/opt/agents-cloud-lab/m5-purge-m5-20261120/`, with the plan, journal and
  receipt in `state/`.

## Deviations and notes

- **L.2 ran before L.1.** The build ran during the drain wait. It is a
  Mac-only step that nothing in L.1 reads; the order of the lab02 sends (L.1,
  L.3, L.4, L.5, L.6) is the runbook's.
- **Two names differ.** The report path is the one the coordinator named. It
  differs from the runbook's pattern
  `m5-lab02-secret-purge-<teardown>-<DAY>.md`. The evidence directory uses
  the runbook's name (`m5-lab02-secret-purge-m-a-20261122`).
- **M5-H9(b) was given in advance, not naming the plan hash.** The
  runbook's form is "apply purge plan `<plan_sha256>`", given after the plan
  review. Here the coordinator, under the user's delegation, gave the GO
  before the plan existed, valid only if every precondition held (quoted
  under Decisions). The operator applied only after the L.4 review held item
  by item and the pre-apply re-check passed, and the composed apply payload
  names `PLAN_SHA=96044d39…`, so the applied plan is the reviewed one. The
  runbook's M5-H9(b) row now records this form for later runs.
- **Part M is not run**, by instruction, so the report's part M section is
  absent. The runbook's M5-H9 status line records part L as done and part M
  as pending.
