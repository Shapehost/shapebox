# M5-H9 purge, part L (lab02), for the M-D abandon teardown, 3 December

**Result: part L passed.** `lab-m5-purge --teardown m-d` removed the 9
archived secret files from the `m5-20261130` anchors in one apply.
- Plan `c7d5249be1f1d0d94c8c2b85628ca4eb6f5dcf9d780cb4e9f839bb582cb6d43b`.
- Receipt `8ddd9242bb34471c416cd86f564bffe08c71f3a686dfc12129d06b0075643fa3`.
- The removals are exactly `MD.Exact.Removals`: the five CP files, the
  server CA key, the two tickets and the revoked node's `identity.json`. No
  optional class was present, and no kept name looks like a secret.
- The two **required lab files** (`RequiredLabFiles`, new for `m-d`) were
  listed by L.1, printed by plan as `required:` lines, and kept. The
  independent observation after the apply shows both lines byte-equal to
  L.1's.
- The independent observation after the apply reads `secret_matches=0`.
- Each anchor's listing equals the one before, minus exactly the 9 removed
  lines.
- These are byte-equal to before:
  - the 24 retained anchors: the 12 M3/d03d anchors and the four anchors
    each of M-A `m5-20261120`, M-B `m5-20261122` and M-C `m5-20261127`;
  - the teardown state: manifest, receipt, step records and database dump.
- The parent comparison is equal.

lab02 stayed on boot `629495c4-9033-4325-9a62-40d07e9e9bba`, the boot the
coordinator accepted after the lab host's reboots of 2026-12-03. lab01,
other VMs and other containers were not touched. **Part M (Mac) was not
run.** The W2‴ `$P` (`m5-lab02-install-20261130/private`) is REV_S5 step 8b.
It waits until the REV_S5 reinstall has started from fresh keys and sessions
([precondition](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed)).

The gate was closed from 23:55:21Z to 23:59:08Z. The lab02 sends ran from
23:55:44Z to 23:58:34Z.

## Decisions (verbatim)

The runbook's human-inputs rows
([M5-H9 human inputs](../runbooks/m5-lab02-installed-transition.md#human-inputs-1)):

| ID | Decision | Form |
| --- | --- | --- |
| **M5-H9** | archive, then purge | given (22 November); quote it |
| **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
| **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
| **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

What was given for this run:

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge"
  ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a).**
  - Review part: the binding PR #889 (merge `1127d764`) and its pins PR #892
    (merge `63e78fe0`) were reviewed and merged before this window. #889's
    independent review found the bound values equal to the M-D evidence and
    killed 16/16 mutants. The M-D report, PR #883, is merged.
  - Window part, from the task brief: "M5-H9(a): this window's go-ahead,
    given by the coordinator under the user's delegation by launching you."
- **M5-H9(b)** was given in the form that names the plan, not in advance. The
  operator stopped after L.4 (question asked at 23:57:08Z) and asked the
  coordinator. The question gave the `plan_sha256`, the removal set by name
  and path, the kept set, the two required lines as printed, the review
  result and the deviations. The coordinator's written answer, verbatim
  (`m5-h9b-go-ahead.txt`):

  > Apply plan c7d5249b (Recommended). COORDINATOR M5-H9(b) GO-AHEAD (under the user's delegation): apply purge plan c7d5249be1f1d0d94c8c2b85628ca4eb6f5dcf9d780cb4e9f839bb582cb6d43b — once. Deviations (a) (released.json 0:0, written by r4's 02n as root after r4's plan, bound to r4's settled record), (b) (runbook A.1, SleepDisabled 0) and (c) (L.2 on the lab host's golang:1.27.3; both builds = PURGE_SHA) are accepted by the coordinator; record them in the report. Re-run the pre-apply precheck first; any change from the plan or any A.1 failure: stop and report without applying.

  As the runbook requires:
  - every L.4 review item held, item by item (below, `plan-review.txt`);
  - the pre-apply re-check ran at **23:58:02Z** (`preapply-check.txt`);
  - the apply payload names
    **`PLAN_SHA=c7d5249be1f1d0d94c8c2b85628ca4eb6f5dcf9d780cb4e9f839bb582cb6d43b`**.
- **M5-H9(c):** not given and not needed. Part M was not run (REV_S5 step 8b).
- **A.1 (coordinator decision, this window).** The brief named the user's D6
  form (REV_S4 user approvals, item 2: SleepDisabled 1, AC power, no
  Sleep/DarkWake lines, bounded `caffeinate`). At the window's start the Mac
  read `pmset -g` **SleepDisabled 0**. This was changed outside our control;
  no window runs `pmset`. The operator asked during the drain, before any
  lab02 send. The coordinator's answer, verbatim (`a1-decision.txt`):

  > Runbook A.1, CausesSleep=No (Recommended). Coordinator decision: use the runbook's own A.1 (m-b form) with precheck.sh enforcing it before L.1, L.3, L.4 and the apply; bounded caffeinate -dims. Record in the report: brief's D6 form not available because pmset SleepDisabled reads 0 (changed outside our control; we never run pmset); runbook A.1 used instead, by coordinator decision. Any CausesSleep=Yes or any Sleep/DarkWake/Wake line: stop at a safe point and report.

  `disablesleep` was not run in either direction.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at **`63e78fe0efb0eabc5e222b34fe15e6066484d99e`** (#892, the m-d pins merge), sections [M5-H9 for M-D](../runbooks/m5-lab02-installed-transition.md#m5-h9-for-m-d-the-m-d-purge-binding) and [part L](../runbooks/m5-lab02-installed-transition.md#part-l-lab02). The base moved on to `2de2b60b` during the window. Its runbook changes are citation re-maps only (`fleet.go` and `checkpoint_resume_disposal.go` line numbers), none in M5-H9 or part L |
| `K` | clean detached worktree of `63e78fe0` (`~/.local/share/agents-cloud-tools/k-h9md-63e78fe0`, `git status --porcelain --ignored` empty before and after the pins tests, which ran with `-B`) |
| Pins | `PURGE_SHA` `75e00db2…` in `purge-stage.sh`, `purge-run.sh` and the runbook's pin table. Payloads `purge-stage.sh` `ed4cf9b9…`, `purge-run.sh` `b6269b5d…`, `purge-observe.sh` `ebcb1ce2…`, `mac-secret-purge.py` `95ed3d54…`, `test_m5_lab02_purge.py` `3ab42597…` (= the pin rows). `qga.py` `47478b0b…` (UUID-pinned `cb9d447f-…`), `upload.py` `e0832e63…`, `parent-observe.py` `9c2fc155…` |
| Pins tests | `~/.local/bin/python3.11 -B -m unittest scripts/lab/test_m5_purge_pins.py scripts/lab/test_m5_lab02_purge.py`: 38 tests OK (`pins-tests.txt`) |
| Bound teardown | M-D (`--teardown m-d`, abandon `w5ppp-i5`): manifest `b8249582…`, receipt `3170736d…` ([M-D report](m5-lab02-md-2026-12-01.md), resume evidence `m5-lab02-md-resume-20261201`, `apply/output.txt` line 3 plus a newline hashes to `3170736d…`) |
| Evidence | `~/.local/share/agents-cloud-tools/m5-lab02-secret-purge-m-d-20261203/` (`evidence-sha256.txt` `019998c7b6fa84a2c0c01abdd738140302d18ceb85b7b463904e65017c4c822d`, 93 files; no `private/`) |
| Gate | before: `draining m5-partl-md 2026-12-03T22:55:45Z (m-d part L launched; no new labci runs)` (the coordinator's). Closed: `closed m5-partl-md 2026-12-03T23:55:21Z (m-d part L running)`. Reopened: `open 2026-12-03T23:59:08Z (m-d part L PASS: lab-m5-purge 75e00db2 on lab02 boot 629495c4; plan c7d5249b, receipt 8ddd9242, 9 removed = MD.Exact.Removals, both required lab files kept unchanged, secret_matches=0, retained anchors and teardown state unchanged; parent compare equal)`. After each write the file was copied to the backup (`coordinator-scratchpad-backup-20261124/lab-gate-status`) and compared with `cmp` |

Every send returned `qga_exit=0` with QGA `exitcode` 0 and an empty
`stderr.txt`. Each saved `payload.sh` is byte-equal to its composed file.
Each step was sent once.

| Send | Sent / returned (UTC) | Composed | Output |
| --- | --- | --- | --- |
| `observe-before` | 23:55:44 / 23:55:54 | `9bc15015…` | `8f8be2ee…` |
| `stage-dirs` | 23:56:30 / 23:56:31 | `7694a27e…` | `0ad2db3d…` |
| upload | 23:56:31 | — | `uploaded 9283796` |
| `stage-binary` | 23:56:33 / 23:56:34 | `5eb60838…` | `57db6b99…` |
| `plan` | 23:56:50 / 23:56:51 | `9d1aab25…` | `f8ad02b7…` |
| `apply` | 23:58:13 / 23:58:16 | `d34c3911…` | `3f298fbb…` |
| `observe-after` | 23:58:24 / 23:58:34 | `57e24c6e…` | `6efb233d…` |

## A pre-checks

**A.1 Mac (the runbook's form, by coordinator decision).** `precheck.sh` is a
scripted, read-only check. It ran before L.1, L.3, L.4 and the apply, and
again at the close. Every run passed every item (`precheck-l1.txt`,
`precheck-l3.txt`, `precheck-l4.txt`, `preapply-check.txt`,
`close-check.txt`):
- the gate reads this window's `closed m5-partl-md 2026-12-03T23:55:21Z`
  line;
- AC power. `SleepDisabled` reads 0; it is recorded but not required (see
  Decisions);
- the lid is closed with **`AppleClamshellCausesSleep = No`** (closed-display
  mode, external display). The check fails on `CausesSleep` anything but `No`
  while the lid is closed;
- `pmset -g systemstate` lists Graphics among its capabilities;
- the newest `Sleep`/`DarkWake`/`Wake` line is the 2026-12-03 19:34:15Z
  `Wake` (DarkWake to FullWake, HID activity). It is more than 30 minutes old
  (15,672 s at L.1) and before the window. There is no such line during the
  window. The newest Thermal line is 19:10:43Z;
- the Mac booted 2026-12-01 17:33:34Z, more than 30 minutes earlier;
- `caffeinate -dims -t 14400`, PID 92102, asserted from 23:55:22Z to
  23:59:08Z (`caffeinate.txt`), then was killed;
- the 1-minute load was 4.05–4.23 against `hw.ncpu` 18 (4.38 at the
  close);
- `lsof_exit=1` (A.2: no 18443 listener);
- no lab-host test container (`-go`/`-pg`/`labci-`) on the parent or Colima.

**Colima.** Only other projects' long-lived containers ran, the same six as
in M-C part L: `eventform-postgres-1`, `eventform-minio-1`,
`bunny-api-proxy-local`, `ffmail-localstack-lab-relay`,
`shorty-local-controller-1` and `buildx_buildkit_clinica-local-release0`.
This window ran nothing on Colima (see L.2 and L.6).

**A.P.** Not run. The runbook requires it only before W2 and W3, and part L
writes nothing of size.

**A.4.** lab02's boot is the one `purge-observe.sh` prints, as in M-A to
M-C: `629495c4-9033-4325-9a62-40d07e9e9bba` in L.1, the plan, the apply and
L.6. This is the boot the coordinator accepted
(`boot-acceptance-629495c4.txt`).

**Lab host identity.** Every SSH call used strict host-key checking
(`qga.py` and `parent-observe.py` pass `StrictHostKeyChecking=yes`; the
other calls used `BatchMode=yes` with the default `ask`, which refuses an
unknown or changed key). No host-key warning or failure occurred.

## A.G drain (the coordinator's `draining:` line)

The coordinator wrote `draining m5-partl-md 2026-12-03T22:55:45Z …` before
launching the operator. The operator's `drain-wait.sh` (M-C part L's script,
unchanged) ran a read-only `docker ps` on the lab host and on Colima every
3 minutes. It looked for this project's lab-host test runs
(`<run>-go`/`<run>-pg` on a `labci-*` network).
- The first round, at 22:57:54Z, found **ten** such containers on the lab
  host, all other delegates' runs that started before the `draining:` line:
  `ckp110-io-a-go`, `rv894-death-a-go`, `ckp104b-machines-go` and `-pg`,
  `ckp106-io-a-go`, `ckp106-death-c-go`, `ckp06-hr100-io-d-go`,
  `ckp110-death-a-go`, `ckp06-hr100-io-c-go` and `ckp06-hr100-io-b-go`. None
  ran on Colima. Nothing was touched.
- At 23:55:09Z none was left on either side (`drain-wait.log`,
  `drain-final-lab.txt`, `drain-final-colima.txt`). The parent's `avail` was
  231,570,337,792 B.

The gate was closed at 23:55:21Z. `parent-drain-check.json` (`b8b2b0a2…`,
23:55:21Z) lists 22 other-project containers and no lab-host test run.
`parent-before.json` lists the same 22, and so does every pre-step check.

## L.1 observation before (23:55:44Z, read-only)

`parent-before.json` `1d6535fb…` (23:55:44Z): firewall `d3479bdd…`, lab01
`7d884427-4524-4109-a73b-fc847229a72d`, 22 containers, 56 services.

`purge-observe.sh TEARDOWN=m-d WHEN=before`: boot `629495c4…`.

| Anchor | Filesystem | Paths | `class=` | `keep=guest-data` |
| --- | --- | --- | --- | --- |
| `/etc/.agents-cloud-recovery-m5-20261130` | ext2/ext3 | 41 | 7 | 0 |
| `/opt/.agents-cloud-recovery-m5-20261130` | ext2/ext3 | 89 | 0 | 0 |
| `/var/lib/.agents-cloud-recovery-m5-20261130` | ext2/ext3 | 19 | 1 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261130` | xfs | 194 | 1 | 6 |

`secret_matches=9`. `l1-review.py` checked it by script against the M-D
expectations and `MD` in `internal/m5purge/spec.go` at `K`
(`l1-review.txt`). Every runbook item held:

- **The data anchor.** It holds `owner.json` and `lab-fs` only (no
  `lab-fs.partial`).
- **`lab-fs`.** 192 paths: its root, 144 files and 47 directories. Its
  top-level entries are exactly `abandoned-w5ppp-i5`,
  `firecracker-v1.16.0-x86_64`, `jailer-v1.16.0-x86_64`, `linux-images`,
  `service-agent`, `service-install`, `service-network` and `workspace`
  (M-D.7's listing).
- **No guest images or special files.** `linux-images/candidate-aXSTmFd4/` is
  an empty directory. No `root.ext4`, `data.ext4`, `memory.bin` or
  `checkpoint-memory.bin` is listed in `lab-fs`. The data anchor lists only
  files and directories: no socket, device node or symlink. No
  `certificate-recovery*` or `.identity-*` file.
- **The two required lab files are listed** as plain, untagged file lines,
  links 1:
  - `lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4d…/persistent-ownership/8f6031a3….prepared.json`:
    `0:61002 600`, 975 B, inode 102809075, which is the runbook's record;
  - `lab-fs/workspace/persistent-network/8f6031a3….released.json`:
    **`0:0 600`**, 719 B, inode 204062592. The runbook gives no record for
    this file ("written by 02n after plan, so no evidence gives its
    record; its siblings are `0:61002 600`"). Its 32 sibling files are
    `0:61002 600`, and this one is owned by root. An extra check in the
    operator's script flagged the difference. It is not a runbook item, and
    it is reported as deviation (a). The plan then bound it to r4's own
    settled record (L.4).
- **The 20 renamed trees.** The top-level entries of the three root-fs
  anchors (less each root and `owner.json`) are exactly the 20 targets of
  `MD.Archived`. **This is the first per-file listing of these trees.**
  The per-tree path counts:
  - `/etc`: `control-plane-configuration` 13, `input-configuration` 10,
    `services-configuration` 10, and the five single-path entries (four unit
    files, `agents-cloud-control-plane.service.enable-link`) plus
    `sshd-fragment.conf`;
  - `/opt`: `delivery-stage` **46**, `handoff-stage` 15, `g4-fault` 9,
    `services-release` 6, `install-tool` 5, `control-plane-binaries` 4,
    `input-binaries` 2;
  - `/var/lib`: `install-journal` 7, `server-ca` 6, `forward-home` 3,
    `node-mount-target` 1.

  With each anchor's root and `owner.json`, the counts are 41/89/19, and the
  data anchor has 194, the M-D plan's `inventory_paths`.
- **`class=`.** Exactly the nine files of `MD.Exact.Removals` (the removals
  table below). Each is a regular file, mode `600`, one link, one tag. The
  hash is `withheld` for both tickets, and only for them. No other `class=`
  line appeared, and neither required file carries a tag.
- **`keep=guest-data`.** Exactly six: the two `state.bin` below
  `abandoned-w5ppp-i5/fleet/4e17ad4d…/checkpoint-{artifacts,captures}/85953374…/`
  and the four `service-agent/guest-execs/*.json`. The target jail's
  `checkpoint-state.bin` (one line) is kept untagged.
- **Anchor modes and links.** All four anchor roots are root `0700`. No
  regular file has more than one link, and no mode has a
  setuid/setgid/sticky digit. The only symlink is
  `agents-cloud-control-plane.service.enable-link`.
- **Teardown state.** `manifest.json` `b8249582…`, `complete.json`
  `3170736d…`, `steps/06-paths-settled.done.json` `7f9f6aa0…`,
  `steps/09a-lab-fs-archive.done.json` `1ca6be43…`, `database.dump`
  `a4746acc…` (`0400`, 582,377 B); `teardown_steps=83`.
- **Purge state.** `absent plan.json`, `absent receipt.json`,
  `purge_steps=0`.
- **`retained=`.** Twenty-four lines.
  - The twelve M3/d03d lines, the four M-A lines and the four M-B lines are
    byte-equal to M-C part L's L.1 (paths and stat-listing digests). The
    lab02 boot changed twice since then, and the retained anchors did not
    change.
  - The four M-C anchors show M-C part L's after-purge path counts
    (34/17/18/2):

| Retained anchor | Paths | Stat listing SHA-256 |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-d03d` | 15 | `eed52f7c…` |
| `/etc/.agents-cloud-recovery-m3-20261118` | 41 | `d7abf474…` |
| `/etc/.agents-cloud-recovery-m3-20261119` | 34 | `2a795165…` |
| `/etc/.agents-cloud-recovery-m5-20261120` | 34 | `4144e630…` |
| `/etc/.agents-cloud-recovery-m5-20261122` | 34 | `dff1a95e…` |
| `/etc/.agents-cloud-recovery-m5-20261127` | 34 | `10944755…` |
| `/opt/.agents-cloud-recovery-d03d` | 371 | `1c8d7c69…` |
| `/opt/.agents-cloud-recovery-m3-20261118` | 15 | `8db16fa0…` |
| `/opt/.agents-cloud-recovery-m3-20261119` | 15 | `1fdbb7c0…` |
| `/opt/.agents-cloud-recovery-m5-20261120` | 46 | `5d47e7c8…` |
| `/opt/.agents-cloud-recovery-m5-20261122` | 83 | `76bc001b…` |
| `/opt/.agents-cloud-recovery-m5-20261127` | 17 | `000bf436…` |
| `/var/lib/.agents-cloud-recovery-d03d` | 3 | `3a270e86…` |
| `/var/lib/.agents-cloud-recovery-m3-20261118` | 18 | `fa1810c0…` |
| `/var/lib/.agents-cloud-recovery-m3-20261119` | 17 | `db2fb753…` |
| `/var/lib/.agents-cloud-recovery-m5-20261120` | 18 | `ea536f8b…` |
| `/var/lib/.agents-cloud-recovery-m5-20261122` | 18 | `2ecaa39f…` |
| `/var/lib/.agents-cloud-recovery-m5-20261127` | 18 | `9ab44cda…` |
| `/var/lib/agents-cloud/.recovery-d03d` | 1768 | `f4c7e15e…` |
| `/var/lib/agents-cloud/.recovery-m3-20261118` | 1066 | `bdc0cca7…` |
| `/var/lib/agents-cloud/.recovery-m3-20261119` | 171 | `6bd3195d…` |
| `/var/lib/agents-cloud/.recovery-m5-20261120` | 897 | `c92075b7…` |
| `/var/lib/agents-cloud/.recovery-m5-20261122` | 604 | `555dfe29…` |
| `/var/lib/agents-cloud/.recovery-m5-20261127` | 2 | `259a2ce2…` |

## L.2 build (lab host Docker, 22:58:40–22:59:45Z, during the drain)

The binary was built twice from `git archive
1127d764808754598e699f959e5640b828dbdcb2` (#889's merge, as the brief and
the pin record say). Each archive was piped over SSH into a fresh
`golang:1.27.3` container on the **lab host's Docker** (image
`sha256:e519d3b0…`, amd64; `--rm`, no volumes, empty caches, `--memory 4g
--cpus 4`, names `m5partl-md-build-1`/`-2`). The release flags were those of
L.2. The two builds are byte-identical (`cmp`):
**`75e00db23d2732bb7ec870d86b893e69b961dcee903a189c1cc80986e0fb7f46`**,
9,283,796 B, equal to `PURGE_SHA` (`build1.log`, `build2.log`,
`build-sha.txt`). The logs hold only module downloads.

L.2's text says to build from "this tool's pins merge commit". `git diff
--stat 1127d764 63e78fe0 -- cmd internal go.mod go.sum` changes only
`internal/previewgateway` (the BRW-82 merge #890; `cmd/lab-m5-purge`,
`internal/m5purge` and `internal/m3teardown` do not import it). The pins
PR's own diff changes only the runbook, the `PURGE_SHA` line of the two
payloads and `test_m5_purge_pins.py`. The build from `1127d764` reproduces
`PURGE_SHA` exactly, as the pin record says.

## L.3 stage

| Send | Result |
| --- | --- |
| `purge-stage.sh WHAT=dirs` | `root:root 700` for `/opt/agents-cloud-lab/m5-purge-m5-20261130` and its `purge-r1`; `purge_stage_dirs_done` |
| upload | `uploaded 9283796` |
| `purge-stage.sh WHAT=binary` | `lab-m5-purge: OK`, `root:root 500 1 9283796`, `purge_stage_binary_done` |

## L.4 plan (23:56:51Z, exit 0, no stderr)

The allowlist lines came first:
- the class table;
- the `exact:` summary: "lab archive verified in place, not copied: 13
  images; special files not copied: 6; removals: exactly 9 files; kept
  secret-like names: exactly 0 (anything else refuses)";
- the nine `exact removal:` lines;
- the two **`required:`** lines, as printed:

  ```text
  required: /var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json: a regular file of the lab copy as the teardown recorded it, verified present at plan, before the first removal and after the last (absent or changed refuses; kept)
  required: /var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf.released.json: a regular file of the lab copy as the teardown recorded it, verified present at plan, before the first removal and after the last (absent or changed refuses; kept)
  ```

- the keep, never-touched and removal-method statements.

Then came one JSON, with `plan_sha256`
**`c7d5249be1f1d0d94c8c2b85628ca4eb6f5dcf9d780cb4e9f839bb582cb6d43b`**,
`plan_boot_id` `629495c4…` and `removal_count` 9.

The review was scripted (`plan-review.txt`, `ALL_OK`). It parsed `MD` from
`internal/m5purge/spec.go` at `K`, the M-D resume receipt line
(`m5-lab02-md-resume-20261201/apply/output.txt` line 3, whose sha256 with a
newline is `3170736d…`) and L.1's output. Every item held:

- **`teardown`.**
  - It reads `teardown` `m-d`, `abandon` `w5ppp-i5`, and `state_dir`
    `/opt/agents-cloud-lab/m5-teardown-20261130/state`.
  - Hashes: manifest `b8249582…`, receipt `3170736d…`, install journal
    `73d30ef6…` and dump `a4746acc…`. The settled-step and lab-step hashes
    equal L.1's (`7f9f6aa0…`, `1ca6be43…`).
  - `database: drop`; `control_plane_uid`/`gid` 987/987; the four
    `m5-20261130` anchors in r4's order.
  - **21 `archived` rows.** Indexes 0–19 are the 20 renamed trees. Each
    target's `inventory_sha256` equals `MD.Archived` and the receipt's
    `archived[]`. Index 20 is `lab_fs_copied`
    (`/var/lib/agents-cloud/m5-desktop-runtime` → the data anchor's
    `lab-fs`) with `a79f3f95…` (= `MD.LabArchive` = the receipt), 192 paths.
  - `lab_verified_not_copied` equals `MD.Exact.VerifiedInPlace` and the
    receipt's `verified_not_copied` exactly: 13 paths and digests, with the
    target jail's `checkpoint-memory.bin`.
  - `lab_special_files_not_copied` lists the six source jail entries, in
    order: `api.socket`, `dev/kvm`, `dev/net/tun`, `dev/urandom`,
    `dev/userfaultfd`, `vsock.sock` (= `MD` = the receipt).
  - **`lab_required_files`**: the two paths of `MD.Exact.RequiredLabFiles`.
    There is no accept-loss record.
- **`required_lab_files`.** Exactly two rows, `prepared.json` then
  `released.json` below `/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/`.
  Each is `file` with the owner, mode, size, inode and sha256 of L.1's line:
  `0:61002 600` 975 B inode 102809075, and `0:0 600` 719 B inode 204062592.
  Both are on the data anchor's device, the same device as `identity.json`'s
  removal row. Plan checks each one against r4's settled record and refuses
  on any difference, so `released.json`'s root ownership is what r4
  recorded.
- **`removals`.** Exactly the nine paths and classes of `MD.Exact.Removals`,
  and exactly L.1's nine `class=` lines. Each has the same `uid:gid`, mode,
  size, inode and sha256 (`withheld` for both tickets, and only for them),
  `kind: file`, links 1 in L.1. One removal is below the data anchor
  (`lab-fs/service-agent/identity.json`). Neither required file is among
  them.
- **`kept_secret_like_names`.** Empty.
- **`kept_guest_data`.** L.1's six `keep=guest-data` paths.
- **`anchors`.** Four rows (`ext4` ×3, `xfs`) with 41/89/19/194 paths, as in
  L.1.
- **`retained_anchors`.** L.1's 24 anchors with the same path counts.
- **`teardown_state_paths`.** 89: the root, the lock, `manifest.json`,
  `steps/` with its 83 records, `database.dump` and `complete.json`.

Nothing was sent to lab02 between the plan and the apply. The gate stayed
closed while the operator waited for M5-H9(b) (23:57:08Z–23:58:02Z).

## L.5 apply (23:58:13–23:58:16Z, exit 0, no stderr)

**Pre-apply re-check (23:58:02Z, `preapply-check.txt`).** This was the
scripted check above; any failure would have kept the apply unsent. Every
item held. Before composing, the operator confirmed that the plan output's
`plan_sha256` equals the one named in the go-ahead. The payload names
`PLAN_SHA=c7d5249b…`. Its own check printed `lab-m5-purge: OK` and boot
`629495c4…`.

The output was one JSON, reviewed by script (`apply-l6-review.txt`, `ALL_OK`):

- **`removed`.** 9 entries (`removed_count` 9), each with
  `absent_at_resume: false` and each field (class, owner, mode, size, device,
  inode, sha256, kind) equal to its plan row:

| # | Class | Archived path (anchor-relative) | Owner | Mode | Size | Inode |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `enrollment-ticket` | `/etc/…/services-configuration/ticket` | 0:0 | 0600 | 44 | 820103 |
| 2 | `enrollment-ticket` | `/etc/…/input-configuration/ticket` | 0:0 | 0600 | 44 | 820082 |
| 3 | `bootstrap-token` | `/etc/…/control-plane-configuration/private/bootstrap.token` | 987:987 | 0600 | 44 | 820065 |
| 4 | `database-url` | `/etc/…/control-plane-configuration/private/database-url` | 987:987 | 0600 | 124 | 819344 |
| 5 | `execution-signing-key` | `/etc/…/control-plane-configuration/private/execution.key` | 987:987 | 0600 | 119 | 819357 |
| 6 | `node-issuer-key` | `/etc/…/control-plane-configuration/private/node-ca/ca-key.pem` | 987:987 | 0600 | 119 | 819355 |
| 7 | `server-tls-key` | `/etc/…/control-plane-configuration/private/server-key.pem` | 987:987 | 0600 | 241 | 819353 |
| 8 | `server-ca-key` | `/var/lib/…/server-ca/ca-key.pem` | 0:0 | 0600 | 241 | 819346 |
| 9 | `node-identity` | `/var/lib/agents-cloud/…/lab-fs/service-agent/identity.json` | 61002:61002 | 0600 | 2021 | 4155014 |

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
| `lab-fs/service-agent` | 9 | 8 |

- **The required lab files.** Apply re-checks both before its first removal
  and after its last, and refuses before the receipt if either is absent or
  changed. It wrote the receipt, so both held. L.6 confirms this
  independently: both lines are byte-equal to L.1's.
- **Other fields.**
  - `retained_anchors_unchanged: true` and `teardown_state_unchanged: true`.
  - `overwrite`: "none: unlink of the single name only; see the runbook's
    threat model".
  - `kept_paths` is 334 (343 − 9).
  - `filesystem_types`: `ext4` ×3 and `xfs`.
  - `apply_boot_id` `629495c4…`; `plan_sha256` `c7d5249b…`.
  - `independent_observation`: "required: this receipt is the executor's own
    record, not an independent observation".
- **`receipt_sha256`.**
  **`8ddd9242bb34471c416cd86f564bffe08c71f3a686dfc12129d06b0075643fa3`**
  (`/opt/agents-cloud-lab/m5-purge-m5-20261130/state/receipt.json`).

There was no interruption, and the apply was sent once.

## L.6 independent observation and parent comparison

`purge-observe.sh TEARDOWN=m-d WHEN=after` (23:58:24Z): boot `629495c4…`.

| Anchor | Paths before | Paths after | `secret_matches` after |
| --- | --- | --- | --- |
| `/etc/…-m5-20261130` | 41 | 34 | 0 |
| `/opt/…-m5-20261130` | 89 | 89 | 0 |
| `/var/lib/…-m5-20261130` | 19 | 18 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261130` | 194 | 193 | 0 (`guest_data=6`) |

**`secret_matches=0`.** A scripted diff of the anchor sections of the two
outputs (`apply-l6-review.txt`) gives:
- 12 lines only in "before": the 9 removed `class=` lines and three
  per-anchor count lines;
- 3 lines only in "after": the three new count lines.

Every other line is byte-equal and in the same order: directory lines (kind,
owner, mode, nlink and inode), the two required lab files' lines and the six
`keep=guest-data` lines. No unlisted difference occurred.

The retained-anchor and teardown-state sections are byte-equal to L.1's:
24 `retained=` lines, the five teardown hashes and `teardown_steps=83`.

The purge state reads `plan.json` `c7d5249b…` (= `plan_sha256`) and
`receipt.json` `8ddd9242…` (= apply's `receipt_sha256`), both root `0600`,
with `purge_steps=18`, which is the 9 intent records plus the 9 done records.

**Parent.**
- `parent-after.json` `81c6142d…` (23:58:34Z): firewall `d3479bdd…`, lab01
  `7d884427-…`, 22 containers, 56 services.
- `lab-m3-teardown parent-compare` ran from `git archive fefb1350`, as in
  M-A to M-C, in `golang:1.27.3` with `--memory 2600m`, after the window's
  last lab02 send and after `parent-after.json` was taken. It ran on the
  lab host's Docker, not Colima. The archive and a copy of the two parent
  files were piped into the container's stdin, with no mount. It exited 0
  (`parent-compare-exit.txt`) and wrote
  `{"before_sha256":"1d6535fb…","after_sha256":"81c6142d…",…,"equal_except_observed_at":true}`
  (`parent-compare.json` `cf8afc79…`). Its stderr holds only module
  downloads. The same route had been tested before the gate closed on M-C
  part L's two files, and it reproduced their recorded equal result.
- No `m5partl-md-*` container is left on the lab host.

The gate was reopened at 23:59:08Z.

## Timeline (UTC, 3 December)

| Time | Step |
| --- | --- |
| 22:55:45 | coordinator: gate `draining m5-partl-md` |
| 22:57:54 | drain check: ten other delegates' lab-host test containers; wait |
| 22:58:40–22:59:45 | L.2 build ×2 (lab host Docker), `75e00db2…` |
| 23:02:53 | A.1: `SleepDisabled 0` found (asked during the drain); coordinator's decision recorded: the runbook's A.1 |
| 23:55:09 | drain check: none left |
| 23:55:21 | gate closed (`closed m5-partl-md`); `parent-drain-check.json`; caffeinate PID 92102 |
| 23:55:27 | precheck (L.1) passes |
| 23:55:44 | `parent-before.json`; L.1 observe-before |
| 23:56:30–23:56:34 | L.3 stage (dirs, upload, binary) |
| 23:56:50 | L.4 plan |
| 23:57:08 | M5-H9(b) asked |
| 23:58:02 | go-ahead received; pre-apply re-check |
| 23:58:13–23:58:16 | L.5 apply |
| 23:58:24 / 23:58:34 | L.6 observe-after / `parent-after.json` |
| 23:58:46 | `parent-compare` equal |
| 23:59:08 | gate reopened; caffeinate stopped |

## What remains by design

- **Kept in the anchors.** Every other archived file stays:
  - the CP's public certificates and configuration, unit files, binaries,
    journals and manifests;
  - the handoff, delivery and G4 stages;
  - the anchors' `owner.json`;
  - the kept guest and exec data: the two Firecracker `state.bin` copies, the
    target jail's `checkpoint-state.bin` and the four `guest-execs` records;
  - the two required lab files (the transition's `prepared.json` and the
    02n release record).

  They stay root `0700` at the anchor roots.
- **The teardown state.** It is kept as evidence, including the dropped
  database's **`database.dump`** (`a4746acc…`). The purge only hashed it.
- **The other recovery anchors.** d03d, `m3-20261118`, `m3-20261119` and the
  M-A, M-B and M-C anchors were not opened. They were verified unchanged,
  stat-only.
- **Media-level limits.** Unlink removes the names; the bytes stay in free
  space on lab02's ext4 root and data XFS. The 64 GiB lab XFS image that held
  the original node identity and the guest images was already unlinked by r4
  at 09d. The threat model is the runbook's
  ([What the tool verifies, and how it removes](../runbooks/m5-lab02-installed-transition.md#what-the-tool-verifies-and-how-it-removes)).
  The control is still that nothing authorizes:
  - node `e3165992…` is revoked;
  - the CP, its units, the database and its role are gone;
  - the forwarding account is removed.
- **The Mac copies.** They are untouched: the W2‴ install's `$P`
  (`m5-lab02-install-20261130/private`) was not read or listed. That is part
  M (REV_S5 step 8b), after the REV_S5 reinstall has fresh secrets and
  M5-H9(c).
- **The staged tool.** It stays on lab02, root `0500`, in
  `/opt/agents-cloud-lab/m5-purge-m5-20261130/`, with the plan, journal and
  receipt in `state/`.
- **The runbook's status lines** for `m-d` still say part L has not run. The
  runbook is frozen for this window, and this report does not edit it.

## Deviations and notes

All three numbered deviations were put to the coordinator in the M5-H9(b)
question. The coordinator accepted them in the go-ahead.

- **(a) `released.json` is root-owned (`0:0 600`)**, while its 32 siblings
  in `workspace/persistent-network/` are `0:61002 600`. The runbook gives no
  record for this file and requires no owner. This window's extra L.1 check
  flagged it (`l1-review.txt` shows one `FAIL` line, on this check only).
  The file was written by r4's 02n, which runs as root, after r4's plan. The
  plan binds each required file to r4's settled record and refuses on any
  difference, so its acceptance shows the owner is what r4 recorded.
  Coordinator: accepted.
- **(b) A.1 in the runbook's form, not the brief's D6 form.** `pmset`
  `SleepDisabled` read 0 at the start, and the cause is outside this window.
  The coordinator decided before the first lab02 send (Decisions). The lid
  was closed, with `AppleClamshellCausesSleep = No` at every check, and no
  Sleep/DarkWake/Wake line occurred in the window. Coordinator: accepted.
- **(c) L.2 and `parent-compare` ran on the lab host's Docker, not Colima.**
  The Mac's Colima disk is full, and the standing rules keep tests off it.
  The M-D resume window also built on the lab host. The builds ran during
  the drain, before the gate closed and before `parent-before.json`, in
  `--rm` containers with no published ports. `parent-compare` ran after
  `parent-after.json`. Neither run falls between the two parent
  observations. Coordinator: accepted (for L.2; `parent-compare` follows the
  same route).
- **L.2 ran before L.1**, as in M-A and M-C. It was a build only, during the
  drain wait. The lab02 sends ran in the runbook's order (L.1, L.3, L.4,
  L.5, L.6).
- **The base moved** from `63e78fe0` to `2de2b60b` during the window. The
  runbook diff between them is citation re-maps only. This report is based
  on the new tip.
- **Part M is not run**, by instruction.
