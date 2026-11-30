# M5-H9 purge, part L (lab02), for the M-C accept-loss teardown, 30 November

**Result: part L passed.** `lab-m5-purge --teardown m-c` removed the 8
archived secret files from the `m5-20261127` anchors in one apply.
- Plan `e485c54ebe7a69af76f88806d8a05414268ca6b1e5984129ada57aa584954a65`.
- Receipt `c773b181f44808da6807769d7d8a71369fcbe1e0260eec3aad9027968ff7ec03`.
- The removals are exactly `MC.Exact.Removals`: the five CP files, the
  server CA key and the two tickets. There was no lab archive, so there was
  no node `identity.json` to remove: it went with the lab image on r4's
  accept-loss route. No optional class was present, and no kept name looks
  like a secret.
- The independent observation after the apply reads `secret_matches=0`.
- Each anchor's listing equals the one before, minus exactly the 8 removed
  lines.
- These are byte-equal to before:
  - the 20 retained anchors: the 12 M3/d03d anchors, the four M-A
    `m5-20261120` anchors and the four M-B `m5-20261122` anchors;
  - the teardown state: manifest, receipt, step records and database dump.
- The parent comparison is equal.

lab02 stayed on boot `c1613882-bc6d-4db9-8b52-352ee9565fe3`, the boot the
coordinator accepted for the REV_S4 windows. lab01, other VMs and other
containers were not touched. **Part M (Mac) was not run.** The W2″ `$P`
(`m5-lab02-install-20261127/private`) is REV_S4 step 8b. It waits until the
W2‴ reinstall has started from fresh keys and sessions
([precondition](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed)).

The gate was closed from 15:09:16Z to 15:17:17Z. The lab02 sends ran from
15:11:51Z to 15:16:03Z.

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
  - Review part: the binding PR #823 (merge `bf29e5dc`) and its pins PR #825
    (merge `17779338`) were reviewed and merged before this window.
  - Window part, from the task brief: "M5-H9(a): this window's go-ahead,
    given by the coordinator under the user's delegation by launching you."
- **M5-H9(b)** was given in the form that names the plan, not in advance. The
  operator stopped after L.4 and asked the coordinator, giving the
  `plan_sha256`, the removal set by name and path, the kept set and the
  review result. The coordinator's written answer, verbatim
  (`m5-h9b-go-ahead.txt`):

  > apply purge plan e485c54ebe7a69af76f88806d8a05414268ca6b1e5984129ada57aa584954a65
  >
  > M5-H9(b), coordinator, 2026-11-30, under the user's delegation. I checked that the removal set is exactly the 8 bound in MC.Exact.Removals (#823/#825), that kept_secret_like_names is empty, that the 17 archived rows equal the MC-R r4 receipt, and that the L.4 review passed all 35 items. Send L.5 once with this PLAN_SHA, then L.6 (secret_matches must be 0). Then reopen the gate, and record this go-ahead verbatim in the report.

  As the runbook requires:
  - every L.4 review item held, item by item (below, `plan-review.txt`);
  - the pre-apply re-check ran at **15:15:25Z** (`preapply-check.txt`);
  - the apply payload names
    **`PLAN_SHA=e485c54ebe7a69af76f88806d8a05414268ca6b1e5984129ada57aa584954a65`**.
- **M5-H9(c):** not given and not needed. Part M was not run (REV_S4 step 8b).
- **A.1, the user's D6 deviation** (REV_S4 user approvals, item 2): "Yes,
  keep disablesleep (Recommended)". A.1 = SleepDisabled 1, AC power, no
  Sleep/DarkWake lines in `pmset -g log` during the window, and `caffeinate
  -dims` with a bound covering the window. `disablesleep 0` was not run.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at **`177793387ccd1a1c996704519c8ac70e0ffd67b7`** (#825, the pins merge), sections [M5-H9 for M-C](../runbooks/m5-lab02-installed-transition.md#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss) and [part L](../runbooks/m5-lab02-installed-transition.md#part-l-lab02) |
| `K` | clean checkout of `17779338` (`~/.local/share/agents-cloud-tools/k-h9mc-17779338`, `git status --porcelain --ignored` empty after the pins tests' `__pycache__` was removed) |
| Pins | `PURGE_SHA` `300992d5…` in `purge-stage.sh`, `purge-run.sh` and the runbook's pin table. Payloads `purge-stage.sh` `8b40c0dd…`, `purge-run.sh` `15102ddb…`, `purge-observe.sh` `abab7bfa…`, `mac-secret-purge.py` `95ed3d54…`, `test_m5_lab02_purge.py` `96628c36…` (= the pin rows). `qga.py` `47478b0b…` (UUID-pinned `cb9d447f-…`), `upload.py` `e0832e63…`, `parent-observe.py` `9c2fc155…` |
| Pins tests | `~/.local/bin/python3.11 -m unittest scripts/lab/test_m5_purge_pins.py scripts/lab/test_m5_lab02_purge.py`: 34 tests OK (`pins-tests.txt`) |
| Bound teardown | M-C (`--teardown m-c`, abandon `w3pp-e4-cold`, accept-loss): manifest `6eb82ab6…`, receipt `54dece84…` ([MC-R r4](m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november)) |
| Evidence | `~/.local/share/agents-cloud-tools/m5-lab02-secret-purge-m-c-20261130/` (`evidence-sha256.txt` `58cb2b8db4d1ae5cb063248d2c8b76e628ba97f5a31ccc8b1f546011bc479543`, 89 files; no `private/`) |
| Gate | before: `draining m5-partl-mc 2026-11-30T15:07:51Z (m-c part L: lab-m5-purge 300992d5… on lab02 boot c1613882)` (the coordinator's). Closed: `closed m5-partl-mc 2026-11-30T15:09:16Z (m-c part L running)`. Reopened: `open 2026-11-30T15:17:17Z (m-c part L PASS: lab-m5-purge 300992d5 on lab02 boot c1613882; plan e485c54e, receipt c773b181, 8 removed = MC.Exact.Removals, secret_matches=0, retained anchors and teardown state unchanged; parent compare equal)`. After each write the file was copied to the backup (`coordinator-scratchpad-backup-20261124/lab-gate-status`) and compared with `cmp` |

Every send returned `qga_exit=0` with QGA `exitcode` 0 and an empty
`stderr.txt`. Each saved `payload.sh` is byte-equal to its composed file.
Each step was sent once.

| Send | Sent / returned (UTC) | Composed | Output |
| --- | --- | --- | --- |
| `observe-before` | 15:11:51 / 15:11:59 | `50133228…` | `6bb2aee2…` |
| `stage-dirs` | 15:13:20 / 15:13:21 | `2c5d6725…` | `8ec13357…` |
| upload | 15:13:21 | — | `uploaded 9234237` |
| `stage-binary` | 15:13:23 / 15:13:24 | `a2d63d0f…` | `5c96c363…` |
| `plan` | 15:13:49 / 15:13:50 | `f24cacf8…` | `44c707c1…` |
| `apply` | 15:15:45 / 15:15:48 | `abadd2b9…` | `4329b953…` |
| `observe-after` | 15:15:55 / 15:16:03 | `0926af4a…` | `edec4c4b…` |

## A pre-checks

**A.1 Mac (D6 form).** `precheck.sh` is a scripted, read-only check. It ran
before L.1, L.3, L.4 and the apply, and again at the close. Every run passed
every item (`precheck-l1.txt`, `precheck-l3.txt`, `precheck-l4.txt`,
`preapply-check.txt`, `close-check.txt`):
- the gate reads this window's `closed m5-partl-mc 2026-11-30T15:09:16Z`
  line;
- AC power and `SleepDisabled 1`;
- the lid is closed with `AppleClamshellCausesSleep = Yes`. D6 covers this:
  `disablesleep` keeps the Mac awake with the lid closed, as in MC-R r4;
- `pmset -g systemstate` lists Graphics among its capabilities (`graphics=yes`;
  `precheck.sh` checks only for Graphics);
- the newest `Sleep`/`DarkWake`/`Wake` line is from 2026-11-27 06:56:27Z,
  more than 30 minutes old and before the window. There is no such line
  during the window. The newest Thermal line is also from 27 November;
- the Mac booted 2026-11-25 15:28:01Z, more than 30 minutes earlier;
- `caffeinate -dims -t 14400`, PID 44249, asserted from 15:10:50Z to
  15:17:17Z (`caffeinate.txt`), then was killed;
- the 1-minute load was 3.9–4.3 against `hw.ncpu` 18;
- `lsof_exit=1` (A.2: no 18443 listener);
- no lab-host test container (`-go`/`-pg`/`labci-`) on the parent or Colima.

**Colima.** Only other projects' long-lived containers ran, the same six as
in MC-R r4: `eventform-postgres-1`, `eventform-minio-1`,
`bunny-api-proxy-local`, `ffmail-localstack-lab-relay`,
`shorty-local-controller-1` and `buildx_buildkit_clinica-local-release0`. No
agents-cloud test ran there. Colima ran only the window's own short
containers: the two L.2 builds and the `parent-compare` run.

**A.P.** Not run. The runbook requires it only before W2 and W3, and part L
writes nothing of size.

**A.4.** lab02's boot is the one `purge-observe.sh` prints, as in M-A and
M-B: `c1613882-bc6d-4db9-8b52-352ee9565fe3` in L.1, the plan, the apply and
L.6.

## A.G drain (the coordinator's `draining:` line)

The coordinator wrote `draining m5-partl-mc 2026-11-30T15:07:51Z …` before
launching the operator. The operator's `drain-wait.sh` (MC-R r4's script)
then ran a read-only check of `docker ps` on the lab host and on Colima,
looking for this project's lab-host test runs (`<run>-go`/`<run>-pg` on a
`labci-*` network). The first round, at 15:09:03Z, found none on either
side (`drain-wait.log`, `drain-final-lab.txt`, `drain-final-colima.txt`).
The parent listed 19 other-project containers, the same 19 as at MC-R r4's
close. The parent's `avail` was 289,520,857,088 B. The gate was closed at
15:09:16Z. `parent-before.json` lists the same 19 containers, and so does
every pre-step check.

## L.1 observation before (15:11:51Z, read-only)

`parent-before.json` `502f5aa4…` (15:11:51Z): firewall `101e5929…`, lab01
`7d884427-4524-4109-a73b-fc847229a72d`, 19 containers, 56 services.

`purge-observe.sh TEARDOWN=m-c WHEN=before`: boot `c1613882…`.

| Anchor | Filesystem | Paths | `class=` | `keep=guest-data` |
| --- | --- | --- | --- | --- |
| `/etc/.agents-cloud-recovery-m5-20261127` | ext2/ext3 | 41 | 7 | 0 |
| `/opt/.agents-cloud-recovery-m5-20261127` | ext2/ext3 | 17 | 0 | 0 |
| `/var/lib/.agents-cloud-recovery-m5-20261127` | ext2/ext3 | 19 | 1 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261127` | xfs | 2 | 0 | 0 |

`secret_matches=8`. `l1-review.py` checked it by script against the M-C
expectations and `MC` in `internal/m5purge/spec.go` at `K`
(`l1-review.txt`, `ALL_OK`):

- **The data anchor.** It holds its root and `owner.json` only: no `lab-fs`
  and no `lab-fs.partial` (the accept-loss route). No anchor path contains
  `lab-fs`. The only `lab-fs` text in the output is the teardown record name
  `steps/09a-lab-fs-archive.done.json`.
- **The 17 renamed trees.** The top-level entries of the three root-fs
  anchors (less each root and `owner.json`) are exactly the 17 targets of
  `MC.Archived`. There is no `handoff-stage`, `delivery-stage` or
  `g4-fault`. **This is the first per-file listing of these trees.** The
  per-tree path counts below equal the plan's `paths` per target:

| # | Anchor | Target | Source | Paths |
| --- | --- | --- | --- | --- |
| 0 | `/etc` | `sshd-fragment.conf` | `/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf` | 1 |
| 1 | `/var/lib` | `forward-home` | `/var/lib/agents-cloud-m5-forward` | 3 |
| 2 | `/etc` | `agents-cloud-control-plane.service.enable-link` | `multi-user.target.wants/agents-cloud-control-plane.service` | 1 |
| 3–6 | `/etc` | the four unit files (control plane, node, helper, network) | `/etc/systemd/system/…` | 1 each |
| 7 | `/etc` | `services-configuration` | `/etc/agents-cloud-services` | 10 |
| 8 | `/etc` | `input-configuration` | `/etc/agents-cloud-input` | 10 |
| 9 | `/etc` | `control-plane-configuration` | `/etc/agents-cloud` | 13 |
| 10 | `/opt` | `services-release` | `/opt/agents-cloud-services` | 4 |
| 11 | `/opt` | `input-binaries` | `/opt/agents-cloud-input` | 2 |
| 12 | `/opt` | `control-plane-binaries` | `/opt/agents-cloud` | 4 |
| 13 | `/opt` | `install-tool` | `/opt/agents-cloud-lab/m5-install-7a26d05b-20261127` | 5 |
| 14 | `/var/lib` | `server-ca` | `/var/lib/agents-cloud-m5-ca` | 6 |
| 15 | `/var/lib` | `node-mount-target` | `/var/lib/agents-cloud-node` | 1 |
| 16 | `/var/lib` | `install-journal` | `/var/lib/agents-cloud-m5-install` | 7 |

  With each anchor's root and `owner.json`, the counts are `/etc` 41,
  `/opt` 17 and `/var/lib` 19.
- **`class=`.** Exactly the eight files of `MC.Exact.Removals` (the
  removals table below). Each is a regular file, mode `600`, one link. The
  hash is `withheld` for both tickets, and only for them. No other `class=`
  line appeared.
- **No `keep=guest-data` line.**
- **Anchor modes and links.** All four anchor roots are root `0700`. No
  regular file has more than one link, and no mode has a
  setuid/setgid/sticky digit. Only directories, files and one symlink are
  listed. The symlink is `agents-cloud-control-plane.service.enable-link`.
- **Teardown state.** `manifest.json` `6eb82ab6…`, `complete.json`
  `54dece84…`, `steps/06-paths-settled.done.json` `3f409bc6…`,
  `steps/09a-lab-fs-archive.done.json` `cc06eab0…`, `database.dump`
  `ba92ed3c…` (`0400`, 548,161 B); `teardown_steps=67`.
- **Purge state.** `absent plan.json`, `absent receipt.json`,
  `purge_steps=0`.
- **`retained=`.** Twenty lines.
  - The twelve M3/d03d lines and the four M-A lines are byte-equal to M-B
    part L's L.1 (paths and stat-listing digests).
  - The four M-B anchors show M-B part L's after-purge path counts
    (34/83/18/604):

| Retained anchor | Paths | Stat listing SHA-256 |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-d03d` | 15 | `eed52f7c…` |
| `/etc/.agents-cloud-recovery-m3-20261118` | 41 | `d7abf474…` |
| `/etc/.agents-cloud-recovery-m3-20261119` | 34 | `2a795165…` |
| `/etc/.agents-cloud-recovery-m5-20261120` | 34 | `4144e630…` |
| `/etc/.agents-cloud-recovery-m5-20261122` | 34 | `dff1a95e…` |
| `/opt/.agents-cloud-recovery-d03d` | 371 | `1c8d7c69…` |
| `/opt/.agents-cloud-recovery-m3-20261118` | 15 | `8db16fa0…` |
| `/opt/.agents-cloud-recovery-m3-20261119` | 15 | `1fdbb7c0…` |
| `/opt/.agents-cloud-recovery-m5-20261120` | 46 | `5d47e7c8…` |
| `/opt/.agents-cloud-recovery-m5-20261122` | 83 | `76bc001b…` |
| `/var/lib/.agents-cloud-recovery-d03d` | 3 | `3a270e86…` |
| `/var/lib/.agents-cloud-recovery-m3-20261118` | 18 | `fa1810c0…` |
| `/var/lib/.agents-cloud-recovery-m3-20261119` | 17 | `db2fb753…` |
| `/var/lib/.agents-cloud-recovery-m5-20261120` | 18 | `ea536f8b…` |
| `/var/lib/.agents-cloud-recovery-m5-20261122` | 18 | `2ecaa39f…` |
| `/var/lib/agents-cloud/.recovery-d03d` | 1768 | `f4c7e15e…` |
| `/var/lib/agents-cloud/.recovery-m3-20261118` | 1066 | `bdc0cca7…` |
| `/var/lib/agents-cloud/.recovery-m3-20261119` | 171 | `6bd3195d…` |
| `/var/lib/agents-cloud/.recovery-m5-20261120` | 897 | `c92075b7…` |
| `/var/lib/agents-cloud/.recovery-m5-20261122` | 604 | `555dfe29…` |

## L.2 build (Mac, Colima, 15:09:44–15:10:06Z)

The binary was built twice from `git archive
bf29e5dc68a9c3ca8edf83ccb4fb11172a529f31` (#823's merge, as the brief and
the pin record say), piped into fresh `golang:1.27.3` containers with no
cache volumes (`--memory 2600m`). The release flags were those of L.2. The
two builds are byte-identical (`cmp`):
**`300992d56b6f5430b6f178d91bc7c5ab9f7c92134426edb233b059e126f80f49`**, 9,234,237 B,
equal to `PURGE_SHA` (`build1.log`, `build2.log`, `build-sha.txt`).

L.2's text says to build from "this tool's pins merge commit". `git diff
--stat bf29e5dc 17779338` changes only the runbook, the `PURGE_SHA` line of
the two payloads and `test_m5_purge_pins.py`. No Go file changed, so the pins
merge builds the same `./cmd/lab-m5-purge`.

## L.3 stage

| Send | Result |
| --- | --- |
| `purge-stage.sh WHAT=dirs` | `root:root 700` for `/opt/agents-cloud-lab/m5-purge-m5-20261127` and its `purge-r1`; `purge_stage_dirs_done` |
| upload | `uploaded 9234237` |
| `purge-stage.sh WHAT=binary` | `lab-m5-purge: OK`, `root:root 500 1 9234237`, `purge_stage_binary_done` |

## L.4 plan (15:13:50Z, exit 0, no stderr)

The allowlist lines came first: the class table, the `accept-loss:` line,
the `exact:` summary, the eight `exact removal:` lines, and the keep,
never-touched and removal-method statements. The `exact:` summary reads "lab
archive verified in place, not copied: 0 images; special files not copied:
0; removals: exactly 8 files; kept secret-like names: exactly 0". The
`accept-loss:` line reads "lab image
`/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` removed unattached,
its contents NOT ARCHIVED (loss decision sha256 `689a63cc…`)". Then came one
JSON, with `plan_sha256`
**`e485c54ebe7a69af76f88806d8a05414268ca6b1e5984129ada57aa584954a65`**,
`plan_boot_id` `c1613882…`, `removal_count` 8 and `applied` false.

The review was scripted (`plan-review.py`, `plan-review.txt`, `ALL_OK`, 35
items). It parsed `MC` from `internal/m5purge/spec.go` at `K`, the MC-R r4
receipt line and L.1's output. The receipt line is
`m5-lab02-mc-20261130-cold-r4/apply/output.txt` line 3; its sha256 with a
newline is `54dece84…`. Every item held:

- **`teardown`.**
  - It reads `teardown` `m-c`, `abandon` `w3pp-e4-cold`, and `state_dir`
    `/opt/agents-cloud-lab/m5-teardown-20261127/state`.
  - Hashes: manifest `6eb82ab6…`, receipt `54dece84…`, install journal
    `690b69ea…` and dump `ba92ed3c…`. The settled-step and lab-step hashes
    equal L.1's (`3f409bc6…`, `cc06eab0…`).
  - `database: drop`; `control_plane_uid`/`gid` 987/987; the four
    `m5-20261127` anchors in r4's order.
  - **17 `archived` rows**, indexes 0–16, every one present. Each target's
    `inventory_sha256` equals `MC.Archived` and the MC-R r4 receipt's
    `archived[]`. There is **no `lab_fs_copied` row**.
  - `lab_verified_not_copied` `{}`; `lab_special_files_not_copied` `null`.
  - **`lab_not_archived`**
    `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`;
    **`loss_decision_sha256`**
    `689a63ccef878fecfcadfd6a852661efd22619483d953be7e062eb5d54808bf8`.
- **`removals`.** Exactly the eight paths and classes of
  `MC.Exact.Removals`, and exactly L.1's eight `class=` lines.
  - Each has the same `uid:gid`, mode, size, inode and sha256 (`withheld`
    for both tickets, and only for them), `kind: file`, and links 1 in L.1.
  - None is below the data anchor; all are on one device (lab02's root
    ext4, 64769).
- **`kept_secret_like_names`** `[]` and **`kept_guest_data`** `[]`.
- **`anchors`.** Four rows (`ext4` ×3, `xfs`) with L.1's path counts
  41/17/19/2. The data anchor has 2 paths: its root and `owner.json`.
- **`retained_anchors`.** L.1's twenty anchors with the same path counts.
  These are the M3/d03d anchors and the M-A and M-B anchors.
- **`teardown_state_paths`.** 73: the root, the lock, `manifest.json`,
  `steps/` with its 67 records, `database.dump` and `complete.json`.

The operator then stopped and asked for M5-H9(b) (see Decisions). Nothing
was sent to lab02 between the plan and the apply. The only parent command
in that time was the read-only `docker ps` of the pre-apply check.

## L.5 apply (15:15:45–15:15:48Z, exit 0, no stderr)

**Pre-apply re-check (15:15:25Z, `preapply-check.txt`).** This was the
scripted check above; any failure would have kept the apply unsent. Every
item held. The payload names `PLAN_SHA=e485c54e…`, the plan's own
`plan_sha256` and the hash the go-ahead names. Its own check printed
`lab-m5-purge: OK` and boot `c1613882…`.

The output was one JSON, reviewed by script (`apply-l6-review.py`,
`apply-l6-review.txt`, `ALL_OK`):

- **`removed`.** 8 entries (`removed_count` 8). Each has
  `absent_at_resume: false`, and each field (class, owner, mode, size,
  device, inode, sha256, kind) equals its plan row:

| # | Class | Archived path (anchor-relative) | Owner | Mode | Size | Inode |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `enrollment-ticket` | `/etc/…/services-configuration/ticket` | 0:0 | 0600 | 44 | 819797 |
| 2 | `enrollment-ticket` | `/etc/…/input-configuration/ticket` | 0:0 | 0600 | 44 | 819780 |
| 3 | `bootstrap-token` | `/etc/…/control-plane-configuration/private/bootstrap.token` | 987:987 | 0600 | 44 | 819768 |
| 4 | `database-url` | `/etc/…/control-plane-configuration/private/database-url` | 987:987 | 0600 | 124 | 819176 |
| 5 | `execution-signing-key` | `/etc/…/control-plane-configuration/private/execution.key` | 987:987 | 0600 | 119 | 819189 |
| 6 | `node-issuer-key` | `/etc/…/control-plane-configuration/private/node-ca/ca-key.pem` | 987:987 | 0600 | 119 | 819188 |
| 7 | `server-tls-key` | `/etc/…/control-plane-configuration/private/server-key.pem` | 987:987 | 0600 | 241 | 819185 |
| 8 | `server-ca-key` | `/var/lib/…/server-ca/ca-key.pem` | 0:0 | 0600 | 241 | 819178 |

  The sha256 values are in the plan and the receipt on lab02 and in the
  evidence. They are not repeated here.
- **`directories`.** Five directories. In each, every removed file is in
  `before` and missing from `after`, and nothing was added:

| Directory | Before | After |
| --- | --- | --- |
| `services-configuration` | 9 | 8 |
| `input-configuration` | 9 | 8 |
| `control-plane-configuration/private` | 6 | 2 |
| `control-plane-configuration/private/node-ca` | 2 | 1 |
| `server-ca` | 5 | 4 |

- **Other fields.**
  - `retained_anchors_unchanged: true` and `teardown_state_unchanged: true`.
  - `overwrite`: "none: unlink of the single name only; see the runbook's
    threat model".
  - `kept_paths` is 71 (79 − 8).
  - `filesystem_types`: `ext4` ×3 and `xfs`.
  - `apply_boot_id` `c1613882…`; `plan_sha256` `e485c54e…`.
  - `independent_observation`: "required: this receipt is the executor's own
    record, not an independent observation".
- **`receipt_sha256`.**
  **`c773b181f44808da6807769d7d8a71369fcbe1e0260eec3aad9027968ff7ec03`**
  (`/opt/agents-cloud-lab/m5-purge-m5-20261127/state/receipt.json`).

There was no interruption, and the apply was sent once.

## L.6 independent observation and parent comparison

`purge-observe.sh TEARDOWN=m-c WHEN=after` (15:15:55Z): boot `c1613882…`.

| Anchor | Paths before | Paths after | `secret_matches` after |
| --- | --- | --- | --- |
| `/etc/…-m5-20261127` | 41 | 34 | 0 |
| `/opt/…-m5-20261127` | 17 | 17 | 0 |
| `/var/lib/…-m5-20261127` | 19 | 18 | 0 |
| `/var/lib/agents-cloud/.recovery-m5-20261127` | 2 | 2 | 0 |

**`secret_matches=0`.** A scripted diff of the anchor sections of the two
outputs gives:
- 10 lines only in "before": the 8 removed `class=` lines and two per-anchor
  count lines;
- 2 lines only in "after": the two new count lines.

Every other line, directory lines included (kind, owner, mode, nlink and
inode), is byte-equal and in the same order. There was no other difference.

The retained-anchor and teardown-state sections are byte-equal to L.1's:
20 `retained=` lines, the five teardown hashes and `teardown_steps=67`.

The purge state reads `plan.json` `e485c54e…` (= `plan_sha256`) and
`receipt.json` `c773b181…` (= apply's `receipt_sha256`), both root `0600`.
`purge_steps=16` is the 8 intent records plus the 8 done records.

**Parent.**
- `parent-after.json` `eb15ba6d…` (15:16:03Z): firewall `101e5929…`, lab01
  `7d884427-…`, 19 containers, 56 services.
- `lab-m3-teardown parent-compare` ran from `git archive fefb1350`, as in
  M-A and M-B, in `golang:1.27.3` with `--memory 2600m`. It mounted a copy
  of only the two parent files, read-only. It exited 0
  (`parent-compare-exit.txt`) and wrote
  `{"before_sha256":"502f5aa4…","after_sha256":"eb15ba6d…",…,"equal_except_observed_at":true}`
  (`parent-compare.json` `7c9822dd…`). Its stderr holds only module
  downloads.

The gate was reopened at 15:17:17Z.

## Timeline (UTC, 30 November)

| Time | Step |
| --- | --- |
| 15:07:51 | coordinator: gate `draining m5-partl-mc` |
| 15:09:03 | drain check: no lab-host test container on the parent or Colima |
| 15:09:16 | gate closed (`closed m5-partl-mc`) |
| 15:09:44–15:10:06 | L.2 build ×2 (Mac only), `300992d5…` |
| 15:10:22 | A.1 (D6 form) and tool pins; caffeinate PID 44249 at 15:10:50 |
| 15:11:21 | scripted pre-check before L.1 passes |
| 15:11:51 | `parent-before.json`; L.1 observe-before |
| 15:13:20–15:13:24 | L.3 stage (dirs, upload, binary) |
| 15:13:49 | L.4 plan; scripted review `ALL_OK`; M5-H9(b) asked |
| 15:15:25 | M5-H9(b) recorded; pre-apply re-check |
| 15:15:45–15:15:48 | L.5 apply |
| 15:15:55 / 15:16:03 | L.6 observe-after / `parent-after.json` |
| 15:16:16–15:16:25 | `parent-compare` equal |
| 15:16:57 | close check passes (`close-check.txt`) |
| 15:17:17 | caffeinate stopped; gate reopened |

## What remains by design

- **Kept in the anchors.** Every other archived file stays, root `0700`:
  - the CP's public certificates and configuration;
  - the unit files and the enablement link;
  - the binaries, the services release and the install tool;
  - the install journal, the forward home and the server CA's public files;
  - the anchors' `owner.json`.

  There is no kept guest data: nothing was archived from the lab image.
- **The teardown state.** It is kept as evidence, including the dropped
  database's **`database.dump`** (`ba92ed3c…`). The purge only hashed it.
- **The lost lab image.** On r4's accept-loss route,
  `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` was removed
  unattached (the user's decision `689a63cc…`). The node identity, the
  workspace and the journals in it were never archived, so no name reaches
  them. Its blocks are free space on lab02's data XFS. This purge did not
  touch them.
- **The other recovery anchors.** These were not opened: d03d,
  `m3-20261118`, `m3-20261119`, and the purged M-A `m5-20261120` and M-B
  `m5-20261122` anchors. They were verified unchanged, stat-only.
- **Media-level limits.** Unlink removes the names; the bytes stay in free
  space on lab02's ext4 root (qcow2 on the parent). The threat model is the
  runbook's
  ([What the tool verifies, and how it removes](../runbooks/m5-lab02-installed-transition.md#what-the-tool-verifies-and-how-it-removes)).
  The control is still that nothing authorizes:
  - the CP, its units, the database and its role are gone;
  - the forwarding account is removed;
  - the CA, node issuer and execution key are trusted only by the archived
    configuration, whose keys are now unlinked.
- **The Mac copies.** They are untouched. The W2″ install's `$P`
  (`m5-lab02-install-20261127/private`) was not read or listed. It waits for
  part M (REV_S4 step 8b), after W2‴ has fresh secrets and M5-H9(c).
- **The staged tool.** It stays on lab02, root `0500`, in
  `/opt/agents-cloud-lab/m5-purge-m5-20261127/`, with the plan, journal and
  receipt in `state/`.

## Deviations and notes

- **L.2 ran inside the closed window, before L.1**, as in M-A (built during
  its drain wait, after its gate closed). M-B's build ran just before its
  gate closed. It was a Mac-only build on Colima, under the window's own
  gate line. The window-hygiene rule lists "an r4 or tool build the step
  needs" among the window's own short containers, but its next bullet says
  "builds a window needs are done before the window", so this is a
  deviation, as it was in M-A. The lab02 sends ran in the runbook's order
  (L.1, L.3, L.4, L.5, L.6).
- **L.2 built from `bf29e5dc`, not `17779338`.** The brief and the pin
  record ("built twice from `git archive bf29e5dc`") name `bf29e5dc`. L.2's
  text names "this tool's pins merge". The two commits differ in no Go file
  (see L.2), and the hash equals `PURGE_SHA`.
- **Lid closed, `AppleClamshellCausesSleep = Yes`.** This is the user's D6
  deviation (`SleepDisabled 1`), as in MC-R r4. The window-hygiene text
  says "The lid stays open on AC for every window". No Sleep/DarkWake/Wake
  line occurred during the window.
- **M5-H9(b) was asked after the plan, not given in advance.** The answer
  names `plan_sha256` and is quoted verbatim above.
- **The L.1 review script's first run printed one `FAIL`.** It came from the
  script's own check, not from lab02. A "no `lab-fs` text anywhere" check
  matched the teardown-state record name `steps/09a-lab-fs-archive.done.json`.
  The check was narrowed to anchor paths, as the runbook's "no `lab-fs/`
  line" means, and the rerun printed `ALL_OK`. The observation was not
  resent.
- **`K`'s pins tests wrote `__pycache__`.** It was removed before the build.
  `git status --porcelain --ignored` was then empty.
- **Part M is not run**, by instruction.
