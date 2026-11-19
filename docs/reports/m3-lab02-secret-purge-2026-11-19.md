# Lab02 archived-secret purge (H3′) of the 19 November installation, 2026-11-19

**Result: pass. Part L applied on lab02, and part M applied on the Mac after
the coordinator accepted one difference.**

On 2026-11-19, from 18:33 to 18:39 UTC, part L of
[Purge archived secrets (H3′)](../runbooks/m3-lab02-fresh-cycle.md#purge-archived-secrets-h3-the-19-november-installation)
ran once on lab02, as written, with its
[Conventions](../runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
and pre-checks.

- **Build.** Both builds of `0b1efdbf` were byte-identical and equal to the pin
  `d92b38ad…`.
- **Plan.** The review passed every checklist item.
- **Apply.** One send removed exactly the nine required secret files. The
  receipt reports `retained_anchors_unchanged: true` and
  `teardown_state_unchanged: true`.
- **Observation.** The independent observation shows `secret_matches=0`. The
  four 18 November anchors and the teardown state are byte-equal to before,
  and the parent comparison is equal.
- **Boot.** lab02 stayed on boot `d7a1d856…`.

**One unlisted difference.** Step 6's diff rule allows only `when=`, the date,
the removed lines and the per-anchor counts to differ. One more line differed:
the XFS directory `service-agent` (the parent of the removed `identity.json`)
changed size from `4096` to `183`. Its inode, owner, mode and link count did
not change. The new size is exactly XFS's short-form size for its eight
remaining entries ([below](#the-unlisted-difference)), so this is the
directory being stored inside its inode after the unlink.

The runbook did not list this as an allowed difference, so the operator
stopped before part M and reported. The coordinator then decided that part L
**passed** and accepted the difference for this run. The coordinator also had
the runbook's step 6 extended: "size of a directory that directly contained a
removed file may change; inode/owner/mode/nlink must not". That change is
part of this PR.

Part M then ran as written (18:42:22–18:42:52 UTC):

- **M.0** moved the 14 files from `$I1/private` into the `-retired/`
  directory (`mv -n`, no `refused:`).
- **M.1** showed `i1_private_matches=0` and 15 `class=` lines.
- **M.2** planned exactly those 15 removals: plan
  `cdee3f5e4c93c12c3a4743ede71ed15f99ceab32f24b9ff6d3c8d1d291756b89`.
- **M.3** removed them: receipt
  `9eabc21d731408dc259d59b295df8e46e6ebce213dc6382b45dbaf83624e1f59`.
- **M.4** shows `secret_matches=0` and `i1_private_matches=0`.

On the Mac there are no APFS local snapshots and no Time Machine destination,
and FileVault is on.

The runbook names this report `m3-lab02-archived-secret-purge-<DAY>.md`. The
task brief named this file, so this is the report that section asks for.

## Human inputs (verbatim from the task brief, 2026-11-19)

| ID | Answer as given | Effect here |
| --- | --- | --- |
| H3′ | "H3′ = purge" | Part L purged the nine archived secrets on lab02 |
| H8 | "H8 = lab02 purge window APPROVED now" | Window 18:33–18:39 UTC. The tool PR (#481) and its pins PR (#486) were already merged |
| H10 | "H10 = archive then purge (move the 14 Mac secret files — 6 \*.password, bootstrap.token, node.ticket, 6 state-\*/session.json — from `$I1/private` into `~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired/` with the runbook's `mv -n` same-volume rename step, then purge all 15 including the task key)" | M.0 moved the 14 files, then M.2–M.3 purged all 15 |
| H9 | "H9 = Mac purge go-ahead YES (given via H10's \"archive then purge\")" | Applied to the reviewed Mac plan `cdee3f5e…` |
| Coordinator (after part L) | "Part L PASSED. The only extra difference — the `service-agent` directory's size 4096 → 183 with inode/owner/mode/link count unchanged — is the expected XFS short-form directory conversion after unlinking `identity.json` from the directory that held removed secrets; it is a size-only change on a directory that contained a planned removal. Accept it for this run, record the reasoning in the report, and add to the runbook's allowed-differences list: \"size of a directory that directly contained a removed file may change; inode/owner/mode/nlink must not\". Then proceed with Part M exactly as written" | Part L recorded as passed. The runbook's step 6 now allows that difference. Part M ran |

## Inputs

- **Checkout `K`.** A clean worktree at `origin/codex/network-retention-integration`
  `02f0efd91ff6dda782a6c18add8966586cf9ee92` (the merge of PR #486, the tip at
  the start). `git status --porcelain --ignored` was empty, and `0b1efdbf` is
  an ancestor.
- **Pins.** Every file matched its pin before first use:

  | File | SHA-256 | Pin |
  | --- | --- | --- |
  | `qga.py` | `47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e` | = `47478b0b…` |
  | `upload.py` | `e0832e63c26548ba5157e21bcd2aab0e3a57819dd1ba6796ea3f0ade92119e44` | = `e0832e63…` |
  | `parent-observe.py` | `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` | = `9c2fc155…` |
  | `purge-stage.sh` | `58a8ee923faabf0bb9bde0f4d7f238ab7724aa62b264d57b116672558716a538` | = |
  | `purge-run.sh` | `8578949e07f2a4d79e7e9f7947e6d45097a0c21cf8c309809282ec7135d6cbe2` | = |
  | `purge-observe.sh` | `6e5c80ad450d9ccbe02832c5a01d5aff7a267210640dc170a41f5f052988bc56` | = |
  | `mac-secret-purge.py` | `472300c239d07e1f8210abe690be4b6f1a52e0464e48a253046c5ced8d69917d` | = (checked again before part M) |
  | `test_m3_lab02_fresh.py` | `260fdbce462512f5c32aea9aa9e0180fe4f8769ebf897850289f9f465a2dc719` | = |

  Both `purge-stage.sh` and `purge-run.sh` carry
  `PURGE_SHA='d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245'`.
- **Lab gate.** At the start it read `open: fresh-cycle 2 teardown finished …`.
  It was then set to
  `closed: H3′ archived-secret purge in progress (2026-11-19T18:33:06Z)`. The
  operator's own Docker runs (the two builds and the parent comparison) ran
  under that hold, as A.3 allows. At the end it was set to
  `open: H3′ purge part L finished — lab02 9 archived secrets unlinked (plan 9e3229d7, receipt 1357283d), secret_matches=0, 18 Nov anchors and teardown state unchanged, parent equal; part M NOT run (stopped for review: XFS dir-size line in observe diff) (2026-11-19T18:39:05Z)`.
  Part M is Mac-only and uses no Docker, so it ran after that line without
  closing the gate again.
- **Evidence.** `~/.local/share/agents-cloud-tools/m3-lab02-secret-purge-20261119/`
  (`0700`, new). It holds:
  - each composed payload;
  - each QGA output directory, with `payload.sh` byte-equal to the composed
    file and `stderr.txt` empty for all six sends;
  - the binary;
  - both parent observations and `parent-compare.txt`;
  - `plan-review.txt` (the scripted checklist);
  - for part M: `mac-m0-before.txt`, `mac-m0-after.txt`, `mac-i1-private.txt`
    (all `ls -la`, names and modes only), `mac-observe-before.txt`,
    `mac-plan.txt`, `mac-apply.txt`, `mac-observe-after.txt`,
    `mac-local-snapshots.txt`, `mac-tm-destinations.txt` and
    `mac-filevault.txt`.
- **Shell.** The pre-checks, the step-1 observation, the builds and the stage
  sends ran in zsh, not `/bin/bash`. From the plan on, everything ran in
  `/bin/bash`. Those early commands use no flag arrays and no `$X:` forms. Each
  composed hash and each `payload.sh` byte comparison shows that the bytes
  sent were the pinned payloads with only the documented prepends.

## Part L

### Step 1: pre-checks and baseline (18:33 UTC)

| Check | Result |
| --- | --- |
| A.1 power | `Now drawing from 'AC Power'`. `AppleClamshellState = Yes` and `AppleClamshellCausesSleep = No` (external display). `CPU Graphics Audio Network`. The newest Sleep/DarkWake line is 2026-11-19 02:34:06 +0200 (00:34 UTC, 18 h earlier). The 08:43:56 line is a FullWake. **pass** |
| caffeinate | `caffeinate -dims -t 7200` (`WINDOW_S=7200`), PID 47631, started 18:33:06Z. It was killed at 18:39Z, after which no assertion of PID 47631 remained. The other caffeinate assertion belongs to another process (`-w 8103`) |
| A.2 port 18443 | not run: part L opens no tunnel, and the runbook's part L lists only A.1 and A.3 |
| A.3 Docker | Colima, Docker 29.2.1, 4 GiB VM. `golang:1.27.3` is `e519d3b0…`. Each container was capped at `--memory 2600m` |
| Lab gate | began with `open`. **pass** |
| parent before | `parent-before.json` sha256 `9149c95676e56d7e1d5c031e433510e5cca714ab684bbdbec777fef3df4359d3` (observed 18:33:12Z) |

**`purge-observe.sh WHEN=before`** (composed `cdd32a35879a4a3a7e0773b4a27292e675c5c50584c43dda220b2d3e1a4a0a1a`):
`qga_exit=0`, output `68c2c06a…`, boot `d7a1d856-0f6c-4926-9782-064907e41b68`.

| Runbook expectation | Observed | |
| --- | --- | --- |
| four anchors on `ext2/ext3` or `xfs` | `/etc`, `/opt` and `/var/lib` anchors: `ext2/ext3`. `/var/lib/agents-cloud/.recovery-m3-20261119`: `xfs` | = |
| counts: `control-plane-configuration` 13 including its root, `server-ca` 6, `service-agent` 41, the two configuration trees 10 each, `install-tool` 3 | 13, 6, 41, 10 (`input-configuration`), 10 (`services-configuration`), 3. Anchor totals: 41, 15, 18, 172 | = |
| `class=` tags on the nine required files, plus any optional ones | nine tags, all required; no optional class matched (no `publication-credentials.json`, no `.identity-*`, no `certificate-recovery*`) | = |
| teardown state: `manifest.json` `0950696e…`, `database.dump` `9dcd9629…` | `0950696edfb0…` (0600, 82,555 B), `9dcd9629a959…` (0400, 539,463 B). Also `complete.json` `8ddf94ab…`, `03-forwarding-rollback` `95ee9198…`, `06-paths-settled` `acf9dfcd…`. `teardown_steps=70` | = |
| four `retained=` lines | see the table below | recorded |
| `absent plan.json` | `absent plan.json`, `absent receipt.json`, `purge_steps=0` | = |

**`secret_matches=9`.** Every recorded file in the four anchors is
single-link. There is one symlink, the archived enablement link
`agents-cloud-control-plane.service.enable-link`, and no `other` kind.

The nine tagged files (identity and hash only; the two ticket hashes are withheld):

| Class | Path in anchor | Owner | Mode | Size | Inode | sha256 |
| --- | --- | --- | --- | --- | --- | --- |
| `bootstrap-token` | `/etc/…/control-plane-configuration/private/bootstrap.token` | 987:987 | 0600 | 44 | 525522 | `af42c23a…` |
| `database-url` | `/etc/…/control-plane-configuration/private/database-url` | 987:987 | 0600 | 124 | 524874 | `9670d14e…` |
| `execution-signing-key` | `/etc/…/control-plane-configuration/private/execution.key` | 987:987 | 0600 | 119 | 524888 | `1c72b9b6…` |
| `node-issuer-key` | `/etc/…/control-plane-configuration/private/node-ca/ca-key.pem` | 987:987 | 0600 | 119 | 524887 | `2665e00f…` |
| `server-tls-key` | `/etc/…/control-plane-configuration/private/server-key.pem` | 987:987 | 0600 | 241 | 524883 | `999562f3…` |
| `enrollment-ticket` | `/etc/…/input-configuration/ticket` | 0:0 | 0600 | 44 | 525534 | withheld |
| `enrollment-ticket` | `/etc/…/services-configuration/ticket` | 0:0 | 0600 | 44 | 525554 | withheld |
| `server-ca-key` | `/var/lib/…/server-ca/ca-key.pem` | 0:0 | 0600 | 241 | 524876 | `6f892ae8…` |
| `node-identity` | `/var/lib/agents-cloud/…/service-agent/identity.json` | 61002:61002 | 0600 | 5525 | 135746391 | `8303db17…` |

The 18 November anchors (H3 = retain):

| Anchor | Paths | `listing_sha256` |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-m3-20261118` | 41 | `ea5a6e0762358bf6d6ba3b5dc62ae67a3e3869367689078684a50191fb8c7298` |
| `/opt/.agents-cloud-recovery-m3-20261118` | 15 | `c3c884a7b187e9c5ba29fac2de051732e978a1d64afb735212373a1328f4b505` |
| `/var/lib/.agents-cloud-recovery-m3-20261118` | 18 | `5c78700908144ed9bd023334f77657b136729b6a07d02957ce8defd6d3a7824d` |
| `/var/lib/agents-cloud/.recovery-m3-20261118` | 1066 | `36eb0484c732c112e701fac5d085e63195df8b178426056dc553503a30c129c7` |

### Step 2: build (18:33:43–18:35:07Z)

This is the runbook command, run twice:
`git archive 0b1efdbf3de38ca213d0cce308820f9c10bd3198 | docker run -i --rm --memory 2600m golang:1.27.3 … go build -trimpath -buildvcs=false -o /tmp/lab-m3-purge ./cmd/lab-m3-purge`.

| Build | Exit | SHA-256 |
| --- | --- | --- |
| 1 | 0 | `d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245` |
| 2 | 0 | `d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245` |

`cmp` found the two builds identical. They equal the pin, and the binary is
8,982,218 bytes.

### Step 3: stage (18:35:11–18:35:2xZ)

| Send | Composed sha256 | Result |
| --- | --- | --- |
| `purge-stage.sh WHAT=dirs` | `8cf582a8328b54783ae4510b0240fa0294f754b9f641f0c36cd07a4c69ee42eb` | `root:root 700 /opt/agents-cloud-lab/m3-purge-20261119` and `…/purge-r1`; `purge_stage_dirs_done`; `qga_exit=0` |
| `upload.py` → `/opt/agents-cloud-lab/m3-purge-20261119/purge-r1/lab-m3-purge` (18:35:17–19Z) | — | `uploaded 8982218` |
| `purge-stage.sh WHAT=binary` | `4ccb7e7831187fd6c3a6b624aa517749f9b8d68e923ed075af65846cfc70f04f` | `…/purge-r1/lab-m3-purge: OK`, `root:root 500 1 8982218`; `purge_stage_binary_done`; exit code 0 |

### Step 4: plan and review (18:35:34Z)

- **Payload.** `purge-run.sh ACTION=plan MANIFEST_SHA=0950696e… ANCHORS=<the
  report's four anchors in its order>`, composed
  `b5c993b075b44c1ad2f707c2c0969b7ad26b11f73183a37fe16e505cc935d551`.
- **Result.** `qga_exit=0`, binary `OK`, boot `d7a1d856…`, empty stderr. The
  output is `52435463…`.
- **`plan_sha256`.**
  **`9e3229d75340098e628fa74ae430a2abc497913bcf569725be436f172eb48663`**.

The review was scripted against the step-1 output and the
[teardown report](m3-lab02-fresh-cycle2-teardown-2026-11-19.md#archived-secrets-for-the-purge-step).
All 57 checks passed (`plan-review.txt`).

| Checklist item (runbook step 4) | Plan output | |
| --- | --- | --- |
| `teardown.manifest_sha256` `0950696e…` | `0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c` | = |
| `install_journal_sha256` `d4f14879…` | `d4f1487915e5c0f474c02caf5d82f28830e015122821b478cbd940a14f6d4f1a` | = |
| `database_dump_sha256` `9dcd9629…`, `database: drop` | `9dcd9629a9598e89d00d31fae60225a9c985dbbfc9acc118e9f097b106b38caa`, `drop` | = |
| `control_plane_uid`/`gid` 987 | 987 / 987 | = |
| the four anchors | the report's four, in order | = |
| 21 `archived` rows; each prefix as in the report; each `paths` = step 1 | 21 rows (index 0–20), all `present: true`. All 21 `inventory_sha256` values start with the report's prefixes, and each `paths` equals the step-1 count of its target (for example `control-plane-configuration` `10347ae1` 13, `server-ca` `43630aee` 6, `service-agent` `b03a9376` 41, `services-configuration` `84af9a15` 10, `input-configuration` `3c0b04b4` 10, `install-tool` `e0a25488` 3, `m3-desktop-runtime` `cbf7eeb6` 120) | = |
| record `receipt_sha256` (the teardown's `complete.json`) | `8ddf94abda4beeb2c427cd156bc70a3125a3e6ad6f848098d43a4bd3c8e74a60`, equal to step 1's `complete.json`. `settled_step_sha256` `acf9dfcd…` and `forwarding_step_sha256` `95ee9198…` equal step 1 too | = |
| `removals` = the step-1 `class=` lines (path, owner, mode, links 1, size, inode, sha256; tickets `withheld`) | `removal_count: 9`. Each row equals its step-1 line in every field. The classes are exactly the nine required: five CP files, `ca-key.pem`, two `ticket`s and `identity.json`. All nine are under the `m3-20261119` anchors; none is under an `m3-20261118` anchor | = |
| `kept_secret_like_names` empty, or each reviewed | `[]` | = |
| `anchors`: 4 rows on `ext4`/`xfs`, counts = step 1 | ext4 41 (`98709663…`), ext4 15 (`480e559a…`), ext4 18 (`76ec1acf…`), xfs 172 (`ce744b8b…`) | = |
| `retained_anchors`: four rows `present: true`, counts = step 1 | 41, 15, 18 and 1066, all `present: true` | = |
| `teardown_state_paths` = root + lock + `manifest.json` + `steps/` + 70 step records + `database.dump` + `complete.json` | 76 = 6 + 70 | = |
| other | `applied: false`, `plan_boot_id` `d7a1d856…` | = |

**Checked against the anchor list.** No removal is outside the expected secret
classes. No `m3-20261118` anchor is touched: none is in the removal set, and
the plan lists all four as `never touched … verified unchanged`. The `/opt`
anchor (binaries and the install tool) has no removal.

Nothing else was sent to lab02 between the plan and the apply.

### Step 5: apply (18:36:11–18:36:15Z)

- **Payload.** `purge-run.sh ACTION=apply PLAN_SHA=9e3229d7…`, composed
  `a24a678a0bd2bd0c2c115d69453f1f7ae8a568d061d3968a05a2e25fad38531f`.
- **Result.** One send, `qga_exit=0` (exit code 0), binary `OK`, boot
  `d7a1d856…`. The tool started at 18:36:12Z and stderr was empty. The output
  is `f72f7c5f…`.

| Runbook expectation | Receipt | |
| --- | --- | --- |
| `removed` = the plan's removals, each `absent_at_resume: false` | `removed_count: 9`. Same nine rows (index, class, path, owner, mode, size, device, inode, sha256) as the plan. All `absent_at_resume: false` | = |
| in `directories`, each file in `before` and missing from `after` | six directories. `services-configuration` −`ticket`. `input-configuration` −`ticket`. `control-plane-configuration/private` −`bootstrap.token`, `database-url`, `execution.key`, `server-key.pem` (keeps `node-ca`, `server.pem`). `…/private/node-ca` −`ca-key.pem` (keeps `ca.pem`). `server-ca` −`ca-key.pem` (keeps `ca.pem`, `server.csr`, `server.ext`, `server.pem`). `service-agent` −`identity.json`. No other name changed | = |
| `retained_anchors_unchanged: true`, `teardown_state_unchanged: true` | both `true` | = |
| `overwrite` reads `none: …` | `none: unlink of the single name only; see the runbook's threat model` | = |
| other | `apply_boot_id` `d7a1d856…`. `filesystem_types`: ext4 ×3, xfs. `kept_paths: 237` (= 246 − 9). `independent_observation: required …` | — |
| anchor inventories before → after | `/etc` `98709663…` → `3e1f804d…`; `/opt` `480e559a…` → `480e559a…` (unchanged, no removal); `/var/lib` `76ec1acf…` → `5abe7439…`; `/var/lib/agents-cloud` `ce744b8b…` → `b6e6f02a…` | — |

**`receipt_sha256`:**
**`1357283de24dad8d87753d3f7792bbef6c3e592f4a3e1daddc0e7a459bcb9a71`**
(`/opt/agents-cloud-lab/m3-purge-20261119/state/receipt.json`). There was no
interruption, so there was no resend.

### Step 6: independent observation and parent comparison (18:36:25Z)

- **Payload.** `purge-observe.sh WHEN=after`, composed
  `71ecb8b40f57786dedc013968a89e8971b2f90d88be4fce61e059e338c04c5af`.
- **Result.** `qga_exit=0`, output `446396e4…`, boot `d7a1d856…`, empty stderr.

| Pass item | Observed | |
| --- | --- | --- |
| `secret_matches=0` | `secret_matches=0`. Every anchor shows `secret_matches=0`, with paths 34 (`/etc`, was 41), 15 (`/opt`), 17 (`/var/lib`, was 18) and 171 (`/var/lib/agents-cloud`, was 172) | = |
| each anchor's lines equal step 1's minus exactly the removed paths; only `when=`, the date, the removed lines and the per-anchor counts differ | the nine removed lines, the four `anchor=` count lines, `when=` and the date differ. **One more line differs**: `dir 61002:61002 700 8 4096 136552817 - service-agent` became `dir 61002:61002 700 8 183 136552817 - service-agent`. See [below](#the-unlisted-difference) | = (that line accepted by the coordinator; now allowed by the runbook) |
| the four `retained=` lines and the teardown state hashes byte-equal to step 1 | the four `retained=` lines, the five teardown-state hash lines and `teardown_steps=70` (10 lines) are byte-equal (`cmp`) | = |
| `plan.json` and `receipt.json` present; receipt sha256 = apply's | `plan.json` `9e3229d7…` (= `plan_sha256`, 372,492 B). `receipt.json` `1357283d…` (= apply's `receipt_sha256`, 77,911 B). Both root `0600`. `purge_steps=18` (an intent and a done record per file) | = |
| parent comparison equal | see below | = |

**Parent comparison.** `parent-observe.py` ran at 18:33:12Z (before) and
18:36:31Z (after). The comparison used `go run ./cmd/lab-m3-teardown
parent-compare` from `git archive b9cf99a7`, in `golang:1.27.3` with
`--memory 2600m`. Colima does not share `/private/tmp`, and the first attempt
with a bind mount found no files and compared nothing. So the two
observations were appended to the source tar and streamed in.

```json
{"before_sha256":"9149c95676e56d7e1d5c031e433510e5cca714ab684bbdbec777fef3df4359d3","after_sha256":"4737c90fb9a74f42e411f0544138a8b432a226c38ecea099955d4c1e2491baec","before_observed_at":"2026-11-19T18:33:12.292596+00:00","after_observed_at":"2026-11-19T18:36:31.763099+00:00","equal_except_observed_at":true}
```

**Equal.** This window sent the parent nothing but the read-only collector and
the QGA SSH jumps.

### The unlisted difference

| | Before | After |
| --- | --- | --- |
| `service-agent` (XFS) kind, owner, mode | `dir 61002:61002 700` | same |
| links | 8 | 8 |
| inode | 136552817 | 136552817 |
| size | **4096** | **183** |

`service-agent` is the parent directory of the removed `identity.json`, on
the XFS anchor `/var/lib/agents-cloud/.recovery-m3-20261119`. After the
unlink it has eight entries: `command-inbox`, `exec-retention.json`,
`guest-execs`, `lock`, `qualification-history`, `runtime-deletions`,
`runtime-reports` and `runtime-stops`. Their names total 113 bytes.

An XFS v5 short-form directory with 4-byte inode numbers takes 6 bytes of
header plus, per entry, 1 byte of name length, 2 of offset, the name, 1 of
file type and 4 of inode. For these entries that is 6 + 8 × 8 + 113 = **183**:
the observed size exactly. Its sibling directories in the same tree were
already short-form before the purge (`qualification-history` 186,
`runtime-reports` 141, `runtime-deletions` 96). So the unlink made the
directory small enough for XFS to move it from a 4096-byte block into the
inode.

Nothing else about the directory changed: its inode, owner, mode and links
are the same. The receipt's own `directories` listing shows only
`identity.json` gone from it. The tool's inventory comparison, which apply
requires to equal the plan minus the removed paths, passed.

The ext4 anchors do not shrink directories on unlink, so their parent
directories kept size 4096.

**The stop, and the decision.** Step 6's rule named exactly which lines may
differ, and a parent directory's size was not among them. The brief said that
any unexpected state stops the run, and that part M runs only if part L
passed. So the operator stopped before part M and reported (the first version
of this PR). The coordinator decided that part L passed, for the reasoning
above: the change is size-only, on a directory that directly held a planned
removal, and its inode, owner, mode and nlink are unchanged.

This PR adds that allowance to the runbook's step 6. The size of a directory
that directly contained a removed file may change; its inode, owner, mode and
nlink must not. The runbook's tests (`scripts/lab/test_m3_lab02_fresh.py`,
77 tests) pass with the change.

## Part M: Mac (18:42:22–18:42:52 UTC)

Part M ran after the coordinator's decision, as written, in `/bin/bash`.

- **Helper:** `mac-secret-purge.py` `472300c2…`, which equals the pin, run
  with `/usr/bin/python3 -I`.
- **Retired directory:** `D` = `~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired`.
- **State:** `MS` = `~/.local/share/agents-cloud-tools/m3-lab02-mac-purge-20261119`.
  It was absent before; the helper created it `0700`.
- **No contents were printed.** Evidence holds names, modes, sizes, inodes and
  sha256 values only, and the ticket hash is withheld.

### M.0: move (H10 = archive)

The runbook's loop ran once. It printed no `refused:` line and every `mv -n`
succeeded. `mac-m0-before.txt` and `mac-m0-after.txt` hold the `ls -la`
listings, which show names and modes only.

| | Before | After |
| --- | --- | --- |
| `D` | `m3-forward-key`, `m3-forward-key.pub`, `m3-guest-known-hosts`, `task-guest-ssh.conf` (all `-rw-------`) | those four, plus `admin.password`, `operator.password`, `owner.password`, `viewer.password`, `foreign.password`, `foreign-owner.password`, `bootstrap.token`, `node.ticket` (all `-rw-------`) and `state-admin`, `state-operator`, `state-owner`, `state-viewer`, `state-foreign`, `state-foreign-owner` (all `drwx------`) |
| `$I1/private` | the 14 names above, plus `.lock`, `artifact-policy.json`, `desktop-template.json`, `fetch-token.sh`, `node-capacity.json`, `project-foreign.json`, `project-quota.json`, `role-operator.json`, `role-owner.json`, `role-viewer.json`, `server-ca.pem` | only `.lock`, `artifact-policy.json`, `desktop-template.json`, `fetch-token.sh`, `node-capacity.json`, `project-foreign.json`, `project-quota.json`, `role-operator.json`, `role-owner.json`, `role-viewer.json`, `server-ca.pem` (all `-rw-------`) |

Each moved file kept its mode (`0600`) and its modification time. The
`state-*` directories moved whole, with their `.lock` and `request-*.json`
records. `D` and `$I1/private` are on the same APFS volume, so each `mv` was a
rename.

### M.1: observe (`mac-observe-before.txt`)

The helper exited 0 and printed 70 lines. **`i1_private_matches=0`,
`secret_matches=15`.**

The 15 `class=` lines are:

- six `account-password` (`admin`, `operator`, `owner`, `viewer`,
  `foreign`, `foreign-owner`; 33 bytes each);
- `bootstrap-token` (43 bytes);
- `enrollment-ticket` `node.ticket` (44 bytes, hash withheld);
- `task-ssh-private-key` `m3-forward-key` (399 bytes, `1e1153ae…`);
- six `cli-session` `state-*/session.json` (244 bytes each).

All of them are owner 501, `0600`.

`m3-forward-key.pub` is `b3695e28…`, equal to the teardown report's value.
`m3-guest-known-hosts` is `5c0fae64…` and `task-guest-ssh.conf` is
`6eed40cb…`; both are equal too.

`mac-i1-private.txt` holds the M.1 `ls -la` of `$I1/private`: the 11 kept
names above.

### M.2: plan and review (`mac-plan.txt`)

The helper exited 0. The plan's sha256 is
**`cdee3f5e4c93c12c3a4743ede71ed15f99ceab32f24b9ff6d3c8d1d291756b89`**, which
equals the sha256 of `MS/plan.json` (`0600`).

| Review item (runbook) | Plan | |
| --- | --- | --- |
| M.1 `i1_private_matches=0` | `0` | = |
| `remove` lines are exactly the 15 files: six passwords, `bootstrap.token`, `node.ticket`, `m3-forward-key`, six `state-*/session.json`; no ticket hash | 15 `remove` lines: 6 `account-password`, `bootstrap-token`, `enrollment-ticket` (`sha256=withheld`), `task-ssh-private-key`, 6 `cli-session`. A script compared each line's class, path, mode, size and sha256 with its M.1 `class=` line: equal | = |
| every other path is a `keep` line, including each `request-*.json` and `.lock` | 52 `keep` lines. A script found that they equal every M.1 path without `class=` (apart from `.`): `m3-forward-key.pub`, `m3-guest-known-hosts`, `task-guest-ssh.conf`, the 6 `state-*` directories, 6 `.lock`, 15 `state-admin/request-*.json` and 21 `state-operator/request-*.json` | = |
| `kept_secret_like` empty, or each entry reviewed | none printed. `m3-forward-key.pub` matches the secret-like pattern but is excluded by design: public keys (`.pub`) are skipped at `mac-secret-purge.py:260` | = |

### M.3: apply (`mac-apply.txt`)

- **Command:** `apply --plan-sha256 cdee3f5e…`, run once at 18:42:51Z. It
  exited 0.
- **Output:** 15 `removed` lines, the same 15 classes and paths as the plan,
  each with `absent_at_resume=false`.
- **Result:** `kept=52`,
  **`receipt_sha256=9eabc21d731408dc259d59b295df8e46e6ebce213dc6382b45dbaf83624e1f59`**.
  This equals the sha256 of `MS/receipt.json` (`0600`).
- **Journal:** `MS/steps` holds 30 records, an intent and a done record for
  each of the 15 files (`000`–`014`).

### M.4: observe after (`mac-observe-after.txt`)

The helper exited 0. **`i1_private_matches=0`, `secret_matches=0`.**

The `diff` of M.1 and M.4 shows exactly the 15 removed lines and the
`secret_matches` count. No other line differs.

`D` now holds only `m3-forward-key.pub`, `m3-guest-known-hosts`,
`task-guest-ssh.conf` and the six `state-*` directories, each with its
`.lock` and, for `admin` and `operator`, its request records.

### Snapshots, backups and FileVault (18:42:52Z)

| Observation | Command | Result |
| --- | --- | --- |
| APFS local snapshots | `tmutil listlocalsnapshots /` (exit 0) | `Snapshots for disk /:` with no entry: **no local snapshot** |
| Time Machine | `tmutil destinationinfo` (exit 0) | `tmutil: No destinations configured.` **No backup destination** |
| FileVault | `fdesetup status` (exit 0) | `FileVault is On.` |

What unlink leaves on the Mac:

- On APFS, unlink removes the name. The freed blocks stay in the volume's
  free space until reused, encrypted at rest by FileVault.
- At the time of observation, no local snapshot and no Time Machine
  destination held a copy.
- This observation does not cover backups made outside Time Machine, or
  snapshots created and deleted before 18:42Z.

## State left

- **lab02** stayed on boot `d7a1d856…`. There was no reboot.
  - The nine archived secret files are unlinked.
  - Every other path in the four `m3-20261119` anchors is unchanged (237
    kept), apart from the `service-agent` directory size above.
  - The `m3-20261118` anchors, the d03d anchors and the teardown state are
    unchanged. The teardown state is `manifest.json`, `steps/`,
    `database.dump` `9dcd9629…` and `complete.json`.
  - `/opt/agents-cloud-lab/m3-purge-20261119/` holds `purge-r1/lab-m3-purge`
    (`d92b38ad…`, root `0500`) and `state/`, with `plan.json`, `receipt.json`
    and 18 step records.
- **Mac:**
  - The 15 secret files are unlinked.
  - `$I1/private` holds no allowlisted name. Its 11 kept files are listed in
    [M.0](#m0-move-h10--archive).
  - The `-retired/` directory holds the public key, `m3-guest-known-hosts`,
    `task-guest-ssh.conf` and the six `state-*` directories, with their locks
    and request records.
  - `~/.local/share/agents-cloud-tools/m3-lab02-mac-purge-20261119/` holds
    the plan, the receipt and 30 step records.
  - The caffeinate assertion has ended, and the lab gate reads `open`.

## What remains, by design

- **The teardown's `database.dump`** (`9dcd9629…`, root `0400`) is kept as
  evidence. Only its hash was read.
- **The Mac QGA evidence directories** hold no secret contents. The
  observations, plans and receipts on both sides hold sha256 values of the
  removed files, not their bytes, and every ticket hash is withheld.
- **On the Mac,** the `fetch-token.sh` composed payload and the
  installation's JSON inputs stay in `$I1/private`. So do the `state-*`
  request records and locks in the `-retired/` directory. They are not
  credentials, as the runbook's part M says.
- **Mac media.** Unlinked APFS blocks remain until reused, under FileVault.
  No local snapshot or Time Machine destination existed at 18:42:52Z.
- **Media-level limits** ([What unlink does](../runbooks/m3-lab02-fresh-cycle.md#what-unlink-does-on-lab02-and-why-there-is-no-overwrite)):
  - The purge removed names, not bytes. Nothing was overwritten.
  - The freed blocks stay in the guest's ext4 and XFS free space, in the
    parent's qcow2 and raw images, and in any copy or backup of them, until
    they are reused.
  - The control is that these credentials no longer authorize anything:
    node `fb235e48…` is revoked, the control plane is gone, and the database
    and its role are dropped.

## What this does not establish

- The receipt is the tool's own record. The step-6 observation and the parent
  comparison are the independent evidence.
- The `inline_data` feature of lab02's root ext4 was not observed (as the
  runbook notes).
- The Mac helper's receipt is its own record. The M.4 observation is the
  same helper's read-only mode, not an independent tool. The `ls -la`
  listings and the M.1/M.4 diff are the cross-check.
- The Mac observations do not cover backups made outside Time Machine, or
  snapshots that existed between the files' creation and 18:42Z.
- Nothing in `docs/implementation-tracker.md` was updated. The runbook's status
  line ("reviewed source only; not run") is left for a follow-up docs change.
