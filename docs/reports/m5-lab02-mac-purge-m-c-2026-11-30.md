# M5-H9 purge, part M (Mac), for the M-C teardown (W2″ install), 30 November

**Result: part M passed.** `mac-secret-purge.py` removed the seven operator
secret files of the W2″ install from
`~/.local/share/agents-cloud-tools/m5-lab02-install-20261127/private` in one
apply:
- plan `9633f5b8db660bc5187010b6a5b7a36e232913162fcc682ea844af43be8e4dda`;
- receipt `c407f434359490494f6b269b9fab5f0cf72ed4ede0094e110cfa6f42957c5b3a`;
- 7 files removed, each with `absent_at_resume=false`, and 29 paths kept;
- M.4: `secret_matches=0`. The M.1/M.4 diff contains exactly the seven
  removed lines and the count;
- no APFS local snapshot, no Time Machine destination, FileVault on.

The plan review held item by item. The coordinator gave M5-H9(c) naming the
reviewed `plan_sha256` (quoted below) before the apply ran.

This is REV_S4 step 8b, the Mac half of the m-c purge. Part L (lab02) passed
earlier on 30 November ([part L report](m5-lab02-purge-l-mc-2026-11-30.md),
#826, receipt `c773b181…`, `secret_matches=0`).
- **Mac only.** Part M did not use lab02, the lab host, the parent, Colima,
  any VM or the gate. No SSH, QGA, Docker or gate write was made, and the
  lab gate file was not read or changed.
- **The live install was not modified.** `m5-lab02-install-20261130`, the
  W2‴ install that W3‴ uses, got read-only access only, all of it outside its
  `private/`:
  - the evidence manifest (`shasum -c` of its 237 rows, none under
    `private/`), `uploads.log` and the two login-output files;
  - one `grep` for `install-20261127`, with `private/` excluded.

  Its `private/` was not opened, listed or hashed.
- **The private-folder rule.** The operator opened, read, listed or hashed
  nothing under any `private/`. The pinned helper's own
  `observe`/`plan`/`apply`/`observe` were the only access, plus `stat`s of
  the `private/` directories themselves (mode and owner). No copy scan was run
  (see Deviations).

The purge ran from 15:49:34Z (M.1) to 15:51:25Z (last observation). The
read-only precondition checks ran before 15:49:34Z.

## Decisions (verbatim)

From the runbook's [Human inputs](../runbooks/m5-lab02-installed-transition.md#human-inputs-1)
table (at `58c56a62`), verbatim:

> | **M5-H9** | archive, then purge | given (22 November); quote it |
> | **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
> | **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
> | **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a) and M5-H9(b):** given for m-c part L and used there; see the
  [part L report](m5-lab02-purge-l-mc-2026-11-30.md#decisions-verbatim).
  Part M uses neither.
- **M5-H9(c) (coordinator, 2026-11-30, under the user's delegation),
  given after the M.2 review, verbatim:**

  > M5-H9(c), coordinator, 2026-11-30, under the user's delegation: "purge
  > the Mac plan 9633f5b8db660bc5187010b6a5b7a36e232913162fcc682ea844af43be8e4dda".
  > Basis for the approval: the remove lines are exactly M-B's seven kinds,
  > and every other path is a keep line. kept_secret_like is fetch-token.sh
  > only. The remaining differences from M-B are fewer non-secret keep lines,
  > and evidence names outside private/ that are listed by name only; neither
  > changes what is removed. All three preconditions hold. Run M.3 apply with
  > exactly this plan_sha256, then M.4 (secret_matches must be 0), then the
  > three Mac observations. Record this approval verbatim in the report.

  - This is the runbook's own form for (c): it names the reviewed
    `plan_sha256`.
  - The M.2 review held item by item (below) before the question was asked.
  - The pre-apply re-check ran at **15:51:23Z**.
  - The apply named
    **`--plan-sha256 9633f5b8db660bc5187010b6a5b7a36e232913162fcc682ea844af43be8e4dda`**.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at `58c56a6251cd837d07f9d77af273891a35942086` (the integration tip, #826's merge), section [Part M: Mac](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed) ("For M-C" and the M-C precondition) and the REV_S4 step table row 8b ("**m-c part M** on the Mac, after W2‴'s D.8 (the M5-H9(c) precondition)") |
| `K` | `~/.local/share/agents-cloud-tools/k-m5-mc-partm-58c56a62`: a new detached worktree of `58c56a62`. That commit has the m-c binding merge `bf29e5dc` (#823) and its pins as ancestors. `git status --porcelain --ignored` was empty at the start and again at the 15:51:23Z re-check |
| Helper | `$X9/mac-secret-purge.py` `95ed3d546d4250b65ce335ee1c5e47120081b45706b24d6eb58feb9886bb1903`. It equals the pin row (`scripts/lab/m5_lab02_purge/mac-secret-purge.py` (M5-H9, Mac)) at `58c56a62`. It is unchanged since M-A and M-B: no commit after `3408a7d8` touches it. `test_m5_purge_pins.py`: 3 tests `OK` under `/usr/bin/python3 -I -B`. The helper ran as `/usr/bin/python3 -I` (Python 3.9.6) under `/bin/bash` |
| `$P` (`--dir`) | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261127/private` (W2″'s `$I`, read by W2″ through W3″ and M-C). The directory and its parent are both `drwx------`, owned by uid 501, with no symlink on the path (the helper's `bound_dir` check) |
| `MS` (`--state`) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-m-c-20261130` (the runbook's `$TOOLS/m5-lab02-mac-purge-$T9-$DAY`, `T9=m-c`, `DAY=20261130`). It was absent before the run; plan created it `0700` |
| `E` (outputs) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-mc-20261130/`: new, `0700`, named by the coordinator (see Deviations) |

Evidence files in `E`. They hold names, modes, sizes, inodes and sha256 values
only, never contents; the ticket hash is withheld. `evidence-sha256.txt`
(7 rows, `0600`, `545d489b692559c0a925403aebe052e897c5fc327d83d46d44c6fec22dabf0df`)
binds them:

| File | SHA-256 | Lines |
| --- | --- | --- |
| `mac-observe-before.txt` (M.1) | `314ac5e54d639c3113d4c4f357af8815bb055a162699c118ebc1d689ee5eb191` | 48 |
| `mac-plan.txt` (M.2) | `ad5181d604d78383f93c6608c6cc7cb0d9d05cb3508778f591a2e75f5cf49a3f` | 38 |
| `mac-apply.txt` (M.3) | `8cd0634468989060c1bdb0198ad022450cbb14312e82bbcc3743236512f125dc` | 8 |
| `mac-observe-after.txt` (M.4) | `76d22902acc54915211436598d0a7fffa8f14284f7ae984510e695f6defba504` | 41 |
| `mac-local-snapshots.txt` | `fa91885a018b8fce59510fca6a5f399acbcc02f38a9fd31f838b93eb0c45767b` | 1 |
| `mac-tm-destinations.txt` | `570e6068ef3b4e8712cc4a5eaaa9f4d026f471d55645af28ca3c648995523d6c` | 1 |
| `mac-filevault.txt` | `1e2f018956f2bdcb73fa4c14f05025d38203a83c1f61e7a388c867c4a367023b` | 1 |

The last three equal M-A's and M-B's byte for byte (same one-line outputs;
`cmp` against M-B's files).

## Preconditions (M5-H9(c) for M-C), checked before 15:49:34Z, re-checked 15:51:23Z

The runbook's rule ("For M-C (the same rule; REV_S4 step 8b)") has three
items. The coordinator confirmed all three in the M5-H9(c) answer. The
operator's evidence for each follows. None of it opened, listed or hashed
anything under a `private/`.

### 1. W2‴'s `$I` is new, and nothing W2‴-or-later reads `install-20261127`

| Check | Observed | |
| --- | --- | --- |
| W2‴'s `$I` | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261130` (`drwx------`, uid 501), per the W2‴ report ([PR #827](https://github.com/ccycv/agents-cloud/pull/827), draft, branch `codex/m5-w2ppp-report`, read at head `38701b25`; Inputs: "`I = E = ~/.local/share/agents-cloud-tools/m5-lab02-install-20261130/`, secrets under `$I/private` (new, empty at creation)"; `DAY2‴` `20261130` "≠ `20261120`, `20261122`, `20261127`"). It is not `install-20261121`, `install-20261122` or `install-20261127` | = |
| The W2‴ report | no occurrence of `install-20261121`, `install-20261122` or `install-20261127` (count 0) | = |
| The W3‴ brief (`…/scratchpad/briefs/w3ppp.txt`, `86ada0c3…`, 7,013 B) | `$I = ~/.local/share/agents-cloud-tools/m5-lab02-install-20261130 (DAY2‴ 20261130)`, a new evidence directory `m5-lab02-w3ppp-<DAY>`, and the rule never to open `private/`. Its only `20261127` is the release directory `m3-release-1931f0d5-20261127` (`RA`); it names no `install-20261127`, and no `20261121`/`20261122` | = |
| W3‴'s evidence directory | `m5-lab02-w3ppp-20261130` exists (`drwx------`, uid 501), new | = |
| Files that mention `install-20261127` | `grep -rl --exclude-dir=private install-20261127` over `m5-lab02-install-20261130` and `m5-lab02-w3ppp-20261130` exited 1 (none) | = |
| Running processes | no command line contains `install-20261127` (count 0, at both checks) | = |
| Open files | `lsof -Fn` over all processes: no open file path contains `m5-lab02-install-20261127` (count 0, at both checks). This is a system-wide filter, not `lsof +D`, so nothing under `$P` was walked | = |

### 2. W2‴'s D steps generated a fresh `m5-forward-key` and fresh `state-*/session.json`

From the W2‴ report's D-step evidence and its evidence manifest, without
opening `private/`:

| Check | Observed | |
| --- | --- | --- |
| Evidence manifest | `install-20261130/evidence-sha256.txt`: 237 rows, `daa43fd9403c0b742b33952e50cf8336f02ab222a3ea444b120420c4295b2bc6`, equal to the W2‴ report. It has 0 rows under `private/`; by design it lists every file outside `private/`. `shasum -c` passes on every row | = |
| Fresh files only | W2‴ report: "`private/` was never opened, listed or hashed. The operator created only the runbook's files there, after existence tests of their exact names", and `$I/private` was "new, empty at creation" | = |
| Key generation (D.2) | W2‴ report, D.2: uploaded `m5-forward.pub` `aa259aac0fb09ff68ce4e48bafdc961c881933fc2706c7cd40140e16654c4d8b`, "a **new** key generated in this window (15:36Z), `SHA256:6ipZTTo3…`… (W2″'s was `SHA256:8uN0ckfU…`)". `uploads.log` (in the manifest) line 4: `2026-11-30T15:36:08Z m5-forward-key.pub -> /opt/agents-cloud-lab/m5-install-784d3044-20261130/m5-forward.pub` | = |
| Not W2″'s key | W2″'s uploaded `.pub` was `631242036d62…` ([W2″ report](m5-lab02-w2pp-2026-11-27.md), D.2). M.1's own line for the old `$P/m5-forward-key.pub` (printed by the helper, below) is `631242036d62…`. So the old `$P` holds W2″'s key pair, and W2‴'s pair is a different one | = |
| Logins (D.4) | W2‴ report, D.4: admin login 15:38:27Z, operator 15:38:35Z, expiring `2026-12-01T03:38:27Z` and `…03:38:35Z`. The login outputs beside `private/`, `install-20261130/session-{admin,operator}.json` (in the manifest; keys `expires_at` and `user` only, no cookie or CSRF), read `2026-12-01T03:38:27.720809Z` and `…03:38:35.118437Z`. W2″'s, in `install-20261127`, read `2026-11-28T04:12:18.647926Z` and `…04:12:18.98246Z`. These are new sessions from new logins, not copies | = |
| Stated in the report | W2‴ report: "**Fresh secrets.** The forwarding key, passwords, CP sessions, bootstrap token and ticket were all generated in this window under `~/.local/share/agents-cloud-tools/m5-lab02-install-20261130/private`, which was never opened or listed. This is the M5-H9(c) precondition for m-c part M (step 8b)." | = |

### 3. m-c part L passed with `secret_matches=0`

[Part L report](m5-lab02-purge-l-mc-2026-11-30.md) (#826, merged
2026-11-30T15:24:54Z as `58c56a62`): "**Result: part L passed.**" The
independent observation after the apply reads `secret_matches=0`. The plan
was `e485c54e…` and the receipt `c773b181…`. **=**

## M.1 observe before (15:49:34Z; byte-equal re-run at 15:51:23Z)

Exit 0, 48 lines, **`secret_matches=7`**. The seven `class=` lines are
exactly the runbook's seven kinds, all `file 501 0600`:

| Class | Path | Size |
| --- | --- | --- |
| `account-password` | `admin.password` | 33 |
| `account-password` | `operator.password` | 33 |
| `bootstrap-token` | `bootstrap.token` | 43 |
| `enrollment-ticket` | `node.ticket` | 44 (hash `withheld`) |
| `forward-ssh-private-key` | `m5-forward-key` | 399 |
| `cli-session` | `state-admin/session.json` | 244 |
| `cli-session` | `state-operator/session.json` | 243 |

**Every other path is a plain file or directory.** All are `0600` files or
`0700` directories, uid 501. There is no symlink, special file or hardlink
(the helper refuses all three). W3″'s and M-C's sessions added no
`session.json` under `state-*` beyond the two above.

**Outside `private/`.** The helper prints names only for the rest of the
evidence directory: `outside_private_secret_like_count=9`. The nine names
are `a1-r3-2-before-ticket.txt`, `enrollment-ticket.json`,
`session-admin.json`, `session-operator.json`, `stage-ticket` (a directory),
`stage-ticket.returned`, `stage-ticket.send.txt`, `stage-ticket.sent` and
`stage-ticket.sh`. The runbook classes these as expected and kept: the CLI's
metadata, the login output (expiry and user only), the QGA staging send and
its records, and W2″'s A.1 observation taken right before D.5's ticket. M-B
had five; see the deviations under M.2.

## M.2 plan and review (15:49:34Z)

Exit 0. **`plan_sha256=9633f5b8db660bc5187010b6a5b7a36e232913162fcc682ea844af43be8e4dda`
`removals=7`**. This equals the sha256 of `MS/plan.json` (`0600`, 8,817 B).
`plan.json` records `dir` = `$P` and `version` 1, and its `before` holds 37
entries.

The `remove` lines (names; the helper prints each one's sha256, withheld for
the ticket):

```
remove account-password admin.password mode=0600 size=33 ino=565228215 sha256=…
remove bootstrap-token bootstrap.token mode=0600 size=43 ino=565228206 sha256=…
remove forward-ssh-private-key m5-forward-key mode=0600 size=399 ino=565202209 sha256=…
remove enrollment-ticket node.ticket mode=0600 size=44 ino=565232430 sha256=withheld
remove account-password operator.password mode=0600 size=33 ino=565228218 sha256=…
remove cli-session state-admin/session.json mode=0600 size=244 ino=572950072 sha256=…
remove cli-session state-operator/session.json mode=0600 size=243 ino=565229408 sha256=…
```

| Review item (runbook, and the coordinator's brief) | Plan | |
| --- | --- | --- |
| The `remove` lines are exactly the expected kinds: `admin.password`, `operator.password`, `bootstrap.token`, `node.ticket`, `m5-forward-key`, `state-admin/session.json`, `state-operator/session.json` | 7 `remove` lines. A script compared each line's class, path, mode, size and sha256 with its M.1 `class=` line: all equal. The remove set and the M.1 `class=` set both equal the expected seven | = |
| Sessions under `state-*` may add entries; review them | none added: the only `session.json` files under `state-*` are the two above | = |
| Every other path is a `keep` line | 29 `keep` lines. A script found them equal to every M.1 path without `class=`, apart from `.` | = |
| `kept_secret_like` is `fetch-token.sh` only | `kept_secret_like fetch-token.sh` only. `m5-forward-key.pub` is skipped by design (`.pub`) | = |
| Removals are owner-only single-link files | all 7 are `0600`, uid 501. `record()` refuses `nlink != 1` | = |

The 29 keep lines:
- 12 files at the top level: `.lock`, `artifact-policy.json`,
  `fetch-token.sh`, `m3-guest-known-hosts`, `m5-forward-key.pub`,
  `node-capacity.json`, `nonce-w3pp`, `project-quota.json`,
  `role-operator.json`, `server-ca.pem`, `task-guest-ssh.conf`,
  `template.json`;
- the two `state-*` directories, each with its `.lock`;
- 7 `state-admin/request-*.json`;
- 6 `state-operator/request-*.json`.

**Deviations from M-B's list.** M-B had 7 removes and 38 keeps (and M-A 7
and 42).
- **Removes:** the same seven paths and classes, at the same sizes as M-B's
  (33, 33, 43, 44, 399, 244, 243 B).
- **Top-level keeps.** M-C has `artifact-policy.json` and W3″'s `nonce-w3pp`.
  M-B also had `artifact-policy-b.json`, `chain.json`, `policy.json`,
  `nonce-w3p` and `retire-w3p.json`: W3′'s nonce and retire input and W4/W5's
  policy inputs. W2″ stopped at W3″, so it never wrote them.
- **`state-admin` requests:** 7 against M-B's 11. They are the 7
  `m5-20261127` setup requests (`capacity`, `enroll`, `policy-a`, `quota`,
  `target-operator`, `template`, `user-operator`). M-B also had `policy-b`,
  W3′'s `w3p-dispose` and `w3p-retire`, and `m5-20261123-policy`.
- **`state-operator` requests:** 6 against M-B's 7. They are W3″'s
  `w3pp-create`, `w3pp-suspend-1` and `exec-m5-20261127-w3pp-meminfo`, and
  the exec requests `m5c-probe-09a1b63e…`, `m5c-probe-3c529752…` and
  `m5c-start-8b93b66b…`. W3″ has no `resume-1` (it stopped while suspending).
- **Outside `private/`:** 9 names against M-B's 5. The four new ones are
  `a1-r3-2-before-ticket.txt` (W2″ r3's A.1 observation before D.5's ticket,
  [W2″ report](m5-lab02-w2pp-2026-11-27.md)) and `stage-ticket.returned`,
  `stage-ticket.send.txt` and `stage-ticket.sent` (the records of the QGA
  staging send). All four are rows of W2″'s r3 manifest
  `install-20261127/evidence-sha256-r3.txt` (`65c976f4…`, 353 rows, none
  under `private/`). They are outside `$P`: the helper lists them by name
  and never touches them.
- **Why they are kept.** All of the keep lines are inputs, nonces, or the
  idempotency keys and request bodies of a CP that no longer runs. None
  matches a secret class, and none is `kept_secret_like`. The runbook keeps
  them by design. The coordinator's M5-H9(c) records that neither difference
  changes what is removed.

## M.3 apply (15:51:24Z)

The pre-apply re-check ran at 15:51:23Z, as one script that would have
stopped before the apply on any difference:
- `K` was clean at `58c56a62`, and the helper was `95ed3d54…`;
- `sha256(MS/plan.json)` was `9633f5b8…`;
- no process and no open file referenced `install-20261127`;
- the M.1 re-run was byte-equal to `mac-observe-before.txt` (`cmp` through a
  process substitution, so no copy was written).

`apply --dir $P --state $MS --plan-sha256 9633f5b8db660bc5187010b6a5b7a36e232913162fcc682ea844af43be8e4dda`
ran once and exited 0. There was no `refused:` line.

```
removed account-password admin.password absent_at_resume=false
removed bootstrap-token bootstrap.token absent_at_resume=false
removed forward-ssh-private-key m5-forward-key absent_at_resume=false
removed enrollment-ticket node.ticket absent_at_resume=false
removed account-password operator.password absent_at_resume=false
removed cli-session state-admin/session.json absent_at_resume=false
removed cli-session state-operator/session.json absent_at_resume=false
kept=29 receipt_sha256=c407f434359490494f6b269b9fab5f0cf72ed4ede0094e110cfa6f42957c5b3a
```

- **The receipt.** `receipt_sha256` equals the sha256 of `MS/receipt.json`
  (`0600`, 3,344 B). Its `plan_sha256` is `9633f5b8…`, its `before_sha256`
  `6860422c…` and its `after_sha256` `f995f2bd…`. It lists 7 `removed` and
  29 `kept` paths. Its `overwrite` field reads
  `none: unlink only; APFS snapshots and backups are out of scope (see the runbook)`.
- **The journal.** `MS/steps` holds 14 records: an intent and a done for each
  removal, `000`–`006`.

## M.4 observe after (15:51:24Z)

Exit 0, 41 lines, **`secret_matches=0`**. A `diff` of M.1 against M.4 shows
exactly the seven removed `class=` lines and `secret_matches=7` → `0`. No
other line differs. The nine names outside `private/` are unchanged.

## Snapshots, backups and FileVault (15:51:25Z)

| Observation | Command | Result |
| --- | --- | --- |
| APFS local snapshots | `tmutil listlocalsnapshots /` (exit 0) | `Snapshots for disk /:` with no entry: **no local snapshot** |
| Time Machine | `tmutil destinationinfo` (exit 0) | `tmutil: No destinations configured.`: **no backup destination** |
| FileVault | `fdesetup status` (exit 0) | `FileVault is On.` |

## Timeline (UTC, 30 November)

| Time | Step |
| --- | --- |
| before 15:48:31 | runbook (step 8b, part M, the M-C precondition) and the M-B template read at `58c56a62` |
| 15:48:31 | `K` worktree created at `58c56a62`; helper pin and `test_m5_purge_pins.py` checked |
| 15:48:31–15:49:34 | the preconditions: W2‴ report (#827 head `38701b25`), W3‴ brief, the W2‴ manifest and `shasum -c`, `uploads.log`, the login-output expiries, the reference `grep`, process and open-file checks, the part L report |
| 15:49:34 | M.1, M.2 |
| 15:49–15:51 | the scripted M.2 review; the plan sent to the coordinator, and M5-H9(c) received |
| 15:51:23 | pre-apply re-check (M.1 byte-equal) |
| 15:51:24 | M.3 apply; M.4 observe |
| 15:51:25 | the three Mac observations |

## What remains by design

- **APFS and Time Machine.** On APFS, unlink removes the name. The freed
  blocks stay in free space until they are reused. Local snapshots and Time
  Machine backups taken while the files existed would keep old copies.
  - At observation time there was no local snapshot and no Time Machine
    destination.
  - This does not cover backups made outside Time Machine, or snapshots made
    and deleted before 15:51Z.
- **FileVault** is on, so the free blocks and any such copy are encrypted at
  rest.
- **Out of scope.** Deleting snapshots or backups is outside this step
  (runbook).
- **Nothing authorizes.** The control is still that the removed passwords,
  token, ticket, sessions and forwarding key authorize nothing. The M-C
  teardown revoked W2″'s node `0eabb6ed…` once (M-C.2), and MC-R r4
  ([report](m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november))
  removed its CP, its three accounts (the forwarding account among them) and
  the lab image, and dropped its database and role after the dump. Part L
  removed the archived lab-side secrets.
- **Kept in `$P`.** The 29 kept paths:
  - the public key, `m3-guest-known-hosts`, `task-guest-ssh.conf` and
    `server-ca.pem`;
  - `fetch-token.sh`, a composed payload;
  - the JSON inputs, `nonce-w3pp` and the `.lock` files;
  - the `request-*.json` records.
- **The rest of `install-20261127`.** Untouched, including
  `session-admin.json`, `session-operator.json` (expiry and user only),
  `enrollment-ticket.json`, `a1-r3-2-before-ticket.txt` and `stage-ticket*`.
- **The purge state.** `m5-lab02-mac-purge-m-c-20261130` keeps the plan,
  journal and receipt (`0700`/`0600`). Part M for `install-20261127` is
  one-run: do not run it again.
- **Still pending.** Step 15, the W6 purge: part L (`TEARDOWN=w6`), then part
  M on `m5-lab02-install-20261130/private` after M.6. That directory is live
  (W3‴ onward) and was not touched.

## Deviations and notes

- **No copy scan.** M-A's part M added a copy scan beyond the runbook, at the
  coordinator's request. It read the secret values in-process and searched
  other roots for them. This run's rule forbids opening anything under
  `private/`, so no copy scan was run (as in M-B). The runbook does not
  require one. Whether a copy of a W2″ secret exists outside `$P` is
  therefore not checked here.
- **Where the outputs went.** The runbook's `$E` for part M is part L's
  evidence directory (`m5-lab02-secret-purge-$T9-$DAY`), as M-A used it. The
  coordinator named a new directory, `m5-lab02-mac-purge-mc-20261130`, as for
  M-B, and the seven `mac-*` files are there. It is a separate directory from
  `MS` (`m5-lab02-mac-purge-m-c-20261130`, the runbook's name).
- **`K` at the integration tip.** `K` is `58c56a62` (#826's merge), a
  descendant of the m-c binding merge `bf29e5dc` and its pins. The helper
  equals the pin row there, and its bytes are those M-A and M-B ran.
- **Pins test with `-B`.** `test_m5_purge_pins.py` ran as
  `/usr/bin/python3 -I -B` so that it wrote no `__pycache__` into `K`; `K`
  stayed empty under `git status --porcelain --ignored`.
- **Report path.** This is the path the coordinator named. The runbook's
  default is `m5-lab02-secret-purge-<teardown>-<DAY>.md`, and it allows a
  coordinator-named path.
- **The re-check wrote no temporary file.** A first form of the re-check
  wrote M.1's re-run to a temporary file and deleted it afterwards. The
  operator environment's removal safety check refused that command before it
  ran, so nothing in it executed (no re-check, no apply). The re-check that
  ran compares through a process substitution instead, with no file and no
  removal.
- **The operator's transcript.** When the operator displayed M.1 (with a
  `sed` meant to redact digests, which matched only the plan's `sha256=`
  form), the helper's per-file sha256 column was visible, as the helper
  prints it. That includes the digests of the removed files, but never their
  contents. The same digests are in `mac-observe-before.txt` in `E`. M-B
  records the same. This report and the PR do not reproduce the removed
  files' digests, only that of the kept `.pub`.
- **The W2‴ report was a draft when read.** #827 was read at head
  `38701b25`, before it merged. The quoted lines and the manifest digest are
  from that head. It merged at 15:54:29Z as `f3cdc110`, after this run. The
  merged report still contains every quoted line and `daa43fd9…`. Its review
  added one mention of `install-20261127`, in the next-steps note naming
  step 8b's own target (`m5-lab02-install-20261127/private`), not as an
  input that W2‴ or later reads.
- **No caffeinate, gate or lab step.** Part M is Mac-only. It took 111 s from
  M.1 to the last observation, including the coordinator's review.
