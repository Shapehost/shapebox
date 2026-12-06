# M5-H9 purge, part M (Mac), for the M-B teardown (W2′ install), 27 November

**Result: part M passed.** `mac-secret-purge.py` removed the seven operator
secret files of the W2′ install from
`~/.local/share/agents-cloud-tools/m5-lab02-install-20261122/private` in one
apply:
- plan `6b7c10db93dfa1c6a8b25976f83f6fc82c128f98550b60ac9cd4c134e1bb8e92`;
- receipt `4b0d405cf8cd1b7fe112b689acd089338f4556bf39d599d79d7ee1b569100e8c`;
- 7 files removed, each with `absent_at_resume=false`, and 38 paths kept;
- M.4: `secret_matches=0`. The M.1/M.4 diff contains exactly the seven
  removed lines and the count;
- no APFS local snapshot, no Time Machine destination, FileVault on.

The plan review held item by item. The coordinator gave M5-H9(c) naming the
reviewed `plan_sha256` (quoted below) before the apply ran.

This is runbook step 8b, the Mac half of the m-b purge. Part L (lab02) passed
on 24 November ([part L report](m5-lab02-purge-l-mb-2026-11-24.md), receipt
`30047db5…`, `secret_matches=0`).
- **Mac only.** Part M did not use lab02, the lab host, the parent, Colima,
  any VM or the gate. No SSH, QGA, Docker or gate write was made. W3″ was
  running on lab02 at the same time.
- **The live install was not modified.** `m5-lab02-install-20261127`, the
  W2″ install that W3″ uses, got read-only access only, all of it outside its
  `private/`:
  - the r3 manifest, `uploads.log` and the two login-output files;
  - one `grep` for `install-20261122`, with `private/` excluded.

  Its `private/` was not opened, listed or hashed.
- **The private-folder rule.** Nothing under any `private/` was opened, read,
  listed or hashed by the operator. The pinned helper's own
  `observe`/`plan`/`apply`/`observe` were the only access, plus two `stat`s of
  the `private/` directories themselves (mode and owner). No copy scan was run
  (see Deviations).

The purge ran from 16:29:08Z (M.1) to 16:30:28Z (last observation). The
read-only precondition checks ran before 16:28:38Z.

## Decisions (verbatim)

From the runbook's [Human inputs](../runbooks/m5-lab02-installed-transition.md#human-inputs)
table (at `c8802016`), verbatim:

> | **M5-H9** | archive, then purge | given (22 November); quote it |
> | **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
> | **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
> | **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a) and M5-H9(b):** given for m-b part L and used there; see the
  [part L report](m5-lab02-purge-l-mb-2026-11-24.md#decisions-verbatim).
  Part M uses neither.
- **M5-H9(c) (coordinator, 2026-11-27, under the user's delegation),
  given after the M.2 review, verbatim:**

  > M5-H9(c), coordinator, 2026-11-27, under the user's delegation: "purge
  > the Mac plan 6b7c10db93dfa1c6a8b25976f83f6fc82c128f98550b60ac9cd4c134e1bb8e92".
  > Review basis: the remove lines are exactly M-A's seven kinds
  > (admin.password, operator.password, bootstrap.token, node.ticket,
  > m5-forward-key, state-admin/session.json, state-operator/session.json);
  > every other path is a keep line; kept_secret_like is fetch-token.sh only.
  > The keep-list differences from M-A (policy/chain/nonce-w3p/retire-w3p
  > JSON and the request-*.json records) are non-secret inputs and records
  > that the runbook keeps by design, so they don't need separate approval.
  > All three preconditions are confirmed. Run M.3 apply with exactly this
  > plan_sha256, then M.4 (secret_matches=0 is required) and the three Mac
  > observations. Record this approval verbatim in the report.

  - This is the runbook's own form for (c): it names the reviewed
    `plan_sha256`.
  - The M.2 review held item by item (below) before the question was asked.
  - The pre-apply re-check ran at **16:30:26Z**.
  - The apply named
    **`--plan-sha256 6b7c10db93dfa1c6a8b25976f83f6fc82c128f98550b60ac9cd4c134e1bb8e92`**.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at `c8802016c8180c8420dd86015bbd84f697879c53` (the integration tip, #767's merge), section [Part M: Mac](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed) and step table row 8b. `git diff d7b83d67 c8802016` changes nothing in this runbook or under `scripts/lab/m5_lab02_purge/` |
| `K` | `~/.local/share/agents-cloud-tools/k-m5-mb-partm-c8802016`: a new detached worktree of `c8802016`. That commit has the step 6b pins merge `d7b83d67` (#776) as an ancestor. `git status --porcelain --ignored` was empty at the start and again at the 16:30:26Z re-check |
| Helper | `$X9/mac-secret-purge.py` `95ed3d546d4250b65ce335ee1c5e47120081b45706b24d6eb58feb9886bb1903`. It equals the pin row (`scripts/lab/m5_lab02_purge/mac-secret-purge.py` (M5-H9, Mac)) at `d7b83d67` and at `c8802016`, and is unchanged since M-A. `test_m5_purge_pins.py`: 3 tests `OK` under `/usr/bin/python3 -I`. The helper ran as `/usr/bin/python3 -I` (Python 3.9.6) under `/bin/bash` |
| `$P` (`--dir`) | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261122/private` (W2′'s `$I`). The directory and its parent are both `drwx------`, owned by uid 501, with no symlink on the path (the helper's `bound_dir` check) |
| `MS` (`--state`) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-m-b-20261127` (the runbook's `$TOOLS/m5-lab02-mac-purge-$T9-$DAY`, `T9=m-b`, `DAY=20261127`). It was absent before the run; plan created it `0700` |
| `E` (outputs) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-mb-20261127/`: new, `0700`, named by the coordinator (see Deviations) |

Evidence files in `E`. They hold names, modes, sizes, inodes and sha256 values
only, never contents; the ticket hash is withheld. `evidence-sha256.txt`
(7 rows, `8755bd1441205f124e29b2dfac4ceb8772f09bf409009b9b6345e51981df89e3`)
binds them:

| File | SHA-256 | Lines |
| --- | --- | --- |
| `mac-observe-before.txt` (M.1) | `c68716d09a168a6743c6d46efab06db5ad51180f188ff794c18978b7d972888c` | 53 |
| `mac-plan.txt` (M.2) | `70c294b1c6aa15371b58c0d9dba4788df3e8da6c04cce8e50a227695db88374d` | 47 |
| `mac-apply.txt` (M.3) | `668cbecec97beef62b6a50f48f805a5fd4e5f2320f60563c4086c286fb77ce28` | 8 |
| `mac-observe-after.txt` (M.4) | `72132a4bef315464336441b0aa066026962d3f8c50f17831ae9cb1ffd7a8f7a0` | 46 |
| `mac-local-snapshots.txt` | `fa91885a018b8fce59510fca6a5f399acbcc02f38a9fd31f838b93eb0c45767b` | 1 |
| `mac-tm-destinations.txt` | `570e6068ef3b4e8712cc4a5eaaa9f4d026f471d55645af28ca3c648995523d6c` | 1 |
| `mac-filevault.txt` | `1e2f018956f2bdcb73fa4c14f05025d38203a83c1f61e7a388c867c4a367023b` | 1 |

The last three equal M-A's byte for byte (same one-line outputs).

## Preconditions (M5-H9(c) for M-B), checked before 16:28:38Z, re-checked 16:30:26Z

The runbook's rule ("For M-B (coordinator rule, 23 November, as for M-A)")
has three items. The coordinator confirmed all three in the M5-H9(c) answer.
The operator's evidence for each follows. None of it opened, listed or hashed
anything under a `private/`.

### 1. W2″'s `$I` is new, and nothing W2″-or-later reads `install-20261122`

| Check | Observed | |
| --- | --- | --- |
| W2″'s `$I` | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261127` (`drwx------`, uid 501), per the W2″ report ([PR #777](https://github.com/ccycv/agents-cloud/pull/777), branch `codex/m5-w2pp-report`, read at draft head `5766f0f8`; merged later at head `a272293b` with no change to the quoted lines or to the absence of `install-20261122`; Inputs: "`I = E = ~/.local/share/agents-cloud-tools/m5-lab02-install-20261127/`, secrets under `$I/private`"). It is neither `install-20261121` nor `install-20261122` | = |
| The W2″ report | no occurrence of `install-20261122` | = |
| The W3″ brief (`…/scratchpad/briefs/w3pp.txt`, `aefa3445…`, 8,726 B) | `$I = ~/.local/share/agents-cloud-tools/m5-lab02-install-20261127 (DAY2 20261127)`, a new evidence directory `m5-lab02-w3pp-<DAY>`, and the rule never to open `private/`. It does not mention `20261122` anywhere | = |
| W3″'s evidence directory | `m5-lab02-w3pp-20261127` exists (`drwx------`), new | = |
| Files that mention `install-20261122` | `grep -rl --exclude-dir=private install-20261122` over `m5-lab02-install-20261127` and `m5-lab02-w3pp-20261127` exited 1 (none) | = |
| Running processes | no command line contains `install-20261122` (count 0, at both checks) | = |
| Open files | `lsof -Fn` over all processes: no open file path contains `m5-lab02-install-20261122` (count 0, at both checks). This is a system-wide filter, not `lsof +D`, so nothing under `$P` was walked | = |

### 2. W2″'s D steps generated a fresh `m5-forward-key` and fresh `state-*/session.json`

From the W2″ report's r3 D-step evidence and the r3 manifest, without
opening `private/`:

| Check | Observed | |
| --- | --- | --- |
| r3 manifest | `install-20261127/evidence-sha256-r3.txt`: 353 rows, `65c976f437a81892434097324192628b3ec09efdbe11de835008079c46779da9`, equal to the W2″ report. It has 0 rows under `private/`; by design it lists every file outside `private/` | = |
| r1's existence tests | W2″ report, r1: existence tests of the exact runbook names in `private/` (`m5-forward-key`, `m5-forward-key.pub`, …, `{admin,operator}.password`, `state-{admin,operator}`, `node.ticket`, …) "found **none**. So every key, password, session and ticket of W2″ is generated by this operator" | = |
| Key generation (D.2) | W2″ report, D.2: uploaded `m5-forward.pub` `631242036d62a8c1c1c934f51a1fef8bba7a4ed5dd103b2572dc6e44162b7966`, "a **new** key generated in this window (16:05:5xZ), `SHA256:8uN0ckfU…`… W2′'s was `SHA256:zSDVBl6J…`"; `authorized_key_sha256` `71fc0ae2…` (W2′: `5ab055a0…`). `uploads.log` (in the manifest) line 4: `2026-11-27T16:05:54Z m5-forward-key.pub -> …/m5-install-7a26d05b-20261127/m5-forward.pub` | = |
| Not W2′'s key | W2′'s uploaded `.pub` was `ec30286e54b9…` ([W2′ report](m5-lab02-w2p-2026-11-22.md), D.2). M.1's own line for the old `$P/m5-forward-key.pub` (printed by the helper, below) is `ec30286e54b9…`. So the old `$P` holds W2′'s key pair, and W2″'s pair is a different one | = |
| Logins (D.4) | W2″ report, D.4: admin and operator logins at 16:12:18Z, expiring `2026-11-28T04:12:18Z`. The login outputs beside `private/`, `install-20261127/session-{admin,operator}.json` (in the manifest; keys `expires_at` and `user` only, no cookie or CSRF), read `2026-11-28T04:12:18.647926Z` and `…18.98246Z`. W2′'s, in `install-20261122`, read `2026-11-23T03:04:45.422655Z` and `…03:05:01.129711Z`. These are new sessions from new logins, not copies | = |
| Stated in the report | W2″ report: "**Fresh secrets.** The forwarding key, passwords, CP sessions, bootstrap token and ticket were all generated in r3 under `~/.local/share/agents-cloud-tools/m5-lab02-install-20261127/private`, which was never opened or listed. This is the M5-H9(c) precondition for m-b part M (step 8b)." | = |

### 3. m-b part L passed with `secret_matches=0`

[Part L report](m5-lab02-purge-l-mb-2026-11-24.md): "**Result: part L
passed.**" The independent observation after the apply reads
`secret_matches=0`. The plan was `dfff5efb…` and the receipt `30047db5…`. The
runbook's M5-H9 status records the same. **=**

## M.1 observe before (16:29:08Z; byte-equal re-run at 16:30:26Z)

Exit 0, 53 lines, **`secret_matches=7`**. The seven `class=` lines are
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
(the helper refuses all three). W4/W5's sessions added no `session.json`
under `state-*` beyond the two above.

**Outside `private/`.** The helper prints names only for the rest of the
evidence directory: `outside_private_secret_like_count=5`. The five names
are `enrollment-ticket.json`, `session-admin.json`, `session-operator.json`,
`stage-ticket` and `stage-ticket.sh`, the same five as M-A. The runbook
classes these as expected and kept: the CLI's metadata, the login output
(expiry and user only) and the QGA staging send.

## M.2 plan and review (16:29:08Z)

Exit 0. **`plan_sha256=6b7c10db93dfa1c6a8b25976f83f6fc82c128f98550b60ac9cd4c134e1bb8e92`
`removals=7`**. This equals the sha256 of `MS/plan.json` (`0600`, 10,596 B).
`plan.json` records `dir` = `$P` and `version` 1, and its `before` holds 46
entries.

The `remove` lines (names; the helper prints each one's sha256, withheld for
the ticket):

```
remove account-password admin.password mode=0600 size=33 ino=525713929 sha256=…
remove bootstrap-token bootstrap.token mode=0600 size=43 ino=525713928 sha256=…
remove forward-ssh-private-key m5-forward-key mode=0600 size=399 ino=525710966 sha256=…
remove enrollment-ticket node.ticket mode=0600 size=44 ino=525715874 sha256=withheld
remove account-password operator.password mode=0600 size=33 ino=525713930 sha256=…
remove cli-session state-admin/session.json mode=0600 size=244 ino=536022628 sha256=…
remove cli-session state-operator/session.json mode=0600 size=243 ino=528725535 sha256=…
```

| Review item (runbook, and the coordinator's brief) | Plan | |
| --- | --- | --- |
| The `remove` lines are exactly the seven kinds (M-A): `admin.password`, `operator.password`, `bootstrap.token`, `node.ticket`, `m5-forward-key`, `state-admin/session.json`, `state-operator/session.json` | 7 `remove` lines. A script compared each line's class, path, mode, size and sha256 with its M.1 `class=` line: all equal. The remove set and the M.1 `class=` set both equal the expected seven | = |
| W4/W5 sessions under `state-*` may add entries; review them | none added: the only `session.json` files under `state-*` are the two above. W3′–W5's activity added only `request-*.json` records (keep lines, below) | = |
| Every other path is a `keep` line | 38 `keep` lines. A script found them equal to every M.1 path without `class=`, apart from `.` | = |
| `kept_secret_like` is `fetch-token.sh` only | `kept_secret_like fetch-token.sh` only. `m5-forward-key.pub` is skipped by design (`.pub`) | = |
| Removals are owner-only single-link files | all 7 are `0600`, uid 501. `record()` refuses `nlink != 1` | = |

The 38 keep lines:
- 16 files at the top level: `.lock`, `artifact-policy-b.json`,
  `artifact-policy.json`, `chain.json`, `fetch-token.sh`,
  `m3-guest-known-hosts`, `m5-forward-key.pub`, `node-capacity.json`,
  `nonce-w3p`, `policy.json`, `project-quota.json`, `retire-w3p.json`,
  `role-operator.json`, `server-ca.pem`, `task-guest-ssh.conf`,
  `template.json`;
- the two `state-*` directories, each with its `.lock`;
- 11 `state-admin/request-*.json`;
- 7 `state-operator/request-*.json`.

**Deviations from M-A's list.** M-A had 7 removes and 42 keeps.
- **Removes:** the same seven paths and classes. The only difference is size:
  `state-operator/session.json` is 243 B (M-A's was 244 B).
- **Top-level keeps, new against M-A:**
  - `artifact-policy-b.json`, `chain.json` and `policy.json`: W4/W5's policy
    inputs;
  - `nonce-w3p` and `retire-w3p.json`, W3′'s, in place of M-A's `nonce`,
    `nonce-w3c` and `retire.json`.
- **`state-admin` requests:** 11 against M-A's 8. They are the 8 `m5-20261122`
  setup requests (`capacity`, `enroll`, `policy-a`, `policy-b`, `quota`,
  `target-operator`, `template`, `user-operator`), W3′'s `w3p-dispose` and
  `w3p-retire`, and `m5-20261123-policy`.
- **`state-operator` requests:** 7 against M-A's 16. They are W3′'s
  `w3p-create`, `w3p-resume-1`, `w3p-suspend-1` and `exec-…-w3p-meminfo`, and
  the exec requests `m5c-probe-95d68320…`, `m5c-probe-ad1ac74c…` and
  `m5c-start-aeb51e45…`.
- **Why they are kept.** All of them are inputs, nonces, or the idempotency
  keys and request bodies of a CP that no longer runs. None matches a secret
  class, and none is `kept_secret_like`. The runbook keeps them by design. The
  coordinator's M5-H9(c) records that they need no separate approval.

## M.3 apply (16:30:27Z)

The pre-apply re-check ran at 16:30:26Z:
- `K` was clean at `c8802016`, and the helper was `95ed3d54…`;
- `sha256(MS/plan.json)` was `6b7c10db…`;
- no process and no open file referenced `install-20261122`;
- the M.1 re-run was byte-equal to `mac-observe-before.txt`.

`apply --dir $P --state $MS --plan-sha256 6b7c10db93dfa1c6a8b25976f83f6fc82c128f98550b60ac9cd4c134e1bb8e92`
ran once and exited 0. There was no `refused:` line.

```
removed account-password admin.password absent_at_resume=false
removed bootstrap-token bootstrap.token absent_at_resume=false
removed forward-ssh-private-key m5-forward-key absent_at_resume=false
removed enrollment-ticket node.ticket absent_at_resume=false
removed account-password operator.password absent_at_resume=false
removed cli-session state-admin/session.json absent_at_resume=false
removed cli-session state-operator/session.json absent_at_resume=false
kept=38 receipt_sha256=4b0d405cf8cd1b7fe112b689acd089338f4556bf39d599d79d7ee1b569100e8c
```

- **The receipt.** `receipt_sha256` equals the sha256 of `MS/receipt.json`
  (`0600`, 3,696 B). Its `before_sha256` is `9f3fd545…` and its `after_sha256`
  `82090f29…`. It lists 38 `kept` paths. Its `overwrite` field reads
  `none: unlink only; APFS snapshots and backups are out of scope (see the runbook)`.
- **The journal.** `MS/steps` holds 14 records: an intent and a done for each
  removal, `000`–`006`.

## M.4 observe after (16:30:28Z)

Exit 0, 46 lines, **`secret_matches=0`**. A `diff` of M.1 against M.4 shows
exactly the seven removed `class=` lines and `secret_matches=7` → `0`. No
other line differs. The five names outside `private/` are unchanged.

## Snapshots, backups and FileVault (16:30:28Z)

| Observation | Command | Result |
| --- | --- | --- |
| APFS local snapshots | `tmutil listlocalsnapshots /` (exit 0) | `Snapshots for disk /:` with no entry: **no local snapshot** |
| Time Machine | `tmutil destinationinfo` (exit 0) | `tmutil: No destinations configured.`: **no backup destination** |
| FileVault | `fdesetup status` (exit 0) | `FileVault is On.` |

## Timeline (UTC, 27 November)

| Time | Step |
| --- | --- |
| before 16:28:38 | the preconditions: W2″ report (#777 head `5766f0f8`), W3″ brief, the r3 manifest and its rows, `uploads.log`, the login-output expiries, the reference `grep`, process and open-file checks, the part L report |
| 16:28:38 | `K` worktree created at `c8802016`; helper pin and `test_m5_purge_pins.py` checked |
| 16:29:08 | M.1, M.2 |
| 16:29–16:30 | the scripted M.2 review; the plan sent to the coordinator, and M5-H9(c) received |
| 16:30:26 | pre-apply re-check (M.1 byte-equal) |
| 16:30:27 | M.3 apply |
| 16:30:28 | M.4 observe; the three Mac observations |

## What remains by design

- **APFS and Time Machine.** On APFS, unlink removes the name. The freed
  blocks stay in free space until they are reused. Local snapshots and Time
  Machine backups taken while the files existed would keep old copies.
  - At observation time there was no local snapshot and no Time Machine
    destination.
  - This does not cover backups made outside Time Machine, or snapshots made
    and deleted before 16:30Z.
- **FileVault** is on, so the free blocks and any such copy are encrypted at
  rest.
- **Out of scope.** Deleting snapshots or backups is outside this step
  (runbook).
- **Nothing authorizes.** The control is still that the removed passwords,
  token, ticket, sessions and forwarding key authorize nothing. The M-B
  teardown revoked W2′'s node, removed its CP and its forwarding account, and
  dropped its database and role. Part L removed the archived lab-side secrets.
- **Kept in `$P`.** The 38 kept paths:
  - the public key, `m3-guest-known-hosts`, `task-guest-ssh.conf` and
    `server-ca.pem`;
  - `fetch-token.sh`, a composed payload;
  - the JSON inputs, `nonce-w3p`, `retire-w3p.json` and the `.lock` files;
  - the `request-*.json` records.
- **The rest of `install-20261122`.** Untouched, including
  `session-admin.json`, `session-operator.json` (expiry and user only),
  `enrollment-ticket.json` and `stage-ticket*`.
- **The purge state.** `m5-lab02-mac-purge-m-b-20261127` keeps the plan,
  journal and receipt (`0700`/`0600`). Part M for `install-20261122` is
  one-run: do not run it again.
- **Still pending.** Step 15, the W6 purge: part L (`TEARDOWN=w6`), then part
  M on `m5-lab02-install-20261127/private` after M.6. That directory is live
  (W3″) and was not touched.

## Deviations and notes

- **No copy scan.** M-A's part M added a copy scan beyond the runbook, at the
  coordinator's request. It read the secret values in-process and searched
  other roots for them. This run's rule forbids opening anything under
  `private/`, so no copy scan was run. The runbook does not require one.
  Whether a copy of a W2′ secret exists outside `$P` is therefore not checked
  here. M-A's 22 November scan searched for `install-20261121`'s values
  only, so it does not cover W2′'s.
- **Where the outputs went.** The runbook's `$E` for part M is part L's
  evidence directory (`m5-lab02-secret-purge-$T9-$DAY`), as M-A used it. The
  coordinator named a new directory, `m5-lab02-mac-purge-mb-20261127`,
  and the seven `mac-*` files are there. It is a separate directory from `MS`
  (`m5-lab02-mac-purge-m-b-20261127`, the runbook's name).
- **`K` at the integration tip.** `K` is `c8802016`, a descendant of the
  step 6b pins merge `d7b83d67`. Between the two, nothing changed in the
  runbook or under `scripts/lab/m5_lab02_purge/`. The helper equals the pin
  row at both.
- **Report path.** This is the path the coordinator named. The runbook's
  default is `m5-lab02-secret-purge-<teardown>-<DAY>.md`, and it allows a
  coordinator-named path.
- **A temporary file for the re-check.** The re-check wrote M.1's output to a
  temporary file under `/tmp` so it could `cmp` it, then deleted it. It held
  only what `mac-observe-before.txt` holds.
- **The operator's transcript.** When the operator displayed M.1, the
  helper's per-file sha256 column was visible, as the helper prints it. That
  includes the digests of the removed files, but never their contents. The
  same digests are in `mac-observe-before.txt` in `E`. This report and the PR
  do not reproduce the removed files' digests, only those of the kept `.pub`.
- **W2″'s directory changed during the session, but not because of part M.**
  `m5-lab02-install-20261127` shows a modification time of 16:29:56Z. That
  was W3″, which was running at the same time. Part M wrote nothing there.
- **No caffeinate, gate or lab step.** Part M is Mac-only. It took 80 s from
  M.1 to the last observation, including the coordinator's review.
