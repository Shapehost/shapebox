# M5-H9 purge, part M (Mac), for the W6 teardown (W2⁗ install), 6 December

**Result: part M passed.** `mac-secret-purge.py` removed the seven operator
secret files of the W2⁗ install from
`~/.local/share/agents-cloud-tools/m5-lab02-install-20261204/private` in one
apply:
- plan `ea37d82d41bb808b22af285a2a5638b9ee81ca6646f6c937332b66eb01258d32`;
- receipt `8715d5a4ab72ea1e282806f8d1ed86f72ba00667322fcb692ddd45b8f6240817`;
- 7 files removed, each with `absent_at_resume=false`, and 49 paths kept;
- M.4: `secret_matches=0`. The M.1/M.4 diff contains exactly the seven
  removed lines and the count;
- no APFS local snapshot, no Time Machine destination, FileVault on.

The M.2 review held item by item. The coordinator gave M5-H9(c) naming the
reviewed `plan_sha256` and the `--dir` (quoted below) before the apply ran.

This is the Mac half of REV_S5 step 15, the final purge. Part L (lab02)
passed first, gate reopened at 15:45:44Z
([part L report](m5-lab02-purge-l-w6-2026-12-06.md): `lab-m5-purge`
`84ba2c5e…`, plan `a7e1bc94…`, receipt `99d18b11…`, `secret_matches=0`).
- **Mac only.** Part M did not use lab02, the lab host, the parent, Colima,
  any VM or the gate. No SSH, QGA, Docker or gate write was made for it.
- **The private-folder rule.** The operator opened, read, listed or hashed
  nothing under any `private/`. The pinned helper's own
  `observe`/`plan`/`apply`/`observe` were the only access. The helper prints
  names, modes, sizes, inodes and digests. Its outputs went to files and were
  shown on screen only with every 64-hex value and `sha256=` field redacted.
  The only other access was a `stat` of the `private/` directory itself
  (mode, owner, mtime). No copy scan was run (see Notes).

The purge ran from 15:46:30Z (M.1) to 15:47:56Z (last observation).

## Decisions (verbatim)

From the runbook's [Human inputs](../runbooks/m5-lab02-installed-transition.md#human-inputs-1)
table (at `0a5a35e7`), verbatim:

> | **M5-H9** | archive, then purge | given (22 November); quote it |
> | **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
> | **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
> | **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a):** "M5-H9(a): this window's go-ahead, given by the coordinator
  under the user's delegation by launching you." (the step 15 brief, for
  parts L and M).
- **M5-H9(b):** given for w6 part L and used there; see the
  [part L report](m5-lab02-purge-l-w6-2026-12-06.md). Part M does not use it.
- **M5-H9(c) (coordinator, 2026-12-06, under the user's delegation),
  given after the M.2 review (asked 15:46:59Z), verbatim
  (`m5-h9c-go-ahead.txt`):**

  > Purge Mac plan ea37d82d (Recommended). Coordinator M5-H9(c) under the user's delegation: purge the Mac plan ea37d82d41bb808b22af285a2a5638b9ee81ca6646f6c937332b66eb01258d32 for --dir ~/.local/share/agents-cloud-tools/m5-lab02-install-20261204/private. Precondition holds (W6, PASS 2026-12-06, was the last window that read it); the seven removals are the runbook's standard kinds; fetch-token.sh as the only kept_secret_like is by design (a composed payload); M.2 ALL_OK. Do the pre-apply re-check, M.3 apply once naming that --plan-sha256, M.4 observe and the three Mac observations. Quote this verbatim in the report with the re-check time.

  - This is the runbook's own form for (c): it names the reviewed
    `plan_sha256` and the `--dir`.
  - The M.2 review held item by item (below) before the question was asked.
  - The pre-apply re-check ran at **15:47:55Z–15:47:56Z** and passed.
  - The apply named
    **`--plan-sha256 ea37d82d41bb808b22af285a2a5638b9ee81ca6646f6c937332b66eb01258d32`**,
    once.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at `0a5a35e7ff65723a1bc93f6be061c0fcaa1142d1` (#971's merge; file sha256 `209e3180…`), sections [Part M: Mac](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed) ("For W6" and the M5-H9(c) precondition) and [W6 binding checklist](../runbooks/m5-lab02-installed-transition.md#w6-binding-checklist) |
| `K` | the part L worktree: a clean detached worktree of `0a5a35e7`. `git status --porcelain --ignored` was empty at the 15:47:55Z re-check |
| Helper | `$X9/mac-secret-purge.py` `95ed3d546d4250b65ce335ee1c5e47120081b45706b24d6eb58feb9886bb1903`. It equals the pin row at `0a5a35e7`, and its bytes are those M-A to M-D ran. Part M builds nothing. The pins tests (part L, 41 OK) include `test_m5_purge_pins.py`. The helper ran as `/usr/bin/python3 -I` under `/bin/bash` |
| `$P` (`--dir`) | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261204/private` (W2⁗'s `$I`, read by W2⁗ through W5⁗ and W6). The directory and its parent are both `drwx------`, owned by uid 501, with no symlink on the path (the helper's `bound_dir` check) |
| `MS` (`--state`) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-w6-20261206` (the runbook's `$TOOLS/m5-lab02-mac-purge-$T9-$DAY`, `T9=w6`, `DAY=20261206`). It was absent before the run; plan created it `0700` |
| `E` (outputs) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-w6-out-20261206/`: new, `0700` (see Notes) |

The evidence files in `E` hold names, modes, sizes, inodes and sha256 values
only, never contents; the ticket hash is withheld. All are `0600`.
`evidence-sha256.txt` (18 rows, `0600`,
`e6967b5d0e4cf4fc00c721fb64659b086d8af8ad771cab8571a116e25ee70fca`) binds
them, together with the review script, the run script, its log and the time
stamps:

| File | SHA-256 (prefix) | Lines |
| --- | --- | --- |
| `mac-observe-before.txt` (M.1) | `86bd2373…` | 68 |
| `mac-plan.txt` (M.2) | `9d5fbdcb…` | 58 |
| `mac-apply.txt` (M.3) | `90e6660e…` | 8 |
| `mac-observe-after.txt` (M.4) | `50c0d052…` | 61 |
| `mac-local-snapshots.txt` | `fa91885a…` | 1 |
| `mac-tm-destinations.txt` | `570e6068…` | 1 |
| `mac-filevault.txt` | `1e2f0189…` | 1 |

The last three are byte-identical to M-D's (`cmp`), and so to M-A's, M-B's
and M-C's: the same one-line outputs.

## Precondition (M5-H9(c) for W6)

The runbook: "**For W6:** `$P` = `$TOOLS/m5-lab02-install-20261204/private`
(W2⁗'s `$I`, read by W2⁗ through W5⁗ and W6), after part L for `w6` passed
and the coordinator's decision for it (the W6 report's open item)", and
"Part M runs only on the `private/` directory of evidence directories that
no later window reads".

- **No later window reads `$P`.** The coordinator's confirmation, from the
  step 15 brief, verbatim:

  > Coordinator, step 15: W6 (PASS 2026-12-06) was the last window that read m5-lab02-install-20261204; no later window reads it.

  The M5-H9(c) answer repeats it ("Precondition holds (W6, PASS 2026-12-06,
  was the last window that read it)"). The operator's read-only checks, none
  of which opened, listed or hashed anything under a `private/`:

| Check | Observed | |
| --- | --- | --- |
| Evidence directories newer than the install | `m5-lab02-w6-20261204`, `m5-w6-m3-diag-20261205`, `w6rpins-20261205`, `m5-lab02-w6r-20261206`, `w6ppins-20261206` and this step's `m5-lab02-secret-purge-w6-20261206`. None has a `private/` | = |
| Files that name `m5-lab02-install-20261204` (`grep -rl`, `private/` excluded) | only W6's own: `m5-lab02-w6-20261204/{w6env.sh,tunnel-open.txt,tunnel-w6.jsonl,brief-w6.txt}` and `m5-lab02-w6r-20261206/{w6renv.sh,brief-w6.txt}`. The diag, the two pins directories and part L's name it 0 times | = |
| Running processes | no command line names the install (0 at 15:46Z; 0 at the 15:47:55Z re-check, which had no exclusions: the paths were built inside the run script, and only the check's own `grep` was discounted) | = |
| Open files | `lsof -Fn` over all processes: no open file path names the install (0, at both checks). This is a system-wide filter, not `lsof +D`, so nothing under `$P` was walked | = |

- **Fresh keys and sessions.** W2⁗'s `$I` was new, with its own key pair,
  sessions and ticket. The [m-d part M report](m5-lab02-mac-purge-m-d-2026-12-04.md#2-w2s-d-steps-generated-a-fresh-m5-forward-key-and-fresh-state-sessionjson)
  established this (W2⁗'s `m5-forward-key.pub` `81654dfa…`, new at
  2026-12-04T10:58:23Z). Since W6 is the last window, no later install needs
  this directory.
- **Part L for `w6` passed** with `secret_matches=0` (15:45:44Z; plan
  `a7e1bc94…`, receipt `99d18b11…`). **=**

## M.1 observe before (15:46:30Z; byte-equal re-run at 15:47:56Z)

Exit 0, 68 lines, **`secret_matches=7`**. The seven `class=` lines are
exactly the runbook's seven kinds, all `file 501 0600`:

| Class | Path | Size |
| --- | --- | --- |
| `account-password` | `admin.password` | 33 |
| `account-password` | `operator.password` | 33 |
| `bootstrap-token` | `bootstrap.token` | 43 |
| `enrollment-ticket` | `node.ticket` | 44 (hash `withheld`) |
| `forward-ssh-private-key` | `m5-forward-key` | 399 |
| `cli-session` | `state-admin/session.json` | 244 |
| `cli-session` | `state-operator/session.json` | 244 |

**Every other path is a plain file or directory.** All are `0600` files or
`0700` directories, uid 501 (checked by script). There is no symlink,
special file or hardlink (the helper refuses all three). W3⁗–W6's sessions
added no `session.json` under `state-*` beyond the two above.

**Outside `private/`.** The helper prints names only for the rest of the
evidence directory: `outside_private_secret_like_count=9`. The nine names
are the same as M-D's: `a1-2-before-ticket.txt`, `enrollment-ticket.json`,
`session-admin.json`, `session-operator.json`, `stage-ticket` (a directory),
`stage-ticket.returned`, `stage-ticket.send.txt`, `stage-ticket.sent` and
`stage-ticket.sh`. The runbook classes these as expected and kept: the CLI's
metadata, the login output (expiry and user only), the QGA staging send and
its records, and W2⁗'s A.1 observation taken right before D.5's ticket.

## M.2 plan and review (15:46:30Z)

Exit 0. **`plan_sha256=ea37d82d41bb808b22af285a2a5638b9ee81ca6646f6c937332b66eb01258d32`
`removals=7`**. This equals the sha256 of `MS/plan.json` (`0600`, 12,975 B).

The `remove` lines (names; the helper prints each one's sha256, withheld for
the ticket):

```
remove account-password admin.password mode=0600 size=33 ino=610163139 sha256=…
remove bootstrap-token bootstrap.token mode=0600 size=43 ino=610163045 sha256=…
remove forward-ssh-private-key m5-forward-key mode=0600 size=399 ino=610161564 sha256=…
remove enrollment-ticket node.ticket mode=0600 size=44 ino=610163710 sha256=…
remove account-password operator.password mode=0600 size=33 ino=610163140 sha256=…
remove cli-session state-admin/session.json mode=0600 size=244 ino=613429497 sha256=…
remove cli-session state-operator/session.json mode=0600 size=244 ino=610163450 sha256=…
```

The review was scripted (`m2-review.py`, `m2-review.txt`, `ALL_OK`):

| Review item (runbook) | Plan | |
| --- | --- | --- |
| The `remove` lines are exactly the seven: `admin.password`, `operator.password`, `bootstrap.token`, `node.ticket`, `m5-forward-key`, `state-admin/session.json`, `state-operator/session.json` | 7 `remove` lines. Each line's class, mode and size equal its M.1 `class=` line; uid 501; all `0600`. The remove set and the M.1 `class=` set both equal the expected seven | = |
| Sessions under `state-*` may add entries; review them | none added: the only `session.json` files under `state-*` are the two above | = |
| Every other path is a `keep` line | 49 `keep` lines. They equal every M.1 path without `class=`, apart from `.` | = |
| `kept_secret_like` is `fetch-token.sh` only | `kept_secret_like fetch-token.sh` only. `m5-forward-key.pub` is skipped by design (`.pub`) | = |
| Removals are owner-only single-link files | all 7 are `0600`, uid 501. `record()` refuses `nlink != 1` | = |

The 49 keep lines:
- 17 files at the top level: `.lock`, `artifact-policy-b.json`,
  `artifact-policy.json`, `chain.json`, `empty.json`, `fetch-token.sh`,
  `m3-guest-known-hosts`, `m5-forward-key.pub`, `node-capacity.json`,
  `nonce-w3pppp`, `policy.json`, `project-quota.json`, `retire-w3pppp.json`,
  `role-operator.json`, `server-ca.pem`, `task-guest-ssh.conf`,
  `template.json`;
- the two `state-*` directories, each with its `.lock`;
- 15 `state-admin/request-operator-m5-20261204-*.json`: `capacity`,
  `cleanup`, `collect`, `enroll`, `policy-a`, `policy-b`, `policy`, `quota`,
  `r1-prepare`, `r1-transition`, `target-operator`, `template`,
  `user-operator`, `w3pppp-dispose` and `w3pppp-retire`;
- 13 `state-operator/request-*.json`: `m5-20261204-w3pppp-{create,suspend-1,resume-1}`,
  `m5-20261204-w5pppp-{suspend-2,resume-2,stop}`, the exec requests
  `exec-m5-20261204-w3pppp-meminfo` and `exec-m5-20261204-meminfo-2`, and
  the five probe/start execs `m5c-probe-09b5fbd5…`, `m5c-probe-40958951…`,
  `m5c-probe-8dcf134f…`, `m5c-probe-c8fdde72…`, `m5c-start-5a26757f…`.

That is 17 + 2 + 2 + 15 + 13 = 49 keep lines, plus `.` in M.1.

**Differences from M-D's list** (7 removes, 40 keeps):
- **Removes.** The same seven paths and classes. The sizes are M-D's
  (33, 33, 43, 44, 399), except that both session files are 244 B.
- **9 more keep lines.** W2⁗ ran on through W6 (I–K and the teardown),
  while W2‴ stopped at W5‴. The extra files are inputs and requests of the
  same kinds M-B and M-D kept:
  - top level: `empty.json`, new (`nonce-w3pppp` and `retire-w3pppp.json` take
    the place of M-D's `w3ppp` files);
  - `state-admin`: `cleanup` and `collect` (W6's K.2/K.3);
  - `state-operator`: the W5⁗ chain's `w5pppp-{suspend-2,resume-2,stop}`,
    `exec-…-meminfo-2` and two more `m5c-probe` execs.
- **Outside `private/`.** The same 9 names as M-D.
- **Why they are kept.** All of the keep lines are inputs, nonces, or the
  idempotency keys and request bodies of a CP that no longer runs. None
  matches a secret class, and none is `kept_secret_like` except
  `fetch-token.sh`. The runbook keeps them by design. These differences were
  listed in the M5-H9(c) question.

## M.3 apply (15:47:56Z)

The pre-apply re-check ran at 15:47:55Z–15:47:56Z, in the same script as
the apply (`m3-run.sh`, `m3-run.log`). It would have stopped before the
apply on any difference:
- `K` was clean at `0a5a35e7`, and the helper was `95ed3d54…`;
- `sha256(MS/plan.json)` was `ea37d82d…`, and the go-ahead names it;
- no `mac-apply.txt` existed;
- no process command line and no open file referenced the install;
- the M.1 re-run was byte-equal to `mac-observe-before.txt` (`cmp` through a
  process substitution, so no copy was written).

`apply --dir $P --state $MS --plan-sha256 ea37d82d41bb808b22af285a2a5638b9ee81ca6646f6c937332b66eb01258d32`
ran once and exited 0. There was no `refused:` line.

```
removed account-password admin.password absent_at_resume=false
removed bootstrap-token bootstrap.token absent_at_resume=false
removed forward-ssh-private-key m5-forward-key absent_at_resume=false
removed enrollment-ticket node.ticket absent_at_resume=false
removed account-password operator.password absent_at_resume=false
removed cli-session state-admin/session.json absent_at_resume=false
removed cli-session state-operator/session.json absent_at_resume=false
kept=49 receipt_sha256=8715d5a4ab72ea1e282806f8d1ed86f72ba00667322fcb692ddd45b8f6240817
```

- **The receipt.** `receipt_sha256` equals the sha256 of `MS/receipt.json`
  (`0600`, 4,334 B). Its `plan_sha256` is `ea37d82d…`, its `before_sha256`
  `415a0410…` and its `after_sha256` `423053a2…`. It lists 7 `removed` and
  49 `kept` paths. Its `overwrite` field reads
  `none: unlink only; APFS snapshots and backups are out of scope (see the runbook)`.
- **The journal.** `MS/steps` holds 14 records: an intent and a done for each
  removal.

## M.4 observe after (15:47:56Z)

Exit 0, 61 lines, **`secret_matches=0`**. A `diff` of M.1 against M.4 shows
exactly the seven removed `class=` lines and `secret_matches=7` → `0`. No
other line differs. The nine names outside `private/` are unchanged.

| Count | M.1 (before) | M.4 (after) |
| --- | --- | --- |
| lines | 68 | 61 |
| paths under `$P` (with `.`) | 57 | 50 |
| `secret_matches` | 7 | **0** |
| `outside_private_secret_like_count` | 9 | 9 |

## Snapshots, backups and FileVault (15:47:56Z)

| Observation | Command | Result |
| --- | --- | --- |
| APFS local snapshots | `tmutil listlocalsnapshots /` (exit 0) | `Snapshots for disk /:` with no entry: **no local snapshot** |
| Time Machine | `tmutil destinationinfo` (exit 0) | `tmutil: No destinations configured.`: **no backup destination** |
| FileVault | `fdesetup status` (exit 0) | `FileVault is On.` |

## Timeline (UTC, 6 December)

| Time | Step |
| --- | --- |
| 15:45:44 | part L passed; gate reopened |
| 15:46 | the precondition checks (directories, `grep`s with `private/` excluded, processes, open files, `stat` of `$P`) |
| 15:46:30 | M.1, M.2 |
| 15:46:30–15:46:59 | the scripted M.2 review; M5-H9(c) asked |
| 15:47:55–15:47:56 | M5-H9(c) received; pre-apply re-check passed (M.1 byte-equal) |
| 15:47:56 | M.3 apply; M.4 observe; the three Mac observations |

## What remains by design

- **APFS and Time Machine.** On APFS, unlink removes the name. The freed
  blocks stay in free space until they are reused. Local snapshots and Time
  Machine backups taken while the files existed would keep old copies.
  - At observation time there was no local snapshot and no Time Machine
    destination.
  - This does not cover backups made outside Time Machine, or snapshots made
    and deleted before 15:47Z.
- **FileVault** is on, so the free blocks and any such copy are encrypted at
  rest.
- **Out of scope.** Deleting snapshots or backups is outside this step
  (runbook).
- **Nothing authorizes.** The control is still that the removed passwords,
  token, ticket, sessions and forwarding key authorize nothing:
  - W6 revoked W2⁗'s node `4ba417f7…` (M5-H7);
  - r4 ([W6 report](m5-lab02-w6-2026-12-04.md)) removed its CP, its
    accounts (the forwarding account among them) and the lab image, and
    dropped its database and role after the dump;
  - part L removed the archived lab-side secrets.
- **Kept in `$P`.** The 49 kept paths:
  - the public key, `m3-guest-known-hosts`, `task-guest-ssh.conf` and
    `server-ca.pem`;
  - `fetch-token.sh`, a composed payload;
  - the JSON inputs, `nonce-w3pppp` and the `.lock` files;
  - the `request-*.json` records.
- **The rest of `install-20261204`.** Untouched, including
  `session-admin.json`, `session-operator.json` (expiry and user only),
  `enrollment-ticket.json`, `a1-2-before-ticket.txt` and `stage-ticket*`.
- **The purge state.** `m5-lab02-mac-purge-w6-20261206` keeps the plan,
  journal and receipt (`0700`/`0600`). Part M for `install-20261204` is
  one-run: do not run it again.
- **Nothing pending in M5-H9.** With this run, parts L and M have run for
  every bound teardown: `m-a`, `m-b`, `m-c`, `m-d` and `w6` (each has its
  part L and part M report in `docs/reports/`). The runbook's status lines
  are frozen and are not edited here.

## Notes

- **No copy scan.** M-A's part M added a copy scan beyond the runbook, at
  the coordinator's request. It read the secret values in-process and
  searched other roots for them. This run's rules forbid opening anything
  under `private/`, so no copy scan was run (as in M-B, M-C and M-D). The
  runbook does not require one. Whether a copy of a W2⁗ secret exists
  outside `$P` is therefore not checked here.
- **Where the outputs went.** The runbook's `$E` for part M is part L's
  evidence directory, as M-A used it. As for M-B, M-C and M-D, a new
  directory was used: `m5-lab02-mac-purge-w6-out-20261206`. That kept part
  L's directory, whose manifest was written at its close, unchanged. The
  `-out` suffix keeps the outputs apart from `MS`
  (`m5-lab02-mac-purge-w6-20261206`, the runbook's name). M-D could tell the
  two apart by `md` against `m-d`; `w6` has no hyphen to drop.
- **Redirect instead of `tee`.** The helper's outputs were written with `>`
  and shown on screen with every digest redacted. The operator's transcript
  therefore does not hold the removed files' digests. The same digests are in
  `mac-observe-before.txt` and `mac-plan.txt` in `E`, as the helper prints
  them. This report and the PR give no digest of a removed file.
- **Evidence modes.** The `mac-*` files were created `0600` (`umask 077` in
  the run script for M.3 and later; M.1 and M.2 ran in a `umask 077`
  subshell). The other small files were set to `0600` before the manifest
  was written.
- **A single re-check.** M-D's re-check stopped twice on the operator's own
  shells. To avoid that, this run built every path inside `m3-run.sh`, so
  the install's name was in no process argv except the check's own `grep`,
  and the re-check passed on its first run.
