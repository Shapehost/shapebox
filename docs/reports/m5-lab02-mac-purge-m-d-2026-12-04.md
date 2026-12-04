# M5-H9 purge, part M (Mac), for the M-D teardown (W2‴ install), 4 December

**Result: part M passed.** `mac-secret-purge.py` removed the seven operator
secret files of the W2‴ install from
`~/.local/share/agents-cloud-tools/m5-lab02-install-20261130/private` in one
apply:
- plan `3592e81569586f389c910eeab0daa423fa13385b457d888ef42729b020f32dec`;
- receipt `5bd4246cfad404a5f9c8871ea882dcfc4850076c5d1759c6b54fd2074560124a`;
- 7 files removed, each with `absent_at_resume=false`, and 40 paths kept;
- M.4: `secret_matches=0`. The M.1/M.4 diff contains exactly the seven
  removed lines and the count;
- no APFS local snapshot, no Time Machine destination, FileVault on.

The plan review held item by item. The coordinator gave M5-H9(c) naming the
reviewed `plan_sha256` (quoted below) before the apply ran.

This is REV_S5 step 8b, the Mac half of the m-d purge. Part L (lab02) passed
on 2026-12-03, gate reopened 23:59:08Z
([part L report](m5-lab02-purge-l-md-2026-12-03.md), #903, merged
`96321963`; `lab-m5-purge` `75e00db2…`, plan `c7d5249b…`, receipt
`8ddd9242…`, `secret_matches=0`).
- **Mac only.** Part M did not use lab02, the lab host, the parent, Colima,
  any VM or the gate. No SSH, QGA, Docker or gate write was made, and the
  lab gate file was not read or changed.
- **The live install was not modified.** `m5-lab02-install-20261204`, the
  W2⁗ install, got read-only access only, all of it outside its `private/`:
  - its file names (top level, `private/` skipped), the evidence manifest
    (`shasum -c` of its 252 rows, none under `private/`), `uploads.log`,
    `ids.txt`, `netns-d8.returned`, `seal.send.txt` and the two login-output
    files;
  - one `grep` for `install-20261130`, one for `install-2026112[127]` and
    one for the forwarding key's names, each with `private/` excluded;
  - a `stat` of its `private/` directory (mode, owner, mtime).

  Its `private/` was not opened, listed or hashed.
- **The private-folder rule.** The operator opened, read, listed or hashed
  nothing under any `private/`. The pinned helper's own
  `observe`/`plan`/`apply`/`observe` were the only access, plus `stat`s of
  the `private/` directories themselves (mode and owner). No copy scan was run
  (see Deviations).

The purge ran from 11:06:35Z (M.1) to 11:08:17Z (last observation). The
read-only precondition checks ran before 11:06:35Z.

## Decisions (verbatim)

From the runbook's [Human inputs](../runbooks/m5-lab02-installed-transition.md#human-inputs-1)
table (at `3a7b1650`), verbatim:

> | **M5-H9** | archive, then purge | given (22 November); quote it |
> | **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
> | **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
> | **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

- **M5-H9 (coordinator, 2026-11-22, under the user's delegation):** "archive,
  then purge" ([runbook](../runbooks/m5-lab02-installed-transition.md#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)).
- **M5-H9(a):** given for m-d part L and used there; see the
  [part L report](m5-lab02-purge-l-md-2026-12-03.md). For this Mac-only
  step, the window go-ahead was given by the coordinator, under the user's
  delegation, by launching the operator for REV_S5 step 8b ("m-d part M").
- **M5-H9(b):** given for m-d part L and used there. Part M does not use it.
- **M5-H9(c) (coordinator, 2026-12-04, under the user's delegation),
  given after the M.2 review, verbatim:**

  > Purge the Mac plan (Recommended). COORDINATOR M5-H9(c) GO-AHEAD (under
  > the user's delegation): purge the Mac plan
  > 3592e81569586f389c910eeab0daa423fa13385b457d888ef42729b020f32dec — once.
  > The 7 removals are the m-c form's secret set; the kept_secret_like
  > fetch-token.sh is accepted as in the M-C part M precedent (a script, not
  > a secret value); the 11 extra non-secret keep lines (W4‴/W5‴ inputs and
  > requests) and the a1-2-before-ticket.txt name difference outside
  > private/ are accepted. Re-check first; any change from the plan: stop
  > without applying. Record this verbatim.

  - This is the runbook's own form for (c): it names the reviewed
    `plan_sha256`.
  - The M.2 review held item by item (below) before the question was asked.
  - The pre-apply re-check that passed ran at **11:08:16Z–11:08:17Z**. Two
    earlier re-check attempts stopped before the apply on a fault in the
    check itself (see Deviations); nothing was applied by them.
  - The apply named
    **`--plan-sha256 3592e81569586f389c910eeab0daa423fa13385b457d888ef42729b020f32dec`**,
    once.

## Inputs

| Item | Value |
| --- | --- |
| Runbook | `docs/runbooks/m5-lab02-installed-transition.md` at `3a7b165023aff20f3fc8bab9c0a7b58b2a2371af` (the integration tip, #911's merge; file sha256 `88826a4b…`), sections [Part M: Mac](../runbooks/m5-lab02-installed-transition.md#part-m-mac-separate-after-part-l-passed) ("For M-D" and the M-D precondition), [M5-H9 for M-D](../runbooks/m5-lab02-installed-transition.md#m5-h9-for-m-d-the-m-d-purge-binding) item 9, and the REV_S5 order table row 8b ("**m-d part M** on the Mac, after W2⁗'s D.8 (the M5-H9(c) precondition)") |
| `K` | `~/.local/share/agents-cloud-tools/k-m5-md-partm-3a7b1650`: a new detached worktree of `3a7b1650`. That commit has the m-d binding merge `1127d764` (#889) and its pins merge `63e78fe0` (#892) as ancestors. `git status --porcelain --ignored` was empty at the start, after the pins test, and at the 11:08:16Z re-check |
| Helper | `$X9/mac-secret-purge.py` `95ed3d546d4250b65ce335ee1c5e47120081b45706b24d6eb58feb9886bb1903`. It equals the pin row (`scripts/lab/m5_lab02_purge/mac-secret-purge.py` (M5-H9, Mac)) at `3a7b1650`. It is unchanged since M-A, M-B and M-C: no commit after `3408a7d8` touches it. Part M builds nothing: the helper is a pinned script, and its sha256 is the hash the runbook requires on the Mac side. `test_m5_purge_pins.py`: 3 tests `OK` under `/usr/bin/python3 -I -B`. The helper ran as `/usr/bin/python3 -I` (Python 3.9.6) under `/bin/bash` |
| Part L tool (for reference) | `lab-m5-purge` `75e00db23d2732bb7ec870d86b893e69b961dcee903a189c1cc80986e0fb7f46` (`PURGE_SHA`, built twice from `1127d764`, pinned by #892 `63e78fe0`), as the pins section at `3a7b1650` records. Part L used it; part M does not run it |
| `$P` (`--dir`) | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261130/private` (W2‴'s `$I`, read by W2‴ through W5‴ and M-D). The directory and its parent are both `drwx------`, owned by uid 501, with no symlink on the path (the helper's `bound_dir` check) |
| `MS` (`--state`) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-m-d-20261204` (the runbook's `$TOOLS/m5-lab02-mac-purge-$T9-$DAY`, `T9=m-d`, `DAY=20261204`). It was absent before the run; plan created it `0700` |
| `E` (outputs) | `~/.local/share/agents-cloud-tools/m5-lab02-mac-purge-md-20261204/`: new, `0700`, in the m-c report's form (see Deviations) |

Evidence files in `E`. They hold names, modes, sizes, inodes and sha256 values
only, never contents; the ticket hash is withheld. All are `0600`.
`evidence-sha256.txt` (7 rows, `0600`,
`b85cffdb787ef556e40f02bcfaff4df41d70966d575b295498bf2e803aedfbca`) binds
them:

| File | SHA-256 | Lines |
| --- | --- | --- |
| `mac-observe-before.txt` (M.1) | `5aeecdb145b297f5459d5955a451ec9377f3c2b98a5c7a9b988bd8e5afc5533e` | 59 |
| `mac-plan.txt` (M.2) | `d107cd9741f89388278cf4222b428a832a9b697a636a742957847cd69c37d3ac` | 49 |
| `mac-apply.txt` (M.3) | `768a6721660f2d266223baddaee54ff11544436f7bfaf3cf9fbbb0595880e505` | 8 |
| `mac-observe-after.txt` (M.4) | `2e5a165df0017def53b804c03def2852b2852e5c7c83b65fd4d36f7c3c0c0bf0` | 52 |
| `mac-local-snapshots.txt` | `fa91885a018b8fce59510fca6a5f399acbcc02f38a9fd31f838b93eb0c45767b` | 1 |
| `mac-tm-destinations.txt` | `570e6068ef3b4e8712cc4a5eaaa9f4d026f471d55645af28ca3c648995523d6c` | 1 |
| `mac-filevault.txt` | `1e2f018956f2bdcb73fa4c14f05025d38203a83c1f61e7a388c867c4a367023b` | 1 |

The last three are byte-identical to M-C's (`cmp` against M-C's files), and
so to M-A's and M-B's: the same one-line outputs.

## Preconditions (M5-H9(c) for M-D), checked before 11:06:35Z, re-checked 11:08:16Z

The runbook's rule ("For M-D (the same rule; REV_S5 step 8b)") has three
items. The coordinator confirmed them in the M5-H9(c) answer ("All three
preconditions hold" was part of the question it approved). The operator's
evidence for each follows. None of it opened, listed or hashed anything under
a `private/`.

### 1. The REV_S5 reinstall's `$I` is new, and no later window reads `install-20261130`

| Check | Observed | |
| --- | --- | --- |
| W2⁗'s `$I` | `~/.local/share/agents-cloud-tools/m5-lab02-install-20261204` (`drwx------`, uid 501), per the W2⁗ report ([PR #914](https://github.com/ccycv/agents-cloud/pull/914), draft, branch `codex/m5-w2pppp-report`, read at head `3dcfa7b4`, while in progress; both quoted lines are unchanged in the merged report (`cac169d0`, head `2d624929`); Frozen inputs: "`I = E = ~/.local/share/agents-cloud-tools/m5-lab02-install-20261204/`, secrets under `$I/private` (new, empty at creation)"; "`DAY2⁗` `20261204` (≠ `20261120`, `20261122`, `20261127`, `20261130`)"). It is none of `install-20261121`, `-20261122`, `-20261127`, `-20261130` | = |
| Evidence directories | `$TOOLS` holds `m5-lab02-install-{20261121,20261122,20261127,20261130,20261204}`; the only one newer than `install-20261130` is W2⁗'s. No W3⁗ evidence directory exists yet | = |
| Files that mention `install-20261130` | `grep -rl --exclude-dir=private install-20261130` over `install-20261204` exited 1 (none). `grep -rlE 'install-2026112[127]'` likewise exited 1 | = |
| Running processes | no command line contains `install-20261130` (count 0 at 11:06Z, after the operator's own shells were accounted for, and 0 at the 11:08:16Z re-check, which had no exclusions; see Deviations) | = |
| Open files | `lsof -Fn` over all processes: no open file path contains `m5-lab02-install-20261130` (count 0, at both checks). This is a system-wide filter, not `lsof +D`, so nothing under `$P` was walked | = |

### 2. W2⁗'s D steps generated a fresh `m5-forward-key` and fresh `state-*/session.json`

From W2⁗'s evidence outside `private/` and the draft report, without opening
`private/`:

| Check | Observed | |
| --- | --- | --- |
| Evidence manifest | `install-20261204/evidence-sha256.txt`: 252 rows, `bc8fc994877123329c4f96610bf0ea2b5f201e79cc3cc6f052a1087d69b8a3dc` (read at 11:06Z, when the W2⁗ report was still in progress; unchanged at review, and the merged report records the same 252 rows and hash). 0 rows under `private/`; `shasum -c` passes on every row | = |
| Fresh `private/` | W2⁗ report: "secrets under `$I/private` (new, empty at creation)". `install-20261204/private` is `drwx------` uid 501, last modified 2026-12-04T11:01:02Z, within the W2⁗ window | = |
| Key generation and upload (D.2) | `uploads.log` line 4: `2026-12-04T10:58:23Z m5-forward-key.pub -> /opt/agents-cloud-lab/m5-install-bcc52486-20261204/m5-forward.pub` (92 B). W2⁗'s sealed lab copy (`seal.send.txt`) has sha256 `81654dfadcf577e37c60f36e6a550bc176ae3f75f30183fefef27385fcbb5619` | = |
| Not W2‴'s key | W2‴'s uploaded `.pub` was `aa259aac0fb09ff68ce4e48bafdc961c881933fc2706c7cd40140e16654c4d8b` ([W2‴ report](m5-lab02-w2ppp-2026-11-30.md), D.2). M.1's own line for the old `$P/m5-forward-key.pub` (printed by the helper) is `aa259aac…`. So the old `$P` holds W2‴'s key pair, and W2⁗'s `81654dfa…` is a different one. The merged W2⁗ report (D.2) gives the same `81654dfa…` as "a **new** key, generated in this window at 10:58:23Z" | = |
| Logins (D.4) | The login outputs beside `private/`, `install-20261204/session-{admin,operator}.json` (keys `expires_at` and `user` only, no cookie or CSRF), read `2026-12-04T23:00:01.053663Z` and `…23:00:13.180591Z`. W2‴'s, in `install-20261130`, read `2026-12-01T03:38:27.720809Z` and `…03:38:35.118437Z`. These are new sessions from new logins, not copies | = |
| D.7/D.8 done | `install-20261204/ids.txt`: `NODE=4ba417f76dbd9104c07deb8793d80490`, `READY_AT=2026-12-04T11:01:15Z`. The ticket upload (`uploads.log`, `2026-12-04T11:00:26Z node.ticket`, 44 B) is W2⁗'s own. The D.8 `/run/netns` guard returned at `2026-12-04T11:01:30Z` (`netns-d8.returned`). As stated in the operator's brief: "W2⁗ PASSED (node 4ba417f7 Ready 2026-12-04T11:01:15Z, D.8 done, new evidence dir m5-lab02-install-20261204 with its own key/sessions/ticket)" | = |

### 3. m-d part L passed with `secret_matches=0`

[Part L report](m5-lab02-purge-l-md-2026-12-03.md) (#903, merged as
`96321963`): "**Result: part L passed.**" and "The independent observation
after the apply reads `secret_matches=0`." The plan was `c7d5249b…` and the
receipt `8ddd9242…`; the gate reopened at 2026-12-03T23:59:08Z. **=**

## M.1 observe before (11:06:35Z; byte-equal re-run at 11:08:17Z)

Exit 0, 59 lines, **`secret_matches=7`**. The seven `class=` lines are
exactly the runbook's seven kinds, all `file 501 0600`:

| Class | Path | Size |
| --- | --- | --- |
| `account-password` | `admin.password` | 33 |
| `account-password` | `operator.password` | 33 |
| `bootstrap-token` | `bootstrap.token` | 43 |
| `enrollment-ticket` | `node.ticket` | 44 (hash `withheld`) |
| `forward-ssh-private-key` | `m5-forward-key` | 399 |
| `cli-session` | `state-admin/session.json` | 243 |
| `cli-session` | `state-operator/session.json` | 244 |

**Every other path is a plain file or directory.** All are `0600` files or
`0700` directories, uid 501 (checked by script). There is no symlink,
special file or hardlink (the helper refuses all three). W3‴–W5‴'s and
M-D's sessions added no `session.json` under `state-*` beyond the two above.

**Outside `private/`.** The helper prints names only for the rest of the
evidence directory: `outside_private_secret_like_count=9`. The nine names
are `a1-2-before-ticket.txt`, `enrollment-ticket.json`,
`session-admin.json`, `session-operator.json`, `stage-ticket` (a directory),
`stage-ticket.returned`, `stage-ticket.send.txt`, `stage-ticket.sent` and
`stage-ticket.sh`. The runbook classes these as expected and kept: the CLI's
metadata, the login output (expiry and user only), the QGA staging send and
its records, and W2‴'s A.1 observation taken right before D.5's ticket.

## M.2 plan and review (11:06:35Z)

Exit 0. **`plan_sha256=3592e81569586f389c910eeab0daa423fa13385b457d888ef42729b020f32dec`
`removals=7`**. This equals the sha256 of `MS/plan.json` (`0600`, 11,051 B).

The `remove` lines (names; the helper prints each one's sha256, withheld for
the ticket):

```
remove account-password admin.password mode=0600 size=33 ino=585364515 sha256=…
remove bootstrap-token bootstrap.token mode=0600 size=43 ino=585364107 sha256=…
remove forward-ssh-private-key m5-forward-key mode=0600 size=399 ino=585356664 sha256=…
remove enrollment-ticket node.ticket mode=0600 size=44 ino=585371464 sha256=withheld
remove account-password operator.password mode=0600 size=33 ino=585364518 sha256=…
remove cli-session state-admin/session.json mode=0600 size=243 ino=594274814 sha256=…
remove cli-session state-operator/session.json mode=0600 size=244 ino=589076650 sha256=…
```

| Review item (runbook, and the coordinator's brief) | Plan | |
| --- | --- | --- |
| The `remove` lines are exactly the expected kinds: `admin.password`, `operator.password`, `bootstrap.token`, `node.ticket`, `m5-forward-key`, `state-admin/session.json`, `state-operator/session.json` | 7 `remove` lines. A script compared each line's class, mode and size with its M.1 `class=` line: all equal. The remove set and the M.1 `class=` set both equal the expected seven | = |
| Sessions under `state-*` may add entries; review them | none added: the only `session.json` files under `state-*` are the two above | = |
| Every other path is a `keep` line | 40 `keep` lines. A script found them equal to every M.1 path without `class=`, apart from `.` | = |
| `kept_secret_like` is `fetch-token.sh` only | `kept_secret_like fetch-token.sh` only. `m5-forward-key.pub` is skipped by design (`.pub`) | = |
| Removals are owner-only single-link files | all 7 are `0600`, uid 501. `record()` refuses `nlink != 1` | = |

The 40 keep lines:
- 16 files at the top level: `.lock`, `artifact-policy-b.json`,
  `artifact-policy.json`, `chain.json`, `fetch-token.sh`,
  `m3-guest-known-hosts`, `m5-forward-key.pub`, `node-capacity.json`,
  `nonce-w3ppp`, `policy.json`, `project-quota.json`, `retire-w3ppp.json`,
  `role-operator.json`, `server-ca.pem`, `task-guest-ssh.conf`,
  `template.json`;
- the two `state-*` directories, each with its `.lock`;
- 13 `state-admin/request-*.json`: the `m5-20261130` requests `capacity`,
  `enroll`, `policy-a`, `policy-b`, `policy`, `quota`, `r1-prepare`,
  `r1-transition`, `target-operator`, `template`, `user-operator`,
  `w3ppp-dispose` and `w3ppp-retire`;
- 7 `state-operator/request-*.json`: `w3ppp-create`, `w3ppp-suspend-1`,
  `w3ppp-resume-1`, `exec-m5-20261130-w3ppp-meminfo`, and the exec requests
  `m5c-probe-4339f913…`, `m5c-probe-92be8e73…` and `m5c-start-7773f6ec…`.

That is 16 + 2 + 2 + 13 + 7 = 40 keep lines, plus `.` in M.1.
The operator's M5-H9(c) summary to the coordinator said "14 top-level
files" and "8 `state-operator` requests". Those were miscounts in the summary
text; the names it listed were complete and correct, and the total of 40 was
right.

**Deviations from M-C's list.** M-C had 7 removes and 29 keeps; M-B had 7
and 38, and M-A 7 and 42.
- **Removes:** the same seven paths and classes, at the same sizes as M-C's
  and M-B's (33, 33, 43, 44, 399, 243/244, 244/243 B: the two session files
  have the same two sizes, with admin and operator swapped).
- **11 more keep lines than M-C.** W2‴ ran through W5‴ (I.5) before M-D,
  while M-C's install stopped at W3″. The extra files are W3‴'s retire input
  and W4‴/W5‴'s policy and transition inputs and requests, the same kinds
  M-B kept:
  - top level: `artifact-policy-b.json`, `chain.json`, `policy.json`,
    `retire-w3ppp.json` (and `nonce-w3ppp` in place of M-C's `nonce-w3pp`);
  - `state-admin`: `policy-b`, `policy`, `r1-prepare`, `r1-transition`,
    `w3ppp-dispose`, `w3ppp-retire`;
  - `state-operator`: `w3ppp-resume-1`.
- **Outside `private/`:** the same 9 kinds as M-C. W2‴'s A.1 file is
  `a1-2-before-ticket.txt`, where W2″'s was `a1-r3-2-before-ticket.txt`
  (W2″ ran as r3). It is outside `$P`: the helper lists it by name and never
  touches it.
- **Why they are kept.** All of the keep lines are inputs, nonces, or the
  idempotency keys and request bodies of a CP that no longer runs. None
  matches a secret class, and none is `kept_secret_like` except
  `fetch-token.sh`. The runbook keeps them by design. The coordinator's
  M5-H9(c) accepted these differences explicitly.

## M.3 apply (11:08:17Z)

The pre-apply re-check ran at 11:08:16Z–11:08:17Z, as one script that would
have stopped before the apply on any difference:
- `K` was clean at `3a7b1650`, and the helper was `95ed3d54…`;
- `sha256(MS/plan.json)` was `3592e815…`;
- no process command line and no open file referenced `install-20261130`;
- the M.1 re-run was byte-equal to `mac-observe-before.txt` (`cmp` through a
  process substitution, so no copy was written).

`apply --dir $P --state $MS --plan-sha256 3592e81569586f389c910eeab0daa423fa13385b457d888ef42729b020f32dec`
ran once and exited 0. There was no `refused:` line.

```
removed account-password admin.password absent_at_resume=false
removed bootstrap-token bootstrap.token absent_at_resume=false
removed forward-ssh-private-key m5-forward-key absent_at_resume=false
removed enrollment-ticket node.ticket absent_at_resume=false
removed account-password operator.password absent_at_resume=false
removed cli-session state-admin/session.json absent_at_resume=false
removed cli-session state-operator/session.json absent_at_resume=false
kept=40 receipt_sha256=5bd4246cfad404a5f9c8871ea882dcfc4850076c5d1759c6b54fd2074560124a
```

- **The receipt.** `receipt_sha256` equals the sha256 of `MS/receipt.json`
  (`0600`, 3,833 B). Its `plan_sha256` is `3592e815…`, its `before_sha256`
  `415704c7…` and its `after_sha256` `3b08012a…`. It lists 7 `removed` and
  40 `kept` paths. Its `overwrite` field reads
  `none: unlink only; APFS snapshots and backups are out of scope (see the runbook)`.
- **The journal.** `MS/steps` holds 14 records: an intent and a done for each
  removal, `000`–`006`.

## M.4 observe after (11:08:17Z)

Exit 0, 52 lines, **`secret_matches=0`**. A `diff` of M.1 against M.4 shows
exactly the seven removed `class=` lines and `secret_matches=7` → `0`. No
other line differs. The nine names outside `private/` are unchanged.

| Count | M.1 (before) | M.4 (after) |
| --- | --- | --- |
| lines | 59 | 52 |
| paths under `$P` (with `.`) | 48 | 41 |
| `secret_matches` | 7 | **0** |
| `outside_private_secret_like_count` | 9 | 9 |

## Snapshots, backups and FileVault (11:08:17Z)

| Observation | Command | Result |
| --- | --- | --- |
| APFS local snapshots | `tmutil listlocalsnapshots /` (exit 0) | `Snapshots for disk /:` with no entry: **no local snapshot** |
| Time Machine | `tmutil destinationinfo` (exit 0) | `tmutil: No destinations configured.`: **no backup destination** |
| FileVault | `fdesetup status` (exit 0) | `FileVault is On.` |

## Timeline (UTC, 4 December)

| Time | Step |
| --- | --- |
| before 11:05:51 | runbook (step 8b, part M, the M-D precondition, the m-d binding item 9) and the M-C and M-B templates read at `3a7b1650` |
| 11:05:51 | `K` worktree created at `3a7b1650`; helper pin and `test_m5_purge_pins.py` checked |
| 11:05:58–11:06:35 | the preconditions: W2⁗ draft report (#914 head `3dcfa7b4`), the W2⁗ names, manifest and `shasum -c`, `uploads.log`, `seal.send.txt`, `ids.txt`, `netns-d8.returned`, the login-output expiries, the reference `grep`s, process and open-file checks, the part L report |
| 11:06:35 | M.1, M.2 |
| 11:06–11:07 | the scripted M.2 review; the plan sent to the coordinator, and M5-H9(c) received |
| 11:07:37, 11:07:54 | two re-check attempts stopped at the process check before the apply (the operator's own shells; see Deviations) |
| 11:08:16–11:08:17 | pre-apply re-check passed (M.1 byte-equal) |
| 11:08:17 | M.3 apply; M.4 observe; the three Mac observations |

## What remains by design

- **APFS and Time Machine.** On APFS, unlink removes the name. The freed
  blocks stay in free space until they are reused. Local snapshots and Time
  Machine backups taken while the files existed would keep old copies.
  - At observation time there was no local snapshot and no Time Machine
    destination.
  - This does not cover backups made outside Time Machine, or snapshots made
    and deleted before 11:08Z.
- **FileVault** is on, so the free blocks and any such copy are encrypted at
  rest.
- **Out of scope.** Deleting snapshots or backups is outside this step
  (runbook).
- **Nothing authorizes.** The control is still that the removed passwords,
  token, ticket, sessions and forwarding key authorize nothing. The M-D
  teardown revoked W2‴'s node `e3165992…` once, and r4
  ([M-D report](m5-lab02-md-2026-12-01.md)) removed its CP, its accounts
  (the forwarding account among them) and the lab image, and dropped its
  database and role after the dump. Part L removed the archived lab-side
  secrets.
- **Kept in `$P`.** The 40 kept paths:
  - the public key, `m3-guest-known-hosts`, `task-guest-ssh.conf` and
    `server-ca.pem`;
  - `fetch-token.sh`, a composed payload;
  - the JSON inputs, `nonce-w3ppp` and the `.lock` files;
  - the `request-*.json` records.
- **The rest of `install-20261130`.** Untouched, including
  `session-admin.json`, `session-operator.json` (expiry and user only),
  `enrollment-ticket.json`, `a1-2-before-ticket.txt` and `stage-ticket*`.
- **The purge state.** `m5-lab02-mac-purge-m-d-20261204` keeps the plan,
  journal and receipt (`0700`/`0600`). Part M for `install-20261130` is
  one-run: do not run it again.
- **Still pending.** Step 15, the W6 purge: part L (`TEARDOWN=w6`), then part
  M on `m5-lab02-install-20261204/private` after M.6. That directory is live
  (W2⁗ onward) and was not touched.

## Deviations and notes

- **The process check stopped the re-check twice on the operator's own
  shells; nothing was applied by either attempt.**
  - At 11:07:37Z the check stopped with `procs 1`. At 11:07:54Z, after the
    outer shell's literal path was removed, it stopped with `procs 2`.
  - A read-only diagnosis then showed the only match was the re-check's own
    `/bin/bash -s`: `$P` was in its argv, and the `$(…)` subshell running
    `ps` had the same command line. The count without that argument was 0.
  - The re-check that passed received every path through the environment,
    which `ps -o command` does not show. Its process check had **no**
    exclusions: any match would have been a real outside process.
  - In both stopped attempts the script exited at that check. That was after
    the `K`, helper and `plan.json` checks and before the M.1 re-run and the
    apply. No `mac-apply.txt` existed afterwards, and the M.1 re-run before
    the passing apply was byte-equal. The plan did not change, so the
    go-ahead's "any change from the plan: stop" did not apply.
  - The 11:06Z pre-check counted 2 such matches. The operator identified
    them as its own shell, whose command line held the path, and found none
    once that was excluded.
- **No copy scan.** M-A's part M added a copy scan beyond the runbook, at the
  coordinator's request. It read the secret values in-process and searched
  other roots for them. This run's rule forbids opening anything under
  `private/`, so no copy scan was run (as in M-B and M-C). The runbook does
  not require one. Whether a copy of a W2‴ secret exists outside `$P` is
  therefore not checked here.
- **Where the outputs went.** The runbook's `$E` for part M is part L's
  evidence directory (`m5-lab02-secret-purge-$T9-$DAY`), as M-A used it. As
  for M-B and M-C, a new directory was used: `m5-lab02-mac-purge-md-20261204`.
  The seven `mac-*` files are there. It is a separate directory from `MS`
  (`m5-lab02-mac-purge-m-d-20261204`, the runbook's name).
- **Evidence modes.** `tee`'s replacement (`>`) created the `mac-*` files
  `0644` inside the `0700` directory `E`. After the run they were set to
  `0600`. Their contents did not change: the manifest, written before, still
  verifies (7 `OK`).
- **Redirect instead of `tee`.** The helper's outputs were written with `>`
  and shown on screen with the per-file sha256 column redacted. The
  operator's transcript therefore does not hold the removed files' digests
  (unlike M-B and M-C, which record that the digests showed). The same
  digests are in `mac-observe-before.txt` and `mac-plan.txt` in `E`, as the
  helper prints them. This report and the PR give no digest of a removed
  file. The only `$P` digest given is the kept `.pub`'s (`aa259aac…`, a
  public key).
- **`K` at the integration tip.** `K` is `3a7b1650` (#911's merge), a
  descendant of the m-d binding merge `1127d764` and its pins merge
  `63e78fe0`. The helper equals the pin row there, and its bytes are those
  M-A, M-B and M-C ran.
- **Pins test with `-B`.** `test_m5_purge_pins.py` ran as
  `/usr/bin/python3 -I -B` so that it wrote no `__pycache__` into `K`; `K`
  stayed empty under `git status --porcelain --ignored`.
- **Report path.** This is the path the coordinator named. The runbook's
  default is `m5-lab02-secret-purge-<teardown>-<DAY>.md`, and it allows a
  coordinator-named path.
- **The W2⁗ report was a draft when read.** #914 was read at head
  `3dcfa7b4`, while still "in progress": its D-step sections were not yet
  written. The fresh-key and fresh-session evidence therefore comes from
  W2⁗'s evidence files outside `private/` (`uploads.log`, `seal.send.txt`,
  `ids.txt`, `netns-d8.returned` and the login outputs) and from the
  coordinator's statement in the operator's brief that W2⁗ passed, more than
  from report text. The W2⁗ manifest was read at 252 rows (`bc8fc994…`) and
  may grow as that report is finished.
  - At review (rv917), #914 was merged as `cac169d0` (head `2d624929`).
    The lines quoted above are unchanged there. Its D.2 gives the uploaded
    `m5-forward.pub` as `81654dfa…`, a new key. Its next-steps list says
    the step 8b M5-H9(c) precondition holds. The manifest is still 252
    rows, `bc8fc994…`.
  - W3⁗ ran after part M, in its own new evidence directory
    `m5-lab02-w3pppp-20261204` (no `private/`). At review, a
    `grep -rl install-20261130` over it found nothing.
- **No caffeinate, gate or lab step.** Part M is Mac-only. It took 102 s from
  M.1 to the last observation, including the coordinator's review.
