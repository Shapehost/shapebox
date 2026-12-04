# Empty `ip -j netns list` and the REV_S5 windows (2026-12-04)

**Question.** `PersistentNetwork.namespacePresent` parses `ip -j netns list` as JSON
and refuses (`ErrRecoveryRequired`) when the parse fails. iproute2 can print nothing
at all, and `VerifyGone` then refuses. The bug has been in the code unchanged since
`1b9c8011`. It is in `REV_S5` (`209328d6`, frozen) and was on
`codex/network-retention-integration` until this PR. Can a REV_S5 window step on
lab02 (W2⁗–W6) call `namespacePresent` while the listing is empty?

**Verdict: (a), it cannot happen in the planned windows.** This holds as long as
lab02 stays on one boot for the whole cycle, which step 7 already requires. There is
one unplanned exception, and it fails closed: a qualification fence before W2⁗'s first
qualification lane (below). The least disruptive guard does not change REV_S5. It is a
read-only operator check that `/run/netns` exists, run as root (below). The 0-byte lab02
reading is explained by lab02's new boot `629495c4` ([below](#the-0-byte-reading-on-lab02)).
That boot needs step 7's coordinator review in any case.

## 1. When the listing is empty

iproute2 6.1.0's `netns_list` (`ip/ipnetns.c`) works like this:
- It calls `opendir("/run/netns")`. If that fails, it returns 0 and prints nothing.
- Only when the directory opens does it call `new_json_obj` and `delete_json_obj`. So a
  directory that exists but is empty prints `[]` and a newline.

So **0 bytes with exit 0 means `/run/netns` could not be opened.** Either it is
absent, or the caller is not allowed to open it. Zero *namespaces* is not the trigger:
an existing, empty directory parses as `[]`, as it always did.

How the directory is created and removed:
- `ip netns add` creates `/run/netns` (`create_netns_dir`, `mkdir`, then a shared bind
  mount of the directory onto itself).
- `ip netns delete` only calls `umount2` and `unlink` on `/run/netns/<name>`. Nothing in
  iproute2 removes the directory.
- The product only reads it:
  - `os.Open` / `os.ReadDir` / `Lstat` in `qualification_lane_linux.go:38`,
    `forwarding_runtime_linux.go:55`, `persistent_delete_linux.go:15` and
    `fence.go:114`;
  - the namespace files through `ip netns add|delete`.
- r4 (`internal/m3teardown`) and d03teardown also only read it (`host_linux.go:292`,
  where absent reads as none). r4's spec has no `/run/netns` path to remove.
- `/run` is tmpfs, so **only a reboot clears `/run/netns`**.

The helper creates it under `UMask=0077`, as `root` with `Group=61002`
(`serviceinstall/units.go:63-68` at `209328d6`). So the directory is `0700 root:61002`.
That fits W2/W2′ listing `/run/netns` in `run_gid_61002`.

The disposable `nsp-priv` container (golang:1.27.3 with `--privileged`, iproute2
6.15.0, whose `netns_list` is the same code) shows the same behaviour:

| State | `ip -j netns list` (rc 0, stderr empty) |
| --- | --- |
| `/run/netns` absent (container start, and after `rmdir`) | 0 bytes |
| after D3's own `ip netns add` and `delete` (directory kept) | `[]\n` |
| one namespace (`ip netns add nspprobe`) | `[{"name":"nspprobe"}]\n` |
| after `ip netns delete nspprobe` | `[]\n` (directory kept) |

This matches the G12 delta review's open item ([m5-rev-s5-g12-delta-2026-12-03.md](m5-rev-s5-g12-delta-2026-12-03.md#open-item-does-not-block-the-freeze-namespacepresent-on-lab02s-iproute2)),
and it refines it: the empty output means "no `/run/netns`", not "no namespace".

## 2. Who calls `namespacePresent` in REV_S5, and what runs before it

`namespacePresent` (`network_pool_linux.go:971` at `209328d6`) has two callers:
- `verifyGoneLocked` (`:1050`), reached through `VerifyGone` (`:1080`) and through
  `Close` on a released network (`:1096`);
- `Close` on an unreleased network (`:1104`). That path is reached only after `Setup`,
  so after the owner's `ip netns add`.

These are the `VerifyGone` callers at `209328d6`, and what comes before each on the
same boot:

| Caller | When it runs | `ip netns add` earlier on the same boot? |
| --- | --- | --- |
| `runner_linux.go:134`: qualification or smoke lane cleanup | after the lane's own `netns add` (`:206`) | **yes, always**: the lane's own |
| `persistent_linux.go:565`: `persistentSession.Stop` (suspend `CheckpointExit`, stop, shutdown) | after the session's `netns add` (`:251`) and `netns delete` (`:555`) | **yes**: the session's own; a recovered session's add happened on the same boot |
| `checkpoint_resume_retirement_linux.go:753`: F.4 retirement of the claimed, never-launched resume | W3⁗ F.4 | yes: D.7's lanes and E.1's machine |
| `checkpoint_transition_launch_fence_linux.go:85`, `checkpoint_transition_never_linux.go:639`, `persistent_unspawned_linux.go:310`: transition fences and never-launched or unspawned settlement | W5⁗ I.5–K, and their recoveries | yes: D.7, E.1 and the source machine |
| `qualification_lane_linux.go:31`: `qualificationFenceResidue` (helper `FenceQualification`) | only when the node fences a challenge it marked started but has no helper receipt for (`nodeclient/recovery.go:117-121`), and that runs only from the operator command `node-agent qualification-recover` (`cmd/node-agent/main.go:409-410`), never on its own | **not necessarily**: see [§4](#4-the-one-exception-and-the-guard) |

`qualificationIdleResidue` and the forwarding drain verifier read `/run/netns`
directly, and treat an absent directory as empty. They never parse `ip` output.

## 3. The window sequence

- **W2⁗ (D).** This is a fresh install on the existing boot. If `/run/netns` is absent at
  D.1 (a fresh boot, as at W2‴), the helper's first `ip netns add` is D.7's first
  qualification lane. That lane creates the directory before its own `VerifyGone`. The
  lane is the first caller of `VerifyGone` in the window, so nothing before it reads an
  empty listing.
- **W3⁗ (E–G), W4⁗ (H), W5⁗ (I–K), W6 (r4).** Every call comes after D.7 on the same
  boot. So `/run/netns` exists, and the listing is at least `[]`. That includes:
  - E.4's `Stop`, which deletes the only namespace and then calls `VerifyGone` with zero
    namespaces;
  - F.4's retirement;
  - I.5's CKP-107/108 settlement;
  - K.1's suspend;
  - the helper restarts at H.2 and at r4's 02.

  r4 reads `/run/netns` without `ip`.

**REV_S4 evidence for the same sequence.** Between `1931f0d5` and `209328d6` the
network code differs only by error wrapping (`withHostDetail`,
`boundedCommandFailure`). REV_S5 adds one `VerifyGone` caller that REV_S4 did not
have: CKP-108's unspawned settlement (`settleUnspawnedBoot → settleUnspawned →
persistent_unspawned_linux.go:310`). It runs only after the guarded boot's own
`netns add` (`persistent_linux.go:251`, before `recordUnspawned` at `:299`), so the
argument above covers it, but no REV_S4 window exercised it. The evidence:
- **W2‴ started on a boot with no `/run/netns`.**
  - Boot `c1613882…` came from the accepted 29 November reboot.
  - Before W2‴, only the M-C teardown ran on that boot, and it never started the
    helper (MC-R.1: node, helper and network "never started").
  - W2‴'s D.1 read `run_gid_61002=[]`. That list held `/run/netns` on the earlier boots.
  - **D.7 still qualified.** The first challenge was accepted at 15:39:40Z
    ([W2‴](m5-lab02-w2ppp-2026-11-30.md)).
- **W3‴ E.4's suspend passed** with exactly one `checkpoint_suspend … outcome=success`
  ([W3‴](m5-lab02-w3ppp-2026-11-30.md)).
  - That `Stop` deleted the machine's namespace. It was the only managed one: M-D later
    shows `other_managed=0` beside the staged namespace, so the suspended source keeps
    none. Then `VerifyGone` ran.
  - So zero namespaces with the directory present passed on lab02.
- **W3‴ F.4 (retirement) passed.** So did W3′'s, on an earlier boot.
- No REV_S4 window ever ran a `namespacePresent` caller with `/run/netns` absent.
  Every one came after D.7's lane on the same boot.

## 4. The one exception, and the guard

**The exception.** `/run/netns` must be absent, and the node must restart while it holds
a *started* first qualification challenge, before the helper's runner reached
`ip netns add`. Even then the node does not fence on its own: after a restart,
`qualify` asks the helper for the same challenge's smoke again
(`nodeclient/qualification.go`), and a lane reaches `VerifyGone` only after its own
`netns add`. Only the operator command `node-agent qualification-recover`
(`cmd/node-agent/main.go:409-410` → `RecoverQualification`) asks the helper for a
fence, and then `qualificationFenceResidue → VerifyGone` refuses on the 0-byte
listing. No window runs that command; it has no reviewed payload
([REV_S review](../runbooks/m5-rev-s-review.md)).

The effect fails closed:
- the fence is refused;
- the node's qualification recovery stays blocked, and the node is not Ready;
- D.7 stops.

Nothing is deleted or adopted. The same exposure would come back after any lab02
reboot inside the cycle. That reboot is excluded by step 7 and by "never reboot
lab02". After such a reboot, a recovery path (an unspawned record, a never-launched
resume) can run before the first lane.

**Proposed guard (operator-only, no REV_S5 change).** For the coordinator to decide:
1. **Before W2⁗:** the step 7 review of boot `629495c4` ([below](#the-0-byte-reading-on-lab02)).
   A `/run/netns` absent at W2⁗'s D.1 is then expected, as at W2‴. Read it at D.1
   with the same root `stat` (item 2), before the install. Expect it to fail with
   `No such file or directory`. If the directory already exists at D.1, stop and ask:
   something other than the helper created it on this boot, and the value item 2
   expects no longer follows.
2. **W2⁗:** after D.7 (node Ready), and again at D.8, run a read-only
   `stat -c '%F %a %u:%g' /run/netns` **as root** on lab02. Use whatever root
   read-only channel the window already uses (QGA). Expect exactly `directory 700 0:61002`.
   Record it in the window report. If it is absent or anything else after D.7, stop: the
   lane did not do what this analysis says.
   Why that value: iproute2's `create_netns_dir` calls `mkdir("/var/run/netns", 0755)`,
   and the helper's `UMask=0077` makes that `0700`. The helper runs as `User=root` and
   `Group=61002` (`serviceinstall/units.go:63-68`), so the owner is `0` and the group is
   `61002`; `/run` is not set-group-ID. The later self bind-mount does not change the
   directory's mode or owner.
3. **A of W3⁗, W4⁗, W5⁗ and W6:** run the same `stat`, plus the boot ID the A
   checks already read. If `/run/netns` is absent or the line differs, stop before any
   state-changing step and escalate. Never `mkdir` it by hand: that is an edit to lab02 to fit.
4. **No D.7 restart rule is needed beyond the existing one.** A node restart during
   D.7 is already a stop.

`ip -j netns list` is **not** a good observer for this. As any non-root user it also
prints 0 bytes with exit 0 (EACCES on the `0700` directory; group 61002 has no access
either), so a 0-byte answer cannot tell "absent" from "not readable". The helper runs
`ip` as root with a full capability set (its unit sets no `CapabilityBoundingSet`), so
on lab02 the product's own 0-byte reading means absent.

## The 0-byte reading on lab02

The coordinator saw `ip -j netns list` print 0 bytes with exit 0 on lab02 (iproute2
6.1.0). By §1, `/run/netns` was then absent or could not be opened.

On boot `c1613882…` that would be unexpected:
- W2‴'s D.7 created the directory there on 30 November;
- W3‴–W5‴ and M-D used namespaces on that boot (M-D.1:
  `ac-persistent-8f6031a3… present=yes`);
- nothing in the product, in r4 or in iproute2 removes it.

**But lab02 is no longer on that boot.** The gate line of 2026-12-03T23:59:08Z
(m-d part L PASS) names **lab02 boot `629495c4`**. The reading therefore fits:
- a new boot, with tmpfs `/run` and no `/run/netns`, before any helper ran;
- M-D removed the install, so no helper can run until W2⁗.

This is the state W2‴ started from on `c1613882…`, so the verdict holds:
- W2⁗'s D.7 lane creates the directory before the first parse;
- the exception in §4 is the only exposure;
- §4's guard covers it.

Two things stay with the coordinator:
- step 7's boot condition (`c1613882…`, "a reboot needs a new coordinator review")
  now needs that review for `629495c4` (review rv906: the coordinator's written boot
  acceptance of 2026-12-03/04 accepts `629495c4` for the REV_S5 windows W1⁗–W6, so
  this is done);
- §4's guard should be adopted with it.

If the 0-byte reading was not taken as root, it says nothing about the directory either
way (EACCES also prints 0 bytes).

## 5. Runs

These runs are on the lab host, against commit `801cc4d6` (the fix and the tests on base
`2de2b60b`). The base then moved by two docs files only (#891, #904), which were merged
in afterwards.

- **`nsp-priv`.** This was the one authorized `--privileged` container. It was removed
  afterwards. `/run/netns` was absent (0 bytes) until D3. It ran
  `scripts/ci/privileged-transition-guard.sh` with each step below:
  - **The fix:** `TestPoolNetnsList*`, `TestPoolVerifyGoneWithNoNamedNamespace` and the
    two rv888 tests pass.
  - **The base parse restored:** the fix's empty check was disabled, with real `ip`.
    `TestTransitionUnspawnedRecordOnlyRefusesUnreleasedAllocation` fails at its
    settlement after the release, with `smoke recovery required`. This reproduces the
    bug (rv888 needed a dummy namespace for that test).
  - **rv888 M10:** killed. The test fails with "a record-only launch settled beside its
    unreleased allocation".
  - **rv888 M08:** killed (`helper-start-ticks`).
  - **D3** `TestTransitionSpawnGuardRefusalSettlesOnRealBoot`: passes, 5/5 subtests.
- **`nsp-fmtvet`:** gofmt clean, `go vet ./internal/hostruntime/` clean, and
  `hostruntime-chunks.sh check` reports `partition OK` (1127 tests).
- **`nsp-hr-reboot`** (the group of the rv888 tests and of `TestRebootInventory*`): `ok`
  in 1998 s.
- **`nsp-hr-rest`** (the group of `TestPool*`, `TestQualification*`, `TestRestore*` and
  the new tests): everything passes except two **base** failures:
  - `TestOwnerLocksApplyRebootRecoveryFence` and
    `TestOwnerLockGuardRejectsUnfencedPrimitives` fail. BRW-80's
    `guestfilestream/engine_linux.go:Engine.open` (`f7b97699` and later) takes a lock
    that `reboot_fence_coverage_test.go`'s `nonOwnerLockSites` does not classify. The
    list still names `Engine.enter`.
  - The same two files are unchanged at `2de2b60b` and at the current base tip. This
    PR does not touch them.
- **Mutation pass (`nsp-mut2`)** on the fix. Narrow set: the new tests. Wide set:
  `TestPool*`, `TestPersistentNetwork*`, `TestRestoreN*`, `TestQualification*` (without
  the history long-runs), `TestStaged*`, `TestReleased*`, `TestRebootInventory*`,
  `TestTransitionUnspawned*` and others. Both baselines pass. **9 valid mutants,
  9 killed, 0 survived.**
  - N01: the empty check removed.
  - N03: a JSON `null` accepted.
  - N04: malformed output accepted.
  - N05: the target not recognised.
  - N06: a parse error swallowed.
  - N07: a failed command read as absent.
  - N08: short JSON read as empty.
  - N09: the entries dropped.
  - N10: an existing namespace not inspected.
  - N02 (`len(raw) == 0`, which makes the `bytes` import unused) is **invalid
    [build failed]**.
  - rv888's M08 was rerun here and is killed again.

## 6. Independent review rv906 (2026-12-04)

These runs were on the lab host, against `0b54552c`, which is head `284eb58f` merged with base `240edb38`.

- **Verdict (a) holds.** In iproute2 6.1.0's source (`ip/ipnetns.c`), `netns_list` returns 0 before
  `new_json_obj` when `opendir` fails, and `create_netns_dir` calls `mkdir(…, 0755)`.
  - Every REV_S5 `VerifyGone`/`namespacePresent` caller runs after a `netns add` on the same boot,
    except `qualificationFenceResidue`.
  - `qualificationFenceResidue` is reachable only through `node-agent qualification-recover`.
- **`rv906-priv`** was the one authorized `--privileged` container. It was removed afterwards. It
  ran Debian's `iproute2_6.1.0-3` binary and 6.15.0:

  | State of `/run/netns` | `ip -j netns list` (rc 0, stderr empty) |
  | --- | --- |
  | absent | 0 bytes |
  | empty directory, read as root | `[]\n` |
  | `0700` directory, read as nobody | 0 bytes |
  | `0700` directory, read with gid 61002 | 0 bytes |

  - A root `ip netns add` under umask 0077 and egid 61002 gives `directory 700 0:61002`.
  - `ip netns delete` keeps the directory unchanged.
  - With no `/run/netns`, the new tests pass, M10 is killed, and the base parse fails the M10
    test with `smoke recovery required`. D3 passes (5/5).
- **`rv906-mut`** (non-privileged): M08 and six parse and caller mutants (empty check off,
  `null` accepted, malformed accepted, short output read as empty, target missed, parse error
  swallowed). All **7 were killed, 0 survived**, and the baselines passed.
- **`rv906-net2`**: every test that uses the fake pool kernel, plus `TestPool*`,
  `TestPersistentNetwork*`, `TestRestoreN*`, `TestStaged*`, `TestReleased*`,
  `TestRebootInventory*` and `TestTransitionUnspawned*`. The run is `ok`: 166 passed, 0 failed.
  Three tests skipped because they need `ip`/`nft`; `rv906-priv` covered the M10 one.
- **`rv906-fmtvet`**: gofmt clean, vet clean, `partition OK` (1127 tests).
