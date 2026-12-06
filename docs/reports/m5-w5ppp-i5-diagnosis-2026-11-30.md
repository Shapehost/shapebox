# M5 W5‴ I.5 diagnosis: "helper probe rejected" at the transition launch (REV_S4, lab02), 2026-11-30

This is a read-only diagnosis. No lab02 or lab-host action was taken and nothing was delivered. Nothing
under any evidence `private/` path was opened, listed or hashed.

The helper code was read at `REV_S4` `1931f0d5`. Helper B4 runs `REV_T4` `98d28e2b`, which is
`1931f0d5` plus the build marker; that commit only adds `cmd/node-agent` files. The settlement and
"is it fixed" questions were also checked at the integration tip `7d61354a`
(`codex/network-retention-integration`).

## Summary

- **Where it failed.** The durable state on lab02 places the refusal in one narrow window: the guarded spawn
  step of the transition boot. That window runs after `prepared.json` is written and before the jailer
  is started (`persistent_linux.go:285-289` → `:593-602`). Within it, either the spawn guard `verify(true)`
  (`checkpoint_transition_launch_linux.go:206-226`) refused or `command.Start()` failed. Every earlier
  check had passed, because they are all followed by durable writes that exist.

  The durable state alone does not exclude one later case. A spawned child killed before its launch
  receipt leaves the same state (§2.1, 3h-early). Timing excludes that case, and it is ranked with 4.
- **Ranked causes** (§3):
  1. The guard's provenance re-validation refused (`checkpoint_transition_provenance.go:79-99`). Either a
     host observation failed or the root/lane generation or compatibility differed. The helper's child
     timings favour this.
  2. The payload re-validation refused, or the guard's source fence refused in its first reads.
  3. A later fence step refused: the `/proc` scan, which has a real race, or the source network check.
  4. `command.Start()` failed.

  The exact check cannot be named from the retained evidence. `REV_S4`'s transition route does not log
  or return a cause. That logging is CKP-12 (`27952296`), which is on the integration branch but not in
  `REV_S4`. The renewal-capture cause (stop row `:6020`) and the REV_S2 preflight-pin cause are excluded.
  Expiry and the busy gate are excluded too.
- **Settlement.** At `REV_S4`, no existing typed route can settle this state:
  - `never_launched`, repair and no-delivery all refuse on the existing `prepared.json`, runtime cgroup
    and network namespace (`checkpoint_transition_never_linux.go:68-112`, called at `:180`).
  - Ambiguous refuses while the helper that prepared the launch is alive (`checkpoint_transition_ambiguous_linux.go:29,66`).
  - After a helper stop, systemd's control-group stop removes the empty runtime cgroup. Ambiguous needs
    that exact cgroup (`:51-58`, `:70-77`), so it refuses then too.
  - The G18 cancel is refused because a grant row exists.

  **Recommendation: do not admit any terminal, repair, no-delivery or ambiguous operation on REV_S4.**
  Each admission would add CP rows that the helper then refuses. Settle by an r4 **abandon** teardown
  (a new reviewed mode modelled on M-C, §4.4), then re-freeze and reinstall.
- **Teardown.** r4's success path refuses this state. Per runbook `:2391`, even a settled failure path
  makes r4 refuse at 02. A new abandon kind (`transitioning`) is required. Its design needs are in §4.4.
  Staying in this state is low-risk for some days (§4.5). The hard limit is the REV_S4 9-day bound:
  the recorded **`d7_plus_9d = 2026-12-09T15:39:45Z`** (W2‴ report, line 11).
- **Verdict: product bug.**
  - **D2 is certain and still present at the integration tip.** When the transition boot's guard refuses
    after `prepareOwnership`, the helper deliberately keeps the cgroup, namespace, backing and
    `prepared.json` "for the separately authorized terminal lifecycle". But no terminal accepts that
    state.
  - **D1 is certain; fixed on integration, not in REV_S4.** The refusal cause is discarded.
  - **D3 is probable.** The real guarded boot is never composed with the real guard in tests. The
    first-ever run of that composition was this I.5.

  M5's transition proof therefore needs `REV_S5` and a reinstall. Fix locations and tests are in §5.

## 1. Evidence used

From `~/.local/share/agents-cloud-tools/m5-lab02-w5ppp-20261130/`, non-private files only:
- driver: `chain/r1/{state,summary}.json`, `chain/r1/steps/10-i5-launch.json`;
- the I.5 delivery output: `chain/r1/qga/deliver-launch-r1/output.txt`, which holds the wrapper receipt,
  `error.txt` and the unit states;
- the read-only round: `node-journal-i5stop`, `runtime-i5stop`, `holds-i5stop`, `state-i5stop` and
  `qual-i5stop` (`output.txt` of each);
- `chain/r1/files/admit.json` (transition command, I.1 policy, resource envelopes), `policy.json`,
  `operator-notes.txt`.

From W4‴ (`…/m5-lab02-w4ppp-20261130/`): `node-journal-h` and `node-journal-close`, for the per-tick
helper lines on B4.

### 1.1 Timeline (UTC, 2026-11-30)

| Time | Event (source) |
| --- | --- |
| 17:22:31.536 | Target acceptance `dc6d70fe…` (epoch 2), valid until 17:37:31.536 (`qual-i5stop`) |
| 17:23:06.759 | I.3 prepare sent; CP preparation `5bd009e8…` expires 17:32:06.820 (`state.json`) |
| 17:23:12.719 | I.4 admission (`TRANSITION_OP` `8f6031a3…`, command `e776c0d9…`) |
| 17:23:14.034 / 14.316 | Daemon stopped; CLI oneshot `checkpoint-transition-resume` starting (`node-journal-i5stop`) |
| 17:23:15.812, 15.890, 15.930 | Helper children notify systemd (see §2.2) |
| 17:23:17.574, 17.624 | Two more helper children |
| 17:23:17.689 | Launch grant `d9388bde…` authorized; it expires 17:23:47.689. Launch preparation expires 17:32:14.376 (`holds-i5stop`) |
| 17:23:19.218, 19.262, 19.308 · 19.474, 19.514 · 19.676 · 21.418 · **24.908, 24.956** | Helper children |
| **17:23:24.995** | CLI `exit 1`; `error.txt` (41 B, `76fad210…`) is `node agent failed: helper probe rejected` |
| 17:23:25.301 | Daemon restored (PID 56930, `NRestarts=0`); delivery finished 17:23:27.525 |
| 17:23:27 and 17:23:58 | Each tick: node logs `assignment 4e17ad4d…/620316c8…/8f6031a3…: helper probe rejected` and the bare `control-plane request failed`; helper logs `local runtime /v1/linux-runtime/inspect failed: smoke recovery required` |
| 17:23:59–17:24:04 | Read-only round |

State after the stop:
- **Helper:** `fleet/8f6031a3….json` (575 B). Owner `4e17ad4d…` holds `persistent-ownership/8f6031a3….prepared.json`
  (975 B) and no `.launched.json`. Cgroup `…/persistent/8f6031a3…` has inode 24035 and 0 procs. No VMM,
  no KVM holder, no runtime-UID process (`runtime-i5stop`).
- **CP:** checkpoint `transitioning` with `resume_op` = `8f6031a3…`; machine `running`/`resuming`. One
  grant row, expired. Launch preparation issued (expired 17:32:14). No cancellation or lifecycle row.
  Holds `1 3584 7296 0 3648 1` (`holds-i5stop`).
- **Qualification:** 9 captures, all accepted, 0 unreadable; the newest is the target `acd8a90d…`. No
  renewal pending (`pending_at_node=none`). CP node `reported_generation` `8a81c79b…` (the target's lane
  generation), heartbeat 17:23:58 (`qual-i5stop`).
- **Host:** same boot `c1613882…`, same helper PID 54105. `MemAvailable` 15.67 GB; `data_free_kib`
  23,348,968 (about 22.3 GiB). No `/var/run/reboot-required` (`state-i5stop`).

## 2. Task 1: why the helper answered non-200

### 2.1 Every non-200 path, and which ones fit

The node maps *any* non-200 helper status to `helper probe rejected` (`localhelper/client.go:89`). A
transport failure is `helper probe failed` (`:85`). So `error.txt` is the same 41 bytes for every
refusal on every route; matching W5 I.2's bytes says nothing about the cause.

The transition-resume route (`localhelper/runtime_checkpoint_transition_resume.go`, at `1931f0d5`) logs
nothing on any refusal. Ordinary resume does log its refusals (`runtime_checkpoint.go:233`,
`logCheckpointResumeFailure`). So "no reason logged" fits every path below.

In launch order, with the durable effect each step leaves:

| # | Non-200 path (file:line at `1931f0d5`) | Durable effect if it had refused here | Fits the facts? |
| --- | --- | --- | --- |
| 1 | Bad method or media type, 400 (`…transition_resume.go:36-38`); manager lacks the interface, 409 (`:40-43`) | none | no: the fleet entry and `prepared.json` exist |
| 2 | Authorization invalid, 403 (`:110-112`); generation changed, 403 (`:115-117`) | none | no |
| 3 | `ExecuteTransitionResume` → 409 (`:125-128`), refusing at: | | |
| 3a | No session, or the session/authorization doesn't match (`checkpoint_transition_launch_linux.go:192-199`) | none | no |
| 3b | `verify(false)` #1 (`:227`); reservation (`:231-258`, including **`ErrBusy` at `:248`**, capacity, `acquireRuntime`) | none | no: the writes in 3c exist |
| 3c | Writes `<op>.transition-execution.json` and `fleet/<op>.json` (`:259-269`) | fleet route | no: both writes succeeded (route observed) |
| 3d | `verify(false)` #2 (`:270`), journal read (`:290`), `verify(false)` #3 (`:295`), release of the retained source (`:301`), store open and **claim** (`:304-315`), intent (`:316`), `verify(true)` #4 (`:319`) | route, claim, intent | no: `start` ran, which needs all of these |
| 3e | `startTransitionCheckpointPinned` (`checkpoint_backend_linux.go:445-458`): compatibility, space, pins | as 3d | no: the cgroup was created later |
| 3f | Payload copy into `persistent-disks/<op>` (`:460-526`); guarded boot (`persistent_linux.go:120-283`): delegation, workspace, artifacts, **netns and restricted network setup** (`:228-255`, the source is `restricted_ipv4_egress`; the restore path stages a pool allocation, `SetupForRestorePreferringFreshSlot` at `:244`, and `prepareCheckpointNetwork` at `:249` writes **`checkpoint-network/<op>.request.json`**, `checkpoint_network_linux.go:80-85`), **runtime cgroup** (`:265`), **`prepareOwnership` → `prepared.json`** (`:274`; the only error after the write is the write itself, `persistent_ownership_linux.go:193-197`) | as 3d plus disks, netns, staged pool entry, `checkpoint-network` request, cgroup, `prepared.json` | no: `prepared.json` was written |
| **3g** | **`stage = "runtime_spawn"` (`persistent_linux.go:285`) → `startGuardedPersistentCommand` (`:593-602`)**, which runs these in order: | **as 3f; on failure the deferred handler sees `prepared.json` and stops only the (non-existent) child (`:175-181`), keeping cgroup, netns, backing and `prepared.json`** | **yes** |
| | (i) `beforeSpawn` = `verify(true)` (`checkpoint_transition_launch_linux.go:206-226`): `call.Err()` (`:207`), `a.ValidAt` (`:210`), **provenance re-validation** (`:213` → `checkpoint_transition_provenance.go:79-99`: policy/acceptance/pin window `:84-86`, observe root `:87-90`, observe lane `:91-94`, `ErrGenerationConflict` `:95-97`), **payload re-validation** (`:216` → `checkpoint_transition_payload_linux.go:93-114`), **source fence** `claimed=true` (`:219` → `checkpoint_transition_launch_fence_linux.go:16-96`), `a.ValidAt` (`:222`) | | |
| | (ii) `ctx.Err()` (`persistent_linux.go:599`); (iii) `command.Start()` (`:602`), i.e. clone3 into the runtime cgroup and exec of the copied jailer | | |
| 3h | A spawn that succeeded, then any failure after it: `PidfdOpen` (`:292`), `firecracker.New` (`:299`), the API wait of up to 10 s (`:303-313`), the launch receipt (`:315`), snapshot load | **3h-early** (`:292`, `:299`, or `:315` after a fast API answer): the error defer kills and reaps the child (`stopOwnedProcess`, `:178`) and keeps the rest. That is **the same durable state as 3g**: `prepared.json`, an empty cgroup, no `.launched.json`. **3h-late** (receipt written): `.launched.json` | 3h-late: no (no `.launched.json`). 3h-early: **not excluded by the durable state**. Only timing excludes it: it needs the whole guard to pass first (§2.2), and the API wait does not end early when the child dies (`waitTick`). It can be told apart by jailer residue under `persistent-disks/8f6031a3…/jails/…/root` (for example `api.socket` or device nodes; §2.4 item 2) |

**Conclusion.** From the durable state alone, the refusal is 3g or 3h-early: the guard refused,
`Start()` failed, or a spawned child was killed before its launch receipt. The timing in §2.2 favours 3g,
and within 3g the guard. 3h-early is a fifth candidate, ranked with 4. The ~11 s from CLI start to the
answer fits: prepare took about 2 s, the CP grant about 0.1 s, and the launch about 7 s, including a
~1 GiB memory-image copy. A D2 fix must cover 3h-early too: a "spawn-refused" record cannot, but the
write-ahead spawn intent in §5 does, because 3h-early leaves an intent behind and so goes to ambiguous.

On 3g's or 3h-early's failure the guarded boot returns its session as a non-nil backend (`persistent_linux.go:179`).
So the launch core registers the manager for the owner (`f.managers[owner] = m`) and keeps the
manager's profile lock (`borrowedLock = false`, `checkpoint_transition_launch_linux.go:276-280`). It
sets `m.active` to the `resuming` status of `8f6031a3…`, and the failure defer sets only
`m.session = nil` (`:325-348`). That in-memory state is why helper inspect answers recovery-required. It
also decides the helper's 02 close (§4.4).

### 2.2 Which part of 3g: the helper's child timings (soft evidence)

The helper's unit has `NotifyAccess=main` (`serviceinstall/units.go:61`). Each `Got notification message
from PID …, but reception only permitted for main PID 54105` line is a helper child that inherited
`NOTIFY_SOCKET`.

By code reading, the only helper child spawned without a scrubbed environment is
`/usr/bin/systemctl show agents-cloud-helper.service …` (`cgroup_linux.go:68`). It runs once per host
generation observation (`generation_linux.go:140` → `verifyDelegatedCgroups` → `delegatedAuthority`).
The `ip`/`nft` children set their environment (`runner_support_linux.go:42`, `network_linux.go:37`); the
`--version` probes use an empty one (`checkpoint_backend_linux.go:361`). W4‴'s B4 journal shows the same
line about 65 ms before each daemon-tick `inspect` failure, which fits one observation per tick.

The lines are lossy: systemd cannot attribute a message whose sender already exited. So counts are a
lower bound, but the times are real.

Every provenance re-validation observes root then lane. Its pairs are spaced 40–50 ms apart: 17.574/17.624,
19.262/19.308, 19.474/19.514 and **24.908/24.956**. The gaps between one re-validation's lane and the next
one's root, around the source fence and the journal writes, are 160–170 ms (19.308 → 19.474, 19.514 → 19.676).
So the fence costs on the order of 100 ms on this host.

**The child PIDs confirm this mapping** (`node-journal-i5stop` lines 67-80):

- Each observation spawns three children in order: `systemctl show`, then the Firecracker and Jailer
  `--version` probes (`checkpoint_backend_linux.go:63-70`, empty environment). So a root/lane pair is
  always 3 PIDs apart: 56675/56678, 56702/56705, 56716/56719, 56738/56741 and **56866/56869**.
- Both handlers also run `transitionCurrent` first. That is one generation observation with no
  compatibility probes (`runtime_checkpoint_transition_resume.go:92`, `:115`). It accounts for 56673
  (15.812, prepare) and 56715 (19.218, execute), which is 1 PID before 56716.
- The six re-validations before the guard are therefore:
  - P1 56675/56678 and P2 56702/56705 at prepare (`:72`, `:154`);
  - V1 56716/56719 and V2 56738/56741 in execute;
  - V3 56758 and V4 56777, whose lane lines were lost.
- 89 PIDs separate V4's root (56777) from 56866. They include the fence, the compatibility probes, the
  delegation `systemctl` (its line was lost too), `ip netns add` and the restricted-network setup. A
  delegation check followed 3 PIDs later by a guard observation is therefore not possible. 56866/56869
  is the guard's own root/lane pair.

The 3.5 s quiet gap 21.418 → 24.908 matches the payload copy, which comes after `verify(true)` #4.
Everything from that copy through the guard's root observation has to fit in that gap. So
**24.908/24.956 is the spawn guard's own root/lane observation pair**. It cannot be the guarded boot's
single delegation check plus one guard observation: artifact copies and the restricted network setup
between those take far more than 48 ms.

The CLI exited **39 ms** after the lane child. In that time the helper finished the lane observation
(envelope, preflight snapshot, two `--version` probes), cleaned up and answered 409, and the node exited.
For comparison, each root observation, from its `systemctl` child to the lane's, took 40–49 ms. So
39 ms is no longer than one whole observation. A refusal *inside* the lane observation (an observation
error) is therefore at least as likely as one in the comparison after it. It leaves no room for a completed source fence (~100 ms) followed by a
spawn.

So the refusal is most likely:
- in the lane observation, or the comparison right after it (`checkpoint_transition_provenance.go:91-97`);
- or in the payload re-validation, or the fence's first reads.

It is unlikely to be the fence's `/proc` scan, its network checks, or `command.Start()`. This rests on
the mapping above, which is an inference.

### 2.3 Ranked candidates

| Rank | Candidate | For | Against |
| --- | --- | --- | --- |
| 1 | **Guard provenance re-validation refused** (`launch_linux.go:213` → `provenance.go:87-97`). Either an observation error (preflight snapshot `installer.Observe` + `PreflightPolicyDigest` refusal at `installer/policy_digest.go:71`; resource envelope; `--version` probes with a 2 s bound), or a root/lane `HostGeneration` or `Compatibility` inequality (`ErrGenerationConflict`) | Timing (§2.2); it is the guard's longest and most host-dependent step (2× systemctl, preflight snapshot with artifact hashing, 4× `--version`) | No code path found by which the launch's own preparation (payload copy, reflinks, netns, staged pool allocation, runtime cgroup, `prepared.json`) changes any observed field (the envelope reads only fixed ancestor `memory.max`/`swap.max`; delegation reads only parent `cgroup.procs`/`subtree_control`; mountinfo parsing is by containing mountpoint). Six earlier re-validations in this I.5 passed. The node reported the target lane generation `8a81c79b…` at 17:23:27/58. Floors far from binding (1 GiB memory and 4 GiB disk floors vs 15.67 GB and 22.3 GiB). If this is the cause, it was transient or root/compat-only, and is unidentifiable without the cause log |
| 2 | **Payload re-validation** (`checkpoint_transition_payload_linux.go:93-114`), or the **fence's first reads** (`readCheckpointAccountingProjection`, typed-owner checks, `fence_linux.go:20-37`) | Fits the timing | The copy reads and FICLONEs the pinned artifacts; that changes none of mode, nlink, size, device or inode. Nothing in `persistent-checkpoints` or the store changes between `verify(true)` #4 and the guard |
| 3 | **Later fence steps**: the `/proc` owned-UID scan (`checkpoint_transition_ambiguous_linux.go:92-180`) has a real TOCTOU. A task reaped between `os.Open` and `ReadAll` of its `status` gives `ESRCH`, which maps to `ErrRecoveryRequired` (`:136-146`). Also the source network `VerifyGone` (`fence_linux.go:77-88`) | Real mechanisms | Timing; the window is microseconds per task |
| 4 | **`command.Start()`** (clone3 `CLONE_INTO_CGROUP`, exec of the copied jailer) | — | Timing: it needs the whole guard to pass first. Same spawn path as every persistent launch |

**Excluded:**
- **Grant, preparation and acceptance expiry.** All were valid at 17:23:25: grant to :47.689,
  preparation to 17:32:14, acceptance to 17:37:31, policy to 21:17:13.
- **The busy gate.** `ErrBusy` at `:248` comes before durable writes. Inspect's gate (`fleet.go:657`)
  is not on this route.
- **Transport.** The client received an HTTP status.
- **REV_S2's preflight-pin cause.** I.2 and I.3 passed; `preflight_digests distinct=1`; and the I.5
  prepare ran the same re-validation successfully at 17:23:17.6.
- **Stop-table row `:6020`, the renewal capture written outside the fleet lock.** The capture directory
  is scanned only in `resolveTransitionCaptureLocked` at prepare, which succeeded. No renewal ran in the
  window: the daemon was stopped 17:23:14–25, the capture set at 17:24:04 is unchanged with the target
  newest, and `unreadable=0`.
- **The per-tick `helper probe rejected` lines after the stop.** They are a consequence, not the cause.
  Inspect of the routed-but-unlaunched `8f6031a3…` and of the source owner answers recovery-required,
  and the helper logs `smoke recovery required` for them; the line for `620316c8…` was already expected
  before I.5 (runbook `:8209`).

### 2.4 Read-only observations that would discriminate

Each of these needs its own reviewed read-only payload. None needs a `private/` path or a secret.

1. **`prepared.json` fields.** Read `PreparedAtUTC`, `Helper` (PID and start ticks), `Cgroup` and
   `Namespace` identities, and `NetworkClaimSHA256`; values only, not the whole file. `PreparedAtUTC`
   dates the end of `prepareOwnership`.
   - Prediction if §2.2 holds: about 17:23:24.88–24.89.
   - A refusal ≤ 0.11 s after it puts the failure in the observation, comparison or payload part of the
     guard. Anything longer reopens ranks 3 and 4.
   - These fields are also needed by any later settlement or teardown binding.
2. **Helper-side names** under owner `4e17ad4d…`. Confirm in `persistent-checkpoints/` that
   `8f6031a3….transition-execution.json` and `….transition-resume-intent.json` are present and
   `….transition-resumed.json` is absent; that the checkpoint store ownership phase is `transition_claimed`;
   and the `persistent-disks/8f6031a3…/` inventory (names, sizes, owners). This confirms 3d–3f. Jailer residue in the jail root (`api.socket`, device nodes) would show 3h-early (a child was spawned); its absence supports 3g.
3. **Network objects of the target.** Check `/run/netns/ac-persistent-8f6031a3…`, host link
   `acpo8f6031a362`, the nft table `acpn_8f6031a36244`, the pool record's state (staged versus active)
   and the owner's `checkpoint-network/8f6031a3….request.json`. This confirms `runtime_network`
   completed and binds the teardown.
4. **Current guard inputs.** Re-observe the root and lane generations and compatibility, using the same
   observer as I.2's evidence step, against the target capture `acd8a90d…`. A persistent mismatch would
   confirm rank 1 deterministically. A match leaves transient causes. This is a node CLI delivery, not a
   pure read, so it needs review. The node may also refuse it while its transition journal holds an
   intent.
5. **The decisive one is not available at REV_S4.** With CKP-12 (`27952296`, committed 25 Nov, merged to integration 26 Nov by #668, `77efd647`),
   the same refusal would log `checkpoint_transition_resume_failure` with a stage, for example
   `transition_provenance` with host detail `lane host generation changed` (`provenance.go` at the tip).
   It would also return `X-Agents-Cloud-Failure-Cause` to the node.

## 3. What the node, helper and CP hold now

| Party | State |
| --- | --- |
| CP | Checkpoint `85953374…` `transitioning`, `resume_op` `8f6031a3…`. Machine `32e8d6cd…` `running`/`resuming`, current op `8f6031a3…`. Attempt admitted, `launch_preparation_issued=t` (expired 17:32:14). Grant `d9388bde…` 17:23:17.689–17:23:47.689 (expired). No lifecycle, owner-observation or cancellation row. Holds `1 3584 7296 0 3648 1`; reservations unreleased. The node's `prepareCheckpointResume` (`checkpoint_transition_resume.go:255` → `checkpoint_lifecycle.go:63`) acknowledged the command before the intent, so a command receipt row is expected (not in the holds print) |
| Node | Journal `transition-resume` for `85953374…`/`e776c0d9…`: `Execution`, `Authority` (expired grant), `Intent=true`, no `Result`. A same-hash rerun is lookup-only: `flushTransitionResume:175-182` → helper lookup → not found (no `.transition-resumed.json`, `checkpoint_transition_resume_lookup.go:29-32`) → `transition launch uncertain; explicit terminal recovery required`. It changes nothing and settles nothing |
| Helper | Route `fleet/8f6031a3….json`. Observed: runtime cgroup (empty), `prepared.json`, no launch record, no in-memory session (closed on return). Expected, per §2.1 and to confirm (§2.4): transition authorization journal and intent, claimed v3 ownership, payload copy, netns with a staged pool allocation |

## 4. Task 2: settlement

### 4.1 What each existing route requires, and why each refuses

| Route | Precondition at REV_S4 | This state |
| --- | --- | --- |
| G18 `checkpoint-transition-cancel` | zero grant rows (`machines/checkpoint_transition_cancel.go`) | **refused**: `transition_launch_authorized` |
| `checkpoint-transition-terminal`, kind `never_launched` | helper: `transitionNeverAbsent` (`checkpoint_transition_never_linux.go:68-112`, at `:180`), i.e. no `<op>.prepared.json`/`.launched.json` (`:73`), no `persistent/<op>` cgroup and no `ac-persistent-<op>` netns (`:111` → `persistent_delete_linux.go:14-21`); then `transitionNeverNetworkAbsent` (`:184`), which also requires the op's pool entry absent or released (`:587-589`) | **refused** at stage `absence`: `prepared.json`, cgroup and netns exist (and the staged pool entry is unreleased) |
| `checkpoint-transition-repair` (`never_launched` + the node's expired authority) | as above, plus `verifyTransitionRepairAuthority` (`:162`), which itself runs `transitionNeverAbsent` (`checkpoint_transition_repair_linux.go:60`) | **refused** inside the authority check at `:162`, before the `absence` stage label; same reason |
| `checkpoint-transition-no-delivery` | as repair. With the issuance journal present (it is), the journal must equal the authority and an exact `.transition-terminal-intent.json` must exist (`checkpoint_transition_repair_linux.go:20-31`). The route-absence check at `:166-175` applies only when the journal is absent | **refused**, same reason as repair (`repair_linux.go:60`). The journal does not refuse it |
| terminal kind `dead_exit` | an unacknowledged *launched* identity (`checkpoint_transition_terminal.go:44-54`) | **not applicable**: nothing was launched |
| `checkpoint-transition-ambiguous` | the prepared helper process is gone (`checkpoint_transition_ambiguous_linux.go:29`, `:66`); the **exact** prepared cgroup still exists, is an empty contained leaf, and is unpopulated (`:46-58`, `:70-77`); no runtime-UID process (`:61`); the backing is pinned (`:37`) | **refused while helper PID 54105 runs.** After a helper stop, the unit's default control-group stop kills the subtree and removes its empty cgroups. The W4‴ report shows this: at H.2 the unit cgroup went 20535 → 22691. The children seen at the W5‴ stop (`persistent` 22776, `smoke` 22758, `supervisor` 22740) all have inodes above 22691, so they were recreated too. With the exact cgroup gone, `resources.cgroup == nil` refuses at `:51`. So ambiguous is **unreachable** for this state on REV_S4. This rests on systemd's documented trim behaviour; the real-systemd suite (`run_m5_delivery_systemd.sh`) could confirm it |

So the runbook's I.5-uncertain row (`:6031`, "With a launch record and no running result:
`checkpoint-transition-terminal`/`-ambiguous` (repair or no-delivery …)") has no route that completes for
a launch refused **after** `prepareOwnership` but **before** spawn. The row assumes the two ends: nothing
prepared (never-launched, repair or no-delivery) or a helper that died (ambiguous).

**Do not admit any of them.** Each CP admission writes an operation and its grants. The helper then
refuses preparation, which leaves one more unsettled row family for the teardown to bind.

### 4.2 The commands that exist (recorded only; not to be run on REV_S4)

These are the existing G7/G6 forms (`scripts/lab/m5_lab02/DELIVERY.md:82`, the
`docs/checkpoint-transition-execution.md` recovery transport, `cmd/vmctl/user_checkpoint_transition.go`,
`internal/userclient/checkpoint_transition.go:104-131`):

- **Repair admission:** `vmctl user checkpoint-transition-repair --project <P> --machine
  32e8d6cd553ac6d373f776401257c321 --request <new name> --input-file <f>`, with
  `{"expected_ownership": <the v3 transition_claimed ownership>, "authority": <the node's
  TransitionExecutionAuthorization: execution + grant d9388bde…>}`.
  - No-delivery takes the same input with `checkpoint-transition-no-delivery`.
  - Ambiguous uses `checkpoint-transition-ambiguous` and adds `"prepared": <PersistentOwnership from
    prepared.json>`.
- **Selection:** `vmctl checkpoint command-hash --kind transition-terminal|transition-ambiguous
  --input-file <admission response>` gives `OPERATION` and `COMMAND_SHA`.
- **Delivery:** `deliver.sh MODE=deliver WORK=<settle-…> GATE=settle NODE_SHA=189d711039c5…
  NODE_UNIT_SHA=2eb6fa9552ea… COMMAND=checkpoint-transition-deliver
  PHASE=transition-terminal|transition-ambiguous OPERATION=… COMMAND_SHA=…`.
  - Pass: `tool_exit=0`, which requires `receipt_stage=restored`, `daemon_restored=true`,
    `node_receipt=typed` and `delivery_pass=true`.
  - An uncertain result: `deliver.sh MODE=recover GATE=recover WORK=<same>`, once.
- **Then the disposals:** admit `checkpoint-transition-disposal` (for never-launched or repair) or
  `checkpoint-transition-ambiguous-disposal` with `{"terminal_operation_id": …}`, delivered as
  `PHASE=transition-disposal` / `transition-ambiguous-disposal`. Then
  `checkpoint-transition-predecessor-disposal` with `PHASE=transition-predecessor-disposal`.

### 4.3 What is missing

- **A typed terminal for "prepared, never spawned, helper alive".** The helper knows in-process that
  `Start()` was never called. It could say so durably, for example in a `<op>.spawn-refused.json`
  written before the 409. `never_launched`/repair could then accept {`prepared.json`, spawn-refused
  record, no `.launched.json`, empty exact cgroup, no runtime-UID process} and dispose the staged network
  and backing under its fence. Alternatively, the guard-refusal path could roll back its own preparation
  (§5, D2).
- **An ambiguous variant that tolerates the systemd-trimmed cgroup.** It would accept the absence of the
  cgroup when the helper unit's cgroup inode changed, because systemd killed the whole subtree.
- **Neither can help this install in this M5 run.** A REV_S5 helper on lab02 means another handoff. R4
  allows no new chain after an admission was sent, and the attempt's evidence binds `REV_T4`.

### 4.4 Teardown

r4's success path cannot tear this down. Runbook `:2391`: even a run settled through the I.5 failure
families keeps the helper's shutdown at status 1, and "its teardown is its own reviewed decision". Here
nothing is settled, so the earlier r4 checks refuse too: `transitionSettled`, `checkControlPlane` holds,
`m5Unpinned` (the W5‴ values) and `WorkspaceDrained`.

A teardown needs a **new r4 abandon kind**, modelled on M-C (`AbandonSuspending`, `--abandon w3pp-e4`,
runbook `:3566-3700`; `internal/m3teardown/m5_abandon*.go`). The existing kinds are `resume_retiring`
(W3c), `resume_retryable` (W5 I.2, no transition rows) and `suspending` (W3″).

**Proposed kind:** `transitioning`, mode `w5ppp-i5`, for `InstallM5<DAY2‴>` with the H handoff to B4
recorded.

**Bind at plan from the W5‴ evidence plus one new read-only round (§2.4 items 1–3):**

- **CP:** policy `dede2aea…`, preparation `5bd009e8…`, attempt `8f6031a3…` (admitted, launch preparation
  issued, one expired grant `d9388bde…`, the command receipt if present, no lifecycle, observation,
  result or cancellation), checkpoint `transitioning`, machine `running`/`resuming`, reservations and
  holds `1 3584 7296 0 3648 1`. The earlier retirement `ec1e0391…` and disposal `e0dc89b1…` are completed.
- **Node:** exactly one transition journal record (`Intent=true`, `Authority`, no `Result`) plus the v7
  command and its ack in the inbox.
- **Helper:** the fleet routes (`fleet/4e17ad4d…`, `….json`, `fleet/8f6031a3….json`), the owner's
  `persistent-checkpoints` names including the two `8f6031a3…` records, v3 ownership `transition_claimed`,
  `persistent-ownership` (the source pair plus the target `.prepared.json` only), and the
  `persistent-disks/8f6031a3…` tree.
- **Network:** netns `ac-persistent-8f6031a3…`, the host link and table, and the pool allocation in its
  **staged** state. Also the owner's `checkpoint-network/8f6031a3….request.json` (the restore rebind
  intent written at `persistent_linux.go:249` → `checkpoint_network_linux.go:85`). The checkpoint drain
  inventories that directory (`checkpoint_network_journal.go:104`), so the abandon form must admit it
  by name and hash or quarantine it.
- **Runtime:** the runtime cgroup (inode 24035, empty). Process guard: no VMM, no KVM holder, no
  runtime-UID process.

**How it differs from M-C:**

| Point | Need |
| --- | --- |
| **02 helper stop** | Nothing to kill. The expected close is status 1 (the shutdown sees an unsettled transition projection), and the abandon form must accept exactly that form. The empty runtime cgroup is expected to vanish at 02, so bind it as "present until 02, absent after". |
| **Network** | M-C admitted one *active* pool allocation (`VerifyForwardingWorkspaceDrainedExceptHeld`). Here the allocation is *staged*, and its netns, host link and table were never activated. The drain verifier and A4's `network-recover` (03) must accept and release exactly that staged allocation. Whether they do at REV_S4 is unverified. |
| **Quarantine** | Includes the target payload copy, the target route, the `prepared.json` and the `checkpoint-network/8f6031a3….request.json`. |
| **Database and node** | `--revocation revoked --database drop`, as M-C (the grant and attempt rows go with the database). The node journal is dropped with the node state on revoke. |
| **Pins** | The W5‴ values stay pending for good; the abandon binding has nothing pending. |
| **Evidence** | `state-i5stop`, `runtime-i5stop`, `holds-i5stop`, `qual-i5stop`, `checkpoint-i5stop.json`, `machines-i5stop.json` and the new round, each hash in the window's `evidence-sha256.txt`. |

### 4.5 Risk of staying in this state for days

- **Stable.** No VMM, no KVM holder, no live session. The launch preparation expired at 17:32:14, and the
  helper keeps no in-memory session. The daemon ticks every ~30 s:
  - lookup-only work and the three `helper probe rejected` lines plus the bare line;
  - journal growth of a few lines per tick;
  - no mutation (the lookup is read-only, `checkpoint_transition_resume_lookup.go:7-44`).
- **Disk.** The target copy holds about the memory image plus the state file. Root and data are reflinks
  that grow only if written. 22.3 GiB is free on the data path.
- **The binding limit is the REV_S4 time bound** (runbook `:10210`): W6's revoke within **9 days of W2‴'s
  D.7**.
  - W2‴'s report records **`d7_plus_9d = 2026-12-09T15:39:45Z`** (line 11; W3‴ and W4‴ carry the same
    value). The first qualification `98b8c4e4…` was issued at 15:39:24Z and accepted at 15:39:40Z today, so
    the recorded value is consistent with it.
  - The CP's 1,024-row cap is reached about 10.15–10.55 days after it: about 2026-12-10 19:15Z to
    2026-12-11 04:50Z. After that the node stays `Validating`, and the node-local archive cap then
    crash-loops `node-agent run` (runbook `:9283-9297`).
  - The abandon form must run before then. It binds `NRestarts`, and a crash loop changes it.
- **The qualification prune** must keep completing. It is deferred only while a transition, retirement
  or recovery *session* is prepared (`qualification_history_retention_linux.go:232`), and none is. Watch
  `retention_incomplete lines=` in `observe-qualification.sh`; it was 0 at 17:24:04.
- **No reboot and no helper restart.**
  - A reboot loses the lab filesystem and creates a second generation, for which there is no path
    (stop table, "lab02 rebooted after I.4").
  - A helper restart trims the runtime cgroup and changes the delegated cgroup inode, and with it the
    node generation (runbook `:2713`). That changes what the abandon form must bind and forces a
    re-qualification, and it does not open any settlement (§4.1).
  - Do not run `reset-failed`/`start`/`restart` by hand (stop table, node unit row).

## 5. Task 3: product bug verdict

**Yes, this is a product bug.**

| # | Defect | Evidence | Status at the integration tip `7d61354a` |
| --- | --- | --- | --- |
| **D2** | **A spawn-guard refusal after `prepareOwnership` produces a state no typed settlement accepts.** The guarded boot deliberately keeps cgroup, netns, backing and `prepared.json` "for separately authorized terminal recovery" (`persistent_linux.go:167-182`; test `TestTransitionGuardedStopPreservesRecoveryResources`). But `never_launched`/repair/no-delivery require all of those absent (`checkpoint_transition_never_linux.go:68-112`). Ambiguous requires the preparing helper dead *and* the exact cgroup alive, which a systemd stop never leaves (§4.1). | §4.1 | **Present**: `transitionNeverAbsent` and the ambiguous helper and cgroup checks are unchanged |
| **D1** | **The refusal cause is discarded on the transition launch route.** `…transition_resume.go:125-128` drops `e`; ordinary resume logs it (`runtime_checkpoint.go:233`). Every launch refusal reads `helper probe rejected`. | §2.1 | **Fixed on integration by CKP-12** (`27952296`: stage tags in `ExecuteTransitionResume`, `transitionLaunchVerify`, host details in `revalidate`, the `checkpoint_transition_resume_failure` event, the cause header). **Not in REV_S4** |
| **D3** | **The real guarded boot was never composed with the real guard in tests.** Tests stub `start` (`checkpoint_transition_launch_linux_test.go:126-140`, `reboot_inventory_multi_generation_linux_test.go:228-247`, `durable_transfer_sequences_linux_test.go:464-516`). No test runs `PersistentFleet.ExecuteTransitionResume` on a prepared session through `startTransitionCheckpointPinned` with a restricted network. The tip adds refusal-only fleet tests (`checkpoint_transition_launch_linux_test.go:179`, `grant_replay_restart_linux_test.go:448`). So lab02's I.5 was the composition's first run. | §2.3 | **Present** |

The specific check that refused at 17:23:24.9 is **not proven**. The most probable is the guard's
provenance re-validation (rank 1). If it fired without a real host change, it is a further defect: the
guard re-runs the whole host-generation and preflight observation after irreversible preparation, which
the four re-validations before the claim already covered (`:227`, `:270`, `:295`, `:319`).

**Fixes:**

- **D2, at least one of:**
  - (a) In `startPersistentSessionGuardedBoot`'s failure path (`persistent_linux.go:167-189`), when the
    guard refused before `Start()`, roll back under the same lifecycle fence. Close the staged network,
    remove the empty cgroup and the netns, delete the backing, and remove `prepared.json` last. This
    reaches exactly the state `never_launched` repair accepts.
  - (b) Write a durable `<op>.spawn-refused.json` before returning, and accept it in
    `transitionNeverAbsent` (`checkpoint_transition_never_linux.go:68-112`) and in the never-launched
    disposal plan.
  - (c) Let ambiguous accept a trimmed cgroup when the helper unit's delegated cgroup inode changed.

  **Crash consistency (review).** (a) and (b) as written each leave a crash window that falls back to
  today's unsettleable state:
  - (a): a crash after the network or cgroup is removed but before `prepared.json` is removed leaves
    `prepared.json` with partial resources. `never_launched` refuses that too.
  - (b): a crash between the guard refusal and the durable write of the refusal record leaves
    `prepared.json` with no record.

  A write-ahead form closes both windows. Write `<op>.spawn-intent.json` (fsynced) after the guard
  passes and immediately before `command.Start()`. Then `never_launched`/repair accepts {`prepared.json`,
  **no** spawn intent, no `.launched.json`, the exact empty cgroup, no runtime-UID process}. A missing
  intent then proves that `Start()` was never called, whenever the helper stopped. A spawn intent
  without `.launched.json` stays the ambiguous case. (a) is still useful as a cheap fast path, as long
  as it is idempotent and an interrupted rollback stays acceptable to this terminal. The terminal must
  also dispose the staged pool entry and the `checkpoint-network/<op>.request.json`.
- **D1:** carry CKP-12 into the next freeze.
- **D3 / rank 1:** keep the post-preparation guard to what the window can invalidate (authority time,
  source fence, payload identity), or make D2's rollback exist so a guard refusal is cheap.

**Tests that would have caught it:**

- **D2:** a Linux `hostruntime` test.
  1. Prepare a real session (`prepareTransitionResumeObserved` with the existing fixtures).
  2. Run `f.ExecuteTransitionResume` with the real `startTransitionCheckpointPinned` and an observer that
     fails on its **sixth** call, the guard's lane observation.
  3. Assert the 409, then admit and execute a `never_launched` repair (or ambiguous) on the result, and
     assert it settles and its disposal completes.

  At REV_S4 and at the tip, step 3 fails at stage `absence`.
- **D3:** a labci root test, alongside the existing privileged transition tests that skip without
  privileges. It runs the full restricted-network transition launch on a real host fixture to
  `runtime_api`.

**Consequence for M5.** The transition proof needs a re-freeze (`REV_S5`) with CKP-12 and a D2 fix, then
a reinstall.

A review trace of the guard re-check at `1931f0d5` found no deterministic difference from V4 (`:319`) on
this node. Between V4 and the guard, the preparation touches nothing that the root or lane observation,
the payload pins or the claimed source fence read:
- delegation reads only `cgroup.procs`/`subtree_control` of the three fixed groups;
- the envelope reads the fixed ancestors and the node unit's single process;
- the preflight data mount is chosen by its containing mountpoint, so the new `/run/netns` bind mounts
  do not match;
- the fence checks only the source, retired and prior-resume IDs, plus runtime-UID processes.

So `REV_S5` does not by itself make I.5 pass. It makes a repeat refusal diagnosable (CKP-12) and
settleable (D2). The REV_S5 W5 plan should therefore allow for one more refusal of the same kind. The current install can only be abandoned (§4.4). R4 allows no new chain in this M5 run
after the admission, and no typed settlement exists for it on REV_S4.
