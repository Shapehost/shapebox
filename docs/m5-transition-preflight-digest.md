# M5 W5 I.2 refusal: the handoff re-pins the preflight digest (diagnosis and fix design)

Status: **fix (b′) implemented** (§6). §§1–5 are the diagnosis and option
analysis as written for the decision below (PR #583); §6 is the implemented
contract. The localhelper known-defect test of §2.4 is now an ordinary passing
test (no skip); no test depends on `SHAPEBOX_KNOWN_DEFECTS` for this case.

**Decision (2026-11-23): the user chose (b′).** The product contract is the
self-relative preflight digest of §4: a node-agent artifact that is exactly
the running helper's own pin (`/opt/agents-cloud-services/releases/<H>/node-agent`,
sha256 `<H>`, with `H` = `HelperSHA256`) is hashed as a fixed `self` marker,
and any other pin is hashed literally (preimage version 2). The validator, the
CP, the node CLI, the launch command and `reboot_v3` do not change, and the
diff's strict equality stays. §6 implements it. Options (a), (a′), (b), (c) and (d) are not
pursued; (c) is not used as a workaround on the current install. Because the
diff keeps requiring an equal digest, the I.2 assembly's refusal of a drifted
digest is now the intended behaviour, so the hostruntime test of §2.4 is a
plain regression test, not a known-defect test (review of PR #583). The re-run
path is §5's `REV_S3` row.

Review finding (test gap, no product defect): `TestCheckpointTransitionEveryGenerationField`
(`internal/hostruntime/checkpoint_transition_test.go:96`) does not pin a *valid* digest drift. It
appends `x`, which makes the digest invalid, so `e.Valid()` rejects the
evidence before the diff rule runs. A mutant that clears
`PreflightPolicySHA256` in `ValidateCheckpointTransitionDiff` still passes
that subtest. Review added `TestCheckpointTransitionValidDigestDrift`
(`PreflightPolicySHA256` and `ProfileSHA256` changed to other valid digests),
which kills the mutant, as does the hostruntime assembly test of §2.4. These
two tests are what pin the strict rule that (b′) relies on.

Inputs: the W5 report (PR #582, `docs/reports/m5-lab02-w5-2026-11-23.md`),
the W4 report (`docs/reports/m5-lab02-w4-2026-11-22.md`), and the non-private
W4/W5 evidence (hashes and printed bytes only). The code is `REV_S2`
`49a1a075`. `REV_T2` `a10be53c` (helper B2) differs from it only in
`cmd/node-agent/build_marker*.go`. None of the files cited here changed
between `49a1a075` and `105693a6`. No lab access was used.

## 1. Verdict

**Confirmed.** The W5 author's hypothesis is right, with three additions:

1. The same rule refuses at **I.3 and I.4 too**, not only at I.2. The CP
   (`internal/machines/checkpoint_transition_preparation.go:129`), the node
   CLI (`internal/nodeclient/checkpoint_transition_evidence.go:24`), and the
   signed launch command (`internal/hostruntime/checkpoint_transition_execution.go:31`)
   all call `ValidateCheckpointTransitionDiff`. A fix that ships only in a new
   helper would move the refusal from I.2 to the REV_S2 CP's I.3.
2. **Nothing else differs.** Apart from the fields the policy allows, the
   preflight digest is the only `HostGeneration` field that differs between
   an A2 capture and a B2 capture. Sections 2.3 and 2.4 show this. The
   composed control test accepts the W4-shaped pair as soon as the digest is
   equal. No later check on the I.2–I.5 path refuses it either (§2.5).
3. **The cause is an oversight.** The contract says helper-dependent
   subfields of the preflight digest "may change only where explicitly
   enumerated". The validator listed the visible ones (`HelperSHA256`,
   `Artifacts.Helper`, `ResourceEnvelope.NodeExecutableSHA256`). It could not
   list the node-agent pin hidden inside the opaque preflight digest. The
   handoff tool (#290) then started re-pinning that subfield. No test ever
   composed the two. No lab run had assembled transition evidence before W5.
   Details in §3.

## 2. Trace at `REV_S2`

### 2.1 I.2 end to end

| Step | Code | What happens |
| --- | --- | --- |
| Node CLI | `cmd/node-agent/checkpoint_transition_evidence.go:68` → `nodeclient/checkpoint_transition_evidence.go:14-27` → `localhelper/checkpoint_transition_evidence.go:68-82` | POSTs the selectors to `/v1/linux-runtime/transition-evidence` |
| Client | `localhelper/client.go:88-89` at `49a1a075` | **Any** non-200 → `helper probe rejected`. `cmd/node-agent/main.go:64` prints `node agent failed: helper probe rejected` (= W5 `error.txt`) |
| Handler | `localhelper/checkpoint_transition_evidence.go:19-67` | 404 if the helper is historical or has no policy observer (it has one, `server.go:70-79,122/129`); 400 bad request; 403 foreign node; **409 for every assembly error or `!q.Matches(e)`** (`:61-62`). Nothing is logged |
| Assembly | `hostruntime/checkpoint_transition_evidence.go:47-141` | Lookup of the source and target captures (`:57-64`), signed acceptances, epochs, source time window (`:76-91`), environments (`:92-99`), then **`q.Matches(e)` (`:101`) → `ErrRecoveryRequired`** |
| `Matches` | `internal/hostruntime/checkpoint_transition_evidence.go:25-27` | `… && ValidateCheckpointTransitionDiff(q.Policy, e) == nil` |
| Diff | `hostruntime/checkpoint_transition.go:95-126` | Requires the policy's helper pair (`:101`). Clears `HelperSHA256`, the cgroup device/inode (with `allow_cgroup_recreation`), `Artifacts.Helper` and `ResourceEnvelope.NodeExecutableSHA256` (`:110-120`). Then **`reflect.DeepEqual` of everything else (`:121`)**. `PreflightPolicySHA256` is not cleared. `internal/hostruntime/checkpoint_transition_test.go:96` was meant to pin that its drift is rejected, but it tests only an invalid digest (see the review finding above) |

The digest's origin:

- `localhelper/server.go:48` loads `preflight.json` once, at helper start.
- `:74-76` is the policy observer.
- `localhelper/policy.go:32-54` at `b9b748aa` hashes `{version 1, the whole installer.Config
  (Artifacts included), machine_id_hash, os, arch, kernel, filesystem,
  mount_id, data_device, data_inode, controllers}`.
- `hostruntime/policy.go:16-40` stores that hash as
  `HostGeneration.PreflightPolicySHA256` in every capture's root and lane
  generation, and in the fresh observations of `pins.revalidate`
  (`checkpoint_transition_provenance.go:84-119`).

The handoff's rewrite: `scripts/lab/checkpoint_transition_handoff.py:4,181-189`
(the path and the sha256 of the node-agent artifact), and the W4 seal payload
(`hstage-seal/payload.sh`, the same rule on the raw bytes).

### 2.2 The W4 preflight bytes, reconstructed exactly

The W4 report prints only file hashes. The installed file is serviceinstall's
rewrite (`internal/serviceinstall/apply.go:436-447`: node-agent path → the
content-addressed release, `node_config_file` → the installed `node.json`,
`MarshalIndent`) of the G3 tool's `installer_config`
(`internal/m3teardown/testdata/install-m5-20261122/m5_lab02_install.py:1113-1116`).
Rebuilding it gives byte-identical files:

| File | Bytes | SHA-256 | W4 value |
| --- | --- | --- | --- |
| source `preflight.json` (node-agent `…/releases/c0ec99dc…/node-agent`, `c0ec99dc…`) | 462 | `249d8f642c716f76360e34bab9b287bb46d8d959664dee637bddf401380ea1fa` | H.1 source pin, backup `source-2` |
| `target/preflight.json` (the same, with `cc3de14f…` in both places) | 462 | `8b69db50121b2cc997318bf129dfbca996b5bd0e7d53482693b4e731c7547012` | H.1 `target_preflight` |

The two files differ in exactly two JSON strings. The digest's other inputs
are host observations, and they are equal on both sides: same boot (W4 and W5
`d7a1d856…`), no remount, no kernel change. So the digest is not equal. With
a representative passed snapshot, the test computes `d0b945bf…` (A2 config)
and `46c4e86a…` (B2 config). On lab02 they differ in the same way. Only the
values differ, because the snapshot fields (machine ID, mount ID, inode) are
not in the non-private evidence.

### 2.3 Every `HostGeneration` field, A2 capture vs B2 capture

| Field | Source of the value | Changed by the W4 handoff? | Diff rule |
| --- | --- | --- | --- |
| `HelperSHA256` | `/proc/self/exe` (`generation_linux.go:119-126`) | yes, A2 → B2 | allowed (the policy pair) |
| `Artifacts.Helper` | = `HelperSHA256` (`generation_linux.go:144`) | yes | cleared |
| `ResourceEnvelope.NodeExecutableSHA256` | = `HelperSHA256` (`generation_linux.go:146`), checked against the node process (`resource_envelope_linux.go:95`) | yes | cleared |
| `CgroupDevice`/`CgroupInode` | the delegated helper cgroup | inode 90129 → 102477 | allowed (`allow_cgroup_recreation=true`) |
| **`PreflightPolicySHA256`** | §2.1 | **yes** (the node-agent pin) | **must be equal → refusal** |
| `ProfileSHA256`, `RuntimeProfile*` | `smoke-profile.json` + `helper.json`'s recovery state (`reboot_fence.go:10-15`, `internal/hostruntime/profile.go:283`) | no (both are pinned and unchanged by the handoff) | equal |
| other `Artifacts` (firecracker, jailer, kernel, rootfs, data disk, initrd) | the profile | no | equal |
| other `ResourceEnvelope` fields (policy, host bytes, fleet, reserve, cgroup limits) | `helper.json` + the unit `MemoryMax` values | no (the unit changes only `ExecStart`) | equal |
| boot, machine, arch, kernel, CPU, workspace device/inode, filesystem | host | no | equal |
| `Compatibility` (incl. Firecracker/jailer version, device layout) | `checkpoint/manifest.go:63-73` | no | equal |

The author's open question is answered: `ProfileSHA256` does not change.
Neither does any other field.

### 2.4 Reproduction tests (PR #583)

Since the (b′) fix the localhelper test is an ordinary test without a skip
gate, renamed `TestW4HandoffSelfRepinPassesTransitionDiff` (§6.4); the
hostruntime refusal test is unchanged. As written for #583:
The localhelper test asserts the intended outcome. While the defect is
present, it **skips** with `KNOWN DEFECT m5-w5-i2-preflight-repin`. With
`SHAPEBOX_KNOWN_DEFECTS=fail`, it **fails**. The repo had no known-defect
convention before; the variable follows the `SHAPEBOX_*` test-variable
prefix. Each test has a control that must pass, and the skip runs only after
the control has passed, so it cannot hide a control regression. The
hostruntime test pins the refusal path itself and passes now and after (b′).

- `internal/localhelper/transition_preflight_repin_test.go`:
  `TestKnownDefectW4HandoffPreflightRepinRefusesTransitionDiff`. No build tag
  and no privilege. It chains, in order:
  1. it rebuilds the W4 source bytes and checks them against `249d8f64…`;
  2. it applies the handoff's rewrite rule and checks the result against
     `8b69db50…`;
  3. it loads both with `installer.LoadConfig` (the helper's load path);
  4. it computes both digests with the helper's real `preflightPolicy`;
  5. it builds the W5 I.1 policy, whose `SHA256()` must equal the CP's
     `a74a8f5b…`;
  6. it builds W4-shaped generations: helper A2→B2, `Artifacts.Helper`, the
     envelope node executable, cgroup inode 90129→102477;
  7. it calls `hostruntime.ValidateCheckpointTransitionDiff`.

  Control: the same pair with equal digests is accepted.
- `internal/hostruntime/checkpoint_transition_preflight_repin_linux_test.go`:
  `TestAssembleTransitionEvidenceRefusesPreflightDigestDrift` (renamed from
  `TestKnownDefectAssembleTransitionEvidenceRefusesRepinnedPreflight` in review,
  see the decision above). Linux, root in a container, no `--privileged`. It
  runs the real I.2 assembly over protected, signed captures:
  - a new epoch-3 renewal on the target helper, which differs from the
    accepted target only in `PreflightPolicySHA256`, returns
    `ErrRecoveryRequired`;
  - the handler answers that with 409.

  Control: the same renewal with the digest unchanged assembles.

Author's run on the guarded lab-host runner (golang:1.27.3, 2026-11-23), with
the hostruntime test still in its known-defect form. The hostruntime
package needs its documented environment: `/etc/machine-id` and
`TMPDIR=/root/tmp` (0700).
- Default: localhelper `SKIP` (`d0b945bf…` ≠ `46c4e86a…`, "checkpoint
  execution environment transition rejected"); hostruntime control `PASS`,
  repinned `SKIP` ("smoke recovery required"); the package `ok`.
  `TestAssembleTransitionEvidenceProtectedRecords` passes beside them.
- `SHAPEBOX_KNOWN_DEFECTS=fail`: both `FAIL` with the defect message,
  and the controls still `PASS`.
- `go vet` of both packages passes, and gofmt is clean.

Review run, same runner, after the rename: gofmt and `go vet` clean.
- Default: localhelper `SKIP` (same digests as above);
  `TestAssembleTransitionEvidenceRefusesPreflightDigestDrift` (both subtests),
  `TestCheckpointTransitionValidDigestDrift`, `TestCheckpointTransition*` and
  `TestAssembleTransitionEvidenceProtectedRecords` `PASS`.
- `SHAPEBOX_KNOWN_DEFECTS=fail`: only the localhelper test `FAIL`s, with
  the defect message; everything else `PASS`es.
- Mutant (the diff also clears `PreflightPolicySHA256`, i.e. a validator-side
  exemption that (b′) rejects): the localhelper test `PASS`es (it detects a fix
  of the composed outcome), and both strict tests `FAIL`
  (`repinned-preflight` gets `<nil>`; `ValidDigestDrift/PreflightPolicySHA256`
  "prohibited valid digest drift accepted").
- The full localhelper package also has `TestOperatorRecoverySocketRefusesExistingLeafAndClosedAdmission`
  failing under `TMPDIR=/root/tmp` ("invalid operator recovery socket path")
  and passing with the default `TMPDIR`. That is environment-only and
  unrelated to this PR, so run localhelper without the hostruntime `TMPDIR`.

### 2.5 After this one: the rest of I.2–I.5

With the digest made comparable, nothing else on the path refuses the W4
shape.

- **I.2 (the rest).**
  - Source lookup, signed acceptances with the trusted key, epoch 2 > 1 (W5
    S1), and source `completed_at` 16:19:54.63Z before the manifest. W5
    shows all the capture fields clean.
  - `requireQualificationSourceWindow`.
  - `pins.revalidate` compares fresh B2 observations with the B2 target
    capture. That is the same code and config, so it is equal. It also needs
    the 15-minute acceptance, which the driver already gates.
- **I.3 (CP).**
  - `transitionPolicyFresh` repeats the diff (`machines/checkpoint_transition_preparation.go:115` at `b9b748aa`), so the
    **CP needs the fix**.
  - `transitionQualificationsFresh` (`:134-159` at `b9b748aa`) needs two things:
    - the source qualification row with the exact source `host_generation`.
      No code deletes `node_qualifications` rows;
    - the Ready target row, with `POLICY_B`'s manifest equal to the target
      `Artifacts` (W4 H.4: policy A's artifacts with `helper` = B2).
  - The remaining checks are machine, checkpoint, ownership and retirement
    rows. W5 A.4 showed each one.
- **I.4/I.5.**
  - `TransitionResumeCommand` validity repeats the diff (`hostruntime/checkpoint_transition_execution.go:31` at `b9b748aa`),
    and the proof binds the evidence hash (`:42` at `b9b748aa`).
  - The launch revalidates against the target (`checkpoint_transition_launch_linux.go:188,257`).
  - None of these compares any other field across the pair.
- **Not on M5's path but the same rule.** `rebootGenerationComparable`
  (`internal/hostruntime/reboot_v3.go:127-141`) "clears exactly the fields that
  ValidateCheckpointTransitionDiff clears". A v3 reboot set that holds A2 and
  B2 generations is therefore `divergent` for the same reason. Any fix must
  move it in step.

What is not covered: a lab-observed digest. The capture files hold
`root.preflight_policy_sha256` and `lane.preflight_policy_sha256`, but
`observe-qualification.sh` does not print them (§5, step 0).

## 3. The intended contract

- `docs/checkpoint-helper-upgrade-compatibility-design.md` ("Required
  evidence and permitted differences"):
  - "Helper executable and helper-dependent artifact/envelope executable
    fields: only exact old/new digests covered by a reviewed administrator
    policy".
  - "**Preflight policy**, envelope limits, isolation policy, network mode:
    Unchanged in this first policy; **helper-dependent digest subfields may
    change only where explicitly enumerated** and all other fields remain
    equal".
  - "a pair of opaque hashes cannot establish an allowed difference".
- The validator (#220, `b315745e`, 16 Nov: "explicit helper upgrade
  transition policy and pure compatibility checks") enumerates three
  helper-dependent fields: `HelperSHA256`, `Artifacts.Helper` and the
  envelope's node executable. It has no way to enumerate a subfield inside
  the opaque `PreflightPolicySHA256`.
- The handoff (#290, `0d8a259a`, 17 Nov;
  `docs/runbooks/checkpoint-transition-handoff.md:30`) says "Target preflight
  JSON may change only the node-agent artifact path/hash". The M5 runbook
  (H.1) and G7 then carried that over. The handoff's tests (Python, systemd)
  never run the validator. The validator's tests use one shared
  `PreflightPolicySHA256` (`internal/hostruntime/checkpoint_transition_test.go:26`). No report
  before W5 shows transition evidence assembled in a lab.

So full-digest equality was intended only as "the rest of the preflight is
unchanged". The node-agent pin is helper-dependent in exactly the doc's
sense, because the helper and node run that file
(`resource_envelope_linux.go:95` binds the node process to
`/opt/agents-cloud-services/releases/<HelperSHA256>/node-agent`). Neither
side was wrong alone. The gap is at the seam between #290 and `b315745e`.

## 4. Fix options

Notation: the *self pin* means a node-agent artifact
`{path: /opt/agents-cloud-services/releases/<H>/node-agent, sha256: <H>}`,
where `H` = the generation's `HelperSHA256`. That path convention is already
hard-coded in `resource_envelope_linux.go:95`, in serviceinstall and in the
handoff tool.

| Option | What changes | What may change undetected | Current lab02 install (A2 capture, REV_S2 CP) | Cost / risk |
| --- | --- | --- | --- | --- |
| **(a) exempt via a "preflight minus node-agent" digest** | Adds a field to `HostGeneration` (a digest with the node-agent entry masked, plus the pin). The diff allows a full-digest change iff the masked digests are equal and the pins are the policy's source and target self pins. Helper, CP, node, launch and `reboot_v3` all change | Only the node-agent pin, and only between the policy's two exact helpers | **Cannot help.** The A2 capture has no masked digest; its opaque one binds the old preimage forever | Schema change in every generation and CP receipt decoder; a validator change in 4 consumers |
| **(a′) counterfactual digest** (a variant of (a) that keeps compatibility) | The evidence carries the target's exact preflight-policy preimage, which is self-authenticating: `sha256(preimage)` must equal the target digest. Every validator recomputes it with the target self pin replaced by the policy's source self pin, and requires the result to equal the source's opaque digest. The rest is as (a) | Same as (a). Every other config and host field is proven equal by hash | **Can help** only with **a fixed CP and a fixed helper (B3)**. Needs a new policy **A2 → B3** (the source helper is fixed by the capture), a new helper-pair audit A2→B3, and a CP binary swap on lab02, for which no tool exists | The most code in the most security-critical comparison: a shared canonical policy struct for CP and helper, an evidence version bump, exact-bytes canonical checks |
| **(b) exclude the node-agent artifact from the digest** | `localhelper/policy.go` only (preimage version 2) | **Any** node-agent pin (even one that is not the running binary) can change without a generation change. `Observe` still checks the pinned file's hash (`installer/preflight.go:474-484`) | Cannot help: v1 (A2) and v2 (B3) digests never compare | Small, but it loses the "pin = running binary" fact. Superseded by (b′) |
| **(b′) self-relative digest** (recommended product fix) | `localhelper/policy.go` + `hostruntime/policy.go`. A node-agent artifact that is exactly the self pin is hashed as a fixed `self` marker; any other pin is hashed literally (preimage version 2). The observer needs `HelperSHA256`, which `policyGeneration` already has (`hostruntime/policy.go:21-25` at `49a1a075`). **The validator, CP, node and `reboot_v3` do not change.** The strict-equality test stays | Nothing new. A self re-pin A→B is invisible to the digest, but `HelperSHA256` A→B is visible and gated by the exact policy pair and audit. A stale or foreign pin changes the digest as today | Cannot help (v1 vs v2), so a fresh install under `REV_S3` is required | ~30 lines in the helper plus tests. A one-time digest break for all generations, which only matters for checkpoints retained across the upgrade, i.e. today's lab02 |
| **(c) the handoff stops rewriting `preflight.json`** | Tooling only: `checkpoint_transition_handoff.py` (`target_preflight` must equal the installed bytes), the W4 seal payload, runbook H.1, and r4's expectation. No product change | Nothing new: no validator change. But the preflight keeps pinning (and checking) the **source** release, which is no longer executed. The running pair is still bound by `HelperSHA256` + the envelope node identity + the CP artifact policy | **Can help today.** Restore `preflight.json` to `249d8f64…` (the handoff backup `source-2`), restart B2's helper, requalify. Policy A2→B2 and audit `baeb7650…` stay valid; no re-freeze | Source releases can never be removed while the install lives (removing one → `Observe` Blocked → not Ready). A later re-pin is itself a generation break for every retained checkpoint. It needs a reviewed **same-binary helper restart** (the handoff tool refuses `installed == target`) |
| **(d) a separate digest per artifact** (considered) | Splits the digest into config, host and artifact digests | Same as (a′) | Same as (a) | Larger than (b′) with no extra safety |

Compatibility with REV_S2 durable records on lab02, for every product option:
- No transition preparation, attempt or grant row exists (W5 never admitted).
- The checkpoint ownership (v2, rev 3) and the retirement/disposal receipts
  bind **lane generation hashes**, not preflight preimages. They stay valid.
- What blocks (a), (b) and (b′) is only the source **capture's** v1 digest,
  plus the CP's stored source `host_generation`. They cannot be rewritten:
  both are signed or CP-held history, and rewriting them is exactly what the
  contract forbids.

## 5. Recommendation and re-run path

**Product contract: (b′).** The preflight digest binds the node-agent pin
relative to the running helper. A handoff that re-pins to the new helper keeps
the digest. A stale or foreign pin changes it. Reasons:
- The change is the smallest that is correct.
- The strict diff rule and its test stay as they are, with nothing to
  enumerate inside an opaque hash.
- CP, node CLI, launch and `reboot_v3` need no change.
- The helper identity stays bound once, by `HelperSHA256` under the exact
  policy pair.
- Old releases can be removed after a transition. Under (c) they cannot.

(a′) is the only product fix that could finish on the current install. It
needs the most security-critical code plus an untooled CP swap and a new
A2→B3 audit, so it is not worth it.

**Re-run: re-freeze `REV_S3` with (b′) and reinstall.** The A2 source capture
binds the v1 digest forever. Only (a′) or (c) can reuse it.

| # | Step | Wall time |
| --- | --- | --- |
| 0 | (Any path, read-only, recommended first.) The G5 `observe-qualification.sh` prints `root_preflight=`/`lane_preflight=` per capture. One send on lab02 then confirms directly: all A2 captures share one digest, all B2 captures another | 2–3 h incl. review and pins |
| 1 | The (b′) PR. The localhelper test becomes a passing test: pass each config's helper digest to `preflightPolicy` and drop the skip. The hostruntime test stays as it is (the strict refusal is the contract). Add a test that a stale or foreign pin still changes the digest, and a `reboot_v3` set test with A/B generations. Review | 0.5 d |
| 2 | Re-freeze `REV_S3` (G12 delta review, release build), `REV_T3` (build marker only), the G9 helper-pair audit A3/B3, the G3/G10/G16 re-pins | 0.5–1 d |
| 3 | Tear down the current install (r4 abandon as in M-A2, purge parts L/M) | 3 h |
| 4 | W1 (helper pair check), W2 (install A3), W3 (machine, checkpoint, suspend, retire → `resume_retryable`), W4 (handoff A3→B3, the re-pin unchanged), W5 (I.1–I.5), then J/K | ~1 d of windows (W1′–W5 took ≈ 1 day after the REV_S2 freeze) |
| | **Total** | **≈ 2.5–3 days** |

**Faster alternative, if the user prefers (c) as the M5 contract:** finish on
the current install, about one day in total, with no product change and no
re-freeze.
1. Step 0.
2. A reviewed handoff-tool mode for a same-binary preflight restore. It keeps
   the freeze/KVM/`cgroup.kill` barrier, `target_preflight` = the installed
   bytes `249d8f64…`, and the units unchanged. Add systemd-harness tests and
   pins (0.5 d).
3. A lab window right after a renewal: restore, restart the helper, then an
   epoch-3 renewal whose capture shows `preflight` equal to the source's
   (step 0's print) (45 min).
4. W5 with a fresh I.1 policy A2→B2 (`b48da138…` expires 12:56Z today), the
   same audit `baeb7650…`, and the driver re-run (45 min).
5. Before W6: update r4 to bind the restore receipt.

This proves the transition under "preflight unchanged". A later (b′) would
refuse that configuration, because the stale pin is not self. So choose (c)
only as the contract, not as a workaround. The lane-journal ceiling (≈
2026-12-02 22:19Z) allows it.

## 6. The implemented contract (b′)

### 6.1 Rule

`installer.PreflightPolicyDigest(config, snapshot, runningHelperSHA256)`
(`internal/installer/policy_digest.go`; the helper's `localhelper/policy.go`
calls it) hashes preimage **version 2**:

```
{version: 2, node_agent: "self" | "literal" | "none", config, machine_id_hash,
 os_id, os_version, architecture, kernel, filesystem, mount_id, data_device,
 data_inode, controllers}
```

`config` is the loaded `installer.Config` as before, except that a **self pin**
is replaced in place (same index) by `{kind: "node-agent", path: "self",
sha256: "self"}`. A literal pin's path is a clean absolute path and its digest
lowercase hex (`installer.normalize`), so neither can be spelled `self`, and
`node_agent` says which spelling was used.

A node-agent artifact is the self pin **only if every one** of these holds:

1. `runningHelperSHA256` is a 64-character lowercase hex digest. It is the
   `HelperSHA256` of the generation the digest is recorded in:
   `hostruntime.policyGeneration` now observes the host generation first and
   passes `g.HelperSHA256` (the hash of `/proc/self/exe`) to the observer
   (`PolicyObserver func(ctx, helperSHA256)`). There is no second reading of the
   executable. Otherwise: **error, no digest**.
2. The config has exactly one artifact of kind `node-agent` (byte-exact kind;
   `LoadConfig` already refuses duplicate kinds). More than one: **error**.
   None: `node_agent: "none"`, nothing is marked.
3. Its `sha256` is byte-equal to `runningHelperSHA256`, **and** its `path` is
   byte-equal to `/opt/agents-cloud-services/releases/<runningHelperSHA256>/node-agent`
   (`installer.SelfNodeAgentPath`, the split-service release path that
   `resource_envelope_linux.go:95` binds the node process to). No cleaning,
   case folding or symlink resolution: `//`, `/./`, a trailing slash, another
   release root (for example `/opt/agents-cloud-node/releases/…`), another file
   name or another release directory are literal pins.
4. The snapshot holds **exactly one** `node-agent` observation, and it has
   that path and that digest. `installer.Observe` records an observation only
   after `safePath` (no symlink in any path component, a regular file, no
   group/other-writable component) and a successful hash; a mismatch is also a
   `Blocked` finding, which refuses the digest anyway. A pin spelled like the
   self pin without that exact observation (none, two, another path, another
   hash) is an **error, never a literal**.

Every other node-agent pin (stale, foreign, wrong path or hash) is hashed
literally, so it still changes the digest relative to the self pin.

### 6.2 What does not change

`ValidateCheckpointTransitionDiff` (and its strict-equality test
`internal/hostruntime/checkpoint_transition_test.go:96`), the CP (I.3), the node CLI, the launch
check and `reboot_v3`'s `rebootGenerationComparable` are unchanged. A self
re-pin A→B is invisible to the digest, but `HelperSHA256`, `Artifacts.Helper`
and the envelope's node executable still change A→B, and the diff still
requires exactly the policy's source and target helpers.

### 6.3 One-time digest break

No version 2 digest equals a version 1 digest. Every generation recorded by
the first version 2 helper differs from the previous helper's generations in
the preflight digest as well as in `HelperSHA256`. A helper change already
replaces the generation everywhere else, so the break is visible only where
the helper digest is the allowed difference:

- checkpoints **retained across the upgrade** to the first version 2 helper
  cannot be transitioned (I.2/I.3/launch refuse a version 1 source capture
  against a version 2 target). Today that is lab02's `c7fdb796`, captured by
  A2 (REV_S2, version 1): it cannot be carried to any version 2 helper, which
  is why §5 requires a fresh install under `REV_S3`;
- a version 3 reboot generation set (design only) mixing a version 1 and a
  version 2 generation is `divergent`.

No durable record is rewritten: captures, acceptances, CP qualification rows,
checkpoint ownership and retirement/disposal receipts keep their values.
Operator wording: [upgrade limits](operator/upgrade.md#rollback-limits).

### 6.4 Tests

- `internal/installer/policy_digest_test.go`: the self rule (A→B keeps the
  digest; no-pin is helper-independent), every non-self form changes it,
  every other input is still bound, fail-closed errors (helper digest
  missing/uppercase/short/non-hex, two node-agent artifacts, self pin
  unobserved/observed twice/elsewhere/other hash, blocked finding), and the
  input is not rewritten.
- `internal/localhelper/transition_preflight_repin_test.go`: the W4 bytes
  (`249d8f64…`/`8b69db50…`) through `LoadConfig`, the helper's digest and the
  W5 policy `a74a8f5b…`: the self re-pin passes the diff
  (`TestW4HandoffSelfRepinPassesTransitionDiff`; version 2 digest
  `c242fd58…`); a stale or foreign pin is refused; the helper change stays
  gated by the exact pair (other target, other source, reversed pair, a third
  self release, no helper change); version 1 (`d0b945bf…`, `46c4e86a…`, a
  frozen copy of the REV_S2 preimage) never equals version 2, and a version 1
  source with a version 2 target is refused.
- `internal/hostruntime/checkpoint_transition_self_preflight_linux_test.go`
  (`TestAssembleTransitionEvidenceSelfRelativePreflight`): the real I.2
  assembly over protected signed captures whose digests are the real version 2
  digests: an epoch-3 self re-pinned renewal assembles and passes the diff;
  stale and foreign pins return `ErrRecoveryRequired`.
- Unchanged and still passing, the strict rule (b′) relies on:
  `TestAssembleTransitionEvidenceRefusesPreflightDigestDrift`,
  `TestCheckpointTransitionValidDigestDrift` and
  `TestCheckpointTransitionEveryGenerationField`.
- `internal/hostruntime/reboot_v3_preflight_test.go`: an A/B set of self
  re-pinned generations is valid (and binds its lane); stale, foreign and
  version 1 members are `divergent`.
- `internal/hostruntime/policy_test.go`: the observer receives exactly the
  generation's helper digest, only after a valid generation.

The hostruntime tests reach the real digest through
`preflight_digest_bridge_test.go` (package `hostruntime_test`): `installer`
imports `nodeclient`, which imports `hostruntime`, so an in-package test cannot
import it.

Not done here: any lab action, the `REV_S3` re-freeze and its pins,
`docs/implementation-tracker.md`.
