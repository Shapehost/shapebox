# Lab02 M5 step 5: installed same-boot checkpoint transition proof

Status: **independently reviewed plan only; not runnable at `ebe43da0`.** The
[review corrections](#review-corrections-19-november) changed B.2, the timing of
H and I, the human gates and the gap list. This runbook turns
[step 5 of the execution order](milestone-execution-order.md#serialized-lab02-sequence)
into one ordered procedure for a lab-operator delegate, in the form of the
[M3 fresh-cycle runbook](m3-lab02-fresh-cycle.md). Several steps need tooling
that is not committed yet. Each one is marked **[Gn]** and listed, in build
order, in the [gap list](#gap-list-prerequisite-prs-in-order). The delegate
does not start a lab window while any **[Gn]** that the window uses is open.

**Minimal profile revision (19 November).** M5-H3 and M5-H11 are decided: the
proof runs on the **minimal Linux profile** (1 vCPU, 512 MiB, disk 3072,
snapshot 512) with a fresh `--network-rebind` minimal candidate built from
release A's guest agent ([B.3](#b3-guest-image-the-minimal-linux-candidate)),
and the lab XFS image (64 GiB) lives on **lab02's existing data XFS**
(M5-H11 as re-decided on 20 November: no new host disk). Every size
below is recomputed in
[Minimal profile](#minimal-profile-m5-h3-and-the-image-location-m5-h11); the
desktop path is documented as not used.

Do not edit `docs/implementation-tracker.md`. Do not touch lab01, the witness
endpoint, the lab object store or the parent beyond the SSH jump, the
read-only `parent-observe.py` and the read-only
[parent capacity observer](#ap-parent-capacity-pre-check-before-w2-and-before-w3)
(before W2 and W3). **Never reboot lab02 between the transition
admission (I.4) and the end of the teardown (M).** [Why](#why-lab02-must-not-reboot).

## What this proves, and what it does not

The proof runs one fresh, disposable workload through the whole same-boot
transition lifecycle on the installed lab02 services:

1. fresh source qualification on helper revision **A**, with root-owned
   qualification provenance and a resource envelope;
2. a checkpoint (suspend) of a running machine that holds a RAM-only nonce
   and counter and a disk marker;
3. one ordinary resume attempt that is **claimed and then refused before
   launch** by a free-space fault the lab owns, then typed never-launched
   retirement and disposal on helper A (the only predecessor the transition
   admits: `resume_retryable` after typed retirement);
4. a same-boot helper handoff A → **B** (a second node generation on the same
   boot; the helper cgroup is recreated);
5. fresh target qualification on B, an approved transition policy for the
   exact pair, protected evidence, preparation, node acceptance, transition
   admission and the explicit transition launch;
6. guest continuity: same guest boot ID, same process (PID and start ticks),
   the same RAM nonce, a counter that kept counting, the disk marker intact,
   on a jailed Firecracker in B's new cgroup;
7. ordinary observation of the transitioned runtime, a successor suspend, an
   ordinary resume with continuity again;
8. typed collection of the old capture, ordinary stop, typed final cleanup,
   and the expected release of every hold;
9. typed teardown of the installation.

It keeps three kinds of evidence apart, as step 5 requires: local contract
tests (already recorded in the transition docs), this **installed same-host**
proof, and independent-host recovery (not attempted; lab02 and lab01 share one
parent). It does **not** prove: an old still-valid ordinary grant failing to
launch after the transition (source tests only; no live injection here);
the transition under disk or network load; incompatible restore; cross-host
durable suspend; a helper change that alters behaviour (B differs from A only
by a marker, see [B.1](#b1-two-source-revisions)); production installer
upgrade or replay; production release signing. The old
[13345 qualification](../reports/retained-13345-transition-gate-2026-11-16.md)
stays ineligible and is not touched.

## Starting state and precondition

Step 4 ends with the fresh-cycle 2 teardown (r3) of the 19 November
installation ([section](m3-lab02-fresh-cycle.md#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3)).
The coordinator's lab gate recorded at 16:46 UTC on 19 November that r3 was
applied (manifest `0950696e…`, database dropped), its observation had
`absent_failures=0`, and the parent comparison was equal. That is a status
note, not the report; the report
([`m3-lab02-fresh-cycle2-teardown-2026-11-19.md`](../reports/m3-lab02-fresh-cycle2-teardown-2026-11-19.md),
PR #479) is the input. This runbook starts only after:

- the r3 teardown report says applied and independently observed, with no
  CP/node/helper unit, no `/etc/agents-cloud-services`,
  `/opt/agents-cloud-services`, `/var/lib/agents-cloud/m3-desktop-runtime`, no
  VMM, forwarding `0`, and parent comparison equal;
- lab02 boot is still `d7a1d856-0f6c-4926-9782-064907e41b68`, or a new boot
  has been recorded and accepted in writing by the coordinator (then use that
  boot ID everywhere below);
- the lab object store (`agents-cloud-local-object-store.service`, UID/GID
  61003) is present and unchanged. **M5 does not use it**: checkpoint
  artifacts stay in the helper workspace (the fleet owner's
  `<workspace>/fleet/<owner>/checkpoint-artifacts`),
  and no publication backend is configured.

If any of these is not true, stop.

## Source revision and release

### PR #138 is the integration branch; no composition is needed

[PR #138](https://github.com/ccycv/agents-cloud/pull/138) ("Compose network
checkpoint and exec retention qualification", draft) has
**head `codex/network-retention-integration`** and base
`codex/networked-checkpoint-admission`. Checked at integration tip
`ebe43da03b2dbd4397225c3d534ea5a97a058cb3`:

- `git log origin/codex/network-retention-integration..origin/codex/networked-checkpoint-admission`
  is empty: the base (`9e9891a8`) is fully contained in integration;
- `git log origin/codex/network-retention-integration..origin/main` is empty:
  main is fully contained too;
- the PR's head *is* the integration tip, so "#138's diff vs integration" is
  empty by construction. **Nothing is missing from integration, and there is
  nothing to compose.** #138 is not a prerequisite PR for this proof.

What is **obsolete** in #138 is its description: it reports validation at
`767a7943` (42 `test_checkpoint_network*` tests), says receipt-aware harness
wiring is "under development on a separate branch", and predates every
transition, reboot-retirement, M3 and M5 change since. "#138 is pending a
frozen M5 candidate review" therefore means one thing: an independent review
of the exact frozen commit **`REV_S`** (below), after which the coordinator
either updates #138's description to that review or closes it as superseded.
Merging #138 into its old base is neither needed nor useful for this proof.
That decision is [M5-H1](#human-inputs).

The reboot retirement composition is already in integration: #166 was closed,
and its source landed through PR #381 (merge `07182a4e`). The transition
source this proof uses is also in integration:

| PR | Merge | Contents used here |
| --- | --- | --- |
| #285 | `209fdf2a` | protected evidence assembly, `vmctl user checkpoint-transition-*`, same-unit delivery wrapper `checkpoint_transition_delivery.py` |
| #286 | `310fc111` | transition vertical composed onto integration (admission, launch, collection, cleanup, recovery transport) |
| #288 | `e296ba79` | current-helper (v2) never-launched resume retirement |
| #290 | `55158d7f` | guarded same-boot handoff `checkpoint_transition_handoff.py` |
| #291 | `aff7997c` | ordinary resume recovery delivery and terminal receipts |
| #381 | `07182a4e` | reboot retirement (#166, #129, #130) |
| #464 | `94f5be2c` | reboot v3 refusal gates (a transitioned root is refused, typed) |
| #472 | `92e441b4` | revoked node stops with exit 77 (changes the node unit; see [G7](#gap-list-prerequisite-prs-in-order)) |

Every M3 release requirement also stays
([table](m3-lab02-fresh-cycle.md#what-the-new-release-must-contain): #407,
#410, #434, #440, #442, #444, #451), and so do #471 and #473, because the same
node runs the same relays and qualification.

### B.1 Two source revisions

`release-build` compiles with `-trimpath -buildvcs=false -ldflags=-buildid=`
and embeds no version in any binary (`internal/releasebuild/build.go:231`). Two
releases of the same commit under two version strings therefore have
byte-identical `node-agent` binaries, which is not a helper change. The version
and the source commit are written only into the supply-chain files:
`THIRD_PARTY_NOTICES` (`internal/releasebuild/notices.go:16`) and one
`sbom/<binary>.spdx.json` per binary (`internal/releasebuild/sbom.go:188-203`),
which also carry each binary's SHA-256 and size. The proof needs two commits:

- **`REV_S`** (source, helper A): one reviewed integration commit that
  contains every merge above **and** the merged gap PRs G1–G8 and G14. It is frozen
  for the whole step. The independent review of `REV_S` is the "frozen M5
  candidate review" (G12, M5-H1).
- **`REV_T`** (target, helper B): exactly one reviewed commit **whose parent is
  `REV_S`** and whose diff only adds a build marker under `cmd/node-agent/`
  (G9). The marker must be **linked into the binary**: a package variable read,
  without side effect, by an `init` function in the marker file itself, which the
  Go runtime's existing package initialization runs before `main` in every
  `node-agent` process. Because the diff may only add files, no existing function
  can read it. A file the compiler ignores, or a symbol the linker drops as dead
  code, leaves `HELPER_B = HELPER_A`. The release built
  from `REV_T` differs from release A in `bin/node-agent` and in the
  version-bearing supply-chain files only. The delegate checks this on the two
  signed manifests and archives (B.2): every other file, including
  `bin/guest-agent`, `bin/control-plane`, `bin/control-plane-recovery`,
  `bin/vmctl` (and so the `.vmctl` companion, a copy of it) and the packaged
  `share/` files, is equal in hash, size and mode; and the supply-chain files
  are equal once the version, source commit and node-agent hash and size are
  normalized. Anything else stops B.

This is deliberately the smallest honest helper pair. It proves the transition
protocol and lifecycle on real KVM. It does not prove that a behavioural
helper change is RAM-compatible; that needs its own reviewed pair and policy.

### B.2 Build, deliver and verify both releases

Run [fresh-cycle C.1](m3-lab02-fresh-cycle.md#c1-build-the-signed-lab-release-and-mac-vmctl-mac)
twice, unchanged except for these values:

| Value | Release A | Release B |
| --- | --- | --- |
| `REV` | `REV_S` | `REV_T` |
| `VER` | `v0.0.0-lab+m5.<REV_S8>` | `v0.0.0-lab+m5.<REV_T8>` |
| merge check list in C.1 | add `f5327853 92e441b4 aaacc278 07182a4e 55158d7f e296ba79`, the G1–G8 and G14 merges, and `ac5c66aa` (G15: K.1, and the clean helper shutdown r4's step 02 requires) | as A, plus `git rev-parse REV_T^ = REV_S` and `git diff --name-only REV_S REV_T` = the two G9 files only (`cmd/node-agent/build_marker.go` and its test `cmd/node-agent/build_marker_test.go`) |
| Mac `vmctl-darwin` | built from `REV_S` | not built (B's `vmctl` is never used) |

Each build uses its own disposable key inside its own `--network none`
container, as in C.1. Record both archive, manifest, signature, companion and
public-key hashes. Then compare the two builds (both are this run's own
outputs; the script only reads them). A plain "only `bin/node-agent` differs"
check cannot pass: `THIRD_PARTY_NOTICES` and all five `sbom/*.spdx.json` embed
the version and source commit, so they always differ
([B.1](#b1-two-source-revisions)). The check therefore requires an exact
differing set and normalizes the supply-chain files. It is the committed
**G11a** script `scripts/lab/m5_manifest_compare.py`, byte-equal to the listing
this section held until 21 November, which W1 extracted and ran (SHA-256
`ae2a82ed9deda17d38ba6435fb033620a7b20a662c12d0eabebe6d03cc9fb65a`,
[W1 report](../reports/m5-lab02-w1-2026-11-21.md#manifest-comparison)). The
window runs the pinned file, never a listing:

```bash
CMP=$K/scripts/lab/m5_manifest_compare.py
shasum -a 256 "$CMP"                                     # = its pin row (G11a)
/usr/bin/python3 -I "$CMP" "$RA/build-a" "$RB/build-a" "$VER_A" "$VER_B" > "$E/manifest-cmp.txt"; echo "manifest_cmp=$?"
```

The script reads each release's `agents-cloud-<VER>-linux-amd64.manifest.json`
and the supply-chain members of its `.tar.gz`. It exits 0 only when all of
these hold, and 1 otherwise (a missing file, member or argument raises, exit 1):

- both manifests list the same paths;
- the paths whose `(sha256, size, mode)` differ are exactly `bin/node-agent`,
  `THIRD_PARTY_NOTICES` and the five `sbom/*.spdx.json`;
- the two `bin/node-agent` hashes differ;
- each supply-chain file of B equals A's after replacing, in B's text, `VER_B`
  by `VER_A`, B's `source_commit` by A's, B's node-agent hash by A's, and
  `Shipped binary, <B size> bytes` by A's.

It prints `differs [...]`, one `<file> normalized_equal` or `<file> DIFFERS`
per supply-chain file, then `helper_a` and `helper_b`. It does not check the
archive members against the manifest: the signature and the archive are
authenticated by the companion's `release verify` in C.2 on lab02 (and were by
W1's Mac `vmctl release verify`). `test_m5_manifest_compare.py` reproduces W1's
output byte for byte on the two W1 builds. It also refuses (exit 1) an extra
differing file (by hash, size, mode, or a file only one release has), a changed
guest agent, a supply-chain difference the normalization cannot remove, equal
helpers and a missing input.

Pass: `manifest_cmp=0`; `differs` lists exactly `THIRD_PARTY_NOTICES`,
`bin/node-agent` and the five `sbom/*.spdx.json`; each supply-chain file
`normalized_equal`. `HELPER_A` and `HELPER_B` are the printed
`helper_a`/`helper_b` values (distinct by the check).

Deliver and verify each release on lab02 with the steps of
[fresh-cycle C.2](m3-lab02-fresh-cycle.md#c2-deliver-and-verify-the-release-on-lab02),
except that the verify payload is the M5 one. The fresh-cycle
`release-verify.sh` derives `v0.0.0-lab+m3.$REL` itself, so it refuses an M5
release ([W1 stop 1](../reports/m5-lab02-w1-2026-11-21.md#stop-1-c2s-payload-hardcodes-the-m3-version)).
It stays unchanged for M3. **G11a**'s `scripts/lab/m5_lab02/release-verify.sh`
is the same payload with two changes:

- the version is a composed input `VER`: the profile tag is exactly `m3` or
  `m5`, and the suffix must equal `REL`;
- a second wrong-version refusal: the other profile tag's version of the same
  `REL`.

`test_m5_lab02_release_verify.py` checks that its body is the M3 body with only
these changes, and runs it on the two W1 builds: the `m3` string refuses each M5
release, and the `m5` string verifies and extracts it. The stage is still
`/opt/agents-cloud-lab/release-m3-<REV8>-<DAY>`, made by the unchanged
fresh-cycle `release-stage.sh`. Its `extracted/` is what the G3 tool's
`RELEASE_DIR_NAME`, `minimal-admission.sh` (B.3) and `handoff-stage.sh` (H) read.
For each release, with its `REV8`, `VER`, `DAY` (its C.1 build day) and `R`
(its C.1 directory, `RA` or `RB`):

```bash
compose "$E/release-stage-$REV8.sh" "$X/release-stage.sh" REL=$REV8 DAY=$DAY; send "$E/release-stage-$REV8" "$E/release-stage-$REV8.sh"
T=/opt/agents-cloud-lab/release-m3-$REV8-$DAY; B=agents-cloud-$VER-linux-amd64
for f in tar.gz manifest.json manifest.sig vmctl; do /usr/bin/python3 "$U" "$R/build-a/$B.$f" "$T/dist/$B.$f"; done
/usr/bin/python3 "$U" "$R/release-signing-test.pub.pem" "$T/trust/release-signing-test.pub.pem"
/usr/bin/python3 "$U" "$K/scripts/release/verify-bootstrap.py" "$T/tools/verify-bootstrap.py"
compose "$E/release-verify-$REV8.sh" "$X5/release-verify.sh" REL=$REV8 DAY=$DAY VER=$VER ARCHIVE_SHA=<..> \
  MANIFEST_SHA=<..> SIG_SHA=<..> COMPANION_SHA=<..> KEY_SHA=<..>           # [G11a]; the release's B.2 values
send "$E/release-verify-$REV8" "$E/release-verify-$REV8.sh"
```

Pass: as C.2, with both refusals: `refused_as_expected v0.0.0-lab+other` and
`refused_as_expected v0.0.0-lab+m3.<REV8>`. Release B is only extracted and
verified; nothing is installed from it until [H](#h-same-boot-handoff-a--b-window-w4).

### B.3 Guest image: the minimal Linux candidate

**M5-H3 decided (19 November): the minimal Linux profile.** W1 builds one fresh
minimal candidate with release A's `guest-agent` and verifies it read-only; D
installs it; D.7's automatic qualification is its first boot. The sizes and the
shape are in [Minimal profile](#minimal-profile-m5-h3-and-the-image-location-m5-h11).

Why a fresh candidate, and why this build mode:

- It must carry release A's `guest-agent` (built from `REV_S`): the continuity
  probe (G8) runs through guest exec and needs the current exec protocol, and
  the transition requires guest artifacts to stay identical between A and B,
  which B.2 checks. The 16 November minimal candidates on lab02
  (`candidate-YtRcg9uJ`, built with the `e6c21ba` runtime bundle's agent, and
  the failed `G8jvIrWf`, `qlJGLlkO`, `10iAnDk6`, `I8YA49M5`) are refused by
  `minimal-verify.sh` and by the G3 tool.
- It is built with **`--network-rebind`**. The template is
  `restricted_ipv4_egress`, and the CP refuses a checkpoint of such a machine
  unless the node's qualification evidence and the running machine's evidence
  both report `NetworkRebind` (`internal/machines/checkpoint_network.go`,
  called by `checkpoint.go:130` at suspend and `checkpoint_resume.go:42`). The
  helper sets that only when the guest's `ready` answer carries
  `network-rebind-v1` (`internal/hostruntime/checkpoint_network.go:20`), which
  the guest agent announces only with `--firecracker-network-rebind`
  (`cmd/guest-agent/main.go:26`). `build-linux-rootfs.sh --network-rebind`
  writes exactly that unit and the static `eth0` profile; the same builder bytes
  (`572104ed…`) built such a candidate on lab02 on 16 November.
- It uses the builder unchanged (`build-linux-rootfs.sh` `572104ed…`, unchanged
  since `59418209`), online, with no package or snapshot cache. On 16 November
  three online builds and one package-cache build on lab02 failed on snapshot
  HTTP 502/503 before a local-snapshot build succeeded ([report](../reports/fresh-m0-lab-02-2026-11-16.md#first-network-candidate-build-failed));
  on 19 November the desktop builder fetched from the same snapshot without
  error. A fetch failure (`builder_exit=100`) stops B.3; a cache-mode build
  needs its own reviewed payload change.

**The desktop path is not used.** Fresh-cycle C.3–C.5 (`build-desktop-rootfs.sh`)
stay documented for M3 only. Beyond the disk size (a desktop layout needs a
160,768 MiB image, [sizing report](../reports/m5-lab02-disk-sizing-2026-11-19.md)),
the desktop image's agent runs without `--firecracker-network-rebind`
(`build-desktop-rootfs.sh:295`), so E.4 on a `restricted_ipv4_egress` desktop
template would have been refused by the CP.

Payloads (`scripts/lab/m5_lab02/minimal-*.sh`, tests
`scripts/lab/test_m5_lab02_minimal.py`), sent as fresh-cycle C.3–C.5 are, after
release A is verified on lab02 (B.2, with the M5 `release-verify.sh`). `REL`/`DAY` are release A's C.2
values; `AGENT` is release A's manifest value of `bin/guest-agent`; `SRC` is the
`REV_S` worktree of B.2:

```bash
S=/opt/agents-cloud-lab/linux-build-$REV_S8-$DAY
compose "$E/minimal-stage.sh" "$X5/minimal-stage.sh" REL=$REV_S8 DAY=$DAY; send "$E/minimal-stage" "$E/minimal-stage.sh"
for f in build-linux-rootfs.sh normalize-linux-ext4.py verified_package_cache.py verified_snapshot_cache.py linux_snapshot_pins.json; do
  /usr/bin/python3 "$U" "$SRC/scripts/lab/$f" "$S/$f"; done
compose "$E/minimal-admission.sh" "$X5/minimal-admission.sh" REL=$REV_S8 DAY=$DAY AGENT_SHA=$AGENT
send "$E/minimal-admission" "$E/minimal-admission.sh"         # must end ADMISSION_OK
compose "$E/minimal-build.sh" "$X5/minimal-build.sh" REL=$REV_S8 DAY=$DAY AGENT_SHA=$AGENT
send "$E/minimal-build" "$E/minimal-build.sh"                 # one send, run_in_background (qga.py has no timeout); builder limit 40 min
compose "$E/minimal-verify.sh" "$X5/minimal-verify.sh" CANDIDATE=$CAND AGENT_SHA=$AGENT
send "$E/minimal-verify" "$E/minimal-verify.sh"               # must end CANDIDATE_OK
```

- `minimal-stage.sh` creates the root `0700` stage once.
- `minimal-admission.sh` copies release A's verified `bin/guest-agent` into the
  stage and checks: only the six expected files; the five builder inputs at
  their pins (the builder copies its four siblings from its own directory); the
  19 November (r3) teardown receipt and no M3 or M5 installation path, image or
  unit; no `agents-cloud-linux-image-*` unit; the builder's tools, host pins
  (BusyBox, `mke2fs`, `mke2fs.conf`) and Ubuntu archive keyring; the builder base
  `/var/lib/agents-cloud/linux-images` root `0700` (it lists the existing
  entries); 12 GiB free data and 4 GiB `MemAvailable` (the builder's own
  floors); a static x86-64 agent.
- `minimal-build.sh` re-checks the pins, creates `build.started` (a second send
  refuses), and runs `build-linux-rootfs.sh "$S/guest-agent" --network-rebind`
  once. `CAND` is the basename of its `Build directory:` line;
  `builder_exit=0` is required. On any other exit, keep the candidate directory
  and `build.log`, and stop; a rebuild is a new reviewed decision.
- `minimal-verify.sh` (read-only) checks: builder exit 0; root `0700`; no
  builder unit or mount; every `SHA256SUMS` row, including
  `network-tool-versions.txt`; the agent row and the agent embedded in
  `root.ext4` equal `AGENT`; the builder's copies of its five inputs
  (`build-script.sh` and the four siblings) and of BusyBox equal the pins of
  the admission and build payloads, and so do the manifest's `inputs` (so the
  candidate came from exactly the pinned builder, not only a builder that writes
  the same manifest); no package or snapshot cache staging or provenance file
  (a package-cache-only build writes the same manifest); `root.ext4`/`data.ext4` are 2 GiB/1 GiB; the
  manifest (every key but `inputs`) equals the G3 tool's `CANDIDATE_MANIFEST`
  (unqualified, `--network-rebind` profile, pinned base and snapshot, no
  preview, no cache); the guest-agent unit's `ExecStart` carries
  `--firecracker-network-rebind` and the profile file is exact;
  `guest-file-stream` enabled and no preview unit; the guest commands G8 and
  the helper's probes use (`bash`, `systemd-run`, `systemctl`, `sha256sum`,
  `mkfifo`, `date`, `sleep`, `sync`, `mv`, `rm`, `mkdir`, `cat`, `busybox`);
  the Ubuntu base signature and the three snapshot `InRelease` files against
  the host's distribution keyrings. Its `== pins` block gives `root.ext4`,
  `data.ext4`, `build-manifest.json` and `SHA256SUMS` for the G3 pin PR
  (`CANDIDATE_NAME`, `CANDIDATE_PINS`) and the artifact policy's `rootfs` and
  `data_disk` (D.7).

The candidate is **unqualified** until D.7. Its qualification on lab02 is:
`minimal-verify.sh` (inputs and content), then D.7's automatic qualification
(the helper boots exactly the template shape from the smoke profile, runs its
guest probes and records `NetworkRebind` in its evidence; the node becomes
Ready only if it passes), then E.2/E.2a (G8 probe and guest memory headroom in the source
machine). The artifact policy (D.7) registers the candidate's `rootfs` and
`data_disk` hashes, copied from the `minimal-verify.sh` output, never typed;
policy B (H.4) differs only in `helper`.

Qualification **records** `NetworkRebind` but does not require it
(`runner_linux.go:322` sets it from the guest's `ready` capabilities; no
check refuses a qualification without it). A candidate whose agent lacked the
flag would still reach Ready and be refused only at E.4 (`ErrNoCapacity`,
before any change). `minimal-verify.sh`'s `rebind_unit` and `rebind_profile`
checks are therefore the guard, before anything is installed.

## Minimal profile (M5-H3) and the image location (M5-H11)

Decided by the user on 19 November, from the
[disk sizing report](../reports/m5-lab02-disk-sizing-2026-11-19.md) (PR #491):

- **M5-H3 = minimal Linux profile** for the transition proof, not the desktop.
- **M5-H11 = no new host disk (user, 20 November)**, replacing the 19 November
  "new host disk of about 80 GiB". The fully allocated lab XFS image lives on
  lab02's existing data XFS (`vdb`, mounted at `/var/lib/agents-cloud`), at
  `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`. That is a lab-named
  directory beside the installer `data_dir`, outside every product directory.
  The read-only survey ([#495](../reports/m5-lab02-disk-survey-2026-11-19.md))
  measured 89,058 MiB free there. Everything else stays as G3 and #483 have it:
  the image is fully allocated, the loop device has discard off, the XFS is
  mounted `rw,prjquota` at `/var/lib/agents-cloud/m5-desktop-runtime` (the
  installer `data_dir`), and the workspace is a directory on it.
  [Fit](#g3-lab02-fit).
  - The dedicated-disk path is **not used**. Its tooling (the first revision of
    PR #496, `cf50a0c3`: a parent attach payload and a lab02 format/mount
    payload) was dropped before review.

### The shape: the smallest the proof runs on

The disk requirement is linear in the copy unit `c = memory_mib + disk_mib + 64`
(12 times) and the machine budget `M = disk_mib + snapshot_mib` (4 times), so
each field is set to its floor:

| Field | Value | Floor and why |
| --- | --- | --- |
| `disk_mib` | **3072** | Hard floor for this image: the helper refuses a machine whose `root.ext4` + `data.ext4` exceed `disk_mib` (`validateDiskArtifactBudget`, `internal/hostruntime/artifact_bounds.go:26-41`), and the reviewed builder makes them exactly 2 GiB + 1 GiB (`build-linux-rootfs.sh` `truncate -s`, asserted by `linux_product_fixture.py` and the G3 manifest check). Going lower means a builder revision (below). |
| `snapshot_mib` | **512** | Only offline persistent snapshots use it (`persistent_linux.go:45`); the proof takes none. Its floor is the qualification reserve, which must equal `M` (`qualification_lane.go:333`) and must hold the qualification artifacts: 177 MiB of lane journal and provenance + root + data + kernel + jailer + Firecracker twice (`qualificationArtifactsFit`, `qualification_lane.go:114-127`). With `R = 3584` that leaves 335 MiB for kernel + jailer + 2 × Firecracker. The G3 tool measures it on lab02 from the real files (`preflight` prints `qualification_fit_mib`; `node-prepare` refuses before any change if it does not fit). 256 would leave 79 MiB and save 1 GiB of image. |
| `memory_mib` | **512** | The product floor is 128 (`Shape.Valid`). The image's default is 1024 (`linux_product_fixture.py`). The guest is Ubuntu 24.04 userspace: systemd as PID 1, udev, journald (volatile, capped at 32 MiB by the builder), two static Go guest-agent processes (control on vsock 1024, and `--file-stream`), and during the proof the G8 unit (`MemoryMax` 32 MiB) and short exec shells; kernel 6.1 with Firecracker's config. No guest footprint measurement of this image exists in the repository (review, 19 November): the 16 November minimal candidate was never booted (`candidate-YtRcg9uJ-verified.json`, `inner_microvm_boot_performed: false`), the M2 256 MiB runtime was a different, 256 MiB-disk image, and the only related figure is host-side: the restored VMM cgroup's `memory.current` of 23–89 MB shortly after resuming a 1024 MiB guest of the qualified Ubuntu base ([M0 baseline](../reports/m0-baseline-and-compatibility-2026-11-17.md#cpu-and-ram), pages touched since the restore, a lower bound, not the guest's use). So 512 keeps about 2× headroom over a typical footprint of that set (an estimate, 150–250 MiB) for page cache and exec. Lower buys little: `disk_mib` dominates `c`, so 384 saves 2 GiB of image and 256 saves 3 GiB (≤ 5 %). Every capture also writes `memory_mib` bytes, so 512 halves each memory copy in the I timing budget. It is **measured before any irreversible step**: D.7's qualification boots exactly this shape (`runner_linux.go:270`) and must pass for Ready, and E.2a reads the running source guest's `MemAvailable` and `oom_kill`. |
| `overhead_mib` | 512 | Host-side VMM allowance in the memory budget; no effect on disk. The product fixture's value; not lowered. |
| `vcpus`, `pids_max` | 1, 64 | The minimal image's product values; no effect on disk. The host check `fleet vCPUs + reserve vCPUs ≤ host CPUs` holds (1 + 1 ≤ 4). |

Shape `{"version":1,"vcpus":1,"memory_mib":512,"overhead_mib":512,"disk_mib":3072,"snapshot_mib":512,"pids_max":64}`,
`runtime_profile_sha256` `0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1`
(Go field order; the G3 test re-derives the desktop example's digest the same way).

### Sizing derivation

With the report's formulas (`M = d + s`, `c = m + d + 64`, `R = M`, `I` = the
two image copies on the lab XFS):

- CP node capacity = fleet limit = project quota disk = **`M + 6c`** (the CP
  peak at the K.1 successor suspend, [table](#sizing));
- lab XFS usable need = **`4M + 12c + 1792 + I`** = `2(M + 6c) + 2R + 768 + 1024 + I`
  (the helper's free-space check at the peak, on top of every reservation and a
  running qualification already written, plus the image copies and a 1024 MiB
  state margin);
- image = need ÷ 0.97 (3 % XFS overhead), rounded up to a whole GiB;
- data XFS free needed before `data-fs`: image + G3's 16 GiB floor
  (`HOST_FREE_FLOOR_MIB`, measured by `statvfs` on `/var/lib/agents-cloud`).

For the chosen shape: `M` = 3072 + 512 = 3584, `c` = 512 + 3072 + 64 = 3648,
`I` = 2048 + 1024 = 3072. CP capacity = 3584 + 6 × 3648 = **25472 MiB**. Need =
4 × 3584 + 12 × 3648 + 1792 + 3072 = 14336 + 43776 + 4864 = **62976 MiB** (=
(25472 + 3584 + 768) + (25472 + 3584 + 3072 + 1024)). Image = ⌈62976 / 0.97⌉ =
64925 → **65536 MiB (64 GiB)**.

| Shape (vCPU / memory + overhead / disk / snapshot) | `c` | `M` = `R` | CP capacity, fleet, quota (MiB) | Usable need (MiB) | Image (MiB) | Data XFS free needed (image + 16 GiB, MiB) |
| --- | --- | --- | --- | --- | --- | --- |
| Desktop 2 / 2048 + 512 / 6144 / 6144 (not used) | 8256 | 12288 | 61824 | 155136 | 160768 | 177152 |
| Minimal image default 1 / 1024 + 512 / 3072 / 3072 | 4160 | 6144 | 31104 | 79360 | 81920 | 98304 (does not fit 89,058) |
| Minimal 1 / 1024 + 512 / 3072 / 512 (fallback if 512 MiB fails) | 4160 | 3584 | 28544 | 69120 | 71680 | 88064 (fits by 994 MiB only: no) |
| **Chosen: minimal 1 / 512 + 512 / 3072 / 512** | **3648** | **3584** | **25472** | **62976** | **65536** | **81920** (fits; 7,138 MiB spare) |
| Minimal 1 / 256 + 512 / 3072 / 512 (not chosen) | 3392 | 3584 | 23936 | 59904 | 62464 | 78848 |

CP memory capacity is `memory_mib + overhead_mib` = 1024 MiB (2560 for the
desktop); the qualification reserve is 1 vCPU / 1024 MiB / 3584 MiB.

**Fits the existing data XFS.** The chosen shape needs 65,536 + 16,384 =
81,920 MiB free on lab02's data XFS before `data-fs`. The survey measured
89,058 MiB, so there are **7,138 MiB (about 7 GiB) to spare**.

Other things live on the same filesystem: the desktop and minimal candidates in
`desktop-images/` and `linux-images/`, the kernel, the M3 and d03d recovery
anchors, and the build caches. W1's fresh minimal candidate is written there
too, before D. The builder writes sparse images: the 16 November candidate
`YtRcg9uJ` is 479.5 MiB allocated in all, of which its `root.ext4` and
`data.ext4` are 243.5 MiB of 3 GiB apparent (survey #495). An online build
(B.3) also keeps its package archives in the candidate, and the four failed
online attempts of 16 November left 1,311 MiB of root trees. Expect W1 to take
about 0.5–1.5 GiB; the builder and `minimal-admission.sh` refuse below 12 GiB
free, which never binds here. That leaves about 5.5–6.5 GiB above the floor.

D.1's `preflight` re-measures (`data_xfs_free_bytes`, `lab_image_fits`) after
W1, and D.1a's `data-fs` measures again with the same rule immediately before
it creates anything. If the margin is gone, D stops there before any change. Freeing space on the data XFS
(the survey's [candidates](../reports/m5-lab02-disk-survey-2026-11-19.md)) is a
separate, reviewed decision. Never shrink the floor or the image to make it fit.

The 1024 MiB-memory fallback (88,064 MiB) would leave under 1 GiB, so falling
back to it needs a new M5-H11 decision.

Levers not taken (each keeps every claim of the proof; numbers for the chosen
shape):

- **Smaller images** (a builder revision, for example `root.ext4` 1 GiB and
  `data.ext4` 256 MiB, `disk_mib` 1280): the image would be about 33 GiB. It
  changes the reviewed product builder and its fixture expectations and needs
  a measured tree size; not needed to fit the decided disk.
- **K.2 before the K.1 resume** (report lever 3): −1 `c` from the helper peak
  (image about 61 GiB); it needs the G15 owner's confirmation first.
- **Physical-occupancy sizing** (report lever 4): it relaxes G3's fail-closed
  bound.

### What changed in the M5 tooling and what other PRs must use

| Item | Desktop assumption (before) | Minimal profile (now) |
| --- | --- | --- |
| G3 `SHAPE` / `SHAPE_SHA` | 2 / 2048 + 512 / 6144 / 6144, `35861c6a…` | 1 / 512 + 512 / 3072 / 512, `0881026e…` |
| G3 capacity (fleet, `cp_node_capacity`, `cp_project_quota`) | 2 vCPU / 2560 MiB / 61824 MiB | 1 vCPU / 1024 MiB / **25472 MiB** |
| G3 qualification reserve | 2 / 2560 / 12288 | 1 / 1024 / 3584 (derived from `SHAPE`); `qualification_fit()` checks the artifacts fit it |
| G3 lab image, `data-fs` need | 160768 MiB, 155136 usable | **65536 MiB**, 62976 usable (free after copies ≥ 59904) |
| G3 candidate | `/var/lib/agents-cloud/desktop-images/<CAND>`, manifest `template: linux-desktop`, 4 GiB + 1 GiB | `/var/lib/agents-cloud/linux-images/<CAND>`, manifest exactly `CANDIDATE_MANIFEST` (network-rebind, 2 GiB + 1 GiB); copies at `<DATA>/linux-images/<CAND>`; every earlier desktop and 16 November minimal candidate refused |
| G3 template | the desktop example | new `cp_template` in the `node-prepare` receipt: `m5-linux-minimal`, pool `lab`, `restricted_ipv4_egress`, the shape and its digest; D.7 adds `artifact_policy_id` |
| Installer `data_dir` | `/var/lib/agents-cloud/m5-desktop-runtime` | **unchanged**: a name only. #487's `observe-qualification.sh` (`STATE=`), #483's fault pair (`WS`) and G3 bind this path |
| Node `desktop_relay: true` | — | unchanged; a node setting, harmless with no desktop guest |
| G4 (#483) fault | — | confirmed shape-agnostic: `fault-quota-set.sh` reads `memory_mib` and `disk_mib` from the checkpoint's manifest (`need` = 3648 MiB, limit 1824 MiB, pre-claim floor 2 × 3648 + 768 = 8064 MiB, far below the lab XFS free space) |
| G5 (#487) observation | — | no shape assumption; `observe-qualification.sh` will show reserve 1 / 1024 / 3584 and capacity 1 / 1024 / 25472, `observe-ownership.sh` manifest resources `memory_mib=512 … disk_mib=3072` |
| G7 (#492) delivery and handoff | — | no shape or image assumption: `handoff-stage.sh` pins the installed `smoke-profile.json` from current bytes. It must keep doing so (never a desktop path or shape), and W3's measured `delivery_wall_ms` is on the minimal machine. Since #492's review both wrappers import only the standard library (their own closure), so no desktop module is involved |
| G8 continuity probe | "present in the release guest images" | needs `bash`, coreutils, `systemd-run`, `systemctl`: `minimal-verify.sh` checks each in the candidate; the unit's `MemoryMax` 32 MiB fits |
| G14 driver | launch allowance for the "full-disk target copy" of the desktop | memory copy 512 MiB, disks reflinked; the allowance is measured as before |
| G15 | helper checks 4 vCPU / 5120 MiB against 2 / 2560 | fixed in PR #498 without doubling the fleet: the helper checks 1 vCPU / 1024 MiB / 25472 MiB at the K.1 resume, exactly the fleet |

## Human inputs

The delegate records each answer verbatim in the phase's report and stops if
one is missing. None has a default.

| ID | Decision | Needed by | Form of the answer |
| --- | --- | --- | --- |
| **M5-H1** | Frozen candidate: `REV_S` (40 hex) after its independent review (G12); and what happens to PR #138 (description updated to that review, or closed as superseded) | B | the commit, the review link, and `update` or `close` for #138 |
| **M5-H2** | Helper pair and policy: approve `REV_T` (G9) and the helper-pair audit document; the transition policy's `policy_id` (32 hex), `not_before`, `expires_at` (recommended: the W5 window plus 2 h, never more than 24 h), `allow_cgroup_recreation: true` (required: the handoff recreates the helper cgroup) and `audit_evidence_sha256` (the audit document's SHA-256). **Re-run (re-freeze step 5):** the pair is `REV_S2`/`REV_T2`, the audit is [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md), and `audit_evidence_sha256` is `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8` (commit `9992d12b`), never the first pair's `ee2eec9e…` | B (pair), I.1 (policy) | the values, written by the approver; the delegate never chooses a policy ID or window |
| **M5-H3** | Guest image and the capacity numbers that G3 computes. **Decided 19 November: `minimal`** ([B.3](#b3-guest-image-the-minimal-linux-candidate)); numbers as merged in G3 for the shape 1 / 512 + 512 / 3072 / 512: fleet, CP node capacity and project quota 1 vCPU / 1024 MiB / 25472 MiB, reserve 1 / 1024 / 3584, image 65536 MiB ([derivation](#sizing-derivation)) | B.3, G3 | decided |
| **M5-H4** | Approval (**amended 19 November**: option D of the [G4 design note](m5-g4-predecessor-fault.md), chosen by the user) of the injected predecessor fault: a temporary XFS project quota on exactly the machine's fleet directory `<workspace>/fleet/<OWNER>` on the G3 lab filesystem. `fault-quota-set.sh` sets that one directory's project ID to 46104 with `PROJINHERIT` and a project hard limit of half the resume's `memory_mib + disk_mib + 64`, right before F.3; `fault-quota-clear.sh` removes the limit and restores the directory's recorded project ID and flags byte for byte right after F.3. Nothing else on the filesystem, and no file or record of the product, is changed | F.2, F.3 | `approve` in writing |
| **M5-H5** | Approval of each gap PR (G2–G11b, G14) and of each lab window: W1 (B, releases and candidate), W2 (D, install), W3 (E–G, source checkpoint, fault, retirement, disposal), W4 (H, handoff), W5 (I–K, transition to cleanup), W6 (M, teardown) | each window | review approvals; window approval in the task brief, naming the window (W5's also names the G14 driver's `launch_allowance_s`, [rules](#the-g14-driver)) |
| **M5-H6** | Go-ahead for each **irreversible** step, in writing: (a) the faulted resume (F.3; the claim is durable, so the checkpoint can never resume ordinarily again, only through retirement); (b) the retirement of the claimed attempt (F.4; the attempt can never resume); (c) the disposal of the retired attempt (F.5); (d) the handoff (H.2; helper A's process and cgroup end; recovery stops being automatic once node admission may have reopened); (e) the transition chain I.2–I.5 including the admission (I.4; from here the node's root holds two generations and cannot be reboot-retired, see [below](#why-lab02-must-not-reboot)) — given **once, before I.2**, for the whole chain, because waiting for a human at I.4 does not fit the [timing](#timing-of-i2i5); the driver stops without retry on any failed check, and a stop after I.4 but before I.5 obtained a launch grant is settled only by `checkpoint-transition-cancel` ([G18](#gap-list-prerequisite-prs-in-order)), which needs its own `go` under this item ([G18](#gap-list-prerequisite-prs-in-order)); that `go` also covers its one discard delivery ([after a G18 cancellation](#after-a-g18-cancellation)), and no chain follows a cancel in this run; (f) the collection of the old capture (K.2; deletes the source capture); (g) the final cleanup (K.3; fences the machine to deleted); (h) the r4 teardown apply (M), after its plan review | F.3, F.4, F.5, H.2, before I.2, K.2, K.3, M | `go` per step, at the step (except (e)) |
| **M5-H7** | End of run: the node identity: `revoke` (with the raw `vmctl user node-revoke` of the [teardown runbook](m3-lab02-teardown.md)) or `not-revoked` (with the decision record) before teardown. **Decided 22 November (coordinator, under the user's delegation): `revoke`** ([W6 decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)) | M | as in fresh-cycle H1 |
| **M5-H8** | End of run: the database `ac_m3_*`/`ac_m5_*` of this install: `keep` or `drop` after the verified dump. **Decided 22 November (coordinator, under the user's delegation): `drop` after the verified dump** | M | `keep` or `drop` |
| **M5-H9** | End of run: the archived secrets in the teardown anchors: `retain` or `purge` (there is still no M5 purge tool; H3′'s `lab-m3-purge` binds only the 19 November anchors). **Decided 22 November (coordinator, under the user's delegation): archive, then purge** with a separate reviewed tool after M.6 | after M | `retain`, `purge` or "not decided" |
| **M5-H10** | Node `relay_project_percent` (recommended `50`, as fresh-cycle H5). **Decided: `50`** (G3 writes it explicitly) | G3 | an integer |
| **M5-H11** | Where the G3 lab image lives. **Decided 20 November: no new host disk**. The fully allocated image is `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` on lab02's existing data XFS (89,058 MiB free; the image plus the 16 GiB floor need 81,920; [fit](#g3-lab02-fit)). This replaces the 19 November "new host disk of about 80 GiB" (not used) | before W2 (D.1a) | decided |

## Why lab02 must not reboot

A transition-admitted machine has incarnations on two node generations
([design §1.1](../design/multi-generation-reboot-contract.md#11-a-transition-always-spans-two-generations)).
Reboot retirement binds exactly one old generation (B1–B14 of that design), and
every registration, inventory, retirement and collection path refuses version 3
with `reboot_registration_v3_unsupported` (#464). Steps 3+ of that design are
not implemented and need a human security review. So a reboot after I.4, at any
phase including after cleanup, leaves the root with no typed recovery path. Before
I.4 a reboot is recoverable only by the existing single-generation paths, and
only before the handoff (H.2). **A reboot at any point is a stop; after I.4 it is
an escalation to the coordinator, not an operator action.** The teardown (M)
must therefore run on the same boot as the transition.

## Gates that still apply

All of [fresh-cycle A](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window)
(Mac power, port 18443, Docker, lab02 and parent baseline) and its
[conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase) apply
unchanged (bash, absolute paths, `compose`/`send`, pin checks before first use,
no sandbox for lab commands). Its general stop conditions apply, plus:

- any `vmctl` admission or node-agent delivery whose outcome is uncertain
  (timeout, transport error, wrapper receipt not `command_exit: 0`): stop,
  keep the work directory, **never** start a new delivery run for the same
  operation without a review decision ([settlement](#settlement-and-stop-table));
- any of the [I.2–I.5 deadlines](#timing-of-i2i5) missed (the preparation's
  9 minutes, or the target qualification acceptance's 15 minutes): stop at the
  next step boundary; never send the next step late;
- a continuity check fails (J.2, K.1): record the failure, do **not** retry,
  and continue only with the typed settlement steps (J–K) under M5-H6;
- a `4429 capacity` or capacity refusal at any admission: record and stop;
  do not change capacity inside a window;
- any wrapper or handoff refusal (`refused:` or a Python exception): stop.

Rotation and memory-headroom gates of the M3 browser executor do not apply:
M5 uses no browser stream. Keep the Mac awake (`caffeinate`) for each window.

**`caffeinate` does not prevent clamshell sleep** (W3c, 21–22 November;
[W3c report](../reports/m5-lab02-w3c-2026-11-21.md)).

What happened:
- W3c ran with the lid closed. A.1 passed at 19:19:31Z
  (`AppleClamshellState = Yes`, `AppleClamshellCausesSleep = No`), and
  `caffeinate -dims -t 14400` was started.
- At 23:10:07Z the Mac logged "Entering DarkWake state due to 'Clamshell
  Sleep'". The closed-lid condition had been lost mid-window. The evidence does
  not show why, for example the external display disconnecting or powering off.
- `caffeinate` was still running. Its assertions held the Mac only in DarkWake
  (display off), not in full wake.
- At 23:19:31Z, the second its `-t` bound ended, the Mac entered full sleep
  "due to 'Clamshell Sleep'". It then cycled Sleep/DarkWake, including a
  15-second full wake at 05:52:53Z that went straight back to clamshell sleep,
  until a full wake at 06:49:05Z.

What this means:
- `caffeinate` and `pmset -g assertions` cover **idle** sleep only.
  `PreventUserIdleSystemSleep` (`-i`), `PreventSystemSleep` (`-s`, AC only) and
  `PreventUserIdleDisplaySleep` (`-d`) listed by `pmset -g assertions` say
  nothing about lid-closed sleep. Closing the lid is a forced sleep that these
  assertions do not override; at most `-s` deferred it into DarkWake.
- `pmset -g assertions` is not a lid check. The only A.1 signal is
  `ioreg -r -k AppleClamshellState -d 1`: with the lid closed, the Mac stays
  awake only while `AppleClamshellCausesSleep = No`.
- With the lid closed, that signal stays `No` only while macOS is in Apple's
  closed-display mode. That needs AC power and an attached, awake external
  display, and Apple also lists an external keyboard or mouse. The condition
  can be lost at any time during a window.
- The other way to stop lid-closed sleep is `sudo pmset -a disablesleep 1`
  (undocumented; `disablesleep 0` reverts it). It is **not** used: it changes a
  persistent system setting, needs root on the Mac, and A.1 promises the
  user's power settings stay unchanged. Using it would be the user's decision.
- Simplest is to keep the lid open on AC power for the window. The 23:20:14Z
  "Thermal Emergency Sleep" line is a further reason not to run long windows
  with the lid closed.

A window that may wait for a human answer must therefore:
- choose `WINDOW_S` to cover the longest expected wait;
- re-run A.1 in full right before every step that follows a wait: the
  `ioreg` clamshell line, `pmset -g systemstate` with Graphics, and the
  `pmset -g log` Sleep/DarkWake check. If `caffeinate` has ended, restart it
  with a new bound.
- treat any Sleep or DarkWake line inside the window, or
  `AppleClamshellCausesSleep = Yes` while the lid is closed, as the brief's
  "Mac slept: stop at a safe point".

## Phases

`K` is a clean checkout at or after the pins merge the window needs: the G11a
pins merge for W1, and the G11b pins merge for W2 and later. Variables are as
in the fresh cycle (`TOOLS`, `Q`, `U`, `PO`, `compose`, `send`). New:

```bash
X5=$K/scripts/lab/m5_lab02          # [G5][G7][G16][G11a] M5 payloads (G7: deliver.sh, delivery-stage.sh, handoff-*.sh; G16: minimal-*.sh; G11a: release-verify.sh)
DT=$(shasum -a 256 "$K/scripts/lab/checkpoint_transition_delivery.py" | cut -c1-64)   # = its pin row
HT=$(shasum -a 256 "$K/scripts/lab/checkpoint_transition_handoff.py" | cut -c1-64)    # = its pin row
DAY_D=<YYYYMMDD of F.0, the delivery staging; kept for W3-W5>
# deliver <evidence-name> KEY=VALUE...: compose and send one G7 delivery (stable CLI:
# scripts/lab/m5_lab02/DELIVERY.md). The composed file is kept; never resend it.
deliver() { local n=$1; shift; compose "$E/$n.sh" "$X5/deliver.sh" TOOL8=${DT:0:8} DAY=$DAY_D TOOL_SHA=$DT "$@"; send "$E/$n" "$E/$n.sh"; }
E=$TOOLS/m5-lab02-<phase>-$DAY      # one new evidence directory per window
C=(--origin https://127.0.0.1:18443 --ca-file "$P/server-ca.pem")
A=(--state-dir "$P/state-admin")
V=$RA/tools/vmctl-darwin            # built from REV_S in B.2
PCAP=$K/scripts/lab/m5_parent_capacity.sh                                              # [G19] Mac wrapper, = its pin row
PCAP_SHA=$(shasum -a 256 "$K/scripts/lab/m5_parent_capacity/observe.py" | cut -c1-64)  # = its pin row
# From W3 on (after D): the M5 node state and database, prepended to EVERY hand-run
# observe-qualification.sh (E.3, E.4, F.2, H.2, H.3, I); the G14 driver prepends STATE itself.
I=$TOOLS/m5-lab02-install-<DAY of W2>; P=$I/private   # W2's directories: P holds the CA, sessions, passwords, keys, SSH config
OQ=(STATE=/var/lib/agents-cloud/m5-desktop-runtime/service-agent DB=<cp-prepare database.name>)
```

**`observe-qualification.sh` always gets `"${OQ[@]}"` after D.** Its `STATE`
default is the M3 node state `/var/lib/agents-cloud/service-agent`, which the
M5 installation does not have. With the default, `identity.json` is unreadable,
so the payload prints no `node_id` and no `node_qualification` lines, and it
still prints **`pending_at_node=none`**. That is fail-open for the E.3, F.2 and
I.2 "no challenge pending" checks. Every hand-run call passes only when its
output's `state=` line is `/var/lib/agents-cloud/m5-desktop-runtime/service-agent`,
its `database=` line is the `cp-prepare` database, and its `node_id=` line is
NODE. Any other output is a stop before the step that needs it (read-only;
nothing to settle). (W2 review, PR #529.)
Since the [W3 E.4 stop fixes](#w3-e4-stop-fixes-21-november) the payload also
fails closed: with no readable identity it prints `pending_at_node=unreadable`
(never `none`), and a call that cannot observe what it was asked for ends with
an `observation=refused …` line and exit 3. Every hand-run call also passes
only with QGA `exitcode` 0 and no `observation=refused` line.

### A. Pre-checks (every window)

Fresh-cycle A.1–A.4, then `observe-state.sh` and `parent-observe.py` into the
window's evidence directory. Pass as in the fresh cycle; boot unchanged.
Before W2 and before W3, also [A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3).
Every window also follows [A.G](#ag-lab-host-drain-and-the-parent-comparison-every-window).

**`observe-state.sh` on the M5 installation (W3 and later).** The payload is
the pinned M3 file and reads M3 paths: `/var/lib/agents-cloud/service-agent/identity.json`,
`/var/lib/agents-cloud/service-install/complete.json` and
`/var/lib/agents-cloud/m3-desktop-runtime/workspace/fleet`. On this
installation it prints `FileNotFoundError` for the first two (in `stderr.txt`)
and a fleet count of `0`. **Those three lines are not evidence.** Fresh-cycle
A.4's "`identity.json` naming NODE" does not apply. The A pass from W3 on is:
- boot `d7a1d856…` (W2's) and no `reboot-required`;
- CP `active/enabled`, helper and node `active/disabled`, network `active/exited`;
- one `127.0.0.1:18443` listener;
- 0 established SSH sessions (the tunnel is not open yet);
- `no_vmm`.

Then take the node ID from
`observe-qualification.sh "${OQ[@]}"` (`node_id=` = NODE). From W3 on, that call is part
of A. `ip_forward` reads `1`, which is the plan's owned forwarding. No pass
condition in E–M reads the three M3-path lines. The A.G closing comparison of
the opening and closing observations still applies, because both print the same
errors. (W2 review, PR #529.)

**Tunnel for W3–W5.** The CP is reached only through the owned tunnel, and W2
closed it. Each window opens a new one after A.2 (`lsof_exit=1`), with a name
it has not used before (`w3`, `w4`, `w5`):

```bash
"$K/scripts/lab/m3_lab02_fresh/tunnel-supervisor.sh" "$I" w3 &
sleep 5; lsof -nP -iTCP:18443 -sTCP:LISTEN     # only the tunnel's ssh, on 127.0.0.1
```

It uses W2's `$I/private/task-guest-ssh.conf`. The pinned supervisor refuses a
configuration without the exact line `Host m3-lab02-forward` and always
connects to that alias. The M5 file therefore keeps that `Host` alias and sets
`User ac-m5-forward` and `IdentityFile $P/m5-forward-key`. The alias is a local
name on the Mac only; the guest account is `ac-m5-forward`. That is correct, and
nothing on lab02 sees the alias. Close the tunnel at the window's end by
killing the supervisor's PID (`tunnel-<name>.jsonl`'s `supervisor_pid`). The
log then has a `supervisor-exit` line and no `ssh-exit` line, because the
supervisor's EXIT trap kills ssh. Check that `lsof_exit=1` afterwards. The log
is written to W2's `$I`, not the window's `E`; copy it into `E` for the report.

### A.G Lab-host drain and the parent comparison (every window)

**Why.** The parent comparison (`parent-observe.py` at A.4 and at the window's
close, then `lab-m3-teardown parent-compare`) is strict. Any change in
`containers`, `firewall`, `services` or lab01's `vm_uuid` stops the window. The
parent also runs Docker for two kinds of work outside this runbook:
- lab-host test runs (`labci-run.sh`);
- other projects.

W1 hit this stop on 21 November
([report](../reports/m5-lab02-w1-resume-2026-11-21.md#parent-comparison-not-equal)).
A lab-host review run that started before the gate closed ended inside the
window, and another project started a container.

**Drain (coordinator, before briefing the operator).** `labci-run.sh` checks the
gate only when it starts, so a run that started earlier keeps going. When it
ends, it removes its containers (`<run>-pg` and `<run>-go`) and its bridge
network `labci-<run>`. Removing a bridge network also removes Docker's iptables
rules for that bridge, so the firewall hash changes as well.

1. Write a gate line that does not begin with `open`, for example
   `draining: W<n> (<UTC>)`. From then on the runner refuses new runs.
2. Wait until every lab-host run that started before that line has printed its
   `labci: exit` line, or its owner has stopped it. Do not stop another
   delegate's run yourself. Never touch other projects' containers.
3. Brief the operator with the drained runs' names, or "none in flight". The
   operator then closes the gate for its window as in the fresh cycle.

**In practice no coordinator has written a `draining:` line.** W2, W3, W3b,
W3c, M5-H9 part L and W1′ all ran the operator drain below. The coordinator
brief, under the 2026-11-22 delegation, does not write to the gate file. So the
operator drain is the normal path, not a fallback. A brief that says "none in
flight" without a `draining:` line in the gate file is not a drain. (W1′ review,
PR #568.)

**When the brief's drain cannot be checked (operator).** This applies when the
gate file has no `draining:` line, or when the brief's drain statement names a
time or state that does not match the window. The operator does not wait for
the coordinator, and it does not treat the brief as a drain. In this order:
1. Write its own `closed W<n> (<UTC>)` line first. The runner refuses every
   run that starts after that.
2. Take one extra read-only observation, `parent-observe.py` into
   `"$E/parent-drain-check.json"`.
3. Pass: it lists no `<run>-pg`/`<run>-go` container. A run in flight shows up
   here, because a lab-host run keeps its containers until it ends.
4. If one is listed, do not touch it and send nothing to lab02. Either wait,
   with the gate still closed, until it is gone in a further observation, or
   stop and report.
5. Record it in the report as "operator drain, no coordinator `draining:` line".

Closing the gate *before* the observation matters. If the observation comes
first, a run that starts between the observation and the gate line is seen only
by A.4 (if its containers already exist) or by the closing comparison. A.4's
check below still applies unchanged. W2 (PR #529) observed 5 s before it closed
the gate; its A.4 and closing comparison were equal, so nothing was missed
there.

**Operator check at A.4.** `parent-before.json` must list no container named by
a lab-host run: none of the brief's drained runs, and no `<run>-pg`/`<run>-go`
of a run still in flight. If one is there, the drain is incomplete. Stop before
the first lab02 send and report. Nothing is settled, because nothing was sent.

**Reading a non-equal comparison.** It stays a stop. Taking nothing new from
the parent, the report records from the two JSON files:
- the containers added and removed;
- whether `services` and `vm_uuid` are equal;
- both firewall hashes;
- lab02's opening and closing `observe-state.sh`.

The reviewer may attribute the difference to other tenants only when all of
these hold:
1. only `containers` and/or `firewall` differ;
2. `services` and lab01's `vm_uuid` are equal;
3. every container added or removed is outside the agents-cloud lab (another
   project, or a lab-host test run), and none is the operator's own;
4. the window ran no parent command beyond the read-only observers and the
   SSH jump of the QGA runner and the tunnel;
5. lab02's closing observation equals the opening one, except the timestamp,
   free space and memory.

A firewall attribution is always inferred: the observer hashes the normalized
rules and keeps no rule list. Accepting the attribution is the coordinator's and
the user's decision. Record it before the next window starts. A difference at a
window's close that came after its last lab02 step leaves nothing to settle;
one found before a later step stops that window there.

**Not done: excluding Docker from the comparison.** Making the comparison ignore
non-agents-cloud containers and Docker-managed firewall rules would need two
changes:
- a new `parent-observe.py` (now the untracked `$TOOLS` file pinned `9c2fc155…`)
  that hashes Docker-managed rules separately from all others. Docker-managed
  rules are those in the `DOCKER*` chains and those naming `docker0` or a
  `br-<id>` bridge;
- a matching `parent-compare` in `cmd/lab-m3-teardown`, which runs from `fefb1350`.

Both are pinned and shared with the M3 fresh cycle and the teardowns. So this
needs its own reviewed PR with new pins, not a runbook edit. The split must be
made rule by rule, not chain by chain: libvirt's NAT and forward rules for
lab01 and lab02 share the built-in `FORWARD` and `POSTROUTING` chains with
Docker's rules.

### A.P Parent capacity pre-check (before W2 and before W3)

**Why.** lab02's data disk `vdb` is `agents-cloud-m0-02/data.raw`, a **sparse**
96 GiB raw file on the parent's root filesystem (39.6 GiB allocated on
19 November). G3's image is fully allocated **inside lab02 only**; the parent
allocates its blocks only as the guest writes them
([residual risk](#g3-lab02-fit)). If the parent's filesystem fills, lab02 cannot
write. So the parent's free space is checked before the two windows that start
writing the image and the proof's state: W2 (D, the installation and the image)
and W3 (E–G, the source workload, checkpoint and fault). `parent-observe.py`
reports no space and stays the unchanged comparison baseline; this is a
separate observer [G19].

**Run** (`/bin/bash`, outside any sandbox, after A and before D.1 or E.1):

```bash
/bin/bash "$PCAP" "$E/parent-capacity" "$PCAP_SHA" 30; echo "pcap_exit=$?"
```

It sends the pinned `observe.py` once over the same strict SSH path as
`parent-observe.py` and runs only read-only commands on the parent
(`virsh -r`, `qemu-img info -U -f <driver type>`, `df`, `stat`;
[README](../../scripts/lab/m5_parent_capacity/README.md)). It prints `df` of the
filesystems holding the libvirt pools, each lab01/lab02 disk image's virtual size,
allocated size and remaining possible growth, the domains' state and disk errors,
lab02's disk `error_policy` (the `<driver>` attributes only; nothing else of the
domain XML leaves the parent), and `margin_bytes = avail − remaining growth` of
every writable lab01 and lab02 image on that filesystem.

**Pass:** `pcap_exit=0`, `mac_check=pass`, last line `parent_capacity_ok=true`,
and lab02's `vdb` line reads `write_error_action=pause_on_enospc` or
`pause_on_any_error` ([below](#what-lab02s-error_policy-means-if-the-parent-fills)).
Record `margin_bytes`, the `fs` line and lab02's `lab02_disk_error_policy` lines
in the window's report.

**Stop** on anything else: `parent_capacity_ok=false` (margin below the
threshold, any `problems=` token, `mac_check=fail:…`, an SSH failure or timeout),
or a lab02 `write_error_action` of `guest_io_error`, `ignored` or `invalid`.
Nothing has been sent to lab02 in the window yet, so nothing needs settling:
do not start D or E, keep the evidence and escalate to the coordinator. Freeing
parent space and changing the domain XML are parent changes outside this runbook;
the options and owners are in the
[parent survey](../reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md#recommendation-where-180-gib-could-come-from).
Never lower the threshold inside a window; another value is set only in the
window approval (M5-H5).

**The threshold (30 GiB).** The margin already subtracts every block lab01 and
lab02 could still write (all of lab02's `vdb`, where the G3 image lives, and its
`vda`; lab01's disks; qcow2 metadata). So `margin ≥ 30 GiB` means: even if both
guests filled every disk, 30 GiB of the parent filesystem would be left for its
other tenants (other projects' Docker volumes and `/opt` checkouts, the journal),
which can grow during the window without this check seeing it. On 19 November
the figures were about 201.5 GiB free and 107 GiB of growth, a margin of about
94 GiB. The check is a snapshot at the window start; it is repeated before W3
for that reason.

#### What lab02's `error_policy` means if the parent fills

QEMU applies the disk's `error_policy` (writes) and `rerror_policy` (reads) when
a request to the image file fails on the parent. A full parent filesystem makes
**writes** that need a new block fail with `ENOSPC`; reads allocate nothing, so
`rerror_policy` does not matter for capacity and is only recorded (an unset
`rerror_policy` takes `error_policy`'s value unless that is `enospc`: libvirt
12.0.0 `src/qemu/qemu_command.c:1533-1541`). The unset default below is QEMU's
block backend's (`werror=enospc`, `rerror=report`: QEMU 10.2.1, the Ubuntu 26.04
version, `block/block-backend.c:368-369`, applied through `hw/block/block.c:245`).

| lab02 `vdb` `error_policy` (printed) | `write_error_action` | What happens when the parent is full | For M5 |
| --- | --- | --- | --- |
| absent (`unset`): libvirt passes nothing and QEMU's block default `werror=enospc` applies | `pause_on_enospc` | the whole VM is **paused** (`virsh domstate --reason`: `paused (I/O error)`; `domblkerror`: `no space`). The guest sees no error; the failed request is retried when the domain is resumed. Any other write error still reaches the guest as an I/O error | allowed. lab02 freezes with its CP, node and helper, while the Mac's clocks and the Mac-side deadlines keep running; the guest clock jumps on resume. A pause is a **stop**: I.2–I.5 deadlines and acceptance freshness are lost, and the next pre-check fails with `lab02_paused_on_io_error`. Resuming lab02 (`virsh resume`) and freeing space are parent changes outside this runbook: escalate. It is not a reboot, so lab02's boot is unchanged |
| `enospc` | `pause_on_enospc` | as above | allowed, as above |
| `stop` | `pause_on_any_error` | paused on any write error, `ENOSPC` included | allowed, as above |
| `report` | `guest_io_error` | the write fails **inside lab02** with `EIO`: the data XFS (and the nested lab XFS and object store on it) gets I/O errors and may shut down; the product's journals, checkpoint files and database can be damaged mid-proof | **stop before W2/W3**; changing the policy is a parent change for the coordinator |
| `ignore` | `ignored` | the write is dropped and the guest is told it succeeded: silent data loss | **stop**, as for `report` |

Until the first A.P run, lab02's policy is not in evidence (the domain XML is not
in the repository); the earlier "with none set, QEMU pauses" was an assumption
that A.P now records. The same applies to `vda` (`os.qcow2`, also thin), which
A.P prints too; a pause from either disk freezes lab02 alike.

### B. Releases and candidate (window W1)

B.1–B.3 above. Output: release A and B directories verified on lab02, the
manifest comparison, `HELPER_A`, `HELPER_B`, the Mac `vmctl`, and a verified
minimal candidate (`minimal-verify.sh` `CANDIDATE_OK`). Then the G3 pin PR binds
these values (as P-7 did for M3).

### C. Helper-pair audit (no lab access)

The approver of M5-H2 receives: `REV_S`, `REV_T`, `git diff REV_S REV_T`, both
manifests and the comparison output, `HELPER_A`, `HELPER_B`. The G9 audit
document ([m5-helper-pair-audit.md](m5-helper-pair-audit.md)) records them; its SHA-256 is `audit_evidence_sha256`. Nothing is sent
to lab02.

**Re-run (re-freeze steps 4–6).** For `REV_S2`/`REV_T2` the audit is a separate
document, [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md), and its SHA-256 is the re-run's
`audit_evidence_sha256` (`baeb7650…`, commit `9992d12b`). The first-pair audit is not edited and keeps
`ee2eec9e…`. The approver receives `REV_S2`, `REV_T2`, the same diff, `HELPER_A2` and
`HELPER_B2` before W1′. W1′'s signed manifests, their comparison, and the check that
their `bin/node-agent` values equal `HELPER_A2`/`HELPER_B2` go in the **W1′ report, not in
the audit document**, so the audit hash stays valid (its A2.4 item 4). A mismatch stops
the run until a new dated audit, a new hash and a new M5-H2 exist.

### D. Fresh installation (window W2)

Before D.1: [A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3) passed
in this window [G19].

Follow [fresh-cycle D](m3-lab02-fresh-cycle.md#d-fresh-installation) step by
step with the **M5 install tool** (G3) instead of `m3_lab02_install.py`, and
release A. What differs from the M3 install:

| Item | M3 install (19 Nov) | M5 install (G2, G3) |
| --- | --- | --- |
| `resource_envelope` in the service-install config | absent: `helper.json` has no `resource_policy`, so qualification records no resource envelope and the transition contract and the handoff both refuse | `true`, with the same `resource_policy`, `runtime` and `qualification_reserve` |
| `helper.json` `resume_retirement_policy` | absent; the installer cannot write it | version 2, `historical_helper_sha256 = HELPER_A`, `historical_provenance_sha256 = ""`, `historical_helper_path = /opt/agents-cloud-services/releases/<HELPER_A>/node-agent`, `contract = current-qualified-helper-before-start-v1` ([contract](../checkpoint-transition-launch.md#current-helper-retirement-prerequisite)); written by the installer (G2), present **before the first qualification** |
| Installer `data_dir` and runtime workspace | `data_dir` `/var/lib/agents-cloud`; workspace `/var/lib/agents-cloud/m3-desktop-runtime/workspace`, both on lab02's shared filesystem | a lab-owned XFS of a fixed size, from the fully allocated image `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` (on lab02's data XFS, M5-H11) on a loop device, mounted `rw,prjquota` at `/var/lib/agents-cloud/m5-desktop-runtime`, which is also the installer `data_dir`; workspace `/var/lib/agents-cloud/m5-desktop-runtime/workspace` (the G4 fault pair's `WS`, a directory on that mount, not its own mount: the helper's `ValidateRuntimeWorkspace` refuses a workspace that is the `data_dir` or on another mount, and `FICLONE` copies need one filesystem; [G4 contract](m5-g4-predecessor-fault.md#filesystem-contract-for-g3)). The directory name predates M5-H3 and is kept because #487 and #483 bind it. The minimal candidate's `root.ext4`/`data.ext4` are copied onto it, to `<data_dir>/linux-images/<CAND>` ([why](#g3-the-m5-install-tool)) |
| Fleet capacity and qualification reserve | 2 vCPU / 2560 MiB / 12288 MiB, reserve equal | fleet, CP node capacity and project quota 1 vCPU / 1024 MiB / **25472 MiB** (the chain peak at K.1, [sizing](#sizing)); reserve 1 / 1024 / 3584 (one minimal machine) |
| Users and projects | admin, owner, operator, viewer, foreign owner, foreign | admin (platform administrator, owner of the target project) and operator only; the transition API needs administrator plus project write (`checkpoint-transition-admission.md`) |
| Template and artifact policy | `linux-desktop` template; one policy (helper = release A `bin/node-agent`) | template `m5-linux-minimal` (`restricted_ipv4_egress`, shape digest `0881026e…`) from the `node-prepare` receipt's `cp_template`; policy **A** with the minimal candidate's `rootfs`/`data_disk` from `minimal-verify.sh`, plus a second policy **B** registered in H.4 (helper = `HELPER_B`; every other artifact equal) |
| `relay_project_percent` | 50 | 50 (M5-H10) |
| Publication / object store | none | none |

The step-by-step procedure is in [G3: the M5 install tool](#g3-the-m5-install-tool).
D.1–D.8 pass conditions are unchanged except: the plan shows
`resource_envelope` opted in (the plan action "Opt in to fresh helper
resource-envelope observations") and, as its last action, "Write version-2
checkpoint resume retirement policy into helper.json" naming `HELPER_A`, its
release path and the contract; `helper.json` contains the retirement policy,
and `service-apply`'s result and `complete.json` carry the same
`resume_retirement_policy`, read back from the installed `helper.json` before
any service start (G2). The D.8
state observation also runs `observe-qualification.sh` [G5]:

```bash
compose "$E/observe-qualification.sh" "$X5/observe-qualification.sh" STATE=/var/lib/agents-cloud/m5-desktop-runtime/service-agent; send "$E/observe-qualification" "$E/observe-qualification.sh"
```

Pass: the current qualification's `challenge.id`, `provenance_sha256`
(non-empty) and accepted scope `linux_smoke_only`; a matching
`<challenge>.capture.json` and `.accepted.json` under the workspace's
`qualification-provenance/`; root and lane helpers both `HELPER_A`; resource
envelope present. A node that is Ready without a provenance capture stops D.
Leave the installation running.

Take NODE's identity at D.8 from this output's `node_id=` line. Fresh-cycle
D.8's `observe-state.sh` reads only the M3 `identity.json` path (see
[A](#a-pre-checks-every-window)).

**The CP node row reads `inventory_state Ready` and `stored_state Validating`.**
That is the expected steady state, not a lag. The `nodes.state` column admits
only `Validating` and `Revoked` (`migrations/0004_node_enrollment.sql:4`), and
accepting a qualification writes only `qualification_id` and
`qualification_valid_until` (`internal/enrollment/qualification.go`). `Ready` is
computed on every read by the `node_inventory` view
(`migrations/0008_qualification_retirement.sql`). The view requires stored
`Validating`, not revoked, a current certificate, a heartbeat within 2 minutes,
an unexpired current qualification on the reported generation with the
storage evidence, and an approved artifact policy. Every admission in E–K
gates on the view's state, never on `nodes.state`:
- create (`internal/machines/admission.go`), its delivery
  (`internal/machines/delivery.go`), suspend (`guest_exec.go`) and resume
  (`checkpoint_resume.go`) need `Ready` and `linux_microvm`;
- retirement and disposal lock the node row and check the generation.

So `stored_state Validating` never refuses a step. An inventory state other
than `Ready` does refuse one: a missed heartbeat, an expired or retired
qualification, a generation change or a revoked policy. The pass conditions
name the inventory state. (W2 review, PR #529.)

#### G3: the M5 install tool

`scripts/lab/m5_lab02_install.py` (derived from the reviewed M3 tool, which is
unchanged) and its payloads in `scripts/lab/m5_lab02_install/` replace the M3
tool and `install-tool.sh`, `install-stage.sh`, `install-seal.sh`,
`node-plan.sh` and `node-apply.sh` of the fresh cycle. The tool runs only on
lab02 as `python3 -I` (Ubuntu 24.04's Python 3.12; it needs 3.11+ for
`hashlib.file_digest` and refuses, exit 2, on an older interpreter before any
check or change); the Mac only uploads it. Its release A and candidate
constants were filled by the [G3 pin PR](#g3-pin-pr-21-november) from W1's
B.2/B.3 outputs (as P-7 did): release A `v0.0.0-lab+m5.188b31a0` in
`/opt/agents-cloud-lab/release-m3-188b31a0-20261121` (archive `8880aa69…`,
signed manifest `117e9b5e…`, companion `68c46778…`, `key_id` `8712ed27…`,
`bin/node-agent` = `HELPER_A` `d9784ab0…`, `bin/guest-agent` `656c6a33…`) and
`candidate-aXSTmFd4` (`root.ext4` `5b763472…`, `data.ext4` `93016547…`,
`build-manifest.json` `c3dcc2e7…`, `SHA256SUMS` `bf2197b4…`). For the re-run
the release constants name **release A2** instead (`v0.0.0-lab+m5.49a1a075` in
`/opt/agents-cloud-lab/release-m3-49a1a075-20261122`, `bin/node-agent` =
`HELPER_A2` `c0ec99dc…`; the candidate is unchanged):
[REV_S2 step 7](#rev_s2-step-7-g3-re-pin-for-release-a2-and-the-dependent-values-22-november).
Besides the extracted files, `cp-prepare` and `node-prepare` check that the C.2 stage's
`dist/` manifest and companion and its `trust/` key are release A's, and that
the signed manifest's own entries are the extracted pins. While any constant is
unfilled or malformed, every subcommand except `preflight` refuses before any
host change, and `preflight` lists the unfilled names in `pins_missing`
(D.1 expects `[]`).

Why the lab XFS is the installer `data_dir`, not a mount inside it. The
installed helper validates every generation observation with
`installer.ValidateRuntimeWorkspace` (`internal/localhelper/server.go`), which
refuses a workspace that is not strictly below the data directory or not on
the data directory's mount (`internal/installer/preflight.go`). A workspace
that is itself a mount point below `/var/lib/agents-cloud` would therefore
never qualify. The helper also clones the rootfs and data disk into the
workspace with `FICLONE` and has no full-copy fallback
(`internal/hostruntime/storage_linux.go`), so both images must be on the same
filesystem: `data-fs` copies them there (hash-verified, `0400`) and the smoke
profile points at those copies. The installer then puts `service-agent`,
`service-install` (its journal and `complete.json`) and `service-network` on
the lab filesystem too.

Sequence (variables as in fresh-cycle D, with `X5I=$K/scripts/lab/m5_lab02_install`,
`S=/opt/agents-cloud-lab/m5-install-$TOOL8-$DAY`, `TOOL_SHA` the tool's row in
the [pins table](#pins-of-the-committed-m5-files) (filled by G11b from the
bytes the G3 pin PR merged), the forwarding key and SSH user `ac-m5-forward`):

| Step | Payload | Notes |
| --- | --- | --- |
| D.1 | `install-stage.sh WHAT=dir`, upload the tool and `m5-forward.pub`, `install-seal.sh`, `install-tool.sh STEP=preflight` | pass: `pins_missing: []`, `paths_present: []`, `data_mounts: []`, every `lab_tools` true, `image_filesystem` the one `rw` XFS mount of `/dev/vdb` at `/var/lib/agents-cloud`, with its `device` and no `refused` key, `lab_image_path` `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`, `lab_image_fits: true` (`data_xfs_free_bytes` ≥ the 65536 MiB image + the 16 GiB floor = 81,920 MiB; see [lab02 fit](#g3-lab02-fit)), `shape_sha256` `0881026e…`, `qualification_fit_mib.fits: true`, PostgreSQL active, `ip_forward` `0` |
| D.1a | `install-tool.sh STEP=data-fs` | new. Refuses unless `/var/lib/agents-cloud` is exactly one `rw` XFS mount of `/dev/vdb` (lab02's data XFS; the image never lands on the root filesystem), the path resolves to that mount's device (not hidden by another mount), and is a root directory that is not group- or other-writable, nothing exists at the image directory `/var/lib/agents-cloud/lab-m5-workspace-fs` or the mount point and nothing is mounted there, every ancestor of both is a root-owned directory that is not a link and not group- or other-writable (the installer's `data_dir` rule, checked before the image exists), the data XFS has room for the image plus 16 GiB, and the label fits XFS's 12 bytes; verifies the whole source candidate (release A's guest agent) first. Then, each journalled before it happens: the image directory (root `0700`, checked to be on the data XFS), `posix_fallocate` of the image (verified fully allocated), `mkfs.xfs -K -m reflink=1,crc=1 -L ac-m5-ws`, `losetup --find --show`, `discard_max_bytes=0` on the loop device (a trim must not punch holes into the image), `mount -t xfs -o prjquota`, root `0700`, then the image copies. Verifies: one `rw` XFS mount whose super options include `prjquota`, quota accounting and enforcement on, `reflink=1`, the loop backing file, the root at project 0 and **no project 46104** (the install sets no project ID or quota; G4 owns that ID), and free space ≥ the [chain need](#sizing). The receipt records loop device, mount ID and boot ID; later steps refuse on another boot |
| D.2 | `install-tool.sh STEP=route-account` | as fresh-cycle D.2 with user `ac-m5-forward` |
| D.3 | `STEP=cp-prepare`, `STEP=cp-start` | database role/name `ac_m5_*` |
| D.4 | `vmctl user …` | **admin and operator only**: no owner, viewer, foreign owner or foreign user/project; operator gets `operator` on the target project |
| D.5 | `install-stage.sh WHAT=ticket`, `install-tool.sh STEP=node-prepare NODE=…` | refuses before any change if the qualification artifacts (177 MiB + root + data + kernel + jailer + 2 × Firecracker, measured) exceed the 3584 MiB reserve. The receipt carries `qualification_fit_mib`, `cp_template`, `resource_envelope: true`, the `resume_retirement_policy` (version 2, `HELPER_A`, `/opt/agents-cloud-services/releases/<HELPER_A>/node-agent`, contract `current-qualified-helper-before-start-v1`), the fleet capacity, `cp_node_capacity`, `cp_project_quota`, the chain table and `relay_project_percent: 50` |
| D.6 | `node-plan.sh` (adds `TOOL8 DAY TOOL_SHA`), then `node-apply.sh ATTEMPT=apply` (adds `TOOL8 DAY TOOL_SHA`) | `node-plan.sh` ends with the tool's read-only `plan-review`: refuses unless `resource_envelope` is true, the plan's policy is exactly the expected one, the **last** proposed action is the retirement-policy action naming `HELPER_A` and its path, the envelope action is just before it, no publication or reboot-recovery action, `data_dir` and the snapshot's mount ID are the lab mount, capacity and reserve as above, `enable_service` false. `node-apply.sh` keeps the result as `$S/apply-result-apply.json` and runs `apply-verify`: status, `replayed: false`, services active, and the same policy in the result, the installed `complete.json` and `helper.json`; `helper.json` also carries the resource policy and the capacity; the installed node-agent hashes to `HELPER_A` |
| D.7 | `vmctl user …` | `node-capacity.json` and `project-quota.json` are the receipt's `cp_node_capacity` and `cp_project_quota`; `template.json` is its `cp_template` plus `artifact_policy_id` from the registration; `artifact-policy.json` takes `rootfs`/`data_disk` from `minimal-verify.sh`; all copied, never typed. Ready is the minimal candidate's first boot (qualification at the template shape); a qualification failure stops D |
| D.8 | `node-apply.sh ATTEMPT=replay` | replay with **release A's vmctl** (the payload checks `VMCTL_SHA` and `apply-verify` checks the installed vmctl is release A's): replay recomputes `helper.json` from the plan, and a different binary's output makes it refuse. Expect `replayed: true` and the same policy everywhere |

The read-only observation payloads (G5, #487) read the node state from
`/var/lib/agents-cloud/m5-desktop-runtime/service-agent` (D.8 prepends it as
`STATE`), which is exactly where this install puts it: the tool's `node.json`
`state_directory` is `<data_dir>/service-agent`, and the installer creates that
directory there (`internal/serviceinstall/apply.go:149`). They read the
workspace from the installed smoke profile. A test binds the tool's path to the
one `observe-qualification.sh` accepts.

<a id="sizing"></a>Sizing, from the admission checks (one minimal machine of
the 512/512/3072/512 shape; copy unit `memory_mib + disk_mib + 64` = 3648 MiB,
machine disk `disk_mib + snapshot_mib` = 3584 MiB; [derivation](#sizing-derivation)):

| Step | CP (node capacity and project quota) | Helper (fleet limits) |
| --- | --- | --- |
| E.4 suspend | 3584 + 3 × 3648 = 14528 (`internal/machines/checkpoint.go`) | 3584 + 2 × 3648 = 10880 (`fleet_checkpoint.go`) |
| F.3 resume (claimed, refused) | no disk (first resume; `checkpoint_resume.go`) | 10880 + 3648 = 14528 |
| F.5 disposal | checkpoint 3 × 3648 → 2 × 3648 (`checkpoint_resume_disposal.go`) | retired copy released |
| I.4 / I.5 transition | 10880 + 3648 = 14528 (`checkpoint_transition_admission.go`) | 10880 + 3648 = 14528 (`checkpoint_transition_launch_linux.go`) |
| K.1 successor suspend | 14528 + 3 × 3648 = **25472** | 14528 + 2 × 3648 = 21824 |
| K.1 ordinary resume | no disk | 21824 + 3648 = **25472** |

Both peak at 25472 MiB, so the fleet, the CP node capacity and the project
quota are 1 vCPU / 1024 MiB / 25472 MiB (the CP also refuses a node capacity
above the helper's reported fleet limits, `ResourceEnvelope.AllowsCapacity`).
The M3 12288 MiB refuses at E.4. Without F.5 before I.3, K.1 would need
29120 MiB. The helper's own free-space check needs every reservation plus the
qualification reserve plus 768 MiB free (`fleet_linux.go`), measured while
those reservations may already occupy the disk, so the lab filesystem needs
(25472 + 3584 + 768) free on top of (25472 + 3584) occupied, plus the 3072 MiB
image copies and a 1024 MiB state margin: 62976 MiB usable, an image of
65536 MiB with 3 % XFS overhead. `data-fs` checks the usable figure after
`mkfs`. This also leaves the G4 fault's pre-claim floor (2 × 3648 + 768 =
8064 MiB) with a wide margin at F.3 (the helper checks 18880 MiB there). On
real XFS (xfsprogs 6.6) a 160768 MiB image with these `mkfs` options used about
2 % for metadata, so the 3 % allowance holds; it was not re-measured at 64 GiB.

<a id="g3-lab02-fit"></a>**Where the image lives (M5-H11, decided 20 November).**
`/opt/agents-cloud-lab` is on lab02's root ext4 (`vda1`, 24,694,996,480 bytes,
about 23 GiB; [initial guest](../reports/evidence/fresh-m0-lab-02/initial-guest.txt)),
which cannot hold the 64 GiB image. The user decided on 20 November: **no new
host disk**. The image goes on lab02's existing data XFS.

| Item | Value |
| --- | --- |
| Data XFS | `vdb`, 96 GiB, mounted `rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,prjquota` at `/var/lib/agents-cloud` ([survey](../reports/m5-lab02-disk-survey-2026-11-19.md), PR #495) |
| Free there (19 November, 20:06Z) | 93,384,454,144 B = **89,058 MiB** |
| Image | `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`, 65,536 MiB, fully allocated (`posix_fallocate`) |
| Floor left beside it | G3's `HOST_FREE_FLOOR_MIB`, **16 GiB**, unchanged. The data XFS also holds the candidates, the kernel and the recovery anchors |
| Needed before `data-fs` | 81,920 MiB: **fits, with 7,138 MiB to spare** ([sizing](#sizing-derivation)) |
| Image directory | `lab-m5-workspace-fs`, a lab name beside `DATA` (`m5-desktop-runtime`). It is not inside any product directory (`service-*`, `linux-images`, `desktop-images`, `artifacts`, `m3-desktop-runtime`, `.recovery-*`) and not inside `DATA`, which is the mount point. Root `0700`, created and journalled by `data-fs`; its parents `/var/lib/agents-cloud`, `/var/lib`, `/var` and `/` are root directories that are not group- or other-writable |

The rest is unchanged:
- the image is fully allocated and `mkfs.xfs -K` runs on it;
- the loop device has `discard_max_bytes=0`;
- the inner XFS is mounted `rw,prjquota` at `/var/lib/agents-cloud/m5-desktop-runtime`
  (the installer `data_dir`), with the workspace a directory on it.

#483's fault pair checks that the loop's backing file is exactly the new path.
`minimal-admission.sh` refuses when the image already exists there.

**Residual risk (parent).** "Fully allocated" holds **inside lab02 only**.
`posix_fallocate` on the data XFS creates unwritten extents: it reserves the
image's blocks in that filesystem, so no other lab02 writer can take them and
the lab filesystem cannot overcommit lab02's data XFS (G4's premise). It writes
no data blocks to `vdb`. On the parent, lab02's `data.raw` is a **sparse** 96 GiB
file (39.6 GiB allocated on 19 November), so the parent allocates the image's
blocks only when the guest first writes them: `mkfs.xfs -K` (metadata only),
then what the proof writes inside the lab XFS. The exceptions are regions of
`data.raw` already written earlier and freed inside lab02 since; the data XFS
may place the image there, and those are already allocated on the parent.
Measured in the review (privileged `ubuntu:24.04`, xfsprogs 6.6, an outer XFS
on a loop over a sparse 8 GiB file standing in for `data.raw`): a 4 GiB
`posix_fallocate` in the outer XFS left the sparse file at 64 MiB allocated,
`mkfs.xfs -K` on the image left it at 64 MiB, and 256 MiB written inside the
inner XFS raised it to 322 MiB.

The parent had 201.5 GiB free against at most about 107 GiB of growth left in
all the thin VM disks, lab02's `vdb` included
([survey](../reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md#disk-images-virtual-vs-actual)).
That 107 GiB already counts every block lab02 could ever write to `vdb`, the
image included, so the image adds no parent commitment beyond it. The only
exposure is something else on the parent taking more than about 94 GiB during
M5. lab02's domain XML is not in the repository, so its disk `error_policy` is
not confirmed until [A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3)
prints it; with none set, QEMU's default for writes is `enospc`, which
pauses lab02 instead of failing a write inside the guest. A pause during
I.2–I.5 would still miss the chain's clocks, so it is a stop either way
([what each policy means](#what-lab02s-error_policy-means-if-the-parent-fills)).

**Zeros instead of `posix_fallocate`: not recommended.** Writing the image
with zeros from lab02 (`dd if=/dev/zero … conv=fsync`) would allocate the
64 GiB on the parent at D.1a. It would cost 64 GiB of writes through virtio to
the parent's disk (about 1–4 minutes at 0.3–1 GB/s; 2 GiB took 4.3 s in the
review's container, which is not lab02's storage) and 64 GiB of parent space
held from D on instead of growing with use. It does not change the total
parent commitment above, which already includes those blocks. Its protection
also depends on QEMU settings not in evidence (`detect_zeroes=unmap` with
`discard=unmap` turns zero writes back into holes). And it would change G3's
journal, receipt and checks (`posix_fallocate`, `fully_allocated`) and #483's
premise. The read-only parent capacity check below is the cheaper control.

`parent-observe.py` reports no free space, and it stays the unchanged
baseline. The separate read-only parent capacity observer [G19] is now a
gate: [A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3) runs before
W2 and again before W3 and stops the window when `parent_capacity_ok` is not
`true` (default threshold 30 GiB of margin after all remaining thin growth).

**Nested mount.** The lab XFS is mounted inside the tree of the filesystem that
holds its backing file. lab02 already runs this pattern: the lab object store's
`object-store.ext4` lives on the same data XFS and is loop-mounted at
`/var/lib/agents-cloud/local-object-store` (survey #495). The consequences:
- The data XFS cannot be unmounted while the lab XFS is mounted **or** while
  its loop device is attached (both `EBUSY`; reproduced in the review). Nothing
  in M5 unmounts the data XFS.
- Removing the image while the loop is attached frees nothing: the blocks stay
  allocated until `losetup -d` (reproduced: free space returned only at the
  detach). The [r4 order](#r4-and-the-lab-filesystem) follows from this.
- Shutdown, which M5 does not plan: systemd stops the inner mount before the
  outer one (it orders mount units by path), and `systemd-shutdown` detaches
  the remaining loop devices before it retries the data XFS, as for the object
  store. Nothing re-attaches the image at boot (no fstab entry or unit), so
  after a reboot the image is present with no loop device or mount.
- No other ordering hazard was found: the loop driver masks `__GFP_IO` and
  `__GFP_FS` on the backing file's page cache, so its writeback does not
  recurse into filesystem reclaim. The object store has run the same stack
  (file on the data XFS, loop, filesystem mounted below it) since 16 November.

Rejected, as before: growing lab02's data disk (XFS cannot shrink); a sparse
image (it breaks G4's premise that the lab filesystem cannot overcommit shared
storage); and now a new host disk (M5-H11, 20 November: not needed). The
report's other option, the workspace directly on lab02's existing data XFS
without an image, fits the minimal profile too (it needs 59904 MiB free there
for the chosen shape). It was not chosen, because it would lose the fixed-size,
lab-owned filesystem that #483's quota fault and r4's teardown-by-unmount rely
on.

<a id="g3-k1-resume"></a>**K.1 to K.3 on the helper ([G15](#gap-list-prerequisite-prs-in-order),
fixed in PR #498; [report](../reports/m5-g15-ordinary-resume-after-transition-2026-11-19.md)).**
The G3 review found that the helper refused K.1's ordinary resume after a
transition. It was a product gap, not a K-order problem: the design and the
CP-only composed test already run successor suspend → ordinary resume → K.2
collection → ordinary stop → K.3 cleanup, but the helper's ordinary consumers
kept the legacy fence (`readCheckpointProjectionBound` refuses while any
transition record exists, and the owner record outlives K.2, so collecting first
did not help either). Three helper defects are fixed:

- The ordinary resume, its lookup, opening a manager over the suspended
  successor, the ordinary stop of that resume and inspection of its stopped
  receipt now read `readCheckpointSuccessorProjection`. It accepts transition
  records only when every one belongs to a **settled successor edge**: the
  transition runtime's exact exit recorded in its owner, its `resume-exited`
  proof, and one complete successor suspend receipt with that exit (the K.1
  suspend). A running, stopped, terminal, ambiguous or never-launched
  transition keeps the fence closed. Every other legacy consumer keeps
  `readCheckpointProjection` unchanged. The capture the transition consumed is
  never resumable.
- Compute: a settled transition holds no helper compute, as an ordinary
  owner's exact resume exit does not, and as the CP already releases it when
  the successor suspend completes (`CompleteSuspend`). Its old capture and
  target copy stay charged until K.2.
- K.3: the final cleanup re-retired the capture K.2 had already collected and
  failed on the removed payload. A retired owner is now not retired again: the
  helper replays only the store's collection intent or receipt naming that
  exact owner. The same rule lets a K.2 or K.3 retried after a crash during
  its own store collection complete (independent review).

Helper accounting on the G3 fleet of the minimal profile (1 vCPU / 1024 MiB /
25472 MiB), as `TestTransitionSuccessorOrdinaryResumeOnG3SizedFleet` and
`TestTransitionSuccessorLifecycleThroughCleanup` measure it: after the K.1
suspend 0 vCPU and 21824 MiB; the ordinary resume checks 1 vCPU / 1024 MiB /
25472 MiB (exactly the fleet; 25471 refuses); after K.2 1 vCPU and 14528 MiB;
after the ordinary stop 0 vCPU and 14528 MiB; after K.3 nothing. The G3 disk
figures are unchanged (the CP still peaks at 25472 at the K.1 suspend).

### E. Source workload and checkpoint (window W3, part 1)

Before E.1: [A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3) passed
in this window [G19].

E.1. Create one machine from the template as the operator (`vmctl user create`,
as in the [workflow](linux-user-workflow.md)), wait for `running`.

E.2. Start the continuity probe [G8] from the Mac:

```bash
/usr/bin/python3 -I "$K/scripts/lab/m5_continuity.py" start --vmctl "$V" "${C[@]}" --state-dir "$P/state-operator" \
  --project <TARGET> --machine <MACHINE> --nonce-file "$P/nonce" > "$E/continuity-start.json"
/usr/bin/python3 -I "$K/scripts/lab/m5_continuity.py" probe --vmctl "$V" "${C[@]}" --state-dir "$P/state-operator" \
  --project <TARGET> --machine <MACHINE> > "$E/continuity-0.json"
/usr/bin/python3 -I "$K/scripts/lab/m5_continuity.py" verify --nonce-file "$P/nonce" "$E/continuity-0.json"
```

Pass: `start` exits 0 with `"passed": true` (it launches the unit and
verifies one probe under the nonce), and `verify` exits 0. Exit 1 is a failed
check (the `failed` list names it); exit 2 is a refusal or a `vmctl`/guest
failure (stderr names the exec request). After a failed or uncertain `start`,
stop: the nonce file is kept and is never reused, and the guest may already
hold the unit, so a second `start` on the same machine refuses.

`start` generates a 32-byte nonce on the Mac (0600, never sent elsewhere),
starts one transient guest unit (`agents-cloud-m5-continuity.service`) that
keeps the nonce and a counter only in process memory (no file, not even on
the guest's `/run` tmpfs), and has it write a disk marker
(`/var/lib/agents-cloud-m5-continuity/marker`) whose body is an HMAC under the
nonce. The nonce crosses the authenticated exec
channel **exactly once**, in `start`, in the exec environment (guest exec has
no stdin: `internal/guestprotocol/protocol.go:47-55`); never in argv, a unit
property or a file. In the guest the launcher hands it to the unit through a
0600 FIFO in a 0700 `/run` directory (kernel pipe buffer only, removed once
read). Its exposure on the exec path (control-plane `command_private` for up
to 20 minutes and until the purge clears it, the node's exec inbox until the
result is reported, the launcher's `/proc/<pid>/environ` for seconds) and in
every checkpoint memory image of the machine until it is collected is listed
in the tool's header. Plain
bounded exec is used, not #434 exec jobs: an active exec job refuses suspend
(`ErrExecJobActive`), and every probe call finishes well inside 30 s. The unit must leave the exec's process group (as the
existing counter does with `systemd-run`,
`scripts/lab/managed_checkpoint_fixture.py:68-69`), because guest exec kills
the whole group when the command returns
(`internal/guestprotocol/server_linux.go:276-278`). `probe` returns guest
`boot_id`, the unit's PID and start ticks, the counter, the challenges the
unit answered before (up to 32), an HMAC under the nonce over all of these
and a fresh challenge (so the nonce never crosses the wire again), the marker
SHA-256 and the guest clock.

E.2a. Guest memory headroom at 512 MiB (the [shape's](#the-shape-the-smallest-the-proof-runs-on)
measured gate), read-only, as the operator, right after E.2:

```bash
printf '%s' '{"argv":["/usr/bin/cat","/proc/meminfo","/proc/vmstat"],"env":[],"cwd":"/","timeout_ms":30000,"max_output_bytes":16384}' \
  | "$V" user exec "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --machine <MACHINE> --request m5-$DAY-meminfo \
    --command-stdin --wait=true --interval 1s --timeout 90s > "$E/guest-memory.json"; echo "exec_exit=$?"
/usr/bin/python3 -I -c 'import base64,json,re,sys
r=json.load(open(sys.argv[1])); x=r["result"]; t=base64.b64decode(x["stdout"]).decode()
v={k:int(n) for k,n in re.findall(r"^(MemTotal|MemAvailable):\s+(\d+) kB$",t,re.M)}; o=re.findall(r"^oom_kill (\d+)$",t,re.M)
print("mem_total_kib",v.get("MemTotal"),"mem_available_kib",v.get("MemAvailable"),"oom_kill",o)
ok=r["status"]==x["status"]=="completed" and x["exit_code"]==0 and x["timed_out"] is x["canceled"] is x["truncated"] is False and v.get("MemTotal",0)<=524288 and v.get("MemAvailable",0)>=131072 and o==["0"]
sys.exit(0 if ok else 1)' "$E/guest-memory.json"; echo "memory_gate=$?"
```

Pass: `exec_exit=0`, `memory_gate=0`: the exec completed (record and result
`completed`, exit 0, not timed out, canceled or truncated, as `m5_continuity.py`
requires), `MemTotal` at most
512 MiB (the guest really runs the chosen shape), `MemAvailable` at least
128 MiB with the probe unit running, and the kernel's `oom_kill` counter 0. A
failure stops before E.4 (nothing irreversible has happened): settle the
machine by ordinary stop and delete, and the fallback is the 1024 MiB shape
([table](#sizing-derivation)) with a reviewed G3 change and a new
installation.

E.3. Confirm with `observe-qualification.sh` that the node has a current
accepted qualification on helper A with a provenance capture, and that no
qualification is in progress (a renewal racing the suspend makes the
selection below ambiguous; wait for it to finish):

```bash
compose "$E/qual-e3.sh" "$X5/observe-qualification.sh" "${OQ[@]}"; send "$E/qual-e3" "$E/qual-e3.sh"
```

Pass: the `state=`, `database=` and `node_id=` lines as
[above](#phases); `pending_at_node=none` and an empty CP `===PENDING` section.

E.4. Suspend (the checkpoint):

```bash
"$V" user suspend "${C[@]}" --state-dir "$P/state-operator" --request m5-$DAY-suspend-1 --project <TARGET> --machine <MACHINE> > "$E/suspend-1.json"
"$V" user checkpoint "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --checkpoint <CHECKPOINT> > "$E/checkpoint-1.json"   # CHECKPOINT from suspend-1.json
```

Pass: the operation succeeds; `observe-runtime.sh` [G5] shows no VMM for the
machine; `observe-holds.sh` [G5] shows the checkpoint reservation held.
`CHECKPOINT` is the checkpoint ID: the suspend's checkpoint, which
`vmctl user checkpoint` needs as `--checkpoint` (without it vmctl refuses
`checkpoint ID required`, `internal/userclient/client.go:309-311`). `OWNER` is
`checkpoint-1.json`'s `suspend_receipt.manifest.source.disk_owner_operation_id`:
the create operation, and the fleet owner whose workspace
`<workspace>/fleet/<OWNER>` holds the checkpoint store
(`internal/hostruntime/fleet.go`, `PersistentFleet.manager`). Then run
`observe-qualification.sh` again with the checkpoint prepended, which makes the
payload print the selection as one `source_challenge_id=` line (the G14 driver
reads exactly that line from this `output.txt`):

```bash
compose "$E/qual-e4.sh" "$X5/observe-qualification.sh" "${OQ[@]}" CHECKPOINT=<CHECKPOINT>; send "$E/qual-e4" "$E/qual-e4.sh"
```

The payload finds the manifest in the one store that holds the checkpoint:
`<workspace>/fleet/<owner>/checkpoint-artifacts/<CHECKPOINT>/manifest.json` on
the installed fleet (or the unowned `<workspace>/checkpoint-artifacts`; no M5
step uses it). Pass, in addition to the `OQ` lines [above](#phases) and exit 0:
- `checkpoint_store checkpoint=<CHECKPOINT> owner=<OWNER> layout=fleet source=discovered`,
  with `OWNER` as above;
- `manifest checkpoint_matches=yes …` and
  `manifest_owner disk_owner_operation_id=<OWNER> store_owner_matches=yes`;
- exactly one `source_challenge_id=` line.

`checkpoint_store=none` or `=ambiguous`, any `source_selection=refused` line
(no store, an unreadable or mismatched manifest, an incomplete provenance
listing) or exit 3 is a stop before F (read-only; nothing to settle). Do not
prepend `OWNER=` to get past a refusal: it skips the uniqueness check.
W3 stopped here on 21 November (checkpoint `bd04633b…`); it resumes as in
[W3 resume from E.4](#w3-resume-from-e4-same-checkpoint-bd04633b).

Select the source capture: the newest capture whose lane generation hash
equals the manifest's `source.node_generation_sha256`, whose capture completed
no later than the manifest's `created_at`, and whose acceptance is no later
than `created_at` + 5 s. These are the helper's own retirement checks
(`internal/hostruntime/checkpoint_resume_retirement_current_linux.go:127`).
Its challenge ID is `SOURCE_CHALLENGE` and its typed digest is
`SOURCE_PROVENANCE`. No such capture (for example a renewal that completed
after the suspend and none before it on this generation) stops E.

### F. Predecessor: one claimed, never-launched resume (window W3, part 2)

F.0. Stage the delivery wrapper once, for W3 to W5 [G7]. It changes no service.
The wrapper imports only the standard library, so it is its own closure and runs
as `python3 -I -B` from the sealed directory:

```bash
compose "$E/dstage-dir.sh" "$X5/delivery-stage.sh" TOOL8=${DT:0:8} DAY=$DAY_D WHAT=dir; send "$E/dstage-dir" "$E/dstage-dir.sh"
/usr/bin/python3 "$U" "$K/scripts/lab/checkpoint_transition_delivery.py" /opt/agents-cloud-lab/m5-delivery-${DT:0:8}-$DAY_D/checkpoint_transition_delivery.py
compose "$E/dstage-seal.sh" "$X5/delivery-stage.sh" TOOL8=${DT:0:8} DAY=$DAY_D WHAT=seal TOOL_SHA=$DT; send "$E/dstage-seal" "$E/dstage-seal.sh"
```

Pass: `delivery_wrapper_imports_isolated`, `delivery_stage_sealed`,
`node_main_exe_sha256` = `HELPER_A`, `node_dropins=[]`. `node_unit_sha256` is
`NODE_UNIT_A`, the `NODE_UNIT_SHA` of every delivery before the handoff.

F.1. `observe-ownership.sh` [G5] prints the protected
`<workspace>/fleet/<owner>/checkpoint-artifacts/<CHECKPOINT>.ownership.json`
and the manifest. The installed helper runs the persistent fleet, whose
manager for the machine works in `<workspace>/fleet/<owner>`
(`internal/hostruntime/fleet.go`, `PersistentFleet.manager`); the payload
prints `owner=<owner> source=discovered` when exactly one store holds the
checkpoint, or `OWNER=<32 hex>` can be prepended. Pass: one owner, phase
`source_exited`, revision 1, no resume. On `REV_S2` (the re-run) also send
`observe-state.sh` once into `"$E/state-f1"`: its node journal lines must not
show `helper probe rejected` for the source owner
([REV_S2 node journal rule](#rev_s2-node-journal-rule)).

F.2. Under the amended **M5-H4**, and only right after a qualification renewal
on A was accepted (`observe-qualification.sh "${OQ[@]}"` into
`"$E/qual-f2"`, with the `state=`/`database=`/`node_id=` lines as
[above](#phases): newest acceptance at most 2 minutes old, no challenge
pending), set the fault [G4]. The node renews about
every 14 minutes (`internal/nodeclient/qualification.go:265`). The quota is on
the machine directory only and the qualification lane works in
`<workspace>/qualification`, so a renewal does not see it; F.2 still starts right
after one because F.3 needs a Ready node and a renewal racing the window would
make E.4/F.4's provenance selection ambiguous. The fault may stay set across
renewals (the [F.3 clear gate](#f3-clear-gate) clears it only after the
helper's refusal; W3b held it 43 minutes across three accepted renewals). `OWNER` is the manifest's `source.disk_owner_operation_id` (F.1);
the machine's directory is `<workspace>/fleet/<OWNER>` (`internal/hostruntime/fleet.go:215`):

```bash
compose "$E/fault-verify.sh" "$X5/fault-quota-set.sh" CHECKPOINT=<CHECKPOINT> OWNER=<OWNER> MODE=verify
send "$E/fault-verify" "$E/fault-verify.sh"           # read-only; must end fault_quota_set_verified
compose "$E/fault-set.sh" "$X5/fault-quota-set.sh" CHECKPOINT=<CHECKPOINT> OWNER=<OWNER> MODE=apply
send "$E/fault-set" "$E/fault-set.sh"                 # must end fault_quota_set
```

Why it works ([G4 design note](m5-g4-predecessor-fault.md)): the fleet's
pre-claim `fleet_capacity` runs `statfs` on the workspace and needs (reserved
disk + reserve + 768) MiB (`fleet_checkpoint.go:211-225`, `fleet_linux.go:33-38`);
the post-claim `checkpointSpace` runs `statfs` on the machine directory and needs
`memory_mib + disk_mib + 64` MiB (`checkpoint_backend_linux.go:107-121`). XFS
answers `statfs` on a `PROJINHERIT` directory from its project quota, so the limit
lowers only the second. The payload refuses unless the workspace is a directory on the G3
filesystem mounted at its parent (XFS, `rw,prjquota`, loop-backed by the G3 image)
and not a mount of its own, and the directory is a
root 0700 directory that alone holds this checkpoint, whose manifest names
`OWNER`, whose record is version 1 `source_exited` revision 1 without resume, and
whose fsxattr (and that of the mount root, the workspace and the existing `checkpoint-artifacts`
and `persistent-checkpoints`) is project 0 without `PROJINHERIT`; it also refuses
unless the workspace has at least `2 × need + 768` MiB available (a necessary
condition for `fleet_capacity`: the source checkpoint's and the attempt's shares).
It records the directory's fsxattr lines, inode and direct children under
`/opt/agents-cloud-lab/m5-g4-fault/<CHECKPOINT>/`, refuses a second run, and
checks both predicates after setting. A non-zero exit after `set.started`: send
the clear payload at once and stop.

F.3. Resume once, under **M5-H6(a)**. Then run the [F.3 clear gate](#f3-clear-gate)
and clear the fault **only when the gate opens**. `vmctl user resume` returns at
the CP's admission, not at the helper's claim: in W3b the claim came about 7 s
after the admission and the clear sent "at once" ran before it, so the fault was
never tested ([W3b report](../reports/m5-lab02-w3b-2026-11-21.md)).

If M5-H6(a)'s Go arrives after the acceptance F.2 relied on has expired (W3b:
32 min), refresh before the resume, as the coordinator directed in W3b: after
the next renewal, `observe-qualification.sh "${OQ[@]}"` (acceptance at most
2 minutes old, nothing pending), `observe-ownership.sh` (unchanged: v1 rev 1
`source_exited`, no resume) and `fault-quota-clear.sh MODE=verify`, read by its
per-field lines, not by its `set_or_partial` token (owner fsxattr equal to
`fault-set`'s line, the project row's hard limit `limit_mib`, the owner statfs
equal to `fault-set`'s `statfs_after`, children unchanged). `fault-quota-set.sh
MODE=verify` cannot serve: it refuses once the record exists.

```bash
"$V" user resume "${C[@]}" --state-dir "$P/state-operator" --request <RESUME_REQUEST> --project <TARGET> --machine <MACHINE> > "$E/resume-1.json" 2>&1; echo "resume_exit=$?"
date -u +%FT%TZ > "$E/resume-1.returned"      # T0: the gate's clock starts here
```

`RESUME_OP` is `resume-1.json`'s `resume_command.operation_id` (also the CP
attempt row). `resume_exit` other than 0, or a reply that is not `resuming` with
`replayed: false`: do not resend; keep the fault and run the gate anyway (an
admission may exist; a replay of the same request name is read-only).

#### F.3 clear gate

Every round is read-only. Round `N` (1, 2, …) is, in this order:

```bash
compose "$E/f3gate-$N.sh" "$X5/observe-runtime.sh" OPERATION=<RESUME_OP>; send "$E/f3gate-$N" "$E/f3gate-$N.sh"
"$V" user checkpoint "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --checkpoint <CHECKPOINT> > "$E/f3gate-$N-cp.json"
```

`observe-runtime.sh` with `OPERATION` prints `===RESUME-EVENTS` before its
cgroup, process and journal scans: this boot's `checkpoint_resume_failure`
events of the helper unit for `RESUME_OP` (`resume_event source=helper …
stage=<s> class=<c>`) and the node's `helper_call … call=checkpoint_resume`
lines for it, then `resume_events_complete=yes|no` and the counts. Decide each
round by the first row that matches:

| | The round shows | Action |
| --- | --- | --- |
| **L** | launch or copy evidence: `vmm_processes`, `kvm_holders` or `runtime_uid_processes` not 0; `persistent_ownership_total … prepared=` or `launched=` not 0; a cgroup line `…/persistent/<RESUME_OP>`; a helper event for `RESUME_OP` at a stage after `backend_start`: `backend_contract`, `manager_inspect`, `runtime_identity`, `result_validation`, `ownership_running`, `resume_receipt`, or an inner session stage (`runtime_*`, `snapshot_load`, `guest_*`, `clock_sync`, `network_*`, `block_probe`), which keep their own stage and all come after `checkpointSpace` (`internal/hostruntime/checkpoint_resume_diagnostic.go:38-40`); a node line `outcome=success`; or the CP checkpoint `running`, or with a `resume_receipt` | **clear at once** (`fault-quota-clear.sh MODE=apply`, then `MODE=verify`), then stop: row "F.3 resume launched (fault missed)" if a receipt or VMM exists, otherwise "F.3 prepared/launched evidence, no running result". Clearing is safe here: the attempt is already past `checkpointSpace` |
| **R** | the CP checkpoint has a `refusal_observation`, or `vmctl user machines` shows observed `resume_refused` | **keep the fault**, stop: row "F.3 not claimed". The settlement review decides when to clear |
| **G** | `resume_events_complete=yes` and a line `resume_event source=helper … checkpoint=<CHECKPOINT> operation=<RESUME_OP> … stage=backend_start class=recovery_required` | confirm, in this order: (1) `observe-ownership.sh` into `"$E/ownership-f3"`: `version=1 revision=2 phase=resume_claimed`, `resume=<RESUME_OP>`, `runtime=absent resume_exit=absent`, an entry `persistent-checkpoints/<RESUME_OP>.resume-intent.json`, and **no** entry `persistent-disks/<RESUME_OP>` or `persistent-ownership/<RESUME_OP>.*`; (2) the CP read of this round: checkpoint `resuming`, `resume_command.operation_id` = `RESUME_OP`, no `resume_receipt`, no `refusal_observation`. All hold: **the gate is open; clear** (below). A copy entry in (1): clear (safe, the claiming call has ended), stop, row "F.3 prepared/launched evidence". Ownership not claimed: contradiction, **keep the fault**, stop, escalate |
| **G′** | `resume_events_complete=yes`, no `backend_start`/`recovery_required` event, and a helper event at `manager_claim` with `recovery_required`, or at `manager_intent` or `backend_start` with another class | confirm (1) and (2) as in G. All hold: clear (safe: the claiming call has ended and no later call can launch), then stop and escalate: row "F.3 claimed, refusal not at the space check". Otherwise as in G |
| **W** | anything else (no event yet; only pre-claim events, `fleet_*` or `manager_validation` … `manager_fence`, such as `fleet_source class=busy`; `resume_events_complete=no`; ownership still revision 1) | **keep the fault**; start round `N+1` 10 s after this round's last output arrived |

**Resume-event summary (from W3′ on).** The payload prints one
`resume_event` line for only the first 32 events of each unit; W3c's 174
`helper_other` events were all past them, so no output named their stages
([W3c report](../reports/m5-lab02-w3c-2026-11-21.md)). After the unchanged
`resume_events …` counts line, `observe-runtime.sh` with `OPERATION` now also
prints a bounded summary of **every** event it counted:

- `resume_summary source=helper count=<n> bucket=<backend_start|manager_claim|other|unprintable> stage=<s> class=<c> probe=<p|none> first=<time> last=<time>`,
  one line per distinct group, most frequent first, at most 24; `bucket` is
  the counts line's key (`other` = `helper_other`), so the `other` lines name
  the stages behind `helper_other` and their counts add up to it;
- `resume_summary source=node count=<n> call=checkpoint_resume outcome=<o> first=<time> last=<time>`, at most 8;
- per unit, `resume_summary_total source=<helper|node> complete=yes|no events=<n> groups=<g> shown=<k> truncated=<g−k> truncated_events=<n>`,
  the helper's with `checkpoints=` and `commands=` (distinct checkpoint IDs and
  command hashes among its printable events, 1 and 1 for one resume).

Stage, class, probe and outcome print only as the enums the helper's
diagnostic and the node's call outcomes emit
(`internal/hostruntime/checkpoint_resume_diagnostic.go`,
`internal/localhelper/checkpoint_resume_diagnostic.go`,
`cmd/node-agent/telemetry.go` `callOutcomes`; a test binds the lists to these
sources); any other value prints as `<unlisted>`, an event outside the fixed
form as `<unprintable>`. How the table reads them:

- rows G, G′ and W decide on the `resume_event` lines, the counts and
  `resume_events_complete=` exactly as before. A `resume_summary` line is never
  the line G or G′ needs: it carries no checkpoint ID and does not start with
  `resume_event source=`, so never match G or G′ on a fragment such as
  `stage=backend_start class=recovery_required`, which a summary line also
  carries;
- row L also reads the summary: a group at a row-L stage, or a node group
  `outcome=success`, **is** a helper event at that stage (a node success),
  whether or not its own line is among the 32 shown: row L. The summary can
  only move a round to L (first in the table; clear, then stop), never to G
  or G′;
- summary groups only at pre-claim stages (`fleet_*`, `manager_validation` …
  `manager_fence`) add nothing to row W;
- `complete=no` goes with `resume_events_complete=no` (row W);
- `truncated=` not 0 (more than 24 distinct helper groups) or a `<unlisted>`
  value is outside every expected shape: record it, decide the round by the
  rows as before, and name it in the M5-H6(b) question.

W3′ records the summary lines of the gate round, of `"$E/runtime-f3"` and of
an `observe-runtime.sh OPERATION=<RESUME_OP>` run just before F.4's admission
and just after F.5 (`"$E/runtime-f4pre"`, `"$E/runtime-f5post"`), and its
report names every `bucket=other` stage with its count. Until F.4 the node's
retries add only `manager_claim`/`recovery_required` events; any other group
that grows across those reads is reported, not explained away.

Bounds. Rounds run until 180 s after T0 (`resume-1.returned`). The claiming
call must end well inside that: the node delivers checkpoints one at a time
(`checkpointMu`, `internal/nodeclient/checkpoint.go:1038`), a pass is bounded
by 100 s (`:1030`) and passes are 2 s apart (`:1167`), and the helper's resume
handler runs under the resume grant's deadline (at most 30 s,
`executiongrant.CheckpointMaxLifetime`, `internal/localhelper/runtime_checkpoint.go:233`).
W3b's whole successful launch took 28.2 s. **On timeout, keep the fault.**
Clearing without the claim's refusal is exactly W3b's failure: a later claim
would pass `checkpointSpace` and launch. Keeping it is harmless: the quota is on
the machine directory only, the qualification lane is outside it, and W3b held
it 43 minutes across three accepted renewals. Then watch read-only, one round
every 60 s, for at most 15 minutes more, with the same table. If G opens in that
watch, clear; F.3 passes late, and the operator states the delay in the
M5-H6(b) question. If nothing opens, stop with the fault set: row "F.3 gate
timeout (fault kept)". No step of this runbook clears it then; the settlement
review does.

Clear, once the gate is open (G):

```bash
compose "$E/fault-clear.sh" "$X5/fault-quota-clear.sh" CHECKPOINT=<CHECKPOINT> OWNER=<OWNER> MODE=apply
send "$E/fault-clear" "$E/fault-clear.sh"             # must end fault_quota_cleared
compose "$E/fault-cleared.sh" "$X5/fault-quota-clear.sh" CHECKPOINT=<CHECKPOINT> OWNER=<OWNER> MODE=verify
send "$E/fault-cleared" "$E/fault-cleared.sh"         # read-only; must print fault_quota_state=clear and record=cleared
```

The clear payload's own record must read `ownership version=1
phase=resume_claimed revision=2 resume=1 runtime=0`. Revision 1 there means the
gate was misread: stop.

**Why each condition, from the code.**
- *The claim.* The helper claims inside the resume call, after its pre-claim
  stages (`fleet_capacity`, projection, compatibility, ownership, fence):
  `stage = "manager_claim"` at `persistent_checkpoint_manager.go:357`.
  `observe-ownership.sh` reads the record `ClaimResume` rewrites. The claim
  alone is not enough: the space check comes after it.
- *The refusal (authoritative: the helper's own event).* After `manager_intent`
  (`:365`) the helper enters `backend_start` (`:373`), and
  `startCheckpointPersistentSession` runs `checkpointSpace` before the store
  verification and the copy (`checkpoint_backend_linux.go:380`). Under the quota
  it returns `ErrRecoveryRequired` with stage `backend_start` and no session
  (G4b host test). The helper's resume handler logs `checkpoint_resume_failure`
  **after** `manager.Resume` has returned (`internal/localhelper/runtime_checkpoint.go:235-233`,
  `checkpoint_resume_diagnostic.go`), and the fleet releases the owner's
  activity before that return (`fleet_checkpoint.go:249-250`). So the event
  proves that the claiming call has ended, refused, before any copy.
  The event names the stage, not the check: `startCheckpointPersistentSession`
  also returns `ErrRecoveryRequired` for a compatibility re-observation
  mismatch, a store verification failure or an artifact hash mismatch, all
  before any copy (`checkpoint_backend_linux.go:376-378`, `:388-391`,
  `:423-426`), and for a copy hash mismatch after `persistent-disks/<RESUME_OP>`
  exists (`:485-488`). Every one of them ends the claiming call with the claim
  not fresh, so the clear is equally safe; the copy case is what G's
  `persistent-disks` check catches. That the refusal was the space check is an
  inference: the fault is the only cause the runbook induces, and
  `manager_compatibility` and `manager_ownership` passed seconds earlier in
  the same call.
- *Not authoritative.* The node's `helper_call … outcome=failure` line is the
  node's view of the RPC and corroborates only. The CP cannot tell an in-flight
  call from a refused one: the machine is observed `resuming` in both. A
  `refusal_probe` on the checkpoint row is not refusal evidence either: in W3b
  the CP issued probe `5bcbddf2…` at 16:24:45.716Z, during the call that went
  on to launch; the helper answered it `ErrBusy` because the resume held the
  owner's activity.
- *No late launch after the event.* Resumes on one owner are serialized: a
  second call returns `ErrBusy` at `fleet_source` while the activity is held
  (`fleet_checkpoint.go:185`), and the manager holds its mutex for the whole
  call. Every later call for the same operation finds the claim not fresh
  (`internal/checkpoint/ownership.go:280-288`) and stops at `manager_claim` with
  `ErrRecoveryRequired` (`persistent_checkpoint_manager.go:357-363`), before the
  intent, the backend and any launch; a different operation gets `ErrConflict`.
  Nothing else launches from a `resume_claimed` record without an explicit
  operator command (ordinary resume recovery, cold recovery, transition), and F
  issues none. So once G holds, the fault is no longer needed, and the clear may
  come at any later time.
- *Redelivery while the fault is set.* Until F.4 the CP keeps re-signing the
  resume and the node retries about every 2 s. Before the claim, a retry is
  impossible while the first call runs (the node is serial; the helper answers a
  concurrent probe `ErrBusy`). After the claim, each retry logs a
  `manager_claim`/`recovery_required` event and a node `failure` line, gets a
  refusal probe the helper cannot answer for a claimed record
  (`checkpoint_abort_manager.go:48`), and changes nothing. The gate tolerates
  them: they only add events that prove the claiming call ended.
- *The 7 s gap and a busy probe.* Rows W tolerate both: pre-claim events, a busy
  probe and revision 1 all mean "wait", never "clear".

Pass, all of:

- the gate opened at row **G** (in the first 180 s, or late in the watch with
  the delay reported);
- `ownership-f3` as in G (1); its `ownership_json=` line is F.4's
  `expected_ownership`;
- the gate round's `observe-runtime.sh` (taken after the event, by the payload's
  order): no VMM, no jailer, `kvm_holders=0`, `runtime_uid_processes=0`, and
  `persistent_ownership_total` with `prepared=0 launched=0` (it covers every
  fleet owner's `persistent-ownership`). Run `observe-runtime.sh` once more
  after the clear (`"$E/runtime-f3"`) with the same pass. Neither output may
  end with `output_truncated=` (320-line bound): a truncated output lacks the
  lines this pass needs, so the pass is then not shown (the clear decision
  rests on the event and `ownership-f3`, which a truncation does not hide);
- the CP still holds the attempt: the machine has desired state `running` and
  observed state `resuming` on the resume operation as its current operation,
  the checkpoint row is `resuming` with that resume command, no resume receipt,
  a refusal probe and **no** refusal observation, the resume operation is not
  settled, and the machine's reservation (compute included) and the
  checkpoint's three-copy disk hold are held. Retirement admission requires
  exactly this (`internal/machines/checkpoint_prelaunch.go:17-38`,
  `checkpoint_resume_retirement.go:76-79`), and only a completed retirement
  (F.4) moves the machine back to `suspended`
  (`checkpoint_resume_retirement.go:240`). "Running" here is the CP's desired
  state, not a launched VM; `observe-runtime.sh` is the evidence that nothing
  launched. Record the exact rows (`observe-holds.sh`). The CP's admission check
  also accepts observed `resume_refused`, but this attempt cannot reach it: the
  helper cannot answer a refusal probe for a claimed record
  (`checkpoint_abort_manager.go:48`, it needs `source_exited` revision 1), and
  the CP refuses a refusal at any other revision
  (`hostruntime/checkpoint_prelaunch.go:103`). Observed `resume_refused`
  therefore means the helper proved a **pre**-claim refusal (row R). Until F.4
  the node keeps receiving the same resume (`checkpoint_delivery.go:394`) and
  each retry stops at `manager_claim`. Pinned by
  `TestG4ClaimedNeverLaunchedResumeCPStateThroughTransitionAdmission` [G4b];
- `fault-quota-clear.sh` printed `owner_fsxattr=restored`, `owner_children=unchanged`,
  `project_46104=absent` (no block or inode on the filesystem carries the
  project) and `owner_statfs=whole_filesystem`. Any difference (exit 1) stops
  the proof; the clear payload may be resent until it succeeds, and refuses once
  it has. (On a launched attempt, row L, the product itself may add a direct
  child such as `checkpoint-network/` after the clear; a later `MODE=verify`
  then prints `owner_child_added=…` and `set_or_partial`. That is the resume's
  own record, not a fault residue.)

If any prepared or launched evidence exists, the attempt is outside
never-launched retirement: stop ([settlement](#settlement-and-stop-table)).

F.4. Retirement (helper A), under **M5-H6(b)**. On `REV_S2` (the re-run), first
the [capture-store check](#rev_s2-capture-store-check): `observe-qualification.sh
"${OQ[@]}"` into `"$E/qual-f4"` must show `unexpected_names=0`, `unreadable=0`
and every per-record field that check lists; otherwise stop before the
admission. Write the input from F.3's
ownership output and E.3's provenance digest:

```json
{"expected_ownership": <the resume_claimed ownership, exactly>,
 "historical_helper_sha256": "<HELPER_A>",
 "historical_provenance_sha256": "<SOURCE_PROVENANCE>"}
```

```bash
"$V" user checkpoint-resume-retire "${C[@]}" "${A[@]}" --request m5-$DAY-retire --project <TARGET> --machine <MACHINE> \
  --input-file "$P/retire.json" > "$E/retire-admit.json"
"$V" checkpoint command-hash --kind resume-retirement --input-file "$E/retire-admit.json"     # [G6] prints RETIRE_OP and RETIRE_SHA
deliver deliver-retire MODE=deliver WORK=retire GATE=h6b NODE_SHA=<HELPER_A> NODE_UNIT_SHA=<NODE_UNIT_A> \
  COMMAND=checkpoint-recovery-deliver PHASE=resume-retirement OPERATION=<RETIRE_OP> COMMAND_SHA=<RETIRE_SHA>   # [G7]
```

`deliver.sh` checks the sealed wrapper's hash, refuses an existing `WORK`,
writes the 0600 `runs/retire.delivery.json`
([schema](../checkpoint-transition-launch.md#node-state-lock-and-installed-service-delivery)),
runs `checkpoint_transition_delivery.py --execute-installed-node-delivery` in
the new `runs/retire/` and prints the receipt and `delivery_wall_ms`. `GATE=h6b`
is the M5-H6(b) go-ahead token; a token for another step is refused before
anything is written. Pass: `tool_exit=0` (printed only with `delivery_pass=true`:
`command_exit=0`, `command_result=success`, `daemon_restored=true` and
`node_receipt=typed`, the node's receipt for exactly this operation and command
hash; a zero exit without it is `tool_exit=4`), the helper `MainPID`
unchanged, and `observe-ownership.sh` shows version 2, phase
`resume_retryable`, one retired attempt. Record `delivery_wall_ms` (the
[I timing budget](#timing-of-i2i5)). **Since W3′** the node daemon's
checkpoint worker usually executes the admitted retirement within seconds,
before the wrapper starts. The wrapper then finds nothing pending. The
[pass rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute) of the
delivery revision applies: a typed receipt **or** exactly the W3′ "not
pending" form, and in both cases the product state (one execution row,
ownership v2 `resume_retryable`, the machine `suspended`/`suspended`).

F.5. Disposal of the retired attempt's copy, under **M5-H6(c)** (helper A,
**completed before the handoff**: after it the helper-A disposal can no longer
be prepared, because `disposalFresh` binds the attempt's node generation,
`internal/machines/checkpoint_resume_disposal_delivery.go:25`; an admitted
disposal that never executed would be left to a predecessor disposal by helper
B. Preparation refuses while a disposal execution's window is still open,
`checkpoint_transition_preparation.go:188` →
`checkpoint_transition_predecessor_disposal.go:216`; an admitted disposal without
an execution does not block it. Pinned by
`TestG4PredecessorLiveDisposalBlocksTransitionPreparation` and
`TestG4AdmittedUnexecutedDisposalDoesNotBlockPreparation` [G4b]). The refused
attempt never wrote a copy, so the disposal releases the CP's copy reservation
and records the helper's typed disposal; it deletes no bytes:

```bash
"$V" user checkpoint-resume-dispose "${C[@]}" "${A[@]}" --request m5-$DAY-dispose --project <TARGET> --machine <MACHINE> \
  --retirement-operation <RETIRE_OP> > "$E/dispose-admit.json"
"$V" checkpoint command-hash --kind resume-disposal --input-file "$E/dispose-admit.json"     # [G6] DISPOSE_OP, DISPOSE_SHA
deliver deliver-dispose MODE=deliver WORK=dispose GATE=h6c NODE_SHA=<HELPER_A> NODE_UNIT_SHA=<NODE_UNIT_A> \
  COMMAND=checkpoint-recovery-deliver PHASE=resume-disposal OPERATION=<DISPOSE_OP> COMMAND_SHA=<DISPOSE_SHA>
```

Pass: receipt `command_exit: 0`, or (since W3′, the daemon's
resume-disposal worker first) exactly the "not pending" form of the
[pass rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute); in both cases `observe-holds.sh` shows the disposal
completed with one execution row, the attempt copy released and the source
checkpoint still held; `vmctl user checkpoint` shows `resume_retryable` and
the machine `suspended`/`suspended`:

```bash
"$V" user checkpoint "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --checkpoint <CHECKPOINT> > "$E/checkpoint-f5.json"
```

### G. Close W3

`observe-state.sh`, `observe-runtime.sh`, `observe-holds.sh`,
`parent-observe.py`. Leave the installation and the suspended machine.

### H. Same-boot handoff A → B (window W4)

H.1. Stage the handoff [G7] and read its pins:

```bash
compose "$E/hstage-dir.sh" "$X5/handoff-stage.sh" TOOL8=${HT:0:8} DAY=$DAY WHAT=dir; send "$E/hstage-dir" "$E/hstage-dir.sh"
/usr/bin/python3 "$U" "$K/scripts/lab/checkpoint_transition_handoff.py" /opt/agents-cloud-lab/m5-handoff-${HT:0:8}-$DAY/checkpoint_transition_handoff.py
compose "$E/hstage-seal.sh" "$X5/handoff-stage.sh" TOOL8=${HT:0:8} DAY=$DAY WHAT=seal TOOL_SHA=$HT \
  REL_T=<REV_T8> DAY_T=<release B DAY> HELPER_A=<HELPER_A> HELPER_B=<HELPER_B>
send "$E/hstage-seal" "$E/hstage-seal.sh"
```

The payload seals the reviewed tool (it imports only the standard library, so
it is its own closure) in a new root-owned 0700 directory, checks it against
the pin table, and writes the root-owned 0600 handoff config from
current protected bytes: `units` and `target_units` (only the
`/releases/<HELPER_A>/` path replaced, once, in each), `target_preflight` (only
the node-agent artifact changed), and these eight `configs`: `helper.json`,
`node.json`, `preflight.json`, `smoke-profile.json`, `runtime-trust.json`,
`network.json`, `server-ca.pem`, `node-ca.pem`. **The ticket is never pinned**
(its hash is never published). It prints every pin and refuses if the node or
helper unit has a drop-in. It then runs the tool's read-only
`--validate-config` (every check a run makes before its first change). Pass:
`handoff_tool_imports_isolated`, `"config_valid": true`, `validate_exit=0`,
`handoff_stage_sealed`. Record `handoff_config_sha256` (`CONFIG_SHA` below) and
`target_node_unit_sha256` (`NODE_UNIT_B`, the `NODE_UNIT_SHA` of every delivery
after the handoff). The tool runs as `python3 -I -B`.

H.2. Under **M5-H6(d)**, and only right after a qualification renewal on A
was accepted (newest acceptance at most 2 minutes old, no challenge pending),
and only after a read-only `observe-holds.sh` shows that nothing is pending for
daemon B's workers (every retirement and disposal completed, the checkpoint
`resume_retryable`, no transition row: [H.2 precondition](#h2-nothing-may-be-pending-when-daemon-b-starts)),
run the handoff once. A renewal's smoke microVM runs inside the helper cgroup;
if one is running, the handoff refuses *after* freezing the cgroup ("Active KVM
workload prevents handoff", `checkpoint_transition_handoff.py`, `no_kvm`), and
the frozen state then needs the reviewed `--recover`:

```bash
compose "$E/handoff-run.sh" "$X5/handoff-run.sh" TOOL8=${HT:0:8} DAY=$DAY TOOL_SHA=$HT CONFIG_SHA=<CONFIG_SHA> \
  WORK=handoff MODE=run GATE=h6d
send "$E/handoff-run" "$E/handoff-run.sh"
```

Pass: `tool_exit=0`, `receipt_stage=completed`, `receipt_runtime_acceptance=false`,
`receipt_fresh_target_qualification_required=true`, `node_unit_sha256` =
`NODE_UNIT_B`, `helper_cgroup_inode_after` ≠ `helper_cgroup_inode_before`; helper and node active on
`/opt/agents-cloud-services/releases/<HELPER_B>/node-agent`; release A's bytes,
the other pinned configs and the installer journal unchanged; the helper
cgroup's new inode recorded by `observe-runtime.sh`. The tool kills only a
frozen helper cgroup whose inventory holds no KVM descriptor; with the machine
suspended, that is the expected state. `agents-cloud-network.service` keeps
running from release A's path (oneshot, `RemainAfterExit`); it is not
restarted.

On any failure: keep the work directory, do not rerun (the payload refuses a
second run). A refusal before admission reopened is rolled back by the tool
itself (`receipt_stage=recovered`, `receipt_rollback_completed=true`, helper A
thawed with the same PID). An interrupted run is recovered only after review,
with the same composed values and `MODE=recover GATE=recover`, once; the tool
refuses it once node admission may have reopened
([handoff runbook](checkpoint-transition-handoff.md#interrupted-runs)).

H.3. Target qualification. The restarted node reports a new generation and
qualifies automatically. Pass, within 10 minutes: `vmctl user nodes` shows
Ready; `observe-qualification.sh` shows a new accepted challenge with an epoch
above the source's, root and lane helper `HELPER_B`, resource envelope,
provenance capture. This challenge proves B qualified; it is **not**
`TARGET_CHALLENGE`. Its acceptance is valid for 15 minutes and is renewed, so
the evidence names the challenge that is newest at I.2
([timing](#timing-of-i2i5)).

H.4. Register artifact policy B (helper = `HELPER_B`, all else equal to A)
with `vmctl user artifact-policy-register`; record `POLICY_B`. The input is
derived from W2's registration response of policy A (`$I/artifact-policy-register.json`,
policy `67160d90…`), never hand-typed: only `helper` changes, from `HELPER_A`
to `HELPER_B`, and both helper values are checked:

```bash
/usr/bin/python3 -I -c '
import json, os, sys
src, a, b, out = sys.argv[1:5]
r = json.load(open(src))
art = dict(r["artifacts"])
assert r["pool"] == "lab" and art["helper"] == a and b != a and len(b) == 64, "not policy A of HELPER_A"
art["helper"] = b
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, (json.dumps({"pool": r["pool"], "artifacts": art}, sort_keys=True) + "\n").encode()); os.close(fd)
' "$I/artifact-policy-register.json" <HELPER_A> <HELPER_B> "$P/artifact-policy-b.json"
"$V" user artifact-policy-register "${C[@]}" "${A[@]}" --request m5-$DAY-policy-b --spec-stdin < "$P/artifact-policy-b.json" > "$E/artifact-policy-register-b.json"
```

Pass: a new policy `id` (`POLICY_B`, not A's), `pool` `lab`, `artifacts`
equal to A's except `helper` = `HELPER_B`. **Run H.4 before H.2** (any time
after H.1). The `node_inventory` view's `artifact_policy_approved` is "some
unrevoked policy of the pool equals the node's qualified artifacts"
(`migrations/0008_qualification_retirement.sql`), so registering B does not
touch A's approval, and policy A stays. Without B, the node after the handoff
qualifies but stays `Validating`: H.3 cannot pass, and the G14 driver's S1
requires the CP node row `Ready` on the newest acceptance.

### I. Transition (window W5, part 1)

I.1 may run any time inside the policy window. I.2–I.5 are one timed chain,
run by the G14 driver, under one **M5-H6(e)** given before I.2.

#### Timing of I.2–I.5

Two clocks bound the chain:

- **Preparation: 9 minutes.** The CP stores the preparation with
  `expires_at = now + 9 min` (`internal/machines/checkpoint_transition_preparation.go:241`);
  acceptance (I.3) and admission (I.4) must land before it.
- **Target qualification acceptance: 15 minutes, usually the tighter one.** The
  evidence binds one target challenge. Its acceptance is valid for 15 minutes
  (`internal/enrollment/qualification.go:165`), and the helper refuses once
  `valid_until` has passed (`internal/hostruntime/checkpoint_transition_provenance.go:81`).
  It checks this when it assembles the evidence (I.2,
  `checkpoint_transition_evidence.go:129`) and twice in the launch (I.5,
  `checkpoint_transition_launch_linux.go:154,213`). The node renews when less
  than a minute is left (`internal/nodeclient/qualification.go:265`), so a
  challenge is the newest for about 14 minutes. A renewal does not invalidate
  the old acceptance early, but nothing extends it.

So:

1. `TARGET_CHALLENGE` is chosen **at I.2**, not at H.3: the newest accepted
   challenge on B, from `observe-qualification.sh` (G5 prints `accepted_at` and
   `valid_until`). I.2 starts only if that acceptance is at most 2 minutes old
   and no renewal is pending; otherwise wait for the next renewal. Starting
   right after a renewal also keeps the next renewal's smoke microVM out of the
   chain for about 12 minutes.
2. The chain needs three node-agent deliveries (I.2, I.3, I.5), each of which
   stops and restarts the node daemon, plus three CP calls and one command
   hash. W3's two deliveries (F.4, F.5) measure the delivery cost on lab02
   through the real `compose`/`send` path; record each one's wall time (since
   W3′ a "not pending" run counts, measuring the wrapper's own cost:
   [delivery revision](#the-g14-driver-changed-needs-a-pins-pr)). W5 may
   start only if three measured deliveries, plus a launch allowance for the
   full-disk target copy, fit in 10 minutes. Otherwise stop and redesign
   (for example, run the deliveries from one lab02-side payload).
   That go/no-go (`check`) is necessary, not sufficient: the I.2 gate needs
   `285 + 3c + launch_allowance_s` seconds (upload 60, two vmctl 90, hash 15,
   margin 120, three deliveries at the delivery cost `c`) left before
   `valid_until` when I.2 starts, so it passes only while the acceptance is at
   most `900 − 285 − 3c − launch_allowance_s` seconds old (and never more than
   120 s). Start `run` immediately after an observed renewal; with
   `3c + launch_allowance_s` above 495 s, even an acceptance at the 120 s limit
   stops at `deadline_evidence` (exit 2, nothing sent).
3. The driver checks the clock before each step and stops at a step boundary,
   without retry, if I.4 would be sent more than 7 minutes after I.3's prepare,
   or if I.5 would start with less than one delivery plus the launch allowance
   plus 2 minutes left before `valid_until`. A stop before I.4 leaves no
   admission, only an expired preparation (stop table). It sends I.4 only if,
   after the admission's and the command hash's own bounds, I.5 would still
   start in time, so after a successful I.4 the I.5 check fails only if I.4 or
   the command hash overran its bound or on a clock anomaly (a Mac that slept,
   a clock step). A stop between I.4 and I.5 leaves an admitted transition that
   was never delivered. Its only settlement is the control-plane cancellation
   `vmctl user checkpoint-transition-cancel` (gap
   [G18](#gap-list-prerequisite-prs-in-order); stop table row
   `admitted_not_launched`, with its wait and discard delivery). After an
   admission, canceled or not, **no new chain runs in this M5 run**: the
   driver refuses one under this work root and, because the vmctl profile
   keeps the admission's request, under any other (see
   [after a cancellation](#after-a-g18-cancellation)).

By hand, with IDs copied between `vmctl` outputs and payload variables, the
chain does not reliably fit, so it is not run by hand.

#### The G14 driver

`scripts/lab/m5_transition_chain.py` runs on the Mac as `/usr/bin/python3 -I`
(standard library only). Its exact rules, all checked against the Mac clock,
which S1 binds to lab02's (±5 s) and I.3 to the CP's:

| Before | Rule (else a typed stop at that boundary, nothing sent late) |
| --- | --- |
| `run` | the chain config, tool and payload pins and every recorded input below are valid; `3 × max(W3 delivery_wall_ms) + launch_allowance_s ≤ 600 s` (`w5_timing_no_go`, exit 2); the I.1 policy is valid for the next 15 minutes; `--gate h6e`; the vmctl profile has not used this run's request names; no earlier run under the work root sent an admission (then only its settlement may follow), the vmctl profile holds no M5 transition request `request-operator-m5-<DAY>-r<N>-transition.json` (an admission sent under any work root or day ends the chains of this M5 run, also after a G18 cancel), and a run that stopped after sending anything needs `--after-review "<the review decision>"` |
| S1 (selection) | `observe-qualification.sh STATE=…m5…`: lab02 boot ID unchanged; both guest clock lines within the Mac's send bracket ± 5 s; `newest_acceptance` is the node's current accepted challenge, lane helper, running helper and node daemon all `HELPER_B`, not `SOURCE_CHALLENGE`; the CP node row (`===NODE`) is this node, `inventory_state` `Ready`, `readiness_scope` `linux_microvm`, `qualification_id` = `newest_acceptance`, not revoked (the acceptance's own `ready` is always `false`: the CP writes `Ready: false` into every result, `internal/enrollment/qualification.go:156`, and every real output of W2–W3c prints `ready=false`); `pending_at_node=none` and no CP pending row; `valid_until` − `accepted_at` in (0, 901] s (the CP writes exactly 15 minutes, `internal/enrollment/qualification.go:165`) |
| I.2 | the acceptance is at most 120 s old; `valid_until` − now ≥ every later step's bound (upload 60 s, vmctl 45 s each, command hash 15 s, each delivery at the current delivery cost) + one delivery + `launch_allowance_s` + 120 s |
| I.3 prepare, accept | the same projection from that step; the acceptance must finish by prepare + 420 s and one vmctl bound before the preparation's `expires_at`; the CP's preparation time (`expires_at` − 9 min) within the prepare call's bracket ± 5 s |
| I.4 | now ≤ prepare + 420 s; ≥ 45 s before `expires_at`; `valid_until` − now ≥ 45 + 15 + one delivery + `launch_allowance_s` + 120 s. The state file records `admission_sent` **before** the call |
| I.5 | `valid_until` − now ≥ one delivery + `launch_allowance_s` + 120 s; after it, the delivery finished (Mac and guest clock) before `valid_until` |
| every step | "now" is the run's start plus the **larger** of the wall and the monotonic time elapsed since (macOS stops the monotonic clock in sleep), so neither a sleep nor a wall-clock step makes a deadline look further away. Before I.2, I.3 and I.4 a wall/monotonic difference over 5 s stops the chain (`clock_anomaly`); before I.5 it is only recorded, because a stop there costs the admission: it is settled only by `checkpoint-transition-cancel` (G18), and no chain follows it in this run. A stopped gate leaves `steps/NN-gate-<step>.json` with its numbers |

The delivery cost is the larger of (W3's measured `delivery_wall_ms` + S1's
QGA round trip) and every chain delivery's Mac-side wall time so far.
`launch_allowance_s` (60–600) is a W5 window input (M5-H5), at least the E.4
suspend's wall time, which writes the same memory and disk sizes the launch
copies.

Every step is attempted once. A deliver.sh refusal (`refused:`, exit 2) is a
clean stop; its exit 4 (the wrapper finished, the daemon is back, no pass) is
a failed step; any other result, a QGA transport error or a timeout is
**uncertain**. Before I.4 a failed step leaves no admission; an uncertain
I.2/I.3 needs the wrapper's `--recover`. Any I.4 result other than a fresh,
unreplayed admission is `admission_uncertain`; any I.5 result other than a
pass or a deliver.sh refusal is `launch_uncertain`. The driver prints the stop,
the settlement row and the IDs it needs; `status` prints them again later
(also after the acceptance expired). Driver exit codes: 0 the chain passed;
2 stopped or refused before anything that changes product or node state was
sent; 3 stopped with a known state; 4 stopped with an uncertain outcome.

Evidence, per run (`$E/chain/r<N>/`, 0700, files 0600): `state.json`
(atomic, written before every mutating send), `steps/NN-<step>.json` (times,
argv, exits, output hashes, IDs and every deadline check with its numbers),
`files/` (the selectors, the prepare and admit inputs, the vmctl outputs, the
composed payloads), `qga/` (the runner's evidence directories),
`summary.json` and `evidence-index.json`. Request names and `WORK` names carry
the run (`m5-<DAY>-r<N>-prepare`, `-transition`; `evidence-r<N>`,
`accept-r<N>`, `launch-r<N>`, input `selectors-r<N>.json`), so a reviewed new
run never replays an earlier admission key or reuses a work directory.

The chain config `$P/chain.json` (0600, strict keys), written before W5 from
recorded values only:

| Key | Value |
| --- | --- |
| `version` | `1` |
| `vmctl`, `vmctl_sha256` | `$V` and its B.2 hash |
| `qga`, `qga_sha256`, `upload`, `upload_sha256` | `$Q`, `$U` and their full hashes (`47478b0b…`, `e0832e63…`; the driver refuses others outside a dry run) |
| `origin`, `ca_file`, `admin_state_dir` | as `C` and `A` above (the state directory is only passed to vmctl) |
| `project`, `machine`, `checkpoint`, `boot_id` | `<TARGET>`, `<MACHINE>`, `CHECKPOINT` (E.4), lab02's boot |
| `db` (optional) | the M5 database, as for G5 |
| `helper_b`, `artifact_policy_id` | `HELPER_B` (B.2), `POLICY_B` (H.4) |
| `delivery_tool_sha256`, `delivery_day` | `DT`, `DAY_D` (F.0) |
| `policy_input`, `policy_response` | `$P/policy.json` and `$E/policy.json` of I.1 |
| `source_selection_output` | E.4's `observe-qualification` `output.txt` (its `source_challenge_id` line; the driver also requires one `checkpoint_store checkpoint=<checkpoint> … layout=fleet` line, `manifest checkpoint_matches=yes` and the owner-matching `manifest_owner` line, and refuses a fail-closed output). After the W3 stop: the resumed window's `qual-e4r/output.txt` ([W3 resume](#w3-resume-from-e4-same-checkpoint-bd04633b)) |
| `handoff_stage_output`, `handoff_run_output` | H.1's seal and H.2's run `output.txt` (`NODE_UNIT_B`, a completed handoff) |
| `w3_delivery_outputs` | exactly two, F.4's then F.5's `deliver` `output.txt` (distinct clean absolute paths, distinct outputs): measured, and each either passing or exactly the W3′ "not pending" form of its own step, F.4 with the retirement refusal and F.5 with the disposal one (REV_S3 step 1b, closing the #576 review gap; [delivery revision](#delivery-revision-before-w4-22-november-node-daemon-workers-and-the-wrapper); W3′'s `deliver-retire/output.txt` and `deliver-dispose/output.txt`, 3,255 and 3,206 ms) |
| `launch_allowance_s` | the W5 approval's value |

Dry run, on the Mac, before W5 (no lab access; fakes only; the fake QGA runner
runs each composed payload, the real `deliver.sh` and
`observe-qualification.sh`, up to their root check):

```bash
/usr/bin/python3 -I "$K/scripts/lab/testdata/m5_chain_fakes/make_dry_run.py" "$TOOLS/m5-chain-dry-run-$DAY"   # prints the three driver commands
/usr/bin/python3 -B -m unittest discover -s "$K/scripts/lab" -p test_m5_transition_chain.py
```

I.1. Approve the transition policy (M5-H2), as the administrator:

```json
{"pool": "lab",
 "policy": {"version": 1, "policy_id": "<M5-H2>", "contract": "same-boot-helper-cgroup-v1",
            "source_helper_sha256": "<HELPER_A>", "target_helper_sha256": "<HELPER_B>",
            "audit_evidence_sha256": "<M5-H2>", "allow_cgroup_recreation": true,
            "not_before": "<M5-H2>", "expires_at": "<M5-H2>"}}
```

```bash
"$V" user checkpoint-transition-policy-approve "${C[@]}" "${A[@]}" --request m5-$DAY-policy --input-file "$P/policy.json" > "$E/policy.json"
```

For the re-run (REV_S2), the policy's `source_helper_sha256` and `target_helper_sha256` are
`HELPER_A2` `c0ec99dc…e38f` and `HELPER_B2` `cc3de14f…582e`, as the W1′ report confirmed
them against the signed manifests. Its `audit_evidence_sha256` is the M5-H2 value for the
REV_S2 audit, `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8`
([re-freeze](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix) step 5). It is
never the first pair's `ee2eec9e…`.

I.2–I.5. The chain, under **M5-H6(e)** (`--gate h6e`, given once, before
I.2, for the whole chain). First the read-only check, any time before the
window and again at its start (it sends nothing), then the run, once, and
`status` after any stop:

```bash
/usr/bin/python3 -I "$K/scripts/lab/m5_transition_chain.py" check --config "$P/chain.json"        # w5 go/no-go; check_exit=0
caffeinate -i /usr/bin/python3 -I "$K/scripts/lab/m5_transition_chain.py" run --config "$P/chain.json" \
  --work-root "$E/chain" --gate h6e > "$E/chain-run.txt"; echo "chain_exit=$?"
/usr/bin/python3 -I "$K/scripts/lab/m5_transition_chain.py" status --work-root "$E/chain"
```

On `REV_S2` (the re-run), right before `run`, the
[capture-store check](#rev_s2-capture-store-check): a hand-run
`observe-qualification.sh "${OQ[@]}"` into `"$E/qual-i2"` must pass it
(`unexpected_names=0`, `unreadable=0` and every per-record field it lists), or
the chain is not started. It stands for I.2 and I.5. After the run, the
driver's S1 output (`$E/chain/<run>/qga/observe-qualification/output.txt`)
must pass it too; the report records both.

Pass: `chain_exit=0`, `phase=completed`, and every `steps/*.json` check `ok`.
On any other exit, stop and follow the printed `settlement_row` (the
[stop table](#settlement-and-stop-table)); never rerun the chain after an
admission was sent, under this or any other work root (also after the
admission was canceled), and never start a new run after a stop that sent
anything without a review decision, recorded with `--after-review`. Record
`TARGET_CHALLENGE`, `PREPARATION_ID`, `evidence_sha256`, the transition
operation and `TRANSITION_SHA` from `summary.json`.

What the driver does at each step (the commands are the ones G5, G6 and G7
define; none is typed by hand):

- **S0.** `vmctl user checkpoint --project TARGET --checkpoint CHECKPOINT` (read-only): the F.5
  `resume_retryable` `retry_ownership` (version 2, one or more retired
  attempts, no resume) and the E.4 manifest (`suspend_receipt.manifest`); its
  `source.node_id` is the node.
- **S1.** `observe-qualification.sh` (read-only, [rules](#the-g14-driver)):
  `TARGET_CHALLENGE` is `newest_acceptance`; its `valid_until` bounds the
  chain.
- **I.2. Evidence.** Selectors (`version: 1`, `node_id`, `manifest`,
  `prior_ownership` from S0, `policy` = I.1's input, `source_challenge_id` =
  `SOURCE_CHALLENGE` from E.4, `target_challenge_id` = `TARGET_CHALLENGE`),
  uploaded with `$U` to the delivery stage's `inputs/selectors-r<N>.json`, then
  `deliver.sh COMMAND=checkpoint-transition-evidence INPUT=selectors-r<N>.json
  GATE=h6e NODE_SHA=HELPER_B NODE_UNIT_SHA=NODE_UNIT_B`. Pass: `tool_exit=0`
  (`node_receipt=typed`), `input_sha256` = the uploaded file's,
  `output.json` matching its printed hash, `execution_authorized: false`,
  `policy_sha256` (and the evidence's) = I.1's typed hash, the evidence's
  checkpoint and node, its source provenance = E.4's `SOURCE_PROVENANCE`, its
  target provenance = S1's. The helper itself verifies the protected captures,
  signed acceptances, capture order and fresh target observations; a refusal
  here is a stop.
- **I.3. Preparation and node acceptance.** `vmctl user
  checkpoint-transition-prepare --request m5-<DAY>-r<N>-prepare` with
  `{policy_id, artifact_policy_id: POLICY_B, evidence}`. Pass: not replayed,
  `execution_authorized: false`, the same project, machine, policy, artifact
  policy and evidence, a preparation ID. Then `deliver.sh
  COMMAND=checkpoint-transition-accept PREPARATION=<id>
  EVIDENCE_SHA=<evidence_sha256>`. Pass: `tool_exit=0`, `preparation.id`, and
  `execution_authorized: false`.
- **I.4. Admission** (covered by **M5-H6(e)**), no later than 7 minutes after
  the prepare call: `vmctl user checkpoint-transition-resume --request
  m5-<DAY>-r<N>-transition` with `{"preparation_id": "<id>"}`, then G6 `vmctl
  checkpoint command-hash --kind transition-resume` on the saved response.
  Pass: not replayed; `node_command` `checkpoint-transition-resume`, the
  checkpoint and node, a 64-hex `TRANSITION_SHA`. From here, never reboot.
- **I.5. Launch.** `deliver.sh COMMAND=checkpoint-transition-resume
  CHECKPOINT=<CHECKPOINT> COMMAND_SHA=<TRANSITION_SHA>`. Pass: `tool_exit=0`,
  `checkpoint_id`, `command_sha256`, `delivery_completed: true`, finished
  before `TARGET_CHALLENGE`'s `valid_until`.

#### After a G18 cancellation

What follows a `checkpoint-transition-cancel` (stop table row
`admitted_not_launched`), derived from the code at `REV_S`. It meets the
G12 review's conditions R2, R3, R4, O1 and O3
([review](m5-rev-s-review.md#4-findings)); the driver's settlement text,
the stop table and r4 say the same.

1. **Cancel**, as the row says. Keep the output as
   `$E/chain-cancel-r<N>.json`, and record its `preparation_issued` and
   `canceled_at`.
2. **Wait for the launch preparation to expire (O1).** `preparation_issued`
   true means I.5 reached the CP's prepare-authorize. In that case the
   helper may hold an in-memory launch preparation session for the source
   owner:
   - The session keeps the owner's `PersistentManager.mu` and its
     recovery-observation activity until the stored request's `expires_at`
     (`internal/hostruntime/checkpoint_transition_launch_linux.go`: the
     session's context deadline is `q.ExpiresAt`).
   - Until then the owner answers busy.
   - The CP issues that request with `expires_at` = issue time + 9 minutes
     (`internal/machines/checkpoint_transition_delivery.go:117`), and 0068
     refuses any change to it after the cancellation. So
     `expires_at ≤ canceled_at + 9 min`.

   Read the exact value with `observe-holds.sh`: the canceled attempt's
   `launch_preparation_expires_at` in `TRANSITION-ATTEMPTS`. Send nothing to
   lab02's node or helper until a later `observe-holds.sh` header time
   (lab02's clock, the clock the CP and the helper use) is past it: no
   delivery, and no K-phase or ordinary operation on the owner. If
   `preparation_issued` is false, no session exists and there is no wait.
   The session can never execute, because the CP issues no grant for a
   canceled attempt.
3. **Discard delivery (R2): once, always.** Send one
   `deliver.sh COMMAND=checkpoint-transition-resume CHECKPOINT=<CHECKPOINT>
   COMMAND_SHA=<canceled command_sha256> GATE=h6e WORK=discard-r<N>`, with
   F.0's `NODE_SHA=HELPER_B NODE_UNIT_SHA=NODE_UNIT_B`, under the cancel's
   M5-H6(e) `go`.
   - **Why.** If I.5 reached the node CLI and selected the command (the
     `launch_uncertain` path), the node kept a delivery record without
     authority (`internal/nodeclient/checkpoint_transition_resume.go:108-110`).
     That record counts toward the node's 16-record bound, and it makes the
     node refuse any other command for the checkpoint locally ("transition
     selection changed"). Only a delivery of that exact hash discards it
     ([execution doc](../checkpoint-transition-execution.md#cancelling-an-admission-that-was-never-launched);
     pinned by `TestTransitionResumeStaleCanceledRecordBlocksOtherCommand`,
     PR #508).
   - **Why always.** Without a record, the CLI's select is answered
     `transition_canceled` and nothing is written. The delivery is safe
     either way, so it is always sent.
   - **Pass:** `tool_exit=1`, `receipt_stage=restored`,
     `daemon_restored=true`, `command_exit=1`, `command_result=exit-code`,
     `delivery_pass=false`, the wrapper's stderr ending in
     `CLI failed; actual exit retained separately from daemon restoration`,
     and `error.txt`
     exactly the one line `node agent failed: admitted transition was
     canceled by the control plane before any launch authority; nothing was
     launched and the local delivery journal is discarded`. The CLI exits 1
     by design here, and the wrapper exits 1 when the CLI fails after it has
     restored the daemon (`checkpoint_transition_delivery.py` `main`; real
     systemd: `test_exit_77_is_a_failed_command_not_success`). `tool_exit=4`
     is a CLI that exited 0 without its typed receipt, so it is not this pass.
   - Any other result is the stop row `discard_failed`. Never send the
     discard delivery a second time.
4. **A replay is not authority (O3).** A replay of the run's admission
   request (`m5-<DAY>-r<N>-transition`, same preparation) still returns the
   canceled command as an ordinary admission: `replayed=true`, no error
   (`TestTransitionCancelLeavesReplayAndIncompleteAttempt`, PR #508). Never
   derive a command hash or a delivery from it. The state is in
   `vmctl user checkpoint --checkpoint <CHECKPOINT>` (`resume_retryable` after a cancel) and in the
   cancellation record (`observe-holds.sh` `TRANSITION-CANCELLATIONS`).
5. **No new chain in this M5 run (R4).** This is the driver's rule:
   `previous_runs_allow` refuses any run after a run that sent an admission.
   The driver also refuses while the vmctl profile holds any M5 transition
   request, so a new work root or a new day does not get around the rule.
   The CP would accept a new preparation and admission after a cancel
   (`TestTransitionCancelRestoresPreAdmissionState`), but this runbook does
   not use that, for two reasons:
   - r4 binds no canceled lineage (item 6);
   - the CP tests exercise a re-admitted lineage only up to the select of
     its command.

   A further transition attempt needs a runbook revision and its own review.
   M5's transition is recorded as not proven.
6. **Teardown is outside r4 (R3).** After a cancel:
   - The canceled attempt keeps `completed_at` NULL forever, because 0068
     refuses a result.
   - The machine stays `suspended` with its reservation and checkpoint.
   - r4 refuses any database with a G18 cancellation at plan, before any r3
     check. When `transition_cancellations` or
     `incarnations_transition_canceled` is not zero, it stops with "teardown
     after checkpoint-transition-cancel is outside r4: stop and escalate"
     ([M.0](#m0-r4-as-built-g10)).

   Teardown after a cancel is its own reviewed decision (escalation). M5-H6(h)
   is not given for r4. Do not reboot lab02: its root keeps the canceled
   generation's history, and reboot retirement refuses the machine.

### J. Continuity and ordinary observation (window W5, part 2)

J.1. Runtime ownership: `observe-runtime.sh` shows exactly one jailer and one
Firecracker for the machine, under B's new helper cgroup (inode from H.2), with
the jailer runtime UID/GID from the launch receipt, `/dev/kvm` descriptors
only in that Firecracker, and the node daemon back to `active`.

J.2. Guest continuity:

```bash
NONCE=$P/nonce-w3c; E3=$TOOLS/m5-lab02-w3c-20261121   # W3c's nonce and E.2 probe (W3c rerun); $P/nonce is retired
/usr/bin/python3 -I "$K/scripts/lab/m5_continuity.py" probe --vmctl "$V" "${C[@]}" --state-dir "$P/state-operator" \
  --project <TARGET> --machine <MACHINE> > "$E/continuity-1.json"
/usr/bin/python3 -I "$K/scripts/lab/m5_continuity.py" compare --nonce-file "$NONCE" "$E3/continuity-0.json" "$E/continuity-1.json"
```

`continuity-0.json` is W3c's (machine `62315312…`), not in W5's `$E`; W3's
and W3b's probes and `$P/nonce` belong to deleted machines. A compare under
the wrong nonce or against another machine's probe fails its HMAC or identity
checks, which would read as the J.2 continuity failure of the stop list.

Pass (`compare` exit 0, `"passed": true`): same guest `boot_id`, same PID and
start ticks, both HMACs valid under the nonce (each binds boot ID, PID, start
ticks, counter, that probe's fresh challenge and the challenges answered
before it), counter strictly greater, the earlier probe's challenge among
those the later probe's unit had answered (a restore of an older memory
image keeps the PID and start ticks and its counter can run past the earlier
value, but it never answered that challenge), challenges distinct, marker
hash equal to the one the nonce implies in both, unit `active` in both, each
guest clock within the probe's host bracket ± 5 s (`--clock-allowance`), and
the guest clock not behind the earlier probe. The clock checks confirm the
restore's guest clock synchronisation, not continuity: every checkpoint
restore resets the guest clock to the host's
(`internal/hostruntime/persistent_linux.go:379-388`). Any other result is the
J.2 continuity failure of the stop list.

J.2a. Guest memory after the transition (evidence, not a gate): repeat E.2a's
two commands with `--request m5-$DAY-meminfo-2` into `$E/guest-memory-2.json`
and record the printed line. The successor runs the source's memory image, so
E.2a's headroom carries over; an `oom_kill` above 0 here is a finding for the
report (and J.2 shows whether it hit the probe unit), not a settlement.

J.3. Ordinary observation: within 2 minutes, `vmctl user machines` shows the
machine `running` on the current operation, and `observe-holds.sh` shows the
transition attempt's compute and target-copy reservations held and the
source checkpoint still held.

### K. Successor lifecycle, collection, cleanup (window W5, part 3)

The K order is unchanged; it is the order the design and the CP composed test
use. It needs the [G15](#g3-k1-resume) helper fix (no new command). Do not
collect before K.1's resume: the helper accepts that order too, but this proof
needs the ordinary resume of a successor while the old capture is still held.

K.1. Successor suspend, then ordinary resume, as the operator (`vmctl user
suspend` / `resume`, new request names), then `m5_continuity.py probe` into
`continuity-2.json` and `compare --nonce-file "$NONCE" "$E/continuity-1.json" "$E/continuity-2.json"`. Pass as J.2. The successor checkpoint
binds the target generation; the transition payload is dropped on the
ordinary resume ([launch doc](../checkpoint-transition-launch.md#delivery-and-durable-recovery)).
Also pass: after the suspend, `observe-holds.sh` shows `compute_holds` 0 and
node `held_vcpus` 0 with the successor checkpoint held; after the resume, the
machine `running` on the resume operation, `compute_holds` 1 and `held_vcpus`
1 (one machine, not the transition's plus the resume's), and the old capture
and target copy still held. A helper
refusal of the resume (`ErrRecoveryRequired` or `ErrBusy` at `fleet_*` or
`manager_*`) is a stop: record the diagnostic stage, do not retry, settle
through the stop table. The exception is a `fleet_source`/`busy` event that the
daemon's own redelivery gets past: the same resume reaches `running` within
2 minutes. Record it; it is not a stop
([`fleet_source`/`busy`](#the-fleet_sourcebusy-resume-event-w3-163847z)).
Node journal lookup lines for the machine's ops from the suspend request
until the resume is `running` are recorded, not a stop: the K.1 entry of the
[named journal lines](#journal-lines-named-for-w4w6).

K.2. Collect the old capture, under **M5-H6(f)**, while the successor runs:


```bash
"$V" user checkpoint-transition-collect "${C[@]}" "${A[@]}" --request m5-$DAY-collect --project <TARGET> --checkpoint <CHECKPOINT> \
  --input-file "$P/empty.json" > "$E/collect-admit.json"                         # {}
# command hash [G6] -> COLLECT_OP, COLLECT_SHA; then
deliver deliver-collect MODE=deliver WORK=collect GATE=h6f NODE_SHA=<HELPER_B> NODE_UNIT_SHA=<NODE_UNIT_B> \
  COMMAND=checkpoint-transition-deliver PHASE=transition-collect OPERATION=<COLLECT_OP> COMMAND_SHA=<COLLECT_SHA>
```

Send nothing else to the node between the collect admission and this
delivery. The admission sets the old checkpoint `collecting`, and until the
delivery completes the daemon's checkpoint worker refuses it every 2 s
(`Checkpoint reconciliation incomplete …`, expected; [delivery revision](#delivery-revision-before-w4-22-november-node-daemon-workers-and-the-wrapper)) and runs no
other checkpoint operation.

Pass: `tool_exit=0` with the typed receipt (`command_exit: 0`), and product
state from `observe-holds.sh`:
- `TRANSITION-LIFECYCLE`: the collection row `completed` `t`;
- `CHECKPOINTS`: the old checkpoint `retired` (the transition collect sets no
  `collect_receipt`, so `collected` stays `f`); `CHECKPOINT-RESERVATIONS`: its
  reservation released, with `release_recorded` `t`;
- only the old capture/copy allocation is released, and the successor and
  current disk allocations stay;
- the machine stays `running` on the K.1 resume operation.

An `observe-state.sh` tail taken at least 60 s after the delivery holds no
more than one `Checkpoint reconciliation incomplete` line.

K.3. Stop the machine (ordinary `vmctl user stop` of the K.1 resume; the
helper records its exit and stopped receipt), then, under **M5-H6(g)**, final
cleanup. The cleanup pins every checkpoint, including the capture K.2
collected; the helper replays that collection's store receipt instead of
retiring the capture again:

```bash
"$V" user checkpoint-transition-cleanup "${C[@]}" "${A[@]}" --request m5-$DAY-cleanup --project <TARGET> --machine <MACHINE> \
  --input-file "$P/empty.json" > "$E/cleanup-admit.json"
# command hash [G6] -> CLEANUP_OP, CLEANUP_SHA; then
deliver deliver-cleanup MODE=deliver WORK=cleanup GATE=h6g NODE_SHA=<HELPER_B> NODE_UNIT_SHA=<NODE_UNIT_B> \
  COMMAND=checkpoint-transition-deliver PHASE=transition-cleanup OPERATION=<CLEANUP_OP> COMMAND_SHA=<CLEANUP_SHA>
```

Pass: `tool_exit=0` with the typed receipt (`command_exit: 0`); the machine
`deleted`; `observe-holds.sh` shows the `TRANSITION-LIFECYCLE` cleanup row
`completed` `t` and **zero** open reservations for the machine; `observe-runtime.sh` shows
no VMM, no jailer, no runtime UID in use; the workspace holds no live
checkpoint artifacts for it.

K.4. Close W5: `observe-state.sh`, `parent-observe.py` (equal),
`observe-tunnel-closed.sh` after the tunnel is closed.

`observe-tunnel-closed.sh` is the pinned M3 file. Its `pgrep -u ac-m3-forward`
and `loginctl show-user ac-m3-forward` lines name an account this installation
does not have. They print `no_forward_procs` and an error whatever the
tunnel's state, so **they are not evidence**. `/run/user/999` is now
`ac-m5-forward`'s UID (999/988). The pass is:
- the established-SSH count `0`;
- `/run/user/999` absent;
- `lsof_exit=1` on the Mac.

An M5 version of the payload (user `ac-m5-forward`) would need its own reviewed
PR and pin. It is not needed for that pass. (W2 review, PR #529.)

### L. Evidence and report

One report `docs/reports/m5-lab02-installed-transition-<DATE>.md`, with the
sanitized evidence directory index. It records, per step: command, exit,
receipt hashes, IDs (machine, checkpoint, operations, challenges, policy,
preparation), the A/B helper hashes, both generations, the cgroup inode before
and after H.2, the four continuity probes and comparisons, the hold table
after E.4, F.5, I.4, J.3, K.2 and K.3, and every human input verbatim. A step
that did not run says so; nothing is inferred from a later success.

### M. Teardown (window W6)

r3 cannot tear down this installation: it is bound to the 19 November record
(`internal/m3teardown/spec.go`, `Install20261119`), refuses rewritten units and
`preflight.json` ("installed file drifted since service-apply"), an executable
outside the pinned release, any drop-in, a nested filesystem (the G4
workspace), and its workspace drain check knows no transition directories.
Teardown needs **r4** (G10): drafted after D (it binds this installation's
journal and receipts, as r3 bound 19 November's), reviewed, built twice
byte-identical, pinned. Its human inputs are M5-H7 (revocation), M5-H8
(database) and M5-H9 (secrets), and its apply needs **M5-H6(h)** after the plan
review. It runs on the **same boot** as I.4.

### M.0 r4 as built (G10)

**Since REV_S5 step 9 (4 December), r4's `CurrentM5` is the W2⁗
reinstall `InstallM520261204`** ([REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december)),
its success-path binding. It has its own name, stage and anchors
(`m5-20261204`), boot `629495c4…`, database `ac_m5_7b62d52aa70b`, node
`4ba417f7…`, frozen copies (`testdata/install-m5-20261204`) and r4's inactive,
created route-account shape (W2″'s). Its helper (release A5) keeps the guest
console tail, so r4 also archives and removes `/var/lib/agents-cloud-helper`
(N1). Its W3⁗, W4⁗ and W5⁗ values were pending (`M5.Pending`) until the r4
pin PR after W5⁗ ([REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december), [checklist](#r4-pin-pr-checklist))
filled them from the raw evidence: nothing is pending, the G10 payloads name
its stage, anchors and boot, and `c1613882…` is a retired boot. The W2‴
install below is a record (M-D tore it down), like the W2″, W2′ and first
installs. Where a W2⁗ value
differs, the REV_S5 step-9 section and the checklist give it.

**From REV_S4 step 9 (30 November) to REV_S5 step 9, r4's `CurrentM5` was the W2‴
reinstall `InstallM520261130`** ([REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)),
its success-path binding. It has its own name, stage and anchors
(`m5-20261130`), boot `c1613882…`, database `ac_m5_fb8193ae1888`, node
`e3165992…`, frozen copies (`testdata/install-m5-20261130`) and r4's third
route-account shape (`RunSSHDFound`: `ssh.service` inactive, `/run/sshd`
already present). Its W3‴, W4‴ and W5‴ values are pending (`M5.Pending`), so
`plan` and `apply` refuse until the r4 pin PR after W5‴
([checklist](#r4-pin-pr-checklist)). The W2″ install below is a record (M-C
tore it down), like the W2′ and first installs. Where a W2‴ value differs,
the REV_S4 step-9 section and the checklist give it.

**From REV_S3 step 9 (27 November) to REV_S4 step 9, r4's `CurrentM5` was the W2″
reinstall `InstallM520261127`** ([REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)).
It has its own name, stage and anchors (`m5-20261127`), boot `462f4777…`,
database `ac_m5_4a3825f4b439`, node `0eabb6ed…` and frozen copies
(`testdata/install-m5-20261127`). Its W3″, W4″ and W5″ values are pending
(`M5.Pending`), so `plan` and `apply` refuse until the r4 pin PR after W5″
([checklist](#r4-pin-pr-checklist)). The W2′ install below is a record, like
the first install. Where a W2″ value differs, the REV_S3 step-9 section and
the checklist give it.

**From re-freeze step 9 (22 November) to REV_S3 step 9, r4's `CurrentM5` was the W2′
reinstall `InstallM520261122`** ([step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)).
It has its own name, stage and anchors (`m5-20261122`), database
`ac_m5_77b353e6872a`, node `4f11d9de…` and frozen copies
(`testdata/install-m5-20261122`). Its W3′ and W4 values are filled (the
first part of the W6 r4 pin PR, [checklist](#r4-pin-pr-checklist)); only
W5's `M5.Transition` is pending. **W5 stopped at I.2, so it stays pending for
good:** the W2′ install is torn down by the abandon mode instead
([M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november),
`InstallM5W5Abandon`), and the success path M with these values runs on the
REV_S3 reinstall. The text below describes the first install, `InstallM520261120`, which is now
a record. Its rules apply to the W2′ install unchanged. Where a value differs,
the step-9 section and the [checklist](#r4-pin-pr-checklist) give the W2′
one.

r4 is `cmd/lab-m5-teardown` over `internal/m3teardown` with the M5 installation
`InstallM520261120` (`internal/m3teardown/m5.go`); `lab-m3-teardown` (r3) and
its 18/19 November bindings are unchanged (their suites pass unchanged,
`TestM3LayoutMatchesPreLayoutBase` byte-identical). **Its W2 and W3/W3b values
are the observed ones** (the r4 pin draft, 22 November): the install day,
window, command starts and five full receipt hashes, node, database, role,
tool, key, release A/B, candidate and image pins, the loop device and the
mount IDs (lab `62`, data XFS `46` on `253:16`, now bound at plan and at
every lab guard before the unmount: a mount ID is fixed for the life of a
mount and changes only by unmount and mount or by a reboot; the data XFS cannot
be unmounted while the loop device holds the image, the lab filesystem is
remounted by no step, and r4 is bound to boot `d7a1d856…`, so a different ID
on this boot means an unreviewed change and refuses as an escalation, never
an acceptance; both payloads and r4 read `/proc/self/mountinfo` in the same
host mount namespace as `data-fs` did, through QGA), the
delivery stage `/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261121` and W3b's
settled G4 record. The frozen tool copies in
`internal/m3teardown/testdata/install-m5-20261121` are the bytes that ran
(`273c19d5…`, the test file at its pin `dc544891…`). **The values only W3c,
W4 and W5 give are pending**: `M5.Pending` lists them, each holds a
recognisable stand-in, and `plan` and `apply` both refuse before they touch
the host or the state directory while the list is not empty ("still
pending"); independently, both refuse while any field still holds a stand-in
("still hold stand-ins"), so emptying `M5.Pending` without filling a value
refuses at run time too (`m5Unpinned`; the tests below are not a gate before
M.1). The **r4 pin PR** after W5 fills
them by the [checklist](#r4-pin-pr-checklist), empties `M5.Pending`, then
M.1 builds the binary from that merge. Tests bind this:
`TestM5PendingValuesAreTheOnlyStandIns` (every pending field holds a
stand-in, no other field does, no synthetic draft value is left),
`TestM5RecordedValues` (every recorded value is stated verbatim in the W2 or
W3b report), `TestM5InstallInputsAreFrozen` (the frozen copies equal the
committed pinned files) and `TestM5PinChecklistNamesEveryPendingValue`.

What r4 adds to r3, in apply order (steps `00`–`08` as r3; the lab steps run
after the database step and before any rename):

| Step | What | Refuses (selection; each has a test) |
| --- | --- | --- |
| plan | binds the `data-fs` receipt (strict, same boot, loop device, mount ID, image size), the strict `node-prepare` receipt and `complete.json` (G2 `resume_retirement_policy` declared and equal to v2/`HELPER_A`/release path), the strict `helper.json`, the handoff receipt (completed, admission reopened, not rolled back, source helper killed, exactly the two units and `preflight.json`, backups = the installer's bytes, targets = the staged bytes, config bound to the boot, both binaries and the M5 `complete.json`), the release root (A `0755` as installed, B `0555` as the handoff wrote it, nothing else), the lab filesystem tree (tool paths exact, candidate copies pinned, product journals and node state by owner and mode, workspace by the workspace owners, ≤ 1 GiB to archive), the image (root `0600`, the recorded size, alone in its root `0700` directory on the data XFS), the database transition snapshot (equal to the run's counts and, whatever the pin says, every row complete, grants and preparations expired, every checkpoint retired; no G18 cancellation: `transition_cancellations` and `incarnations_transition_canceled` (migration 0068) are 0, bound in the plan's and the receipt's `m5.transition` and rechecked before the first change), the revoked node (#472: unit `inactive/dead`, `Result=success` with exit status 77 (`ExecMainCode=1`, `ExecMainStatus=77`: a SIGTERM stop or exit 0 is not a revocation), `NRestarts=0`, `revoked.json` naming the node) and the stages (delivery wrapper, handoff tool/config/targets/receipt pinned; G4 records `cleared` and each naming its checkpoint, owner and project 46104: the proof's and W3b's settled one, nothing else, only regular files inside a record ([r4 and the W3b records](#r4-and-the-w3b-records))) | a G18 cancellation (a `checkpoint_transition_cancellations` row or a canceled incarnation: **escalation**, refused first, before r3's checks, also when a pin names it; see below), a reboot since `data-fs` (no mount, no loop: **escalation**), any other mount at or below the mount point, another loop device or backing file, discard on, a quota row for project 46104, an fstab line or mount unit naming the image, any unknown receipt key, any drift beyond the handoff's targets, a drop-in (the delivery override included) |
| 02 helper stop | as r3, then the helper's exit form, recorded (`02-helper-stop.close`) before `reset-failed` resets `Result` | accepted: only a clean exit (`Result=success`, exited with status 0). Since #498 (`ac5c66aa`) the helper's shutdown over the settled, K.3-cleaned transition exits 0 (`stopCheckpointLocked` reads the successor projection); refused: the close error (`Result=exit-code`, status 1: an unsettled transition or a claimed resume, recovery required), with or without a transition, also after an operator's `reset-failed`; signal (also a SIGTERM death systemd counts as success, and a signal death an operator reset with `reset-failed`), timeout, core dump, any other status; a close record of any other form. **A refusal here is a stop and an escalation, not a retry** (the node and helper are already stopped; do not `reset-failed` and rerun, do not restart the helper from this runbook): r4 tears down only the lineage settled through the successor edge (K.1–K.3 passed). A run settled through a failure path (the I.5 `checkpoint-transition-terminal`/`-ambiguous` families and their disposals) keeps the helper's shutdown at status 1 (`transitionHistorySettled`, `internal/hostruntime/checkpoint_transition_successor_projection.go`), so its teardown is its own reviewed decision, and M5-H6(h) must not give the apply go-ahead for it |
| 03 forwarding rollback | as r3; the drain is now transition-aware (`hostruntime.VerifyTransitionCleanedCheckpointHistory`, dispatched by `serviceinstall` when `checkpoint-transition-deletions` exists): the completed cleanup is the whole protected lineage, the store holds only the pins' collection metadata, every collection intent is complete, every quarantine family is empty, only the collectors' plans remain and every source runtime has its start record. Each fleet owner is judged by its own history: W3b's owner, which ended in an ordinary checkpoint cleanup after stop and checkpoint-delete, by `VerifyCollectedCheckpointHistory`, beside the rerun's transition-cleaned owner (tested: `TestDrainFleetWithOrdinaryAndTransitionCleanedOwners` → `TestTwoOwnerDrainFixture`) | uncleaned transition records, a stray payload, quarantined tree or plan; **release A's vmctl must contain this change** (the rollback is `vmctl node network-recover`), so G10 must merge before `REV_S` freezes (G12) |
| 09 anchors | as r3, plus the data anchor `/var/lib/agents-cloud/.recovery-m5-20261120` | |
| 09a lab archive | copies the settled lab filesystem (owners, modes, hashes) to `<data anchor>/lab-fs` through an owned `lab-fs.partial`, verified, then renamed; the two candidate images are verified in place, not copied | a lab filesystem that changed since 06 |
| 09b unmount | `umount` of the mount point, never lazy or forced | busy (stop; resume after review) |
| 09c detach | `losetup -d` of the recorded device only if its `backing_file` is the image; then no loop device backed by it | a foreign backing file; another holder |
| 09d image | unlinks the planned inode; waits ≤ 120 s for the data XFS free space to rise by the image size (less 256 MiB) | a loop device holding it; space not returned (a holder remains) |
| 09e lab dirs | removes the two empty root `0700` directories; once its intent exists, a resumed 09b only requires that nothing is mounted (the mount point may be gone) | anything else in them |
| 10–12, receipt | as r3; the receipt's `m5` section records the archive, the free space before/after, the helper close form, the handoff changes, the transition counts and `secret_purge: not decided (M5-H9)` | |

**After a G18 cancel, teardown is outside r4** (R3 of the
[G12 review](m5-rev-s-review.md)). r4 refuses at plan a database that
records any G18 cancellation, before any r3 check:
"teardown after checkpoint-transition-cancel is outside r4: stop and
escalate". Two facts make this the only sound choice:
- the canceled attempt's `completed_at` stays NULL forever (0068 refuses a
  result), and the machine stays suspended with its holds;
- the runbook runs no chain after a cancel
  ([after a G18 cancellation](#after-a-g18-cancellation)), so no canceled
  lineage reaches K.3.

No pin can turn a cancellation into a teardown r4 accepts. M5-H6(h) is not
given for it: the teardown is its own reviewed decision. The raw
`transition_attempts_incomplete` count and every other open-row count also
refuse when they are not zero, whatever the installation's pinned counts say.

**Binding the install journal (decided in the W2 review, PR #529).** No pinned
payload printed W2's tool journal (`/var/lib/agents-cloud-m5-install/journal.jsonl`,
root-only), and the tool does not print its hash. The r4 pin PR binds it the
way `Install20261119` bound 19 November's: `JournalPrefix` empty, with no new
payload. The journal is still bound three ways, all of which r4 already does:
- **Line sequence.** `checkJournal` (`internal/m3teardown/journal.go`) requires
  the raw bytes to be exactly `ExpectedJournal()`, line by line. That sequence
  is `m5ExpectedJournal` (`internal/m3teardown/m5_journal.go`): the G3 tool's
  intent order over the pinned installation values (paths, accounts, loop
  device, image). The full receipt hashes (`ReceiptPrefixes`) are bound
  separately.
- **Time.** Every line must lie in `Day` and `JournalFrom`–`JournalTo`.
  Through `CommandStarts`, each command's lines must lie between its own start
  and the next command's start. 19 November had no `CommandStarts`, so this is
  stronger than its binding.
- **Plan review.** The manifest records the full hash, the line count and the
  first and last times, and M5-H6(h) is given against that `manifest_sha256`.

So the pin sets (**done in the r4 pin draft**, `TestM5RecordedValues`):
- `Day` `2026-11-21`, with `JournalFrom`/`JournalTo` `10:46:00`–`10:50:00`
  around 10:46:07–10:49:11Z;
- the five W2 `CommandStarts` and the five full receipt hashes;
- `JournalPrefix` `""`.

The M.3 plan review must record the printed journal hash, line count and first
and last times, and check them against W2's `CommandStarts`.

A new read-only payload that prints the hash before W6 was considered and not
chosen. It would need its own PR, pin and lab send, and it would read the same
bytes the read-only `plan` reads at M.3. Nothing writes the journal after W2:
only the install tool's commands do, and W3–W5 run none. So an earlier hash
adds no binding that the line sequence, window and receipts do not already
give. `ToolTestSHA256`: W2 uploaded only the tool and the key, so the test file
is absent from `ToolDir`. r4's rule for it is already `Optional`
(`internal/m3teardown/shape.go`: an absent file passes, and a present file must
equal the pin). The pin PR keeps `ToolTestSHA256` at the G3 test's pin
`dc544891…` (the frozen copy in `testdata/install-m5-20261121` matches it)
and changes no rule.

#### Expected database counts (r4 `Transition`)

r4 requires the CP database's `TransitionState` (one REPEATABLE READ snapshot,
`internal/m3teardown/m5_host.go`) to equal the pinned counts exactly, and
independently every open-row count to be 0 and no G18 cancellation. The rows
are counted over the whole database `ac_m5_bb603515607b`, so they include
W3b's machine. What each step inserts (`internal/machines`):

| Count | After a successful W5 | Rows |
| --- | --- | --- |
| `checkpoints` | **3** | W3b's `bd04633b…` (E.4; `retired` by W3c's S.3 checkpoint-delete, observed `settle-4`), W3c's source `077b6672…` (E.4), the successor (K.1 suspend, `checkpoint.go:212`) |
| `resume_attempts` | **4** | W3b's launched `1e58894a…`; W3c's F.3 resume `6985f424…`; the I.4 admission (it inserts the transition's resume attempt, `checkpoint_transition_admission.go:188`); the K.1 ordinary resume |
| `resume_retirements` | **1** | F.4: W3c's `bab47c9f…` (admitted, not yet executed) |
| `resume_disposals` | **1** | F.5 |
| `ordinary_resume_disposals` | 0 | only ordinary recovery inserts one |
| `transition_attempts` | **1** | I.4 |
| `lifecycle_collection` / `_cleanup` / `_other` | **1 / 1 / 0** | K.2, K.3; terminal, ambiguous and disposal families only on failure paths |
| `preparations` | **1** | I.2; **one more per earlier chain** that reached the CP prepare and stopped before admission (`before_admission`, rerun after review) |
| every open count, `transition_cancellations`, `incarnations_transition_canceled` | 0 | r4 refuses any other value whatever the pin says |

**The W2′ install's database `ac_m5_77b353e6872a` is fresh**, so W3b's two
rows are not in it: after a successful W5 it holds `checkpoints` **2**
(W3′'s source, the successor) and `resume_attempts` **3** (W3′'s F.3, the I.4
admission, the K.1 resume). Every other count is as in the table.
`InstallM520261122` holds this as `m5RerunSuccessTransition` while its
`M5.Transition` is pending ([step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)).
**The W2″ install's database `ac_m5_4a3825f4b439` is fresh too**, so after a
successful W5″ it holds the same counts (W3″'s source and the successor;
W3″'s F.3, the I.4 admission and the K.1 resume): `InstallM520261127` holds
`m5RerunSuccessTransition` as well ([REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)).
**The W2‴ install's database `ac_m5_fb8193ae1888` is fresh too**, so after a
successful W5‴ it holds the same counts (W3‴'s source and the successor;
W3‴'s F.3, the I.4 admission and the K.1 resume): `InstallM520261130` holds
`m5RerunSuccessTransition` as well ([REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)).
The rest of this subsection is about the first install.

These are `m5SuccessTransition` in `internal/m3teardown/m5.go`, which the
spec holds while `M5.Transition` is pending; #537's `Checkpoints: 3,
ResumeAttempts: 4` are right for this path. They assume W3c's F.4 escalation
completes the **same** retirement `bab47c9f…` (a reviewed recovery delivery of
the same operation inserts no row) and then F.5. If the escalation instead
needs a second retirement admission, `resume_retirements` is 2 (and every
retirement must still be complete). If it abandons `077b6672…` and reruns from
E with a new machine (a W3d), each rerun adds a checkpoint and an F.3 attempt
(and its retirement and disposal if it gets that far), and the abandoned
record moves from `FaultCheckpoint` to `FaultSettled`. The pin PR copies the
**observed** counts from the K.4 `observe-holds.sh` and the CP; any
difference from this table is a finding the PR explains, not a value copied
silently.

**If W5 ends on a G18 cancel** ([after a G18
cancellation](#after-a-g18-cancellation)), the database holds:
`checkpoints` 2 (W3c's source `resume_retryable`, so `checkpoints_not_retired`
1), `resume_attempts` 3 (the canceled admission's attempt row stays), one
retirement and one disposal, `transition_attempts` 1 with
`transition_attempts_incomplete` 1 (0068 never completes it), `preparations` ≥ 1,
`transition_cancellations` 1, `incarnations_transition_canceled` 1 (when the
admission had created its incarnation), no lifecycle row. r4 refuses at plan,
first, with "teardown after checkpoint-transition-cancel is outside r4: stop and
escalate" (`transitionCanceled`, before any r3 check and whatever the pin
says); no pin can change that, M5-H6(h) is not given, and the teardown is its
own reviewed decision. The r4 pin PR is then not made in this form. The same
holds for a run settled through an I.5 failure family: plan may pass the
counts, but step 02 refuses the helper's exit status 1 (escalation).

#### r4 pin PR checklist

**Superseded for the W2′ install (23 November):** W5 never passed K.4, so
items 3–8 are never done for `InstallM520261122`; its teardown is
[M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november),
whose PR carries items 1, 2 and 5 (the first part) and moves the payloads.
The checklist applies again to the REV_S3 reinstall's own `Installation`.

**For the W2″ install (REV_S3 step 9, 27 November)** the PR after W5″
passes K.4 fills **`InstallM520261127`**, which `CurrentM5` binds
([REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)).
`InstallM520261122`, `InstallM5W5Abandon`, `InstallM520261120` and
`InstallM5W3cAbandon` are records and are not changed. All eleven values
are pending, so every item below applies, read with these W2″ values:
- items 1–3 come from W3″ (`M5.DeliveryStage` `…/m5-delivery-ec0c3532-<DAY_D″>`,
  `M5.FaultCheckpoint`, `M5.FaultOwner`, and `M5.FaultSettled` only if F.3
  missed the fault), W4″ (the seven handoff values; the receipt must name
  `HelperA` `HELPER_A3` `6f5f440d…` and `HelperB` `HELPER_B3` `6859487c…`)
  and W5″ (`M5.Transition`, expected `m5RerunSuccessTransition`);
- item 4 updates `testdata/install-m5-20261127/README.md`;
- item 5 adds the W3″, W4″ and W5″ reports to a test like
  `TestM5W2ppRecordedValues`;
- item 7 moves the three payloads from M-B's names to the W2″ install's:
  `S=/opt/agents-cloud-lab/m5-teardown-20261127`,
  `T=…/m5-teardown-20261127/teardown-r4/lab-m5-teardown`, the four
  `m5-20261127` anchors and the `…/m5-teardown-20261127/state/database.dump`
  path, **and `teardown-run.sh` `BOOT=462f4777-1321-45d4-9d3e-eb7388c580bf`**
  (M-B ran on `d7a1d856…`); `test_m5_lab02_teardown.py` then reads the W2″
  `Stage:` and `BootID:` lines. Decide whether `ABANDON=w5-i2` stays (M-B is
  applied) and what `SUPERSEDED_SHA` lists;
- item 8: the five G10 rows are already `<pinned at merge>` (step 9 reset
  them); the pins PR after the merge fills them.

**Superseded for the W2″ install (30 November):** W3″ stopped at E.4, so the
items above are never done for `InstallM520261127`; its teardown was M-C.

**For the W2‴ install (REV_S4 step 9, 30 November)** the PR after W5‴
passes K.4 fills **`InstallM520261130`**, which `CurrentM5` binds
([REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)).
`InstallM520261127` and its M-C abandon bindings (`InstallM5W3ppAbandon`,
`InstallM5W3ppColdAbandon`, `InstallM5W3ppColdAttachAbandon`),
`InstallM520261122`, `InstallM5W5Abandon`, `InstallM520261120` and
`InstallM5W3cAbandon` are records and are not changed. All eleven values
are pending, so every item below applies, read with these W2‴ values:
- items 1–3 come from W3‴ (`M5.DeliveryStage` `…/m5-delivery-ec0c3532-<DAY_D‴>`,
  `M5.FaultCheckpoint`, `M5.FaultOwner`, and `M5.FaultSettled` only if F.3
  missed the fault), W4‴ (the seven handoff values; the receipt must name
  `HelperA` `HELPER_A4` `e126d95e…` and `HelperB` `HELPER_B4` `189d7110…`)
  and W5‴ (`M5.Transition`, expected `m5RerunSuccessTransition`);
- item 4 updates `testdata/install-m5-20261130/README.md`;
- item 5 adds the W3‴, W4‴ and W5‴ reports to a test like
  `TestM5W2pppRecordedValues`;
- item 7 moves the three payloads from M-C's names to the W2‴ install's:
  `S=/opt/agents-cloud-lab/m5-teardown-20261130`,
  `T=…/m5-teardown-20261130/teardown-r4/lab-m5-teardown`, the four
  `m5-20261130` anchors and the `…/m5-teardown-20261130/state/database.dump`
  path, **and `teardown-run.sh` `BOOT=c1613882-bc6d-4db9-8b52-352ee9565fe3`**
  (the W2‴ install's boot; M-C's post-reset route took it as an accepted
  boot); `test_m5_lab02_teardown.py` then reads the W2‴ `Stage:` and
  `BootID:` lines. Decide whether the post-reset `ABANDON` and accepted-boot
  inputs stay (M-C is applied), and what `SUPERSEDED_SHA` lists: the new
  stage has never held a binary;
- item 8: the five G10 rows are already `<pinned at merge>` (step 9 reset
  them); the pins PR after the merge fills them.

**Superseded for the W2‴ install (30 November):** W5‴ stopped at I.5, so
items 3–8 are never done for `InstallM520261130`; its teardown was M-D, whose
PR filled the W3‴ and W4‴ values and moved the payloads.

**For the W2⁗ install (REV_S5 step 9, 4 December): done by
[REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december).** The PR after W5⁗ passed K.4 fills
**`InstallM520261204`**, which `CurrentM5` binds
([REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december)).
`InstallM520261130` and its M-D binding `InstallM5W5pppAbandon`, and every
earlier installation and abandon binding, are records and are not changed.
All eleven values were pending, so every item applied, read with these W2⁗
values:
- items 1–3 from W3⁗ (`M5.DeliveryStage` `…/m5-delivery-ec0c3532-20261204`,
  `M5.FaultCheckpoint` `86fe833f…`, `M5.FaultOwner` `1fa77f99…`;
  `M5.FaultSettled` empty: F.3 passed at the first attempt), W4⁗ (the seven
  handoff values; the receipt names `HelperA` `HELPER_A5` `855d0e2e…` and
  `HelperB` `HELPER_B5` `e6b0e4ef…` under `config`) and W5⁗ (`M5.Transition`:
  the observed counts equal `m5RerunSuccessTransition`, kept);
- item 4 updates `testdata/install-m5-20261204/README.md`;
- item 5 adds the W3⁗, W4⁗ and W5⁗ reports to
  `TestM5W3ppppW5ppppRecordedValues`;
- item 7 moves the three payloads from M-D's names to the W2⁗ install's:
  `S=/opt/agents-cloud-lab/m5-teardown-20261204`,
  `T=…/m5-teardown-20261204/teardown-r4/lab-m5-teardown`, the four
  `m5-20261204` anchors and the `…/m5-teardown-20261204/state/database.dump`
  path, **and `teardown-run.sh` `BOOT=629495c4-9033-4325-9a62-40d07e9e9bba`**
  (the W2⁗ install's boot, accepted by the coordinator after the lab host
  reboots of 3 December). M-D's boot `c1613882…` joins r4's `retiredBoots`
  and the payload tests' list of retired boots. `ABANDON` is no longer
  taken (M-D is applied and its boot retired), and `SUPERSEDED_SHA` is
  unchanged (`98b519cc…` was never staged; the new stage never held a
  binary);
- item 8: the five G10 rows go back to `<pinned at merge>` (step 9's pins PR
  had filled them at `cb9dcfa7`); the pins PR after the merge fills them.

**It is made in two parts** (coordinator, 23 November): the first part, made
while W5 runs, filled items 1, 2 and 5 for W3′ and W4 (below). It left
`M5.Transition` pending, so `plan` and `apply` still refuse, and it moved
no payload and re-pinned nothing. The follow-up after W5 does items 3–8.

After W5 passes K.4 (and before W6), the PR against the integration branch
fills **`InstallM520261122`**, the W2′ install that `CurrentM5` binds
([step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)).
`InstallM520261120` and `InstallM5W3cAbandon` are records and are not
changed. Every value below is copied from the window's evidence; nothing is
typed from memory. `TestM5PendingValuesAreTheOnlyStandIns` fails until each
one is filled and its `M5.Pending` entry removed. It passes again only when
`M5.Pending` is empty and no stand-in is left.

1. **W3′ (F.0, F.2/F.3). Done in the first part** (values from the
   [W3′ report](../reports/m5-lab02-w3p-2026-11-22.md) and its raw evidence
   `m5-lab02-w3p-20261122`, manifest `996d2d2a…`): `M5.DeliveryStage`
   `/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261122`; `M5.FaultCheckpoint`
   `c7fdb7962ba19753bab256c40b70fb46` and `M5.FaultOwner`
   `ccd2c3b795065d4e6451f4b39a2eea8e` (`fault-set` line 3; `fault-cleared`
   `record=cleared`); `M5.FaultSettled` empty (F.3 did not miss the fault).
   `runs/` holds the two restored exit-1 runs `retire` and `dispose`; no r4
   change.
   - `M5.DeliveryStage`: `/opt/agents-cloud-lab/m5-delivery-ec0c3532-<DAY_D>`, as F.0's `delivery-stage.sh WHAT=dir` printed it. `M5.DeliveryToolSHA256` stays `ec0c3532…`. Its `runs/retire/` and `runs/dispose/` are W3′'s restored exit-1 runs, which the daemon executed first. `m5CheckStage` accepts them as they are (it binds only root protection and the `inputs/`/`runs/` location). Record them in the PR text. No r4 change ([r4 and W6](#r4-and-w6-the-two-restored-runs-need-no-change)).
   - `M5.FaultCheckpoint` and `M5.FaultOwner`: line 3 of the proof's `fault-quota-set.sh MODE=apply` output (`checkpoint=`, `owner=`). Its `fault-cleared` output must show `record=cleared`.
   - If F.3 missed the fault and W3′ settled that attempt by stop and checkpoint-delete, that record goes into `M5.FaultSettled`, which is otherwise empty. A record on lab02 that r4 is not told about refuses at plan.
2. **W4 (H.1/H.2). Done in the first part** (values from the
   [W4 report](../reports/m5-lab02-w4-2026-11-22.md) and its raw evidence
   `m5-lab02-w4-20261122`, manifest `bbefb9cd…`): stage
   `/opt/agents-cloud-lab/m5-handoff-407fc408-20261122`, work `handoff`,
   config `f306d28b…`, receipt `2d238627…`, target node unit `462f5164…`,
   helper unit `ea600d30…`, preflight `8b69db50…`. The receipt was not
   re-hashed on lab02. `2d238627…` is the SHA-256 of the 6,099 B that
   `handoff-run.sh` printed with `cat`, between `== receipt handoff.json`
   and `receipt_stage=`. The payload prints no separator there, so the last
   byte (`\n`) is the file's own. The tool writes `json.dumps(indent=2) +
   "\n"`, and re-serialising the printed bytes that way gives them back
   exactly. Without that newline the hash would be `a7047c32…`, and a
   mutant test refuses that value. `CONFIG_SHA` was confirmed the same way
   from the 3,110 B `handoff.json` that `hstage-seal` printed. r4's `plan`
   still reads the receipt itself and refuses any other bytes.
   - `M5.HandoffStage`: `/opt/agents-cloud-lab/m5-handoff-407fc408-<DAY_T>`, as `handoff-stage.sh WHAT=dir` printed it.
   - `M5.HandoffWork`: the `WORK=` of the H.2 run (`handoff` in H.2).
   - `M5.HandoffConfigSHA256`: `handoff_config_sha256` (`CONFIG_SHA`) from `WHAT=seal`.
   - `M5.TargetNodeUnitSHA256` (`NODE_UNIT_B`), `M5.TargetHelperUnitSHA256` and `M5.TargetPreflightSHA256`: the target hashes that `WHAT=seal` printed.
   - `M5.HandoffReceiptSHA256`: the SHA-256 of `runs/<WORK>/handoff.json` (`receipt_stage=completed`).
   - Check that the receipt names `HelperA` `HELPER_A2` `c0ec99dc…` and `HelperB` `HELPER_B2` `cc3de14f…` (both already pinned), and that `HandoffToolSHA256` is still `407fc408…`.
3. **W5 (I–K).** `M5.Transition`: the observed counts. If they equal
   `m5RerunSuccessTransition` (the [counts](#expected-database-counts-r4-transition)
   less W3b's two rows), keep it; otherwise write the observed struct and
   explain each difference in the PR.
4. Remove every filled entry from `M5.Pending` (it ends empty), and the
   `standIn`/`standInPath` calls with them. Update
   `testdata/install-m5-20261122/README.md` (it must no longer describe
   pending values) and the step-9 text.
5. Add the window reports the values came from (W3′, W4, W5) to a test like
   `TestM5W2pRecordedValues`, as the W2′ and W1′ reports are. **W3′ and W4:
   done in the first part** (`TestM5W3pW4RecordedValues`, with
   `TestM5W3pW4RecordedValuesCatchMutations`); W5 is added by the follow-up.
6. Run the r4 suites in the release container as root (not privileged):
   `go test -count=1 ./internal/m3teardown ./cmd/lab-m5-teardown ./cmd/lab-m3-teardown`
   (r2/r3 unchanged: `TestM3LayoutMatchesPreLayoutBase`), and
   `python3 -m unittest test_m5_lab02_teardown` in `scripts/lab`.
7. **The payloads' stage and anchors.** In the same PR, move the three G10
   payloads from M-A's names to `InstallM520261122`'s:
   - `teardown-stage.sh` `S=/opt/agents-cloud-lab/m5-teardown-20261122`;
   - `teardown-run.sh` `T=/opt/agents-cloud-lab/m5-teardown-20261122/teardown-r4/lab-m5-teardown`;
   - `teardown-observe.sh`: the four `.agents-cloud-recovery-m5-20261122`/`.recovery-m5-20261122` anchors and the `…/m5-teardown-20261122/state/database.dump` path;
   - `test_m5_lab02_teardown.py` (`STAGE`, the `Stage:` line it reads from `m5.go`, the anchor it expects).

   Decide in that PR whether `ABANDON=w3c-f4` stays: M-A is applied, so it is
   never needed again on the new stage. Drop the superseded `SUPERSEDED_SHA`
   list if `WHAT=replace` no longer applies.
   `TestM5PayloadsNameTheStageOnlyOncePinned` fails until the payloads name
   the new stage and anchors once `Pending` is empty.
8. **Pins.** The five G10 rows go to `<pinned at merge>` in this PR. The
   binary's hash depends on the merge, and the payloads change by item 7.
   After the merge, M.1 builds the binary twice. A pins PR then fills
   `TEARDOWN_SHA` in `teardown-stage.sh` and `teardown-run.sh` (one value)
   and the five rows from the merged bytes. Any build from a later base
   differs from `ac5440b3…` (#566). That is expected, and only the rebuilt
   merge is pinned.

Nothing else changes. No rule changes.

#### W6 end-of-run decisions (M5-H7, M5-H8, M5-H9)

**Decided by the coordinator under the user's 2026-11-22 delegation** (take
the best option on M5 approvals and go-aheads instead of waiting), following
the M3 fresh-cycle precedent (H1 `revoked`, the database dropped after the
verified dump, H3′ archive then purge). They are recorded here before W6; the
W6 report quotes them verbatim. r4 still has no defaults: each value is
passed explicitly in the payload, and an empty or other value refuses.

| Input | Decision | How it runs |
| --- | --- | --- |
| **M5-H7** | **revoke** | After K.4 and before M.3, over the W6 tunnel as the administrator, exactly once: `"$V" user node-revoke "${C[@]}" "${A[@]}" --node e316599210fc843bb25cb386148ce1d0 --confirm e316599210fc843bb25cb386148ce1d0 > "$E/node-revoke.json"` (the W2‴ install's node, `InstallM520261130.ReservedNodeID`, since REV_S4 step 9; the first install's `d4d897ac…` was revoked at M-A.2, the W2′ install's `4f11d9de…` at M-B and the W2″ install's `0eabb6ed…` at M-C, and none is named again), then `"$V" user nodes "${C[@]}" "${A[@]}" > "$E/nodes-revoked.json"` (`Revoked`). The node agent exits 77 (#472); `observe-state.sh` shows the node unit `inactive/dead`. M.3 passes `REVOCATION=revoked`; r4's plan requires `Result=success`, `NRestarts=0`, `revoked.json` naming the node, and either `ExecMainStatus=77` or systemd's collected form (no exec status at all: the disabled, unreferenced unit is garbage-collected after it stops, as M-A saw; [r4 revision](#r4-revision-after-the-m-a-refusal-22-november)) |
| **M5-H8** | **drop after a verified dump** | M.3 passes `DATABASE=drop`. r4's step 07 writes the custom-format dump through an owned partial, verifies its table of contents against the plan's catalog and only then drops the database and role (step 08); the dump stays in `<Stage>/state/database.dump` (root-only), and M.6's `teardown-observe.sh` must show it readable (`DUMP_UNREADABLE` absent) and no `ac_m5_%` database |
| **M5-H9** | **archive, then purge** | r4 archives (the anchors and `lab-fs`) and purges nothing; its receipt says so. The purge of the archived secrets (node identity key and certificate, server CA key, execution key, database URL, the bootstrap token and session profiles in `$P`) is a **separate reviewed tool after M.6**, as H3′ was for the 19 November installation (`cmd/lab-m3-purge`, PR #481): [M5-H9: purge of the archived secrets](#m5-h9-purge-of-the-archived-secrets) (`cmd/lab-m5-purge`, parts L and M), which binds the M-A teardown now and the W6 teardown after its [binding](#w6-binding-checklist), with its own pins and lab send. Until it runs, the anchors stay root `0700` as r4 left them |

M5-H6(h), the apply go-ahead, is not decided in advance: it is given at M.4
against the reviewed `manifest_sha256`, and never after a G18 cancel or an
I.5 failure-family settlement.

Crash and resume: every lab step has an intent and a completion record; a
rerun of `apply` resumes from the recorded state and never repeats the
unmount or the detach (tested at every lab fault point, including after the unmount and after each directory removal). A completed apply
rerun only re-verifies; a second `plan` refuses (one-run).

Human inputs (explicit, none defaulted in r4; the coordinator's decisions
are [above](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)): **M5-H7** `REVOCATION=revoked` (after
the raw `vmctl user node-revoke`) or `not-reached` (with the staged decision
record, `WHAT=decision`); **M5-H8** `DATABASE=keep|drop` (r4 has no default: the binary and `Plan` refuse an empty value, not only the payload);
**M5-H9** the archived secrets (the node identity key and the CP secrets are
in the anchors and `lab-fs`): r4 never purges, the receipt says "not
decided", and a purge is a separate reviewed tool after M (as H3′); **M5-H6(h)**
the apply go-ahead after the plan review.

Not covered by tests here: a real `umount`/`losetup`/XFS free-space return
(the host adapter is fake in the package tests; #496 reproduced the
nested-mount and free-on-detach behaviour on real XFS), and the transition
drain on a workspace that went through K.2 then K.3, which needs #498 (base
K.3 after K.2 fails at the store).

#### M.1 Build the r4 binary

From the merge commit `<R4_MERGE>` of the r4 pin PR, twice, in the release
container, and compare:

```bash
git -C "$K" archive --format=tar <R4_MERGE> | docker run --rm -i -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 golang:1.27.3 \
  bash -c 'mkdir /src && cd /src && tar -xf - && go build -trimpath -buildvcs=false -ldflags=-buildid= -o /tmp/lab-m5-teardown ./cmd/lab-m5-teardown && sha256sum /tmp/lab-m5-teardown'
```

Both runs must print the same SHA-256; it becomes `TEARDOWN_SHA` in
`teardown-stage.sh` and `teardown-run.sh` and the pin row above. A binary
built from any other commit is refused by both payloads.

#### M.2–M.6 Run

| Step | Payload | Pass |
| --- | --- | --- |
| M.2 | `teardown-stage.sh WHAT=dirs`, upload the binary, `WHAT=binary` (and `WHAT=decision` only for `not-reached`) | root `0500` single-link binary, pin `OK` |
| M.3 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop` (the W6 decisions) | the allowlist, then the plan JSON with `manifest_sha256` and its `m5` section; review it against the table above |
| M.4 | M5-H6(h) | written go-ahead naming `manifest_sha256` |
| M.5 | `teardown-run.sh ACTION=apply MANIFEST_SHA=…` | the receipt, `m5.lab_fs_unmounted`/`loop_detached`/`image_removed` true, freed bytes ≥ image − 256 MiB |
| M.6 | `teardown-observe.sh DB=… CP_ID=… FREE_BEFORE=…` (read-only) | `absent_failures=0`, no mount, no loop for the image, `fstab_clean`, `data_free_bytes` back, anchors root `0700` with `lab-fs`, parent comparison equal |

### M-A. Abandon teardown of the W3c-stuck installation (r4 abandon mode, 22 November)

**Decision (coordinator, 2026-11-22, under the user's delegation "take
decisions … go with best option"):** (1) fix the product; (2) re-freeze a new
`REV_S` and re-run the needed windows on a fresh install
([Re-freeze revision](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix));
(3) tear down the current stuck install, keeping all evidence. M-A is (3). It
replaces W6's M.3–M.6 for this installation; the success-path M (above)
is never run for `InstallM520261120`, whose W4/W5 values stay pending for good.

**Why the success path cannot.** W3c stopped at F.4
([report](../reports/m5-lab02-w3c-2026-11-21.md), PR #540; diagnosis PR #544):
REV_S's helper refuses retirement preparation while it holds the suspended
source's session (`checkpoint_resume_retirement_linux.go:166`), the CP has no
cancel or supersede for `resume_retiring` (only a completed retirement leaves
it), a helper restart changes the delegated cgroup inode that the v2
generation binds (the command becomes permanently unexecutable), and a fixed
helper cannot settle it either (v2 binds `HELPER_A`'s exact inode and the
pre-suspend generation). So the state never settles, and r4's success path
refuses it at every layer:

| r4 success-path check | Refusal on the W3c state |
| --- | --- |
| r3 `checkControlPlane` | "1 machine(s) are not deleted"; holds `machine reservations=1, checkpoint reservations=1, open checkpoints=1` |
| `transitionSettled` (#516) | `checkpoints_not_retired=1`, `resume_retirements_incomplete=1` |
| `m5Unpinned` (#542) | 10 values pending (the W4 handoff, the W5 counts) |
| `m5InstallBinding` | no handoff receipt (H.2 never ran); release root lacks release B |
| `WorkspaceDrained` and release A's `network-recover` (03) | the owner `a65ea46d…`'s checkpoint history is unresolved, so the drain refuses and the forwarding rollback with it |
| helper close (02) | (not reached) |

**What the abandon mode is.** The same r4 binary with `--abandon w3c-f4`,
which binds `m3teardown.CurrentM5Abandon` = `InstallM5W3cAbandon`
(`internal/m3teardown/m5_abandon.go`): the W2/W3b values of
`InstallM520261120` unchanged, plus the W3c G4 record (`077b6672…`/`a65ea46d…`,
`cleared` at F.3) as the bound record, no handoff (every handoff field empty,
release A alone, every installed file at the installer's bytes), the abandon
transition counts, and the one enumerated shape. Nothing is pending; every
value is from the W3c evidence (part 2, `holds-f4post`, `ownership-f4post`,
`retire-hash.txt`):

| Bound | Value |
| --- | --- |
| machine | `62315312a151482320034d9fb3c8988a`, `running`/`resuming`, generation 2, current op = the resume, node `d4d897ac…` (the installation's) |
| machine reservation | 1 vCPU, 1024 MiB, 3584 MiB disk, unreleased, no compute, disk or reboot release |
| checkpoint | `077b6672858411256e5e3d12f378115d` `resume_retiring`, source = the owner `a65ea46d…`, suspend `1640cefc…` with its receipt, resume `6985f424…`, no resume receipt, no abort, cleanup or collect, no cold recovery |
| checkpoint reservation | 10,944 MiB, unreleased, no release receipt |
| claimed attempt | `6985f4241a0e256094551710fd324223` on node `d4d897ac…`: no receipt, `additional_disk_mib` 0, no copy release, no reboot copy release, no disposal |
| admitted retirement | `bab47c9f9ac7a9340cdb53205c7eb508` (command `8a10fe3a…`): no result, no retry ownership, **no execution row** |
| every other open row | none (each list in the snapshot holds every unsettled row of its kind) |
| transition counts | checkpoints 2 (1 not retired), resume attempts 2, retirements 1 (1 incomplete), nothing else |
| helper owner | `a65ea46dedfccf296f11b17457b31699`: `checkpoint-artifacts/077b6672….ownership.json` file sha `ef7d12d1…aa10` (v1 rev 2 `resume_claimed`), manifest `43e2e431…`, `persistent-checkpoints/6985f424….resume-intent.json`, and no other path naming the resume or the retirement (no `resumed`, `prepared`, `launched`, disk or ownership entry) |
| routes | `fleet/a65ea46d….json`, `fleet/6985f424….json` |
| decisions | plan accepts only `--revocation revoked --database drop` (binary and payload) |

**What it does differently** (every other r4 check and step is unchanged):

1. **Plan** runs the drain verifier over the workspace **without exactly**
   `fleet/<owner>`, `fleet/<owner>.json` and `fleet/<resume>.json`
   (`serviceinstall.VerifyForwardingWorkspaceDrainedExcept`, read-only: every
   other owner, route, the network pool and every family is still the full
   verifier; each exempted path must exist), and reads one REPEATABLE READ
   snapshot of the open rows (`abandonQuery`) that must equal the table.
2. **02q `abandon-quarantine`** (after 01/02, before 03): re-checks the shape
   on the live tree, then **renames** those three entries on the lab
   filesystem into `<lab>/abandoned-w3c-f4/fleet/` (nothing copied or deleted;
   resumable per entry; its record lists anything the helper's stop added below
   the owner).
3. **03** then runs the **unmodified** product drain and release A's pinned
   `network-recover`, which judge the rest of the workspace, the cgroups and
   the namespaces exactly as on the success path.
4. **Every archive precedes every removal:** 07 dumps (verified), 09 creates
   the anchors, 09a copies the whole lab filesystem (the quarantine included)
   into `.recovery-m5-20261120/lab-fs`, except what it verifies in place
   (item 5), and only then 08 drops the database and 09b–09e remove the lab
   filesystem.
5. **The stopped run's jail and guest images** ([r4 revision after the
   M-A refusal](#r4-revision-after-the-m-a-refusal-22-november)): plan admits
   exactly the stale sockets and device nodes of the source run's own jail
   (`accepted_special_files`), each idle, and verifies the checkpoint's and the
   jail's guest images in place (`verified_not_copied`); both lists are bound
   and rechecked at every later inventory, and 09a records them without
   copying them.
6. **Helper close (02):** clean, or a status-1 exit (`ExecMainCode` 1 =
   exited, status 1; `Result=exit-code`, or `success` after a
   `reset-failed`), recorded as `recovery-required-abandon`; anything else
   refuses (a signal, including SIGHUP's code 2/status 1, a timeout, any
   other status). **Expected: clean.** Read from the code
   (`persistent_checkpoint_shutdown.go`): the session the helper keeps is the
   suspended source's, which `Suspend` already stopped (`CheckpointExit`), so
   the shutdown's `stopCheckpointLocked` takes its `suspended` branch, whose
   `Stop()` is a no-op, and drops it. It stops, cleans and syncs nothing. The
   claimed attempt never had a session (its retries failed at
   `manager_claim`, after the `manager_source` check that needs `suspended`).
   The fleet close is bounded (30 s per wait, 35 s per manager). A systemd
   stop timeout ends as `Result=timeout`, which refuses. Status 1 is the
   fallback if the in-memory state differs (then the successor projection
   reports recovery required). systemd's status does not name the error, so
   r4 cannot tell `smoke recovery required` from another close error. The
   unmodified drain and `network-recover` at 03 judge what is left either way.

The manifest's `m5.abandon` and the receipt's `m5.abandon` bind the shape, the
exempted paths, the owner inventory digest, the moves and the quarantined
inventory digest. An abandon manifest is refused by the success-path binding
and the reverse; r2/r3 are byte-identical (`TestM3LayoutMatchesPreLayoutBase`).

#### M-A.0 Before the window (no lab access)

1. Merge this PR after its independent review; the **pins PR** builds the r4
   binary twice from the merge ([M.1](#m1-build-the-r4-binary), unchanged
   recipe: the one binary holds both modes) and fills `TEARDOWN_SHA` in
   `teardown-stage.sh` and `teardown-run.sh` and the five G10 pin rows.
   **Filled from #546's merge `7ae019d7`:** `TEARDOWN_SHA`
   `1dc47bd4d19b581f9e46577667baee8c32b9fa3141392a57171beb8beb30f772`.
   - It was built twice on the lab-host runner (`golang:1.27.3`, amd64,
     `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`), the
     second time with a fresh `GOCACHE`. Both builds gave the same bytes.
   - The tree streamed into each build equals `git archive 7ae019d7`.
   - M-A.3 stages only this binary, and only after the pins PR has merged.
   - **Superseded (22 November):** the M-A attempt with this binary refused at
     plan ([r4 revision](#r4-revision-after-the-m-a-refusal-22-november)).
     `1dc47bd4…` is now `SUPERSEDED_SHA` in `teardown-stage.sh`, and the
     revision's pins PR fills the new `TEARDOWN_SHA` and the five rows the same
     way; the next attempt restages with `WHAT=replace`.

   **Filled from #550's merge `065ba612`:** `TEARDOWN_SHA`
   `ac5440b3f53e150ded0c129b09192e1a22ab37a542e15e0abc8f51b5fd50063c`
   (12,367,001 B).
   - It was built twice on the lab host's Docker (`golang:1.27.3`, amd64,
     `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`). Each
     build piped `git archive 065ba612` straight into its own container, with
     an empty `GOCACHE` and `GOMODCACHE` and no labci stream, which can add a
     log file to the tree. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` in `teardown-stage.sh` stays `1dc47bd4…`, the binary
     the refused attempt left staged. It never names the current pin.
   - The next M-A attempt stages only this binary, with `WHAT=replace`, then
     the upload, then `WHAT=binary`, and only after this pins PR has merged.
2. The product fix and REV_S2 do **not** gate M-A: M-A uses release A's
   installed binaries only (its `vmctl` for `network-recover`).

#### M-A.1–M-A.7 Run (one window, same boot `d7a1d856…`)

| Step | Action | Pass |
| --- | --- | --- |
| M-A.1 | A (every pre-check), A.G drain, `parent-before.json`; read-only `observe-holds.sh MACHINE=62315312…`, `observe-ownership.sh CHECKPOINT=077b6672… OWNER=a65ea46d…`, `observe-runtime.sh` | boot `d7a1d856…`; holds and rows exactly the table; `file_sha256=ef7d12d1…`; no VMM; `persistent-network/a65ea46d….released.json` present. Anything else: stop (a node retry that completed the retirement is a different state: stop and re-plan) |
| M-A.2 | **M5-H7 revoke** as [W6 end-of-run decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9): `vmctl user node-revoke` once, `vmctl user nodes` | node `Revoked`; the node unit `inactive/dead`, exit 77, `revoked.json` (#472). The node's retirement retries stop with it. **Done on 22 November: never revoke again** (the next attempt starts at M-A.2b) |
| M-A.2b | **Close the CP tunnel** opened for M-A.2, as K.4: kill the supervisor's PID (`supervisor-exit` in its log), `lsof -nP -iTCP:18443 -sTCP:LISTEN` on the Mac, then `observe-tunnel-closed.sh` | `lsof_exit=1`; the established-SSH count `0`; `/run/user/999` absent. No CP API call follows the revoke, so the tunnel stays closed for the rest of M-A. r4 refuses any process in the forwarding account's session cgroup (`user-999.slice`); since this revision its refusal says it is an operator tunnel to close |
| M-A.3 | [M.2](#m2m6-run) staging (dirs, binary, no decision record). **The next attempt restages** the stage the refused plan left (the `1dc47bd4…` binary, `state/` with the empty `lock`): `teardown-stage.sh WHAT=replace` (refuses unless the stage is exactly that; removes only a binary whose SHA-256 is a superseded pin), then the upload and `WHAT=binary` | `removed superseded 1dc47bd4…` (once), `teardown_r4_stage_replace_done`; binary pin `OK` |
| M-A.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w3c-f4`, only after M-A.2b passed | the allowlist names `ABANDON w3c-f4` and no handoff stage; the plan JSON has `m5.abandon` with `control_plane_open_rows` equal to the table, `drain_exempted_workspace_paths` the three entries, `accepted_special_files` only names below `…/persistent-disks/a65ea46d…/jails/firecracker/a65ea46d…/root/` (at most `api.socket`, `vsock.sock`, `vsock.sock_52`, `dev/kvm`, `dev/net/tun`, `dev/urandom`, `dev/userfaultfd`), `verified_not_copied` only guest images of the owner, and `m5.revoked_node_exit` `exit-77` or `collected`. A refusal prints the differing value: stop, never edit lab02 to fit |
| M-A.5 | M5-H6(h) for the abandon apply: the coordinator names `manifest_sha256` | written go-ahead |
| M-A.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w3c-f4` | receipt: `m5.abandon.moved` the three renames, `m5.helper_close` `clean` or `recovery-required-abandon`, `lab_fs_unmounted`/`loop_detached`/`image_removed` true, freed bytes ≥ image − 256 MiB, database dropped |
| M-A.7 | M.6 `teardown-observe.sh` (read-only), `parent-after.json`, parent compare, close | `absent_failures=0`; `lab-fs/abandoned-w3c-f4/fleet/a65ea46d…/checkpoint-artifacts/077b6672….ownership.json` present in the anchor; the receipt's `lab_fs_archive` lists the jail's special files (`special_files_not_copied`) and the guest images (`verified_not_copied`); parent comparison equal |

**End-of-run decisions** (coordinator, 2026-11-22, as for W6): **M5-H7
revoke** (M-A.2; the node identity `d4d897ac…` is never reused), **M5-H8 drop
after the verified dump** (07 before 08, and in M-A also after 09a), **M5-H9
archive, then purge** (r4 purges nothing; the separate reviewed purge tool
after M-A.7 binds the `m5-20261120` anchors and this receipt, as H3′ did:
[M5-H9](#m5-h9-purge-of-the-archived-secrets), `--teardown m-a`).

**Evidence kept:** the W3c, W3c-diag and M-A evidence directories on the Mac;
on lab02 the manifest, step records, receipt and dump in
`/opt/agents-cloud-lab/m5-teardown-20261120/state`, the anchors (with
`lab-fs`: installer journal, node state, forwarding journal, the drained
workspace and the quarantined owner byte for byte, except the guest images
and the jail's sockets and device nodes. The guest images are not in the
archive: their bytes are gone with the lab filesystem at 09b–09e, and what
remains is the SHA-256 that 09a re-hashed in full from the lab filesystem
before its intent, equal to the checkpoint manifest's (store, capture) or the
plan's (jail disks), listed in the receipt's
`lab_fs_archive.verified_not_copied`. The sockets and device nodes are
listed in `special_files_not_copied`), the delivery stage with
W3c's `runs/retire/`, and the two cleared G4 records (`g4-fault`).

**Stops (M-A):**

| Where | State left | What to do |
| --- | --- | --- |
| M-A.4 plan refuses | nothing changed (plan writes only its manifest, and not on a refusal; it leaves `state/` and its empty `lock`) | report the printed value; a pin fix is a reviewed PR, never a lab02 edit; the next attempt restages with `WHAT=replace` (M-A.3) |
| M-A.4 refuses on a process in `user-999.slice` | nothing changed | M-A.2b was skipped: close the tunnel, confirm the three M-A.2b values, and resend the identical plan once |
| 02 helper close unaccepted | node and helper stopped; nothing moved | escalate (the helper stays stopped; do not `reset-failed` and rerun). A status-1 close that an operator's `reset-failed` already turned into `Result=success` is still accepted. It is never a reason to `reset-failed` |
| 02q refuses | as 02, or some of the three entries renamed (each rename is atomic and journaled) | escalate; a rerun of apply resumes the renames only from the recorded intent; never move entries by hand |
| 03 drain or `network-recover` refuses | quarantine complete; forwarding still prepared; DB, lab filesystem and every archive source untouched | escalate: something outside the abandoned shape is unsettled; the quarantine stays (moving it back is its own reviewed decision) |
| any later step | as r4's success path: each step resumes from its intent | rerun apply once after inspection, as M |

Tests (`internal/m3teardown`, `internal/serviceinstall`, `cmd/lab-m5-teardown`,
root, `golang:1.27.3` on the Mac's Colima, one container; the SQL also on a
migrated PostgreSQL 17 in the same container): end-to-end; archive before any
removal (a crash in 09a leaves the database and the lab filesystem; the
database step refuses before 09a); quarantine crash and resume, 03 refusing
after it, a reappeared entry refusing the replay; the accepted close forms
(clean, status 1, status 1 after `reset-failed`) and five refused ones
(signal, status 2, timeout, SIGHUP, SIGHUP after `reset-failed`; the success
path still refuses status 1 and a stored abandon close record); 53 plan
mutations of the shape (CP counts, every open-row field, the counts, every
helper record, a handoff); drift after plan (rows before 00, the ownership
record before 02q); the binding both ways; the W3c values pinned literally
against the evidence; the drain exemption (exact entries only, symlinks
refused, missing or extra paths refused). Code mutations: 16 run, 16 killed;
the independent review added 12 open-row fields (the node, the reservation's
partial releases, the checkpoint's source, suspend receipt, abort, collect
and cold recoveries, the checkpoint reservation's release receipt, the
attempt's reboot copy releases) and re-ran the suites on the lab-host runner.

### r4 revision after the M-A refusal (22 November)

The first M-A attempt ([report](../reports/m5-lab02-ma-2026-11-22.md), PR #548)
stopped at M-A.4 with nothing changed: the plan refused first on the
operator's own open tunnel (runbook gap: M-A.2b above), then on
`…/jails/firecracker/a65ea46d…/root/api.socket`, because the plan
inventories the whole lab filesystem for 09a and refused every socket. This
revision (one r4 binary; r2 and r3 byte-identical,
`TestM3LayoutMatchesPreLayoutBase`) closes that gap and the two it would have
hit next:

1. **The stopped run's special files** (`internal/m3teardown/m5_abandon_special.go`).
   The source run `a65ea46d…` was launched, ran and was suspended; its VMM
   exited, and nothing ever cleaned its jail (the success path's checkpoint
   cleanup removes it). A launched jail holds the Unix sockets `api.socket`,
   `vsock.sock`, `vsock.sock_52` and the jailer's device nodes `dev/kvm`
   10:232, `dev/net/tun` 10:200, `dev/urandom` 1:9, `dev/userfaultfd`
   10:dynamic (the jailer reads this minor from `/proc/misc` when it makes
   the node; the run was launched on the installation boot, which r4
   requires, so since the review the node must carry exactly the minor this
   boot's `/proc/misc` lists for `userfaultfd`, never another `10:x` misc
   device under that name) (the set `persistent_delete_linux.go` and
   `reboot_nonregular.go` enumerate; devices 0600, sockets 0700, the runtime
   UID/GID, as observed on lab). No FIFO or block device is ever made there,
   and the jailer's bind mount lives in its own mount namespace. Admitted:
   only those names, only below that one jail of the abandoned owner (at the
   workspace before 02q, the quarantine after it), each of that kind, mode
   and device number, single-link, empty, owned by the jail root's runtime
   UID/GID on its filesystem, and only idle: no process with its root or cwd
   on a jail directory, none holding an admitted device open (every
   `/proc/<pid>/fd` stat'ed), and every admitted socket refusing a stream
   connection (`ECONNREFUSED` only; a live listener, a full backlog or a
   socket of another type refuses). Everything else still refuses as before:
   a socket or device anywhere else, another name, a FIFO or block device, a
   wrong mode, owner, device number or link count. The list is
   `m5.abandon.accepted_special_files` in the manifest, rechecked by identity
   at 00, 02q, the settled inventory and 09a; 09a copies each directory
   without them and records them in `lab_fs_archive.special_files_not_copied`
   (a socket or device node has no content).
2. **The guest images** (same file). The abandoned owner holds the suspended
   run's images twice (the checkpoint store and the capture: `root.ext4`
   2 GiB, `data.ext4` 1 GiB, `memory.bin` 512 MiB) and the jail's own
   `root.ext4` and `data.ext4`: about 10 GiB of apparent size, against the
   lab archive bound of 1 GiB, so the plan would have refused next on the
   bound. **Decision (this revision, for the reviewer):** they are verified in
   place, like the pinned candidate images, and not copied. The store's and
   the capture's must equal the checkpoint manifest's artifact sizes and
   SHA-256s (`AbandonSpec.Artifacts`, from `checkpoint-f4post.json`; the
   manifest itself is bound by `43e2e431…`); the jail's disks must have the
   manifest's sizes and keep the plan's SHA-256 to 09a. They are listed in
   `m5.abandon.verified_not_copied` and `lab_fs_archive.verified_not_copied`.
   Copying them would write about 10 GiB densely onto the data XFS (22.9 GiB
   free with the lab image present) and the thin parent, for an archive M5-H9
   purges anyway; the bytes are a throwaway smoke guest's disks and memory,
   which no review of the W3c stop needs, and the memory image may hold guest
   secrets. Every record, journal, manifest, `state.bin`, kernel and binary is
   still archived byte for byte. Plan hashes about 10 GiB more, so it takes
   about a minute longer.
   **Review (22 November): accepted** (coordinator position: the memory image
   may hold guest secrets, M5-H9 purges the archive anyway, and the digests
   bound to the manifest are the evidence). What "verified in place" means
   here: the images are **not** in `lab-fs` and do not survive 09b–09e. The
   plan and 09a each hash every byte of each image (one descriptor read to
   EOF, identity, size and mtime unchanged across the read; the settled
   inventory and 09a's own re-inventory must be equal), 09a does so before
   its intent and so before any removal, and 09a refuses unless the set it
   verifies is exactly the plan's `verified_not_copied` moved to the
   quarantine (an image that vanished after the plan would otherwise be
   neither copied nor verified). The receipt's
   `lab_fs_archive.verified_not_copied` is that set with its digests.
3. **The revoked node unit's collected form** (`revokedNodeExit`,
   `m5_plan.go`). The plan's exit-77 check had never run on lab: both M-A
   plans refused before it. The M-A evidence shows it would have refused. The
   node unit is disabled and no other unit references it (the helper unit
   names only the network unit), so systemd garbage-collects it once it is
   inactive. From about 80 s after the revoke, `systemctl show` printed an
   empty `ExecMainStartTimestamp` (`observe-tunnel-closed`, `observe-g`),
   that is `ExecMainCode=0 ExecMainStatus=0`, never 77. r4 now reads
   `ExecMainPID` and `ExecMainStartTimestampMonotonic` too and accepts either
   `exit-77` (systemd still holds the exit) or `collected` (Result=success,
   NRestarts=0, no exec status). `revoked.json` stays required. The agent
   writes it only after a verified revocation, at `/var/lib/agents-cloud-node`
   inside the unit (the installer's `StateDirectory`, a `BindPaths` of
   `/var/lib/agents-cloud/m5-desktop-runtime/service-agent` = r4's
   `NodeState`), as UID 61002 with mode 0600. The control plane's `Revoked`
   row also stays required. A failed or restarting unit is never collected.
   The form is bound as `m5.revoked_node_exit`; apply's manifest check
   recomputes it from the bound unit detail, and every apply step's guard
   requires the unit still stopped.
   **Review (22 November): accepted without a further binding.** The
   collected form alone cannot tell exit 77 from exit 0, a clean signal
   (SIGTERM) or a unit that never started this boot: after the collection
   systemd holds no exec status, and `NRestarts` starts again at 0. What it
   does exclude is a failed unit and a pending restart. The installed node
   unit (r4 binds its bytes and refuses drop-ins) sets no `CollectMode`, so
   systemd's default `inactive` keeps a failed unit loaded: a non-77 crash
   loop ends `failed` at the start limit, and `activating (auto-restart)` is
   not `inactive/dead`; both refuse. The revocation itself is carried by
   `revoked.json` naming this node, which the agent writes only after a
   verified TLS 1.3 `node_revoked` answer and before it exits, and by the CP
   `Revoked` row. With the marker present every later start of the agent
   exits 77 before any CP call (`nodeclient` `revocationFile`), so whatever
   ended the last run, the unit cannot bring a working agent back. The M-A
   evidence also fits exit 77: `observe-revoked-2` (08:58:29Z, 85 s after the
   revoke) shows `node revoked by control plane; stopping`, then `Deactivated
   successfully`, with `NRestarts=0`. A journal binding in r4 was considered
   and not added. systemd logs a `SuccessExitStatus` exit only at debug
   level, so no `status=77` line exists to bind, and the agent's own line
   comes from the same UID that writes the marker, so it adds no independent
   authority.
4. **The tunnel refusal names the session:** a process in
   `user-999.slice` still refuses, now with "a session of the forwarding
   account ac-m5-forward: an operator's control-plane tunnel is still open;
   close it and see 0 established SSH sessions before plan or apply".
5. **Restaging** (`teardown-stage.sh WHAT=replace`). `WHAT=dirs` refuses an
   existing stage, and lab02's holds the superseded binary. Options: a new
   stage name per attempt, or replacement in an unused stage. A new name
   needs a new bound `Stage` and leaves the old stage and binary behind on
   lab02 as residue outside every archive. `WHAT=replace` keeps the reviewed
   stage path and changes only one file. It refuses unless the stage holds
   exactly `teardown-r4/` (with at most `lab-m5-teardown`) and `state/` (with
   at most the plan's empty root 0600 `lock`): a manifest, step, dump,
   receipt, decision record or any other file means a used stage, and that
   is never restaged. It removes the binary only if its SHA-256 is in
   `SUPERSEDED_SHA` (`1dc47bd4…`), never the current pin. The upload and
   `WHAT=binary` then run as for a fresh stage.

**Pins.** The five G10 rows and `TEARDOWN_SHA` in both payloads are
`<pinned at merge>` until this revision's pins PR builds the binary twice
from its merge ([M.1](#m1-build-the-r4-binary)) and fills them;
`test_m5_g10_pins.py` holds `AWAITING = True` until then and requires the
placeholders, and `test_m5_g11b_pins.py` reads that flag. No M-A attempt
stages r4 before the pins PR merges. **Filled** at `065ba612` (#550's merge) by its pins PR:
`TEARDOWN_SHA` `ac5440b3…` ([M-A.0](#m-a0-before-the-window-no-lab-access)),
`AWAITING = False`.

Tests (`internal/m3teardown`, root in `golang:1.27.3` on the lab-host runner,
PostgreSQL 16 for the SQL; `scripts/lab` on the Mac's Python 3.9):
- the abandon fixture's jail is the real layout (the M5 cold-launch
  diagnostic's tree): stale sockets, the four device nodes made with mknod,
  the pid file, the disks, and the checkpoint artifacts in the store and
  the capture;
- end to end: the bound lists, nothing special or in place copied, every
  other jail path archived with its owner;
- 28 plan refusals of special files and images, among them a socket outside
  the subtree, in another operation's or owner's jail, or under another name;
  a live listener; a wrong owner, mode or link count; device nodes with an
  unexpected major or minor; a block device; a FIFO; setuid; and an image
  that differs from the manifest at the same size;
- apply-time drift: a replaced or removed special, a new listener, a jail
  disk rewritten at the same size;
- the idle probe on real inodes: a held device, a process working in the
  jail, a live listener, a bound datagram socket, a replaced inode;
- the revoked-unit forms, parsed from the `systemctl show` lines M-A
  implies;
- the tunnel hint;
- `WHAT=replace`'s accepted and refused stages.

Code mutations: 27 run, 27 killed, among them every rule field, the probe's
three checks, the plan comparison, the in-place digests and sizes, the
manifest recheck and the exit-form fields. Shell mutations of `replace`: 7
run, 7 killed.

### M-B. Abandon teardown of the W5-stuck W2′ installation (r4 abandon mode `w5-i2`, 23 November)

**Decision (user, 23 November, after the W5 escalation and the PR #583
diagnosis):** "the user chose (b′)" — the self-relative preflight digest
([design note](../m5-transition-preflight-digest.md), merged with #583 as
`40479151`); "The A2 source capture binds the v1 digest forever", so the
re-run path is its §5 `REV_S3` row: re-freeze `REV_S3`, **tear down the
current install** (its step 3, "r4 abandon as in M-A2, purge parts L/M"),
then a fresh install and W1–W5. The current W2′ install cannot finish W5 and
must be torn down first, keeping all evidence. M-B is that teardown. It
replaces W6's M.3–M.6 for `InstallM520261122`; the success path M is never
run for it, and its `M5.Transition` stays pending for good. **Coordinator
record (under the user's 2026-11-22 delegation "take decisions … go with best
option"):** M-B uses the M-A decisions unchanged — M5-H7 **revoke**, M5-H8
**drop after the verified dump** (07, then 09/09a, then 08), M5-H9 **archive,
then purge** with a separate reviewed binding ([below](#m5-h9-for-m-b-the-m-b-purge-binding-plan)).

**Why the success path cannot.** W5 stopped at I.2 twice
([report](../reports/m5-lab02-w5-2026-11-23.md), PR #582): the W4 handoff
rewrote `preflight.json`'s node-agent pin (`249d8f64…` → `8b69db50…`), the
helper hashes the whole installed config into
`HostGeneration.PreflightPolicySHA256`, and
`ValidateCheckpointTransitionDiff` refuses that drift between the A2 source
and every B2 target (PR #583). No transition can be admitted from this
install's source capture, so checkpoint `c7fdb796…` stays `resume_retryable`
and its machine suspended, and r4's success path refuses it:

| r4 success-path check | Refusal on the W5 state |
| --- | --- |
| r3 `checkControlPlane` | "1 machine(s) are not deleted"; holds `machine reservations=1, checkpoint reservations=1, open checkpoints=1` |
| `transitionSettled` (#516) | `checkpoints_not_retired=1` |
| `m5Unpinned` (#542) | `M5.Transition` pending (W5 gave none of the success counts) |
| `WorkspaceDrained` and release A2's `network-recover` (03) | the owner `ccd2c3b7…` holds an unresolved checkpoint history (the suspended source with its artifacts, capture and stopped jail) |

**What the abandon mode binds.** The same r4 binary with `--abandon w5-i2`,
which binds `m3teardown.CurrentM5Abandon` = `InstallM5W5Abandon` (kind
`AbandonRetryable`, `internal/m3teardown/m5_abandon.go`): `InstallM520261122`
with every W2′, W3′ and W4 value unchanged (including the seven handoff values
filled by PR #581, which this PR carries), the W3′ G4 record as the bound
record, the W5 counts below, and nothing pending. Unlike M-A, **the handoff
ran**: r4 binds it exactly as on the success path (units and `preflight.json`
only as the receipt's target bytes over the installer's, release B2
`releases/cc3de14f…` 0555 beside A2, both services on B2, the handoff stage
archived), and additionally pins the receipt's three backups. Every value is
from the W3′, W4 and W5 raw evidence (W5 `holds-close` 08:32:40Z,
`ownership-close` 08:32:44Z, `checkpoint-close.json`; W4 `handoff-run`; the
delivery runs as `deliver.sh` printed them):

| Bound | Value |
| --- | --- |
| machine | `83ca84e4c5b84e494f96a61a5bff2064` `suspended`/`suspended`, generation 2, current op = the retired resume `cc7e8370a61df573b77ad7d69c41e599`, node `4f11d9de8b85b2f0cf620a6014facd66` |
| machine reservation | 1 vCPU, 1024 MiB, 3584 MiB disk, unreleased; **compute released** (at the suspend), disk held, no reboot release |
| checkpoint | `c7fdb7962ba19753bab256c40b70fb46` `resume_retryable`, source = the owner `ccd2c3b795065d4e6451f4b39a2eea8e`, suspend `5a056fb0237062f91db65454f4d0b2c3` with its receipt, resume op `cc7e8370…`, no resume receipt, no abort, cleanup or collect, no cold recovery |
| checkpoint reservation | 7,296 MiB, unreleased, no release receipt |
| resume attempt | `cc7e8370…` on node `4f11d9de…`: no receipt (never launched), `additional_disk_mib` 0, no copy or reboot copy release, **one disposal** |
| retirement | `e1f688a6753f362cdbbea4cdb91ba3bb` (command `58176387246aa903b2145b34ccf69f8d0bbb5b09370485f219d29c959856be90`): result and retry ownership recorded (completed), **one execution**; no incomplete retirement |
| disposal | `d659864bd577f6b43907a0ec8b20d182` (command `1c93982eeac8fcb6d87e85c8dc15a375161a1153f090d90854fe03bbbf9b701a`) of that retirement and resume, `checkpoint_initial`, 3,648 MiB, completed, **one execution** |
| transition policy | `b48da1380d3f76383928c37b4ffff3dc`, pool `lab`, `policy_sha256` `a74a8f5b94f3380f8129a4c9fc8229d7568257d5e3acd3578af2629eb5972c27`, `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` → `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e`, `not_before` `2026-11-23T07:56:04Z`, `expires_at` `2026-11-23T12:56:04Z`: not revoked, **expired at the read** (`clock_timestamp()`), no preparation names it; no other policy |
| every other open row | none (each list holds every unsettled row of its kind; the retirements and disposals of the unretired checkpoint and every policy are listed whatever their state) |
| transition counts | checkpoints 1 (1 not retired), resume attempts 1, retirements 1, disposals 1, nothing else (no preparation, attempt, grant, lifecycle row, owner observation or cancellation) |
| helper owner | `ccd2c3b7…`: `checkpoint-artifacts/c7fdb796….ownership.json` file sha `cfe9fd980f6bd086963531405462e0bcc9f3458476e45050632d37380ee8b57f` (v2 rev 3 `resume_retryable`, one retired attempt), manifest `66ec9725fc3862eedcddc005706c55389c0f33d54fac16f151661e0105b479f6` |
| the resume's records (exactly) | `persistent-checkpoints/cc7e8370….resume-intent.json`, `….resume-retirement-intent.json`, `….resume-retired.json`, `….resume-disposed.json`, `checkpoint-resume-retirements/cc7e8370….json`, `checkpoint-resume-disposals/cc7e8370….json`; no other path below the owner names the resume, `e1f688a6…` or `d659864b…` (the retirement quarantine `checkpoint-resume-quarantine/cc7e8370…` is gone with the disposal and refuses if present) |
| guest images verified in place | the manifest's `root.ext4` 2,147,483,648 B `5d967a95315ed99d3732a5c07633361a4c8c0cddbc1fe7cbffbd4c01487e1e1a`, `data.ext4` 1,073,741,824 B `5105f5ff542c0e735bc718b5aabe2f503a7e1f954e5d77e4c88ee01c4ceff09b`, `memory.bin` 536,870,912 B `255b70b0ab48a84c2e540af6cdf1f7045fa871c4b6bcf5eca7c6bdf402829321` (store and capture), plus the stopped jail's two disks at the plan's digests |
| routes | `fleet/ccd2c3b7….json`, `fleet/cc7e8370….json` |
| handoff backups | node unit `ccb16955bd9ffa07af97d2b6e8ef0a22d5dd39ff4ab45495b74b7c2671d6ce36` (`NODE_UNIT_A2`), helper unit `043595a371cfee7f102d3e7936d523cc62303bdecfa2f77cda928e4ef08825b5`, `preflight.json` `249d8f642c716f76360e34bab9b287bb46d8d959664dee637bddf401380ea1fa` (A2's node-agent pin); the installed `preflight.json` must be the target `8b69db50121b2cc997318bf129dfbca996b5bd0e7d53482693b4e731c7547012` |
| delivery inputs | `inputs/selectors-r1.json` `456fd1947dc54dcfa0dcbf7a320b47c26b2b85a22fd1c8d4a3553e0022d4fe8a`, `inputs/selectors-r2.json` `f3959dac70f613a271ceefe3faeb1f7ed39ac9d847bc6ada700721912294d338`, nothing else |
| delivery run `retire` (W3′ F.4, A2) | `checkpoint-recovery-deliver`; receipt `aaa03245a6bc78e3b00fd6158a464bd8a58710a4dc393718c9e73d476ed2c72a`, config `e57aa61a29c02610be1272161c89ce6efc354a37696a8f4c0800a5dcab964b28`, node unit `ccb16955…`, `error.txt` `65d1faf56ea43e9e0a43fed868b02042c64090d1e3e5e0d7cb822771ee796c8f` |
| delivery run `dispose` (W3′ F.5, A2) | `checkpoint-recovery-deliver`; receipt `97ce84254078cf591486455b2a2bf99561a74d5ca60b1e60809a1f2279115f1d`, config `b9ea006cf7d35d1569ac6c6a65f863869af760e893cb804b032529763d8eec4b`, node unit `ccb16955…`, `error.txt` `383513e7246765cd48a999ee247e23ea6d4fcdf2c589fe69a2270f136fdfb190` |
| delivery run `evidence-r1` (W5 I.2, B2) | `checkpoint-transition-evidence`; receipt `41383b077f99e7036f4e4faa1ccebe8c14608d898b9c05558ef5ecc665887ab1`, config `40ff579f77b65977624cf84fdbf1a61c12d0ca22b5cd477b59ba859dbe0d83bf`, node unit `462f51641eb727e090415b2c41ad04cab32b119c560a07b1e39ad217ce141783` (`NODE_UNIT_B`), `error.txt` `76fad21058497afec360c99574167b98aaf4a62acf397328c8d6785b1cd7c559`, input `selectors-r1.json` |
| delivery run `evidence-r2` (W5 I.2, B2) | `checkpoint-transition-evidence`; receipt `233a537f9511bfa3a4d753469309a022d40579c16095c1d2ca710ad47f297009`, config `18e38e55c93f168446ee8a895c1166b915833996635d74ae620ba7d3250cd938`, node unit `462f5164…`, `error.txt` `76fad210…`, input `selectors-r2.json` |
| quarantine | `abandoned-w5-i2` |
| decisions | plan accepts only `--revocation revoked --database drop` (binary and payload) |

**How the delivery values were taken.** `deliver.sh` prints the wrapper's
`receipt.json` with `cat` between `== receipt.json` and `receipt_stage=`
(W3′ `deliver-retire/output.txt`, `deliver-dispose/output.txt`; W5
`chain/r<N>/files/deliver-evidence-r<N>.qga.stdout`). The wrapper writes
`json.dumps(indent=2) + "\n"`, and re-serialising each printed copy that way
gives it back byte for byte (4,088, 4,086, 4,084 and 4,084 B), so the
receipts' hashes are those of the printed bytes. Each receipt is
`stage=restored`, `daemon_restored=true`, `cli_exit` code 1 / status 1 /
`exit-code`, `output.json` empty, and names the run's node unit and binary
(A2 for `retire`/`dispose`, B2 for `evidence-r*`). `delivery_config_sha256`,
`input_sha256` and the `error.txt` hash are the lines `deliver.sh` printed.
r4 binds the stage **exactly**: the sealed wrapper (`ec0c3532…`, 0400),
`inputs/` with only those two files, and per run `runs/<W>/` with exactly
`receipt.json`, `original-unit` (= the node unit hash), `output.json`,
`error.txt` (and `input.json` = its input, for `evidence-r*`), and
`runs/<W>.delivery.json`, `runs/<W>.deliver.stdout`, `runs/<W>.deliver.stderr`.
Any other path refuses (a `.recover` marker, a third run, an extra input);
each receipt is also decoded and must state the restored exit-1 run of its
command. r4 still reads and hashes every file itself at plan.

**The counts, derived.** From `m5RerunSuccessTransition` (the success path
over this database), take away what W5 never reached: K.1's successor
checkpoint (checkpoints 2 → 1); I.4's transition resume and K.1's ordinary
resume (resume attempts 3 → 1); I.4's transition attempt (1 → 0); K.2/K.3's
lifecycle rows (1, 1 → 0, 0); I.3's preparation (1 → 0: both W5 runs refused
at I.2, the local helper call, before the CP prepare). F.4's retirement and
F.5's disposal stay (1, 1). That is `w5AbandonTransition` and W5's
`holds-close` (one checkpoint, one attempt, one retirement, one disposal, every
transition section empty but the policy). `checkpoint_resume_attempts` has the
one F.3 row because the I.4 admission is what inserts the transition's resume
(`checkpoint_transition_admission.go:188`) and K.1 the successor's.

**What differs from M-A** (every other r4 check and step is M-A's):

1. The handoff binding holds (above): `handoff_changes` has the three
   replacements, the release root holds A2 and B2, `nodeAgentExe` is B2's,
   and the handoff stage is archived as `opt/…/handoff-stage`.
2. The CP snapshot has three more lists (`retirements_of_open_checkpoints`,
   `disposals_of_open_checkpoints`, `transition_policies`). For W3c they are
   bab47c9f's incomplete retirement, none and none.
3. `abandonTransitionSettled` accepts exactly the shape's incomplete
   retirements (W3c 1, W5 0) with the one unretired checkpoint.
4. The resume's records are a bound list (W3c: the claim alone; W5: the six
   above), and no other owner path may name the resume, the retirement or the
   disposal.
5. The delivery stage is bound exactly (M-A kept the success path's
   location rule).
6. **Helper close (02): expected clean.** The helper is the B2 process the
   handoff started at 07:33:16Z on 23 November. It never ran the source
   (launched under A2 and suspended on 22 November), and the retired attempt
   never launched (its retries failed at `manager_claim`), so it holds no
   session to stop. Status 1 stays accepted as `recovery-required-abandon`
   (the M-A fallback); the unmodified drain and release A2's `network-recover`
   at 03 judge what is left.
7. **The dead node form (M-B attempt 3; [route](#m-b-attempt-3-route-r4-dead-node-form-23-november)).**
   `w5-i2` alone also accepts the node unit dead with a CP-only revoke and an
   expired certificate, without `revoked.json`; the success path and
   `w3c-f4` keep #472's form only.

The payloads now name the W2′ stage `/opt/agents-cloud-lab/m5-teardown-20261122`
and anchors `m5-20261122` (`TestM5PayloadsNameTheStageOnlyOncePinned`; the
M-A stage and anchors `m5-20261120` stay on lab02 untouched), and
`teardown-run.sh` accepts only `ABANDON=w5-i2` (M-A's `w3c-f4` refuses).

#### M-B.0 Before the window (no lab access)

1. Merge this PR after its independent review. Then a **pins PR** builds the
   r4 binary twice from the merge ([M.1](#m1-build-the-r4-binary): `git
   archive <merge>` piped into `golang:1.27.3`, amd64, `CGO_ENABLED=0`,
   `-trimpath -buildvcs=false -ldflags=-buildid=`, empty `GOCACHE` and
   `GOMODCACHE`), fills `TEARDOWN_SHA` in `teardown-stage.sh` and
   `teardown-run.sh` and the five G10 rows, sets `AWAITING = False` with
   `G10_MERGE`/`TEARDOWN_SHA` in `test_m5_g10_pins.py`, and records the fill
   here in the form `test_m5_g10_pins.py` checks. `SUPERSEDED_SHA` stays
   `1dc47bd4…` (the new stage never held a binary). No M-B step stages r4
   before that pins PR merges.

   **Filled from #585's merge `91c152d3`:** `TEARDOWN_SHA`
   `c3e863d2175394c2c6fb5926bd3137359dd9e33fcf5b0147bc675ef1844ab97d`
   (12,414,634 B).
   - It was built twice on the lab host's Docker (`golang:1.27.3`, amd64,
     `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`). Each
     build piped `git archive 91c152d3` (5,548 files) straight into its own
     fresh container, with no volumes, an empty `GOCACHE` and `GOMODCACHE`
     and no labci stream. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` in `teardown-stage.sh` stays `1dc47bd4…`; it never
     names the current pin. `ac5440b3…` (#550's pin, staged and used only in
     the M-A stage `m5-teardown-20261120`) is not in it: the new stage starts
     with `WHAT=dirs`, and `WHAT=dirs` refuses an existing stage.
   - M-B.3 stages only this binary, and only after this pins PR has merged.

   **Filled from #607's merge `0762d7bc`:** `TEARDOWN_SHA`
   `7b36a63980ffe5c9155bfab820735c590874b6c036cc7894f821027f0a7f4080`
   (12,448,785 B), the r4 binary of the
   [M-B attempt-3 route](#m-b-attempt-3-route-r4-dead-node-form-23-november)
   (the `w5-i2` dead node form). It replaces `c3e863d2…` above.
   - Built twice in the same way: `git archive 0762d7bc` (5,580 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed; amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false
     -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` stays `1dc47bd4…`: `c3e863d2…` was never staged (M-B
     attempts 1 and 2 stopped before M-B.3), and A3.4 restages from
     `WHAT=dirs`.
   - The #607 reviewer wrote this pins PR; the coordinator spot-checks it.
2. Not before **2026-11-23T12:56:04Z** (the W5 policy's expiry): the plan
   binds the policy as expired.
3. The lab02 boot is still `d7a1d856…` (the lab filesystem does not survive
   a reboot; r4 refuses another boot). The lane journal bound (about
   2026-12-02 22:19Z) does not gate M-B: nothing runs a transition.
4. REV_S3 does **not** gate M-B: M-B uses this install's own binaries
   (release A2's `vmctl` for `network-recover`).

#### M-B.1–M-B.7 Run (one window, same boot `d7a1d856…`)

**Status (23 November, attempt 1): STOPPED at M-B.1, nothing changed**
([report](../reports/m5-lab02-mb-2026-11-23.md)). The CP rows, holds,
policy `b48da138…`, ownership `cfe9fd98…` and helper equal the table. The
node unit was `failed/failed` (`NRestarts=6`, since about 10:14Z: the agent
stopped during the 10:12:44Z renewal; cause not observed). r4 accepts only a
running node or a revoked `inactive/dead` one with `NRestarts=0` and
`revoked.json`. So M5-H7 was **not** spent: no revoke, no tunnel, no stage
(`m5-teardown-20261122` does not exist), no plan. The next attempt needs a
coordinator route ([report](../reports/m5-lab02-mb-2026-11-23.md#why-no-revoke-and-what-each-route-needs))
and starts again at M-B.1.

**Status (23 November, attempt 2, route R2): STOPPED at R3, no revoke**
([report](../reports/m5-lab02-mb2-2026-11-23.md)). M-B.1 passed: byte-equal
to attempt 1 except timestamps. `node-unit-restart.sh` was sent **once**
(18:22:34Z): `actions=reset-failed,start`, `ended=gate-lost`, `r3 …
helper_kept=yes verdict=fail`. The agent exited at once with `node agent
failed: untrusted issued certificate`, and systemd's own restarts left the
unit `failed/failed` (`NRestarts=5`, last start 18:23:16Z). The likely cause
(code read, not observed) is the node certificate's 1-hour lifetime
(`internal/nodepki/pki.go:194`): the agent has been down since 10:14Z, so
startup's certificate check (`nodeclient/client.go:742`) refuses. So route 2
cannot pass without certificate recovery, and a revoke cannot reach the
agent. M5-H7 is **not** spent, there is no stage and no plan, and the
payload is spent. The next attempt needs a new coordinator route (certificate
recovery before any revoke, an r4 revision for a failed unit with a CP-only
revoke, or another reviewed route;
[report](../reports/m5-lab02-mb2-2026-11-23.md#why-the-agent-cannot-start-the-certificate-has-expired)).

**Status (23 November, attempt 3, [dead node form route](#m-b-attempt-3-route-r4-dead-node-form-23-november)): APPLIED**
([report](../reports/m5-lab02-mb3-2026-11-23.md)). r4 `7b36a639…` was built
twice from `0762d7bc`. A3.1 equalled attempt 2's closing reads (unit
`failed/failed`, `NRestarts=5`; certificate expired 10:56:07Z). The **M5-H7
CP revoke was sent once** (20:54:40Z, `revoked_at` 20:54:40.236214Z), then
the tunnel was closed and `WHAT=dirs` restaged. The plan's manifest is
`1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509`
(`dead-certificate-expired`, marker false, 26 certificates all expired, no
recovery ticket). The apply (20:57:19–20:58:13Z):
- `helper_close` `clean`;
- dump `dbadec56…`, then the database dropped;
- `lab-fs` 561 files, inventory `97a415ff…`;
- image removed (68,719,480,832 B freed);
- 20 path archives; receipt line `c510f291…`.

M-B.7 `absent_failures=0`, parent comparison equal. M-B is done; next is
the [m-b purge binding](#m5-h9-for-m-b-the-m-b-purge-binding-plan).

| Step | Action | Pass |
| --- | --- | --- |
| M-B.1 | A (every pre-check), A.G drain, `parent-before.json`; read-only `observe-holds.sh MACHINE=83ca84e4…`, `observe-ownership.sh CHECKPOINT=c7fdb796… OWNER=ccd2c3b7…`, `observe-runtime.sh OPERATION=cc7e8370…`, `observe-state.sh` | boot `d7a1d856…`; holds and rows exactly the table (`OPEN-HOLDS` `0 3584 7296 0 0 0`, `TRANSITION-POLICIES` only `b48da138…`, every other transition section empty); `file_sha256=cfe9fd98…`; helper and node on `cc3de14f…`; the node unit `active/running` with `NRestarts=0` (`observe-runtime.sh` `===UNITS`; attempt 3: exactly A3.1's dead form instead); no VMM. Anything else: stop |
| M-B.2 | **M5-H7 revoke** ([W6 end-of-run decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)): operator re-login if expired, `vmctl user node-revoke` for `4f11d9de…` once, `vmctl user nodes` | node `Revoked`; the node unit `inactive/dead` (exit 77, or the collected form about 80 s later), `revoked.json` (#472). **Attempt 3:** the agent is dead, so the unit stays `failed/failed` and no `revoked.json` appears; the pass is the CP row `Revoked` in `vmctl user nodes` ([attempt-3 route](#m-b-attempt-3-route-r4-dead-node-form-23-november) A3.2). **Never revoke twice**: a resumed M-B starts at M-B.2b |
| M-B.2b | **Close the CP tunnel** opened for M-B.2, as M-A.2b: kill the supervisor's PID (`supervisor-exit` in its log), `lsof -nP -iTCP:18443 -sTCP:LISTEN`, then `observe-tunnel-closed.sh` (repeat after about 30 s if `/run/user/999` is still present) | `lsof_exit=1`; 0 established SSH sessions; `/run/user/999` absent. No CP API call follows the revoke |
| M-B.3 | [M.2](#m2m6-run) staging: `teardown-stage.sh WHAT=dirs` (the new stage `m5-teardown-20261122`), `upload.py` of the pinned binary, `WHAT=binary` | `teardown_r4_stage_dirs_done`; binary pin `OK`, root 0500 single-link |
| M-B.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w5-i2`, only after M-B.2b passed | the allowlist names `ABANDON w5-i2`, the handoff stage and the backups; the plan JSON has `m5.handoff_changes` (3), `m5.abandon.control_plane_open_rows` equal to the table, `drain_exempted_workspace_paths` the three entries, `accepted_special_files` only below `…/persistent-disks/ccd2c3b7…/jails/firecracker/ccd2c3b7…/root/`, `verified_not_copied` only the owner's guest images, `m5.transition` the counts, and `m5.revoked_node_exit` `exit-77` or `collected` (attempt 3: `dead-certificate-expired` with `m5.dead_node` as A3.5 lists, `m5.revoked_marker` false). A refusal prints the differing value: stop, never edit lab02 to fit |
| M-B.5 | M5-H6(h) for the abandon apply: the coordinator names `manifest_sha256` | written go-ahead |
| M-B.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w5-i2` | receipt: `m5.abandon.moved` the three renames, `m5.helper_close` `clean` (or `recovery-required-abandon`), `m5.handoff` the three changes, `lab_fs_unmounted`/`loop_detached`/`image_removed` true, freed bytes ≥ image − 256 MiB, database dropped after the dump |
| M-B.7 | M.6 `teardown-observe.sh` (read-only), `parent-after.json`, parent compare, close | `absent_failures=0` (the install, delivery and handoff stages gone from `/opt/agents-cloud-lab`); the `m5-20261122` anchors root 0700 with `lab-fs` listing `abandoned-w5-i2`; the dump readable; parent comparison equal |

**Stops (M-B):** as [M-A's](#m-a1m-a7-run-one-window-same-boot-d7a1d856), with these:

| Where | State left | What to do |
| --- | --- | --- |
| M-B.1 differs (a new policy, a preparation, a capture-store change the observers name, the ownership file) | nothing changed | stop and report; a new row means someone acted on the install: escalate |
| M-B.1, outside the attempt-3 route: the node unit is not `active/running` with `NRestarts=0` (attempts 1 and 2: `failed/failed`) | nothing changed; M5-H7 not spent | stop before M-B.2 (#588 review). **Never revoke**: without the attempt-3 dead form, r4 (`m5NodeUnitAccepted`) accepts only a running node or a revoked `inactive/dead` one with `NRestarts=0` and `revoked.json`, so a failed unit refuses both plan forms at M-B.4, revoked or not. No `reset-failed`, `start` or `restart` by hand. Diagnose read-only ([node unit failure](#node-unit-failure-during-a-window)) and record the unit's `Result`, `NRestarts` and last start; the next attempt follows the coordinator's recorded route ([attempt-2 route](#m-b-attempt-2-route-step-0), [attempt-3 route](#m-b-attempt-3-route-r4-dead-node-form-23-november), or a later reviewed one) and starts again at M-B.1. On the attempt-3 route, its dead-form row below governs |
| M-B.4 refuses on the policy (`expired` false) | nothing changed | wait until after 12:56:04Z and resend the identical plan once |
| M-B.4 refuses on the delivery stage | nothing changed | report the printed path; a binding fix is a reviewed PR and a new pins PR, never a lab02 edit; the next attempt restages with `WHAT=replace` |
| Attempt 3: the node unit is not exactly the dead form (M-B.1 shows it `active`, `activating`, `inactive/dead`, with a process, or M-B.4 refuses "not in the dead form": `Result` not `exit-code`, a signal, status not 1, `NRestarts` outside 5..6, no exec record) | before A3.2: nothing changed; after it: the node revoked | stop. Before A3.2, **do not revoke**. Never `reset-failed`, `start` or edit the unit to fit. Escalate |
| Attempt 3: M-B.4 refuses "has not expired" (the node's `cert_not_after` or any issued certificate after the database clock) | node revoked | stop and escalate: something issued or extended a certificate. Never resend the revoke |
| Attempt 3: the revoke is not visible in PostgreSQL (`vmctl user nodes` not `Revoked`, or M-B.4 refuses "not revoked … revoked_at not set") | revoke sent once | stop. **Never revoke a second time**; report the `node-revoke.json` and `nodes-revoked.json` and escalate |
| Attempt 3: M-B.4 refuses "an open certificate recovery ticket" | node revoked | stop and escalate (nothing in M-B issues one) |
| Attempt 3: apply refuses "the dead node unit changed since plan" or "dead node evidence changed since plan" | the steps journaled before it | stop; never rerun apply until the coordinator decides; report the printed unit fields and evidence |
| 02 helper close unaccepted, 02q, 03, later steps | as M-A | as M-A |

**Evidence kept:** the W3′, W4, W5 and M-B evidence directories on the Mac;
on lab02 the manifest, step records, receipt and dump in
`/opt/agents-cloud-lab/m5-teardown-20261122/state`, the `m5-20261122`
anchors (with `lab-fs`: installer journal, node state, forwarding journal,
the drained workspace including the qualification captures, and the
quarantined owner byte for byte except the guest images and the jail's
special files, recorded in `lab_fs_archive`), the delivery stage with its
four runs, the handoff stage with its receipt and backups, and the cleared G4
record (`g4-fault`).

Tests (`internal/m3teardown`, `cmd/lab-m5-teardown`, `internal/m5purge`,
`internal/serviceinstall`: root in `golang:1.27.3` on the lab-host runner,
not privileged, and the r4 suites once more on the Mac's Colima (arm64, one
container); the SQL on a migrated PostgreSQL 16; `scripts/lab` on the Mac's
Python 3.9):
- the W5 fixture is the success path's M5 fixture (handoff, release B, units
  and `preflight.json` at the target bytes) over `InstallM5W5Abandon`, with
  the W5 open rows, the owner's v2 rev 3 records, the six resume records, the
  emptied retirement quarantine, the stopped jail (sockets, device nodes,
  disks) and the delivery stage with exactly the four restored runs;
- end to end: the plan binds the three handoff changes, the open rows and
  the counts; apply moves the three entries before 03, archives the handoff
  and delivery stages and the quarantined owner, then drops the database and
  removes the lab filesystem; a re-run is a no-op;
- 76 plan refusals: every open-row field of the W5 shape (machine,
  reservation, checkpoint, attempt, retirements, disposals, each policy
  field, a second policy), r3's counts, the lifecycle counts (I.3's
  preparation, I.4's attempt, K.1's checkpoint, an open retirement), the
  helper records (each bound record, a left quarantine, a resume, retirement
  or disposal named elsewhere), the delivery stage (an extra run, input or
  file, a `.recover` marker, a missing file, each pinned hash, the wrapper's
  mode, nine decoded receipt fields), the backups and the handoff's targets;
- the close forms (clean, status 1 accepted; signal and timeout refused),
  drift after plan (a revoked or prepared policy, a disposal execution, a
  rewritten receipt: nothing stops), and the binding both ways (success path
  and the W3c shape refuse a W5 manifest);
- the values: every W5 value against this section's table and the W3′, W4
  and W5 reports, with 34 one-value mutants; the counts derived from
  `m5RerunSuccessTransition`; the W3c shape and M-A's tests unchanged except
  for the new snapshot lists;
- the SQL: the W5 rows on the migrated schema equal the shape and
  `w5AbandonTransition`; an unexpired, revoked or prepared policy, a second
  disposal execution, an incomplete retirement or disposal, or held compute
  differs, and a policy expiring in an hour reads `expired=false`.

Code mutations: 44 run, 44 killed (two survivors of the first pass, the
receipt's output-record arity and a constant `expired`, were killed by the
added tests).

#### M-B attempt-3 route (r4 dead node form, 23 November)

**Coordinator decision (23 November, under the user's 2026-11-22
delegation; abandon teardown is on-runbook tooling, no product change).**
Attempts 1 ([#588](../reports/m5-lab02-mb-2026-11-23.md)) and 2 (PR #605,
`docs/reports/m5-lab02-mb2-2026-11-23.md`) stopped because the node agent is
dead: the unit is `failed/failed` (`NRestarts` 6, then 5) and cannot be
restarted, because its 1-hour node certificate (`internal/nodepki/pki.go:194`)
expired while it was down ("node agent failed: untrusted issued
certificate"). A revoke can never reach the agent, so #472's exit 77 and
`revoked.json` can never appear. For `--abandon w5-i2` only, r4 now accepts
the node unit in exactly this dead form (`AbandonSpec.DeadNode`,
`internal/m3teardown/m5_dead_node.go`):

| Bound | Value |
| --- | --- |
| unit | `ActiveState=failed`, `SubState=failed`, `MainPID=0` |
| exit record (`systemctl show`) | `Result=exit-code`, `ExecMainCode=1` (exited, never a signal), `ExecMainStatus=1`, `NRestarts` 5..6 (attempt 1: 6, attempt 2: 5), `ExecMainPID` and `ExecMainStartTimestampMonotonic` non-zero (the exec record held, not the collected form) |
| revoke | `--revocation revoked`: r3's snapshot shows the node `Revoked`, and r4's own read-only snapshot of the node row (`deadNodeQuery`) has `revoked_at` set. M5-H7 is a **CP-only** revoke that no agent acknowledges |
| the agent cannot run | in the same snapshot, the row's `cert_not_after` and **every** `node_certificates` row of the node (enrollment, rotation and recovery all insert there) are at or before PostgreSQL's `clock_timestamp()`, the current certificate is among them, and no certificate recovery ticket is unconsumed and unexpired. A revoked node is issued no new certificate (`enrollment` `recoveryNode` and `Rotate` refuse it) |
| marker | no `revoked.json` is required |

**Plan** records the unit fields, the exit record, the accepted restart range
and the CP evidence (with its read time) as `m5.dead_node`, sets
`m5.revoked_node_exit` to `dead-certificate-expired` and `m5.revoked_marker`
false. **Apply re-checks before every changing step** (`deadNodeGuard`, in
`guardStep` and before the receipt):
- the unit: until 01's intent, exactly the planned dead form and exit record
  (never started, restarted or reset since plan); once 01 began, the planned
  form or the form r4's own stop and `reset-failed` leave (`inactive/dead`,
  `Result=success`, `NRestarts=0`, the planned exec record kept or none at
  all); after 01, only that reset form;
- the CP evidence: equal to the plan except its read time (`revoked_at`
  still set, every certificate still expired, no new certificate or ticket),
  at every step while the database exists, that is, until 08's drop intent
  (07 dumped it first).

r4 then stops (a no-op on a failed unit), resets, disables and removes the
node unit as for any failed node (01, `verifyServiceGone`). Every other r4
rule is unchanged: the success path and `w3c-f4` refuse the dead form, and
`w5-i2`'s #472 form still plans as before. The r4 binary changes, so
**`TEARDOWN_SHA` needs a new pins PR after this PR merges** (built twice from
the merge as [M-B.0](#m-b0-before-the-window-no-lab-access) step 1); no M-B
step stages r4 before it merges.

**Route 2 (R2–R4) was tried and failed** in attempt 2: `node-unit-restart.sh`
was sent once (18:22:34Z), `verdict=fail`, `ended=gate-lost`. It is spent and
never resent; certificate recovery before the revoke is not taken (the
revoke below makes it impossible).

| # | Action | Pass |
| --- | --- | --- |
| A3.0 | Before the window: this PR and its pins PR merged; M-B.0 items 2–4 hold | `TEARDOWN_SHA` = the pins PR's value |
| A3.1 | M-B.1 unchanged | as M-B.1, with the node unit `failed/failed`, no process, `NRestarts` 5 (attempt 2's close) or 6, last start 18:23:16Z. Anything else: stop, **no revoke** |
| A3.2 | M-B.2: **M5-H7 revoke once via the CP** (`vmctl user node-revoke --node 4f11d9de8b85b2f0cf620a6014facd66 --confirm 4f11d9de8b85b2f0cf620a6014facd66`), then `vmctl user nodes` | the node `Revoked`. The unit stays `failed/failed` (no agent receives the revoke); no `revoked.json`. Never revoke twice |
| A3.3 | M-B.2b tunnel close | as M-B.2b |
| A3.4 | M-B.3 restage (`WHAT=dirs`, upload, `WHAT=binary`) | as M-B.3 |
| A3.5 | M-B.4 plan | as M-B.4, with `m5.revoked_node_exit` `dead-certificate-expired`, `m5.revoked_marker` false, and `m5.dead_node`: `failed`/`failed`, `main_pid` 0, `unit_detail` (`exit-code`, code 1, status 1, `n_restarts` 5 or 6, the exec PID and start), `accepted_n_restarts` `[5,6]`, `control_plane_evidence` with `state` `Revoked`, `revoked_at` set, `cert_not_after` before `read_at`, every certificate `expired` true, `certificates_unexpired` 0, `certificate_recoveries_open` 0. The report records these values |
| A3.6 | M-B.5–M-B.7 | as M-B; the receipt's `m5.dead_node` equals the plan's and `m5.revoked_marker` is false |

Stops: the M-B stops above, including the attempt-3 rows.

Tests (`internal/m3teardown`, `cmd/lab-m5-teardown`, with `-tags integration`
on a migrated PostgreSQL 16, lab-host runner): the dead form plans and applies
end to end on the W5 fixture (no `revoked.json`; the evidence re-read before
every changing step until 08's drop intent, never after); every near miss
refuses (running, `activating`, a failed unit with a process, `inactive/dead`
after restarts without the marker, the collected form without the marker,
`Result` `success`/`signal`/`start-limit-hit`/`timeout`, status 0 or 77,
`NRestarts` 4 or 7, no exec record, an unexpired current or rotated
certificate, `revoked_at` missing, the CP row not revoked, another node, an
open recovery ticket, no dead form bound, `--revocation not-reached`); the
success path and `w3c-f4` refuse the same unit; apply refuses drift before
any stop, after the node stop and just before the drop; a crash inside 01
resumes; the manifest applies only under its own binding; the SQL reads the
migrated schema (a consumed or expired ticket and another node's certificate
do not count). Code mutations: 33 run, 33 killed (three compile-only kills of
the first pass were rerun as behavioural mutants and killed).

**Review of #607** (independent reviewer): every certificate path refuses a
revoked node (enrollment replay requires `Validating` and no `revoked_at`,
and a new enrollment of the reserved ID collides with the node row's primary
key; `Rotate` locks only a `Validating`, unexpired identity; recovery issue
and redeem go through `recoveryNode`, which refuses `revoked_at`), and no code
path clears `revoked_at` or deletes a node or certificate row. One defect
fixed: a `w5-i2` plan that bound #472's form now refuses at apply a node unit
found `failed/failed` before 01 (`deadNodeUnbound`; before the fix
`m5NodeUnitAccepted` let it through for the shape). Tests added for the
planned form back after 01, a start after the last step (the guard before
the receipt), the manifest's marker, detail and unit consistency, and a
consumed but unexpired recovery ticket. Reviewer mutations: 45 behavioural,
44 killed; the survivor (the unbound check reading 01's `done` instead of its
`intent`) is equivalent for a #472 plan, whose stop window keeps the
pre-#607 rule.

#### M5-H9 for M-B: the m-b purge binding plan

r4 purges nothing. After M-B.7, the archived secrets of the W2′ install
(node identity and keys, the CA's keys, the route account key, the ticket and
the database credentials; the same `Secrets` table as M-A) are purged like
M-A's, as a **new** binding `m-b` (not `w6`: W6 never runs for this install,
and the reinstall's W6 will have its own name and anchors).

**Status: the `m-b` binding is written** (`internal/m5purge` `MB`, the M-B
purge binding PR after M-B attempt 3 applied,
[report](../reports/m5-lab02-mb3-2026-11-23.md), PR #616), merged as
`64ebdc32` (#618). Its `PURGE_SHA` and the M5-H9 pin rows are re-pinned at
that merge by its pins PR ([pins](#pins-of-the-m5-h9-purge-files):
`lab-m5-purge` `711ed625…`; `AWAITING` is false). **Part L for `m-b` ran
once on 2026-11-24: pass** ([purge report](../reports/m5-lab02-purge-l-mb-2026-11-24.md):
plan `dfff5efb…`, receipt `30047db5…`, the nine removals, `secret_matches=0`);
part M for the W2′ install waits for W2″ (below).

1. `MB = &Teardown{Name: "m-b", Report: "docs/reports/m5-lab02-mb3-2026-11-23.md",
   Install: m3teardown.InstallM5W5Abandon, Abandon: "w5-i2", …}`. Every value
   was copied by script from the M-B attempt-3 evidence
   (`m5-lab02-mb3-20261123`), never typed:
   - from the receipt line M-B.6 printed (`apply/output.txt` line 3; its
     sha256 with its newline is `ReceiptSHA256` `c510f291…`): `ManifestSHA256`
     `1c0565c6…` (= M-B.4's), `JournalSHA256` `13529c17…`, `DumpSHA256`
     `dbadec56…`, `LabArchive` (`97a415ff…`, 561 files, 41 dirs,
     60,389,553 B), and `Archived`: the **20** targets' `inventory_sha256`
     (M-A's 19 plus `/opt/…/handoff-stage`), equal to r4's allowlist for
     `InstallM5W5Abandon`;
   - **`Exact`, new for `m-b`** (M-A has none: its part L ran before these
     rows existed). Plan and apply derive the outcome from the records and
     refuse unless it is exactly:
     - `VerifiedInPlace`: the receipt's `verified_not_copied`, the ten images
       (the owner's eight below `abandoned-w5-i2/fleet/ccd2c3b7…`, the
       candidate's two), path and sha256;
     - `SpecialFiles`: the receipt's `special_files_not_copied`, the stopped
       jail's six entries (`api.socket`, `dev/kvm`, `dev/net/tun`,
       `dev/urandom`, `dev/userfaultfd`, `vsock.sock`), in order;
     - `Removals`: the **nine** required secrets, path and class: the five
       CP files in `control-plane-configuration/private/`,
       `server-ca/ca-key.pem`, the two tickets, and
       `lab-fs/service-agent/identity.json`;
     - `KeptSecretLike`: **none**.
2. The nine and nothing else, decided from the evidence (plan
   `plan/output.txt` line 55, the lab inventory at plan, 609 paths): the only
   lab file a class names is `service-agent/identity.json`. There is **no**
   `certificate-recovery.json`, `certificate-recovery-<hex>.json`,
   `.certificate-recovery-*` or `.identity-*` (the node crashed at renewal
   before writing any recovery state, and was revoked on the CP only, dead
   form), and every guest image is in `verified_not_copied`. The settled
   lab filesystem less the ten images is 559 files plus the two forwarding
   rollback records 03 writes after plan = 561, and 39 directories plus the
   quarantine's two = 41, the receipt's counts. No lab name is secret-like.
   The renamed trees have M-A's shapes (the same per-target path counts)
   plus the handoff stage, whose 15 paths hold no secret: the sealed tool,
   `handoff.json` (the config: path and sha256 pins only), `target/` (the
   two B units and `preflight.json`), and `runs/handoff/` (the three
   backups, which are the A units and `preflight.json`, and the receipt)
   with the payload's stdout and stderr. The delivery stage's 40 paths are
   the wrapper, the two selector inputs and the four runs' receipts, units,
   output and error text (IDs and hashes only). So an optional class
   present on lab02 (a certificate recovery file, publication credentials,
   a copied guest image) or any secret-like name in a stage **refuses** plan;
   it is not removed or kept silently. A refused plan writes nothing but the
   purge's state directory and its lock; the fix is a reviewed binding
   change and a new `PURGE_SHA`, never an edit on lab02.
3. `Teardowns = []*Teardown{MA, MB, W6}`; the three payloads take
   `TEARDOWN=m-b` (`ARCHIVE=m5-20261122`,
   `TSTATE=/opt/agents-cloud-lab/m5-teardown-20261122/state`). `w6` moves to
   the REV_S3 reinstall ([W6 binding checklist](#w6-binding-checklist)).
4. Tests: `spec_test.go` `TestMBBindingIsTheReport` (every value, the 20
   targets, the exact rows against the abandon spec) and
   `TestExactBindingChecks`; the fixture's `abandon-w5` mode (r4's W5
   layout: the 15-path handoff stage, the 40-path delivery stage, the G4
   record, the six special files) through plan, apply, every tamper case and
   crash-resume; `purge_mb_linux_test.go` (recorded extras refuse only with
   the exact rows; every edited exact row refuses at plan and apply); and the
   end-to-end on archives r4's own code wrote in its W5 dead node form
   (`abandon-w5-dead`), bound with `MB`'s removal set and kept names verbatim.
5. **Pins PR after merge:** rebuild `lab-m5-purge` twice from the merge
   (L.2), fill `PURGE_SHA` and the six rows, set `AWAITING` false, as #558
   did.
6. **Part L** (lab02, `T9=m-b`) after that pins PR merges, **one run**:
   L.1–L.6 below with the M-B values. M5-H9(b) may be the coordinator's
   advance GO under the delegation, in the M-A form #561 used: quoted
   verbatim, valid only if every precondition and L.4 review item holds,
   with the L.4 review recorded item by item, the pre-apply re-check time
   and the `PLAN_SHA` the apply payload names. Plan is one-run: never resend
   it after it wrote `plan.json`; an interrupted apply is resumed by
   re-sending the same composed `apply.sh` once.
7. **Part M** (Mac, `m5-lab02-install-20261122/private`, W2′'s `$P`) only
   after the **W2″ reinstall has started from fresh keys and sessions**, the
   same rule M-A's part M kept for W2′ ([part M](#part-m-mac-separate-after-part-l-passed)
   precondition): W2″'s `$I` is a new directory under `$TOOLS`, and its D
   steps generated its own `m5-forward-key` and `state-*/session.json`
   there. Until then the directory stays as it is (M-B's report keeps `$P`
   for this step), and nothing reads or lists its contents.

### M-C: abandon teardown of the W3″-stuck installation (r4 abandon mode `w3pp-e4`, 27 November)

**Decision (user, 27 November, after the W3″ E.4 stop and the PR #784
diagnosis):** re-freeze to `REV_S4` with the snapshot-create timeout fix
(draft PR #784; the plan is PR #785, its step 0). The W2″ install
(`InstallM520261127`) cannot finish W3″: its source checkpoint can never
become `suspended`. It must be torn down first, keeping all evidence. M-C is
that teardown. It replaces W6's M.3–M.6 for `InstallM520261127`; the success
path M is never run for it, and its 11 W3″–W5″ values stay pending for good.
M-C uses the M-A/M-B end-of-run decisions unchanged (below). **Frozen-runbook
edits:** this section, the G10 gap row and the G10 pin rows only.

**Why an abandon is needed.** W3″ stopped at E.4
([report](../reports/m5-lab02-w3pp-2026-11-27.md), draft PR #782). The
helper's `checkpoint_suspend` paused the source guest, wrote the suspend
intent and created the capture directory. Then `PUT /snapshot/create`
outlived the session's 2 s per-call client timeout (PR #784). From that point
`CaptureCheckpoint` retains everything and never resumes. So the guest stays
paused, the intent stays without a receipt, every retry refuses on it, and
from 16:34:25Z the node fails before the helper call (`runtime_current`
expired). No typed path settles it: the CP has no abort for a `suspending`
checkpoint whose command was issued. A helper restart or a reboot runs the
reboot inventory, which refuses an intent with no receipt (`incomplete
checkpoint`, `reboot_inventory_linux.go`), and the lab filesystem does not
survive a reboot. r4's success path refuses at every layer:

| r4 success-path check | Refusal on the W3″ state |
| --- | --- |
| r3 `checkControlPlane` | "1 machine(s) are not deleted"; holds `machine reservations=1, checkpoint reservations=1, open checkpoints=1` |
| `transitionSettled` (#516) | `checkpoints_not_retired=1` |
| `m5Unpinned` (#542) | 11 values pending (the W3″ fault and delivery stage, the W4″ handoff, the W5″ counts) |
| `m5InstallBinding` | no handoff receipt; release root lacks release B3 |
| process guard (plan, every step) | `refusing owned or unexpected process 5890 (firecracker)`: the paused source VMM |
| `checkNetworkAbsence` | `managed network namespace ac-persistent-833f5705… remains`; host nftables lines (the pool allocation's table) |
| `WorkspaceDrained` and release A3's `network-recover` (03) | the active pool allocation `833f5705…`, and the owner's unresolved checkpoint history |
| abandon special-file probe (`w3c-f4`, `w5-i2` rules) | the jail's `api.socket` and `vsock.sock` listen; `/dev/kvm` is held |

**What the abandon mode binds.** The same r4 binary with `--abandon w3pp-e4`,
which binds `m3teardown.CurrentM5Abandon` = `InstallM5W3ppAbandon` (kind
`AbandonSuspending`, `internal/m3teardown/m5_abandon.go`,
`m5_abandon_suspending.go`, `m5_abandon_live.go`): `InstallM520261127` (REV_S3
step 9, #783) with every D value unchanged, **no handoff, no delivery stage and
no G4 record** (F.0–F.5 and H never ran: every handoff, delivery and fault
field empty, release A3 alone, every installed file at the installer's
bytes, and no `m5-delivery-*`, `m5-handoff-*` or `m5-g4-fault` under
`/opt/agents-cloud-lab`), the counts below, and nothing pending. Every value
is from the W3″ evidence (`m5-lab02-w3pp-20261127`: `holds-g` 16:41:25Z,
`checkpoint-1.json`, `runtime-g`, `runtime-g-op` and `state-g` 16:41:2xZ;
each file's SHA-256 equals its row in `evidence-sha256.txt`):

| Bound | Value |
| --- | --- |
| machine | `18e165293dc108eebe67b43ae7f0e966` desired `suspended`, observed `running`, generation 1, current op = the create operation `833f57058976630f998b5fa73aa01e71`, node `0eabb6edc0672556cb4795cbfb0a2277` |
| machine reservation | 1 vCPU, 1024 MiB, 3584 MiB disk, unreleased; nothing released (compute, disk, reboot) |
| checkpoint | `1189de3d0c794ec624593da772dc2cd2` `suspending`, source = the owner `833f5705…`, suspend `7faf37bd7b187cfb0e5e26c2032c681f` **without a suspend receipt**, no resume, abort, cleanup or collect, no cold recovery |
| checkpoint reservation | 10,944 MiB, unreleased, no release receipt |
| every other open row | none: no resume attempt, retirement, disposal or transition policy (each list holds every unsettled row of its kind) |
| transition counts | checkpoints 1 (1 not retired), nothing else (`w3ppAbandonTransition`) |
| r3 holds | `OPEN-HOLDS` `1 3584 10944 0 0 0` |
| fleet | exactly `fleet/833f5705…` and `fleet/833f5705….json` (`runtime-g`: `fleet entries=2`) |
| owner's launch records | `persistent-ownership/833f5705….launched.json` and `….prepared.json`, and nothing else in `persistent-ownership/` |
| retained intent | `persistent-checkpoints/7faf37bd….suspend-intent.json`, root 0600, the only entry of `persistent-checkpoints/` (no `.suspended.json`, no resume record); it must decode (JSON, exact numbers, key order free) to exactly `checkpoint-1.json`'s `suspend_command` (`w3ppSuspendCommand`: issued `2026-11-27T16:32:26.163986Z`, every source, compatibility, network and resource field) |
| capture | `checkpoint-captures/1189de3d…/` the one entry of `checkpoint-captures/`, **empty** |
| snapshot outputs | in the source jail, `checkpoint-1189de3d…-memory.bin` of exactly 536,870,912 B and `checkpoint-1189de3d…-state.bin` of 1 B to 64 MiB, each a regular file owned 200000:200000, not group- or other-writable |
| nothing else names them | no other path below the owner names `1189de3d…` or `7faf37bd…` (no checkpoint manifest or ownership record: `ownership-g` `owner=none`) |
| guest images verified in place | the jail's `root.ext4` (2,147,483,648 B) and `data.ext4` (1,073,741,824 B) and the snapshot memory, at the plan's digests; no checkpoint artifact exists |
| live VMM | pid `5890`, start ticks `1826518`, uid/gid `200000`, cgroup `/system.slice/agents-cloud-helper.service/persistent/833f57058976630f998b5fa73aa01e71`, argv `/firecracker --id 833f5705… --start-time-us 18265188065 --start-time-cpu-us 1173 --parent-cpu-time-us 628 --api-sock /api.socket`, executable `firecracker` with the installation's Firecracker bytes `9b15fcdc…`, parent the running helper's main process |
| its network | managed namespaces exactly `ac-persistent-833f57058976630f998b5fa73aa01e71`; host firewall nftables lines only (count bound at plan), no iptables rule; the pool allocation `833f5705…` active and unreleased |
| routes moved | `fleet/833f5705…`, `fleet/833f5705….json` (two entries; no resume ran) |
| quarantine | `abandoned-w3pp-e4` |
| decisions | plan accepts only `--revocation revoked --database drop` (binary and payload) |

**The paused VMM, and how r4 stops it.** Nothing outside r4 may stop it (no
`kill`, no helper restart, no reboot: see "why" above). r4's own **02 helper
stop is the kill path**, the M-B dead-node form's counterpart for the VMM:
r4 binds the dead or live thing exactly at plan, re-checks it before every
changing step, and lets only its own stop change it.
- **Until 02.** plan, 00 and 01 accept exactly the bound process (same PID
  and start ticks, so the same process on this boot), its namespace and its
  nftables table, and the special files of its jail held by it alone: no
  other process has its root or working directory in the jail or holds a
  jail device, and the sockets are not connect-probed (a connect would reach
  the VMM's API). The drain verifier at plan admits exactly that one active
  pool allocation (`serviceinstall.VerifyForwardingWorkspaceDrainedExceptHeld`,
  read-only, new). A VMM that ended, restarted or changed before 02's intent
  refuses: something else acted.
- **02.** `systemctl stop agents-cloud-helper.service`. The helper's
  shutdown fence (`persistent_checkpoint_shutdown.go`) finds the session
  neither `suspended` nor a resume (the owner has no resume intent), so
  `stopCheckpointLocked` returns `ErrRecoveryRequired` and its deferred
  `session.Stop()` fences the owned child: SIGTERM, 2 s, SIGKILL, 5 s
  (`stopOwnedProcess`). The jailer runs Firecracker without a new PID
  namespace, so neither signal is ignored. systemd's control-group stop
  signals the same process. `Stop()` then removes the session's cgroup,
  namespace, tap and pool table and syncs the jail's disks. **Expected close:
  `recovery-required-abandon`** (status 1, the abandon mode's accepted form);
  `clean` is also accepted; a signal, a timeout (`TimeoutStopSec=40s`) or any
  other status refuses.
- **After 02.** The unmodified rules: no process in the helper's cgroup
  (`verifyServiceGone`), no Firecracker or runtime-UID process (process
  guard), no managed namespace and no firewall rule (`checkNetworkAbsence`),
  and the jail's sockets and devices idle at 02q and every later inventory.
  A namespace or table the helper's `Stop()` failed to remove refuses at 02q:
  escalate (below).

**Why killing a paused Firecracker with a retained intent is safe for a
teardown.** The guest is paused: it executes nothing, and its virtio queues
are quiescent, so no guest write is in flight. Every byte the guest wrote is
in the host's page cache or on the lab XFS, and the plan hashed it; SIGKILL
does not drop the page cache, and `Stop()` fsyncs the disks. The suspend
intent is retained by design: a fenced shutdown never writes a receipt, a
stop record or a synthetic exit for checkpoint lineage. Nothing will ever
resume this checkpoint (the install is abandoned, and `REV_S4` starts from a
fresh install). And the kill deletes nothing: the intent, the capture
directory, the jail with its snapshot outputs, every journal and the
database are all still there when 07 and 09a archive them.

**What is archived first.** Every archive precedes every removal, and the
plan's manifest is the first record:
1. **plan** inventories the whole lab filesystem: the SHA-256 of every file,
   including the intent, the empty capture directory, the jail's memory and
   state files and its disks, and the owner's journals. It records the CP's
   open rows, the live VMM and its network.
2. 02 fences the VMM; 02q renames the owner and its route into
   `abandoned-w3pp-e4/fleet/` (re-checking the shape, the intent's bytes
   included, against the plan);
3. 03 runs the unmodified drain and release A3's `network-recover`;
4. **07 dumps the database** (verified, `pg_restore --list`), with the
   checkpoint's `suspending` row and both reservations in it; 09 creates the
   anchors;
5. **09a copies the lab filesystem** into
   `/var/lib/agents-cloud/.recovery-m5-20261127/lab-fs`: the intent,
   `state.bin`, the jail's kernel, binaries and pid file, the qualification
   captures and every journal byte for byte. The jail's two disks and the
   512 MiB snapshot memory are **verified in place, not copied** (the M-A
   rule: re-hashed in full before 09a's intent, equal to the plan's
   digests, listed in `lab_fs_archive.verified_not_copied`; the memory image
   may hold guest secrets, and M5-H9 purges the archive anyway). The sockets
   and device nodes are listed in `special_files_not_copied`;
6. only then **08 drops the database** and 09b–09e unmount, detach and remove
   the lab filesystem image (64 GiB freed on the data XFS).

**The database checks.** One read-only REPEATABLE READ snapshot
(`abandonQuery`) must equal the table at plan, at 00 and at 06: the one
machine (`suspended`/`running`, its create operation, generation 1, node
`0eabb6ed…`), its reservation with nothing released, the checkpoint
`suspending` with `suspend_recorded=false`, no resume, abort, cleanup,
collect or cold recovery, its 10,944 MiB reservation without a release
receipt, and every other list empty. `TransitionState` must equal
`w3ppAbandonTransition` (one checkpoint, not retired), and r3's holds must be
exactly `machine reservations=1, checkpoint reservations=1, open
checkpoints=1`. A suspend receipt, an abort, a new row of any kind, or a
released reservation means someone acted: stop and re-plan.

**Decisions it needs** (coordinator, under the user's delegation; as M-A/M-B):
- **M5-H5**: window approval for M-C, including A.P. The W2″/W3″ lab01
  exclusion approval covered "W2″ and the A.P before W3″" only, so M-C's A.P
  needs its own (D2 of PR #785). M-C writes little (the lab archive, under
  1 GiB, and the dump) and frees 64 GiB inside lab02.
- **M5-H6(h)**: the written go-ahead for the abandon apply, naming the
  reviewed `manifest_sha256` (M-C.5).
- **M5-H7 revoke** (M-C.2; the node identity `0eabb6ed…` is never reused).
  The node agent is alive, so the revoke reaches it: #472's form, exit 77 and
  `revoked.json`. The dead node form is **not** bound for `w3pp-e4`; a dead
  node at M-C.1 is a stop.
- **M5-H8 drop after the verified dump** (07, then 09/09a, then 08).
- **M5-H9 archive, then purge**: r4 purges nothing. A new `m-c` purge binding
  (`internal/m5purge` `MC`, `--teardown m-c`, `ARCHIVE=m5-20261127`) binds this
  receipt and the `m5-20261127` anchors after M-C.7 (PR #785 step 0b), then
  part L. Part M (`m5-lab02-install-20261127/private`) waits until the
  `REV_S4` reinstall has started from fresh keys and sessions.

#### M-C.0 Before the window (no lab access)

1. Merge this PR after its independent review (it builds on #783's
   `InstallM520261127`; if #783 is not merged first, this PR carries it). Then
   a **pins PR** builds the r4 binary twice from the merge
   ([M.1](#m1-build-the-r4-binary): `git archive <merge>` piped into its own
   fresh `golang:1.27.3` container on the lab host, amd64, `CGO_ENABLED=0`,
   `-trimpath -buildvcs=false -ldflags=-buildid=`, empty `GOCACHE` and
   `GOMODCACHE`, no volumes), fills `TEARDOWN_SHA` in `teardown-stage.sh` and
   `teardown-run.sh` and the five G10 rows, sets `AWAITING = False` with
   `G10_MERGE`/`TEARDOWN_SHA` in `test_m5_g10_pins.py`, and records the fill
   here in the form that test checks. `SUPERSEDED_SHA` stays `1dc47bd4…`
   (the new stage `m5-teardown-20261127` never held a binary). The same PR
   is REV_S3 step 9's pins PR (#783 merged with `AWAITING = True`). It also
   fills the G5 `test_m5_lab02_observe.py` row, which step 9 set back to
   `<pinned at merge>`, names that merge in `test_m5_g11b_pins.py` and
   empties `AWAITING_PINS`. No M-C step stages r4 before that pins PR merges.

   **Filled from #788's merge `522e1e30`:** `TEARDOWN_SHA`
   `3b1c5a40354f98a36adcb3a9792b025bc582c5b9a481c88e210407ee8cf7a34d`
   (12,632,830 B), the r4 binary of M-C (the `w3pp-e4` abandon shape over
   REV_S3 step 9's `InstallM520261127`; #783 merged `e7abe3ec` before it).
   - Built twice in the same way: `git archive 522e1e30` (6,189 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed; amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false
     -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` stays `1dc47bd4…`: the new stage
     `m5-teardown-20261127` never held a binary.
   - The G5 `test_m5_lab02_observe.py` row is filled at #783's merge
     `e7abe3ec` (`c00a5a96…`, unchanged since), and `AWAITING_PINS` is empty.
   - **Superseded (28 November):** M-C r2's plan with this binary refused at
     M-C.4 ([r4 revision after the M-C r2 refusal](#m-c-r4-revision-after-the-m-c-r2-refusal-28-november)).
     `3b1c5a40…` is now `SUPERSEDED_SHA` in `teardown-stage.sh`. The
     revision's pins PR fills the new `TEARDOWN_SHA` and the five rows the same
     way, and the resumed M-C restages with `WHAT=replace`.
   - **Superseded again (28 November, after the lab host's reset):** #802's
     revision was never pinned, and the resumed M-C can no longer run (boot
     `462f4777…` and the live VMM are gone). The [M-C post-reset
     route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
     (`w3pp-e4-cold`) replaces it, with its own pins PR.

   **Filled from #810's merge `6af00a44`:** `TEARDOWN_SHA`
   `853f12d1bf03726d5749544470a50339f97a5c2652e739645f6676caeaeadc40`
   (12,874,213 B), the r4 binary of the [M-C post-reset
   route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
   (`w3pp-e4-cold`, boot `a185ab02…`).
   - Built twice in the same way: `git archive 6af00a44` (6,233 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed; amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false
     -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` stays `3b1c5a40…`, the binary M-C r2 left staged on
     `m5-teardown-20261127` (#802's revision was never pinned). MC-R.3's
     `WHAT=replace` may remove it.
   - **Superseded (29 November, after the second power loss):** boot
     `a185ab02…` ended at 17:28:26Z on 28 November, before any MC-R send.
     The [accepted-boot revision](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
     takes the boot as the coordinator's recorded acceptance. Its own pins
     PR fills the new `TEARDOWN_SHA`, and `853f12d1…` joins `3b1c5a40…` in
     `SUPERSEDED_SHA`.

   **Filled from #814's merge `c2bafee3`:** `TEARDOWN_SHA`
   `bc5c119c3d3404d4f966fd8e6ce4245bc8557794a67a480e800dd807167d4114`
   (12,884,956 B), the r4 binary of the [M-C post-reset
   route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
   (`w3pp-e4-cold`) in its [accepted-boot
   revision](#the-accepted-boot-of-w3pp-e4-cold): no boot is pinned, and the
   run boot is MC-R.1's written acceptance (`ACCEPTED_BOOT`,
   `ACCEPTANCE_SHA`).
   - Built twice in the same way: `git archive c2bafee3` (6,235 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 8 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1…` (coordinator decision): the
     stage may still hold M-C r2's `3b1c5a40…`, because MC-R never sent. The
     `853f12d1…` of #812 was pinned but never staged. MC-R.3's
     `WHAT=replace` removes whichever of the two the stage holds, and nothing
     else.
   - **Superseded (30 November, after MC-R r2):** MC-R r2's MC-R.3 staged
     `bc5c119c…`, and its plan refused at MC-R.4 on the lab XFS log. The
     [accept-loss revision](#the-accept-loss-route-of-w3pp-e4-cold) replaces
     the read-only attach. Its own pins PR fills the new `TEARDOWN_SHA`, and
     `bc5c119c…` joins `SUPERSEDED_SHA` (`3b1c5a40… 853f12d1… bc5c119c…`), so
     MC-R.3's `WHAT=replace` removes it from the stage.

   **Filled from #816's merge `5f53623f`:** `TEARDOWN_SHA`
   `2d7f3050ff0e51a17be7fe423609536069b391e35f10b9a74ea873f2403c423f`
   (15,948,182 B), the r4 binary of the [M-C post-reset
   route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
   (`w3pp-e4-cold`) in its [accept-loss
   revision](#the-accept-loss-route-of-w3pp-e4-cold): the image is removed
   unattached under the user's reviewed decision (`LOSS_DECISION_SHA`), the
   run boot is MC-R.1's written acceptance, and the loop release checks wait
   for the kernel's detach.
   - Built twice in the same way: `git archive 5f53623f` (6,245 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 8 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1… bc5c119c…`: the stage holds
     `bc5c119c…` (MC-R r2's MC-R.3). MC-R.3's `WHAT=replace` removes
     whichever of the three the stage holds, and nothing else.
   - **Superseded (30 November, after MC-R r3):** MC-R r3's MC-R.3 staged
     `2d7f3050…`, and its plan refused at MC-R.4 on `sshd -t` (`Missing
     privilege separation directory: /run/sshd`). The [post-reboot
     revision](#post-reboot-audit-of-w3pp-e4-cold-30-november-after-mc-r-r3)
     re-creates `/run/sshd` as route-account did. Its own pins PR fills the
     new `TEARDOWN_SHA`, and `2d7f3050…` joins `SUPERSEDED_SHA`
     (`3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`), so MC-R.3's `WHAT=replace`
     removes it from the stage.

   **Filled from #820's merge `d3f761a2`:** `TEARDOWN_SHA`
   `49f6cfa3c10ed8567a72a31fd3f147822fa1869b8c83ae1e72b04874b79f8761`
   (15,969,874 B), the r4 binary of the [M-C post-reset
   route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
   (`w3pp-e4-cold`) in its accept-loss route's [post-reboot
   revision](#post-reboot-audit-of-w3pp-e4-cold-30-november-after-mc-r-r3):
   before every `sshd -t`/`-T` r4 re-creates `/run/sshd` root:root 0755 beside
   an `inactive/dead` `ssh.service` (`m5.cold.run_sshd`, journaled, listed in
   the receipt), and it reloads only an `active/running` `ssh.service`.
   - Built twice in the same way: `git archive d3f761a2` (6,251 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 8 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`: the stage
     holds `2d7f3050…` (MC-R r3's MC-R.3). MC-R.3's `WHAT=replace` removes
     whichever of the four the stage holds, and nothing else.
2. The pinned read-only observer for M-C.1 is the G5 `observe-suspend.sh`
   (#787, its row pinned at `7ae4f376` by #789: `8b3b12df…`), sent with
   `OWNER=833f57058976630f998b5fa73aa01e71
   CHECKPOINT=1189de3d0c794ec624593da772dc2cd2
   SUSPEND_OP=7faf37bd7b187cfb0e5e26c2032c681f`. It already ran on this
   install, release A3, in the m5-obs-e4 window
   (`m5-lab02-obs-e4-20261127/suspend-obs/output.txt` `8380faf1…`, 18:20:51Z,
   boot `462f4777…`). Its six lines were the predicted ones:
   ```
   suspend_intent present=yes size=2451 mode=600 uid=0 checkpoint_matches=yes start_op_matches=yes issued_at=2026-11-27T16:32:26.163986Z
   suspend_receipt present=no
   capture_dir present=yes entries=none
   jail_snapshot memory_bytes=536870912 state_bytes=14749
   vmm_paused pid=5890 vcpu_threads=1 utime_stime_delta=0
   artifact_store ck_present=no ownership_present=no
   ```
   M-C.1 needs these lines **before** the revoke: r4's plan is read-only and
   would refuse a different shape, but it runs after M5-H7. The intent's
   2451 B is the length of release A3's `json.Marshal` of
   `w3ppSuspendCommand`, which decodes strictly into A3's `SuspendCommand`.
   Three things are not in the observer's lines: the other entries of
   `persistent-checkpoints/`, the snapshot outputs' owner, and the intent's
   bytes. r4's plan binds all three (the table above).
3. The lab02 boot is still `462f4777…` (the lab filesystem does not survive a
   reboot; r4 refuses another boot), and the VMM is still pid 5890 with start
   ticks 1826518.
4. `REV_S4` does **not** gate M-C: M-C uses this install's own binaries
   (release A3's `vmctl` for `network-recover`) and the REV_S3 payloads.

#### M-C.1–M-C.7 Run (one window, same boot `462f4777…`)

| Step | Action | Pass |
| --- | --- | --- |
| M-C.1 | A (every pre-check, A.P under M-C's M5-H5), A.G drain, `parent-before.json`; read-only `observe-holds.sh MACHINE=18e16529…`, `observe-runtime.sh OPERATION=7faf37bd…`, `observe-ownership.sh CHECKPOINT=1189de3d… OWNER=833f5705…`, `observe-suspend.sh` with the M-C.0 item 2 inputs, `observe-state.sh`, `node-journal.sh` | boot `462f4777…`; holds and rows exactly the table (`OPEN-HOLDS` `1 3584 10944 0 0 0`, every attempt, retirement, disposal and transition section empty); `runtime-*`: `vmm_processes=1`, pid 5890, `start_ticks=1826518`, uid 200000, the bound cgroup and argv, `fleet entries=2`; `ownership`: `owner=none`; `observe-suspend.sh`: exactly the six M-C.0 item 2 lines, except that `state_bytes` may be any value from 1 to 67108864 and `utime_stime_delta` must be 0 (the intent `size=2451 mode=600 uid=0`, both matches `yes`, `issued_at` the bound one; no receipt; `capture_dir present=yes entries=none`; `memory_bytes=536870912`; `pid=5890 vcpu_threads=1`; `ck_present=no ownership_present=no`); the node and helper `active/running`, `NRestarts=0`; no `m5-delivery-*`, `m5-handoff-*` or `m5-g4-fault`. Anything else: stop, **no revoke** |
| M-C.2 | **M5-H7 revoke** ([W6 end-of-run decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)): `vmctl user node-revoke --node 0eabb6edc0672556cb4795cbfb0a2277 --confirm 0eabb6edc0672556cb4795cbfb0a2277` once, `vmctl user nodes` | node `Revoked`; the node unit `inactive/dead` (exit 77, or the collected form about 80 s later) and `revoked.json` (#472); `observe-runtime.sh` again: the VMM unchanged (pid 5890, the same start ticks). **Never revoke twice**: a resumed M-C starts at M-C.2b |
| M-C.2b | **Close the CP tunnel**, as M-A.2b | `lsof_exit=1`; 0 established SSH sessions; `/run/user/999` absent. No CP API call follows the revoke |
| M-C.3 | [M.2](#m2m6-run) staging: `teardown-stage.sh WHAT=dirs` (the new stage `m5-teardown-20261127`), `upload.py` of the pinned binary, `WHAT=binary`. **The resumed M-C (after r2) starts here, with `WHAT=replace` instead of `WHAT=dirs`** ([resume](#m-c-resume-after-r2)) | `teardown_r4_stage_dirs_done` (resume: `removed superseded 3b1c5a40…` and `teardown_r4_stage_replace_done`); binary pin `OK`, root 0500 single-link |
| M-C.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w3pp-e4`, only after M-C.2b passed | the allowlist names `ABANDON w3pp-e4`, the live VMM line and "no G4 fault record, delivery or handoff stage"; the plan JSON has `m5.abandon.control_plane_open_rows` equal to the table, `drain_exempted_workspace_paths` the two entries, `accepted_special_files` only below `…/persistent-disks/833f5705…/jails/firecracker/833f5705…/root/` (the stopped-jail names), `verified_not_copied` the jail's `root.ext4`, `data.ext4` and `checkpoint-1189de3d…-memory.bin` plus the candidate's two images, `m5.live_vmm` (pid 5890, start 1826518, ppid the helper's MainPID, `exe_sha256` `9b15fcdc…`, `managed_netns`, the nftables count, `held_network_claim` `833f5705…`, and since the r2 revision `held_network`: `host_link` `acpo833f570589` with its `host_ifindex`, `host_address` `10.253.0.5/30`, `host_table` `acpn_833f57058976`, `guest_route` `10.252.0.4/30 via 10.253.0.6`, slot 1, the two policy digests), `m5.g4_fault_record` empty, `m5.transition` the counts, and `m5.revoked_node_exit` `exit-77` or `collected` with `m5.revoked_marker` true. A refusal prints the differing value: stop, never edit lab02 to fit |
| M-C.5 | M5-H6(h) for the abandon apply: the coordinator names `manifest_sha256` | written go-ahead |
| M-C.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w3pp-e4` | receipt: `m5.helper_close` `recovery-required-abandon` (expected) or `clean`; `m5.live_vmm` equal to the plan's; `m5.abandon.moved` the two renames; `m5.abandon.added` only paths the helper's stop wrote below the owner; `lab_fs_unmounted`/`loop_detached`/`image_removed` true, freed bytes ≥ image − 256 MiB; database dropped after the dump |
| M-C.7 | M.6 `teardown-observe.sh` (read-only), `parent-after.json`, parent compare, close | `absent_failures=0` (every install path gone); the `m5-20261127` anchors root 0700 with `lab-fs` listing `abandoned-w3pp-e4`, and `lab-fs/abandoned-w3pp-e4/fleet/833f5705…/persistent-checkpoints/7faf37bd….suspend-intent.json` present; the dump readable; parent comparison equal |

**Stops (M-C):** as [M-A's](#m-a1m-a7-run-one-window-same-boot-d7a1d856), with these:

| Where | State left | What to do |
| --- | --- | --- |
| M-C.1 differs (a suspend receipt, a capture file, a manifest, another VMM, PID or start ticks, the node not running, a stage, a new row) | nothing changed; M5-H7 not spent | stop before M-C.2, **no revoke**. Never kill, signal, restart or reboot anything to fit; report and escalate. A dead node unit needs a reviewed route (M-B attempt 3's dead form is not bound here) |
| M-C.4 refuses on the live VMM ("not the bound live process", "managed network namespaces", "host firewall") | node revoked; nothing else changed | stop and escalate; the VMM and the helper are untouched. A binding fix is a reviewed r4 revision and a new pins PR, then `WHAT=replace` |
| M-C.4 refuses on the shape (intent, capture, outputs, fleet) or the drain verifier | as above | as above; report the printed path |
| M-C.4 refuses "same-boot forwarding preparation not verified (exempting only the abandoned VMM's held network …)" or "the held network allocation … is not exactly the product's" | as above | as above; the message names the first differing object (an interface, an IPv4 setting, a route, the pool stage). Report it; never edit lab02 to fit |
| 00 refuses "the abandoned VMM's held network changed since plan", or the forwarding check | nothing changed (00 writes only its record) | stop and escalate before 01 |
| 02 done, then 02q refuses "same-boot forwarding preparation not verified after r4's helper stop (unmodified check, no exemption; nothing moved)" | node and helper stopped, VMM gone, nothing moved | the helper's `Stop()` left the host link or the claim: escalate, as for a namespace left after 02 |
| apply refuses "the abandoned source VMM … ended before r4's helper stop" or "no longer the planned abandoned VMM" | the steps journaled before it (at most 00 and 01) | stop; something stopped or replaced the VMM outside r4. Never rerun apply until the coordinator decides |
| 02 helper close unaccepted (a signal, `Result=timeout`, another status) | node and helper stopped; the VMM gone with the helper's cgroup (systemd's final SIGKILL), nothing moved | escalate; do not `reset-failed` and rerun |
| 02 done, then 02q refuses on a managed namespace or firewall rule | node and helper stopped, VMM gone, nothing moved | the helper's `Stop()` left network objects: escalate (release A3's `network-recover` at 03 has not run; a reviewed decision) |
| 02q refuses on a socket that still listens or a held jail device | as above | escalate: a process outside the helper holds the jail |
| 02q, 03, later steps | as M-A | as M-A |

**Evidence kept:** the W3″ and M-C evidence directories on the Mac; on lab02
the manifest, step records, receipt and dump in
`/opt/agents-cloud-lab/m5-teardown-20261127/state`, and the `m5-20261127`
anchors with `lab-fs` (installer journal, node state, forwarding journal, the
drained workspace with the qualification captures, and the quarantined owner
byte for byte except the jail's two disks and snapshot memory and the jail's
special files, recorded in `lab_fs_archive`). There is no delivery, handoff or
G4 stage to archive.

Tests (`internal/m3teardown`, `cmd/lab-m5-teardown`, `internal/serviceinstall`,
`internal/hostruntime`: root in `golang:1.27.3` on the lab-host runner, not
privileged; the SQL on a migrated PostgreSQL 16; `scripts/lab` on Python
3.9 and 3.11):
- the values: every `w3pp-e4` value against this section's table and the W3″
  evidence lines, with one-value mutants; the suspend command against
  `checkpoint-1.json`; the binding (nothing pending, no stand-in, no stage,
  no fault record, two exempted entries);
- the W3″ fixture: the success path's M5 fixture over
  `InstallM5W3ppAbandon`, with the W3″ open rows, the owner's launch records,
  the retained intent, the empty capture, the live jail (sockets, device
  nodes, disks, snapshot outputs), the VMM process, its namespace and
  nftables lines, which the fake helper stop removes;
- end to end: plan binds the live VMM and the held claim, apply fences it at
  02 (status 1 accepted), moves the two entries before 03, archives the
  intent and `state.bin`, verifies the disks and memory in place, then drops
  the database and removes the lab filesystem; a re-run is a no-op;
- plan refusals: every open-row field, the counts, each owner record, a
  suspend receipt, a resume record, a capture file, a manifest or ownership
  record, the outputs' size and owner, a path naming the checkpoint, an
  extra fleet entry, the intent's bytes (each of a field, a missing key, an
  extra key, trailing data), a stage, the VMM's pid, start, parent, uid,
  cgroup, argv, executable name and bytes, the namespaces and firewall, a
  second VMM, a jail device held by another process;
- apply drift: the VMM ended or replaced before 02, the VMM surviving the
  helper stop, a namespace or table left after it, a listener after it;
- the special-file probe with a holder (`specialsHeldOnlyBy`) on real
  inodes; the held-claim drain verifiers (`serviceinstall`, `hostruntime`);
- the SQL: the W3″ rows on the migrated schema equal the shape and
  `w3ppAbandonTransition`.

#### M-C r4 revision after the M-C r2 refusal (28 November)

**What refused.** M-C r2 ([report](../reports/m5-lab02-mc-2026-11-28.md),
draft PR #798) stopped at M-C.4. After the revoke, r4 `3b1c5a40…` refused the
`w3pp-e4` plan with `same-boot forwarding preparation not verified: split
service installation requires explicit recovery`. The plan ran the unmodified
forwarding check (`plan.go` at `522e1e30`, lines 478–480:
`e.Host.ForwardingPrepared`, then
`serviceinstall.verifyForwardingJournal`). That check requires the live
forwarding snapshot to equal the boot's `complete.json` `After`.

**What the snapshot compares** (`internal/serviceinstall`):
- `forwarding.go:20–26` (`ForwardingSnapshot`): the boot ID, the kernel,
  the network namespace identity, `Interfaces` (host netdev name to
  ifindex) and `Values` (`ip_forward` and every interface's
  `/proc/sys/net/ipv4/conf` keys);
- `forwarding_linux.go:50–145` (`Observe`) fills it from
  `/proc/sys/net/ipv4/conf/*` and `/sys/class/net/*` of the initial
  namespace only;
- `forwarding.go:412` compares `reflect.DeepEqual(now, done.After)`.

The snapshot holds **no routes, no nftables rules and no other network
namespace**. Those are r4's own checks: the namespaces and the firewall in
`liveVMMPlan` and `checkNetworkAbsenceFor` (`m5_abandon_live.go`); routes are
in neither.

**What a `restricted_ipv4_egress` session creates on the host** (REV_S3
`3cadf7d1`):
- `persistent_linux.go:229`: `ip netns add ac-persistent-<owner>`;
- `network_pool_linux.go` `PersistentNetwork.setup`, lines 783–953, names
  from line 71 (`NewPersistentNetwork`):
  - in the namespace: the nftables table `acpn_<id[:12]>`;
  - on the host: the nftables table `acpn_<id[:12]>`, and the veth pair.
    Its host end `acpo<id[:10]>` gets the alias `agents-cloud:<id>` and
    `HostIP/30`, and its ifindex is recorded in the claim (`host_ifindex`);
  - in the namespace again: the peer `acpi<id[:10]>`, `tap0`, its
    addresses and its default route;
  - the host end's IPv6 `disable_ipv6=1`, the namespace's `ip_forward=1`;
  - the host route `<guest /30> via <PeerIP> dev acpo…`.

The kernel adds the transit /30's connected, local and broadcast routes. For
the claim `833f5705…` (slot 1) these are `acpo833f570589`, `acpn_833f57058976`,
`10.253.0.5/30` and `10.252.0.4/30 via 10.253.0.6`. Of these objects, only the
host end is in the forwarding snapshot: one extra interface, plus its copy of
the `default/` IPv4 settings. That is the r2 refusal. The unmodified check can
never pass before 02.

**The revision** (coordinator's option 1). The plan still runs the forwarding
check before anything changes. While the shape binds a live VMM, the check
admits exactly that session's host objects and nothing else:
- `serviceinstall.VerifyIPv4ForwardingPreparedExceptHeld`, which is
  read-only: no lock, no file, no sysctl, netlink or nft write. It runs in
  two parts:
  1. `hostruntime.InspectHeldPersistentNetwork`, the product's own
     owned-inventory proof (`preflightInventory` without a candidate, as the
     qualification lane runs it). The proof runs over the pool, with the held
     claim (the bound owner op ID) as the only unreleased, active allocation
     in the `ac-persistent-<id>` namespace. It requires:
     - the host table's canonical digest equals the claim's
       `host_policy_sha256`, and no other `acpn_` table exists;
     - the namespace table equals `namespace_policy_sha256`;
     - the host end has the recorded ifindex and alias, and no other
       `acpo`/`acpi` link exists;
     - the host end has exactly `HostIP/30`, and no other address is in the
       pool ranges;
     - every route into the pool ranges is the claim's, and the IPv4 routes
       through the host end are exactly setup's and the kernel's: the guest
       route via the peer and the connected transit `/30`, both in `main`
       and each exactly once; the host address's `local` route and the
       transit broadcast routes in `local`, each at most once. Any other
       prefix, table or type, and any multipath next hop through the host
       end, refuses (review of #802, after Codex's finding that a transit
       `/32` such as `10.253.0.6/32` passed).

     It runs only `ip -j … show`, `nft -j list` and, in the namespace, `nft
     -j list`.
  2. The forwarding comparison, without exactly that host link: its ifindex
     must be the claim's, its alias `agents-cloud:<id>`, and its IPv4
     settings exactly the kernel's copy of `default/` (the product writes
     none). Every other difference refuses.
- `verifyForwardingJournal` now names the first differing object: the
  boot, the kernel, the namespace, an interface or an IPv4 setting.
- In r4:
  - plan binds the exempted network as `m5.live_vmm.held_network`, and
    `liveVMMConsistent` requires the product's names, the slot's addresses
    and the digests;
  - 00 re-runs the held check and requires the same binding;
  - after 02, the unmodified check (no exemption) must hold at 02q before
    anything moves, and again at 03;
  - shapes without a live VMM (the success path, `w3c-f4`, `w5-i2`) keep
    the unmodified check unchanged.

Tests:
- `internal/serviceinstall`: exactly the held link passes. Each of these
  refuses, naming the object: one extra interface; a second pool link;
  another interface's or a global setting; the link's settings not the
  `default/` copy, or one setting more or fewer; another ifindex or alias; the
  link absent; a wrong owner. Each kind of difference is named in order.
- `internal/hostruntime`: the inventory proof over the fake kernel. It accepts
  exactly one setup (also with the kernel's `local`-table routes), and only by
  read commands. Each of these refuses: an extra route through the host end,
  or one into the pool ranges elsewhere; a transit `/32`, the host address in
  `main`, a transit or guest route in another table, a `local` route at the
  peer, the `local` route twice, a non-unicast transit route, a multipath next
  hop through the host end; the connected transit route missing; the guest
  route missing or doubled; another pool table or link; a changed host
  or namespace table, alias or ifindex; a foreign or invalid claim; a second
  live allocation; the allocation released; a qualification allocation.
- `internal/m3teardown`: the fake host now models the live host link, so the
  unmodified check refuses the W3″ fixture as it did on lab02. In the w3pp
  plan, apply-drift and binding tests, each of these refuses: an extra
  interface, the link absent or recreated, another allocation or namespace,
  link, table, address, route or digest. Also tested: a host link or claim
  left after 02 refuses at 02q with nothing moved, and the shapes without a
  live VMM never run the held variant.
- On the kernel (`TestForwardingExceptHeldOnTheKernel`: the Mac's Colima,
  one `--privileged` container, `--memory 3g`, kernel `6.8.0-100-generic`):
  - the product's `enableForwarding` and journal, then `ip netns add` and
    the product's `PersistentNetwork.Setup`;
  - the unmodified check refuses, naming `acpo833f570589`, and the held
    check passes (the new veth's settings were the `default/` copy);
  - each of these refuses: a wrong owner, one extra interface, one extra
    route through the host end, the peer's transit `/32` through it, the
    transit route in table 100, one extra rule in the session's table, one
    extra pool table;
  - neither check changed the forwarding snapshot or the ruleset;
  - after the session's `Close`, the unmodified check holds again, and the
    held check has nothing to exempt.

**Not compared by any check, as before:** an unrelated nftables table
without a forward hook. Plan binds the firewall's line count, and 00 and
every guarded step compare it. A route outside the pool ranges and not
through the host end is also not compared. If lab02's sysctl.d set a
per-interface glob that differs from its `default.` value, the held check
refuses and names the setting.

**Also fixed (tests only).** Two tests open a fixture device node:
`TestM5W3ppAbandonPlanRefusesMutations/a_jail_device_held_by_another_process`
and `TestM5W3ppAbandonLiveHolderProbe`. They failed with "permission denied"
on the lab-host runner, on the base too. The runner's `/tmp` is a Docker
`--tmpfs`, mounted `nodev`, and the kernel opens no device node there. Both
tests now skip with that reason on a `nodev` filesystem. With
`TMPDIR=/root/tmp` (the container's root) they run and pass.

<a id="m-c-resume-after-r2"></a>**The resumed M-C (after r2).** It needs this
revision merged, then its pins PR merged (below). It runs in one window, on the
same boot `462f4777…`, with VMM 5890 still at start ticks 1826518:
- **Do not repeat M-C.1's revoke gate, M-C.2 or M-C.2b.** M5-H7 is spent: the
  node `0eabb6ed…` is `Revoked`, and its unit is `inactive/dead`. No CP API
  call, login or tunnel is needed. Never revoke again.
- **M-C.3:** `teardown-stage.sh WHAT=replace`. It removes the superseded
  `3b1c5a40…` from the unused stage, where r2's refused plan left at most its
  empty lock. Then `upload.py` of the new pinned binary and `WHAT=binary`.
- **M-C.4 to M-C.7** as in the table. The plan JSON adds
  `m5.live_vmm.held_network`.
- A refusal at M-C.4 is again the stop row above: report the named object.

**Pins.** This revision changes the r4 binary and `teardown-stage.sh`:
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` are
  `<pinned at merge>`, with `AWAITING = True` in `test_m5_g10_pins.py`.
- `SUPERSEDED_SHA` in `teardown-stage.sh` is `3b1c5a40…`, the binary r2 left
  staged. It never names the current pin.
- After the merge, the follow-up pins PR builds `lab-m5-teardown` twice from
  the merge commit, as [M.1](#m1-build-the-r4-binary) and the M-C.0 fill
  describe:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`;
  - both builds must give the same bytes.
- That pins PR fills `TEARDOWN_SHA` in both payloads (one value) and the
  five rows from the merged bytes.
- It sets `AWAITING = False` and `G10_MERGE`, `TEARDOWN_SHA` and
  `SUPERSEDED = ('3b1c5a40…',)` in `test_m5_g10_pins.py`.
- It records the fill in the G10 gap row ("filled at `<merge>`") and in
  M-C.0 item 1 (a "**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line).
- No M-C step stages r4 before that pins PR merges.

#### M-C post-reset route (28 November, after the lab host's reset)

**Coordinator decision (28 November, under the user's delegation).** The lab
host hard-reset at 12:10:28Z, after M-C r2 stopped at M-C.4. The
m5-obs-reboot window recorded the result: [report](../reports/m5-lab02-mc-2026-11-28.md#post-reset-observation-m5-obs-reboot),
draft PR #798, evidence `m5-lab02-obs-reboot-20261128` (manifest `87eb441d…`).
The coordinator follows the default rule of
[r4 and the lab filesystem](#r4-and-the-lab-filesystem), "After a reboot
(escalation only)": r4 must refuse to remove the image unless its plan
attaches it read-only first and archives what it must. The route that
accepts losing the image is **not** taken (until the user's decision of 30
November: the [accept-loss revision](#the-accept-loss-route-of-w3pp-e4-cold)). This route replaces the resumed
M-C ([after r2](#m-c-resume-after-r2)), which needs boot `462f4777…` and the
live VMM and can no longer run. **Frozen-runbook edits:** this section, M-C.0
item 1's superseded note, and the G10 rows only.

**Accepted-boot revision (29 November, after the second power loss).** The
lab host lost power again at 17:28:26Z on 28 November, before any MC-R send
(the user confirmed that both resets were power outages). That ended boot
`a185ab02…`, which #810 had pinned in r4 and in `teardown-run.sh`, so the
pinned route could no longer run: each outage cost a full revision and pins
cycle. The coordinator started lab02 at 08:16Z on 29 November, on boot
`c1613882-bc6d-4db9-8b52-352ee9565fe3`. That boot is recorded, but it is not
accepted until a read-only observation. **Coordinator decision:** the runbook's
own rule at its start ("or a new boot has been recorded and accepted in
writing by the coordinator (then use that boot ID everywhere below)") makes
boot acceptance a recorded runtime decision. For `w3pp-e4-cold` only, r4 and
`teardown-run.sh` therefore take the accepted boot as an input, with the
SHA-256 of the written acceptance ([the accepted boot](#the-accepted-boot-of-w3pp-e4-cold)).
Nothing else in the shape changes: the read-only attach, the log check, the
forwarding replacement and the CP rows. The other shapes (`w3pp-e4`, `w5-i2`,
`w3c-f4`) and the success path keep their pinned boots and refuse an input
boot. **Frozen-runbook edits** in this revision: this section, M-C.0 item 1's
superseded note, and the G10 rows only.

**Accept-loss revision (30 November, after MC-R r2).** MC-R r2 (29
November, boot `c1613882…`, evidence `m5-lab02-mc-20261129-cold`, draft PR
#798 "MC-R r2") stopped at MC-R.4 with nothing changed on lab02. The stage
held r4 `bc5c119c…` (MC-R.3 had replaced the binary), and its plan refused
at the log check:

```
refusing: the lab XFS log holds unreplayed changes beyond the superblock
({"tail":"78163","head":"78167","state":"DIRTY","transactions":2,"superblock_items":1,"other_items":1,"first_other_item":"INO:"})
```

One inode change sat past the log's tail, so the `norecovery` view would have
missed it. Right after `losetup -d`, the plan's own release check still saw
`/dev/loop0` backing the image, so the plan also reported `releasing the
read-only lab attach failed (loop devices still hold the image:
[/dev/loop0])`. A read-only `disk-survey.sh` 20 s later showed no loop device
and no mount. The likely cause is that the kernel detaches asynchronously
([the detach timing](#loop-release-after-losetup--d-the-detach-timing)).
The runbook's rule in [r4 and the lab filesystem](#r4-and-the-lab-filesystem),
"After a reboot (escalation only)", then leaves one route: "or a separate
reviewed decision accepts losing it". The user gave that decision.

**The user's decision (recorded verbatim).** The coordinator recorded it at
2026-11-30T06:45:34Z, as item 4 of the REV_S4 approvals. Its text:

> 4. Lab-XFS image of the stuck W2″ install: ACCEPT LOSS (the user's reviewed decision, recorded by the coordinator at 2026-11-30T06:45:34Z). This answers the runbook's "r4 and the lab filesystem / After a reboot (escalation only)" clause, "or a separate reviewed decision accepts losing it".
>    Question asked (AskUserQuestion), verbatim: "The stuck W2″ install on lab02 still can't be torn down. MC-R r2 stopped at the plan step, MC-R.4, with nothing changed. When the power went out, the lab filesystem image's log held one uncommitted inode change, so a read-only mount would show a slightly stale view, and the runbook then requires a reviewed decision. Separately, a fix in the teardown tool is needed either way: it checks the loop-device release too early, before the kernel finishes detaching. What's in that image is the abandoned install's helper workspace: the leftover suspend record and the paused VM's snapshot files. Its diagnostic value is already captured, because the obs-e4 window recorded the record's size and match, both snapshot file sizes and the CPU state, and the W3″ report records the confirmed cause. Teardown deletes the image in every route, so its secrets are destroyed either way. How should the teardown treat that image?"
>    The user's answer: "Accept losing it (Recommended)". The option text: "A reviewed decision: r4 removes the 64 GiB image without mounting it or archiving from it. It still dumps and drops the database, keeps all evidence outside the image, and gets the detach-timing fix. This is the simplest r4 revision and the fastest path to the A4 reinstall."

The runbook clause it invokes, verbatim from [r4 and the lab
filesystem](#r4-and-the-lab-filesystem): "**After a reboot (escalation
only).** The image exists with no loop device and no mount, and the installer
state that lived on the lab XFS is not visible. r4 must refuse to remove the
image in that state unless its plan attaches it read-only first and archives
what it must, or a separate reviewed decision accepts losing it."

**Frozen-runbook edits** in this revision: this section, M-C.0 item 1's
superseded note, and the G10 rows only.

**Post-reboot revision (30 November, after MC-R r3).** MC-R r3 (boot
`c1613882…`, evidence `m5-lab02-mc-20261130-cold-r3`, draft PR #798 "MC-R
r3") stopped at MC-R.4 with nothing attached and no manifest. The stage held
r4 `2d7f3050…`. Every accept-loss binding passed, and then the plan refused at
r3's generic sshd check:

```
lab-m5-teardown: sshd -t: sshd -t failed: exit status 255: Missing privilege separation directory: /run/sshd
```

The checks after that line had never run on a rebooted lab02. The
coordinator asked for one revision that passes every remaining plan and
apply check there. The [post-reboot
audit](#post-reboot-audit-of-w3pp-e4-cold-30-november-after-mc-r-r3) lists
each check and its outcome, and the fixes. **Frozen-runbook edits** in this
revision: this section, M-C.0 item 1's superseded note, and the G10 rows
only.

##### The accept-loss route of `w3pp-e4-cold`

`w3pp-e4-cold` (`InstallM5W3ppColdAbandon`) now sets `ColdForm.AcceptLoss`
(`internal/m3teardown/m5_cold_loss.go`). The read-only attach route that
MC-R r2 ran (r4 `bc5c119c…`) is kept only as a record,
`InstallM5W3ppColdAttachAbandon`. The command never binds it. Its tests keep
the attach and its release check covered.

**What the route drops.** r4 never attaches, mounts, log-checks or archives
`/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`:
- no `losetup --find --show --read-only`, no `xfs_logprint -t`, no `mount`
  at plan;
- no 02q, no 09a copy, no 09b (`umount`) and no 09c (`losetup -d`) at
  apply.

The image's contents are lost by decision: the installer journal
(`service-install`, with `complete.json`), the node state (with
`revoked.json`), the forwarding journal (`service-network/462f4777…`) and the
runtime workspace (the owner `833f5705…`, its retained intent, the empty
capture and the dead jail).

**What stays as it was:**
- the CP rows, read first (`coldPreAttach`): the M-C table's open rows
  exactly, and the node `Revoked`;
- the three units never started on this boot (`coldGuard` before every
  changing step);
- the accepted boot with `ACCEPTANCE_SHA` (#814);
- the post-reboot forwarding check at plan, 00 and 03 (no `network-recover`);
- 07's verified dump, then 08's drop (**M5-H8**);
- the stage handling (MC-R.3);
- the archive of every installation path outside the image: units,
  configuration, inputs, binaries, the install tool, the CA, the forward
  home, the install journal and receipts (`/var/lib/agents-cloud-m5-install`),
  and the stage's `state/` (manifest, journal, dump, receipt). The data
  anchor holds no `lab-fs`.

**What the route binds instead:**

| Bound | Value |
| --- | --- |
| lab stack at plan | no loop device backed by the image (sysfs and `losetup -j`), nothing mounted at or below `/var/lib/agents-cloud/m5-desktop-runtime`, no persistent mount record, the data XFS one rw mount of `/dev/vdb`, and the mount point the empty root 0700 directory on the data XFS. Any other state refuses with nothing changed: `the accept-loss route removes the lab image unattached` |
| `m5.cold.accept_loss` | `image` (the path), `image_stat` (kind, device, inode, owner, mode, size 68,719,476,736 B: stat only, the image is never opened), `image_ctime_ns` and `image_mtime_ns` (a removed and re-created file has a new ctime even when the filesystem reuses its inode number, as the fake tree's overlay showed), `not_archived` (the statement that its contents are deliberately not archived, attached, mounted or read under the user's decision, quoting the clause above), and `loss_decision_sha256` (`LOSS_DECISION_SHA`). `loop_device`, `mount_options`, `lab_mount` and `xfs_log` are empty; `m5.lab_fs` is the empty mount point alone |
| image identity | the stat record, ctime and mtime re-checked before every guarded step until 09d's intent (`lossImageGuard`: `the lab image is not the planned inode`), and again by 09d before the unlink |
| 09d | only after 08 is journaled and the dump on disk is again exactly 07's record: root 0400, the recorded size and SHA-256 (`lossDumpVerified`). Otherwise `the database dump is not verified` or `is not the verified 07 dump`, with the image kept and no 09d intent |
| forwarding | the forwarding journal is in the image, so the check takes the recorded pre-preparation state from the reviewed service plan instead: `serviceinstall.VerifyIPv4ForwardingNotPreparedAfterRebootFromPlan` over `/etc/agents-cloud-input/service-plan.json` (its bytes pinned by the `ServicePlanPrefix` shape rule). Its rules: `network.json` binds the plan's digest and data directory; the plan's `forwarding.before` is of boot `462f4777…`; no `service-network` is visible at the data directory (the empty mount point); and the live IPv4 settings and interface names equal that `before` |
| install binding | `complete.json` is in the image, so every installed file is bound to the bytes the same plan fixes (`serviceinstall.TeardownLayoutOf`, the CKP-02 planner's view; `TestTeardownLayoutAgreesWithReplay` pins it to replay). Each file is bound with its mode. `node.json` and `preflight.json` are re-derived from their pinned sources in `/etc/agents-cloud-input` (`DeriveTeardownFile`). The ticket must be present, and is not hashed. The release root, `helper.json` and the three units are bound as before |
| drain | the workspace is in the image, so plan and 03 run only the runtime half of the drain (`serviceinstall.VerifyForwardingRuntimeResidueAbsent`: no process in the runtime cgroups, no owned namespace), with the full network absence |
| node | `m5.revoked_node_exit` `never-started-after-reboot`, **`m5.revoked_marker` false**: `revoked.json` is in the image, and the CP's `Revoked` row carries the revocation |
| abandon | `m5.abandon` binds the rows and the two drain exemptions; `owner_inventory_sha256` is empty, with no `accepted_special_files` and no `verified_not_copied`. The intent's 2451 B and the state's 14,749 B are record values only |
| receipt | `m5.lab_fs_unmounted` and `m5.loop_detached` false (nothing was mounted or attached), `image_removed` true, `m5.lab_fs_archive.not_archived` the image with the statement and the decision digest, `m5.cold` equal to the plan's |

**M5-H9 and the `m-c` purge binding.** This route's receipt is not the one
the M-C.0 M5-H9 item above expects ("the owner at `lab-fs/workspace/fleet/…`"):
`lab_fs_unmounted` and `loop_detached` are false, 06 records no settled lab
tree, 09a records `not_archived`, and the data anchor holds no `lab-fs`.
`internal/m5purge`'s `derive` refuses such a receipt today (it requires both
flags true, a settled lab tree and a 09a copy), and it has no `m-c` binding
yet. Nothing in MC-R reads `m5purge`, so MC-R does not wait for it. The `m-c`
binding PR (step 0b, after M-C.7) must bind this receipt shape: no lab-fs
secrets to purge (they went with the image), the secrets archived outside
the image still purged. **Status (30 November):** bound by the m-c binding
PR, from MC-R r4's receipt
([M5-H9 for M-C](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss)).

**The input `LOSS_DECISION_SHA`.**
- `teardown-run.sh` with `ABANDON=w3pp-e4-cold` needs `LOSS_DECISION_SHA=<64
  hex>` on plan and apply, besides `ACCEPTED_BOOT` and `ACCEPTANCE_SHA`. It
  passes `--loss-decision-sha256 <LOSS_DECISION_SHA>` to the tool. Without
  `ABANDON` it refuses all three values.
- `lab-m5-teardown` requires `--loss-decision-sha256` for plan and apply of
  the bound shape, and refuses it everywhere else.
- `m3teardown.AcceptLoss` refuses a value that is not 64 lowercase hex
  digits, a second different value, and every shape without the route: the
  success path, `w3pp-e4`, `w5-i2`, `w3c-f4` and the attach record.
- Plan binds it in `m5.cold.accept_loss.loss_decision_sha256`. Apply refuses
  unless its input equals the manifest's (`manifest M5 binding differs`), and
  refuses without one before any step.
- **Recording the decision.** The coordinator copies item 4 above verbatim
  into `loss-decision.txt` in the window's evidence directory, and records
  `shasum -a 256 loss-decision.txt` in the evidence manifest. That value is
  `LOSS_DECISION_SHA` at MC-R.4 and MC-R.6. The file is never edited after
  its digest is taken. It holds no secret, so it is not under `private/`.
- **The boot acceptance file.** A window's `boot-acceptance.txt` names that
  window's own `observe-state.sh` observation and its time. A new window
  writes a new acceptance file, with a new digest. MC-R r2's acceptance
  (`1c8a50b6…`) is not reused. The coordinator decides whether to accept
  the then-current boot.

##### Loop release after `losetup -d`: the detach timing

Every r4 check that a loop device has gone after `losetup -d` now polls
before it judges: up to 10 s (`loopReleaseWait`, every 250 ms). This applies
to the attach route's release (`coldRelease`) and to 09c (`stepLabDetach`)
in every shape. The check itself stays strict: a device still backed by the
image when the wait ends refuses as before (`still holds the image`, or
`releasing the read-only lab attach failed`).

The kernel behaviour, re-read by the #816 review in the mainline v6.8 loop
driver (`drivers/block/loop.c`; lab02 runs Ubuntu's `6.8.0-151`, whose
patches were **not** re-read): when `LOOP_CLR_FD` finds another opener of the
device (`disk_openers > 1`: udev's probe of the change event, a `blkid`),
`loop_clr_fd` only sets `LO_FLAGS_AUTOCLEAR` and returns 0. The detach then
runs in that opener's last close: `lo_release` calls `__loop_clr_fd`, which
removes the sysfs `loop/` attributes. Mainline v6.8 runs it in that close
itself, not on a workqueue: "loop: make autoclear operation asynchronous"
is in none of the v5.16–v5.19 or v6.8 releases. Until that close, sysfs
`backing_file` and `losetup -j` still name the image. The cause of MC-R r2's
observation is **inferred** from that, and from the disk survey 20 s later.

A real-kernel probe on the Mac's Colima (one privileged `ubuntu:24.04`
container, `--memory 3g`, kernel `6.8.0-100-generic`; lab02 runs
`6.8.0-151`) showed the delay:
- with no other opener, `losetup -d` returned 0 while sysfs `backing_file`
  still named the image right after (`losetup -j` was already empty), and the
  device was gone at the first 10 ms poll;
- with the device held open by another descriptor, both still named the
  image 1 s later, and the device went within 10 ms of that descriptor's
  close.

r4's `LabFS` reads sysfs, so a check made at once can see the device that
MC-R r2 saw.

Tests: `TestLoopReleaseWaitsForTheKernel` (09c and the plan's release, each
with the device gone only after five more reads, pass; a device that never
goes still refuses; with the wait set to 0 the plan's release refuses as
MC-R r2's did) and `TestAwaitLoopRelease`.

**Steps of the accept-loss route** (replacing the changed rows of MC-R.0–MC-R.7
below; the others stand):

| # | Change | Pass |
| --- | --- | --- |
| MC-R.0 | this PR merged after its review (#816, merge `5f53623f`), then its pins PR (below) | `TEARDOWN_SHA` the new pin in both payloads: `2d7f3050…`, filled from `5f53623f` (built twice, identical); `SUPERSEDED_SHA` `3b1c5a40… 853f12d1… bc5c119c…` |
| MC-R.1 | as before, with a **new** `boot-acceptance.txt` naming this window's own observation; plus `loss-decision.txt` and its SHA-256 | as before; `===LOOP-DEVICES` empty and the lab XFS not mounted; the decision file is item 4 verbatim, with its digest recorded |
| MC-R.3 | `teardown-stage.sh WHAT=replace`, `upload.py`, `WHAT=binary` | `removed superseded bc5c119c…` (what MC-R r2's MC-R.3 staged), then `teardown_r4_stage_replace_done`; binary pin `OK` |
| MC-R.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w3pp-e4-cold ACCEPTED_BOOT=… ACCEPTANCE_SHA=… LOSS_DECISION_SHA=…` | the allowlist names the `ACCEPT-LOSS route`, `NO losetup, mount or log check`, `09a-lab-fs-archive: NOT ARCHIVED` and `09b-lab-fs-unmount and 09c-loop-detach: none`. The plan JSON has `m5.cold.accept_loss` with `image_stat` (size 68,719,476,736, the image's inode) and `loss_decision_sha256` equal to the recorded digest; an empty `loop_device`, `mount_options` and `xfs_log`; `m5.revoked_marker` false. **Nothing is attached**: a read-only `disk-survey.sh` after it shows no loop device and no mount |
| MC-R.5 | M5-H6(h) as before, and the coordinator also checks `m5.cold.accept_loss.loss_decision_sha256` against `shasum -a 256 loss-decision.txt` | a digest that differs: stop |
| MC-R.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w3pp-e4-cold ACCEPTED_BOOT=… ACCEPTANCE_SHA=… LOSS_DECISION_SHA=…` | `lab_fs_unmounted` and `loop_detached` false, `image_removed` true, freed bytes ≥ image − 256 MiB, `m5.lab_fs_archive.not_archived` the image; database dropped after the dump (M5-H8) |
| MC-R.7 | as before | the anchors as before but with **no** `lab-fs` in `/var/lib/agents-cloud/.recovery-m5-20261127`; the dump readable; the parent comparison equal |

**Stops of the accept-loss route** (new or changed rows; the rest of the
MC-R table stands):

| Where | State left | What to do |
| --- | --- | --- |
| `teardown-run.sh` refuses `LOSS_DECISION_SHA`, or the tool refuses `--loss-decision-sha256` | nothing changed (before the binary or any host access) | stop; report the printed value. Never retype it: it comes from the evidence manifest |
| MC-R.4 refuses: `removes the lab image unattached` (a loop device, a mount, an fstab line), the mount point, the image's size or owner, the service plan (`not the installation's`, a file `not the bytes the service plan fixes`, `pinned source`), the forwarding check (`plan's recorded pre-preparation state`), `runtime residue` | the stage only; nothing attached or mounted | stop and escalate; report the printed value. Never attach, mount or replay anything to fit |
| 00–09d refuse `the lab image is not the planned inode` | the steps journaled before it; the image not removed (09d removes only the planned inode) | stop and escalate: something replaced or changed the image after plan |
| 09d refuses `the database dump is not verified` or `is not the verified 07 dump` | the database dropped (08), the dump file not the recorded one, the image kept | stop and escalate. Never rerun apply until the coordinator decides |
| `manifest M5 binding differs` at apply (a manifest of the attach route, another decision digest) | nothing changed | stop; the manifest and its inputs must match |
| any refusal at 09c or in the attach record's release after the 10 s wait | as before | as before: the device did not go within the bounded wait, a real refusal |

**Tests (accept-loss revision):**
- `internal/m3teardown`, fake tree (`m5_cold_loss_linux_test.go`):
  - `TestM5W3ppColdLossEndToEnd`. Plan binds the image by stat with the
    statement and the digest, and attaches, mounts and reads nothing. Apply
    runs no 02q, 09b or 09c and records 09a as not archived. It archives every
    entry outside the image, drops the database after the dump, and removes
    the image and both directories. The image's tree is unchanged, and a
    re-run is a no-op;
  - `TestM5W3ppColdLossPlanRefuses` (each with no attach, no mount, no
    manifest): the missing decision, the boot, a unit, a row, the node, a
    loop, a mount, an fstab line, the mount point, the data XFS, the image,
    the forwarding check, the residue, the plan's digest or data directory, a
    drifted file, a mode, a missing planned file, a drifted derived file,
    a derived file's pin or source, and `helper.json`;
  - `TestM5W3ppColdLossApplyRefuses`. These refuse with the database kept
    and the image present: a replaced (on a reused inode number too),
    removed, chmodded, chmodded-and-back or written image (also after 07,
    before 08, and on a resume after 09d's intent); a loop; a mount; a written mount point; a started unit;
    the forwarding; a new row; the residue at 03; no decision; another
    decision. At 09d, these refuse with the image kept and no 09d intent: no
    07 record, a replaced or missing dump, no 08 record. A tampered manifest
    refuses: the digest, the statement, the inode, the ctime (at 00's guard), no loss binding, a loop
    device, the marker, an owner subtree, a lab inventory. A crash after the
    unlink resumes. A `lab-fs` directory in the data anchor refuses at 09a;
- values (`m5_cold_loss_values_test.go`): `TestAcceptLoss` (every other shape
  refuses the input, the attach record included), `TestLossConsistent` (every
  bound field), `TestM5CheckLossStack`, `TestLossDescription` and
  `TestLossStatementQuotesTheRunbook`;
- `internal/serviceinstall` (`TestForwardingNotPreparedFromPlan`,
  `TestReadTeardownPlanRefusesAnUnprotectedFile`);
- `cmd/lab-m5-teardown` (`TestAcceptedBootArguments`) and `scripts/lab`
  (`test_m5_lab02_teardown.py`): `LOSS_DECISION_SHA` and
  `--loss-decision-sha256` are required, anchored and refused outside the
  shape;
- `internal/hostpath` (`TestHostPathInventoryGuard`) passes again. On the base
  it failed on `m5_host_linux.go`'s sysfs reads of the loop device, whose
  name could come from `losetup`'s output (#814's read-only attach). `LabFS`
  now builds those paths from the `/sys/block` readdir entry whose `/dev/`
  name is the device (the path use classified after reading it), not from
  the device string; the guard is unchanged.

- Code mutations (the new and changed lines of `internal/m3teardown`,
  `internal/serviceinstall` and `cmd/lab-m5-teardown`; the scoped tests,
  `TMPDIR=/root/tmp`): **68 behavioural mutants, 60 killed, 8 equivalent.**
  - Eleven mutants that first failed to build were rewritten as behavioural
    ones.
  - Four survivors were killed by tests added for them: 09a with a foreign
    `lab-fs`, 09d's identity check on a resume after its intent, a drifted
    derived file, and the plan read from an unprotected path.
  - The eight equivalent survivors are redundant checks:
    - two re-checks within plan (the mount point's inventory, the image's
      identity) of what `coldLossPlan` has just bound;
    - plan's data-XFS check, which `m5CheckLossStack` repeats;
    - `lossConsistent`'s empty-decision check (`coldBootAccepted` refuses
      first);
    - the stat and mtime comparisons (a ctime change covers them);
    - a missing 07 record (the dump-file check then refuses on the zero
      record);
    - the helper digest of the loss install binding (the same file read
      twice).
  - The first mutant pass also exposed a fixture fault: under
    `TMPDIR=/root/tmp` a re-created image reused the inode number, so the
    image identity now binds the ctime and mtime too.
- Review mutation pass (#816 review, 30 November; the merge with the base,
  `TMPDIR=/root/tmp`): 47 behavioural mutants of their own, 39 killed at
  first. Three survivors were real test gaps, and the review added tests for
  them, which kill all three:
  - 09d with the dump's bytes changed at the same size: only the SHA-256
    comparison catches it;
  - 09d with the dump no longer root 0400;
  - `TestM5W3ppColdLossUnrelatedLoopOnReceiptDevice`: the receipt's
    `/dev/loop0` backed by another file on the run boot. Apply completes,
    because only a device backed by the image refuses, at 09d and in
    `m5Finish`. A stricter check there would refuse after the image is gone.

  The other five survivors are redundant: the two 09c release predicates,
  each covered by the other, and `m5Finish` and 09d's `LoopBacking == image`,
  which `LoopsForImage` covers (sysfs lists the bound device too). The fifth
  is plan's re-check of the image identity, already listed above.

**Pins (accept-loss revision, 30 November).** This revision changes the r4
binary and both payloads:
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` are
  `<pinned at merge>`, with `AWAITING = True` in `test_m5_g10_pins.py`.
- `SUPERSEDED_SHA` becomes `3b1c5a40… 853f12d1… bc5c119c…`, and `SUPERSEDED`
  in `test_m5_g10_pins.py` is the same three values. The stage holds
  `bc5c119c…` (MC-R r2's MC-R.3), and MC-R.3's `WHAT=replace` removes it.
- After this PR merges, the follow-up pins PR builds `lab-m5-teardown`
  **twice from the merge commit**, as for #815:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host, once per build;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`, each
    container removed;
  - both builds must give the same bytes; a difference is a stop.
- That pins PR:
  - fills `TEARDOWN_SHA` in both payloads (one value) and the five G10 rows;
  - sets `AWAITING = False` with `G10_MERGE` and `TEARDOWN_SHA` in
    `test_m5_g10_pins.py`, keeping the three `SUPERSEDED`;
  - records the fill in the G10 gap row ("filled at `<merge>`") and in M-C.0
    item 1, as a "**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line.
- No MC-R step stages r4 before that pins PR merges.
- **Filled (pins PR after #816):** from #816's merge `5f53623f`,
  `TEARDOWN_SHA` `2d7f3050…` (built twice, identical; M-C.0 item 1), the
  five G10 rows, and `AWAITING = False` with `G10_MERGE` `5f53623f`.
  `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1… bc5c119c…`.

**Why a new shape.** `w3pp-e4` binds the boot `462f4777…`, the live paused
VMM 5890 with its network, the lab XFS mounted `rw,prjquota` on the data-fs
loop device, the network unit `active/exited` and the same-boot forwarding
journal. After the reset, on boot `a185ab02-cb3d-4dd0-a176-66f6d902332f`:
- the CP is up (`NRestarts=1`), and its database (on the root ext4) has
  exactly M-C r2's rows, with no new row (`holds-a`);
- the node `0eabb6ed…` is `Revoked` (M5-H7 at M-C r2, 08:31:02Z; spent);
- the node, helper and network units are `inactive/dead` and never started
  on this boot (`nj-a`: no journal line, no exec record), so no reboot
  inventory ran, and `ip_forward` is the boot default 0;
- the VMM is gone, with its namespace, table and host link;
- no loop device holds `workspace.xfs` (68,719,476,736 B, fully allocated),
  and the lab XFS is not mounted, so the intent, the capture directory and
  the jail are not visible.

Every `w3pp-e4` binding that names the old boot or the live VMM refuses here.
The image still holds the installer journal, the node state, the forwarding
journal and the abandoned owner, so r4 may remove it only after archiving
them from a read-only attach.

**What `w3pp-e4-cold` binds.** The same r4 binary with `--abandon
w3pp-e4-cold` binds `m3teardown.CurrentM5Abandon` = `InstallM5W3ppColdAbandon`
(`internal/m3teardown/m5_cold.go`, `m5_abandon.go` `w3ppColdAbandon`).
`InstallM5W3ppAbandon` (`w3pp-e4`) is now a record, like M-A's and M-B's
shapes. Every `w3pp-e4` value in the [M-C table](#m-c-abandon-teardown-of-the-w3-stuck-installation-r4-abandon-mode-w3pp-e4-27-november)
is unchanged, except these:

| Bound | Value |
| --- | --- |
| boot | the teardown runs only on **the boot the coordinator accepted in writing at MC-R.1** (`ACCEPTED_BOOT`, with `ACCEPTANCE_SHA`: [the accepted boot](#the-accepted-boot-of-w3pp-e4-cold)). The boot binds plan, every guard, and the manifest's and receipt's `boot_id`; the manifest also records `m5.cold.boot_acceptance_sha256`. A retired boot is never accepted: `d7a1d856…`, `462f4777…`, or `a185ab02…` (the first post-reset boot, ended by the power loss of 28 November 17:28:26Z). Every installation record keeps `462f4777…`: the data-fs receipt, the forwarding journal `service-network/462f4777…`, the suspend command |
| control plane | the M-C table's open rows exactly (`expectedAbandonCP` is `w3pp-e4`'s), read **before anything is attached**, and again by the plan's abandon check and at 00 and 06; `OPEN-HOLDS` `1 3584 10944 0 0 0`; `w3ppAbandonTransition`; the node `Revoked` |
| units | `agents-cloud-node`, `-helper` and `-network` each `inactive/dead`, `MainPID=0`, and with no exec record on this boot (`Result=success`, `NRestarts=0`, no exec code, status, PID or start time: `neverStarted`). The guard re-checks this before every changing step (`coldGuard`). r4 never starts them; its stops of inactive units at 01, 02 and 04 are no-ops |
| node | `m5.revoked_node_exit` `never-started-after-reboot`, `m5.revoked_marker` true: #472's `revoked.json` in the node state, read on the read-only mount |
| helper close | `m5.helper_close` `never-started-after-reboot`: no other form is accepted |
| live VMM | none bound. The process guard, the full network absence (no `ac*` namespace, no firewall rule) and the idle jail probe (sockets connect-refused, no holder) hold from plan on, as for `w3c-f4` and `w5-i2` |
| lab attach | **plan attaches the image read-only itself**, after the CP rows and units passed. It first requires no loop device for the image, nothing mounted at or below `/var/lib/agents-cloud/m5-desktop-runtime`, no persistent mount record, and the mount point to be the empty root 0700 directory on the data XFS. Then `losetup --find --show --read-only workspace.xfs` (sysfs `ro` must be 1, the only loop device backed by the image), `xfs_logprint -t` on the device, then `mount -t xfs -o ro,norecovery,nodev,nosuid,noexec <loop> /var/lib/agents-cloud/m5-desktop-runtime` (exactly one mount there, `ro` in both option sets, `norecovery`). The plan binds the device, the mount ID, the options, the data XFS mount of this boot (`/dev/vdb`, its mount ID and device) and the mount point as `m5.cold`; apply re-checks them before every step until 09b and 09c |
| log | `m5.cold.xfs_log`: every item `xfs_logprint` lists between the log's tail and head must be a superblock buffer (`other_items` 0). Otherwise plan refuses (see "XFS" below) |
| release | **every refusal after `losetup` unmounts and detaches again** (`coldRelease`), so a failed plan leaves no loop device and no mount. If the release itself fails, the refusal says so: `releasing the read-only lab attach failed … coordinator review` |
| contents | as `w3pp-e4`, on the read-only mount: the fleet exactly the owner and its route; the two launch records; the retained intent, **exactly 2451 B**, decoding field for field to the CP's `suspend_command`; the capture directory, empty; the jail's `checkpoint-1189de3d…-memory.bin` exactly 536,870,912 B and `checkpoint-1189de3d…-state.bin` **exactly 14,749 B** (M-C r2 `susp-a`), each owned 200000:200000; nothing else naming the checkpoint or the suspend; no quarantine directory |
| specials | the stopped jail's set, idle. The jailer made `dev/userfaultfd` on the installation boot, with that boot's dynamic misc minor, which this boot's `/proc/misc` cannot vouch for. It is admitted as the product's reboot inventory admits it: major 10, any minor (`internal/hostruntime/reboot_nonregular.go:55-56`, `observed_dynamic_minor_unverified`). The manifest binds the exact node, and the `nodev` mount makes it inert |
| forwarding | no held-network exemption (#802 applies only with a live VMM) and no `network-recover`; the post-reboot rule below, at plan, 00 and 03. Its live snapshot is bound as `m5.cold.forwarding_not_prepared_this_boot`, and every later guarded step compares it |
| drain | the workspace without `fleet/833f5705…` and `fleet/833f5705….json`, as `w3pp-e4`. The pool records may hold exactly the one unreleased allocation `833f57058976630f998b5fa73aa01e71` (the dead session's claim: the helper that would release it never ran). Its kernel objects died with the old boot: the network absence, the forwarding snapshot's interface set and the runtime half of the drain prove it |
| archive | the `w3pp-e4` archive set: every file of the lab filesystem byte for byte; the jail's two disks, its 512 MiB memory and the candidate's two images verified in place; the specials listed, not copied. **No 02q:** nothing on the read-only filesystem is renamed, so the owner is archived at its workspace path, `lab-fs/workspace/fleet/833f5705…/` |
| decisions | plan accepts only `--revocation revoked --database drop` (binary and payload) |

##### The accepted boot of `w3pp-e4-cold`

The shape pins no boot (`ColdForm` has no boot field). The boot is the
coordinator's written acceptance of lab02's then-current boot, recorded at
MC-R.1. It is given to both actions:
- `teardown-run.sh` needs `ACCEPTED_BOOT=<uuid> ACCEPTANCE_SHA=<64 hex>` with
  `ABANDON=w3pp-e4-cold`, for plan **and** apply.
- It refuses unless `ACCEPTED_BOOT` is a canonical boot UUID (lowercase
  8-4-4-4-12, version 4 with the RFC 4122 variant: the kernel's `boot_id`
  form). It also refuses a value in its `RETIRED_BOOTS`, an `ACCEPTANCE_SHA`
  that is not 64 lowercase hex digits, and a lab02 that is not on
  `ACCEPTED_BOOT`. Then it execs the tool with `--boot-id <ACCEPTED_BOOT>
  --abandon w3pp-e4-cold --accepted-boot-id <ACCEPTED_BOOT>
  --boot-acceptance-sha256 <ACCEPTANCE_SHA>`; apply gets the last three after
  `--manifest-sha256`.
- Without `ABANDON`, `ACCEPTED_BOOT` or `ACCEPTANCE_SHA` refuses: the
  success path keeps `BOOT=462f4777…`. Every other `ABANDON` value refuses
  as before.
- `lab-m5-teardown` takes `--accepted-boot-id` and `--boot-acceptance-sha256`
  together, only with `--abandon w3pp-e4-cold`, and only for plan and apply.
  Both are required there. `m3teardown.AcceptBoot` repeats the payload's
  checks (`retiredBoots` equals `RETIRED_BOOTS`,
  `TestRetiredBootsEqualThePayload`) and also refuses the installation boot.
  It refuses every shape without a cold form: the success path, `w3pp-e4`,
  `w5-i2` and `w3c-f4` each run on their pinned boot.
- Plan refuses unless the live boot is the accepted one. It binds
  `m5.cold.boot_id` (also the manifest's `boot_id`) and
  `m5.cold.boot_acceptance_sha256`. The coordinator's M5-H6(h) go-ahead names
  the `manifest_sha256`, so it also covers the boot and its acceptance.
- Apply refuses before any step unless its `--accepted-boot-id` and
  `--boot-acceptance-sha256` equal the manifest's
  (`manifest is not bound to this teardown`, or `manifest M5 binding
  differs`).
- 00 and 03 re-check the live boot, as every guarded step does (`refusing
  boot … teardown is bound to boot <accepted> only`).

**Recording the acceptance (MC-R.1).** After the read-only observations show
the boot, the coordinator writes the acceptance as a text file in the
window's evidence directory, `boot-acceptance.txt`. It names the boot ID in
full, the observation it rests on (the `observe-state.sh` output and its
time), and the words "accepted in writing by the coordinator". The operator
records `shasum -a 256 boot-acceptance.txt` in the evidence manifest. That
value is `ACCEPTANCE_SHA` at MC-R.4 and MC-R.6. The file is never edited
after its digest is taken; a new acceptance is a new file with a new digest.
It holds no secret, so it is not under `private/`.

**A boot change, by phase:**
- **Before MC-R.4 passes** (MC-R.1 to a refused or unrun MC-R.4): stop. No
  plan wrote a manifest, and a refused plan released its attach. The
  coordinator may accept the new boot in a new window from MC-R.1, with a new
  acceptance file. No r4 revision and no pins PR: that is what this revision
  buys. The phase is the stage's state, not the step's outcome: this case
  holds only while the stage's `state/` holds at most the plan's empty
  lock. In the new window, if an earlier MC-R.3 already staged the pinned
  binary, `WHAT=replace` ends with `the stage already holds the pinned
  binary: send WHAT=binary`. It prints that only after it has checked that
  the stage is unused, so that refusal is MC-R.3's replace pass: skip
  `upload.py` and send `WHAT=binary`, which re-checks the pin.
- **After MC-R.4 wrote its manifest** (plan pending, or MC-R.5 given but
  MC-R.6 not started), or a power loss during MC-R.4 left any
  `state/manifest.json`, complete or not (plan writes it in place): stop and
  escalate. The manifest binds the old boot, so
  apply refuses on any other. The stage is used: `plan` is one-run, and
  `WHAT=replace` refuses a stage with a manifest. Replanning needs a reviewed
  decision about that stage, outside this route.
- **After MC-R.6 starts**: an escalation, as before. Every guarded step
  refuses on the new boot, and the steps already journaled are on record.

**XFS: why `ro,norecovery`, and the log check.** XFS semantics, observed on
the kernel by `TestColdAttachOnTheKernel` (Colima, kernel `6.8.0-100-generic`,
xfsprogs 6.13):
- A read-only loop device cannot have its log replayed. The lab XFS was
  mounted when the host reset, so its log has no unmount record (`DIRTY`).
  A read-only mount with recovery refuses on that device; with `norecovery`
  it mounts.
- `norecovery` writes nothing, clean log or dirty: the image's SHA-256 was
  equal before the attach and after the reads, the release and the detach,
  in all three variants.
- No quota option is given. The kernel mounts the read-only device without
  one (it showed `noquota`), and r4 reads no quota report on this mount: F.2
  never ran for this install, and the project goes with the image.
- **The `norecovery` view lacks what only the unreplayed log holds.** A file
  written after the last write-back was missing from it. So plan reads the
  log first (`xfs_logprint -t`, which only reads) and admits it only if every
  logged item between tail and head is a superblock buffer:
  - an idle XFS covers its log, and lab02's lab XFS was idle for hours when
    the host reset: the node agent stopped at 08:31Z, and no CP command
    followed;
  - after a freeze, the kernel test saw exactly two superblock-only
    transactions past the tail (`covered`);
  - after an unwritten-back change, it saw inode, AGI, AGF and data buffers
    (`uncovered`, refused).
- `nodev,nosuid,noexec`: nothing on the image can be executed or opened as a
  device. The stale API socket refuses a connection (`ECONNREFUSED`, the idle
  probe's answer), and a write, create, chmod or rename returns `EROFS`.

**Forwarding after the reboot: the rule and its source.** The owned
forwarding preparation is per boot:
- The network unit (`agents-cloud-network.service`, static, `Before=` the
  helper: `internal/serviceinstall/forwarding.go` `networkUnit`) runs
  `network-prepare`. It writes `service-network/<boot>/intent.json`, enables
  forwarding, and writes `complete.json` (`networkTransaction`, the
  `os.IsNotExist(dir)` branch).
- The same-boot check (`VerifyIPv4ForwardingPrepared` →
  `verifyForwardingJournal`) needs `service-network/<this boot>`.
- `network-recover` (`RecoverIPv4Forwarding`) returns `ErrRecoveryRequired`
  when this boot has no journal directory (`networkTransaction`: `recover`
  and `os.IsNotExist(dir)`).
- After a reboot on which the unit never ran, neither check can hold, and
  none may be made to: starting the unit would enable forwarding and need
  to write on the read-only lab filesystem.

r4 therefore runs `serviceinstall.VerifyIPv4ForwardingNotPreparedAfterReboot`
(`forwarding_teardown.go`, read-only: no lock, no file, no sysctl write). It
requires all of these:
1. the live boot is not the installation boot `462f4777…`;
2. `service-network` (root 0700) holds exactly the directory
   `462f4777…/`: none for this boot, none other;
3. that directory holds exactly `intent.json` and `complete.json`, with no
   rollback record. Both bind the installed `network.json`'s digest, and
   `complete.json`'s `after` is `forwardingTarget(before)` of boot
   `462f4777…`;
4. the live snapshot equals that `before` (the state `restoreForwarding`
   restores, its last comparison at `forwarding.go:363`) in every IPv4
   setting, `ip_forward` included, and in the set of interface names.
   The boot ID, kernel release, namespace identity and interface indexes
   are per-boot identities: they are taken from the live snapshot, which
   plan binds and every later step compares.

The first differing object is named. 03 records the snapshot and the
unchanged journal and runs no `network-recover`; the receipt's
`forwarding_snapshot` is that snapshot.

**What apply does** (the [M.2–M.6 steps](#m2m6-run) with these changes):
- 00: the guard, the post-reboot forwarding check equal to the plan, the CP
  rows equal to the plan, the read-only lab inventory equal to the plan;
- 01, 02, 04: each unit is already inactive, so no `systemctl stop` runs;
  the stop records follow as usual (helper close `never-started-after-reboot`);
- no 02q;
- 03: as above, plus the runtime drain without the owner and its route
  with the dead claim recorded
  (`serviceinstall.VerifyForwardingRuntimeDrainedExceptHeld`, read-only), and
  the network absence;
- 05: the CP stops;
- 06: the settled inventory, equal to the plan's (a read-only filesystem
  does not change);
- 07: the dump; 09: the anchors; 09a: the archive from the read-only mount;
- 08: the drop (M5-H8);
- 09b: `umount` of the read-only mount (the bound mount ID); 09c: `losetup -d`
  of the bound device after checking its backing file; 09d: unlink of the
  image (the data XFS must get its 64 GiB back); 09e: the two directories;
- then the archive steps, units and accounts as in M-C.

| # | Action | Pass |
| --- | --- | --- |
| MC-R.0 | Before the window (no lab access): this PR merged after its review, then its pins PR merged (below). M-C.0 item 4 holds. Items 2 and 3 are replaced: `observe-suspend.sh` cannot see the unmounted lab filesystem, so the plan's own read-only checks bind those six lines' values (the intent's 2451 B and command, no receipt, the empty capture, the jail's two outputs, no artifact), and MC-R.1 binds the boot | `TEARDOWN_SHA` = `bc5c119c…` (the accepted-boot pins PR's value, from #814's merge `c2bafee3`; #812's `853f12d1…` from #810's merge `6af00a44` is superseded) in both payloads; `SUPERSEDED_SHA` `3b1c5a40… 853f12d1…` |
| MC-R.1 | A (every pre-check, **A.P under M5-H5**: the user's extended lab01 approval), A.G drain, `parent-before.json`. Read-only `observe-state.sh`, `observe-holds.sh MACHINE=18e16529… DB=ac_m5_4a3825f4b439`, `observe-runtime.sh OPERATION=7faf37bd…`, `observe-service-cgroups.sh`, `node-journal.sh` (this boot) and `disk-survey.sh`. **The coordinator's written review and acceptance of lab02's then-current boot**, recorded as `boot-acceptance.txt` in the window's evidence, and its SHA-256 ([recording the acceptance](#the-accepted-boot-of-w3pp-e4-cold)). These are `ACCEPTED_BOOT` and `ACCEPTANCE_SHA` below | one boot in every output: a canonical UUID that is none of `d7a1d856…`, `462f4777…`, `a185ab02…` (lab02 has been on `c1613882…` since 08:16Z on 29 November, recorded and pending this acceptance); the acceptance file names exactly that boot, and its digest is recorded; holds and rows exactly the M-C table (`OPEN-HOLDS` `1 3584 10944 0 0 0`, no new row); CP `active/running`; node, helper and network `inactive/dead`, never started (no journal line, empty timestamps, `NRestarts=0`); `vmm_processes=0`, `kvm_holders=0`, no `ac-` namespace; `ip_forward` 0; `===LOOP-DEVICES` empty, the lab XFS not mounted, `workspace.xfs` 68,719,476,736 B present; no `m5-delivery-*`, `m5-handoff-*` or `m5-g4-fault`; the written acceptance. Anything else: stop |
| MC-R.2 | **No revoke, no tunnel, no CP API call.** M5-H7 is spent: the node is `Revoked`. `lsof` on the Mac | `lsof_exit=1`; 0 established SSH sessions; `/run/user/999` absent (`observe-state.sh`) |
| MC-R.3 | [M.2](#m2m6-run) staging on the existing stage `m5-teardown-20261127`: `teardown-stage.sh WHAT=replace`, `upload.py` of the pinned binary, `WHAT=binary` | `removed superseded 3b1c5a40…` (if the reset kept it) and `teardown_r4_stage_replace_done`; binary pin `OK`, root 0500, single link |
| MC-R.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w3pp-e4-cold ACCEPTED_BOOT=<MC-R.1's boot> ACCEPTANCE_SHA=<MC-R.1's digest>` | the allowlist names `ABANDON w3pp-e4-cold`, its post-reset form line with "the coordinator-accepted boot `<boot>` (written acceptance sha256 `<digest>`)" and the retired boots, `boot <boot> (installed on boot 462f4777…; post-reset form)` and step 03 "no network-recover". The plan JSON has: `m5.cold` with `boot_id` the accepted boot, `boot_acceptance_sha256` MC-R.1's digest, `installation_boot_id` `462f4777…`, a `/dev/loopN` `loop_device`, `mount_options` `ro,norecovery,nodev,nosuid,noexec`, `lab_mount` (`ro`, `norecovery`, that device), `data_mount` `/dev/vdb`, `xfs_log` with `other_items` 0, `forwarding_not_prepared_this_boot` with this boot's `boot_id` and `ip_forward` 0, the three units' empty exec records, and `dead_pool_claim_recorded` `833f5705…`; `m5.abandon` as the M-C table (open rows, the two exempted entries, `accepted_special_files` with `dev/userfaultfd` `10:<minor>`, `verified_not_copied`); `m5.revoked_node_exit` `never-started-after-reboot`, `m5.revoked_marker` true, no `m5.live_vmm`. The image stays attached read-only, bound. **A refusal names the first difference: stop. The plan released its attach: a read-only `disk-survey.sh` shows no loop device and no mount** |
| MC-R.5 | **M5-H6(h)**: the coordinator names the reviewed `manifest_sha256`, after reading `m5.cold` (the log summary, `boot_id` and `boot_acceptance_sha256` included), and after checking that `boot_acceptance_sha256` equals `shasum -a 256 boot-acceptance.txt` in the window's evidence (the digest MC-R.1 recorded) and that the file names exactly `m5.cold.boot_id`. Naming the manifest covers the boot and its acceptance | written go-ahead; a digest or boot that differs: stop |
| MC-R.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w3pp-e4-cold ACCEPTED_BOOT=<MC-R.1's boot> ACCEPTANCE_SHA=<MC-R.1's digest>` (the same two values as MC-R.4) | receipt `boot_id` the accepted boot; `m5.helper_close` `never-started-after-reboot`; `m5.cold` equal to the plan's; `m5.abandon.quarantine` empty, `moved` `[]`; `lab_fs_unmounted`, `loop_detached` and `image_removed` true; freed bytes ≥ image − 256 MiB; database dropped after the dump (**M5-H8**) |
| MC-R.7 | M.6 `teardown-observe.sh` (read-only), `parent-after.json`, parent compare, close | `absent_failures=0`; the `m5-20261127` anchors root 0700, with `lab-fs/workspace/fleet/833f5705…/persistent-checkpoints/7faf37bd….suspend-intent.json`, `lab-fs/service-agent/revoked.json` and `lab-fs/service-network/462f4777…/` present; the dump readable; parent comparison equal |

**Stops (MC-R):** as [M-A's](#m-a1m-a7-run-one-window-same-boot-d7a1d856), with these:

| Where | State left | What to do |
| --- | --- | --- |
| MC-R.1 differs (another boot, a unit started or with an exec record, a new row, a VMM, a loop device or a mount of the image, the image missing) | nothing changed | stop. Never start, reset or mount anything to fit. A started helper ran the reboot inventory against whatever was visible: escalate |
| MC-R.1 boot not accepted in writing, or the acceptance file names another boot, or its digest is not recorded | nothing changed | stop before MC-R.3 |
| `teardown-run.sh` refuses `ACCEPTED_BOOT` or `ACCEPTANCE_SHA` (missing, not canonical, retired, `lab02 is not on boot`), or the tool refuses `--accepted-boot-id` | nothing changed (the refusal precedes the binary or any host access) | stop; report the printed value. Never retype the values to fit: they come from the acceptance file |
| lab02's boot changes before MC-R.4 passes (a power loss; `state/` holds at most the empty lock) | nothing changed; a refused plan released its attach | stop. A new window from MC-R.1, with a new acceptance file for the new boot. No r4 revision, no pins PR. If MC-R.3 already staged the pinned binary, `WHAT=replace`'s `send WHAT=binary` is its pass ([by phase](#the-accepted-boot-of-w3pp-e4-cold)) |
| lab02's boot changes after MC-R.4 wrote its manifest, before MC-R.6 starts | the stage holds a manifest of the old boot; the attach died with the boot | stop and escalate. Apply refuses on any other boot, and the used stage cannot be replanned or restaged (`WHAT=replace` refuses a manifest): a reviewed decision |
| MC-R.4 refuses before the attach (units, rows, `refusing boot`, a loop device or mount found, the mount point not empty) | the stage only | stop and escalate; report the printed value |
| MC-R.4 refuses after the attach (the log, the mount options, the forwarding check, the drain, the shape, the intent's bytes or size, the state output's size, a special file, `revoked.json`) | the stage only; **the plan released its attach** | stop and escalate. Confirm with a read-only `disk-survey.sh` that no loop device or mount remains. A log refusal (`unreplayed changes beyond the superblock`) means the read-only view would miss changes: a reviewed decision (for example a replay onto a copy-on-write snapshot) |
| MC-R.4 refuses with `releasing the read-only lab attach failed` | a read-only loop device or mount may remain | stop. Nothing else runs until the coordinator reviews it (`umount`, then `losetup -d` of the named device, by a reviewed send) |
| MC-R.4 passed, MC-R.5 not given | the image attached read-only, bound in the manifest | harmless: nothing can write through it. Apply re-checks the binding. A reboot before MC-R.6 ends this boot: the boot-change row after MC-R.4 (stop and escalate) |
| a power loss after MC-R.6 starts | the steps journaled before it | escalation, as before: every guarded step refuses the new boot (00 and 03 included) |
| 00–06 refuse (`never-started form`, `forwarding state changed`, `not the planned read-only mount`, `read-only lab filesystem changed`, `runtime drain verifier`) | the steps journaled before it; nothing removed; the image still attached read-only | stop and escalate; never rerun apply until the coordinator decides |
| 07 onwards | as M-A | as M-A |

**Decisions it needs** (coordinator, under the user's delegation, as M-A,
M-B and M-C):
- **M5-H5**: A.P at MC-R.1, under the user's extended lab01 approval
  (M-C r2's (a)–(f) form). The route writes the lab archive (under 1 GiB) and
  the dump, and frees 64 GiB inside lab02.
- **M5-H6(h)**: the coordinator's written go-ahead for the apply, naming the
  reviewed `manifest_sha256` (MC-R.5).
- **M5-H7: already spent** (M-C r2, 08:31:02Z). Never revoke again; no
  tunnel and no CP API call.
- **M5-H8: drop** after the verified dump (07, then 09/09a, then 08).
- **M5-H9: archive, then purge**. r4 purges nothing. The `m-c` purge binding
  (`internal/m5purge`, PR #785 step 0b) binds this route's receipt: boot
  `a185ab02…`, helper close `never-started-after-reboot`, and the owner at
  `lab-fs/workspace/fleet/…`, not in a quarantine. Then part L, then part M
  after the `REV_S4` reinstall started from fresh keys. **Superseded** (the
  m-c binding PR, 30 November) by the accept-loss paragraph "M5-H9 and the
  `m-c` purge binding" above and by MC-R r4's receipt: boot `c1613882…`, no
  `lab-fs`, the image not archived, nothing unmounted or detached, helper
  close `never-started-after-reboot`
  ([M5-H9 for M-C](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss)).
- **The boot**: the coordinator's written acceptance of lab02's then-current
  boot at MC-R.1, as a file in the window's evidence with its SHA-256,
  before anything is staged. M5-H6(h) then covers it through the manifest.

Tests:
- `internal/serviceinstall` (`TestForwardingNotPreparedAfterReboot`): the
  boot defaults pass. Each of these refuses, naming the object:
  - the installation boot itself;
  - a journal directory for this boot;
  - `ip_forward` or an interface's `forwarding` on;
  - another setting;
  - an extra or a missing interface;
  - a rollback record, or no completion;
  - another configuration, a completion that is not the target, or an
    intent of another boot;
  - another journal entry, or no installation journal;
  - an unprotected journal, or an invalid installation boot.
- `internal/m3teardown`, values: `w3pp-e4-cold` is `w3pp-e4` in every field
  but the name, the quarantine name, the live VMM and the cold form; the cold
  form's values; the binding; `neverStarted`, `coldMountOK`,
  `m5CheckColdStack`, `coldSpecials`, `coldConsistent` (every field) and the
  helper close, each with its mutants; the log parser on `xfs_logprint` 6.13
  output.
- `internal/m3teardown`, fake tree (the W3″ fixture after a reset: the tree
  inside the image, no loop device, no mount, the units never started):
  - end to end: the attach at plan; no 02q and no `network-recover`; the
    archive at the workspace path, with the disks and memory verified in
    place; the drop after the dump; unmount, detach and removal; the image's
    tree unchanged; a re-run is a no-op;
  - refusals before the attach, with nothing attached: the boot, each unit,
    a VMM, the node not revoked, a row, a loop device, a mount, the mount
    point, the data XFS, the image, `keep` or `not-reached`;
  - refusals after the attach, each followed by a full release:
    - `losetup` failing or printing no device, a writable loop, the log, the
      mount failing or `rw`;
    - the forwarding check or its boot, the drain, a namespace, a firewall
      table;
    - the intent's size, bytes or absence, a receipt, a capture file, a
      manifest, the state output's size, an output owner;
    - `revoked.json`, a journal for this boot, a quarantine, an extra fleet
      entry, a special file, a live listener;
  - a release that cannot unmount says so; a second plan after a refused one
    plans;
  - apply drift, with nothing removed: a unit started, the boot, the
    forwarding, a remount, a remount `rw`, a writable loop, a changed file,
    a new row, the drain at 03; a manifest of the pre-reset shape; a crash
    before 09b resumes.
- `TestColdAttachOnTheKernel` (the Mac's Colima only: one `--privileged`
  container, `--memory 3g`, `M5_COLD_KERNEL=1`, xfsprogs; kernel
  `6.8.0-100-generic`):
  - over a 512 MiB XFS made like data-fs's and mounted `rw,prjquota`, in
    three variants: clean; shut down after a freeze (covered); shut down
    with one change not written back (uncovered);
  - the read-only loop device's `ro` is 1, and `xfs_logprint` reads the
    log's summary (`CLEAN`, or `DIRTY` with superblock items only, or
    `DIRTY` with an inode first);
  - a recovery mount refuses on a dirty log; `coldMountOptions` mounts;
  - every file reads back; writes return `EROFS`; the socket refuses; the
    device node does not open;
  - after umount and `losetup -d`, no loop device and no mount remain, and
    the image's bytes are unchanged.
- PostgreSQL 16 (`LABCI_PG=1`, `TestAbandonQueryW3ppColdShape`): M-C r2's
  rows, with the node `Revoked`, read as the shape. A suspend receipt, a
  second checkpoint, a cold recovery, a released reservation, a resume
  attempt and a second machine each differ.
- `scripts/lab` (`test_m5_lab02_teardown.py`):
  - `teardown-run.sh` accepts `ABANDON=w3pp-e4-cold` only, and execs the
    tool with `--boot-id <ACCEPTED_BOOT>` and the two acceptance flags (plan
    and apply);
  - the accepted boot refuses the success path, and every other boot
    refuses the cold shape;
  - `w3pp-e4`, `w5-i2` and `w3c-f4` refuse.
- Accepted-boot revision (29 November):
  - `internal/m3teardown` values (`TestAcceptBoot`,
    `TestColdDescriptionNamesTheAcceptance`, `TestColdConsistent`,
    `TestRetiredBootsEqualThePayload`):
    - an accepted boot passes and is the run boot;
    - each of these refuses and records nothing: a non-canonical value
      (uppercase, no dashes, braces, a newline, short, version 1, another
      variant, the nil UUID, empty), each retired boot, the installation
      boot, a missing or malformed digest, a second different acceptance;
    - the success path, `w3pp-e4`, `w5-i2` and `w3c-f4` each refuse an input
      boot and keep their pin;
    - `Use` clears the acceptance;
    - the allowlist names the boot and digest, with a placeholder before them;
    - `coldConsistent` refuses another boot, another digest, no digest, no
      acceptance at apply, and a forwarding snapshot of another boot.
  - Fake tree (`internal/m3teardown`):
    - plan refuses with nothing attached when no boot is accepted, when
      lab02 is on a boot not accepted (`c1613882…` while another is
      accepted), when it is on the retired `a185ab02…`, and when the boot
      accepted is not the live one;
    - apply refuses before 00 with another accepted boot, another digest or
      none;
    - a tampered `m5.cold.boot_id` or `boot_acceptance_sha256`, or a missing
      digest, refuses as `manifest M5 binding differs`;
    - a boot change before 00, and one between 02 and 03, refuses at that
      step (`refusing boot`) with nothing removed;
    - the end-to-end run binds both values in the manifest and the receipt.
  - `cmd/lab-m5-teardown` (`TestAcceptedBootArguments`): the flags are
    required for plan and apply of the shape and go together. They are
    refused for the success path, for the other shapes' names, for
    allowlist and for parent-compare, and the command reports AcceptBoot's
    refusals.
  - `scripts/lab` (`test_m5_lab02_teardown.py`): `ACCEPTED_BOOT` and
    `ACCEPTANCE_SHA` are required with `ABANDON` and refused without it. A
    non-canonical value, each retired boot, a malformed digest and a lab02
    on another boot each refuse before the binary runs. Both values reach
    the tool on plan and apply.
- Code mutations (the new and changed lines of `internal/m3teardown` and
  `internal/serviceinstall`; the scoped tests above): 75 behavioural mutants,
  71 killed. The seven first written so that they did not build were rewritten
  as behavioural mutants, and all seven were killed. Eight first-pass
  survivors were killed by tests added for them: a running network unit
  with no exec record; an unnamed non-superblock log item; a mount neither
  `ro` nor `rw`; a forwarding journal changed before 03; a manifest loop
  device that is not a loop device; a tampered node exit; an invalid held
  claim; a configuration digest. Two forwarding mutants survived until the
  drift test required the refusal at 00. The four survivors are redundant
  checks behind an earlier one, so these mutants are equivalent:
  - the plan's abandon check of the cold binding (`coldAttach` always sets
    it);
  - the helper close's never-started form (`coldGuard` refuses a started
    helper before 02);
  - the plan's node check (`coldPreAttach`);
  - the plan's re-check of the attach it just verified.
- Independent review (#810): 32 further mutants, 31 killed and 1
  equivalent (03's network absence, which the guard before 03 already
  checks). Two of them were killed only by tests the review added: a
  `losetup -d` that exits 0 but leaves the device (the release must say
  so), and a forwarding snapshot changed between 00 and 03. Dropping
  `--read-only` from `losetup` is killed only by `TestColdAttachOnTheKernel`
  (sysfs `ro` 0). On Colima, the kernel test also passes in a privileged
  `ubuntu:24.04` (xfsprogs 6.6, lab02's userspace). There, an XFS left idle
  for 150 s with no freeze, then shut down, showed exactly two
  superblock-only transactions past the tail (admitted, every path
  visible), and a shutdown right after a synced change was refused.

**Pins.** This revision changes the r4 binary and `teardown-run.sh` (the
bound shape and its boot):
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` stay
  `<pinned at merge>` (`AWAITING = True` in `test_m5_g10_pins.py`).
- `SUPERSEDED_SHA` stays `3b1c5a40…`, the binary M-C r2 left staged:
  #802's revision was never pinned, so nothing else was ever staged.
- After this PR merges, the follow-up pins PR builds `lab-m5-teardown`
  twice from the merge commit, as [M.1](#m1-build-the-r4-binary) and the
  M-C.0 fill describe:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`;
  - both builds must give the same bytes.
- That pins PR fills `TEARDOWN_SHA` in both payloads (one value) and the
  five rows from the merged bytes.
- It sets `AWAITING = False` with `G10_MERGE`, `TEARDOWN_SHA` and
  `SUPERSEDED = ('3b1c5a40…',)` in `test_m5_g10_pins.py`.
- It records the fill in the G10 gap row and in M-C.0 item 1.
- No MC-R step stages r4 before that pins PR merges.
- **Filled (pins PR after #810):** from #810's merge `6af00a44`,
  `TEARDOWN_SHA` `853f12d1…` (built twice, identical; M-C.0 item 1), the
  five G10 rows, and `AWAITING = False` with `G10_MERGE` `6af00a44`.
  `SUPERSEDED_SHA` stays `3b1c5a40…`.

**Pins (accepted-boot revision, 29 November).** This revision changes the
r4 binary and both payloads:
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` are
  `<pinned at merge>`, with `AWAITING = True` in `test_m5_g10_pins.py`.
  `853f12d1…` is never staged now: the pinned route's boot `a185ab02…` is
  retired.
- `SUPERSEDED_SHA` in `teardown-stage.sh` becomes `3b1c5a40… 853f12d1…`, and
  `SUPERSEDED` in `test_m5_g10_pins.py` is the same two values:
  - `853f12d1…` (#812's pin of #810's merge) is superseded by this
    revision, as the coordinator decided;
  - `3b1c5a40…` stays listed because MC-R never sent anything (the
    m5-lab02-mc-20261128-cold evidence has the builds and pin tests, and no
    lab02 send), so the stage on lab02 may still hold M-C r2's binary;
  - either way, MC-R.3's `WHAT=replace` removes whichever of the two the
    stage holds and nothing else.
- After this PR merges, the follow-up pins PR builds `lab-m5-teardown` twice
  from the merge commit, as [M.1](#m1-build-the-r4-binary) describes:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host, once per build;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`, each
    container removed;
  - both builds must give the same bytes; a difference is a stop.
- That pins PR:
  - fills `TEARDOWN_SHA` in both payloads (one value) and the five G10 rows
    from the merged bytes;
  - sets `AWAITING = False` with `G10_MERGE` and `TEARDOWN_SHA` in
    `test_m5_g10_pins.py`, keeping `SUPERSEDED` as above;
  - records the fill in the G10 gap row ("filled at `<merge>`") and in M-C.0
    item 1, as a "**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line.
- No MC-R step stages r4 before that pins PR merges.
- After it, a later power loss before MC-R.4 passes needs only a new
  acceptance at MC-R.1, not another revision.
- **Filled (pins PR after #814):** from #814's merge `c2bafee3`,
  `TEARDOWN_SHA` `bc5c119c…` (built twice, identical; M-C.0 item 1), the
  five G10 rows, and `AWAITING = False` with `G10_MERGE` `c2bafee3`.
  `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1…`.

##### Post-reboot audit of `w3pp-e4-cold` (30 November, after MC-R r3)

**What MC-R r3 hit.** Plan's sshd check (`plan.go`, `linuxHost.SSHDTest` =
`/usr/sbin/sshd -t`) needs sshd's privilege-separation directory
`/run/sshd`. The W2″ install's route-account made it on boot `462f4777…`,
because `ssh.service` was inactive (receipt `63adcb60…`: `run_sshd_created`
true, `ssh_service_was` `inactive`, `sshd_version` `1:9.6p1-3ubuntu13.20`;
`m5_lab02_install.py`: `mkdir(RUN_SSHD, 0o755)` as root). `/run` is tmpfs:
both power losses removed it. `ssh.service` has not started on boot
`c1613882…` (every lab02 send goes through QGA), so nothing made it again.

**OpenSSH's behaviour (source and probe).**
- `sshd.c` at `V_9_6_P1` (`main()`, lines 1981-2005; the file's SHA-256 is
  `8faf89c8…`): when `privsep_chroot` is set (sshd runs as root, line 1819),
  sshd `fatal()`s with "Missing privilege separation directory: /run/sshd"
  unless `stat()` gives a directory. It then fatals with "/run/sshd must be
  owned by root and not group or world-writable." This runs **before** the
  `-T` dump (`test_flag > 1`) and the test-mode `exit(0)`, so `-t` and `-T`
  both need the directory.
- `sshd(8)` at `V_9_6_P1`: `-t` is "Test mode. Only check the validity of
  the configuration file and sanity of the keys"; `-T` is "Extended test
  mode", which includes `-t`'s testing. No flag skips the check. `-G`
  ("Parse and print configuration file") exits before it, at line 1815, but
  also before the host keys are loaded. So `-G` is not `-t`'s validation,
  and r4's other-account comparison is built on `-T`.
- **Probe** (Mac Colima, one `ubuntu:24.04` container, not privileged;
  `openssh-server=1:9.6p1-3ubuntu13.20`, lab02's version; `sshd -V`
  `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`):

  | `/run/sshd` | `sshd -t` (root) |
  | --- | --- |
  | absent | exit 255 `Missing privilege separation directory: /run/sshd`; `-T -C …` the same |
  | root:root 0755 | exit 0; `-T` prints the configuration (the fragment's `Match` applied) |
  | 0775, 0757, or owner 1000 | exit 255 `must be owned by root and not group or world-writable` |
  | root 0700, group 1000 0755, or a symlink to a root 0755 directory | exit 0 |
  | a regular file | exit 255 `Missing privilege separation directory` |
  | absent, plus a bad option | exit 255 on the bad option: the configuration is parsed first |

  `sshd -t` wrote nothing into the directory. The package's `ssh.service`
  has `ExecStartPre=/usr/sbin/sshd -t`, `ExecReload=/usr/sbin/sshd -t`,
  `RuntimeDirectory=sshd` and `RuntimeDirectoryMode=0755`. No `tmpfiles.d`
  entry names `sshd`.

**Decision: (a), re-create it as route-account and `ssh.service` do.** For
`w3pp-e4-cold` only (`m5_cold_sshd.go`, `ensureRunSSHD`). Before every
`sshd -t`/`-T` (plan's check, then 10-archive-00 before the fragment moves
and again after), r4 requires:
- `ssh.service` loaded and `inactive/dead` (it never ran on this boot) or
  `active/running` (its `RuntimeDirectory` then exists). Any other state
  refuses: `neither inactive/dead nor active/running`.
- `/run` a real directory (no symlink ancestor).
- `/run/sshd` present: exactly a root:root 0755 directory (not a symlink),
  whoever made it. Otherwise `not the root:root 0755 directory`. This is
  stricter than sshd, which also accepts 0700, another group and a symlink.
- `/run/sshd` absent with `ssh.service` `inactive/dead`: `mkdir` 0755, chown
  0:0, chmod 0755, then the check above. Absent with `ssh.service` running
  refuses (`RuntimeDirectory /run/sshd is missing`).
- It is **left in place**, as route-account left it (`left in place:
  /run/sshd`). A later start of `ssh.service` adopts it, and its stop or the
  next reboot removes it.
- **Recorded:** plan binds `m5.cold.run_sshd` (`recreated` or `present`),
  and apply refuses a manifest without one (`manifest M5 binding differs`).
  Apply journals a re-creation before its `mkdir`
  (`10-archive-00-sshd.run-sshd-before` or `-after`). The receipt lists every
  re-creation as `m5.run_sshd_recreated` (`plan`,
  `10-archive-00-sshd:before`, `10-archive-00-sshd:after`).

This validates exactly the configuration that teardown edits: the same
`sshd -t` and `-T`, against the same files, with nothing skipped. Rejected:
- (b): no such flag exists, and `-G` skips the key checks;
- starting `ssh.service`: it would open logins on lab02, and the stop rows
  say never start anything to fit;
- a one-off reviewed send: it changes lab02 outside r4, and the next reboot
  needs it again.

**Reload (the runbook's intent: "reload `ssh.service` only if active").**
After the fragment moves and `sshd -t`/`-T` pass, r4 handles `ssh.service`
by its state:
- `active/running`: reload it;
- `inactive/dead`: no reload and no start. It never ran on this boot. Its
  next start runs `ExecStartPre=sshd -t` and reads the configuration without
  the fragment;
- any other state: refuse (`neither active/running … nor inactive/dead`),
  where r3's rule would have skipped the reload silently.

`sshd_reloaded` is false in the expected receipt.

**Audit: every check after the forwarding and runtime checks, then
everything apply runs, in order.** Each row is judged against the observed
post-reboot state: draft PR #798's "Post-reset state facts", "MC-R r2" and
"MC-R r3" sections, and the `m5-lab02-obs-reboot-20261128`,
`m5-lab02-mc-20261129-cold` and `m5-lab02-mc-20261130-cold-r3` evidence. That
state is: CP `active/running`; node, helper, network and `ssh.service` never
started; no `/run/sshd` and no `/run/user/999`; `ip_forward` 0; no loop
device; the lab XFS not mounted; the CP rows unchanged; the node `Revoked`.
Line numbers are this revision's (`internal/m3teardown`).

| Check | file:line | Post-reboot outcome | Fix |
| --- | --- | --- | --- |
| **plan** runtime residue (`RuntimeResidueAbsent`) | `plan.go:541` | passed at MC-R r3 | — |
| network absence (no `ac*` netns: `/run/netns` absent reads as none, `host_linux.go:292`; no firewall rule) | `plan.go:558` | passed at r3 | — |
| mounts below the allowlist, anchors, stage | `plan.go:561` | passed at r3 | — |
| relay input (`/etc/agents-cloud-input/node.json`, root ext4) | `plan.go:565` | passed at r3 | — |
| allowlist inventory, shapes, placement, archive targets absent, unit links | `plan.go:570-610` | passed at r3 (the full allowlist printed, then the sshd refusal) | — |
| install binding (accept-loss: the service plan's bytes) | `plan.go:631` | passed at r3 | — |
| `m5Plan` (loss stack, image identity, mount point, transition, abandon) | `plan.go:635` | passed at r3 | — |
| uploaded key | `plan.go:639` | passed at r3 | — |
| **`/run/sshd`** (new) | `plan.go:648`, `m5_cold_sshd.go:85` | absent, `ssh.service` `inactive/dead` | `mkdir` root:root 0755; `m5.cold.run_sshd` `recreated` |
| `sshd -t` | `plan.go:652` | **refused at r3** (exit 255, no `/run/sshd`) | passes after the row above (probe: exit 0) |
| `ssh.service` state (records `ssh_service_active`) | `plan.go:655` | `inactive/dead`: false | — |
| `sshd -T` for every other account from 127.0.0.1 and 192.168.122.1 | `plan.go:660` | **would refuse**: `-T` makes the same check (probe A) | the `/run/sshd` row; host keys in `/etc/ssh` are persistent |
| the three accounts (`getent passwd`/`group`, `/etc/subuid`, `/etc/subgid`) | `plan.go:665` | persistent in `/etc`; unchanged since W2″ | — |
| no mail spool, no `/nonexistent` | `plan.go:673-678` | persistent; not reboot state | — |
| preserved listings (`/opt`, the lab root, `/var/lib`, the data XFS, the unit dirs, `sshd_config.d`, `linux-images`, the four inputs) | `plan.go:686` | root ext4 and the data XFS (mounted, `survey-a`); `/run` is not listed | — |
| running services, the object store and PostgreSQL | `plan.go:698-707` | PostgreSQL active (the CP restarted onto it at 08:16:24Z, `state-a`); the object store `inactive/dead` recorded as at W2″ | — |
| firewall, preserved records, manifest write | `plan.go:709-715` | zero rules (network absence); revoked: no preserved record; `state/` root 0700 | — |
| **apply** manifest load (boot, acceptance, decision, `run_sshd`) | `apply.go:52` | as planned | `run_sshd` bound (`coldConsistent`, `lossConsistent`) |
| guard before every step: identity, listings, unrelated units, live services, process guard, mounts, network absence; `m5Guard` (loss stack, image identity); `coldGuard` (units never started); dead node (no dead form) | `teardown.go:805`, `m5_apply.go:184`, `m5_cold.go:371` | the plan's reads again; nothing in `/run` but `/run/netns` (absent) | — |
| 00: entries, links, the post-reboot forwarding, the CP rows | `apply.go:497` | as at plan | — |
| 01 node, 02 helper: no `systemctl stop` (inactive); gone: no cgroup (`/sys/fs/cgroup/system.slice/<unit>` absent, never started), `/run/credentials/agents-cloud-node.service` and `/run/agents-cloud-helper` absent (tmpfs, never made); helper close `never-started-after-reboot` | `apply.go:556-671`, `m5_apply.go:824` | passes: the reboot cleared exactly what these require absent | — |
| 03: the post-reboot forwarding, the runtime residue, the network absence | `m5_cold.go:646` | as at plan | — |
| 04 network unit: inactive, no stop | `apply.go:803` | passes | — |
| 05 CP: `systemctl stop`, port closed, cgroup gone | `apply.go:607` | the one running installation unit (MainPID 1088) | — |
| 06 settled: the CP rows via `psql` (PostgreSQL up), entries | `apply.go:1165` | passes | — |
| 07 dump: no connection after 05 | `apply.go:903` | passes | — |
| 09 anchors, 09a not archived, 08 drop | `apply.go:1809`, `m5_apply.go:365`, `apply.go:997` | persistent filesystems | — |
| 09d image: verified dump, identity, unlink, free space within 120 s | `m5_apply.go:633` | as planned; no loop device holds it | — |
| 09e the two empty directories | `m5_apply.go:739` | passes | — |
| **10-archive-00 before the move:** `sshd -t`, `sshd -T` others | `apply.go:1474-1480` | **would refuse** if `/run/sshd` went again after plan (`ssh.service` started and stopped: `systemd` removes its `RuntimeDirectory`) | the `/run/sshd` rule, journaled `run-sshd-before` |
| **10-archive-00 after the move:** `sshd -t`, `sshd -T` others, the reload | `apply.go:1506-1539` | the same; `ssh.service` `inactive/dead` | the `/run/sshd` rule (`run-sshd-after`); no reload of the stopped `ssh.service`, refusal of any other state |
| 10-archive-01…16 renames | `apply.go:1289` | persistent paths, same-mount renames | — |
| 11 `daemon-reload`, units not found | `apply.go:1556` | passes | — |
| 12 accounts: no `user-999.slice` (no session, MC-R.2), `userdel`, `groupdel` | `apply.go:1578` | passes: no `/run/user/999`, no session | — |
| finish: services gone, units not found, paths and accounts absent, the database dropped, the dump, the unrelated running services, `m5Finish` (no loop, mount or image) | `apply.go:1652`, `m5_apply.go:867` | passes | the receipt adds `m5.run_sshd_recreated` |

No other check depends on state that a reboot clears or that only the
never-started units would recreate. The cgroup, credentials and runtime
directory checks require those paths to be absent, and the reboot left them
absent. The CP tunnel state is read only as absence (`/run/user/999`, the
`user-999.slice` cgroup, the process guard). r4 makes no CP API call.

**Steps (changed rows of the accept-loss MC-R table; the others stand):**

| # | Change | Pass |
| --- | --- | --- |
| MC-R.0 | this PR merged after its review (#820, merge `d3f761a2`), then its pins PR (below) | `TEARDOWN_SHA` the new pin in both payloads: `49f6cfa3…`, filled from `d3f761a2` (built twice, identical); `SUPERSEDED_SHA` `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…` |
| MC-R.3 | as before | `removed superseded 2d7f3050…` (what MC-R r3 staged), `teardown_r4_stage_replace_done`; binary pin `OK` |
| MC-R.4 | as before | as before, plus: the allowlist's `post-reset: before every sshd -t/-T …` line and `reload ssh.service only if active/running, none if inactive/dead`; the plan JSON's `m5.cold.run_sshd` `recreated` (or `present` if `ssh.service` made it), `ssh_service_active` false. The plan's one change on lab02 outside `state/` is `/run/sshd`, root:root 0755 (tmpfs) |
| MC-R.6 | as before | as before, plus `m5.run_sshd_recreated` `["plan"]` (a later entry means `/run/sshd` went again: it was re-made, journaled), `sshd_reloaded` false, `sshd_other_accounts_unchanged` true |

**Stops (new rows):**

| Where | State left | What to do |
| --- | --- | --- |
| MC-R.4 refuses `/run/sshd … not the root:root 0755 directory`, `ssh.service is … neither inactive/dead nor active/running`, `RuntimeDirectory /run/sshd is missing`, or `symlink or non-directory ancestor` | the stage only; nothing attached; `/run/sshd` as found (r4 made none) | stop and escalate; report the printed value. Never chmod, remove or start anything to fit |
| MC-R.4 refuses after the sshd check (the `sshd -t` output, the other accounts' `-T`, an account, a listing) | the stage only; `/run/sshd` root:root 0755, made by the plan (tmpfs, what `ssh.service` makes) | stop and escalate. The directory is harmless and is left; a later plan finds it `present` |
| 10-archive-00 refuses on `/run/sshd` or `ssh.service` (before the move) | 00–09e journaled: the database dropped, the image removed; the fragment in place | stop and escalate; never rerun apply until the coordinator decides |
| 10-archive-00 refuses after the move (`/run/sshd`, `ssh.service`, `sshd -t`, the other accounts changed) | the fragment archived, no `10-archive-00` completion, no reload | stop and escalate, as above |

**Tests (post-reboot revision):**
- `internal/m3teardown`, fake tree. The post-reset fixture now removes
  `/run/sshd`, as the reboot did. The fake host models sshd's check
  (`fakeSSHDPrivsep`: `stat()` must give a directory owned by uid 0 and not
  group or world writable, with lab02's messages), so the fixture's
  `sshd -t` refuses exactly as lab02's did:
  - `TestM5W3ppColdLossPostReboot` checks every simulated fact against the
    observation that backs it (`requirePostReboot`). The fixture's `sshd -t`
    and `-T` refuse with MC-R r3's message. Plan makes `/run/sshd` and
    binds `recreated`. Apply runs through the receipt: no reload, `ssh.service`
    still stopped, `/run/sshd` left root:root 0755, `run_sshd_recreated`
    `["plan"]`, no apply journal record. A re-run is equal;
  - `TestM5W3ppColdLossPostRebootVariants`: `/run/sshd` gone again after
    plan (re-made before the move) or after the move (re-made after it); made
    by `ssh.service` before plan (`present`, nothing journaled);
    `ssh.service` running at apply or at plan (one reload); a crash after
    the move resumes and re-makes it;
  - `TestM5W3ppColdLossRunSSHDPlanRefuses`, each with no manifest and the
    database and image kept: 0775, 0757, 0700, another owner, another group,
    a file, a symlink, `/run` a symlink, `ssh.service` failed, starting,
    stopping or not found, or running without the directory;
  - `TestM5W3ppColdLossRunSSHDApplyRefuses`: 0777 or a file after plan;
    `ssh.service` failed before the move (fragment in place) or after it;
    another owner after it; no `10-archive-00-sshd` completion and no
    reload. `ssh.service` changing state between the `/run/sshd` check
    and the reload refuses; a malformed re-creation record refuses the
    receipt. A manifest with no, an empty or another `run_sshd` refuses;
  - `TestEnsureRunSSHDRace`: the directory made between the check and the
    `mkdir` is taken as present only at root:root 0755, and a failed journal
    record makes nothing.
  - Every other cold and accept-loss test now runs with `/run/sshd` absent
    at the start.
- values: `TestRunSSHDIsRouteAccountsDirectory` (the install tool's
  `RUN_SSHD` and `mkdir(RUN_SSHD, 0o755)`, `SSHActive` false),
  `TestEnsureRunSSHDOnlyPostReset` (every other shape refuses, and apply and
  the receipt do nothing without a cold binding), `TestSSHReloadCold`,
  `TestAllowlistNamesRunSSHD`, and `run_sshd` in `TestColdConsistent` and
  `TestLossConsistent`.
- The real `sshd` probe above (Colima, lab02's OpenSSH version).
- Code mutations (the new and changed lines of `internal/m3teardown`:
  `m5_cold_sshd.go`, plan's and apply's calls, the receipt, the two
  consistency checks and the allowlist; the scoped tests, `TMPDIR=/root/tmp`):
  **37 behavioural mutants, 36 killed, 1 equivalent.**
  - Three mutants that first failed to build (an unused variable) were
    rewritten as behavioural ones, and all three were killed. A fourth
    pattern that first did not apply was fixed, and that mutant was killed.
  - Three tests were added for mutants of branches that only a race
    reaches: `/run/sshd` made between the check and the `mkdir` (taken as
    present only at root:root 0755), `ssh.service` changing state between
    the check and the reload, and a malformed re-creation record (the receipt
    refuses). A failed journal record makes nothing.
  - The equivalent survivor is the re-check right after r4's own `mkdir`,
    `chown` and `chmod`: only a change between those calls and the re-check
    could tell the two apart.
  - Review (#820): 12 more mutants, 8 killed once three tests were added:
    `TestM5W3ppColdLossRunSSHDUnderUmask077` (plan and apply under umask 077
    still make root:root 0755: the `chmod` after the `mkdir` is needed),
    `TestRunSSHDJournalRematchesOnResume` (a re-creation record without its
    directory, as after a crash between the two, re-matches on resume), and
    an `active/exited` `ssh.service` case in the plan refusals. The four
    survivors are equivalent on lab02 or outside this shape: no `lchown` (a
    root `mkdir` under a `/run` without setgid is already root:root), a
    `mkdir` mode of 0700 (the `chmod` sets 0755), and the post-reset reload
    rule applied to the non-cold M5 shapes. A real `sshd` probe
    (`openssh-server 1:9.6p1-3ubuntu13.20`) repeated the table above.

**Pins (post-reboot revision, 30 November).** This revision changes the r4
binary and both payloads' `TEARDOWN_SHA`:
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` are
  `<pinned at merge>`, with `AWAITING = True` in `test_m5_g10_pins.py`.
- `SUPERSEDED_SHA` becomes `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`, and
  `SUPERSEDED` in `test_m5_g10_pins.py` holds the same four values. The stage
  holds `2d7f3050…` (MC-R r3's MC-R.3), and MC-R.3's `WHAT=replace` removes
  it.
- After this PR merges, the follow-up pins PR builds `lab-m5-teardown`
  **twice from the merge commit**, as for #818:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host, once per build;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`, each
    container removed;
  - both builds must give the same bytes; a difference is a stop.
- That pins PR:
  - fills `TEARDOWN_SHA` in both payloads (one value) and the five G10 rows;
  - sets `AWAITING = False` with `G10_MERGE` and `TEARDOWN_SHA` in
    `test_m5_g10_pins.py`, keeping the four `SUPERSEDED`;
  - records the fill in the G10 gap row ("filled at `<merge>`") and in M-C.0
    item 1, as a "**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line.
- No MC-R step stages r4 before that pins PR merges. The next window starts
  at MC-R.1 with a new acceptance file, and records `loss-decision.txt` as
  before.
- **Filled (pins PR after #820):** from #820's merge `d3f761a2`,
  `TEARDOWN_SHA` `49f6cfa3…` (built twice, identical; M-C.0 item 1), the
  five G10 rows, and `AWAITING = False` with `G10_MERGE` `d3f761a2`.
  `SUPERSEDED_SHA` is `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`.

### M-D: abandon teardown of the W5‴-stuck installation (r4 abandon mode `w5ppp-i5`, 30 November)

**Decision (coordinator, 30 November, after the W5‴ I.5 stop, the report
PR #869 and the diagnosis PR #870 with its rv870 review):** the W2‴ install
(`InstallM520261130`) cannot finish W5‴. No typed route on `REV_S4` settles
a transition launch that refused after `prepareOwnership` and before the
spawn (diagnosis D2), so no terminal, repair, no-delivery, ambiguous or
cancel request is admitted, and the checkpoint stays `transitioning` for
good. The transition proof moves to `REV_S5` (CKP-12 and a D2 fix) and a
fresh install. M-D tears the W2‴ install down first, keeping all evidence.
It replaces W6's M.3–M.6 for `InstallM520261130`; the success path M is
never run for it, and its `M5.Transition` stays pending for good. M-D uses
the M-A/M-B/M-C end-of-run decisions unchanged: **M5-H7 revoke, M5-H8 drop
after a verified dump, M5-H9 archive then purge** (`--revocation revoked
--database drop`). **Frozen-runbook edits:** this section and the G10 gap
row only.

**Coordinator decisions on #875 (30 November, under the user's delegation):**
1. **Target disk copy: destroyed.** The target jail's `root.ext4`, `data.ext4`
   and `checkpoint-memory.bin` are verified in place at the manifest's digests,
   only the digests are kept, and they are destroyed with the image (as M-C's
   accept-loss). The diagnosis (#870) and the CKP-107 root cause (#872) hold the
   diagnostic value; the workload is synthetic.
2. **Step 02n: accepted in principle**, strictly scoped: exactly this one
   allocation, proved by the product's closed-stage check at plan, 00 and 02n,
   refusing anything else, idempotent across a crash. The independent review
   scrutinises it.
3. **Delivery stage: the exact per-run binding**, as M-B (below).
4. **A reviewed, read-only, pinned observer at M-D.1**, before the revoke:
   `observe-transition.sh` (below).
5. **The node's command receipt row: bound** in the open rows and the counts.

**Deadline.** The M-D window must run before the REV_S4 time bound,
`d7_plus_9d = 2026-12-09T15:39:45Z` (recorded at W4‴). The node's archive
cap and the CP's row cap follow about a day later (diagnosis §4.5); a crash
loop changes `NRestarts`, which r4 binds.

**Why an abandon is needed.** W5‴ stopped at I.5
([report](../reports/m5-lab02-w5ppp-2026-11-30.md),
[diagnosis](../reports/m5-w5ppp-i5-diagnosis-2026-11-30.md)). The admitted
transition `8f6031a3…` was granted at 17:23:17.689Z (the grant expired at
17:23:47.689Z), and the node journaled `Intent` with `Authority` and no
`Result`. The helper's guarded transition boot copied the payload, staged
the restricted network for restore, created the runtime cgroup and wrote
`prepared.json`; then its spawn guard refused, before the jailer started.
The failure path keeps the cgroup, the namespace, the backing and
`prepared.json` for a terminal lifecycle that never accepts that state.
The helper keeps the transition's manager registered with the attempt
resuming (rv870), so its shutdown sees an unsettled projection. r4's
success path refuses at every layer:

| r4 success-path check | Refusal on the W5‴ state |
| --- | --- |
| `m5Unpinned` | `M5.Transition` pending (W5‴ never reached K.4) |
| r3 `checkControlPlane` | "1 machine(s) are not deleted"; holds `machine reservations=1, checkpoint reservations=1, open checkpoints=1` |
| `transitionSettled` (#516) | `transition_attempts_incomplete=1`, `checkpoints_not_retired=1` |
| `checkNetworkAbsence` | `managed network namespace ac-persistent-8f6031a3… remains`; the host nftables lines of the staged allocation's two tables |
| plan's forwarding check | the staged host end `acpo8f6031a362` is an interface the boot's forwarding record does not hold |
| `WorkspaceDrained` and release A4's `network-recover` (03) | the unsettled owner's checkpoint history; the unreleased staged pool entry (`VerifyReleasedPersistentNetworkHistory`); the `ac-` namespace (`forwardingRuntimeResidue`) |
| 02 helper close | the close error, status 1 (refused on the success path) |

**The staged allocation at the current code (verified, not assumed).**
Neither the drain verifier nor `network-recover` accepts or releases a
staged allocation, and nothing in the product releases one without its
session:
- the drain's pool half (`hostruntime.VerifyReleasedPersistentNetworkHistory`)
  refuses any unreleased entry, and the w3pp-e4 held-claim variant admits
  only an *active* claim (`TestStagedAllocationAtTheCurrentCode`);
- `network-recover` (`serviceinstall.RecoverIPv4Forwarding`) runs
  `forwardingRuntimeDrained` before it rolls anything back, whose runtime
  half refuses any `/run/netns/ac-*` and whose workspace half is that pool
  check (`TestStagedAllocationRefusedByTheUnmodifiedDrainAndRecover`,
  `TestForwardingResidueRefusesTheStagedNamespace`);
- `PersistentNetwork.Close` releases only the session's own objects; no
  product path rebuilds a staged allocation from its records.

So M-D binds the staged allocation read-only at plan and 00, and r4
releases exactly that allocation itself at a new step **02n**, after the
node and helper stops and before 02q, with the product's own release:
`hostruntime.ReleaseStagedPersistentNetwork` (through
`serviceinstall.ReleaseAbandonedStagedNetwork`) re-proves the closed stage
(`verifyRestoreKernel(false)`: the namespace's recorded identity; the host
end at its ifindex, with its alias and DOWN; the inner end and `tap0` at
their ifindexes, UP, with exactly their addresses; nothing else in the
namespace; its default route only; no guest route; the whole pool inventory
with that claim as its only owned entry), requires it equal to the plan's
binding, runs `PersistentNetwork.Close` with every object owned (identity
checks before each delete, the host end, `tap0`, the namespace table and
its ARP guard in one transaction, the host table, `verifyGone`, the
`.released.json` record), and then deletes the namespace after checking its
identity and that only `lo` is left in it, as a session's `Stop` does after
`Close`. A rerun after the released record only verifies absence (and
finishes a namespace deletion the first run did not reach); any other state,
such as a release that stopped half way, refuses. After 02n the unmodified
drain verifier and release A4's `network-recover` judge the pool and the
host at 03 exactly as on the success path.

**What the abandon mode binds.** The same r4 binary with `--abandon
w5ppp-i5`, which binds `m3teardown.CurrentM5Abandon` =
`InstallM5W5pppAbandon` (kind `AbandonTransitioning`,
`internal/m3teardown/m5_abandon.go`, `m5_abandon_transition.go`,
`m5_abandon_staged.go`): `InstallM520261130` with every D value unchanged,
its W3‴ and W4‴ values filled from the W3‴ and W4‴ reports (the r4 pin PR's
first part, done here as M-B's PR did it for the W2′ install: delivery stage
`/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261130`, G4 record
`85953374…`/`4e17ad4d…`, handoff stage
`/opt/agents-cloud-lab/m5-handoff-407fc408-20261130` run `handoff`, config
`f65bcfb5…`, receipt `a84ce7c6…`, targets `2eb6fa95…`, `352d6081…`,
`7a7c786f…`), the counts below, and nothing pending. Every value is from
the W5‴ evidence (`m5-lab02-w5ppp-20261130`: `holds-i5stop` 17:23:59Z and
`holds-close` 17:34:16Z, which are equal; `runtime-i5stop` 17:24:00Z;
`checkpoint-i5stop.json`; `chain/r1/files`), `ownership-i2a` for the
store, and the W3‴ and W4‴ reports:

| Bound | Value |
| --- | --- |
| machine | `32e8d6cd553ac6d373f776401257c321` desired `running`, observed `resuming`, generation 3, current op = the transition `8f6031a36244d5309715b25455eb6fdf`, node `e316599210fc843bb25cb386148ce1d0` |
| machine reservation | 1 vCPU, 1024 MiB, 3584 MiB disk, unreleased; nothing released (compute, disk, reboot) |
| checkpoint | `85953374cbc838f3298516bfaba61ff1` `transitioning`, source = the owner `4e17ad4dd623897b8245f42335ccc7c9`, suspend `b263bfd883c46d8509cfbda7e7d1edf3` with its receipt, resume op = the transition `8f6031a3…`, no resume receipt, abort, cleanup, collect or cold recovery |
| checkpoint reservation | 7,296 MiB, unreleased, no release receipt |
| W3‴'s resume | `620316c82f3392c70a8b6dadf280feee`, retired by `ec1e0391882a227da43b5b37fa615bfa` (command `aaca4e98ca018555ce593679a1c51866a034cae06baafcecee2207d62fb0644a`) and disposed by `e0dc89b1c16050def38f876e5f88efb7` (command `cd3377f1ffea4ba62498ae144419abac937503314b93e41bf489596c911517f8`, `checkpoint_initial`, 3,648 MiB), one execution each |
| transition | `8f6031a36244d5309715b25455eb6fdf` (transition id `4644adcbc930e860dc6cc5cacd5801e7`, resume attempt with a 3,648 MiB copy hold), preparation `5bd009e80a39410af73e9e83e9a009b1` (evidence `32d199d8a25a5438af94f338f8c44246a90a6b0f7561d5f348e1d5bf0fac755c`, artifact policy `2ab8c744de7ffbf3d7269a8d7f7cd9b2`, expired, accepted), policy `dede2aeaa6ab407ab39518e38b64d284`; admitted, launch preparation issued and expired, one grant `d9388bde974c059e78b6cc898eb0d52561a17e4a6c8916919d29dfe7c9528644` (expired), no result |
| no settlement | exactly zero lifecycle (terminal, ambiguous, disposal, repair), owner observation and cancellation rows; no second grant (rv870: repair and no-delivery refuse in `verifyTransitionRepairAuthority`, so none was admitted) |
| transition policy | `dede2aeaa6ab407ab39518e38b64d284` pool `lab`, `8de12d2245519c2d3f60b5762ed77164c708f3c603c96809e3f607752cc51dc7`, helpers A4 `e126d95e…` → B4 `189d7110…`, 2026-11-30T17:17:13Z–2026-11-30T21:17:13Z, unrevoked, expired, one preparation |
| transition counts | checkpoints 1 (1 not retired), resume attempts 2, retirements 1, disposals 1, transition attempts 1 (1 incomplete), preparations 1; no lifecycle, owner observation, unexpired grant or preparation, or cancellation (`w5pppAbandonTransition`) |
| r3 holds | `OPEN-HOLDS` `1 3584 7296 0 3648 1`; r3's counts `machine reservations=1, checkpoint reservations=1, open checkpoints=1` (the copy hold is bound by the attempt row) |
| fleet | exactly `fleet/4e17ad4d…`, `fleet/4e17ad4d….json`, `fleet/620316c8….json` and `fleet/8f6031a3….json` (`runtime-i5stop`: `fleet entries=4`, `by_suffix=:1,.json:3`); the transition's route `fleet/8f6031a3….json` (root 0600, 575 B) |
| owner's ownership records | exactly `persistent-ownership/4e17ad4d….launched.json`, `….prepared.json` and `8f6031a3….prepared.json` (root 0600, 975 B); no `8f6031a3….launched.json` (`launched=0`) |
| checkpoint store | manifest `614ff7074d0e493df894eb9cfa942bd0e0f3bdacedd0996cbc86e9a763976704`; ownership decoded: version 3, revision 4, phase `transition_claimed`, resume and transition `8f6031a3…`, transition id `4644adcb…`, no later phase's field |
| checkpoint artifacts | `root.ext4` 2,147,483,648 B `026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2`; `data.ext4` 1,073,741,824 B `29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb`; `memory.bin` 536,870,912 B `baea4885c17b55bf9ed2e9b1d211ab2c6be25cd2eff842bd5980f7e6c2163255`; `state.bin` 14,749 B, archived |
| W3‴'s resume records | its six records exactly (`checkpoint-resume-disposals/`, `checkpoint-resume-retirements/`, and `persistent-checkpoints/620316c8….resume-{disposed,intent,retired,retirement-intent}.json`); no other path names it, its retirement or its disposal |
| the transition's records | the quarantine allowlist below; no other path names `8f6031a3…` or `4644adcb…` |
| runtime cgroup | `/system.slice/agents-cloud-helper.service/persistent/8f6031a36244d5309715b25455eb6fdf`, inode 24035, no process, no child, until 02; gone after |
| staged allocation | `8f6031a3…`: intent and staged records only, its closed stage as the product proves it (above); managed namespaces exactly `ac-persistent-8f6031a36244d5309715b25455eb6fdf`; host firewall nftables lines only (count bound at plan); the forwarding record without exactly its host end `acpo8f6031a362` |
| process guard | no VMM, no KVM holder, no runtime-UID process; the stopped source jail's special files idle |
| handoff | the success path's binding with the W4‴ values above, and the receipt's backups `ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95` (node unit), `b2001d749e300b69ab9bbbb7ac329a68d41ef8bf75fac763cdfe98110a1dab51` (helper unit), `10d4109e85c14ce9b25e81df658aee28caf16c2cdf2d1d3f520ed01a53d0f0f9` (`preflight.json`) |
| delivery stage | **exactly** (coordinator decision 3, as M-B): the sealed wrapper, the one input and the five runs below, each with its receipt, delivery config, original unit, output and error pinned to the bytes `deliver.sh` printed (the receipt cut between `== receipt.json` and `receipt_stage=`); each receipt decoded: a restored run of its command on its node unit, the CLI's exit as below; no other path |
| delivery input `selectors-r1.json` | `b20ca5a758510adc4241f5a43dc783c033cf60109381c1e542acb2efc0dafe03` |
| delivery run `retire` | `checkpoint-recovery-deliver`, CLI exit 0, receipt `d5ddd53187bb5cf8ee3e2b931a5019d67e883e01c0fb43baa20e3e7da5040925`, config `7e092eb0eae7616dde61f1b0a0aec004a134a5729553b7c308b027ca6343e7f5`, node unit `ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95`, output `d80ef1cc9fd7c70f959003c19d7004e2bbd077c145452c1b1134e60ab475dd6e` (202 B), error empty |
| delivery run `dispose` | `checkpoint-recovery-deliver`, CLI exit 0, receipt `142e7634ac3cb434206df25e83f92210f67aa71bc87779068cbcfccf16851726`, config `c1a5932fc6bb02b555c7b0ec89a9a772aea18abdb8bf527c07bc9c2f7175aeaf`, node unit `ff72668b57a83d530d46d9ad31571e8c710aa519d7b34cd0882ecb9bac8fad95`, output `ccb8182e0e54c92c11fddceff6341528ce2b484f680d9871295b5f7c6b4a7381` (200 B), error empty |
| delivery run `evidence-r1` | `checkpoint-transition-evidence`, CLI exit 0, receipt `9279f4f8387c62e06468818e7b5d26e523842f4cc3515da21b60d00f7cf507e6`, config `84435d12c528daac4426fd7609a6682f52f1014f819a976bb031391de36d84b2`, node unit `2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446`, output `ca5aeeacc936426db3a1575937bd7e00589d3d202be15f65ce230b074baf850c` (13,085 B), error empty, input `selectors-r1.json` |
| delivery run `accept-r1` | `checkpoint-transition-accept`, CLI exit 0, receipt `cc0233a985654e27fdb4e43344b4a6f746f8525dc251d3d8916ff60769989af2`, config `71515ab026a304f2bcaf081405eb6731581af0d06fb4feea565fddd789459a30`, node unit `2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446`, output `5409f86f58d8d15f6b37e7856f00b1f2e25713091b93381909164928bbab8c75` (13,306 B), error empty |
| delivery run `launch-r1` | `checkpoint-transition-resume`, CLI exit 1, receipt `178254f52a943b6e48822de314ec728af04d88373fdbfe59ccb5776319aa40c7`, config `6b4fd20434a7cba7a0ede19eb5f277bd00082052458462019489579faf9b57c3`, node unit `2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446`, output empty, error `76fad21058497afec360c99574167b98aaf4a62acf397328c8d6785b1cd7c559` |
| command receipt | the transition `8f6031a3…`'s, assignment `fdb0cbae6ab1f2d6dbc02327f990ef2e`, command `e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a` |
| routes moved | the four fleet entries, by rename, at 02q |
| quarantine | `abandoned-w5ppp-i5` |
| decisions | plan accepts only `--revocation revoked --database drop` (binary and payload) |

**The quarantine allowlist.** Every path that names the transition, under
the workspace before 02q and under `abandoned-w5ppp-i5/` after it, must be
exactly one of these (code: `QuarantineAllowlist`); anything else that
names it, any other entry in its work directory and any special file there
refuses at plan and at 02q:

| Path (fleet-relative) | Kind |
| --- | --- |
| `8f6031a3….json` | the route, file |
| `4e17ad4d…/persistent-checkpoints/8f6031a3….transition-execution.json` | file |
| `4e17ad4d…/persistent-checkpoints/8f6031a3….transition-resume-intent.json` | file |
| `4e17ad4d…/persistent-ownership/8f6031a3….prepared.json` | file |
| `4e17ad4d…/checkpoint-network/8f6031a3….request.json` | file (the restore network's rebind request, `persistent_linux.go:244-249`; rv870) |
| `4e17ad4d…/persistent-disks/8f6031a3…/` with `firecracker`, `jailer`, `jails/`, `jails/firecracker/`, `jails/firecracker/8f6031a3…/` | dirs and the two pinned copies |
| `…/jails/firecracker/8f6031a3…/root/` with `root.ext4`, `data.ext4`, `checkpoint-memory.bin` | the payload copies, **verified in place at the manifest's digests, not copied** |
| `…/root/checkpoint-state.bin`, `vmlinux` (and `initrd`, optional) | archived |

Not allowed (each refuses): `8f6031a3….launched.json`,
`….transition-resumed.json`, any terminal, ambiguous or disposal record,
`persistent/8f6031a3….*`, `checkpoint-network/8f6031a3….ack.json` or
`.active.json`, a pid file or a socket or device in the target jail.

**The helper stop (02), and the close form.** There is nothing to kill:
no VMM and no runtime-UID process. The helper's shutdown sees the
unsettled transition projection (the manager stays registered with the
attempt resuming) and exits with status 1. **Expected and only accepted
close: `recovery-required-abandon`** (status 1, as a failed unit or after
`reset-failed`); a clean close means the helper's state differs from the
bound shape and refuses, as does a signal, a timeout or any other status.
systemd's control-group stop removes the empty runtime cgroup with the
unit's (`verifyServiceGone`), and 02n requires it gone.

**What is archived first.** Every archive precedes every removal, and the
plan's manifest is the first record:
1. **plan** inventories the whole lab filesystem (the SHA-256 of every file,
   the transition's records and work directory included) and records the
   open rows, the runtime cgroup and the staged allocation;
2. 02 stops the helper; **02n** releases the staged allocation (its pool
   records stay in the workspace, now with `.released.json`); 02q renames
   the owner and the three routes into `abandoned-w5ppp-i5/fleet/`
   (re-checking the shape and the allowlist);
3. 03 runs the unmodified drain and release A4's `network-recover`;
4. **07 dumps the database** (verified, `pg_restore --list`), with the
   `transitioning` checkpoint, the attempt, the preparation and the grant
   in it; 09 creates the `m5-20261130` anchors;
5. **09a copies the lab filesystem** into
   `/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs`: every record and
   journal, the decoded ownership, the transition's records,
   `checkpoint-state.bin`, kernels and binaries byte for byte. The store's,
   the capture's (if present), the source jail's and the target jail's guest
   images are verified in place, not copied (`verified_not_copied`), and are
   destroyed with the image (decision 1); the
   source jail's special files are listed in `special_files_not_copied`;
6. only then **08 drops the database** and 09b–09e unmount, detach and
   remove the lab filesystem image.

#### M-D expected database counts (`Transition`)

The W2‴ install's database `ac_m5_fb8193ae1888` is fresh, so the counts are
W2‴–W5‴'s alone (`w5pppAbandonTransition`; the rows of `holds-i5stop`):

| Count | W5‴ stop | Rows |
| --- | --- | --- |
| `checkpoints` / `checkpoints_not_retired` | **1 / 1** | W3‴'s E.4 source `85953374…` (`transitioning`) |
| `resume_attempts` | **2** | W3‴'s F.3 `620316c8…` (retired, disposed); I.4's admission `8f6031a3…` (the transition's resume, 3,648 MiB copy hold) |
| `resume_retirements` / `_incomplete` | **1 / 0** | F.4 `ec1e0391…` |
| `resume_disposals` / `_incomplete` | **1 / 0** | F.5 `e0dc89b1…` |
| `transition_attempts` / `_incomplete` | **1 / 1** | I.4 `8f6031a3…`, no result (r4 admits this one incomplete attempt for this shape only) |
| `preparations` / `_unexpired` | **1 / 0** | I.3 `5bd009e8…` (expired 17:32:06Z) |
| `execution_grants_unexpired` | **0** | I.5's one grant `d9388bde…` expired at 17:23:47Z |
| `lifecycle_*`, `owner_observations_incomplete`, `transition_cancellations`, `incarnations_transition_canceled`, `ordinary_resume_disposals` | **0** | no settlement was admitted (rv870) and no G18 cancel |
| the transition's command receipt (`machine_command_receipts`, in the snapshot's transition section) | **1** | the node's acknowledgement of `8f6031a3…` (assignment `fdb0cbae…`, command `e776c0d9…`; diagnosis §3); the create's and W3‴'s F.3 resume's receipts are not transition attempts and are not in the snapshot |

The abandon snapshot (`abandonQuery`) adds a transition section to the open
rows: every preparation (what it names, expired, accepted) and every
transition attempt (preparation, policy, transition ID, result, launch
preparation issued and expired, admission recorded, its grants by
execution digest, unexpired grants, its lifecycle, owner observation
and cancellation counts, and the node's command receipt: assignment and
command digest). It is empty for every earlier shape.

**Decisions it needs** (coordinator, under the user's delegation; as M-C):
- **M5-H5**: window approval for M-D, including A.P.
- **M5-H6(h)**: the written go-ahead for the abandon apply, naming the
  reviewed `manifest_sha256` (M-D.5).
- **M5-H7 revoke** (M-D.2; the node `e3165992…` is never reused). The node
  agent is alive (PID 56930 at the stop, `NRestarts=0`), so the revoke
  reaches it: #472's form, exit 77 and `revoked.json`. The node's journal
  with the transition's `Intent` goes with the node state (archived by 09a).
  A dead node unit at M-D.1 is a stop.
- **M5-H8 drop after the verified dump** (07, then 09/09a, then 08).
- **M5-H9 archive, then purge**: r4 purges nothing; the `m-d` binding
  below.

#### M-D.0 Before the window (no lab access)

1. Merge this PR after its independent review. REV_S4 step 9 (#840) is
   merged (`4978d505`) with `AWAITING = True`; **there is no separate step-9
   pins PR** (the #783/REV_S3 precedent): **one combined G10 pins PR** after
   M-D's merge builds the r4 binary twice from M-D's merge commit
   ([M.1](#m1-build-the-r4-binary): `git archive <merge>` piped into its own
   fresh `golang:1.27.3` container on the lab host, amd64, `CGO_ENABLED=0`,
   `-trimpath -buildvcs=false -ldflags=-buildid=`, empty `GOCACHE` and
   `GOMODCACHE`, no volumes, no `--privileged`), fills `TEARDOWN_SHA` in
   `teardown-stage.sh` and `teardown-run.sh` and the five G10 rows, sets
   `AWAITING = False` with `G10_MERGE`/`TEARDOWN_SHA` in
   `test_m5_g10_pins.py`, and records the fill here. `SUPERSEDED_SHA` stays
   `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`: the new stage
   `m5-teardown-20261130` never held a binary, and `49f6cfa3…` (#820's, the
   M-C binary MC-R r4 applied) stays out of it, as #840 kept it. No M-D step
   stages r4 before that pins PR merges.

   **G10 pin rows: `<pinned at merge>` (AWAITING).** The binary contains
   both REV_S4 step 9 and M-D. The same pins PR fills the three G5 rows M-D
   sets to `<pinned at merge>` (`observe-transition.sh`, its tests, and
   `test_m5_lab02_observe.py`, which lists the new payload), names M-D's merge
   in the G5 gap row and in `test_m5_g11b_pins.py`, and empties `AWAITING_PINS`.

   **Filled from #875's merge `81e50b69`:** `TEARDOWN_SHA`
   `dd5c5150bdc27c2e4c75a1fd621037d8a83f5389288b91ac7a02f5c2539bd3bd`
   (16,176,126 B), the r4 binary of M-D (the `w5ppp-i5` abandon shape over
   REV_S4 step 9's `InstallM520261130`; #840 merged `4978d505` before it).
   - Built twice in the same way: `git archive 81e50b69` (6,428 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 8 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `teardown-stage.sh` and `teardown-run.sh` are this pins PR's bytes;
     `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `81e50b69`.
   - `SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`, and
     `49f6cfa3…` stays out: the new stage `m5-teardown-20261130` never held
     a binary.
   - The three G5 rows are filled at `81e50b69` (`observe-transition.sh`
     `af40b399…`, `test_m5_lab02_observe_transition.py` `1ba8d993…`,
     `test_m5_lab02_observe.py` `20a2ab3e…`). The G5 gap row and
     `test_m5_g11b_pins.py` name that merge, and `AWAITING_PINS` is empty.

   **Filled from #885's merge `48b5191f`:** `TEARDOWN_SHA`
   `58a3b7f3c66061828fe49435c117888b2107b9d21fe03938288ed4457aea0232`
   (16,191,151 B), the r4 binary of the [M-D resume](#m-d-resume-after-the-r4-argument-fix-1-december)
   (the r4 argument fix: the accepted-boot pair required only for a
   post-reset abandon shape; the `w5ppp-i5` binding is unchanged).
   - Built twice in the same way: `git archive 48b5191f` (6,505 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 7 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `teardown-stage.sh` and `teardown-run.sh` are this pins PR's bytes;
     `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `48b5191f`.
   - `SUPERSEDED_SHA` gains `dd5c5150…` (M-D.3 staged it and the stage holds
     it; M-D.3′'s `WHAT=replace` removes it) and is now `3b1c5a40… 853f12d1…
     bc5c119c… 2d7f3050… dd5c5150…`; `49f6cfa3…` stays out.
   - #885 changed no G5 or G11b file, so no G5 row changes.
2. The lab02 boot is still `c1613882-bc6d-4db9-8b52-352ee9565fe3` (the lab
   filesystem does not survive a reboot; r4 refuses another boot), the
   helper is still PID 54105 (a helper restart trims the runtime cgroup,
   changes the delegated cgroup inode and the node generation, and is a
   stop), and the runtime cgroup's inode is still 24035.
3. `REV_S5` does **not** gate M-D: M-D uses this install's own binaries
   (release A4's `vmctl` for `network-recover`) and the REV_S4 payloads.
4. The deadline: M-D.1 starts early enough that M-D.6 completes before
   2026-12-09T15:39:45Z.
5. **The M-D.1 observer `observe-transition.sh`** (G5, read-only, new in #875;
   rows `<pinned at merge>` until the combined pins PR). From files, sysfs,
   `nft -j list tables` and one read-only SELECT of the transition's command
   receipt (`machine_command_receipts` by its primary key, the operation; one
   `REPEATABLE READ READ ONLY` transaction as the postgres OS user, as
   `observe-holds.sh` reads the CP; added by the #875 review so that decision
   5's receipt is seen before the revoke, not first at M-D.4), it prints names,
   sizes, modes, owners, SHA-256 digests and named identity fields, never other
   contents, and nothing under a private path; it enters no namespace and writes
   nothing. Expected lines (each value from the W5‴ evidence, or recorded at
   M-D.1 where marked):
   - `fleet entries=4e17ad4d…,4e17ad4d….json,620316c8….json,8f6031a3….json`;
   - `route present=yes size=575 mode=600 uid=0 sha256=<recorded>`;
   - `ownership_records entries=4e17ad4d….launched.json:317,4e17ad4d….prepared.json:955,8f6031a3….prepared.json:975`;
   - `prepared present=yes size=975 mode=600 uid=0 … operation_matches=yes boot_id=c1613882-bc6d-4db9-8b52-352ee9565fe3 …`, its `cgroup_inode=24035`, and `prepared_at_utc`, helper PID 54105 with its start ticks, the namespace identity and `network_claim_sha256` recorded;
   - `launched present=no`;
   - `transition_records entries=` exactly `8f6031a3….transition-execution.json` and `….transition-resume-intent.json` (no `.transition-resumed.json` or terminal record);
   - `network_records entries=8f6031a3….request.json` and `request present=yes … stage_operation_matches=yes … claim_matches_prepared=yes`;
   - `target_work present=yes entries=firecracker:…,jailer:…,jails:dir jail_entries=` exactly `checkpoint-memory.bin:536870912,checkpoint-state.bin:14749,data.ext4:1073741824,root.ext4:2147483648,vmlinux:…` (no pid file, socket or device);
   - `pool records=intent:…,staged:…` only, with `other_unreleased=0` and the slot and ifindexes recorded;
   - `netns name=ac-persistent-8f6031a3… present=yes … matches_prepared=yes matches_staged=yes other_managed=0`;
   - `host_link name=acpo8f6031a362 present=yes … operstate=down up=no alias_matches=yes matches_staged=yes`;
   - `nft_table name=acpn_8f6031a36244 present=yes other_pool_tables=0`;
   - `runtime_cgroup present=yes inode=24035 procs=0 children=0 matches_prepared=yes`;
   - `command_receipt database=ac_m5_fb8193ae1888 present=yes assignment=fdb0cbae6ab1f2d6dbc02327f990ef2e node=e316599210fc843bb25cb386148ce1d0 machine=32e8d6cd553ac6d373f776401257c321 command_sha256=e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a received_at=<recorded>` (`present=no`, another value, or `present=unreadable` with exit 3: stop).

   The v3 ownership record's revision 4 is inferred from the code
   (`ClaimTransitionResume` writes `prior.Revision + 1` with `prior_revision`
   equal to the prior's, `internal/checkpoint/ownership_transition.go`; the
   prior was v2 revision 3 at `ownership-i2a`), and r4's plan decodes it. The
   pinned `observe-ownership.sh` already prints it from the same file, so M-D.1
   checks it before the revoke: `ownership version=3 revision=4
   phase=transition_claimed checkpoint_matches=yes manifest_sha256=614ff7074d0e493df894eb9cfa942bd0e0f3bdacedd0996cbc86e9a763976704`,
   `ownership resume=8f6031a36244d5309715b25455eb6fdf …`, `transition
   id=4644adcbc930e860dc6cc5cacd5801e7 operation=8f6031a36244d5309715b25455eb6fdf …
   prior_phase=resume_retryable prior_revision=3`, `transition
   unlaunched_retirement=absent ambiguous_retirement=absent prior_disposals=0
   transition_disposal=absent`.

   Any other line, or exit 3, is a stop before the revoke. The recorded values
   are compared again with r4's plan at M-D.4.

#### M-D.1–M-D.7 Run (one window, same boot `c1613882…`)

| Step | Action | Pass |
| --- | --- | --- |
| M-D.1 | A (every pre-check, A.P under M-D's M5-H5), A.G drain, `parent-before.json`; read-only `observe-holds.sh MACHINE=32e8d6cd…`, `observe-runtime.sh OPERATION=8f6031a3…`, `observe-ownership.sh CHECKPOINT=85953374… OWNER=4e17ad4d…`, **`observe-transition.sh OWNER=4e17ad4dd623897b8245f42335ccc7c9 CHECKPOINT=85953374cbc838f3298516bfaba61ff1 OPERATION=8f6031a36244d5309715b25455eb6fdf DB=ac_m5_fb8193ae1888`** (M-D.0 item 5), `observe-state.sh`, `observe-qualification.sh`, `node-journal.sh` | boot `c1613882…`; `observe-transition.sh` exit 0 with every M-D.0 item 5 line (the command receipt included); `observe-ownership.sh` the v3 `transition_claimed` revision 4 lines of M-D.0 item 5; holds and rows exactly the table (`OPEN-HOLDS` `1 3584 7296 0 3648 1`; the grant expired; no lifecycle, cancellation or owner observation row); `runtime-*`: `vmm_processes=0`, `kvm_holders=0`, `runtime_uid_processes=0`, the runtime cgroup `inode=24035 procs=0`, `fleet entries=4`, `prepared=1 launched=0` for `8f6031a3…`; the node and helper `active/running`, `NRestarts=0`, helper PID 54105. Anything else: stop, **no revoke** |
| M-D.2 | **M5-H7 revoke** ([W6 end-of-run decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)): `vmctl user node-revoke --node e316599210fc843bb25cb386148ce1d0 --confirm e316599210fc843bb25cb386148ce1d0` once, `vmctl user nodes` | node `Revoked`; the node unit `inactive/dead` (exit 77, or the collected form) and `revoked.json` (#472); `observe-runtime.sh` again: the cgroup and the helper unchanged. **Never revoke twice**: a resumed M-D starts at M-D.2b |
| M-D.2b | **Close the CP tunnel**, as M-A.2b | `lsof_exit=1`; 0 established SSH sessions; `/run/user/999` absent |
| M-D.3 | [M.2](#m2m6-run) staging: `teardown-stage.sh WHAT=dirs` (the new stage `m5-teardown-20261130`), `upload.py` of the pinned binary, `WHAT=binary` | `teardown_r4_stage_dirs_done`; binary pin `OK`, root 0500 single-link |
| M-D.4 | `teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w5ppp-i5`, only after M-D.2b passed | the allowlist names `ABANDON w5ppp-i5`, the staged allocation line and step `02n`; the plan JSON has `m5.abandon.control_plane_open_rows` equal to the table (its `transition_preparations` and `transition_attempts` included), `drain_exempted_workspace_paths` the four entries, `accepted_special_files` only below the source jail `…/persistent-disks/4e17ad4d…/jails/firecracker/4e17ad4d…/root/`, `verified_not_copied` the store's and source jail's images plus the target jail's `root.ext4`, `data.ext4` and `checkpoint-memory.bin`, `m5.transitioning` (the runtime cgroup inode 24035; the staged network: `id` `8f6031a3…`, `host_link` `acpo8f6031a362` with its `host_ifindex`, `host_table` `acpn_8f6031a36244`, `namespace` `ac-persistent-8f6031a3…` with its device and inode, slot, inner and tap ifindexes, the two policy digests and the claim digest; `managed_netns`; the nftables count), `m5.transition` the counts, and `m5.revoked_node_exit` `exit-77` or `collected`. A refusal prints the differing value: stop, never edit lab02 to fit |
| M-D.5 | M5-H6(h) for the abandon apply: the coordinator names `manifest_sha256` | written go-ahead |
| M-D.6 | `teardown-run.sh ACTION=apply MANIFEST_SHA=… ABANDON=w5ppp-i5` | receipt: `m5.helper_close` `recovery-required-abandon`; the step `02n-abandon-staged-network-release` done; `m5.abandon.moved` the four renames; `m5.abandon.added` only paths the helper's stop wrote below the owner; `lab_fs_unmounted`/`loop_detached`/`image_removed` true, freed bytes ≥ image − 256 MiB; database dropped after the dump |
| M-D.7 | M.6 `teardown-observe.sh` (read-only), `parent-after.json`, parent compare, close | `absent_failures=0`; the `m5-20261130` anchors root 0700 with `lab-fs` listing `abandoned-w5ppp-i5`, and `lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4d…/persistent-ownership/8f6031a3….prepared.json` and `lab-fs/workspace/persistent-network/8f6031a3….released.json` present; the dump readable; parent comparison equal; no `ac-` namespace and no `acpn_` table on lab02 |

**Stops (M-D):** as [M-A's](#m-a1m-a7-run-one-window-same-boot-d7a1d856), with these:

| Where | State left | What to do |
| --- | --- | --- |
| M-D.1 differs (a settlement or cancel row, a second grant, a launched record, a VMM, a process in the runtime cgroup, another cgroup inode, a helper restart, the node not running, a new row, no or another command receipt, another ownership revision or phase) | nothing changed; M5-H7 not spent | stop before M-D.2, **no revoke**. Never kill, signal, restart, `reset-failed` or reboot anything to fit; report and escalate |
| M-D.4 refuses on the staged allocation ("not exactly the product's closed stage", "managed network namespaces", "host firewall", "first at interface") | node revoked; nothing else changed | stop and escalate; the helper and the allocation are untouched. A binding fix is a reviewed r4 revision and a new pins PR, then `WHAT=replace` |
| M-D.4 refuses on the shape, the allowlist, the ownership record or the runtime cgroup | as above | as above; report the printed path or value |
| 00 refuses "the abandoned transition's staged network changed since plan" or "runtime cgroup changed since plan" | nothing changed | stop and escalate before 01 |
| 02 helper close unaccepted (clean, a signal, `Result=timeout`, another status) | node and helper stopped; nothing released or moved | escalate; do not `reset-failed` and rerun |
| 02n refuses "release of the staged network …" (a partial state, an identity change) | node and helper stopped; the allocation partly or not released; nothing moved | escalate; never delete a namespace, link or table by hand. A rerun is allowed only after the coordinator's review of the printed state |
| 02n refuses "runtime cgroup … remains after the helper stop" | node and helper stopped, allocation released, nothing moved | escalate (systemd did not trim the unit's cgroup) |
| 02q, 03, later steps | as M-A | as M-A |

**Evidence kept:** the W5‴ and M-D evidence directories on the Mac; on lab02
the manifest, step records (02n's with the released allocation), receipt
and dump in `/opt/agents-cloud-lab/m5-teardown-20261130/state`, and the
`m5-20261130` anchors with `lab-fs` (installer journal, node state with the
node's transition journal, forwarding journal, the drained workspace with
the pool's released record and the qualification captures, the quarantined
owner and routes byte for byte except the guest images verified in place and
the source jail's special files), the handoff stage, the delivery stage and
the G4 record.

Tests (`internal/m3teardown`, `cmd/lab-m5-teardown`, `internal/serviceinstall`,
`internal/hostruntime`: root in `golang:1.27.3` on the lab-host runner, not
privileged; the SQL on a migrated PostgreSQL 16; `scripts/lab` on Python
3.9 and 3.11):
- the values: every `w5ppp-i5` value against this section's table and the
  W3‴, W4‴, W5‴ and diagnosis reports, with one-value mutants
  (`TestM5W5pppAbandonRecordedValuesCatchMutations`); the open rows written
  out; the quarantine allowlist;
- the W5‴ fixture: the success path's M5 fixture over `InstallM5W5pppAbandon`
  with the W5‴ open rows, the owner's records, the transition's records and
  work tree, the staged allocation and the runtime cgroup (which the fake
  helper stop removes); end to end: plan binds them, apply accepts only the
  status-1 close, releases at 02n, moves four entries before 03, archives
  (payload copies verified in place), drops the database and removes the
  lab filesystem; a rerun is a no-op;
- plan refusals for every open-row field, each count, each allowlist entry
  and forbidden record, the decoded claim, the fleet, the staged allocation
  and its host objects, the runtime cgroup; apply drift (a clean close, a
  refused or interrupted release, a surviving cgroup, the staged namespace
  or allocation or cgroup changed before 02);
- `hostruntime`: the staged allocation at the current code (the unmodified
  verifier and the held variant refuse), the staged variant admits exactly
  one staged entry, the closed-stage proof runs only read commands and
  refuses every drift, the release, its rerun, an interrupted namespace
  deletion, a partial state and a replaced namespace;
- `serviceinstall`: the drain and `network-recover`'s residue check on a
  staged allocation, before and after the released record;
- the exact delivery stage: every run's files and decoded receipt, passed and
  failed forms, an extra or missing run or input, a changed receipt or
  output, a passed run that exited 1 or carries an error, a failed run that
  passed;
- the observer (`test_m5_lab02_observe_transition.py`, Python 3.9 and 3.11,
  on the G5 relocated root): the W5‴ lines exactly, each drift in its line,
  each unsafe path a fail-closed exit 3, every value refused before anything
  runs (the database selection too), the command receipt's forms (present, no
  row, another digest; two rows, a malformed reply or a failed `psql` refuse
  with exit 3) and its one read-only SELECT, no secret in the output, no write
  in the text;
- the SQL: the W5‴ rows on the migrated schema equal the shape and
  `w5pppAbandonTransition`, and every settlement, cancel, grant, result or
  release row makes them differ (`TestAbandonQueryW5pppShape`).

#### M-D resume after the r4 argument fix (1 December)

**Why.** M-D ran on 1 December ([report](../reports/m5-lab02-md-2026-12-01.md),
draft PR #883) and stopped at M-D.4. M-D.1 passed, M-D.2 revoked the node
`e3165992…` once (07:25:13Z; **M5-H7 is spent**), and M-D.2b and M-D.3 passed
(the stage `m5-teardown-20261130` holds r4 `dd5c5150…`, root 0500). Then
`teardown-run.sh ACTION=plan REVOCATION=revoked DATABASE=drop ABANDON=w5ppp-i5`
passed its pin check, and r4 refused before any host access:
`lab-m5-teardown: plan requires --accepted-boot-id`. The cause was in
`cmd/lab-m5-teardown/main.go` at `81e50b69`: it required the M-C post-reset
pair (`--accepted-boot-id`, `--boot-acceptance-sha256`) for **every**
`--abandon`, while `AcceptBoot` refuses that pair for every shape without a
post-reset form, `w5ppp-i5` included, and `teardown-run.sh` refuses
`ACCEPTED_BOOT`/`ACCEPTANCE_SHA`. So no input let the `w5ppp-i5` plan or
apply parse. The unit tests checked only refusals. The plan refused inside
`run()` before `NewHost`, so it read and wrote nothing: there is no `state/`,
lock or manifest.

**The r4 argument fix (#885, this revision).**
- `m3teardown.TakesAcceptedBoot` (the selected shape has a post-reset form)
  and `TakesLossDecision` (its accept-loss route) are the one rule.
  `AcceptBoot` and `AcceptLoss` refuse by them, and the command requires
  `--accepted-boot-id` with `--boot-acceptance-sha256`, and
  `--loss-decision-sha256`, exactly where they are true. So argument parsing
  and `AcceptBoot` cannot disagree again.
- Every earlier shape keeps its behaviour:
  - the success path, `w3c-f4`, `w5-i2`, `w3pp-e4` and `w5ppp-i5` take
    neither input, and each refuses through its `Accept` function, before any
    host access;
  - `w3pp-e4-cold` requires the pair (the attach route of r4 `bc5c119c…`), and
    with the accept-loss route (MC-R r4) also the loss decision.
- `teardown-run.sh` and `teardown-stage.sh` change only their
  `TEARDOWN_SHA`. Nothing else in r4 changes: the `w5ppp-i5` binding, the
  values and the M-D table stand.

Tests (`cmd/lab-m5-teardown/argv_test.go`, root and non-root in `golang:1.27.3`
on the lab-host runner; `scripts/lab` on Python 3.9 and 3.11):
- `TestEveryShapeParsesItsPayloadArgv`: for each of the seven bindings,
  `run()` gets the exact plan and apply argv its `teardown-run.sh` composed,
  into a fake tree. Plan must print the bound allowlist (`ABANDON <shape>`)
  and stop only at the fake host's identity check, or, for the success path,
  at its pending W5‴ values. Apply must reach the reviewed-manifest read.
  Each shape refuses the inputs it does not take, before any host access, and
  `TakesAcceptedBoot`/`TakesLossDecision` give the expected values;
- `TestPayloadArgvReachesThePlanStage` composes the plan and apply argv from
  `teardown-run.sh`'s own text: its `BOOT=` line, its `ABANDON` name and
  decisions, its `ABANDON_ARGS` and its two `exec` lines. An unknown token
  fails the test, so the payload and the command cannot drift apart unseen;
- `TestBuiltCommandParsesEveryPayloadArgv` runs the real `main()` in a child
  process with every one of those argv. It must refuse only after parsing:
  `root required` when not root; as root, where no `/opt/agents-cloud-lab`
  exists, at the pending values or the absent stage, with the allowlist
  printed;
- `test_m5_lab02_teardown.py`'s `test_run_argv_parses_in_the_built_tool`
  sends the real `teardown-run.sh` in the relocated root. Its staged tool
  records the argv and execs the built binary (`LAB_M5_TEARDOWN_BIN`), so the
  test covers the payload into the binary; the Mac skips it.

**Pins.** This revision changes the r4 binary:
- In this PR, the five G10 rows and both payloads' `TEARDOWN_SHA` are
  `<pinned at merge>`, with `AWAITING = True` in `test_m5_g10_pins.py`.
  `SUPERSEDED_SHA` is unchanged here.
- After the merge, the follow-up pins PR builds `lab-m5-teardown` **twice
  from this revision's merge commit**, as [M.1](#m1-build-the-r4-binary) and
  the M-D.0 fill describe:
  - `git archive <merge>` piped into its own fresh `golang:1.27.3` container
    on the lab host, once per build;
  - amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags=-buildid=`;
  - empty `GOCACHE` and `GOMODCACHE`, no volumes, no `--privileged`, each
    container removed;
  - both builds must give the same bytes; a difference is a stop.
- That pins PR:
  - fills `TEARDOWN_SHA` in both payloads (one value, the new hash) and the
    five G10 rows;
  - adds `dd5c5150…` (the binary M-D's M-D.3 staged) to `SUPERSEDED_SHA` in
    `teardown-stage.sh` and to `SUPERSEDED` in `test_m5_g10_pins.py`, with
    their comments. Without it, M-D.3′'s `WHAT=replace` refuses `not a
    superseded r4 pin`;
  - sets `AWAITING = False` with `G10_MERGE` and `TEARDOWN_SHA`;
  - records the fill in the G10 gap row ("filled at `<merge>`", with the
    binary's `<8 hex>…`) and in M-D.0 item 1, as a "**Filled from #… merge
    `<merge>`:** `TEARDOWN_SHA`" line in the form of the `81e50b69` one.
- No resumed M-D step stages r4 before that pins PR merges.

**Qualification lapse: an accepted deviation.** Coordinator decision,
2026-12-01, verbatim: "The node's qualification acceptance expired after W5‴
(17:37:31Z), challenge 534580db… is pending, and identity.json shrank from
6,796 to 2,021 B. r4 reads no qualification state and the node is now
revoked, so this is recorded and accepted, as in M-C r2." The resumed
M-D.1′ expects these lapse lines from `observe-qualification.sh` unchanged.
They are recorded, not a stop.

**Steps of the resumed M-D** (one window, same boot `c1613882…`, before the
deadline: M-D.6 completes before `2026-12-09T15:39:45Z`). **Never run M-D.2
again.** No CP API call, login or tunnel is needed or allowed:

| Step | Action | Pass |
| --- | --- | --- |
| M-D.0′ | this revision merged after its independent review, then its pins PR (above) | `TEARDOWN_SHA` the new pin in both payloads and the G10 row; `SUPERSEDED_SHA` names `dd5c5150…` and not the new pin; `test_m5_g10_pins.py` passes with `AWAITING = False` |
| M-D.1′ | **The read-only observers again, with no revoke**: A (every pre-check, A.P under M-D's M5-H5, which the user's extension covers), A.G drain, `parent-before.json`; `observe-holds.sh MACHINE=32e8d6cd…`, `observe-runtime.sh OPERATION=8f6031a3…`, `observe-ownership.sh CHECKPOINT=85953374… OWNER=4e17ad4d…`, `observe-transition.sh` with M-D.1's values, `observe-state.sh`, `observe-qualification.sh`, `node-journal.sh` | boot `c1613882…`. Every M-D.1 pass value still holds, except the node, which shows **the revoked forms**: the node unit `inactive/dead` in the collected form (`Result=success`, `NRestarts=0`, no exec status or start time, as M-D's `state-close`); `node-journal.sh` with no node-agent line after its 07:25:26Z `node revoked by control plane; stopping`; the CP node row revoked (`observe-qualification.sh`'s node row with `revoked_at` set, the 07:25:13Z revoke), as M-D's `nodes-revoked.json` `Revoked`. `revoked.json` naming `e3165992…` has no pinned observer; r4's plan checks it at M-D.4 (`m5.revoked_node_exit`). Unchanged since M-D's close: helper 54105 `active/running` with `NRestarts=0`; holds and rows exactly M-D's `holds-a` (`OPEN-HOLDS` `1 3584 7296 0 3648 1`); `observe-transition.sh` equal to M-D's `tr-close` except its timestamps (the command receipt, `received_at=2026-11-30T17:23:17.694561Z`, the staged namespace, link, table and pool records, `runtime_cgroup … inode=24035 procs=0`); the ownership v3 revision 4 `transition_claimed` lines; `vmm_processes=0`; the qualification lapse lines (the accepted deviation above). Anything else: stop |
| M-D.2b′ | **The tunnel stays closed**: start no supervisor; `lsof -nP -iTCP:18443 -sTCP:LISTEN` on the Mac, then `observe-tunnel-closed.sh` | `lsof_exit=1`; 0 established SSH sessions; `/run/user/999` absent |
| M-D.2c′ | **Off-lab dry run of the plan and apply argv**, before M-D.3′ (Mac and Colima only, nothing sent to lab02). Take the r4 binary from the pins PR's build and check `shasum -a 256` equals `TEARDOWN_SHA`. Run it in a fresh `golang:1.27.3` container on Colima as a non-root user (`--user 65534:65534 --network none`, the binary mounted read-only), with the argv of `teardown-run.sh`'s two `exec` lines: `plan --boot-id c1613882-bc6d-4db9-8b52-352ee9565fe3 --revocation revoked --database drop --abandon w5ppp-i5` and `apply --manifest-sha256 <any 64 lowercase hex> --abandon w5ppp-i5` | each exits 1 with exactly `lab-m5-teardown: root required` (the host adapter: parsing passed). Any other output, and in particular `… requires --…`, `… does not accept --…`, `go together`, `an accepted boot is an input` or `--abandon must name`: stop before M-D.3′, nothing changed on lab02 |
| M-D.3′ | `teardown-stage.sh WHAT=replace`, `upload.py` of the new pinned binary, `WHAT=binary` (`WHAT=dirs` would refuse: the stage exists) | `removed superseded dd5c5150…` (before it, the stage held only `teardown-r4/` with that binary, and no `state/`), then `teardown_r4_stage_replace_done` (`teardown-r4/` now empty); binary pin `OK`, root 0500 single-link |
| M-D.4–M-D.7 | as in the [M-D table](#m-dm-d7-run-one-window-same-boot-c1613882), unchanged (M-D.4's "only after M-D.2b passed" means M-D.2b′ and M-D.2c′ here) | as there |

**Stops (resumed M-D):** as M-D's, with these:

| Where | State left | What to do |
| --- | --- | --- |
| M-D.1′ differs: the boot, a helper restart or another PID, the runtime cgroup's inode or a process in it, the staged namespace, link, table or pool records, a new or changed CP row or command receipt, another ownership revision or phase, the node unit active or not in the collected form (an exec record, `NRestarts` > 0), the CP node row not revoked | nothing changed by the resume | stop before M-D.2b′. Never revoke, restart, signal, `reset-failed`, reboot or edit anything to fit; report and escalate |
| lab02 is not on boot `c1613882…` | the lab filesystem is gone with the boot | stop: r4 refuses any other boot, and no resume route covers it; escalate |
| any step would need a CP call, a login or a tunnel | — | stop: M5-H7 is spent and the resume makes no CP call |
| M-D.2c′ refuses at argument parsing, or the binary is not the pin | nothing changed on lab02 | stop before M-D.3′; the fix is another reviewed r4 revision and pins PR |
| M-D.3′ `WHAT=replace` refuses (`not a superseded r4 pin`, `not an unused stage`, a `state/` entry other than the empty lock, an extra file) | nothing changed (it removes only the superseded binary, last) | stop and report the printed value. Never remove or edit stage files by hand |
| `WHAT=binary` pin `FAILED` | the stage holds the uploaded bytes, root 0500 (the mode is set before the check) | stop and escalate; nothing runs from the stage |
| M-D.4–M-D.7 | as M-D | as [M-D's stops](#m-dm-d7-run-one-window-same-boot-c1613882) |

#### M5-H9 for M-D: the m-d purge binding

r4 purges nothing. M-D (resumed, applied 1 December 09:52:26–09:53:23Z,
[report](../reports/m5-lab02-md-2026-12-01.md)) archived the W2‴ install
into the `m5-20261130` anchors with its lab filesystem in `lab-fs` (an
archive-then-purge route as `m-b`'s, unlike `m-c`'s accept-loss route). The
archived secrets are purged as a **new** binding **`m-d`** in
`internal/m5purge` (`--teardown m-d`, `ARCHIVE=m5-20261130`).
**Frozen-runbook edits** in the m-d binding PR: this section (from outline
to binding), the M5-H9 section's M-D status, teardown row, input-table
column, removal paragraph, part L `T9` line and L.1/L.4 expectations, part
M's M-D notes, the W6 binding checklist (re-pointed to REV_S5), the pins
section (reset), and the REV_S5 step 0b link.

**Status: the `m-d` binding is written** (`internal/m5purge` `MD`, the m-d
binding PR #889, merged as `1127d764`). Its `PURGE_SHA` and the M5-H9 pin
rows are re-pinned at that merge by its pins PR
([pins](#pins-of-the-m5-h9-purge-files): `lab-m5-purge` `75e00db2…`;
`AWAITING` is false). Part L for `m-d` has not run.

1. `MD = &Teardown{Name: "m-d", Report: "docs/reports/m5-lab02-md-2026-12-01.md",
   Install: m3teardown.InstallM5W5pppAbandon, Abandon: "w5ppp-i5", …}`.
   Every value was copied by script from the M-D resume evidence
   (`m5-lab02-md-resume-20261201`, manifest `66b30ea3…`, never `private/`),
   never typed:
   - from the receipt line M-D.6 printed (`apply/output.txt` line 3, equal
     to `receipt.json`; its sha256 with its newline is `ReceiptSHA256`
     `3170736d…`): `ManifestSHA256` `b8249582…` (= M-D.4′'s plan),
     `JournalSHA256` `73d30ef6…`, `DumpSHA256` `a4746acc…`, `LabArchive`
     (`a79f3f95…`, 144 files, 47 dirs, 109,688,122 B), and `Archived`: the
     **20** targets' `inventory_sha256`, equal to r4's allowlist for
     `InstallM5W5pppAbandon` (M-B's 20: the delivery, handoff and G4 stages
     exist; the delivery stage holds the five runs and `selectors-r1.json`,
     46 paths). **The receipt form is M-B's**: `m-b` (and `m-c`) pin the
     printed receipt line plus its newline, which is r4's `complete.json`
     byte for byte (r4 prints the canonical JSON it wrote); plan reads
     `state/complete.json` and requires that sha256;
   - **`Exact`**, as `m-b`'s rows:
     - `VerifiedInPlace`: the receipt's `verified_not_copied`, the **13**
       images: the store's and the capture's `root.ext4`, `data.ext4`,
       `memory.bin` (below `abandoned-w5ppp-i5/fleet/4e17ad4d…/checkpoint-{artifacts,captures}/85953374…/`),
       the source jail's two disks, the target jail's
       (`persistent-disks/8f6031a3…/jails/firecracker/8f6031a3…/root/`)
       `root.ext4`, `data.ext4` and **`checkpoint-memory.bin`** (the
       launch's payload copies, at the manifest's digests), and the
       candidate's two;
     - `SpecialFiles`: the receipt's `special_files_not_copied`, the
       stopped source jail's six entries, in order;
     - `Removals`: the **nine** required secrets: the five CP files in
       `control-plane-configuration/private/`, `server-ca/ca-key.pem`, the
       two tickets and `lab-fs/service-agent/identity.json` (the revoked
       node `e3165992…`'s key and certificate);
     - `KeptSecretLike`: **none**;
     - **`RequiredLabFiles`, new for `m-d`** (coordinator decision, 1
       December): the two lab files M-D.7 did not observe directly (report
       deviation R3; the pinned observer lists only `lab-fs`'s top level):
       `abandoned-w5ppp-i5/fleet/4e17ad4d…/persistent-ownership/8f6031a3….prepared.json`
       and `workspace/persistent-network/8f6031a3….released.json`. No new
       observer: the plan's own listing is the observation.
2. **The target jail's `checkpoint-memory.bin`.** The purge accepted only
   `root.ext4`, `data.ext4` and `memory.bin` below the abandoned owner as
   verified-in-place images. r4's `w5ppp-i5` shape also verifies the
   transition launch's memory copy in place, so the purge now accepts
   exactly that one path (`launchMemory`: the quarantined owner's
   `persistent-disks/<launch op>/jails/firecracker/<launch op>/root/checkpoint-memory.bin`)
   and no other `checkpoint-memory.bin`. Without it M-D's receipt would
   refuse at plan.
3. **The required lines.** Each `RequiredLabFiles` path must be a regular
   file of the copy in r4's records (the settled lab filesystem less the
   images verified in place), so `derive` refuses a binding naming a
   directory or a path r4 did not record. Plan then requires each one in
   the live `lab-fs`, as recorded (kind, owner, mode, size, sha256, on the
   data anchor's device), **before** the whole-anchor comparison: an absent
   one refuses with `required lab file … is absent: stop before any
   removal`, a changed one with `… differs …`. Plan prints them as
   `required:` allowlist lines and as `required_lab_files` in its JSON
   (path and the record plan observed, inode included). Apply requires
   them unchanged, inode included, before its first removal and again after
   its last, before the receipt. They are kept: never a removal and never a
   verified image (`check()`).
4. **The nine and nothing else**, decided from the evidence: the plan's lab
   inventory (`plan.json` `m5.lab_fs`, 200 paths before 02n, 02q and 03)
   names one class file, `service-agent/identity.json`. There is no
   `certificate-recovery*`, `.identity-*` or publication credentials, and
   every guest image is verified in place. Its 154 files less the 13 images
   are 141 files, plus the three written after plan (02n's
   `8f6031a3….released.json` and 03's two forwarding rollback records) = 144,
   and 45 directories plus the quarantine's two = 47: the receipt's counts.
   No lab name is secret-like. The evidence has no per-file inventory of the
   renamed trees (the plan prints `inventory_paths` only), so, as for
   `m-c`, L.1 is their first per-file listing, and anything else on lab02
   (an optional class, a secret-like name in a stage) refuses plan naming
   `exact`: a reviewed binding change and a new `PURGE_SHA`, never an edit
   on lab02.
5. `Teardowns = []*Teardown{MA, MB, MC, MD, W6}`; the three payloads take
   `TEARDOWN=m-d` (`ARCHIVE=m5-20261130`,
   `TSTATE=/opt/agents-cloud-lab/m5-teardown-20261130/state`). `w6` moves to
   the REV_S5 reinstall ([W6 binding checklist](#w6-binding-checklist)),
   still pending.
6. Tests: `spec_test.go` `TestMDBindingIsTheReport` (every value; the 20
   targets, the 13 verified images and the six special files each pinned by
   a digest computed by script from `receipt.json`; the exact rows and the
   two required lines) and `TestRequiredLabBindingChecks`; the fixture's
   `abandon-w5ppp` mode (r4's `w5ppp-i5` layout: the transition's prepared
   record and route in the quarantine, the target jail with its three
   images verified in place, the release record) through plan, apply, every
   shared tamper case and crash-resume; `purge_md_linux_test.go` (the exact
   set: unreviewed recorded secrets refuse only with the exact rows, and
   every edited row refuses at plan and apply; each required line absent
   from r4's records, absent or changed at plan, removed or replaced
   between plan and apply, or removed before the receipt refuses before any
   removal or receipt; a tampered plan line refuses); and the end-to-end on
   archives r4's own `w5ppp-i5` code wrote (`abandon-w5ppp`), bound with
   `MD`'s removal set, kept names and required lines verbatim.
7. **Pins PR after merge:** rebuild `lab-m5-purge` twice from the merge
   (L.2), fill `PURGE_SHA` and the six rows, set `AWAITING` false, as #825
   did for `m-c`.
8. **Part L** (lab02, `T9=m-d`) after that pins PR merges, **one run**:
   L.1–L.6 below with the M-D values, M5-H9(b) as for `m-b`.
9. **Part M** (Mac, `m5-lab02-install-20261130/private`, W2‴'s `$P`) is
   REV_S5 step 8b: only after the **REV_S5 reinstall has started from fresh
   keys and sessions** ([part M](#part-m-mac-separate-after-part-l-passed),
   "For M-D"). Until then the directory stays as it is.

### r4 and the lab filesystem

What G3 leaves for the r4 teardown (G10) to bind, beyond r3's scope:

- **Journal and receipts.** The tool's journal and receipts are in
  `/var/lib/agents-cloud-m5-install` (host filesystem). The installer's journal
  (`service-install/intent.json`, `complete.json` with
  `resume_retirement_policy`), the node state (`service-agent`) and
  `service-network` are **on the lab filesystem**: r4 must read and archive them
  before it unmounts, and its strict decoders must declare the policy key.
- **Order.** Stop node, helper and network units; verify no VMM, jailer or
  runtime UID; the transition-aware workspace drain; every G4 fault record (the
  proof's and W3b's settled one, `M5Spec.FaultSettled`, see
  [r4 and the W3b records](#r4-and-the-w3b-records)) shows
  `cleared` (no project 46104 usage or limit; project IDs and quota records live
  inside the filesystem and go with it); archive as above; `umount` the mount
  point (refuse if busy; never lazy); `losetup -d` the device named in the
  `data-fs` receipt only after checking its `backing_file` is the image; verify
  the device is gone and no other loop device is backed by the image
  (`losetup -j`); only then remove the image, its directory and the then empty
  mount point, and verify the data XFS's free space rose by the image size
  (an unlink while a loop holds the file frees nothing); remove the tool's
  other paths (CP, inputs, accounts, route account) as r3 does. r4 never
  unmounts the data XFS itself.
- **Data XFS listing (M5-H11).** The image directory
  `/var/lib/agents-cloud/lab-m5-workspace-fs` and the mount point
  `m5-desktop-runtime` are direct children of `/var/lib/agents-cloud`, which
  r3's `preservedListings` (`internal/m3teardown/spec.go`) holds unchanged
  except for allowlisted removals. r4 must list both as installation paths it
  removes (root `0700`, recorded in the tool's journal), and treat any other
  new child of `/var/lib/agents-cloud` as unrelated and preserved.
- **After a reboot (escalation only).** The image exists with no loop device
  and no mount, and the installer state that lived on the lab XFS is not
  visible. r4 must refuse to remove the image in that state unless its plan
  attaches it read-only first and archives what it must, or a separate reviewed
  decision accepts losing it.
- **Nothing persistent.** The tool writes no fstab entry or mount unit, and the
  services are not enabled at boot. A reboot loses the loop device and the
  mount. `service-apply`, and so replay, refuses unless the observed data
  device, inode and mount ID equal the plan's snapshot (`sameHost`,
  `internal/serviceinstall/apply.go`), so after a remount the installation
  cannot be replayed and must be torn down (and after I.4 a reboot is an
  escalation in any case).
- **Same boot.** The `data-fs` receipt records the boot ID; `node-prepare`,
  `plan-review` and `apply-verify` refuse on another boot, and r4 should too.
- **Copies.** The two image copies and the Firecracker/jailer copies are inside
  the lab filesystem; the source candidate in `/var/lib/agents-cloud/linux-images`
  and the kernel are only read. The W1 build stage
  `/opt/agents-cloud-lab/linux-build-<REV_S8>-<DAY>` and the candidate directory
  stay as build evidence; r4 does not remove them.

## M5-H9: purge of the archived secrets

**Decision.** M5-H9 = **archive, then purge** (coordinator, 2026-11-22,
under the user's delegation; [W6 end-of-run
decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)). r4 archives and
purges nothing. This section is the purge, the M5 counterpart of the M3 H3′
purge ([fresh-cycle runbook](m3-lab02-fresh-cycle.md#purge-archived-secrets-h3-the-19-november-installation),
`cmd/lab-m3-purge`). It has two parts:

Status (M-A): **part L ran once on 2026-11-22: pass**
([purge report](../reports/m5-lab02-purge-l-ma-2026-11-22.md)). It ran on lab02
from 12:34:42 to 12:37:00 UTC (parent observations 12:34:41 and 12:37:10),
from the pins merge `4c8e5e0b`
(`lab-m5-purge` `6a4a30ca…`):
- plan `96044d39b9e0c3d91d797d0b7b8c17903716cd576e217755c39bbdb0acfbe446`;
- receipt `b4c1de6fdcb4635eac5fdfd068ce85f9bafa7ff6d66e4c5a5b32f85c6cc4e640`;
- 9 files removed (the nine required, no optional);
- `secret_matches=0`;
- retained anchors and teardown state unchanged;
- parent comparison equal.

Do not run part L for `m-a` again: plan is one-run. **Part M (Mac) for M-A ran
once on 2026-11-22: pass** ([part M report](../reports/m5-mac-purge-m-install-20261121-2026-11-22.md)),
on `m5-lab02-install-20261121/private` only, from 16:24:59 to 16:25:22 UTC, with
`mac-secret-purge.py` `95ed3d54…`:
- plan `8d4e55e2f41ca165a775903a97400e76ab374c14651a5596a0a6db7ff6449cd4`;
- receipt `10ec8c5cea3237514ca09a6b20422bfb2fe10819941fee471ddf670a0262bd11`;
- 7 files removed (the seven above), 42 kept;
- M.4 `secret_matches=0`;
- no APFS local snapshot, no Time Machine destination, FileVault on.

Do not run part M for `install-20261121` again (its state directory
`m5-lab02-mac-purge-m-a-20261122` holds the plan, journal and receipt).

Status (M-B): **the `m-b` binding is written** (M-B attempt 3 applied on
2026-11-23, [report](../reports/m5-lab02-mb3-2026-11-23.md); values in
[the plan](#m5-h9-for-m-b-the-m-b-purge-binding-plan)), with its exact rows.
**Part L for `m-b` ran once on 2026-11-24: pass**
([purge report](../reports/m5-lab02-purge-l-mb-2026-11-24.md)), from the pins
merge `40736ab6` (`lab-m5-purge` `711ed625…`), on lab02 from 07:37:33 to
07:41:05 UTC (parent observations 07:37:33 and 07:41:06; an operator takeover
of a window closed at 2026-11-23T23:48:49Z):
- plan `dfff5efbe1796bded10e08dc254a1e76aae9a039160a0c8447529bac9119babc`;
- receipt `30047db50a918d058df011da9cb400e1b8b99ee100d382489d9a083bd4316336`;
- 9 files removed, exactly `MB.Exact.Removals` (no optional class present);
- `secret_matches=0`;
- the 16 retained anchors (M3, d03d and the M-A `m5-20261120` four) and the
  teardown state unchanged;
- parent comparison equal.

Do not run part L for `m-b` again: plan is one-run. **Part M for the W2′
install** (`m5-lab02-install-20261122/private`) waits until the W2″ reinstall has started from fresh keys and sessions. W6's
binding moves to the REV_S3 reinstall.

Status (M-C): **the `m-c` binding is written** (MC-R r4 applied on
2026-11-30 on r4's accept-loss route, [report](../reports/m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november);
values in [the plan](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss)),
with its exact rows and a `Loss` binding: no `lab-fs` exists, so the purge
removes only the eight required secrets archived outside the image.
**Part L for `m-c` has not run**: the binding merged as `bf29e5dc` (#823)
and its pins PR filled `PURGE_SHA` (`300992d5…`) and the six rows, so part L
is one run from here. **Part M for the W2″ install**
(`m5-lab02-install-20261127/private`) is REV_S4 step 8b, after the W2‴
reinstall has started from fresh keys and sessions. W6's binding moves to
the REV_S4 reinstall (W2‴).

Status (M-D): **the `m-d` binding is written** (M-D resumed and applied on
2026-12-01, [report](../reports/m5-lab02-md-2026-12-01.md); values in
[the binding](#m5-h9-for-m-d-the-m-d-purge-binding)), with its exact rows
and two required lab files. **Part L for `m-d` has not run**: the binding merged as
`1127d764` (#889) and its pins PR filled `PURGE_SHA` (`75e00db2…`) and the
six rows, so part L is one run from here. **Part M for the W2‴ install**
(`m5-lab02-install-20261130/private`) is REV_S5 step 8b, after the REV_S5
reinstall has started from fresh keys and sessions. W6's binding moves to
the REV_S5 reinstall.

- **part L** on lab02: `cmd/lab-m5-purge` (`internal/m5purge`) and the payloads
  in `scripts/lab/m5_lab02_purge/`;
- **part M** on the Mac: `scripts/lab/m5_lab02_purge/mac-secret-purge.py`.

The same code serves every bound teardown. One binary binds them all
(`internal/m5purge` `Teardowns`, chosen with `TEARDOWN=` / `--teardown`):

| `--teardown` | Teardown | Anchors | Status |
| --- | --- | --- | --- |
| `m-a` | the [M-A](#m-a-abandon-teardown-of-the-w3c-stuck-installation-r4-abandon-mode-22-november) abandon teardown of the W3c-stuck install (r4 `ac5440b3`, applied 22 November, [report](../reports/m5-lab02-ma2-2026-11-22.md)) | `m5-20261120` | **bound**: every value below is from the M-A report and receipt. Part L **done** 2026-11-22 (receipt `b4c1de6f…`); part M **done** 2026-11-22 (Mac receipt `10ec8c5c…`) |
| `m-b` | the [M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november) abandon teardown of the W5-stuck W2′ install (r4 `7b36a639`, dead node form, applied 23 November, [report](../reports/m5-lab02-mb3-2026-11-23.md)) | `m5-20261122` | **bound** with exact rows ([plan](#m5-h9-for-m-b-the-m-b-purge-binding-plan)); merged `64ebdc32` (#618), `PURGE_SHA` `711ed625…` pinned at that merge. Part L **done** 2026-11-24 (receipt `30047db5…`, [report](../reports/m5-lab02-purge-l-mb-2026-11-24.md)); part M of `install-20261122/private` after W2″ has fresh secrets |
| `m-c` | the [M-C](#m-c-abandon-teardown-of-the-w3-stuck-installation-r4-abandon-mode-w3pp-e4-27-november) abandon teardown of the W3″-stuck W2″ install on r4's accept-loss route (r4 `49f6cfa3`, `w3pp-e4-cold`, applied 30 November, [report](../reports/m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november)) | `m5-20261127` | **bound** with exact rows and `Loss` ([plan](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss)); merged `bf29e5dc` (#823), `PURGE_SHA` `300992d5…` pinned at that merge. Part L **not run**; part M (`install-20261127/private`) is REV_S4 step 8b |
| `m-d` | the [M-D](#m-d-abandon-teardown-of-the-w5-stuck-installation-r4-abandon-mode-w5ppp-i5-30-november) abandon teardown of the W5‴-stuck W2‴ install (r4 `58a3b7f3`, `w5ppp-i5`, applied 1 December after the resume, [report](../reports/m5-lab02-md-2026-12-01.md)) | `m5-20261130` | **bound** with exact rows and two required lab files ([binding](#m5-h9-for-m-d-the-m-d-purge-binding)); merged `1127d764` (#889), `PURGE_SHA` `75e00db2…` pinned at that merge. Part L **not run**; part M (`install-20261130/private`) is REV_S5 step 8b |
| `w6` | the W6 success-path teardown ([M](#m-teardown-window-w6)); the W2′, W2″ and W2‴ installs never reach it (M-B, M-C and M-D replace it), so it moves to the REV_S5 reinstall | that reinstall's name | **pending**: plan, apply and all three payloads refuse until the [W6 binding](#w6-binding-checklist) is filled |

### M5-H9 for M-C: the m-c purge binding (accept-loss)

r4 purges nothing. MC-R r4 tore the W2″ install down on r4's accept-loss
route ([the route](#the-accept-loss-route-of-w3pp-e4-cold); the user's
recorded decision `689a63cc…`): the lab image was removed unattached, so
its contents (node identity, workspace, journals) are gone, not archived.
What r4 archived outside the image (the CP configuration, the server CA,
the inputs and services configuration with the two tickets, the forward
home, binaries, install tool and journal) is purged as a **new** binding
`m-c` (`--teardown m-c`, `ARCHIVE=m5-20261127`). This section follows the
accept-loss paragraph "M5-H9 and the `m-c` purge binding" and the receipt,
not the earlier `lab-fs` expectations of M-C.0 and the accepted-boot list
(both marked superseded).

**Status: the `m-c` binding is written** (`internal/m5purge` `MC`, the m-c
binding PR after MC-R r4 applied,
[report](../reports/m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november),
PR #798 merged as `9efa7ae6`; this binding is PR #823, merged as
`bf29e5dc`). Its `PURGE_SHA` and the M5-H9 pin rows are re-pinned at that
merge by its pins PR ([pins](#pins-of-the-m5-h9-purge-files):
`lab-m5-purge` `300992d5…`; `AWAITING` is false). Part L for `m-c` has not run.

1. `MC = &Teardown{Name: "m-c", Report: "docs/reports/m5-lab02-mc-2026-11-28.md",
   Install: m3teardown.InstallM5W3ppColdAbandon, Abandon: "w3pp-e4-cold", Loss: &Loss{…}, …}`.
   Every value was copied by script from the MC-R r4 evidence
   (`m5-lab02-mc-20261130-cold-r4`, never `private/`), never typed:
   - from the receipt line MC-R.6 printed (`apply/output.txt` line 3, equal
     to `receipt.json`; its sha256 with its newline is `ReceiptSHA256`
     `54dece84…`): `ManifestSHA256` `6eb82ab6…` (= MC-R.4's plan),
     `JournalSHA256` `690b69ea…`, `DumpSHA256` `ba92ed3c…`, and `Archived`:
     the **17** targets' `inventory_sha256`, equal to r4's allowlist for
     `InstallM5W3ppColdAbandon` (M-B's 20 less the handoff, delivery and G4
     stages, which never existed for the W2″ install), none in the data
     anchor;
   - **no `LabArchive`**: the receipt's `m5.lab_fs_archive` has no target,
     no files and no digest;
   - **`Loss`, new for `m-c`**: `Image`
     `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`,
     `DecisionSHA256` `689a63cc…` (= `loss-decision.txt`'s digest),
     `BootID` `c1613882-bc6d-4db9-8b52-352ee9565fe3`, `HelperClose`
     `never-started-after-reboot`, `RunSSHDRecreated` `["plan"]`, and
     `RunningServicesAdded` `["fwupd.service"]` (lab02's firmware daemon,
     present before the install; recorded by r4, bound exactly as the
     receipt has it);
   - **`Exact`**: `VerifiedInPlace` empty (nothing was verified or copied),
     no `SpecialFiles`, `Removals` the **eight** required secrets outside
     the image (the five CP files in `control-plane-configuration/private/`,
     `server-ca/ca-key.pem`, the two tickets), `KeptSecretLike` **none**.
2. **The accept-loss shape, and only it.** With `Loss` set, plan and apply
   require:
   - the receipt's `lab_fs_unmounted` and `loop_detached` **false** and
     `image_removed` true;
   - the receipt's `m5.cold` byte-equal (as JSON) to the manifest's, with
     its `accept_loss` record of the bound image and decision;
   - `m5.lab_fs_archive` exactly the not-archived record (the image, the
     manifest's statement, the decision, an empty `verified_not_copied`,
     nothing else) and `steps/09a-lab-fs-archive.done.json` equal to it;
   - `steps/06-paths-settled.done.json` with **no** settled tree;
   - the receipt's boot, helper close, `run_sshd_recreated` and
     `unrelated_running_services_added` equal to `Loss`;
   - the data anchor `/var/lib/agents-cloud/.recovery-m5-20261127` holding
     only its root and `owner.json` (a `lab-fs`, a `lab-fs.partial` or any
     other path refuses).

   Without `Loss` (M-A, M-B, W6) the purge requires the lab filesystem
   unmounted, detached and copied, and refuses a not-archived record or an
   `accept_loss` binding. `Loss` is accepted only on r4's accept-loss
   installation (never the attach record `InstallM5W3ppColdAttachAbandon`),
   and never with a lab archive, a verified image, a special file or a
   removal in the data anchor.
3. **The eight and nothing else.** MC-R r4's evidence holds no per-file
   inventory of the renamed trees (the r4 plan prints the entries and their
   counts, not their paths), so the eight are the class table's required
   rows outside the lab filesystem at the receipt's targets. The trees are
   M-B's shapes for the same install tool and product installer, where
   nothing optional and nothing secret-like was found. If lab02 holds
   anything else (publication credentials, a secret-like name), plan
   **refuses** naming `exact`: a reviewed binding change and a new
   `PURGE_SHA`, never an edit on lab02. L.1's independent observation is the
   first listing of these trees.
4. `Teardowns = []*Teardown{MA, MB, MC, W6}`; the three payloads take
   `TEARDOWN=m-c` (`ARCHIVE=m5-20261127`,
   `TSTATE=/opt/agents-cloud-lab/m5-teardown-20261127/state`). `w6` moves to
   the REV_S4 reinstall ([W6 binding checklist](#w6-binding-checklist)),
   still pending.
5. Tests: `spec_test.go` `TestMCBindingIsTheReport` (every value, the 17
   targets, no lab archive, the `Loss` and exact rows) and
   `TestLossBindingChecks`; the fixture's `cold-loss` mode (r4's
   `w3pp-e4-cold` allowlist, an empty settled record, the not-archived 09a
   record, the receipt's accept-loss fields) through plan, apply, the shared
   tamper cases and crash-resume; `purge_mc_linux_test.go` (every other
   receipt shape, step record and data anchor content refuses; every edited
   `Loss` value or exact row refuses at plan and apply; a recorded extra
   refuses; a binding without `Loss` refuses this receipt and `Loss`
   refuses a copied archive); and the end-to-end on archives r4's own code
   wrote on its accept-loss route (`cold-loss`), bound with `MC`'s removal
   set and kept names verbatim: exactly the eight.
6. **Pins PR after merge:** rebuild `lab-m5-purge` twice from the merge
   (L.2), fill `PURGE_SHA` and the six rows, set `AWAITING` false.
7. **Part L** (lab02, `T9=m-c`) after that pins PR merges, **one run**:
   L.1–L.6 below with the M-C values, M5-H9(b) as for `m-b`.
8. **Part M** (Mac, `m5-lab02-install-20261127/private`, W2″'s `$P`) is
   REV_S4 step 8b: only after the **W2‴ reinstall has started from fresh
   keys and sessions** ([part M](#part-m-mac-separate-after-part-l-passed),
   "For M-C"). Until then the directory stays as it is.

### What the purge takes as input

Only the teardown's own records, never the live archive alone. They are read
from r4's state directory (`<r4 Stage>/state`, root `0700`) and bound to the
report:

| Record | M-A value | M-B value | M-C value | M-D value | Bound how |
| --- | --- | --- | --- | --- | --- |
| `manifest.json` | `5f12c26f93f05c932301bbd7f96e4459fee637c4df14c338ac2ae592fef4e6ec` | `1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509` | `6eb82ab6d99d91d82632176b05bdfc157e59f17ede0fbaf621ca5a3c0ca3e169` | `b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc` | file sha256; the operator also passes it (`MANIFEST_SHA`) and it must be equal |
| `complete.json` (the receipt) | `daf16f1fc797364b90bb222ecab7c455bfc94f0cb133d3cf598b7152fa8ae066` | `c510f2919b9093b99abb82f1719450fb0c24ce346cb86281d222f7bf91103ba8` | `54dece84e0d54df5622f309f59bb135faf4ed589ca22fb8469aa752157a4b821` | `3170736df207a148869e1cd6dd817c55beda264b8bb0e6976b3114846c13954f` (`m5-lab02-md-resume-20261201/apply/output.txt` line 3 = `receipt.json`) | file sha256 = the receipt line the apply printed plus its newline (M-A: `m5-lab02-ma2-20261122/apply/output.txt` line 3; M-B: `m5-lab02-mb3-20261123/apply/output.txt` line 3; r4 prints the canonical JSON it wrote) |
| install journal | `bc7cae92c06460fd13f0dddedc7227f972794414c1a0e8b3a07c2a140a2c7a1e` | `13529c17ff155da75e9899393c57c611ab845cfa912f009efde604b11312bff8` | `690b69ea714da16000f0c701103e0b81d29aa2d2dd20d257defac3e92e2a4134` | `73d30ef68df2093ffa83f3f8ddafa39f0b8e32d5c8dc0f620ad537746e6ad49e` | receipt = manifest = binding |
| `database.dump` | `e2b3a39de255f359da8a130cb7779ffa29f3bbf95f5c96bd1bb83b31ea4279ff` | `dbadec56ed4be0eebdebc427405ae811eaf778bbe4e0e5fe8a1ef95c0c5941db` | `ba92ed3ca1e70346b456f1a68e4f2fb80183acac23e0980ae0597f4c458a356b` | `a4746acc8854331f8854f4ec55b4a7d7ea3468ca635e012d793dc0f05bd10583` | receipt = binding = the file |
| lab archive (`m5.lab_fs_archive`) | `61136b71e6543f23e729b85c31a98bc3b4d9a5c21cd0b3b6c3dd1321cc44017a`, 844 files, 51 dirs, 61,589,896 B | `97a415ff685ac74c70973e1321173744d7e4f1b24287274db9c7a22dff9b58db`, 561 files, 41 dirs, 60,389,553 B | **none** (accept-loss): `not_archived` the image `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`, with the statement and the decision `689a63cc…`; 0 files, no target, no `verified_not_copied` | `a79f3f95076f8f24774510c2f60feadc56dfff0be370e70acb8cd737bff68ca5`, 144 files, 47 dirs, 109,688,122 B | receipt = `steps/09a-lab-fs-archive.done.json` (byte-equal as JSON) = binding; and re-derived (below) |
| `steps/06-paths-settled.done.json` | the settled lab filesystem (exactly one tree, `m5-desktop-runtime`) | the same | **empty** (no tree settled: the lab filesystem was never mounted) | the same as M-B | its normalized digest, less the paths verified in place, must equal the lab archive's |
| the archived trees | 19, each `inventory_sha256` in full (`internal/m5purge/spec.go` `MA.Archived`; the report's table shows the prefixes) | 20 (`MB.Archived`: M-A's 19 plus `handoff-stage`) | 17 (`MC.Archived`: r4's `w3pp-e4-cold` allowlist; no handoff, delivery or G4 stage), none in the data anchor | 20 (`MD.Archived`: r4's `w5ppp-i5` allowlist, M-B's targets at `m5-20261130`) | receipt = manifest inventory = binding, per target; targets and sources = r4's allowlist for `InstallM5W3cAbandon` / `InstallM5W5Abandon` |
| exact rows (`Exact`) | none (bound before they existed) | `MB.Exact`: the ten `verified_not_copied` images, the six special files, the nine removals, no kept secret-like name | `MC.Exact`: no image, no special file, the **eight** removals, no kept secret-like name | `MD.Exact`: the 13 `verified_not_copied` images (with the target jail's `checkpoint-memory.bin`), the six special files, the nine removals, no kept secret-like name, and the two **required lab files** (`RequiredLabFiles`) | derived at plan and at apply; anything else refuses |
| accept-loss record (`Loss`) | none | none | `MC.Loss`: receipt `lab_fs_unmounted` and `loop_detached` false, `image_removed` true; `m5.cold` equal to the manifest's, with `accept_loss`; boot `c1613882…`; helper close `never-started-after-reboot`; `run_sshd_recreated` `["plan"]`; `unrelated_running_services_added` `["fwupd.service"]` | none | receipt = manifest = binding at plan and at apply; any other shape refuses, and a binding without `Loss` refuses this one |

What r4's code defines, and so what the purge expects (decided from
`internal/m3teardown` m5.go, m5_apply.go, m5_abandon.go, not guessed):

- **The renamed trees.** `m5Allowlist`: 19 entries (abandon: no handoff stage)
  in the `/etc`, `/opt` and `/var/lib` anchors, each renamed with its inodes, so
  each must equal the manifest's inventory **inode for inode**. No M5 entry has
  a settled or forwarding mutation: those trees live on the lab filesystem.
- **The lab filesystem copy.** 09a copied the settled lab filesystem into
  `/var/lib/agents-cloud/.recovery-m5-20261120/lab-fs` (the data anchor holds
  only `owner.json` and `lab-fs`). A copy has new inodes, so the purge compares
  it path by path by kind, owner, mode, size and sha256 against the settled
  record **less** `verified_not_copied` (the candidate's two images and, in
  the abandon mode, the abandoned owner's eight guest images, which went with
  the lab image at 09d) and without the jail's special files (never copied).
  Plan records each lab path's device and inode, and apply requires them.
- **The quarantine.** In the abandon mode the abandoned owner is under
  `lab-fs/abandoned-w3c-f4/fleet/` (02q's rename, then the copy).

**The real tree is verified by plan.** The code-defined layout above was
checked against the M-A evidence without lab access: the M.3 plan output's
lab inventory (pre-02q, 894 paths after the three moves and the skips) and
the receipt's counts differ by exactly the two forwarding rollback records
03 writes after plan (`service-network/<boot>/rollback.json`,
`rolled-back.json`: 842 + 2 = 844 files). The exact tree is known only to
plan: anything else on lab02 refuses there, before anything is written but
the purge's own state directory.

### What it removes, and what it keeps

A recorded regular file is removed only if exactly one row of the class table
(`internal/m5purge` `Secrets`, printed by `lab-m5-purge allowlist`) names it,
its recorded owner is one the row allows, and its mode is owner-only:

| Class | Where (archive target) | Required |
| --- | --- | --- |
| `database-url`, `server-tls-key`, `node-issuer-key`, `execution-signing-key`, `bootstrap-token` | `control-plane-configuration/private/` (the CP account) | yes |
| `server-ca-key` | `server-ca/ca-key.pem` | yes |
| `enrollment-ticket` | `input-configuration/ticket`, `services-configuration/ticket` (hash withheld everywhere) | yes |
| `publication-credentials` | `services-configuration/publication-credentials.json` | when installed |
| `node-identity` | `lab-fs/service-agent/identity.json`; an interrupted `.identity-<digits>` | `identity.json` |
| `node-certificate-recovery` | `lab-fs/service-agent/certificate-recovery.json`, `certificate-recovery-<64 hex>.json`, `.certificate-recovery-<digits>` | no |
| `guest-memory-image` | `lab-fs/{workspace,abandoned-*}/…/memory.bin`, `checkpoint-<32 hex>-memory.bin`, `checkpoint-memory.bin` (the restore jail's is `0444`, admitted) | no |
| `guest-disk-image` | `lab-fs/{workspace,abandoned-*}/…/{root,data}.ext4` (the candidate's `linux-images/` pair never matches) | no |

For M-A the expected removals are the nine required files (the five CP files,
`ca-key.pem`, two tickets, `identity.json`) plus any optional one plan finds.
The guest image classes find nothing in the M-A archive: every guest image
was verified in place and not copied (#550), and they went with the lab image.
They exist for W6: a success-path archive copies everything under r4's 1 GiB
bound, so a leftover `memory.bin` (512 MiB on the minimal profile) could be
in it.

For M-B the removals are **exactly** the same nine files at the
`m5-20261122` anchors (`MB.Exact.Removals`): no optional class is present,
and a present one refuses plan rather than being removed
([plan](#m5-h9-for-m-b-the-m-b-purge-binding-plan), item 2).

For M-C the removals are **exactly eight** files at the `m5-20261127`
anchors (`MC.Exact.Removals`): the nine less `identity.json`, which went
with the lab image (the accept-loss route archived no `lab-fs`). The lab
classes are not required on that route, and none can match: the data
anchor holds only `owner.json`
([plan](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss)).

For M-D the removals are **exactly** M-B's nine at the `m5-20261130`
anchors (`MD.Exact.Removals`), and plan also lists two **required** lab
files it keeps (`MD.Exact.RequiredLabFiles`): it refuses if either is
absent or changed, and apply re-checks them before the first removal and
after the last ([binding](#m5-h9-for-m-d-the-m-d-purge-binding)).

**Kept, and listed for review** (plan's `kept_secret_like_names` and
`kept_guest_data`):

- every other archived file, including `revoked.json`, the qualification
  history, the command inbox (signed, expired commands, not keys), the
  workspace records, manifests, kernels and binaries, and the anchors'
  `owner.json`;
- **guest and exec data**, not credentials: `service-agent/guest-execs|guest-files/*.json`
  (exec argv, env and output; file data), `*.result.json`, and Firecracker
  `state.bin` (vCPU and device state, no RAM pages; r4 archives it as
  evidence). They are listed so the review can see them; a reviewer who wants
  them gone needs a reviewed class added, not an edit on lab02;
- the teardown state (manifest, step journal, receipt, **`database.dump`**:
  the dropped database, kept as evidence as for H3′; the purge only hashes it);
- **every other recovery anchor** on lab02 (the M3 anchors, and for W6 the
  M-A anchors): any `.agents-cloud-recovery-*` in `/etc`, `/opt`,
  `/var/lib` and `.recovery-*` in `/var/lib/agents-cloud` other than the
  bound four. They are inventoried stat-only (identity, size, mtime and
  ctime; no content read) at plan and must be unchanged before the first
  removal and after the last.

### What the tool verifies, and how it removes

As `lab-m3-purge` (see [its section](m3-lab02-fresh-cycle.md#what-the-tool-verifies)),
with the M5 records:

- **Plan** writes only `/opt/agents-cloud-lab/m5-purge-<archive>/state/plan.json`
  (root `0600`) and only after: the host is lab02; r4 is not running (its lock
  is free); nothing is mounted at or under any anchor (bound or retained), the
  purge stage or the teardown state; each bound anchor is a root `0700`
  directory on ext4 or XFS whose tree equals the records above and whose
  `owner.json` is r4's; the walker meets no hardlink, special file, setuid or
  sticky bit, nested filesystem or symlink (except the archived enablement
  link); no process holds a secret by descriptor or mapping; the whole
  teardown state is inventoried with sha256.
- **Apply** re-derives the removal set and requires it to equal the plan
  (a lab removal is bound to the inode plan observed), re-takes every
  observation, and for each file: opens its directory through
  `O_NOFOLLOW|O_DIRECTORY` descriptors from the anchor down (each the planned
  inode), checks the file's identity and hashes it through one descriptor,
  writes an fsynced intent record, re-checks holders and ctime/mtime,
  `unlinkat`s it, fsyncs the directory and writes a done record. The receipt
  follows one barrier per touched directory and holds the before and after
  listings of those directories and the anchors' full after inventories.
- **Resume and idempotence:** an interrupted apply continues from its
  journal; a completed apply re-verifies and returns the same receipt; a torn
  record, a completion without an intent, an unexpected journal file or a
  changed receipt refuses; plan is one-run.

**What unlink does, and why there is no overwrite:** exactly as for H3′
([threat model](m3-lab02-fresh-cycle.md#what-unlink-does-on-lab02-and-why-there-is-no-overwrite)).
The anchors under `/etc`, `/opt` and `/var/lib` are on lab02's ext4 root
filesystem (qcow2 on the parent); the data anchor with `lab-fs` is on the data
XFS (`/dev/vdb`, a raw image on the parent). Unlink removes the names; the
bytes stay in free space. Two M5 specifics:

- **The lab filesystem's own blocks.** The original node identity and every
  guest image were on the 64 GiB lab XFS image, which r4 unlinked at 09d. Its
  blocks are free space on the data XFS now, untouched by this purge, and no
  name reaches them. Its earlier copies (the image's contents) are covered by
  the same media-level limits.
- **The control** is again that nothing authorizes: node `d4d897ac…` is
  revoked (M5-H7), the CP and its units are gone, the database and role are
  dropped (M5-H8), the CA, node issuer and execution key are trusted only by
  the archived configuration, and the forwarding account is removed.

### Human inputs

| ID | Decision | Form |
| --- | --- | --- |
| **M5-H9** | archive, then purge | given (22 November); quote it |
| **M5-H9(a)** | approval of this tool's PR and its pins PR, and the lab window for part L | review approval; window go-ahead (the coordinator, under the delegation) |
| **M5-H9(b)** | part L apply: go-ahead naming the reviewed `plan_sha256` | "apply purge plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation, valid only if every precondition and L.4 review item holds (the M-A form, 22 November): quote it verbatim, and record that the L.4 review held item by item, the pre-apply re-check time, and the `PLAN_SHA` the apply payload names |
| **M5-H9(c)** | part M: go-ahead naming the reviewed Mac `plan_sha256`, after the precondition below | "purge the Mac plan `<plan_sha256>`"; or the coordinator's advance GO under the delegation for one named `--dir`, valid only if the precondition and every M.2 review item hold (the M-A form, 22 November): quote it verbatim, and record that the M.2 review held item by item, the pre-apply re-check time, and the `--plan-sha256` the apply named |

### Part L: lab02

`K` is a clean checkout at or after this tool's pins merge. Gate, lid and A.G
as every window (the gate closed for the window, the labci drain). Between
plan and apply send nothing else to lab02. Each step is sent **once**; only
an interrupted apply is re-sent (L.5).

```bash
X9=$K/scripts/lab/m5_lab02_purge   # the purge payloads and the Mac helper (pinned below)
T9=m-d; A9=m5-20261130             # M-A, M-B, M-C (done): T9=m-a A9=m5-20261120, T9=m-b A9=m5-20261122, T9=m-c A9=m5-20261127; w6 once bound
E=$TOOLS/m5-lab02-secret-purge-$T9-$DAY; mkdir -m 0700 "$E"
```

The steps below give M-A's expectations (its part L ran on 22 November),
then **for M-B** the values of `MB` (its part L ran on 24 November), then
**for M-C** the values of `MC` (its part L ran on 30 November), then **for
M-D** the values of `MD` (only these hold for `T9=m-d`).

1. **L.1 Pre-checks and the independent observation (read-only).**
   [A](#a-pre-checks-every-window) items for the Mac and the gate, A.G, then:

   ```bash
   /usr/bin/python3 "$PO" "$E/parent-before.json"
   compose "$E/observe-before.sh" "$X9/purge-observe.sh" TEARDOWN=$T9 WHEN=before; send "$E/observe-before" "$E/observe-before.sh"
   ```

   For each of the four anchors it prints every path's kind, `uid:gid`,
   mode, links, size (files only), inode and sha256, never contents; tickets'
   hashes are `withheld`; `class=` tags the files the table names and
   `keep=guest-data` the kept guest data. Expect for M-A:

   - four anchors, `ext2/ext3` for `/etc`, `/opt`, `/var/lib`, `xfs` for the
     data anchor; the data anchor holds `owner.json` and `lab-fs` only (no
     `lab-fs.partial`);
   - `lab-fs` holds 896 paths (its root, 844 files, 51 directories) and the
     top-level entries the report lists (`abandoned-w3c-f4`,
     `firecracker-v1.16.0-x86_64`, `jailer-v1.16.0-x86_64`, `linux-images`,
     `service-agent`, `service-install`, `service-network`, `workspace`);
     `linux-images/candidate-aXSTmFd4/` is empty and no `root.ext4`,
     `data.ext4` or `memory.bin` is listed anywhere in `lab-fs`;
   - `class=` on the nine required files and any optional ones;
     `keep=guest-data` on the `state.bin` copies and any exec records;
   - the teardown state: `manifest.json` `5f12c26f…`, `complete.json`
     `daf16f1f…`, `database.dump` `e2b3a39d…`;
   - `retained=` lines for the M3 anchors still on lab02 (record their counts
     and digests); `absent plan.json`.

   **For M-B** (`T9=m-b`):

   - the same four filesystems; the data anchor holds `owner.json` and
     `lab-fs` only;
   - `lab-fs` holds 603 paths (its root, 561 files, 41 directories), top
     level `abandoned-w5-i2`, `firecracker-v1.16.0-x86_64`,
     `jailer-v1.16.0-x86_64`, `linux-images`, `service-agent`,
     `service-install`, `service-network`, `workspace`;
     `linux-images/candidate-aXSTmFd4/` is empty, and no `root.ext4`,
     `data.ext4`, `memory.bin`, socket or device node is listed in `lab-fs`;
     no `revoked.json` (dead form) and no `certificate-recovery*` or
     `.identity-*` file;
   - per renamed tree, M-A's path counts plus `handoff-stage` (15 paths) and
     the 40-path `delivery-stage` (the plan's `inventory_paths`: `/etc`
     anchor 41 paths with its root and `owner.json`, `/opt` 83, `/var/lib` 19,
     the data anchor 605);
   - `class=` on exactly the nine files of `MB.Exact.Removals`
     (`secret_matches=9`); `keep=guest-data` on exactly six: the two
     `state.bin` below `abandoned-w5-i2/fleet/ccd2c3b7…/checkpoint-{artifacts,captures}/c7fdb796…/`
     and the four `service-agent/guest-execs/*.json`;
   - the teardown state: `manifest.json` `1c0565c6…`, `complete.json`
     `c510f291…`, `database.dump` `dbadec56…`;
   - `retained=` lines for the M3 anchors **and the four M-A anchors**
     `m5-20261120` (purged on 22 November; stat-only, record their counts and
     digests); `absent plan.json`.

   **For M-C** (`T9=m-c`):

   - the same four filesystems; the data anchor
     `/var/lib/agents-cloud/.recovery-m5-20261127` holds **`owner.json`
     only**: no `lab-fs`, no `lab-fs.partial` (the accept-loss route);
   - the 17 renamed trees (no `handoff-stage`, `delivery-stage` or
     `g4-fault`); record each anchor's path count (this is the first
     per-file listing of these trees);
   - `class=` on exactly the eight files of `MC.Exact.Removals`
     (`secret_matches=8`), no `lab-fs/` line and no `keep=guest-data` line;
     any other `class=` line stops part L before L.4 (plan would refuse it);
   - the teardown state: `manifest.json` `6eb82ab6…`, `complete.json`
     `54dece84…`, `database.dump` `ba92ed3c…`;
   - `retained=` lines for the M3 anchors, the four M-A anchors
     `m5-20261120` and the four M-B anchors `m5-20261122` (both purged;
     stat-only); `absent plan.json`.

   **For M-D** (`T9=m-d`):

   - the same four filesystems; the data anchor holds `owner.json` and
     `lab-fs` only;
   - `lab-fs` holds 192 paths (its root, 144 files, 47 directories), top
     level `abandoned-w5ppp-i5`, `firecracker-v1.16.0-x86_64`,
     `jailer-v1.16.0-x86_64`, `linux-images`, `service-agent`,
     `service-install`, `service-network`, `workspace` (M-D.7's listing);
     `linux-images/candidate-aXSTmFd4/` is empty, and no `root.ext4`,
     `data.ext4`, `memory.bin`, `checkpoint-memory.bin`, socket or device
     node is listed in `lab-fs`; no `certificate-recovery*` or `.identity-*`
     file;
   - **the two required lab files are listed** (plain lines, no tag):
     `lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json`
     (`0:61002 600`, 975 B) and
     `lab-fs/workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf.released.json`
     (written by 02n after plan, so no evidence gives its record; its
     siblings are `0:61002 600`). Record both lines; plan must show the same records.
     If either is absent, part L stops here (plan would refuse it);
   - per renamed tree, the M-D plan's `inventory_paths` (the `/etc` anchor
     41 paths with its root and `owner.json`, `/opt` 89 with the 46-path
     delivery stage, `/var/lib` 19, the data anchor 194); this is the first
     per-file listing of the renamed trees;
   - `class=` on exactly the nine files of `MD.Exact.Removals`
     (`secret_matches=9`); `keep=guest-data` on exactly six: the two
     `state.bin` below `abandoned-w5ppp-i5/fleet/4e17ad4d…/checkpoint-{artifacts,captures}/85953374…/`
     and the four `service-agent/guest-execs/*.json` (the target jail's
     `checkpoint-state.bin` is kept untagged); any other `class=` line stops
     part L before L.4;
   - the teardown state: `manifest.json` `b8249582…`, `complete.json`
     `3170736d…`, `database.dump` `a4746acc…`;
   - `retained=` lines for the M3 anchors and the four anchors each of M-A
     `m5-20261120`, M-B `m5-20261122` and M-C `m5-20261127` (all purged;
     stat-only); `absent plan.json`.

   Record `secret_matches=<n>`. A count or hash that differs stops part L.
2. **L.2 Build** twice from this tool's pins merge commit (full 40-hex SHA),
   in the release container, byte-identical:

   ```bash
   for i in 1 2; do
     git -C "$K" archive <merge commit> | docker run -i --rm golang:1.27.3 sh -c \
       'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -buildvcs=false -ldflags=-buildid= -o /tmp/lab-m5-purge ./cmd/lab-m5-purge && cat /tmp/lab-m5-purge' > "$E/lab-m5-purge.$i"
   done
   cmp "$E/lab-m5-purge.1" "$E/lab-m5-purge.2" && mv "$E/lab-m5-purge.1" "$E/lab-m5-purge" && rm "$E/lab-m5-purge.2"
   shasum -a 256 "$E/lab-m5-purge"   # must be PURGE_SHA (the pin rows below)
   ```

   A different hash stops the phase.
3. **L.3 Stage.**

   ```bash
   compose "$E/stage-dirs.sh" "$X9/purge-stage.sh" TEARDOWN=$T9 WHAT=dirs;     send "$E/stage-dirs" "$E/stage-dirs.sh"
   /usr/bin/python3 "$U" "$E/lab-m5-purge" /opt/agents-cloud-lab/m5-purge-$A9/purge-r1/lab-m5-purge
   compose "$E/stage-binary.sh" "$X9/purge-stage.sh" TEARDOWN=$T9 WHAT=binary; send "$E/stage-binary" "$E/stage-binary.sh"
   ```

   Pass: `purge_stage_dirs_done`; then `lab-m5-purge: OK`, `root:root 500 1`.
4. **L.4 Plan** (read-only for the archive; writes `state/plan.json`):

   ```bash
   compose "$E/plan.sh" "$X9/purge-run.sh" TEARDOWN=$T9 ACTION=plan \
     MANIFEST_SHA=b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc \
     ANCHORS=/etc/.agents-cloud-recovery-m5-20261130,/opt/.agents-cloud-recovery-m5-20261130,/var/lib/.agents-cloud-recovery-m5-20261130,/var/lib/agents-cloud/.recovery-m5-20261130
   send "$E/plan" "$E/plan.sh"
   ```

   (M-A's plan used `MANIFEST_SHA=5f12c26f…` and the four `m5-20261120`
   anchors; M-B's `1c0565c6…` and the four `m5-20261122` anchors; M-C's
   `6eb82ab6…` and the four `m5-20261127` anchors.) A
   `refused:` here wrote nothing but the purge's state directory: stop,
   report it and do not resend; with the exact rows (`m-b`, `m-c`) a refusal
   that names `exact` means lab02 holds what the review did not see, and with
   `m-c` a refusal that names the accept-loss record or the data anchor means
   the receipt or the archive is not MC-R r4's; the fix is a reviewed binding
   change. With `m-d`, a refusal that names a **required lab file** means
   one of the two is absent or not as r4 recorded it: stop, report it, do
   not resend.

   The allowlist lines, then one JSON. Review, every item must hold:

   - **`teardown`**: `teardown` `m-a`, `abandon` `w3c-f4`; the manifest,
     receipt, journal and dump hashes above; `database: drop`;
     `control_plane_uid`/`gid` 987; the four anchors; 20 `archived` rows (the
     19 renamed trees with the bound `inventory_sha256`, then
     `lab_fs_copied` with `61136b71…`); `lab_verified_not_copied` exactly the
     receipt's ten paths; `lab_special_files_not_copied` the six jail entries.
   - **`removals`**: exactly L.1's `class=` lines (same paths, owner, mode,
     size, inode, sha256; `withheld` for the tickets), links 1.
   - **`kept_secret_like_names`**: empty or each entry reviewed (stop if
     unsure); **`kept_guest_data`**: L.1's `keep=guest-data` lines.
   - **`anchors`**: four rows (`ext4` ×3, `xfs`) with L.1's path counts.
   - **`retained_anchors`**: L.1's `retained=` anchors, same path counts.

   **For M-B**, every item must hold:

   - **`teardown`**: `teardown` `m-b`, `abandon` `w5-i2`; manifest
     `1c0565c6…`, receipt `c510f291…`, journal `13529c17…`, dump `dbadec56…`;
     `database: drop`; `control_plane_uid`/`gid` 987; the four `m5-20261122`
     anchors; 21 `archived` rows (the 20 renamed trees with `MB.Archived`,
     index 15 `handoff-stage` `017a41d3…`, then `lab_fs_copied` with
     `97a415ff…`); `lab_verified_not_copied` exactly `MB.Exact.VerifiedInPlace`
     (ten); `lab_special_files_not_copied` the six jail entries.
   - **`removals`**: exactly the nine of `MB.Exact.Removals` and L.1's
     `class=` lines (same paths, owner, mode, size, inode, sha256;
     `withheld` for the tickets), links 1.
   - **`kept_secret_like_names`**: empty (anything else refused already);
     **`kept_guest_data`**: L.1's six `keep=guest-data` lines.
   - **`anchors`** and **`retained_anchors`** as above (the M-A anchors are
     retained).

   **For M-C**, every item must hold:

   - **`teardown`**: `teardown` `m-c`, `abandon` `w3pp-e4-cold`; manifest
     `6eb82ab6…`, receipt `54dece84…`, journal `690b69ea…`, dump `ba92ed3c…`;
     `database: drop`; `control_plane_uid`/`gid` 987; the four `m5-20261127`
     anchors; **17** `archived` rows (`MC.Archived`) and **no**
     `lab_fs_copied` row; `lab_verified_not_copied` `{}`;
     `lab_special_files_not_copied` `null`; **`lab_not_archived`**
     `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` and
     **`loss_decision_sha256`** `689a63cc…`.
   - **`removals`**: exactly the eight of `MC.Exact.Removals` and L.1's
     `class=` lines (same paths, owner, mode, size, inode, sha256;
     `withheld` for the tickets), links 1; none below the data anchor.
   - **`kept_secret_like_names`** and **`kept_guest_data`**: empty.
   - **`anchors`**: four rows (`ext4` ×3, `xfs`) with L.1's path counts, the
     data anchor 2 paths (its root and `owner.json`); **`retained_anchors`**
     as L.1 (the M-A and M-B anchors are retained).

   **For M-D**, every item must hold:

   - **`teardown`**: `teardown` `m-d`, `abandon` `w5ppp-i5`; manifest
     `b8249582…`, receipt `3170736d…`, journal `73d30ef6…`, dump `a4746acc…`;
     `database: drop`; `control_plane_uid`/`gid` 987; the four `m5-20261130`
     anchors; 21 `archived` rows (the 20 renamed trees with `MD.Archived`,
     then `lab_fs_copied` with `a79f3f95…`); `lab_verified_not_copied`
     exactly `MD.Exact.VerifiedInPlace` (13, with the target jail's
     `checkpoint-memory.bin`); `lab_special_files_not_copied` the six source
     jail entries; **`lab_required_files`** the two paths of
     `MD.Exact.RequiredLabFiles`.
   - **`required_lab_files`** (the required lines): exactly two rows, the
     `prepared.json` and `released.json` paths below
     `/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/`, each `file`,
     with the owner, mode, size, inode and sha256 of L.1's lines. Two rows or
     stop.
   - **`removals`**: exactly the nine of `MD.Exact.Removals` and L.1's
     `class=` lines (same paths, owner, mode, size, inode, sha256;
     `withheld` for the tickets), links 1; neither required file among them.
   - **`kept_secret_like_names`**: empty; **`kept_guest_data`**: L.1's six
     `keep=guest-data` lines.
   - **`anchors`** with L.1's path counts; **`retained_anchors`** as L.1
     (the M-A, M-B and M-C anchors are retained).

   Record `plan_sha256`; M5-H9(b) names it. **M5-H9(b) for `m-b`, `m-c` and `m-d`** is either
   "apply purge plan `<plan_sha256>`" or the coordinator's advance GO under
   the delegation in the M-A form (#561): quote it verbatim, and record that
   every L.4 item above held, item by item, the pre-apply re-check time, and
   the `PLAN_SHA` the apply payload names.
5. **L.5 Apply** after M5-H9(b):

   ```bash
   compose "$E/apply.sh" "$X9/purge-run.sh" TEARDOWN=$T9 ACTION=apply PLAN_SHA=<reviewed plan sha256>
   send "$E/apply" "$E/apply.sh"
   ```

   Expected: `removed` = the plan's removals, each `absent_at_resume: false`;
   each removed file in its directory's `before` and not in `after`;
   `retained_anchors_unchanged` and `teardown_state_unchanged` true;
   `overwrite` `none: …`. Record `receipt_sha256`. After an interruption
   (QGA timeout, transport error) re-send the same composed `apply.sh` once.
   A `refused:` stops the phase: review `state/steps/`, never delete anything
   to make it pass.
6. **L.6 Independent observation and parent comparison.**

   ```bash
   compose "$E/observe-after.sh" "$X9/purge-observe.sh" TEARDOWN=$T9 WHEN=after; send "$E/observe-after" "$E/observe-after.sh"
   /usr/bin/python3 "$PO" "$E/parent-after.json"
   ```

   Pass: `secret_matches=0`; each anchor's lines equal L.1's minus exactly
   the removed lines (only `when=`, the date and the per-anchor counts may
   also differ; directories print no size, so the XFS short-form shrink of
   H3′'s step 6 does not show); the `retained=` lines and the teardown state
   hashes byte-equal L.1's; `plan.json` and `receipt.json` present, the
   receipt's sha256 = apply's `receipt_sha256`; the parent comparison equal
   (`lab-m3-teardown parent-compare` as in M-A). Reopen the gate.

### Part M: Mac (separate; after part L passed)

`mac-secret-purge.py` in `$X9`, under `/usr/bin/python3 -I` (it refuses
without `-I`). It acts **in place** on one installation's
`$TOOLS/m5-lab02-<name>/private` (`$P`; there is no move step as M3's H10 was):
`$P` and its evidence directory must be `0700`, yours, and reached through no
symlink. It removes only regular single-link files its allowlist names:

- `<name>.password` (M5: `admin`, `operator`);
- `bootstrap.token`; `node.ticket` (hash never printed);
- `m5-forward-key` (the forwarding account's SSH private key; the account is
  removed);
- `state-<name>/session.json` (the CLI sessions: cookie and CSRF token).

It keeps and lists everything else: `m5-forward-key.pub`,
`m3-guest-known-hosts`, `task-guest-ssh.conf`, `server-ca.pem`,
`fetch-token.sh` (a composed payload, listed as `kept_secret_like`), the
JSON inputs, `nonce`/`nonce-w3c`, `retire.json`, each `.lock` and the
`request-*.json` records (idempotency keys and request bodies of a CP that no
longer runs). `observe` also lists, by name only, secret-looking names
elsewhere in the evidence directory (`enrollment-ticket.json` is the CLI's
metadata output, `stage-ticket*` the QGA staging send; neither holds the
ticket: the ticket went only to `$P/node.ticket` and the upload).

**For M-A:** `$P` = `$TOOLS/m5-lab02-install-20261121/private` (W2's). A
read-only names listing on 22 November found the expected seven:
`admin.password`, `operator.password`, `bootstrap.token`, `node.ticket`,
`m5-forward-key`, `state-admin/session.json`, `state-operator/session.json`.
**For M-B:** `$P` = `$TOOLS/m5-lab02-install-20261122/private` (W2′'s `$I`,
read by W2′ through W5 and M-B), and **only after the W2″ reinstall has
started from fresh keys and sessions** (the precondition below, the same
rule M-A's part M kept for W2′). Its contents are not listed before then:
M.1's names-only `observe` at that time gives the list the M.2 review
checks (expected: the same seven kinds of file, with W4/W5's sessions under
`state-*`; any other `remove` line or `kept_secret_like` entry than M-A's is
reviewed before M5-H9(c)). **For M-C:** `$P` =
`$TOOLS/m5-lab02-install-20261127/private` (W2″'s `$I`, read by W2″ through
W3″ and M-C; MC-R used no CP call), as REV_S4 step 8b, **only after the W2‴
reinstall has started from fresh keys and sessions** (after W2‴'s D.8).
Its contents are not listed before then. **For M-D:** `$P` =
`$TOOLS/m5-lab02-install-20261130/private` (W2‴'s `$I`, read by W2‴ through
W5‴ and M-D), as REV_S5 step 8b, **only after the REV_S5 reinstall has
started from fresh keys and sessions**. Its contents are not listed before
then. **For W6:** the REV_S5 reinstall's own `$P`, after its M.6 and part L.

**Precondition (M5-H9(c); coordinator, 22 November, under the user's
delegation).** Part M runs only on the `private/` directory of evidence
directories that no later window reads. W2′ and every later window use **new**
evidence directories
([re-freeze](#what-is-reused-and-the-checks-that-allow-it): new users, request
names and evidence directories), so the old W1–W3c and M-A `private/`
directories may be purged **once the reinstall has started from fresh keys
and sessions**. Before M5-H9(c) the coordinator confirms, and the report
records, that:

- W2′'s `$I` is a new directory under `$TOOLS`, not one listed below;
- W2′'s D steps generated its own `m5-forward-key` and its own
  `state-*/session.json` there.

**For M-B (coordinator rule, 23 November, as for M-A):** part M on
`m5-lab02-install-20261122/private` is allowed **only after the W2″
reinstall starts with fresh keys**. Before M5-H9(c) for it the coordinator
confirms, and the report records, that:

- W2″'s `$I` is a new directory under `$TOOLS` (not `install-20261121` or
  `install-20261122`), and no W2″-or-later window reads
  `install-20261122`;
- W2″'s D steps generated its own `m5-forward-key` and its own
  `state-*/session.json` there (fresh, not copied from W2′);
- part L for `m-b` passed (`secret_matches=0`).

Until then `install-20261122/private` is kept as M-B left it.

**For M-C (the same rule; REV_S4 step 8b):** part M on
`m5-lab02-install-20261127/private` is allowed **only after the W2‴
reinstall starts with fresh keys**. Before M5-H9(c) for it the coordinator
confirms, and the report records, that:

- W2‴'s `$I` is a new directory under `$TOOLS` (not `install-20261121`,
  `install-20261122` or `install-20261127`), and no W2‴-or-later window
  reads `install-20261127`;
- W2‴'s D steps generated its own `m5-forward-key` and its own
  `state-*/session.json` there (fresh, not copied from W2″);
- part L for `m-c` passed (`secret_matches=0`).

Until then `install-20261127/private` is kept as M-C left it.

**For M-D (the same rule; REV_S5 step 8b):** part M on
`m5-lab02-install-20261130/private` is allowed **only after the REV_S5
reinstall starts with fresh keys**. Before M5-H9(c) for it the coordinator
confirms, and the report records, that:

- the REV_S5 reinstall's `$I` is a new directory under `$TOOLS` (none of
  `install-20261121`, `-20261122`, `-20261127`, `-20261130`), and no later
  window reads `install-20261130`;
- its D steps generated its own `m5-forward-key` and its own
  `state-*/session.json` there (fresh, not copied from W2‴);
- part L for `m-d` passed (`secret_matches=0`).

Until then `install-20261130/private` is kept as M-D left it.

For W6: after M.6 and part L.

**Eligible old directories (M-A).** A names-only listing of every
`$TOOLS/m5-lab02-*` directory on 22 November gave the following:

| Evidence directory | `private/` | Part M |
| --- | --- | --- |
| `m5-lab02-install-20261121` (W2's `$I`, read by W2 through W3c and M-A) | yes: the seven files above | **eligible**: the one `--dir` for M-A |
| `m5-lab02-disk-survey-20261119`, `-w1-20261121`, `-w1-20261121-mac`, `-w3-20261121`, `-w3b-20261121`, `-w3c-20261121`, `-w3c-20261122`, `-w3c-diag-20261122`, `-ma-20261122`, `-ma2-20261122` | none | nothing to purge; the helper refuses a `--dir` without `private/` |

None of these directories holds a copy of the seven secrets outside `$P`: a
byte scan on 22 November found no password, token, ticket, cookie, CSRF value
or forwarding-key body anywhere else under `$TOOLS`, and none in the files
that `$P` keeps. The `session-admin.json` and `session-operator.json` files
beside `private/` (in `install-20261121`, `ma-20261122` and `w3c-20261122`) are
the CLI's login output: expiry and user only, with no cookie and no CSRF token.
`observe` lists them by name, and they are kept.

```bash
P=$TOOLS/m5-lab02-install-20261130/private        # M-D, after the REV_S5 reinstall has fresh secrets (M-A was install-20261121, M-B install-20261122, M-C install-20261127); for W6 the REV_S5 reinstall's
MS=$TOOLS/m5-lab02-mac-purge-$T9-$DAY             # new; the helper creates it 0700
/usr/bin/python3 -I "$X9/mac-secret-purge.py" observe --dir "$P" | tee "$E/mac-observe-before.txt"   # M.1
/usr/bin/python3 -I "$X9/mac-secret-purge.py" plan --dir "$P" --state "$MS" | tee "$E/mac-plan.txt"   # M.2
# review; M5-H9(c) names the plan_sha256
/usr/bin/python3 -I "$X9/mac-secret-purge.py" apply --dir "$P" --state "$MS" --plan-sha256 <plan_sha256> | tee "$E/mac-apply.txt"   # M.3
/usr/bin/python3 -I "$X9/mac-secret-purge.py" observe --dir "$P" | tee "$E/mac-observe-after.txt"    # M.4: secret_matches=0
tmutil listlocalsnapshots / > "$E/mac-local-snapshots.txt"; tmutil destinationinfo > "$E/mac-tm-destinations.txt" 2>&1
fdesetup status > "$E/mac-filevault.txt"
```

Review M.2: the `remove` lines are exactly the seven files above (M-A);
every other path is a `keep` line; `kept_secret_like` is `fetch-token.sh`
only, or each other entry is reviewed. M.4: `secret_matches=0`. On APFS,
unlink removes the name; local snapshots and Time Machine backups taken while
the files existed keep them, FileVault encrypts them at rest: record the
three observations. Deleting snapshots or backups is outside this step.

**Report** `docs/reports/m5-lab02-secret-purge-<teardown>-<DAY>.md`, or the
path the coordinator names (M-A part L:
[`m5-lab02-purge-l-ma-2026-11-22.md`](../reports/m5-lab02-purge-l-ma-2026-11-22.md);
a separate part M report links the part L one): M5-H9 and
M5-H9(a)–(c) verbatim; both build hashes; L.1 and L.6 counts and
`secret_matches`; the plan review item by item; the plan and receipt hashes;
the apply output; the parent comparison; part M (M.1–M.4 and the three Mac
observations); what remains by design (the dump, the kept guest data, the Mac
evidence, the media-level limits).

### W6 binding checklist

The W6 purge needs a pin PR after M.6 (it cannot be filled earlier: every
value is the W6 teardown's). W6 is now the **REV_S5 reinstall's**
success-path teardown: the W2′ install was torn down by M-B instead (`m-b`),
the W2″ install by M-C (`m-c`) and the W2‴ install by M-D (`m-d`).
The pin PR changes `internal/m5purge/spec.go` `W6` and nothing else in the
purge's code:

1. `Install`: the r4 `Installation` the W6 teardown ran with (the
   reinstall's success-path binding, at its r4 pin). Its `Name` must differ
   from `m5-20261120`, `m5-20261122`, `m5-20261127` and `m5-20261130`; its `Abandon` is nil,
   so `W6.Abandon` stays "" and `W6.Loss` stays nil (the success path
   archives its lab filesystem).
2. `ManifestSHA256` (M.3), `ReceiptSHA256` (the sha256 of the receipt line M.5
   printed plus its newline), `JournalSHA256`, `DumpSHA256`, `LabArchive`
   (`m5.lab_fs_archive` `inventory_sha256`, `files`, `dirs`, `bytes`) and
   `Archived` (every present `archived[]` target's full `inventory_sha256`),
   all from the W6 report and receipt, copied by script; `Pending` emptied.
3. `Exact`, as `MB` has it: `VerifiedInPlace` (the receipt's
   `verified_not_copied`), `SpecialFiles` (none on the success path),
   `Removals` (the reviewed removal set: the nine required files plus
   every optional one the plan's lab inventory shows, such as a copied
   `memory.bin`) and `KeptSecretLike`; a filled binding without them
   fails `TestTeardownsAndLookup`.
4. The three payloads: `w6) ARCHIVE=<name>; TSTATE=<r4 Stage>/state` in place
   of the pending refusal; a test like `TestMBBindingIsTheReport` for W6.
5. Rebuild and re-pin (`PURGE_SHA`, the rows below), as for any change.

### Pins of the M5-H9 purge files

Filled by this tool's pins PR from its merge commit, like the G10 rows
(`scripts/lab/test_m5_purge_pins.py`; while its `AWAITING` is true, every row
and both payloads' `PURGE_SHA` are `<pinned at merge>` and the payloads
refuse):

Filled at `1127d764` (#889's merge, the m-d purge binding, which had reset
every row): `lab-m5-purge` built twice from `git archive 1127d764` piped into
fresh `golang:1.27.3` containers with empty caches and no volumes (release
flags as in L.2), both `75e00db23d2732bb7ec870d86b893e69b961dcee903a189c1cc80986e0fb7f46`, 9,283,796 B; the payload rows include the
filled `PURGE_SHA`, and `AWAITING` is false. Part L for `m-d` uses this pin.

Earlier: filled at `bf29e5dc` (#823's merge, the m-c purge binding, which
had reset every row): `lab-m5-purge` built twice from `git archive bf29e5dc`
piped into fresh `golang:1.27.3` containers with empty caches and no volumes
(release flags as in L.2), both `300992d56b6f5430b6f178d91bc7c5ab9f7c92134426edb233b059e126f80f49`,
9,234,237 B. Part L for `m-c` used that pin.
Before it: filled at `64ebdc32` (#618's merge, the M-B purge binding, which
had reset every row): `lab-m5-purge` built twice from `git archive 64ebdc32`
piped into fresh `golang:1.27.3` containers with empty caches and no volumes
(release flags as in L.2), both `711ed625cdcf0cdcb8fcf8d8e7b81286f3d0f26373836bd428b862fde480e9a1`,
9,151,340 B. Part L for `m-b` used that pin.
M-A's part L ran with the earlier pin, filled at `7dfe1681` (#556's merge) by #558:
`lab-m5-purge` `6a4a30ca15ce2461228daa459d9044b79688acfde9e05ae3e3d49963e2c7102a`,
9,109,636 B.

| File | SHA-256 |
| --- | --- |
| purge binary `lab-m5-purge` (M5-H9; built twice from the merge, L.2) | `75e00db23d2732bb7ec870d86b893e69b961dcee903a189c1cc80986e0fb7f46` |
| `scripts/lab/m5_lab02_purge/purge-stage.sh` (M5-H9) | `ed4cf9b953a8e48dde6eb5e2318a4b0a0a1ee53ef1a85a82fbc79319d7bfa400` |
| `scripts/lab/m5_lab02_purge/purge-run.sh` (M5-H9) | `b6269b5d811f3ab7f0952fac9435109fe84b66c521f242b85323d8e2191ad4c6` |
| `scripts/lab/m5_lab02_purge/purge-observe.sh` (M5-H9, read-only) | `ebcb1ce25848c51208ec2332ff042a7a14d5cd038676d0f0b3afeb7cd7b02dc6` |
| `scripts/lab/m5_lab02_purge/mac-secret-purge.py` (M5-H9, Mac) | `95ed3d546d4250b65ce335ee1c5e47120081b45706b24d6eb58feb9886bb1903` |
| `scripts/lab/test_m5_lab02_purge.py` (M5-H9 tests) | `3ab42597a81d306cac4d875f1e841d60e4fc0f67305b2315c2888ea9e4b8f76c` |

## Settlement and stop table

| Where it stops | State left | Typed settlement (each needs its own review decision) |
| --- | --- | --- |
| A.P parent capacity not `true`, or lab02's write policy `guest_io_error`/`ignored`/`invalid` (before W2 or W3) | nothing sent to lab02 in the window | none in this runbook: the coordinator decides on parent space or the domain's policy; then a new window with a new A.P |
| A.4 shows a lab-host test run's container ([A.G](#ag-lab-host-drain-and-the-parent-comparison-every-window): drain incomplete) | nothing sent to lab02 in the window | none: the coordinator finishes the drain; then a new A.4 |
| Parent comparison not equal (at a window's close, or before a later step) | as the window left it; if found after the window's last lab02 step, nothing is in flight | none in this runbook: record it as [A.G](#ag-lab-host-drain-and-the-parent-comparison-every-window) says; the coordinator and the user accept or reject the attribution before the next window |
| lab02 paused on an I/O error during a window (parent full) | lab02 frozen; whatever step was running is uncertain | stop; do not resume lab02 from this runbook. Escalate: freeing parent space and `virsh resume` are coordinator/user decisions. After a resume, every step that was in flight is uncertain (its row below) and every deadline is treated as missed |
| D (install) | as the install tool's journal | the install tool's recovery or r4 |
| E (before F.3) | suspended source checkpoint, helper A | ordinary resume and delete, or `checkpoint-delete`; then r4 |
| F.3 resume launched (fault missed) | running machine on A; source checkpoint consumed (`running`, resume receipt) and its reservation still held; fault record cleared | `vmctl user stop`, then `vmctl user checkpoint-delete` (ordinary `vmctl user delete` is refused while the checkpoint reservation is held, `internal/machines/deletion.go:89-95`); the cleanup retires the checkpoint, removes its artifacts and deletes the machine. Then a new machine from E. Exact steps for W3b's machine: [W3 rerun after the missed fault](#w3-rerun-after-the-missed-fault-w3c) |
| F.3 gate timeout (fault kept): no gate row G, G′, L or R within 180 s and the 15-minute watch | fault **set**; attempt admitted, claimed or not; nothing launched | keep the fault; escalate. If a later read-only round opens G, the clear is safe then. Never clear while the ownership is revision 1 and the resume is still deliverable: a later claim would launch (W3b) |
| F.3 claimed, refusal not at the space check (gate row G′) | fault cleared after the claiming call ended; ownership `resume_claimed`, no copy, prepared or launched record | escalate: whether never-launched retirement (F.4) applies to this attempt is a review decision; no F.4 without it |
| F.3 not claimed (`observe-ownership.sh` still `source_exited` revision 1 without `resume`, or observed `resume_refused`) | unclaimed attempt: checkpoint `resuming`, compute and the three-copy hold held; without a refusal observation the node keeps receiving the resume (`checkpoint_delivery.go:394`), which after the clear can claim and launch | with observed `resume_refused`: `vmctl user checkpoint-abort` after review (the typed pre-claim abort; it needs that refusal observation; afterwards the checkpoint cannot resume ordinarily), then `checkpoint-delete` and a new machine from E; without it there is no CP settlement of an unclaimed attempt: escalate, and if a redelivery launches it, the "F.3 resume launched" row |
| F.3 prepared/launched evidence, no running result | ambiguous ordinary attempt | [ordinary recovery delivery](ordinary-recovery-delivery.md) family; this proof stops |
| F.4/F.5 delivery uncertain: any outcome that is neither a typed receipt nor exactly the W3′ "not pending" form, or either one without the product state of the [pass rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute) (no execution row, two rows, the operation still incomplete) | wrapper receipt kept, node override possibly in place | `deliver.sh MODE=recover GATE=recover WORK=<same>` (the wrapper's `--recover`, once) after inspection, never a second delivery of the same operation. A restored receipt (the W3′ form) is not recoverable by `MODE=recover`: escalate with the receipt and the `observe-holds.sh` rows |
| A `requested … is not pending` (or any CLI failure) at I.2, I.3, I.5, K.2, K.3 | as the driver's `settlement_row` (I.2–I.5) or the K.2/K.3 row | no daemon worker executes these deliveries ([delivery revision](#delivery-revision-before-w4-22-november-node-daemon-workers-and-the-wrapper)), so this is never the W3′ race: the step's own uncertain or failed row, never a pass. A CP state that shows the step completed after such a failure is the restored daemon acknowledging the CLI's own journaled result ([the one thing the daemon finishes](#which-deliveries-the-daemon-can-also-execute)): record it, still that row |
| H.2 precondition: `observe-holds.sh` before the handoff shows an incomplete retirement or disposal, the checkpoint not `resume_retryable`, another checkpoint in a delivered state, or a transition row | as W3′ left it; nothing sent | none: stop before H.2 and escalate (daemon B's workers would execute the pending operation on helper B) |
| W4–W6 journal: `assignment <RESUME_OP>: checkpoint resume requires dedicated authority` after F.4; the bare `control-plane request failed` before F.4; `assignment <TRANSITION_OP>: checkpoint resume requires dedicated authority` after I.5; or `Checkpoint reconciliation incomplete` twice in a tail taken at least 60 s after K.2's delivery ([named lines](#journal-lines-named-for-w4w6)) | as the step left it | none: stop before the next step and report it with `observe-runtime.sh` (after I.5: J.1's) |
| W4/W5: a helper resume event dated after W3′'s last one (16:39:38.58Z) and before I.5 | `resume_retryable` checkpoint; nothing should be resuming | none: stop before the next step and report it |
| W3′–W5 (REV_S2/REV_T2): the node journal shows `helper probe rejected` for the source owner while the checkpoint is merely suspended (version 1 revision 1 `source_exited`, no resume), or a reconciliation line for another assignment or with another message ([REV_S2 node journal rule](#rev_s2-node-journal-rule); except the lines the [named journal lines](#journal-lines-named-for-w4w6) expect, including the K.1 lookup lines) | as the step left it; for a merely suspended source nothing is claimed | none: stop before the next step and report it (the #541 typed lookup is not answering as reviewed). Not a stop once a resume has claimed the capture |
| W3′ before F.5: one `observe-state.sh` tail holds `Checkpoint disposal incomplete; retaining exact durable operation for retry` two or more times, or once and again in the re-read at least 60 s later ([W2′ start-up disposal line](#w2-start-up-disposal-line)) | as the step left it; the machine has no disposal row | none: stop before the next step and report it. A single line whose re-read holds none is recorded, not a stop |
| F.4 or I.2/I.5 capture-store check failed (REV_S2/REV_T2: `observe-qualification.sh` before F.4 or before the chain shows `unexpected_names` or `unreadable` other than 0, no readable `provenance_dir`, a `captures_omitted_oldest=` line, or a record line without the fields the [REV_S2 capture-store check](#rev_s2-capture-store-check) lists) | before F.4: F.3's claimed, never-launched attempt (fault cleared); before the chain: F.5's `resume_retryable` checkpoint on helper B2; nothing sent for the step | none: stop before the step and escalate with the output. Do not remove or edit anything in `qualification-provenance/` by hand: every source binding (F.4, I.2, I.5) would refuse with `ErrRecoveryRequired`. If the only fault is one `unreadable` capture of a renewal in flight (the known transient window), a later read-only observation after the renewal may be taken and recorded; the step proceeds only on a review decision |
| F.4 retirement or I.5 launch refused with recovery required on REV_S2/REV_T2 after a clean capture-store check | F.4: claimed, never-launched attempt, retirement admitted, not executed; I.5: as the driver's printed `settlement_row` (`launch_uncertain` or `admitted_not_launched`) | known possible cause (fail-closed, changes nothing): the source binding scanned the capture directory while a renewal's new capture was still empty (written outside the fleet lock, `qualification_provenance_files.go:117-128`). Record the receipt and a read-only `observe-qualification.sh` after the renewal, then stop per the row that applies (F.4: escalate, never redeliver; I.5: its row). Never resend the payload by itself |
| F.4 finished with a CLI failure on REV_S (W3c: `helper probe rejected`, retirement admitted, no execution) | machine `running`/`resuming`, checkpoint `resume_retiring`, ownership rev 2 `resume_claimed`, holds kept; the node retries on its own | no settlement on REV_S (PR #544): the abandon teardown [M-A](#m-a-abandon-teardown-of-the-w3c-stuck-installation-r4-abandon-mode-22-november), then the [re-freeze](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix). Never redeliver, never restart helper A |
| H.2 handoff failed before admission reopened | source restored or retained | `checkpoint_transition_handoff.py --recover` after review |
| H.2 failed after admission may have reopened | unknown service state | manual investigation; no automated recovery |
| H.3 target not Ready | B installed, checkpoint `resume_retryable` | no transition; stop and escalate (there is no reviewed reverse handoff) |
| G14 driver stopped before I.2 (`settlement=none`: stale or pending target, clock, boot, checkpoint, W5 no-go) | nothing that changes state was sent | none; a new run once the precondition holds (for a stale target, after the next renewal) |
| I.2–I.3 refused, preparation expired, or the driver stopped before I.4 on a deadline (`before_admission`) | no admission, nothing launched | a new preparation is allowed after review (a new driver run with `--after-review`: new request names), with new evidence on the then-newest target challenge |
| I.2/I.3 delivery uncertain (`delivery_uncertain_before_admission`) | no admission; wrapper receipt kept, node override possibly in place | `deliver.sh MODE=recover GATE=recover WORK=<same>` once after inspection, never a second delivery of the same work; then as the row above |
| I.4 uncertain (`admission_uncertain`: vmctl timeout, non-zero exit, unparsable reply) | an admission may exist | never admit again; after review, `vmctl user checkpoint --checkpoint <CHECKPOINT>` (read-only) shows whether it exists: `resume_retryable` means no live admission (none was made, or one was canceled: the cancellation record in `observe-holds.sh` says which; a replay of the request still returns a canceled command and is not authority, O3) (then as the `before_admission` row, but no new chain after a canceled one), `transitioning` means it exists (a replay of the same request name returns the same admission, never a second one; its `command_sha256` comes from that replay through `vmctl checkpoint command-hash`); then as the next row |
| driver stopped between I.4 and I.5 (a deadline after an overrun of the I.4 or command-hash bound, or a clock anomaly), the command hash failed after a fresh admission, or I.5 refused before the node CLI ran (`admitted_not_launched`) | admitted transition (checkpoint `transitioning`), no launch grant. If I.5 reached the node CLI (the `launch_uncertain` path), a node delivery record without authority may exist. If the CP issued the launch preparation (`preparation_issued`), the helper may hold an in-memory launch preparation session until its `expires_at`. Nothing durable on the helper | **Settlement (G18): `vmctl user checkpoint-transition-cancel`**, once, after review and its own M5-H6(e) `go`: `--project`, `--machine`, a new `--request` name and an `--input-file` holding exactly `{"checkpoint_id": "<CHECKPOINT>", "command_sha256": "<admitted command hash>", "acknowledge_closed_unrun": true}` (the acknowledgement is required: an admitted transition closed without ever running is an explicit, typed decision, design Q11 (b)). The CP proves from its own rows, under the node row lock that every launch grant also takes first, that the attempt has **no** launch grant row (of the attempt or of any lifecycle operation), **no** command receipt and no lifecycle row; it then restores the exact pre-admission machine, reservation and checkpoint (`resume_retryable`, recorded at I.4), releases the target-copy debt, closes the admission's operation as `canceled` and records the cancellation (migration 0068 re-proves this and refuses every later grant). The helper writes nothing durable before a launch grant; the node may keep a delivery record (step 3 below). Expect `{"cancellation":{"outcome":"canceled_never_authorized",...},"replayed":false}`; a replay of the same request returns the same record. Refusals are typed (`reason` in the error): `transition_launch_authorized` (a grant row exists: launch delivery is uncertain, so this is the `launch_uncertain` row, never a cancel), `transition_command_received`, `transition_lifecycle_started`, `transition_not_admitted`, `transition_selection_changed` (wrong hash), `transition_admission_changed`, `transition_admission_unrecorded` (admitted by a CP older than 0068), `transition_reboot_fenced`, `transition_cancel_acknowledgement_required`; on any refusal stop and escalate. Do **not** request `checkpoint-transition-terminal` `never_launched`: the CP would accept it, but the helper cannot complete it for a resume it never saw (no fleet entry, `checkpoint_transition_never.go:31-38`; no `transition-resume-intent` record, `checkpoint_transition_never_linux.go:177`). After the cancel the node launch endpoints answer the canceled command with `transition_canceled`. Then, in order ([after a G18 cancellation](#after-a-g18-cancellation)): (1) when `preparation_issued` is true, wait until `observe-holds.sh` shows lab02's clock past the attempt's `launch_preparation_expires_at` (at most `canceled_at` + 9 min) before anything else on lab02's node or helper (O1); (2) one discard delivery of the canceled hash, pass `tool_exit=1` with `receipt_stage=restored`, `daemon_restored=true`, `command_exit=1` and exactly the `ErrTransitionCanceled` line in `error.txt` (R2; anything else: the next row); (3) a replay of the admission request is not authority (O3); (4) no new chain in this M5 run (R4: the driver refuses one under any work root; M5's transition is not proven); (5) teardown is outside r4, which refuses a database with a cancellation at plan (R3: escalation, no M5-H6(h)). Decision on a late I.5: none in M5. Do not reboot lab02 |
| discard delivery after a cancel did not pass (`discard_failed`: any result but the pass of step 2 above) | canceled admission. A node delivery record of the canceled command may remain: it refuses any other command for that checkpoint on the node, and counts toward its 16-record bound. Wrapper receipt kept | never resend it. A `refused:` (deliver.sh exit 2) changed nothing: one new run of the same delivery after review. An uncertain result (QGA error, timeout, no `receipt_stage=restored` with `daemon_restored=true`): `deliver.sh MODE=recover GATE=recover WORK=discard-r<N>` once, after inspection. A finished run (`receipt_stage=restored`, `daemon_restored=true`) with any other `error.txt` or exit is not recoverable by `MODE=recover` (it refuses a restored receipt): escalate with the receipt. `transition selection changed` in `error.txt` means the node holds a record of another command for the checkpoint: escalate. In every case no transition follows (no new chain), and r4 refuses the database (escalation) |
| I.5 uncertain (`launch_uncertain`: no receipt, lost reply, a failed launch delivery) | admitted transition, launch unknown | never resend by itself. After review, one new wrapper run of the **same** checkpoint and command hash: it is lookup-only if the node journaled the launch (`flushTransitionResume`, lookup when the intent is saved), but a **fresh launch** if I.5 never reached the node CLI, and the helper refuses that once `valid_until` has passed: then, if the attempt never obtained a launch grant, it is the `admitted_not_launched` row (`checkpoint-transition-cancel`, G18, with its wait and discard delivery: a node record is likely on this path); the CP refuses the cancel with `transition_launch_authorized` when a grant row exists. With a launch record and no running result: `checkpoint-transition-terminal`/`-ambiguous` (repair or no-delivery with the node's retained expired grant) and the disposal phases ([execution doc](../checkpoint-transition-execution.md#explicit-transition-recovery-transport)). G1 fixed the vmctl disposal admissions. r4 does not tear down a lineage settled this way: the helper's shutdown still reports recovery (exit status 1), which r4 refuses at step 02 (M.0); the teardown after it is its own review decision |
| I.5 passed but finished after `valid_until` (`launched_check_failed`) | running transition runtime | no acceptance; settle through J–K as a continuity failure |
| J.2/K.1 continuity failed | running transition runtime | no acceptance; still settle through K.1–K.3 |
| K.2/K.3 delivery uncertain | collection/cleanup intent | `deliver.sh MODE=recover` after inspection; lookup-first replay of the same operation (a new reviewed `WORK`) |
| lab02 rebooted after I.4 | root with two generations | escalate; no operator path exists (multi-generation steps 3+) |
| Any window from M-B attempt 2 to W6: `agents-cloud-node.service` not `active/running` (for example `failed/failed` with `NRestarts=6`, M-B attempt 1), or `NRestarts` higher than at the previous observation of the same install. Not a stop: the revoked exit after M5-H7, or H.2's own restart ([node unit failure](#node-unit-failure-during-a-window)) | as the window left it; the CP node lapses to `Validating` once its qualification expires | none in this runbook: stop before the next step. **Never revoke** (r4 accepts only a running node, or a revoked `inactive/dead` one with `NRestarts=0` and `revoked.json`; the one exception is M-B attempt 3's [dead node form](#m-b-attempt-3-route-r4-dead-node-form-23-november), `w5-i2` only, A3.2), never `reset-failed`, `start` or `restart` by hand. Diagnose read-only (`observe-qualification.sh`, `observe-runtime.sh`, and #594's `node-journal.sh` once pinned) and escalate; the route is the coordinator's decision ([M-B attempt-2 route](#m-b-attempt-2-route-step-0)), and any lab02 change needs a reviewed payload. During I.2–I.5 the driver's `settlement_row` governs |
| Any window from W2″ to W6 (REV_S3): its A would start later than **W2″'s D.7 + 9 days**, or W6's M5-H7 revoke cannot be sent before D.7 + 9 days ([CP qualification-row ceiling](#rev_s3-time-bound)) | as the previous window left it | none in this runbook: do not start the window; escalate. The coordinator either finishes with W6 at once (if D.7 + 9 days still leaves its revoke time) or abandons the install (revoke, then an r4 abandon form). Past about D.7 + 10.15 days the CP refuses every new challenge (`count >= 1024`, `internal/enrollment/qualification.go:95`) and the node stays `Validating`; a generation change after that (H.2) makes `node-agent run` exit at the node-local archive cap (`internal/nodeclient/recovery.go:259` at `REV_S3`). The bound does not reset at W4″'s handoff |
| W4″ H.3 or W5″ before I.2 (REV_S3): the preflight digest print shows `preflight_root_equals_lane=no`, `preflight_digests distinct` other than 1, `source_preflight` not 64 hex or not equal to `newest_accepted_lane`, or (W5″) a value other than W3″ E.4's ([digest equality](#w5-precondition-preflight-digest-equality-before-i2)) | after H.3: B3 Ready, checkpoint `resume_retryable`; before I.2: the same, plus the I.1 policy; nothing sent for the step | none: stop before the step, approve no I.1 policy (after H.3) and start no chain (before I.2). Escalate with the output: under (b′) the pair would be refused at I.2, I.3 and launch, and no redelivery can change that |

## Gap list: prerequisite PRs, in order

Each item is one PR with its own independent review. "Before" names the first
window that needs it.

| # | PR | Why | Before |
| --- | --- | --- | --- |
| **G1** | **Done in this PR.** `vmctl user checkpoint-transition-{disposal,ambiguous-disposal,predecessor-disposal}` sent `terminal_id`; the server decodes `terminal_operation_id` and rejects unknown fields (`internal/httpapi/checkpoint_transition_recovery_request.go:107-111`), so all three admissions failed with 400. The client now uses the server's field name; a strict-decoder test covers all three actions and refuses the old field | these are the settlement paths for a failed launch (I.5) and for a predecessor disposal after the handoff | W5 |
| **G2** | Service installer: a `resume_retirement_policy` key in the service-install config, written into `helper.json`, bound into plan, receipt and replay; refused unless `historical_helper_sha256` is the installed agent and `historical_helper_path` its content-addressed release path, and unless `resource_envelope` is on. Go, with plan/apply/replay/drift tests. Today `generatedHelperConfig` (`internal/serviceinstall/apply.go:455-475`) cannot emit it, and editing `helper.json` by hand would break the installer journal, the handoff pins and the teardown drift check | v2 retirement must be configured before the first qualification | W2 |
| **G3** | **Tool in its own PR** (pins in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b); bytes: the tool and its test from REV_S5 step 6b, #909 (merged `160d0404`; re-pinned for A4 by REV_S4 step 6b, #799 at `254175f3`; for A3 by REV_S3 step 6b, #623 at `e18e4755`; for A2 by REV_S2 step 7, #567 at `d88f2923`; first pinned by the G3 pin PR #527 at `f908f4c5`), the five payloads from #489 (merged `343c0bc5`)): [G3: the M5 install tool](#g3-the-m5-install-tool). `scripts/lab/m5_lab02_install.py` and `scripts/lab/m5_lab02_install/*.sh`: `resource_envelope: true`, the G2 policy (plan's last action, result, `complete.json` and `helper.json` checked), the lab XFS created and verified as G4 option D needs it (image `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs` on lab02's data XFS since M5-H11 of 20 November, loop, `rw,prjquota`, no project of its own), which is also the installer `data_dir`; chain capacity with tests that reproduce the CP's and the helper's arithmetic for E.4 → F → I.4 → K.1, admin and operator only, M5-H10 = 50. **Merged (#489) for the desktop; re-sized for the minimal profile in the M5-H3 PR**: shape 1 / 512 + 512 / 3072 / 512, capacity 25472 MiB, reserve 1 / 1024 / 3584, image 65536 MiB, minimal network-rebind candidate under `linux-images`, `cp_template`, `qualification_fit()`. **Constants filled from W1 in the [G3 pin PR](#g3-pin-pr-21-november)** (release A `188b31a0`, `candidate-aXSTmFd4`, as P-7); its file rows in the pins table are G11b's. **Re-pinned for release A2 (`REV_S2` `49a1a075`) by [REV_S2 step 7](#rev_s2-step-7-g3-re-pin-for-release-a2-and-the-dependent-values-22-november)**: its pins PR filled the tool's and its test's rows at `d88f2923` (#567's merge; new `TOOL_SHA` `a2f00b25…`); the five payloads are unchanged. **Re-pinned for release A3 (`REV_S3` `3cadf7d1`) by [REV_S3 step 6b](#rev_s3-value-re-pins)**: its pins PR filled the tool's and its test's rows at `e18e4755` (#623's merge; new `TOOL_SHA` `7a26d05b…`). **Re-pinned for release A4 (`REV_S4` `1931f0d5`) by [REV_S4 step 6b](#rev_s4-value-re-pins)**: its pins PR filled the tool's and its test's rows at `254175f3` (#799's merge; new `TOOL_SHA` `784d3044…`). **Re-pinned for release A5 (`REV_S5` `209328d6`) by [REV_S5 step 6b](#rev_s5-value-re-pins)**: its pins PR filled the tool's and its test's rows at `160d0404` (#909's merge; new `TOOL_SHA` `bcc52486…`) | install | W2 |
| **G4** | **Fault pair done in PR #483** (option D, amended M5-H4; pins in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b); bytes from #496 (merged `dc9a8800`)): [design note](m5-g4-predecessor-fault.md); `fault-quota-set.sh`/`fault-quota-clear.sh` with `MODE=apply|verify`; fake-tool tests (bash 3.2, Python 3.9) and the same payloads run unchanged on a real loop XFS with `prjquota`; Go real-XFS tests that a workspace filler is refused before the claim and that the owner-directory quota separates the two checks and restores exactly. **G4b host side done in the review of #483:** a Linux root real-XFS test drives the product `PersistentFleet.Resume` under the quota to `resume_claimed` with the intent and no copy/prepared/launched record (control without the quota reaches the copy), the fault clears byte for byte, and never-launched retirement (v1) completes on that attempt. **G4b CP side done** (#505, merged `188b31a0` = `REV_S`; Go tests only, no lab payload or pin row; PostgreSQL integration tests in `internal/machines/g4_predecessor_cp_integration_test.go`): `TestG4ClaimedNeverLaunchedResumeCPStateThroughTransitionAdmission` drives the CP from resume admission and grant through the node's failure path (refusal probe issued, a revision-2 "refusal" refused `ErrInvalid`, abort refused) and pins the F.3 rows: desired `running`, observed `resuming` (never `resume_refused`, see F.3), checkpoint `resuming` with the command, probe and no observation, resume operation unsettled, compute and the 3 × (memory + disk + 64) checkpoint hold held, the resume redelivered and re-signed after the probe; retirement admission refused for each perturbed F.3 field; then F.4 admission (version 1 command binding `HELPER_A` and the provenance digest verbatim: the v1/v2 policy distinction is the helper's, the CP issues the same command), delivery through `/v1/nodes/checkpoints/next` (`resume_retiring`, same command hash), the fence (no resume grant, no probe), prepare/authorize/receipt (ownership version 2 revision 3 `resume_retryable`, one retired attempt; machine `suspended`/`suspended`; compute released, disk held; resume `canceled`, retirement `succeeded`); F.5 disposal `checkpoint_initial` admitted, delivered and receipted (checkpoint hold 3 → 2 × budget); then the target generation, transition preparation, node acceptance and **admission** on the same checkpoint (version 7 command succeeding that retirement: prior ownership, `previous_retirement_sha256`, copy debt). `TestG4PredecessorLiveDisposalBlocksTransitionPreparation` and `TestG4AdmittedUnexecutedDisposalDoesNotBlockPreparation` pin F.5's order against preparation. The CP-side fixture `transitionSource` (split from `transitionPreparationFixture`) stops at resume admission. No product finding; the F.3 and F.5 texts were corrected from the code | F | G4b done; W3 |
| **G5** | **Done in #487** (pins in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b), for the file the W3 E.4 stop fixes last changed at `8945e4ac`, for the three files the F.3 clear-gate revision changed at `b43d2180`, for the same three files at `7b4d34b1` (#564's merge, the resume-event summary) by [REV_S2 step 7](#rev_s2-step-7-g3-re-pin-for-release-a2-and-the-dependent-values-22-november), for the four files REV_S3 step 1b changed at `86812892` (#611's merge) by its pins PR, for the four files the W3″ E.4 suspend observer changed at `7ae4f376` (#787's merge) by its pins PR, for `test_m5_lab02_observe.py`, which REV_S3 step 9 changed, at `e7abe3ec` (#783's merge) by the M-C pins PR, and for the three files M-D added or changed (`observe-transition.sh`, `test_m5_lab02_observe_transition.py`, `test_m5_lab02_observe.py`) at `81e50b69` (#875's merge) by the combined M-D pins PR; bytes from #487 (merged `09428a5a`: `observe-ownership.sh`), #516 (merged `6e963051`: `observe-holds.sh`), #533 (merged `8945e4ac`: `observe-qualification.sh`; [W3 E.4 stop fixes](#w3-e4-stop-fixes-21-november)) #537 (merged `b43d2180`: `observe-runtime.sh`, `README.md`, `test_m5_lab02_observe.py`; [F.3 clear-gate revision](#f3-clear-gate-revision-21-november)), #564 (merged `7b4d34b1`: the same three files, head `93654711`), #611 (merged `86812892`: `observe-qualification.sh`, `observe-runtime.sh`, `README.md`, `test_m5_lab02_observe.py`, head `c6e0435f`; [REV_S3 G5 change](#rev_s3-g5-change-the-preflight-digest-print)), #787 (merged `7ae4f376`: `observe-suspend.sh`, `test_m5_lab02_observe_suspend.py`, `README.md`, `test_m5_lab02_observe.py`, head `751b16e4`; the G5 addition below this table) #783 (merged `e7abe3ec`: `test_m5_lab02_observe.py`, head `ff3861a2`; [REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)) and #875 (merged `81e50b69`: `observe-transition.sh`, `test_m5_lab02_observe_transition.py`, `test_m5_lab02_observe.py`, head `60bae5bd`; [M-D](#m-d-abandon-teardown-of-the-w5-stuck-installation-r4-abandon-mode-w5ppp-i5-30-november))). Read-only M5 observation payloads (`scripts/lab/m5_lab02/`): `observe-qualification.sh` (node `identity.json` qualification challenge, `provenance_sha256`, history; workspace capture/acceptance files with each acceptance's epoch, `accepted_at` and `valid_until`; any pending challenge; no secrets), `observe-ownership.sh` (the checkpoint's protected ownership and manifest), `observe-runtime.sh` (jailer/Firecracker PIDs, UIDs, cgroups and inodes, `/dev/kvm` holders, helper cgroup inode, prepared/launched journals), `observe-holds.sh` (one `READ ONLY` transaction over machines, reservations, checkpoint, resume-retirement/disposal and `checkpoint_transition_*` rows). With the fresh-cycle relocated-root test harness. **Committed** ([README](../../scripts/lab/m5_lab02/README.md)); prepend `STATE=/var/lib/agents-cloud/m5-desktop-runtime/service-agent` to `observe-qualification.sh` on the M5 installation (the G3 `data_dir`; the default is the M3 `/var/lib/agents-cloud/service-agent`, nothing else is accepted), `CHECKPOINT=` (and optionally `OWNER=`, the fleet owner) to `observe-ownership.sh` (and `CHECKPOINT=` to `observe-qualification.sh` for E.4's source selection, which it prints as `source_challenge_id` and `source_provenance_sha256`), `MACHINE=` to `observe-holds.sh`, and `DB=` (both database payloads) when the host keeps more than one product database | `expected_ownership` (F.4) and the provenance digest exist only in root-protected files; no CP API lists challenge IDs (`internal/enrollment/store.go:52-61`) | W2 |
| **G6** | `vmctl checkpoint command-hash --kind K --input-file F`: prints the operation ID and the typed command SHA-256 of an admission response (resume retirement, resume disposal, transition resume, collect, cleanup, and the recovery phases), computed with the same typed `SHA256()` the node checks. Admission responses carry only the command (`internal/machines/checkpoint_transition_admission.go:16-20`), and every node-agent delivery requires `--command-sha256`. Go, with golden hashes shared with the node tests | F.4 | W3 |
| **G7** | **Done in #492 (merged `57c0f8f1`), pins in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b); `handoff-stage.sh` last changed in #501 (merged `21ef7ca9`).** Payloads `scripts/lab/m5_lab02/delivery-stage.sh` (F.0), `deliver.sh` (F.4, F.5, I.2, I.3, I.5, K.2, K.3 and the settlement phases), `handoff-stage.sh` (H.1) and `handoff-run.sh` (H.2, `MODE=recover` for the reviewed `--recover`). Their stable CLI, which G14 calls, is in `scripts/lab/m5_lab02/DELIVERY.md`. Each mutating payload checks the sealed tool (and the handoff config) hash right before it runs it, refuses a rerun, requires the step's M5-H6 token in `GATE` (`h6b`, `h6c`, `h6d`, `h6e`, `h6f`, `h6g`; `settle` for the settlement phases; `recover`), prints no secret, and parses under bash 3.2. Both wrappers now import only the standard library (six helpers copied from `persistent_user_workflow.py`, kept equal by a parity test), so each file is its own closure and runs as `python3 -I -B`. **First real-systemd qualification** (`scripts/lab/run_m5_delivery_systemd.sh`, systemd 257, a disposable privileged container, the installer's own units through `TestM5DeliveryUnitGoldensAreInstallerOutput`, a fake node-agent A/B). It found and fixed five defects that fake-systemd tests could not show: (1) a successful oneshot with `RemainAfterExit=no` is garbage-collected and its exit reads as 0, so every successful delivery waited 780 s and was retained as uncertain. The override now uses `RemainAfterExit=yes`, and the wrapper stops only the recorded, completed oneshot. (2) `LoadCredential` prints as `[unprintable]`, so the evidence delivery (I.2) always refused. It is now compared in typed D-Bus form. (3) A `Type=simple` start returns before exec, so the executable check after restoring the daemon (and after the handoff's target start) raced `systemd-executor`. Both now wait a bounded time. (4) The handoff wrote the target node-agent through the caller's umask: under `umask 077` it was `0500`, so UID 61002 failed with 203/EXEC **after admission reopened**. The mode is now set explicitly. (5) With the node unit loaded (for example enabled), `StartLimitBurst=5`/300 s survives `daemon-reload` on systemd 255 and 257 alike (probed on both), and every delivery starts the unit twice, so the I chain's third daemon restore would hit `start-limit-hit`. The wrapper now runs `reset-failed` before each start it issues. Delivery wall time in the container was 0.55–0.78 s with a fake CLI; W3 still measures it on lab02 (`delivery_wall_ms`). **Review** (same PR): the reset must not hide a crash loop, so the wrapper refuses a node daemon with `NRestarts` ≠ 0 before any change (an explicit start or `reset-failed` sets it to 0 and each automatic restart increments it; probed on 255.4 and 257.13), and a restored daemon must still be the same process 2 s after exec; a pass (`tool_exit=0`) now also requires the node's typed receipt for exactly the request (`node_receipt=typed`, `delivery_pass=true`; otherwise exit 4); the parity test binds every module-level name the copied helpers use; and the real-systemd suite also runs on systemd 255 (`M5_SYSTEMD_IMAGE=ubuntu:24.04`; 9/9, 6/6 and 9/9 on 255.4 and 257.13). With the 2 s settle check, container delivery wall time is 2.7–3.0 s | F.4 | W3 |
| **G8** | **Built in #485 (merged `6d8bfac9`), pin in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b):** `scripts/lab/m5_continuity.py` with `test_m5_continuity.py`; `verify` added for a single probe; the review added the answered-challenge history (the later probe must have answered the earlier probe's challenge, which the counter cannot show after a restore of an older memory image); continuity semantics kept equal to `managed_checkpoint_fixture.validate_continuity` by a parity test instead of a shared module, so the tool stays one `python3 -I` file with no sibling import. Original scope: `scripts/lab/m5_continuity.py` (Mac): `start`, `probe`, `compare` over `vmctl user exec`, with the RAM-only nonce and HMAC challenge, reusing `counter_observation`/`validate_continuity` from `managed_checkpoint_fixture.py:35-47` (moved to a small shared module). The nonce crosses once, at `start`, in the exec environment (guest exec has no stdin), never in argv, a unit property or a file; the unit leaves the exec process group (guest exec kills the group on return). Tests include a guest-side fake that proves no argv/file carries the nonce. Python 3.9 and 3.12 tests. No committed tool measures continuity against an installed node today; every existing probe runs inside the disposable `service_split_smoke.py` harness, which refuses to run on an installed host | E.2 | W3 |
| **G9** | Target helper revision `REV_T`: one commit on `REV_S` adding only a build marker under `cmd/node-agent/` that is **linked into the binary** (read, without side effect, by an `init` in the marker file, which package initialization runs before `main`; an ignored file or dead-code-eliminated symbol leaves `HELPER_B = HELPER_A`, and B.2 then stops), with a test that two builds differ only there, and a helper-pair audit document (both revisions, the diff, both manifests, the comparison) whose SHA-256 is `audit_evidence_sha256`. Reviewed, built (B.2), not necessarily merged. **Status:** REV_T = `da88244332e20f834b4cbbe00158454df8918a09` (parent `REV_S`), PR [#511](https://github.com/ccycv/agents-cloud/pull/511) (review only, do not merge before W1); unsigned lab-host build: only `node-agent` differs, by the marker alone; audit doc [m5-helper-pair-audit.md](m5-helper-pair-audit.md) part 1 written; part 2 (Pending B.2) filled by W1 ([W1 resume report](../reports/m5-lab02-w1-resume-2026-11-21.md)): signed `HELPER_A` `d9784ab0…8a8b`, `HELPER_B` `b2aab4a4…f4b9`, `manifest_cmp=0`, C.2 passed for both releases. **`audit_evidence_sha256` = `ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12`**, the SHA-256 of the audit document at commit `0851bf73e3246c8a9ff11e2cbbc5a3adc48b4c86` (`git show <commit>:docs/runbooks/m5-helper-pair-audit.md | sha256sum`; recompute if review changes the file). M5-H2 is open. **Re-run pair (re-freeze step 4):** `REV_T2` = `a10be53ce50c90e40f20ba460055e9d5ad7d7e2a` (parent `REV_S2` `49a1a075…`), PR [#559](https://github.com/ccycv/agents-cloud/pull/559) (review only, never merged); audit [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md) (PR [#562](https://github.com/ccycv/agents-cloud/pull/562)): `HELPER_A2` `c0ec99dc…e38f`, `HELPER_B2` `cc3de14f…582e`, each reproduced cold by the author and by the review. **Its `audit_evidence_sha256` = `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8`**, from `git show 9992d12b:docs/runbooks/m5-helper-pair-audit-rev-s2.md | sha256sum`. That value is the one for the REV_S2 run's M5-H2 and W5 policy (I.1). `ee2eec9e…` above stays the first pair's value. W1′ records its signed-manifest check in the W1′ report, not in either audit | B | W1 |
| **G10** | **Built (G10 PR); W2/W3b values filled by the r4 pin draft (22 November), the W3c/W4/W5 values pending (`M5.Pending`) until the r4 pin PR after W5 ([checklist](#r4-pin-pr-checklist)); the five G10 pin rows were filled at `7ae019d7` (#546's merge, the abandon mode) by the M-A pins PR (`TEARDOWN_SHA` `1dc47bd4…`, built twice), and the W2′ install's r4 pin PR re-pins them ([M.0](#m0-r4-as-built-g10)). The [r4 revision after the M-A refusal](#r4-revision-after-the-m-a-refusal-22-november) set the five rows back to `<pinned at merge>` for its own pins PR; they were filled at `065ba612` (#550's merge; `TEARDOWN_SHA` `ac5440b3…`, built twice; `SUPERSEDED_SHA` `1dc47bd4…`). The [M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november) revision (the `w5-i2` abandon shape; payloads moved to the `m5-20261122` stage and anchors) set them back to `<pinned at merge>` for its own pins PR; they were filled at `91c152d3` (#585's merge; `TEARDOWN_SHA` `c3e863d2…`, built twice; `SUPERSEDED_SHA` `1dc47bd4…`). The [M-B attempt-3](#m-b-attempt-3-route-r4-dead-node-form-23-november) revision (#607, the `w5-i2` dead node form) set them back to `<pinned at merge>` for its own pins PR; they were filled at `0762d7bc` (#607's merge; `TEARDOWN_SHA` `7b36a639…`, built twice; `SUPERSEDED_SHA` `1dc47bd4…`). [REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november) (`CurrentM5` = the W2″ install `InstallM520261127`, its W3″–W5″ values pending) set them back to `<pinned at merge>` for its own pins PR. The [M-C](#m-c-abandon-teardown-of-the-w3-stuck-installation-r4-abandon-mode-w3pp-e4-27-november) revision (the `w3pp-e4` abandon shape with its live paused VMM; payloads moved to the `m5-20261127` stage, anchors and boot `462f4777…`) kept them at `<pinned at merge>` for its own pins PR, which also covers REV_S3 step 9's; they were filled at `522e1e30` (#788's merge, which carries #783; `TEARDOWN_SHA` `3b1c5a40…`, built twice; `SUPERSEDED_SHA` `1dc47bd4…`). The [M-C r4 revision after the M-C r2 refusal](#m-c-r4-revision-after-the-m-c-r2-refusal-28-november) (the held-network forwarding exemption of the live VMM) set them back to `<pinned at merge>` for its own pins PR; `SUPERSEDED_SHA` is now `3b1c5a40…`, the binary M-C r2 left staged. That revision was never pinned: after the lab host's reset the [M-C post-reset route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset) (the `w3pp-e4-cold` shape, the read-only attach at plan, boot `a185ab02…`) kept them at `<pinned at merge>` for its own pins PR; they were filled at `6af00a44` (#810's merge; `TEARDOWN_SHA` `853f12d1…`, built twice; `SUPERSEDED_SHA` still `3b1c5a40…`). The lab host's second power loss (28 November 17:28:26Z) retired that boot before any MC-R send: the route's accepted-boot revision (the boot taken as the coordinator's written acceptance, `ACCEPTED_BOOT` with `ACCEPTANCE_SHA`) sets them back to `<pinned at merge>` for its own pins PR, with `SUPERSEDED_SHA` `3b1c5a40… 853f12d1…`; they were filled at `c2bafee3` (#814's merge; `TEARDOWN_SHA` `bc5c119c…`, built twice; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `c2bafee3`). MC-R r2 (29 November) refused at MC-R.4 on the lab XFS log; the route's [accept-loss revision](#the-accept-loss-route-of-w3pp-e4-cold) (the user's reviewed decision of 30 November: r4 removes the image unattached, `LOSS_DECISION_SHA`; the loop release checks wait for the kernel's detach) sets them back to `<pinned at merge>` for its own pins PR, with `SUPERSEDED_SHA` `3b1c5a40… 853f12d1… bc5c119c…`; they were filled at `5f53623f` (#816's merge; `TEARDOWN_SHA` `2d7f3050…`, built twice; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `5f53623f`). MC-R r3 (30 November) refused at MC-R.4 on `sshd -t` (`/run/sshd` gone with the reboot); the route's [post-reboot revision](#post-reboot-audit-of-w3pp-e4-cold-30-november-after-mc-r-r3) (r4 re-creates `/run/sshd` root:root 0755 as route-account did, and leaves a stopped `ssh.service` unreloaded) sets them back to `<pinned at merge>` for its own pins PR, with `SUPERSEDED_SHA` `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`; they were filled at `d3f761a2` (#820's merge; `TEARDOWN_SHA` `49f6cfa3…`, built twice; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `d3f761a2`). [REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november) (`CurrentM5` = the W2‴ install `InstallM520261130`, its W3‴–W5‴ values pending, with r4's found-`/run/sshd` route-account shape) sets them back to `<pinned at merge>` for its own pins PR; `SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`. The [M-D](#m-d-abandon-teardown-of-the-w5-stuck-installation-r4-abandon-mode-w5ppp-i5-30-november) revision (the `w5ppp-i5` abandon shape with its staged-allocation release 02n; the W2‴ install's W3‴ and W4‴ values filled; payloads moved to the `m5-20261130` stage, anchors and boot `c1613882…`) keeps them at `<pinned at merge>` (`AWAITING`): one combined pins PR after M-D's merge covers REV_S4 step 9's and M-D's binary, and `SUPERSEDED_SHA` stays as it is; they were filled at `81e50b69` (#875's merge; `TEARDOWN_SHA` `dd5c5150…`, built twice; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `81e50b69`). M-D (1 December) stopped at M-D.4 after its revoke: that binary refused its own `w5ppp-i5` plan at argument parsing (`plan requires --accepted-boot-id`). The [r4 argument fix](#m-d-resume-after-the-r4-argument-fix-1-december) (the accepted-boot pair required only for a post-reset shape, from the predicates `AcceptBoot` refuses by) sets them back to `<pinned at merge>` for its own pins PR, whose `SUPERSEDED_SHA` gains `dd5c5150…` (the M-D stage holds it); they were filled at `48b5191f` (#885's merge; `TEARDOWN_SHA` `58a3b7f3…`, built twice; `SUPERSEDED_SHA` `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050… dd5c5150…`; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `48b5191f`). [REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december) (`CurrentM5` = the W2⁗ install `InstallM520261204`, its W3⁗–W5⁗ values pending, r4's inactive, created route-account shape, and the N1 console tail archived and removed) sets them back to `<pinned at merge>` for its own pins PR; `SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050… dd5c5150…`; they were filled at `cb9dcfa7` (#921's merge; `TEARDOWN_SHA` `98b519cc…`, built twice; `SUPERSEDED_SHA` unchanged; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `cb9dcfa7`). The W6 r4 pin PR of [REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december) (the W3⁗–W5⁗ values filled, `M5.Pending` empty, `c1613882…` retired, and the payloads moved to the W2⁗ stage `m5-teardown-20261204`, its anchors and boot `629495c4…`, with no `ABANDON`) sets them back to `<pinned at merge>` for its own pins PR; `SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050… dd5c5150…` (`98b519cc…` was never staged).** Teardown r4 for this installation: bind its journal and receipts (drafted after D), including G2's `resume_retirement_policy` key in `helper.json` and `complete.json` (a strict receipt decoder must declare it); accept the handoff's replaced units and preflight only as the handoff receipt's exact target bytes; release A and B directories; the G3/G4 lab filesystem (see [r4 and the lab filesystem](#r4-and-the-lab-filesystem)); a transition-aware workspace drain (`VerifyCollectedCheckpointHistory` knows no transition directories); database checks over `checkpoint_transition_*` and resume retirement/disposal rows; handoff and delivery work directories archived; no drop-in left | M | W6 |
| **G11a** | **Done in #523 (merged `170dcd47`), pins in the [pins table](#pins-of-the-committed-m5-files)**; `test_m5_g11a_pins.py` checks them. Split from G11 after W1 stopped before its first lab02 step ([W1 report](../reports/m5-lab02-w1-2026-11-21.md)). (1) `scripts/lab/m5_lab02/release-verify.sh`: the fresh-cycle C.2 payload with the version as a composed input `VER` (`v0.0.0-lab+m5.$REL`, or `+m3.`), since the fresh-cycle payload hardcodes `+m3.` and refuses the M5 releases; same stage `release-m3-<REV8>-<DAY>`; the fresh-cycle payload and its pin are unchanged. (2) `scripts/lab/m5_manifest_compare.py`: the B.2 compare, byte-equal to the listing W1 ran (`ae2a82ed…`). Tests `test_m5_lab02_release_verify.py` (bash 3.2 parse, value refusals, the body is the M3 body plus the version input, relocated-root fakes, and the real W1 builds through the payload and the Mac `vmctl`) and `test_m5_manifest_compare.py` (W1's output reproduced on the real W1 builds; extra differing file, changed guest agent, non-normalizable SBOM difference refused). Its own pins PR (as #502/#514) filled the four G11a rows | W1 cannot pass B.2 without both | W1 (rerun) |
| **G11b** | **Done in #528 (pins at `f908f4c5`, the G3 pin PR's merge); the six rows the W3 E.4 stop fixes changed re-pinned at `8945e4ac` (#533's merge) by its pins PR; the three rows the F.3 clear-gate revision changed re-pinned at `b43d2180` (#537's merge) by its pins PR; the three rows the H–K preflight fix changed re-pinned at `f917bcd4` (#543's merge) by its pins PR; the two rows the W4 delivery revision changed re-pinned at `91c85830` (#576's merge) by its pins PR; the three G5 rows #564 changed pinned at `7b4d34b1` by REV_S2 step 7, which set the two G3 tool rows back to `<pinned at merge>`; its pins PR filled them at `d88f2923` (#567's merge); the eight rows REV_S3 step 1b changed (#611) re-pinned at `86812892` (#611's merge) by its pins PR; the two G3 tool rows REV_S3 step 6b (#623) re-pinned for release A3 filled at `e18e4755` (#623's merge) by its pins PR; the four rows the W3″ E.4 suspend observer added or changed (#787) pinned at `7ae4f376` (#787's merge) by its pins PR; the G5 test row REV_S3 step 9 changed (#783) re-pinned at `e7abe3ec` (#783's merge) by the M-C pins PR; the two G3 tool rows REV_S4 step 6b (#799) re-pinned for release A4 filled at `254175f3` (#799's merge) by its pins PR; the three G5 rows M-D added or changed (#875) pinned at `81e50b69` (#875's merge) by the combined M-D pins PR; the two G3 tool rows REV_S5 step 6b (#909) re-pinned for release A5 filled at `160d0404` (#909's merge) by its pins PR.** M5 pins PR after W1: filled every remaining `<pinned at merge>` row of the pins table with merged hashes (the old G11 scope, less the compare script, which G11a commits), except the five G10 rows (filled at `7ae019d7` by the M-A pins PR, checked by `test_m5_g10_pins.py`); `test_m5_g11b_pins.py` checks them | all windows | W2 |
| **G12** | **Review done in PR #510 ([review](m5-rev-s-review.md)), verdict APPROVE WITH CONDITIONS** for `REV_S = 188b31a03ad5dff4b2e92017af84e300a2f1895c` (merge of #505): all required merges present; no product safety defect. Conditions: test-only PR #508 (stale cgroup parity test R1, owner-lock guard R1b, characterization tests) before W1, (merged a315c42f, before #510 a5981264), and a runbook revision before W5 (R2 stale node record after a G18 cancel, R3 teardown after a G18 cancel is outside r4, R4 one rule for a new chain, O1 preparation expiry): **done in PR #516** ([W5 cancel-path revision](#w5-cancel-path-revision-20-november); r4 refuses any G18 cancellation and any open row, the driver refuses a new chain once the vmctl profile holds a transition request, O2 `observe-holds.sh` cancellations). M5-H1 stays open: #138 `update` or `close` (both drafted in the review). Original scope: frozen candidate review of `REV_S` (after G1–G8 and G14 merge), and #138's description updated or the PR closed (M5-H1) | B | W1 |
| G13 (optional) | Build `scripts/lab/qualification-provenance-observer` in the release container and pin it, for an independent read-only check of the captures beside the helper's own verification | — | W2 |
| **G14** | **Built in #497 (merged `bc421e94`), pins in the [pins table](#pins-of-the-committed-m5-files) at `f908f4c5` (G11b), for the three files the W3 E.4 stop fixes changed at `8945e4ac`, for the three files the H–K preflight fix changed at `f917bcd4`, for the two files the W4 delivery revision changed at `91c85830`, and for the four files REV_S3 step 1b changed at `86812892` (#611's merge) by its pins PR; `m5_transition_chain.py` (embedded `OBSERVE_QUALIFICATION_SHA256` and `DELIVER_SHA256` = the `observe-qualification.sh` and `deliver.sh` rows), its test, `fake_lab.py` and `make_dry_run.py` last changed in #611 (merged `86812892`, head `c6e0435f`; the W3 F.4/F.5 binding and the new observer lines, [REV_S3 G5 change](#rev_s3-g5-change-the-preflight-digest-print)), earlier in #576 (merged `91c85830`), #543 (merged `f917bcd4`) and #533 (merged `8945e4ac`); the other fakes are #497's bytes:** `scripts/lab/m5_transition_chain.py` (`check`, `run`, `status`; [the G14 driver](#the-g14-driver)), its fakes and dry-run builder in `scripts/lab/testdata/m5_chain_fakes/`, and `test_m5_transition_chain.py` (Python 3.9, `-I`; fake-clock boundary tests of every deadline rule, every refusal and uncertain outcome per step, stale/pending/invalid target, the W5 go/no-go, rerun rules, and the composed values checked by the real `deliver.sh` and `observe-qualification.sh`). It does not execute any settlement; it stops and names the row. Found while building it and confirmed in its review: the `never_launched` settlement of an admission whose I.5 never reached the node does not exist (**G18**). Review (same PR): a Mac sleep or clock step can no longer loosen a deadline (pessimistic wall/monotonic time, `clock_anomaly` stop before I.4), `valid_until` is bounded by the CP's 15 minutes, the QGA runner and upload tool run as `python3 -I`, an unreadable earlier run is refused, a stopped gate records its numbers, and tests bind the payload pins to the pin table once G11b fills it and the 9- and 15-minute clocks to the Go source. Original scope: transition chain driver (`scripts/lab/m5_transition_chain.py`, Mac): runs I.2–I.5 as one stepwise program. It selects `TARGET_CHALLENGE` (G5 output), builds the selectors, prepare and admit inputs from the previous outputs (never from typed values), calls `vmctl` and G6, composes and sends the G7 deliveries, and enforces the [timing](#timing-of-i2i5) deadlines before every step. Exactly one attempt per step; a stop leaves a state file naming the last completed step and the settlement row. Fake-clock tests for every deadline boundary; fake `vmctl`/`send` tests for every refusal; a test that a stop between I.4 and I.5 settles through `never_launched` after the acceptance expired | by hand the chain does not reliably fit the 9- and 15-minute clocks | W5 (built before G12) |
| **G16** | **Done in #494 (merged `5be8fa8e`) and #496 (merged `dc9a8800`), pins in the [pins table](#pins-of-the-committed-m5-files)** at `dc9a8800`, the last merge to change a G16 file (`minimal-admission.sh` and the tests; the other three are unchanged since `5be8fa8e`); `test_m5_g16_pins.py` checks them. Minimal candidate build and qualification payloads `scripts/lab/m5_lab02/minimal-{stage,admission,build,verify}.sh` ([B.3](#b3-guest-image-the-minimal-linux-candidate)) with `test_m5_lab02_minimal.py`. The guest memory gate E.2a | B (W1) | W1 |
| **G17** | **Resolved (M5-H11, 20 November): no new host disk.** The image moves to lab02's existing data XFS, at `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`. PR #496 changes G3's image path and free-space check (measured on `/var/lib/agents-cloud`, 16 GiB floor kept), #483's fault-pair image precondition and `minimal-admission.sh`. The dedicated-disk tooling (parent attach, format/mount payload, 72 GiB) is not used | — | — |
| **G15** | **Done in PR #498** ([report](../reports/m5-g15-ordinary-resume-after-transition-2026-11-19.md), [details](#g3-k1-resume)). Found in the G3 review: the helper refused K.1's ordinary resume after a transition (`readCheckpointProjectionBound` refuses while transition records exist; `PersistentFleet.Resume` at `fleet_lookup`, `PersistentManager.Resume` at `manager_projection`), kept the transition's compute until collection (so the 1 vCPU / 1024 MiB minimal-profile fleet refused at `fleet_capacity`), and, as the fix's tests then showed, K.3's cleanup re-retired the capture K.2 had collected and failed on its removed payload. A product gap, not a K-order issue: K order and commands are unchanged. Fix: `readCheckpointSuccessorProjection` for ordinary resume/lookup/open/stop/inspect, accepted only when every transition record is a settled successor edge; a settled transition releases compute (as the CP does at successor suspend); a retired owner is never retired again (the store collection is replayed), which also covers K.2/K.3 retried after a crash mid-collection. Linux-root tests run K.1 → K.3 on a fleet sized as G3; the CP test pins one compute hold at the successor resume on a one-machine node | K.1 | W5 |
| **G18** | **Built (G18 PR): CP cancellation, option (a).** `CancelCheckpointTransition` (`internal/machines/checkpoint_transition_cancel.go`), HTTP `POST /v1/projects/{project}/machines/{machine}/checkpoint-transition-cancel`, `vmctl user checkpoint-transition-cancel`, migration 0068. Settles an admitted transition whose launch never obtained a grant: zero grant rows (of the attempt and of its lifecycle operations), zero command receipts and no lifecycle row, checked as separate statements after the node row lock (design §4.5 step 1), with the explicit `acknowledge_closed_unrun` flag (Q11 (b)); restores the pre-admission machine, reservation and checkpoint exactly (recorded by I.4 in `checkpoint_transition_attempts.admitted_from`), releases the copy debt, closes the operation `canceled`. 0068 re-proves absence in a trigger and refuses later grants, receipts, lifecycle rows, launch preparations and results; the canceled incarnation stays as history and frees its generation. Node launch endpoints answer the canceled command with `transition_canceled`; the node CLI then discards only a delivery record without authority. Option (b) was not chosen: host absence is node-asserted (design Q2), while the CP proof uses only CP rows. Reboot fence and single-generation reboot refusals are unchanged (the canceled incarnation keeps the target generation in the machine's history). Tests: PostgreSQL real-call-site acceptance with exact restore, refusals (grant, expired grant, receipt, lifecycle, fence, unrecorded/changed admission, acknowledgement), the two-connection race against `authorizeTransitionResume` in both orders, re-admission after cancel; node CLI journal tests; revert-sensitive mutations ([report](../reports/m5-g18-never-delivered-admission-2026-11-20.md)). **After a cancel** (G12 conditions R2–R4, O1–O3; W5 cancel-path PR): [after a G18 cancellation](#after-a-g18-cancellation). In short: wait for the launch preparation's expiry, then one discard delivery, and no new chain in this run. A replay is not authority. r4 refuses any cancellation (escalation). `observe-holds.sh` shows cancellations. Original finding: after I.4 the only exit was `checkpoint-transition-terminal`, whose `never_launched` form the node cannot complete for an undelivered launch (`checkpoint_transition_never.go:31-38`, `checkpoint_transition_never_linux.go:177`), and repair/no-delivery need an issued, expired grant that only the node's own I.5 creates | the settlement of every stop after I.4 except a delivered launch | W5 |
| **G19** | **Done in #499 (merged `5ea8c72c`), pins in the [pins table](#pins-of-the-committed-m5-files).** Read-only lab parent capacity observer: `scripts/lab/m5_parent_capacity.sh` (Mac, bash 3.2) sends `scripts/lab/m5_parent_capacity/observe.py` once over `parent-observe.py`'s strict SSH path; it prints `df` of the pool filesystems, each lab01/lab02 image's virtual and allocated size and remaining growth, the domains' state and disk errors, lab02's disk `error_policy`, and `margin = free − remaining growth` against a threshold (default 30 GiB) as `parent_capacity_ok=true|false` ([A.P](#ap-parent-capacity-pre-check-before-w2-and-before-w3)). `parent-observe.py` is unchanged. Tests `test_m5_parent_capacity.py` (fake `ssh`/`virsh`/`qemu-img`/`df`, real sparse files). From the #496 review: lab02's `data.raw` is sparse on the parent, so "fully allocated" inside lab02 reserves nothing there | parent space is the one capacity no lab02 check sees | W2 |

**G5 addition: `observe-suspend.sh` (W3″ E.4 stop, 27 November).** A read-only lab02 payload, sent with `OWNER=<SOURCE_OP> CHECKPOINT=<CHECKPOINT> SUSPEND_OP=<SUSPEND_OP>` before the coordinator decides on a re-freeze for draft #784. From files and `/proc` only, with every path taken from REV_S3 `3cadf7d1`, it prints the suspend intent's metadata and its checkpoint and start-operation matches and `issued_at`, whether the `.suspended.json` receipt exists, the capture staging entries, the sizes of the jail's `checkpoint-<CK>-{memory,state}.bin`, the session Firecracker's `fc_vcpu` utime+stime delta over 5 s, and whether the checkpoint store holds the checkpoint. The diagnosis (`PUT /snapshot/create` cut by the 2 s per-call client bound after `Pause`) predicts: intent present, no receipt, capture directory empty, `memory_bytes=536870912`, delta 0, `ck_present=no`. It never opens a socket or writes. Its [README row](../../scripts/lab/m5_lab02/README.md) gives the fields and the file:line of each path. Merged in #787 (`7ae4f376`, head `751b16e4`). Its review re-binds the session Firecracker after the sample (same start ticks, name, cgroup and `--id`, else `utime_stime_delta=pid_changed`) and runs the interpreter as `python3 -I -B`. Its pins PR filled its two rows and the two G5 files it changes (`README.md`, `test_m5_lab02_observe.py`) in the [pins table](#pins-of-the-committed-m5-files) from that merge: `observe-suspend.sh` `8b3b12df…`, its tests `fcc7f844…`, the README `c364c4ea…` and `test_m5_lab02_observe.py` `582ed927…`. It named the merge in the G5 row, so `AWAITING_PINS` is empty again.

Order: G1 (here) → G2 → G6 → G5 → G7 → G8 → G4 → G3 → G15 → G14 → G12 (freeze
`REV_S`) → G9 → G11a → G11a pins PR → B (W1) → G3 pin PR → G11b → D (W2) → G10
drafted → … → M (W6).
G18 (the settlement of an admitted, never-launched transition: the CP
cancellation, migration 0068) must be merged, and its CP release installed,
before W5. G19 (the parent capacity observer) and its pins PR must be merged
before W2.
The M5-H3 PR (G3 re-size, G16) comes before B: G16's payloads are sent in W1
after their pins PR. G17 is resolved by #496 (image on the existing data XFS),
which must merge before the G3 pin PR.

The dependencies allow parallel dispatch:

| Wave | PRs (each its own branch on the integration branch, own review) | Depends on |
| --- | --- | --- |
| 1 | **G2** installer `resume_retirement_policy` (Go); **G6** `vmctl checkpoint command-hash` (Go); **G5** observation payloads; **G8** continuity probe; **G4** fault design note + root tests (no installer change yet) | none; no file overlap between them |
| 2 | **G7** delivery/handoff payloads + real-systemd qualification against the units G2's installer emits; **G3** M5 install tool (needs G2 and G4's filesystem contract) | G2 (both), G4 (G3) |
| 3 | **G14** transition chain driver | G5, G6, G7 |
| 3b | **G15** transition-aware ordinary successor resume, compute release and collected-capture cleanup (helper Go) | none (done; in `REV_S` through G12) |
| 4 | **G12** frozen review of `REV_S`; then **G9** `REV_T` and audit document | all Go and script PRs above |
| 4b | **M5-H3 PR** (G3 re-size, **G16** minimal payloads) and **#496** (M5-H11 image on the data XFS, resolves G17); then a pins PR for G16 | G3 (merged) |
| 5 | **G11a** (M5 `release-verify.sh`, `m5_manifest_compare.py`) and its pins PR → W1 (B, with the minimal candidate) → G3 pin PR → **G11b** pins → W2 (D) → **G10** r4 drafted from D's journal | W1's builds (G11a); W1 outputs; D |

### Non-blocking follow-ups found while preparing this runbook

- Status headers of `docs/checkpoint-transition-execution.md`,
  `checkpoint-transition-api.md` and `checkpoint-transition-admission.md`
  still say no admission or launch route exists; source registers both
  (`internal/httpapi/server.go:342`, `checkpoints.go:126-147`). Read
  `checkpoint-transition-launch.md` as current. **Resolved 20 November:** each
  of the three headers now carries a dated status note pointing to it.
- Transition user routes have no CP configuration gate; generic start still
  refuses v7 commands, and launch happens only through the explicit
  `node-agent checkpoint-transition-resume`.
- Each delivery-wrapper run stops the node daemon for its duration; the node
  stays Ready across a short run, but a long one (the wrapper waits up to
  780 s) can cost the qualification freshness that preparation and
  acceptance check.
- **(W2 review, PR #529)** `observe-qualification.sh` defaults `STATE` to the
  M3 node state, and when `identity.json` is unreadable it still prints
  `pending_at_node=none`. The runbook now requires `"${OQ[@]}"` and checks the
  `state=`/`node_id=` lines ([Phases](#phases)), so W3 does not depend on a
  payload change. A payload fix would print `pending_at_node=unknown` when the
  identity is unreadable, and refuse a missing `STATE` once the CP database is
  `ac_m5_*`. It changes the G5 pin, the G14 driver's
  `OBSERVE_QUALIFICATION_SHA256` and the G11b pins test, so it needs its own
  reviewed PR. Do not merge it inside W3–W5. **Done in the
  [W3 E.4 stop fixes](#w3-e4-stop-fixes-21-november)** (`pending_at_node=unreadable`
  and exit 3), between windows, after W3 stopped at E.4 before any F step. The
  missing-`STATE` refusal was not added: the fail-closed identity covers it.
- **(W2 review, PR #529)** `observe-state.sh` and `observe-tunnel-closed.sh`
  are M3 files with M3 paths and an M3 user. The runbook names which of their
  lines are evidence on M5 ([A](#a-pre-checks-every-window), K.4). M5 variants
  would need their own reviewed PR and pins. They are not needed.

## Pins of the committed M5 files

The G5 observation payloads and the G7 delivery and handoff payloads are
committed. A pins PR after each merge replaces `<pinned at merge>` with the
merged file's SHA-256; the G11a pins PR filled the four G11a rows, and G11b
filled every other row at `f908f4c5` (the G3 pin PR's merge), except the five G10
rows. Those five were filled by the M-A pins PR at `7ae019d7` (#546's merge,
the abandon mode). The r4 binary was built twice from that merge
([M.1](#m1-build-the-r4-binary)), and the same PR filled `TEARDOWN_SHA` in
`teardown-stage.sh` and `teardown-run.sh`. Those two rows are the pins PR's
bytes, with `TEARDOWN_SHA` filled. `teardown-observe.sh` is unchanged since
`21ef7ca9` (#501), and `test_m5_lab02_teardown.py` is at `7ae019d7`.
`test_m5_g10_pins.py` checks the five rows and the one `TEARDOWN_SHA`. The
[r4 revision after the M-A refusal](#r4-revision-after-the-m-a-refusal-22-november)
set the five rows and `TEARDOWN_SHA` back to `<pinned at merge>`
(`test_m5_g10_pins.py` `AWAITING = True`) until its pins PR. That pins PR
filled them at `065ba612` (#550's merge), with the binary built twice from
it, and set `AWAITING` false. `teardown-stage.sh` and `teardown-run.sh` are
its bytes, with `TEARDOWN_SHA` filled. `teardown-observe.sh` is still at
`21ef7ca9` (#501). `test_m5_lab02_teardown.py` is at `065ba612`.
`test_m5_g10_pins.py` also checks that `SUPERSEDED_SHA` names exactly
`1dc47bd4…` and never the current pin. The
[M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november)
revision (#585) set the five rows and `TEARDOWN_SHA` back to
`<pinned at merge>` again; its pins PR filled them at `91c152d3` (#585's
merge), with the binary `c3e863d2…` built twice from it. `teardown-stage.sh`
and `teardown-run.sh` are that pins PR's bytes, with `TEARDOWN_SHA` filled;
`teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `91c152d3`.
The [M-B attempt-3](#m-b-attempt-3-route-r4-dead-node-form-23-november)
revision (#607) set the five rows and `TEARDOWN_SHA` back to
`<pinned at merge>` (`AWAITING = True`) until its own pins PR, which
filled them at `0762d7bc` (#607's merge) with the binary `7b36a639…` built
twice from it; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's
bytes, `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at
`0762d7bc`.
The REV_S3 reinstall's r4 binds another installation, so it builds a new
binary and re-pins these rows: [REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)
(`CurrentM5` = `InstallM520261127`) set the five rows and `TEARDOWN_SHA`
back to `<pinned at merge>` (`AWAITING = True`) until its own pins PR, and the
[M-C](#m-c-abandon-teardown-of-the-w3-stuck-installation-r4-abandon-mode-w3pp-e4-27-november)
revision (#788) kept them there. Their one pins PR filled them at `522e1e30`
(#788's merge, which carries #783) with the binary `3b1c5a40…` built twice
from it; `teardown-stage.sh` and `teardown-run.sh` are that pins PR's bytes,
`teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `522e1e30`. The
[M-C r4 revision after the M-C r2 refusal](#m-c-r4-revision-after-the-m-c-r2-refusal-28-november)
set them back to `<pinned at merge>`; it was never pinned. The [M-C
post-reset route](#m-c-post-reset-route-28-november-after-the-lab-hosts-reset)
(#810) kept them there, and its pins PR filled them at `6af00a44` (#810's
merge) with the binary `853f12d1…` built twice from it; `teardown-stage.sh`
and `teardown-run.sh` are that pins PR's bytes, `teardown-observe.sh` and
`test_m5_lab02_teardown.py` are at `6af00a44`. The later M-C revisions' pins
PRs filled them at `c2bafee3`, `5f53623f` and `d3f761a2` (the G10 gap row).
The REV_S4 reinstall's r4 binds another installation again:
[REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)
(`CurrentM5` = `InstallM520261130`) sets the five rows and `TEARDOWN_SHA`
back to `<pinned at merge>` (`AWAITING = True`) until its own pins PR, which
builds the binary twice from its merge. The later revisions (M-D, the r4
argument fix, REV_S5 step 9 and the W6 r4 pin PR of
[REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december), which sets them back to `<pinned at merge>` again) are
in the G10 gap row. The
two directory rows of G3 and G14 are one row per file. The gap list names the
merge each filled group was pinned from and the merges that last changed its
bytes; `test_m5_g11b_pins.py` checks the G11b rows. The G7 wrapper rows name single
files: the two wrappers import only the standard library, so each file is its
whole closure.

[REV_S2 step 7](#rev_s2-step-7-g3-re-pin-for-release-a2-and-the-dependent-values-22-november)
filled the three G5 rows that #564 changed at its merge `7b4d34b1`, and set
the two G3 tool rows back to `<pinned at merge>` (`test_m5_g11b_pins.py`
`AWAITING_PINS`) until its pins PR. Their first-pair values
(`273c19d5…`, `dc544891…`) stay bound, for r4, by the frozen copies under
`internal/m3teardown/testdata/install-m5-20261121/`. Its pins PR filled the two
rows at `d88f2923` (#567's merge): `TOOL_SHA` `a2f00b25…` and the test
`43dc5494…`, so `AWAITING_PINS` is empty again.

[REV_S3 step 6b](#rev_s3-value-re-pins) re-pins the G3 tool and its test for
release A3 and sets the two G3 rows back to `<pinned at merge>`
(`AWAITING_PINS`) until its pins PR. Its pins PR filled them at `e18e4755`
(#623's merge): `TOOL_SHA` `7a26d05b…` and the test `96092f6e…`, so
`AWAITING_PINS` is empty again. Their A2 values (`a2f00b25…`,
`43dc5494…`) stay bound, for r4, by the frozen copies under
`internal/m3teardown/testdata/install-m5-20261122/` (`InstallM520261122`).
Its A3 values (`7a26d05b…`, `96092f6e…`) are frozen under
`install-m5-20261127/` (`InstallM520261127`) by REV_S3 step 9.

[REV_S4 step 6b](#rev_s4-value-re-pins) re-pins the G3 tool and its test for
release A4 and sets the two G3 rows back to `<pinned at merge>`
(`AWAITING_PINS`) until its pins PR. Its pins PR filled them at `254175f3`
(#799's merge): `TOOL_SHA` `784d3044…` and the test `dfa26a42…`, so
`AWAITING_PINS` is empty again. Their A3 values (`7a26d05b…`,
`96092f6e…`) stay bound, for r4, by the frozen copies under
`internal/m3teardown/testdata/install-m5-20261127/` (`InstallM520261127`).
Its A4 values (`784d3044…`, `dfa26a42…`) are frozen under
`install-m5-20261130/` (`InstallM520261130`) by REV_S4 step 9.

[REV_S5 step 6b](#rev_s5-value-re-pins) re-pins the G3 tool and its test for
release A5 and sets the two G3 rows back to `<pinned at merge>`
(`AWAITING_PINS`) until its pins PR. Its pins PR filled them at `160d0404`
(#909's merge): `TOOL_SHA` `bcc52486…` and the test `c93e8daf…`, so
`AWAITING_PINS` is empty again. Their A4 values (`784d3044…`,
`dfa26a42…`) stay bound, for r4, by the frozen copies under
`internal/m3teardown/testdata/install-m5-20261130/` (`InstallM520261130`).

The W3″ E.4 suspend observer (#787, the G5 addition below the gap table) added
two rows (`observe-suspend.sh`, `test_m5_lab02_observe_suspend.py`) and set the
G5 `README.md` and `test_m5_lab02_observe.py` rows back to `<pinned at merge>`
(`AWAITING_PINS`) until its pins PR. Its pins PR filled the four rows at
`7ae4f376` (#787's merge; head `751b16e4`, whose four files equal the merge's):
`8b3b12df…`, `fcc7f844…`, `c364c4ea…` and `582ed927…`, so `AWAITING_PINS` is
empty again.

[REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)
changes `test_m5_lab02_observe.py` (the G5 tests: the source drift after
the freeze, [step 6b](#rev_s3-value-re-pins)) and sets its row back to
`<pinned at merge>` (`AWAITING_PINS`) until its pins PR, which fills it at
step 9's merge. The G5 payloads and the README are unchanged
(after #787). Its pins PR (the M-C pins PR) filled it at `e7abe3ec` (#783's
merge; head `ff3861a2`, whose file equals the merge's): `c00a5a96…`, so
`AWAITING_PINS` is empty again.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m5_lab02/observe-qualification.sh` (G5, read-only) | `45cb3fd5322dafd9a06b02e8f6a2a521352305f7c849043227cdcd2b7edbe64a` |
| `scripts/lab/m5_lab02/observe-ownership.sh` (G5, read-only) | `29d11792c929d8a045f450fdc3b3152ebc7d9a1c68df48c5a157f26563083f48` |
| `scripts/lab/m5_lab02/observe-runtime.sh` (G5, read-only) | `b4c92718a7a88b3ae765da8efb4aa5657db562055ea829be5ca9aa06675194e1` |
| `scripts/lab/m5_lab02/observe-holds.sh` (G5, read-only) | `e38e15e17d2bde87e15e7a27558c0de0a232dd38a59cf6f5a8c0d709b38b0851` |
| `scripts/lab/m5_lab02/README.md` (G5) | `c364c4ea8377b1f1f1573aed9710af4615f7614409dc91e99bb15b607ee8093a` |
| `scripts/lab/test_m5_lab02_observe.py` (G5 tests) | `20a2ab3e0293e66e052548451b49b92b5bf6d912ae28863d05805f8e6c7d1a59` |
| `scripts/lab/m5_lab02/observe-suspend.sh` (G5, read-only; W3″ E.4 suspend observer) | `8b3b12df406a24919b5b51681ef4818fdb2756537327bd6b814658990d1a4019` |
| `scripts/lab/test_m5_lab02_observe_suspend.py` (its tests) | `fcc7f84462bc2535d90474f3e3d0044435bb30dfff96656401f100ef5803f5de` |
| `scripts/lab/m5_lab02/observe-transition.sh` (G5, read-only; M-D.1 transition-launch observer) | `af40b399c412a8e703d1b84eb649f059b24aa979aaad3348b310a885bedaeee2` |
| `scripts/lab/test_m5_lab02_observe_transition.py` (its tests) | `1ba8d99301574d300f83fb5b4ae58101732533f7ced91da8009dc55535037c8b` |
| `scripts/lab/m5_lab02/disk-survey.sh` (M5-H11 sizing survey, read-only) | `2841e365f946753bd7963d3be109bb0333ad3b383e46a93aa3fc26edd44db179` |
| `scripts/lab/test_m5_lab02_disk_survey.py` (its tests) | `654ae5079329da69625ba42fef63b2be9ca2a6917003cd0abe7c5cf3c0aee4d5` |
| `scripts/lab/m5_lab02/fault-quota-set.sh` | `d05a6f082767c277d0c20d9b06315b03aee922036b8f88272054cb2335e2623e` |
| `scripts/lab/m5_lab02/fault-quota-clear.sh` | `7668e5611a87a2640b159ff891f4320bac460cc04b7d036972ded0b75f3f707c` |
| `scripts/lab/m5_continuity.py` (G8) | `5ca304c1fd8fe20f07df03360da331f645f0438b72e60fb61cc751deb088ba62` |
| `scripts/lab/m5_transition_chain.py` (G14; pins `deliver.sh` and `observe-qualification.sh` itself) | `32c184bf868604d7c03c8c621e7982c20a5addfadaed927da9e9aec523a6a416` |
| `scripts/lab/test_m5_transition_chain.py` (G14 tests) | `25a41c898bccf6e8d9700a97074f483fb4829523b4826a83a17a02855a7ca7b0` |
| `scripts/lab/testdata/m5_chain_fakes/fake_lab.py` (G14 dry-run fake; never sent anywhere) | `c008da76dc06ffe95f8ba5ff87469510268ddffceef2faf5cdcfcec3e0fbe9cd` |
| `scripts/lab/testdata/m5_chain_fakes/fake_qga.py` (G14 dry-run fake; never sent anywhere) | `bb9f20c1cc3d741af51d0bbcf0b978b1f78bac182ce64b5468c0f07a3f28b48b` |
| `scripts/lab/testdata/m5_chain_fakes/fake_upload.py` (G14 dry-run fake; never sent anywhere) | `4b2ae6fe543dfd2305d6690c990c5e88467d67cc22dd27c56e65ca55e7c05a50` |
| `scripts/lab/testdata/m5_chain_fakes/fake_vmctl` (G14 dry-run fake; never sent anywhere) | `b4ae63f0dd5576fdb33613cb597b665f1650db49177baaee5cc717b0d3799038` |
| `scripts/lab/testdata/m5_chain_fakes/make_dry_run.py` (G14 dry-run fake; never sent anywhere) | `59e19138f97688f25689dcebc66dae4dac55ea5f426cd74324bb6095cc9e796a` |
| `scripts/lab/m5_manifest_compare.py` (G11a; B.2 compare, read-only) | `ae2a82ed9deda17d38ba6435fb033620a7b20a662c12d0eabebe6d03cc9fb65a` |
| `scripts/lab/test_m5_manifest_compare.py` (G11a tests) | `25c539c6362c3fb8493f8d2c177c48eba1fe6c48da0d0e2911cc737aed113757` |
| `scripts/lab/m5_lab02/release-verify.sh` (G11a; B.2 release verify on lab02) | `b85adbe6156211c7528eafbb84ec500e853a307e7e7fd2ee0225a0ef74f5bc16` |
| `scripts/lab/test_m5_lab02_release_verify.py` (G11a tests) | `3e838a503e6996511fe3f608470e1c7b7a5d55f8974723599e112354ea54879a` |
| `scripts/lab/m5_lab02_install.py` (G3) | `bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e` |
| `scripts/lab/m5_lab02_install/install-seal.sh` (G3) | `0af78bd40b2f788c50941870ccac29b21d7909db9c4b5d624415d195cbfa1c85` |
| `scripts/lab/m5_lab02_install/install-stage.sh` (G3) | `e6c1ac85724201886ce09106e9995a153526d7beb2f60c626971d6b44bd2a5ba` |
| `scripts/lab/m5_lab02_install/install-tool.sh` (G3) | `d8b50c76efbb2c07c25bc59f7234f134d0a3d3f4804dfe87e4edba7b5e79765a` |
| `scripts/lab/m5_lab02_install/node-apply.sh` (G3) | `3f870fdb0b65ac44bb59de5dd1824f022fa4ab2cabdd865e3078f5dfb1dc853c` |
| `scripts/lab/m5_lab02_install/node-plan.sh` (G3) | `2e19cb4f6e62834ef4ae6c83fa1a390bcdec35ac051d8e92b535cc6a8edbd7c6` |
| `scripts/lab/test_m5_lab02_install.py` (G3) | `c93e8daf29af6dbb8c65fb9f9b37f1fb2a1d89dc8667b363aacc638c6b59c184` |
| `scripts/lab/m5_lab02/minimal-stage.sh` (G16) | `cc9c62408eb31d24f1826c73013731f0febcfd2e6e7974d85e0ae4afefcc8d6a` |
| `scripts/lab/m5_lab02/minimal-admission.sh` (G16) | `8dba1bf600570778445a0703f44afa256081813ce39f5ad206ea7a36e00f8a95` |
| `scripts/lab/m5_lab02/minimal-build.sh` (G16) | `146e57d0ba85326c10a4f0cd5d93671c920ddf5f14220a7c4a6c543c8e64f78e` |
| `scripts/lab/m5_lab02/minimal-verify.sh` (G16, read-only) | `14a1d76747bff827e82b5c257bb2ac97a97bec51daa707691d3b85c8ac97e322` |
| `scripts/lab/test_m5_lab02_minimal.py` (G16 tests) | `6d66cb6e5c812089583f691c3a2e866eea78d4eff36f8f821ff4feff45efd923` |
| `scripts/lab/build-linux-rootfs.sh` and its four sibling inputs (pinned inside the G16 payloads, unchanged) | `572104ed…`, `a4ac25cb…`, `3c9e7ff9…`, `a0d86ede…`, `88e93f6a…` |
| `scripts/lab/m5_lab02/delivery-stage.sh` (G7) | `f59150990aa816b9c6e62febc89e678387d59719ef84a51bc5ca5b2c955d9018` |
| `scripts/lab/m5_lab02/deliver.sh` (G7) | `7e20b2888c4ab8c1ef855cf30963939dad1f874cef15e2d01ff708e17c3c242b` |
| `scripts/lab/m5_lab02/handoff-stage.sh` (G7) | `7b82fa1a0968b70bb3afff0dc0a618abe7106b58089c99dd2f57047ae1dff974` |
| `scripts/lab/m5_lab02/handoff-run.sh` (G7) | `7f74cb6b4a2a52881e86bc216ecf5531fef133a7d8f096f2438ec6fb28e7101b` |
| `scripts/lab/checkpoint_transition_delivery.py` (G7; standard library only, its own closure; `DT`) | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` |
| `scripts/lab/checkpoint_transition_handoff.py` (G7; standard library only, its own closure; `HT`) | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` |
| `scripts/lab/m5_parent_capacity.sh` (G19, Mac wrapper, read-only) | `c0540447ecde28982ec5e138d7e6de66b0dbecc298a29256614f5f387de7caa3` |
| `scripts/lab/m5_parent_capacity/observe.py` (G19, parent payload, read-only; `PCAP_SHA`) | `6c466c9efc5f46534a87950eb4da0fa0440ea86031433c2ee752068c05993aa8` |
| `scripts/lab/m5_parent_capacity/README.md` (G19) | `accff1ede2cd79e54e683a8e9da621745bb56c476af61fb67c5abd30037af1c5` |
| `scripts/lab/test_m5_parent_capacity.py` (G19 tests) | `1076e99bacc0d2673875c0f7d34c873c9fd47c4744d34a74f9aeb8314e4de2f1` |
| teardown r4 binary `lab-m5-teardown` (G10; built twice from the merge, [M.1](#m1-build-the-r4-binary)) | `<pinned at merge>` |
| `scripts/lab/m5_lab02/teardown-stage.sh` (G10) | `<pinned at merge>` |
| `scripts/lab/m5_lab02/teardown-run.sh` (G10) | `<pinned at merge>` |
| `scripts/lab/m5_lab02/teardown-observe.sh` (G10, read-only) | `<pinned at merge>` |
| `scripts/lab/test_m5_lab02_teardown.py` (G10 tests) | `<pinned at merge>` |

## Validation of this revision

- Read-only source checks at `ebe43da0`: the PR #138 containment checks above;
  the transition entry points, inputs and refusal points cited in each step;
  the handoff config schema (`checkpoint_transition_handoff.py:54-95`), the
  delivery wrapper allowlist (`checkpoint_transition_delivery.py:27-29,76-95`),
  the service installer's helper config (`internal/serviceinstall/apply.go:455-475`)
  and units (`units.go`), the resume claim order
  (`persistent_checkpoint_manager.go:352-371`) and space check
  (`checkpoint_backend_linux.go:107-121`).
- G1, in a disposable `golang:1.27.3` container from `git ls-files` of this
  revision: `go vet ./internal/userclient`, `go test ./internal/userclient
  ./cmd/vmctl -count=1` passed (23.6 s / 0.4 s), and the three `TestTransition*`
  userclient tests passed. Natively with Go 1.27.3, the new test fails with the
  old `terminal_id` tag restored and passes with the fix.
- No lab access; nothing was sent to lab02.
- Minimal profile revision (19 November), no lab access: `python3.12 -B -m
  unittest test_m5_lab02_install` (60 tests) and `/usr/bin/python3 -B -m
  unittest discover -s scripts/lab -p test_m5_lab02_minimal.py` (18 tests,
  `/bin/bash` 3.2) pass; see the PR for the mutations each kills. Source checks
  for the new claims: `artifact_bounds.go:26-41`, `qualification_lane.go:114-127,332-334`,
  `qualification_provenance_files.go:14`, `runner_linux.go:270`,
  `checkpoint_network.go` (machines and hostruntime), `checkpoint.go:130`,
  `checkpoint_resume.go:42`, `cmd/guest-agent/main.go:26`,
  `build-desktop-rootfs.sh:295`, #483's `fault-quota-set.sh` (need from the
  manifest), #492's `handoff-stage.sh` (smoke profile pinned from current bytes).
- G14 review (20 November), no lab access: the G18 analysis checked in source
  (`checkpoint_transition_never.go:31-38`, `checkpoint_transition_never_linux.go:177`,
  `checkpoint_transition_launch_linux.go:154-159,310`,
  `internal/machines/checkpoint_transition_{terminal.go:199-205,ambiguous.go:173-186,delivery.go:170-186}`,
  `internal/nodeclient/checkpoint_transition_resume.go:57-114,166-194`; the node
  agent launches only on the explicit CLI delivery) and pinned on the host by
  `TestTransitionNeverRefusesAnAdmissionThatWasNeverDelivered` (golang:1.27.3,
  `--network none`; it kills both refusal mutations). `test_m5_transition_chain.py`
  (54 tests) passes under `/usr/bin/python3` 3.9.6 with `/bin/bash` 3.2 and under
  Python 3.12 in a `--network none` container; 51 driver mutations (the PR's 30
  categories and the review's additions) all fail it. The G5, G7 and minimal
  suites pass on the Mac.

- G19 parent capacity observer (20 November), no lab access; nothing was sent
  to the parent or lab02: `test_m5_parent_capacity.py` (48 tests) passes under
  `/usr/bin/python3` 3.9.6 with `/bin/bash` 3.2.57. 23 mutations of the payload
  and the wrapper: 22 failed the suite at first; the cdrom-without-`<readonly/>`
  survivor is now killed by a new test, and the other (an unreachable
  "image filesystem unobserved" guard) was removed as dead code. The G5, G7,
  G14, minimal, fault and disk-survey suites pass on the Mac, and the G3 suite
  passes on Python 3.12.
- G19 independent review (20 November), no lab access. Fixes, each with tests:
  `qemu-img info` is given the domain's `<driver type>` (`-f raw|qcow2`) instead
  of probing the guest-written contents for a format; a writable disk with another
  or no driver type is refused without opening it. `read_error_action` follows
  libvirt's inheritance of an unset `rerror_policy` from `error_policy`. qcow2
  extended L2 (16-byte entries) is modelled, and an external data file, a
  persistent bitmap, a corrupt image or a `<transient/>` disk is refused. Tools
  run under `LC_ALL=C`. The wrapper sends the evidence copy of the payload whose
  hash it rechecked, and caps SSH's stdout and stderr files at 1 MiB each.
  `test_m5_parent_capacity.py` (58 tests) passes under `/usr/bin/python3` 3.9.6
  and `/bin/bash` 3.2.57. 45 mutations of the payload and the wrapper were run
  (the PR's mutation categories plus one per fix). 4 survived the review's suite:
  line truncation, the smallest margin over two filesystems, a `..` path
  component, and sending the source instead of the rechecked copy. The last
  needs a race to observe, so its test checks the wrapper's form. Tests were
  added for all 4, and all 45 now fail the suite. The G5, G7, G14, minimal, fault and
  disk-survey suites pass on the Mac, and the G3 suite passes on Python 3.12.

## Minimal profile revision (19 November)

After the user decided M5-H3 (minimal) and M5-H11 (dedicated disk of about
80 GiB), without lab access:

1. **Shape at its floor**: 1 vCPU / 512 + 512 MiB / disk 3072 / snapshot 512
   ([why each](#the-shape-the-smallest-the-proof-runs-on)); CP capacity, fleet
   and quota 25472 MiB, reserve 1 / 1024 / 3584, image 65536 MiB, recommended
   `SIZE_GIB` 72.
2. **G3 tool re-sized** (`m5_lab02_install.py`): the shape, capacities and
   reserve; the minimal candidate under `/var/lib/agents-cloud/linux-images`
   with an exact network-rebind manifest check; image copies at
   `<data_dir>/linux-images`; `cp_template` and `qualification_fit_mib` in the
   receipt; `node-prepare` refuses when the artifacts do not fit the reserve;
   every earlier desktop and 16 November minimal candidate refused. `data-fs`
   is otherwise unchanged (G17 owns the dedicated-disk change).
3. **Finding: the desktop path would have failed at E.4.** The desktop guest
   agent runs without `--firecracker-network-rebind`, and the CP refuses a
   checkpoint of a `restricted_ipv4_egress` machine without `NetworkRebind`
   evidence. The minimal candidate is built with `--network-rebind`.
4. **New G16 payloads** for the W1 minimal build and verification (B.3), and
   the E.2a guest memory gate.
5. Gap list: G3 row, new G16 and G17, wave 4b; human inputs M5-H3 and M5-H11
   decided.

### Independent review of the minimal profile revision (19 November)

PR #494 at `203dab55`, reviewed without lab access after merging the base
(#491, #492, #493). Checked and confirmed:

- **Floors.** `disk_mib` 3072: `validateDiskArtifactBudget`
  (`artifact_bounds.go:26-41`) refuses root + data above `disk_mib`, and the
  builder truncates to exactly 2 GiB + 1 GiB (`build-linux-rootfs.sh:394-395`).
  `snapshot_mib` 512: `qualificationConfigurationFits` requires the reserve to
  equal `disk + snapshot` (`qualification_lane.go:333`) and
  `qualificationArtifactsFit` counts 160 + 17 MiB plus Firecracker, jailer,
  kernel, root, data and Firecracker again (`profileArtifacts`,
  `persistent_boot.go:5-11`), matching `qualification_fit()`; `node-prepare`
  refuses before its first journal entry. Elsewhere `snapshot_mib` only
  relaxes checks when smaller (`persistent_linux.go:45`). Shape digest
  `0881026e…` re-derived with Go 1.27.3 (`runtimeprofile.Shape.SHA256`).
- **Memory 512** is unmeasured (see the [shape row](#the-shape-the-smallest-the-proof-runs-on));
  journald's 32 MiB cap is in the builder (`:384`). The risk of an OOM after
  E.2a is low (the successor resumes the same memory image), and J.2 detects
  one that hits the probe unit; E.2a sits before the checkpoint (E.4) and
  before every M5-H6 irreversible step (the first is F.3).
- **Sizing** re-derived with the report's `4M + 12c + 1792 + I`: every CP,
  helper, need and image figure holds. The `SIZE_GIB` columns mixed rows with
  and without the stated 1 GiB spare; corrected (chosen 72 / 84).
- **Network rebind.** CP refusal `checkpointNetworkQualified`/`Source`
  (`internal/machines/checkpoint_network.go`, called at `checkpoint.go:130` and
  `checkpoint_resume.go:42`); helper `checkpointNetworkReady`
  (`internal/hostruntime/checkpoint_network.go:20`) needs the `network-rebind-v1`
  capability, announced only with `--firecracker-network-rebind`
  (`cmd/guest-agent/main.go:26`); the desktop unit lacks it
  (`build-desktop-rootfs.sh:295`); the builder's `--network-rebind` writes it
  (`build-linux-rootfs.sh:342-344`). The pinned builder bytes `572104ed…` and its
  four siblings equal the 16 November builder (`snapshot-builder-terminal.json`,
  source `59418209`), which built `candidate-YtRcg9uJ` with the exact
  network-rebind profile, **but in local-snapshot-cache mode**: all three online
  attempts that day failed on snapshot HTTP 502/503. B.3 runs online (stated
  above); a fetch failure stops B.3 without harm.
- **G4/G5/G7.** #483's `fault-quota-set.sh` derives `need` from the manifest
  (3648, limit 1824, floor 8064); #487 binds `m5-desktop-runtime/service-agent`;
  #492's wrappers are standard-library only and pin the installed
  `smoke-profile.json`. No G17 branch is pushed yet; its row and the
  recommended `SIZE_GIB` are consistent.
- **Survey (#495, merged during this review).** Its fit table covers the
  1024 MiB minimal shapes only. For the chosen shape, the 65,536 MiB image plus
  G3's 16 GiB floor (81,920 MiB) would also fit the measured 89,058 MiB free on
  the existing data XFS (about 7 GiB margin before W1's candidate build), and
  the direct workspace needs 59,904 MiB there. That is a note for the
  coordinator, not a change: M5-H11 (dedicated disk) stands, and moving the
  image would change G3's and #483's image path.

Fixed in review:

1. `minimal-verify.sh` did not bind the candidate to the pinned builder: the
   manifest check excludes `inputs`, so a candidate from other builder bytes
   writing the same manifest printed `CANDIDATE_OK`, and a package-cache-only
   build writes the same manifest. New checks `builder_inputs_pinned`,
   `manifest_inputs_pinned` and `no_cache`.
2. `SIZE_GIB` table (above).
3. Qualification records but does not require `NetworkRebind`
   (`runner_linux.go:322`): text corrected; `minimal-verify.sh` is the guard.
4. E.2a accepted a timed-out or canceled exec; it now requires what
   `m5_continuity.py` requires. A test runs the gate exactly as printed here.
   J.2a records the same read after the transition.
5. The G7 row's `desktop_fixture` import claim was stale after #492.

Tests after the review: G3 `test_m5_lab02_install` 60 OK under Python 3.12
(`python:3.12-slim`, as root and as uid 1000, so the 4 payload tests also ran);
`test_m5_lab02_minimal` 21 OK under `/usr/bin/python3` 3.9 and `/bin/bash`
3.2; `test_m5_lab02_observe` 56, `test_m5_continuity` 24, `test_m3_lab02_fresh`
77, `test_m5_lab02_disk_survey` 17, `test_m5_delivery_payloads` 23 OK; `bash -n`
on every `m5_lab02/*.sh`, `m5_lab02_install/*.sh` and the builder. Mutations,
each in its own copy with an unmutated baseline that passes: the PR's 26 plus
15 new (kernel omitted from `qualification_fit`, stage rerun, builder-unit and
teardown-receipt checks, embedded agent, the 4 new verify checks with BusyBox,
4 E.2a gate bounds): 40 killed; the survivor (admission's 12 GiB free floor
lowered) is now killed by a test that binds both admission floors to the
builder's.

## M5-H11 revision (20 November): the image on the existing data XFS

The user re-decided M5-H11 on 20 November: **no new host disk**. The read-only
survey (#495) measured 89,058 MiB free on lab02's data XFS, and the minimal
image (#494) is 65,536 MiB. Changed in PR #496, without lab access:

1. **G3** (`m5_lab02_install.py`):
   - `LAB_IMAGE` is `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`.
   - `data-fs` refuses before any change unless `/var/lib/agents-cloud` is
     exactly one `rw` XFS mount (`shared_fs()`) and a protected root
     directory, and the data XFS has room for the image plus 16 GiB
     (`statvfs` there, no longer on `/opt/agents-cloud-lab`'s root ext4).
   - It creates and journals the image directory and checks that the
     directory is on that filesystem.
   - `preflight` reports `image_filesystem`, `data_xfs_free_bytes`,
     `lab_image_path` and `lab_image_fits`.
   - The 16 GiB floor is kept.
2. **#483's fault pair** (`fault-quota-set.sh`, `fault-quota-clear.sh`): `IMAGE`
   is the new path, so the loop backing-file precondition follows the image.
   The [note](m5-g4-predecessor-fault.md) records the move.
   `minimal-admission.sh` refuses an existing image at the new path.
3. **Runbook**: M5-H11, [where the image lives](#g3-lab02-fit) (with the
   parent-side residual risk of lab02's sparse `data.raw`), D.1 and D.1a, the
   sizing table (data-XFS free needed instead of `SIZE_GIB`), and G17 resolved.
4. **Not used**: the dedicated-disk tooling of PR #496's first revision
   (`cf50a0c3`: a parent payload creating a fully allocated 72 GiB raw volume
   attached live+config as `vdc`, and a lab02 payload formatting and mounting it
   at `/opt/agents-cloud-lab/m5-workspace-fs`). It was dropped before review.
   Its measured XFS overhead (`mkfs.xfs` 6.6: 2.0 % at 68–104 GiB; 96 GiB
   reproduces lab02's real data XFS exactly) supports the 3 % image allowance.

Validation:
- `test_m5_lab02_install` passes (62 tests, Python 3.11). The new tests cover
  each data-XFS mount deviation, free space measured on the data XFS and not
  on `/opt`, and `preflight` against the surveyed 89,058 MiB.
- `test_m5_lab02_fault` passes under Python 3.9 / bash 3.2 (20 tests, 2 skipped).
  Its 2 real-XFS tests pass in a privileged `ubuntu:24.04` container with
  `AGENTS_CLOUD_G4_REAL_XFS=1`, against the new image path.
- `test_m5_lab02_minimal` passes.

### Independent review of PR #496 (20 November, head `5899211d`)

No lab access. Findings and what changed:

1. **Placing the image on the product data XFS is safe for the product.**
   `lab-m5-workspace-fs` is a root `0700` sibling of the installer `data_dir`.
   - The installer validates only `data_dir`'s ancestors (root, not group- or
     other-writable). A sibling does not change them.
   - The reboot inventory, the node state and the G5 observers read `data_dir`
     (the lab XFS), not `/var/lib/agents-cloud`.
   - `m3purge` checks for unexpected files only inside its `.recovery-*`
     anchors.
   - r3 and d03d hold `/var/lib/agents-cloud`'s direct children unchanged
     (`preservedListings`). Both have already run, and neither runs against
     this installation. The r4 note now says that r4 removes both lab children
     explicitly.
   - `observe-state.sh`'s `data_free_kib` drops by the image size at D.1a, as
     expected; no gate compares it across D.
2. **Hardening (code).** `shared_fs()` now also requires the mount's source to
   be `/dev/vdb` (as `prepare_local_object_store.py` does) and requires
   `/var/lib/agents-cloud` to resolve to that mount's device. Before, a mount
   over an ancestor could hide the listed mount: `statvfs` and the image would
   then use another filesystem while the mountinfo check still passed. The
   receipt and `preflight` record the `device`. New tests cover a different
   source, a hidden mount, the image directory off the data XFS (only the
   journalled empty directory is left), the image directory's root `0700`, and
   the unpatched `LAB_PATHS`.
3. **Nested mount** ([fit](#g3-lab02-fit), [r4](#r4-and-the-lab-filesystem)).
   Reproduced on real XFS: the data XFS is `EBUSY` while the lab XFS is mounted
   or its loop is attached. Removing the image before `losetup -d` frees
   nothing. The r4 order now verifies the detach (`losetup -j`) and the
   returned free space, never unmounts the data XFS, and covers the
   after-reboot state. The object store has used the same stack on this
   filesystem since 16 November.
4. **Margin.** The W1 candidate figure is corrected from "about 250 MiB" (the
   two images) to the whole 16 November candidate (479.5 MiB), with about
   0.5–1.5 GiB expected for an online build, leaving about 5.5–6.5 GiB above
   the floor. D.1 re-measures after W1, and `data-fs` measures again before
   any change.
5. **Parent statement.** Made precise: "fully allocated" holds inside lab02
   only. Measured: guest `posix_fallocate` and `mkfs -K` allocate nothing in a
   sparse backing file, while inner writes do. The image adds nothing to the
   107 GiB of thin growth already counted. `werror=enospc` is QEMU's default
   only if the domain sets no `error_policy`, which is not in evidence.
   Writing zeros instead is **not recommended** (64 GiB of I/O and parent
   space up front, no change to the total commitment, depends on QEMU zero
   handling, changes G3 and #483). The parent capacity check is now
   recommended before W2 and again before W3.

Mutations: 22 run.
- The PR's 13, reconstructed: 12 killed. The survivor (`protected_ancestors(LAB_IMAGE_DIR)`
  removed) is equivalent, because `protected_ancestors(DATA)` walks the same
  parents and a test pins both parents to `/var/lib/agents-cloud`.
- 9 of the review's own: 7 killed at first. The 2 survivors (image directory
  mode, `LAB_PATHS` without the image directory) are killed by the new tests.

Validation:
- G3 suite: 63 tests, OK on Python 3.11 and 3.12, run non-root.
- Fault suite: OK on macOS Python 3.9 / bash 3.2. Its real-XFS tests pass in
  a privileged `ubuntu:24.04` (xfsprogs 6.6).
- The minimal, disk-survey, observe, delivery-payload and continuity suites
  pass.
- `bash -n` passes on every `m5_lab02` payload.

## Review corrections (19 November)

An independent review of PR #480 at `28326657` checked every cited source line
again on `ebe43da0` and changed the plan as follows. No lab access.

1. **B.2 manifest check could never pass.** `THIRD_PARTY_NOTICES` and every
   `sbom/<binary>.spdx.json` embed the version and source commit
   (`notices.go:16`, `sbom.go:188-203`), so "only `bin/node-agent` differs" was
   false for every pair. Replaced with an exact differing set plus normalized
   supply-chain comparison. The script was run against synthetic builds: it
   passes a valid pair, and fails when `node-agent` is identical or `vmctl`
   differs.
2. **G9 marker must change the binary.** An ignored file or an unreferenced
   symbol leaves `HELPER_B = HELPER_A`.
3. **The I chain is bounded by the target acceptance (15 minutes), not only by
   the preparation (9 minutes).** `TARGET_CHALLENGE` is chosen at I.2, not H.3.
   Timing rules, measured delivery cost from W3, and a scripted driver (new
   **G14**) replace the hand-run chain. M5-H6's admission go is given once
   before I.2.
4. **Qualification renewals (about every 14 minutes) collide with F.2 and H.2.**
   The filler can fail a renewal, and a renewal's smoke microVM makes the handoff
   refuse after freezing. Both steps now start right after a renewal.
5. **Human gates.** Added explicit go-aheads for the faulted resume (F.3, the
   durable claim), the disposal (F.5), the collection (K.2) and the r4 apply.
6. **Continuity probe.** The nonce has to cross the exec channel once, at
   `start` (guest exec has no stdin); the probe unit has to leave the exec
   process group.
7. **Gap list.** G3 sizing includes the doubled capture space check and a
   measured lab02 free-space figure; G4 adds full allocation, CP integration
   through preparation, and renewal behaviour; G5 prints acceptance validity;
   G11 commits the compare script (since split: G11a commits it before W1); G12 waits for G14. A dispatch table groups
   the PRs into waves.

The claims checked and left as they were: #138's diff against integration is
empty and its base and main are contained. The M3 install has no
`resource_envelope`, and `generatedHelperConfig` cannot write
`resume_retirement_policy`; v2 also requires `qualification_reserve` and
`resource_policy` (`internal/localhelper/config.go:65`). The claim → intent →
space-check order holds. The retirement, evidence and capture-order checks are
as cited. Every reboot path refuses v3 (`internal/hostruntime/reboot_v3.go:30`).
The handoff config schema, the unit and preflight rewrite rules and the
`python3 -I` closure problem are as cited: the handoff tool and the delivery
wrapper both import `persistent_user_workflow` at top level, which pulls in
four fixtures. Checkpoints do not use the object store: the local
checkpoint-artifact store needs no publication backend. G1 is correct:
`internal/httpapi/checkpoint_transition_recovery_request.go:107-111` is the only
server decoder, and no other client in the repository (Go, Python, shell,
docs) sends `terminal_id` for these routes.

## W1 stop fixes (21 November): G11a

W1 (runbook part B) stopped before its first lab02 step
([report](../reports/m5-lab02-w1-2026-11-21.md)); nothing was sent to lab02 or
the parent. This revision fixes both stops without lab access, and changes no
release input. The W1 rerun reuses W1's two builds unchanged: rebuilding would
change every signature and key value.

| W1 stop | Resolution |
| --- | --- |
| 1: the C.2 payload hardcodes `v0.0.0-lab+m3.$REL`; B.2, the audit document and G3 require `+m5.` | New `scripts/lab/m5_lab02/release-verify.sh` with `VER` as a composed input (profile tag exactly `m3` or `m5`, suffix = `REL`) and the other tag's version as a second refused version; B.2 now lists the M5 C.2 steps. Unchanged: the fresh-cycle payload (`d61ccf2f…`) and its pin, the stage name `release-m3-<REV8>-<DAY>`, and what G3, B.3 and H read |
| 2: B.2 and audit item 3 require the pinned G11 compare script, which the order put after W1 | G11 split: G11a commits `scripts/lab/m5_manifest_compare.py` (byte-equal to the listing W1 ran, `ae2a82ed…`) before the W1 rerun; G11b keeps the remaining pins after W1 |

Validation (Mac, `/usr/bin/python3` 3.9 `-I`, `/bin/bash` 3.2; the W1 build
directories only read):

- `test_m5_lab02_release_verify.py`, 17 tests. With the real W1 releases:
  - The payload verifies and extracts each release with its `m5` string. It
    goes through the real `verify-bootstrap.py`, with a test-only RFC 8032
    Ed25519 `openssl` in place of the Mac's LibreSSL 3.3, which cannot load an
    Ed25519 key. That stand-in is checked against RFC 8032 test 1 and refuses
    changed messages and signatures. W1's Mac `vmctl-darwin` (`d95032db…`)
    stands in for the Linux companion the bootstrap verified.
  - The extracted `bin/guest-agent` is `656c6a33…` at `minimal-admission.sh`'s
    path, and `bin/node-agent` is `HELPER_A`/`HELPER_B` at `handoff-stage.sh`'s.
  - The `m3` string is refused for each release: by the upload allowlist (exit 2,
    before any change) and, with the files renamed to the `m3` names, by the
    real bootstrap (the companion never runs).
  - The Mac `vmctl release verify` accepts each release with `+m5.` and refuses
    it with `+m3.`.
- `test_m5_manifest_compare.py`, 11 tests. On the two W1 builds it gives W1's
  `manifest-cmp.txt` byte for byte (`d2edcbef…`, `manifest_cmp=0`).
- Mutations, each killed. In the payload: hardcoded `+m3.`, no `pipefail`, no
  second wrong-version refusal, `VER` not bound to `REL`, any `m<digit>` tag.
  In the compare: no exact differing set, no normalized-equality check, no
  distinct-helper check (killed by a node-agent entry with A's hash and another mode,
  added in review).

## W5 cancel-path revision (20 November)

This revision meets the G12 review's pre-W5 condition
([review](m5-rev-s-review.md#verdict), PR #510; characterization tests in
PR #508). No lab access was used, and no release input changed: `REV_S`
stays frozen. It changes only docs, lab scripts, and teardown r4, which is
not a release binary.

| Finding | Resolution |
| --- | --- |
| R2 leftover node record | [After a G18 cancellation](#after-a-g18-cancellation), step 3: one discard delivery of the canceled hash, always, with an exact pass (`tool_exit=1` with `receipt_stage=restored` and `daemon_restored=true`, `command_exit=1`, the `ErrTransitionCanceled` line in `error.txt`; the PR's first text said `tool_exit=4`, which is a CLI exit 0 without a receipt, corrected in review). A failed discard is the new stop row `discard_failed`. The `admitted_not_launched` row no longer says "no node journal" |
| R3 r4 after a cancel | Follows the review: teardown after a cancel is outside r4. r4 counts `checkpoint_transition_cancellations` and canceled incarnations (`transition_cancellations`, `incarnations_transition_canceled` in `m5.transition` of the plan and the receipt). It refuses any of them at plan with an "escalate" message, before r3's checks and also when a pin names them. It also refuses every open-row count that is not zero, whatever the pin says (M.0). Acceptance was not taken: under R4's rule the only cancellation-bearing lineage is "canceled, never re-admitted", which r3's checks refuse anyway (machine suspended, holds), and which no runbook path settles into a shape r4 binds |
| R4 new chain after a cancel | One rule, the driver's own: no new chain after an admission in this M5 run, canceled or not. The timing note, the driver docstring and table, the stop table and M5-H6(e) now all say so. The driver also refuses when the vmctl profile holds any M5 transition request, which closes the new-work-root route the review noted |
| O1 owner busy | Step 2: when `preparation_issued` is true, wait until lab02's clock passes the attempt's `launch_preparation_expires_at` (`observe-holds.sh`; at most `canceled_at` + 9 min, `checkpoint_transition_delivery.go:117`) before anything else on the node or helper |
| O2 observe-holds | `TRANSITION-ATTEMPTS` shows `launch_preparation_issued`, `launch_preparation_expires_at`, `admission_recorded` and `canceled`. The new `TRANSITION-CANCELLATIONS` section shows the record's named fields and the incarnation's `transition_canceled_at` |
| O3 replay | Step 4 and the I.4-uncertain row: a replay of the admission is not authority after a cancel |

Validation: lab-host Docker (`labci-run.sh`, unprivileged). r4's packages
pass (`internal/m3teardown` with `-tags integration`,
`M3_TEARDOWN_CONTAINER=1`, PostgreSQL 16; `cmd/lab-m5-teardown`), and
`TestM3LayoutMatchesPreLayoutBase` passes for both r2 and r3.

Seven r4 mutations, each killed:
- accept a cancellation;
- drop the early refusal;
- accept an open attempt, and drop the attempt from the settled set;
- stop counting cancellations in SQL;
- invert the incarnation predicate;
- drop the plan-time check of the bound snapshot.

`observe-holds.sh`'s 20 statements run on a freshly migrated schema.
`test_m5_lab02_observe.py` and `test_m5_transition_chain.py` pass under
`/usr/bin/python3` 3.9 `-I`. Pins stay `<pinned at merge>`.

## G3 pin PR (21 November)

W1 is done ([W1 resume report](../reports/m5-lab02-w1-resume-2026-11-21.md),
PR #526). This PR fills the G3 tool's release A and candidate constants from
it. No lab access was used.

| Constant | Value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.188b31a0` | B.2 (`REV_S` `188b31a0…`) |
| `RELEASE_DIR_NAME` | `release-m3-188b31a0-20261121` | C.2 stage (`DAY` = the C.1 build day) |
| `RELEASE_ARCHIVE_SHA` | `8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398` | signed manifest `archive`; W1 report |
| `RELEASE_MANIFEST_SHA` (new) | `117e9b5ea535f3c03516d5bfd6beb8fe1f6faad3b453a4c7c26727ca9488b8f0` | audit item 2 verbatim (+ newline); W1 report |
| `RELEASE_COMPANION_SHA` (new) | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | W1 report; equals `bin/vmctl` |
| `RELEASE_KEY_ID` (new) | `8712ed272aaefef4118fe81b4006dfcb08576aa3e5c6730b85d4477d9bccd1e5` | manifest `key_id` = sha256(SPKI DER) of the W1 key |
| `RELEASE_PINS` | control-plane `bc7b83b4…`, vmctl `68c46778…`, node-agent `d9784ab0…` (`HELPER_A`), unit `6178afe7…`, sysusers `648519ac…` | signed manifest entries; C.2 `sha256sum` |
| `GUEST_AGENT_SHA` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | manifest; candidate `SHA256SUMS` row |
| `CANDIDATE_NAME` | `candidate-aXSTmFd4` | B.3 |
| `CANDIDATE_PINS` | root `5b763472…`, data `93016547…`, manifest `c3dcc2e7…`, `SHA256SUMS` `bf2197b4…` | `minimal-verify.sh` `== pins for the G3 pin PR` |

Every value was also re-read from W1's Mac evidence (read only): the release A
build directory (`shasum` of the four files, the manifest parsed, the key ID
recomputed from `release-signing-test.pub.pem`), and the saved `output.txt` of
`release-verify-188b31a0` and `minimal-verify`.

The new `check_release_identity()` (called by `check_release()`, so by
`cp-prepare` and `node-prepare`) binds the C.2 stage beside `extracted/`: the
`dist/` manifest and companion by hash, the `trust/` key by its key ID, and the
signed manifest's `version`, `key_id`, archive hash and its entries for every
release pin and the guest agent. No receipt key changed, so r4's strict
receipt decoders are unaffected; the frozen synthetic copy under
`internal/m3teardown/testdata/install-m5-synthetic` is unchanged.

Tests (`test_m5_lab02_install.py`, 68, six new): the pins equal W1's values, the
audited manifest (the audit file at `audit_evidence_sha256`) and the two W1
reports' tables; the tool's real pins refuse a release and a candidate with
other bytes (release file, candidate manifest, image pin, guest agent); the
stage identity refuses a wrong manifest, companion, key, archive, guest agent,
version, a manifest entry, a duplicate entry and a two-key PEM; unfilled pins
still refuse every mutating command before any host change. 21 mutations of
the new checks and constants, each killed.

## G11b pins (21 November)

The G3 pin PR #527 merged as `f908f4c57e49880522fa7a0c7a547229790a8cae`
(head `79dd53e5`, reviewed with no change). G11b takes every remaining pin at
that merge. No lab access was used.

- **`TOOL_SHA`** (D.1, the G3 tool's row) =
  `273c19d54d901aacd29976558852251e2fbe75d37c37bad07a6d04bdaaa604a3`; its test
  `dc544891b713d1f51d4eb4e3f07da978d6af16ff2c88bdc99a5242d274fd7eff`. Both are
  the merged bytes and equal #527's reviewed head.
- **29 rows filled.** The `m5_lab02_install/*.sh` and `m5_chain_fakes/*` rows
  are now one row per file (5 + 5). The five G10 rows stay `<pinned at merge>`
  for the r4 pin PR after W5 (M.1).
- **Reviewed bytes.** For every pinned file, the bytes at `f908f4c5` equal the
  bytes at the merge that last changed it, and those equal that PR's final
  head:

  | Last change | Files |
  | --- | --- |
  | #487 `09428a5a` (head `e19f7a27`) | `observe-qualification.sh`, `observe-ownership.sh`, `observe-runtime.sh` |
  | #516 `6e963051` (head `1f700ba9`) | `observe-holds.sh`, `test_m5_lab02_observe.py`, `m5_transition_chain.py` |
  | #523 `170dcd47` (head `fd4ff855`) | `m5_lab02/README.md`, `test_m5_transition_chain.py` |
  | #496 `dc9a8800` (head `fb1cab2c`, a merge of #497; both files equal review head `a2f037e8`) | `fault-quota-set.sh`, `fault-quota-clear.sh` |
  | #485 `6d8bfac9` (head `536fd27e`) | `m5_continuity.py` |
  | #497 `bc421e94` (head `a22afacd`) | the five `m5_chain_fakes` files |
  | #527 `f908f4c5` (head `79dd53e5`) | `m5_lab02_install.py`, `test_m5_lab02_install.py` |
  | #489 `343c0bc5` (head `75949807`) | the five `m5_lab02_install/*.sh` |
  | #492 `57c0f8f1` (head `1921f994`) | `delivery-stage.sh`, `deliver.sh`, `handoff-run.sh`, both wrappers |
  | #501 `21ef7ca9` (head `c8fe1776`) | `handoff-stage.sh` |

- **`test_m5_g11b_pins.py`** (new, unpinned, Python 3.9 `-I`) checks every
  G11b row against the file bytes. It requires each group's gap row to name
  `f908f4c5` and every merge above, and allows no placeholder except the five
  G10 rows. It also mutates every hex position of every pin, replaces each pin
  with the placeholder, drops each row, changes each named merge, and flips
  three bytes of each file. Ten mutations of the check itself, each killed.

### Independent review of PR #528 (21 November, head `1009c43c`)

No lab access. Approved with one wording fix (the #496 row above said "the four
files" for a row of two; the other two files #496 changed that are pinned are
G16's `minimal-admission.sh` and `test_m5_lab02_minimal.py`, also equal at
`a2f037e8`).

- **Hashes.** All 44 single-file rows of the table (29 G11b, 15 earlier)
  recomputed at the PR head, at `f908f4c5` and in the worktree: equal. For each
  of the 29 G11b files, `git log --first-parent f908f4c5` names the merge in
  the table above, and the file at that merge and at the PR's final head
  (`gh pr view N --json headRefOid,mergeCommit`) has the pinned SHA-256. No
  pinned file was renamed (`git log --follow --diff-filter=R`). The two heads
  past a review commit add nothing to the pinned bytes: #496's `fb1cab2c` is a
  merge of #497 and leaves both fault payloads as at `a2f037e8`; #501's commits
  after `aa0d00b8` do not touch `handoff-stage.sh`.
- **No missing rows.** Every payload or tool that D–K compose, upload or run
  has a row here (G5, G7, G3, G4, G8, G14, G11a, G16, G19) or is a fresh-cycle
  file used as fresh-cycle D/A/K.4 says: `fetch.sh`, `tunnel-supervisor.sh`,
  `bootstrap_redeem.py` (fresh-cycle pins table) and `observe-state.sh`,
  `observe-tunnel-closed.sh` (`m3-loopback-origin.md` pins), all equal to the
  current bytes; `qga.py`, `upload.py` and `parent-observe.py` are the untracked
  `$TOOLS` files A checks. Unpinned committed M5 files (`DELIVERY.md`,
  `test_m5_{continuity,delivery_payloads,delivery_systemd,lab02_fault,g11a_pins,g11b_pins,g16_pins}.py`)
  are neither sent nor run in W2–W5. Only the five G10 rows remain.
- **Embedded hashes.** `m5_transition_chain.py` `DELIVER_SHA256` and
  `OBSERVE_QUALIFICATION_SHA256` equal the `deliver.sh` and
  `observe-qualification.sh` rows. The G16 payloads' builder-input hashes equal
  `build-linux-rootfs.sh` and its four siblings; `release-verify.sh`
  `VERIFY_SHA` equals `scripts/release/verify-bootstrap.py`. The install tool's
  embedded hashes are release and candidate values (the table below), not files.
- **Test.** Independent mutations, each failing the test: one hex digit
  (`deliver.sh`), placeholder (`install-tool.sh`), wrong merge in the G5 and G7
  gap rows, byte flips (`install-seal.sh`, `handoff-run.sh`), an extra
  placeholder (G16 `minimal-stage.sh`), a G10 row filled early, a sixth G10
  placeholder row, and an unlisted `m5_lab02_install/*.sh`. Four mutations of
  `check` itself (no placeholder count, no merge check, no byte compare, no
  G11b merge) each fail the suite. The merge attribution in the test is a
  constant, so git history is checked by review, not by the test.
- **Suites.** The other 15 `test_m5_*.py` under `/usr/bin/python3` 3.9.6 `-I`
  with `scripts/lab` on the path: 346 tests pass (9 systemd and 2 fault tests
  skipped). `test_m5_lab02_install.py` needs 3.11 (`hashlib.file_digest`; 11
  errors under 3.9); under Python 3.11.15 `-I` it passes (68 tests).

## W2 review corrections (21 November, PR #529)

The independent review of the W2 report
([report](../reports/m5-lab02-w2-2026-11-21.md)) checked every value against
the Mac evidence (no lab access). It changed this runbook in the following
places. No payload, pin or tool changed.

- **A.G.** Added the operator's drain for a window whose gate file has no
  `draining:` line, or whose brief cannot be matched to it: close the gate
  first, then one read-only `parent-observe.py`. W2's check met the
  intent: eight other-project containers, no `<run>-pg`/`<run>-go`, and an
  equal A.4 and closing comparison. It ran 5 s *before* the gate closed, and the
  new text fixes that order.
- **A, from W3 on.** The `observe-state.sh` pass on the M5 installation, and
  the node ID from `observe-qualification.sh`. Its M3-path lines are not
  evidence, and no E–M pass condition reads them.
- **`OQ` and `STATE`.** Every hand-run `observe-qualification.sh` after D gets
  `STATE` and `DB`, and its `state=`/`database=`/`node_id=` lines are checked.
  E.3, E.4 (`CHECKPOINT`) and F.2 now show the call. Without this, the payload
  falls back to the M3 state and prints `pending_at_node=none` with no identity.
- **Tunnel for W3–W5.** A new owned tunnel per window, from W2's `$I`. The
  pinned supervisor's `Host m3-lab02-forward` alias is required and correct: it
  is a Mac-local name with `User ac-m5-forward`.
- **D.8.** NODE comes from `observe-qualification.sh`. The CP's
  `stored_state Validating` with `inventory_state Ready` is by design
  (`nodes.state` admits only `Validating`/`Revoked`; `Ready` is the
  `node_inventory` view's). No E–K admission reads `nodes.state`.
- **K.4.** Which `observe-tunnel-closed.sh` lines are evidence for the M5
  forwarding user.
- **M.0.** The install journal is bound by line sequence, window,
  `CommandStarts` and receipts, with `JournalPrefix` empty and no new payload.
  `ToolTestSHA256` stays pinned, and its rule is already `Optional`.

## W3 E.4 stop fixes (21 November)

**Why W3 stopped.** W3 ([report](../reports/m5-lab02-w3-2026-11-21.md), PR #531)
stopped at E.4, by coordinator decision, after the suspend and before F.0.
Nothing irreversible happened. The pinned `observe-qualification.sh`
(`bd8da50b…`, G5, #487), sent with `CHECKPOINT=bd04633b65bb4f867418af627356ca3b`,
printed `manifest=unreadable FileNotFoundError` and no `source_challenge_id=`
line, so neither E.4 nor the G14 driver had a selection.
- The payload read `<workspace>/checkpoint-artifacts/<CK>/manifest.json`, the
  unowned root store.
- The installed helper runs the persistent fleet. The machine's manager works
  in `<workspace>/fleet/<owner>` (`internal/hostruntime/fleet.go`,
  `PersistentFleet.manager`), and its checkpoint store is
  `<workspace>/fleet/<owner>/checkpoint-artifacts`, with `<CK>/manifest.json`
  and `<CK>.ownership.json` (`internal/checkpoint/store.go`). The owner is the
  machine's create operation: the routing record
  `<workspace>/fleet/<owner>.json` names itself as owner, and the manifest
  names it as `source.disk_owner_operation_id`. On W3 it is
  `8f361c2ee9ed1fe61c872cf6a80e5748` (machine `af63683a885a11cfe24e99bbc239c1b1`).
  Qualification provenance stays in the root workspace.
- #487's review had moved `observe-ownership.sh` and `observe-runtime.sh` to
  the fleet store, but not this payload's E.4 branch. Its tests covered only
  the root store.

**What changed.**
- **`observe-qualification.sh`.**
  - With `CHECKPOINT`, it now finds the one store that holds the checkpoint
    (its ownership record or manifest directory, the same rule as
    `observe-ownership.sh`), among every `<workspace>/fleet/<owner>` and the
    root store. It prints
    `checkpoint_store checkpoint=<CK> owner=<owner> layout=fleet|root source=discovered|prepended`.
  - It refuses the selection (`source_selection=refused <reason>`, no `source_`
    line, exit 3) when:
    - no store or more than one store holds it;
    - a path component is not a real directory (a symlinked owner is never
      followed);
    - the manifest is unreadable;
    - the manifest names another checkpoint, or (fleet store) another
      `disk_owner_operation_id`, on a new
      `manifest_owner disk_owner_operation_id=… store_owner_matches=yes|no|root_store`
      line;
    - the manifest's source generation or `created_at` is invalid;
    - the provenance listing is incomplete (more than 1,024 names, or no
      directory) or holds an unreadable record. A missed newest capture would
      select an older one. The helper itself never lets the directory grow
      past 512 entries: it refuses a new capture once 256 exist
      (`internal/hostruntime/qualification_provenance_files.go:106`), and its
      transition and retirement resolvers refuse more than 512 entries. So the
      1,024 bound is only a guard behind the helper's own bound.
  - Optional `OWNER=<32 hex>`, only with `CHECKPOINT`, names the store and skips
    discovery. No step of this runbook uses it.
  - **Fail closed (W2 review follow-up).** With an unreadable identity
    (wrong or default `STATE`, or no 32-hex `node_id`) it prints
    `pending_at_node=unreadable`, never `none`, and exits 3.
  - Exit 3 always ends with `observation=refused <reasons>`. Exit 0 includes
    `source_challenge_id=none`, which stops E as before.
  - Every other line is byte-identical to `bd8da50b…`.
- **G14 driver.** `OBSERVE_QUALIFICATION_SHA256` is the new payload's hash. The
  driver refuses an E.4 output that:
  - is fail-closed;
  - has no single `checkpoint_store` line for the config's checkpoint with
    `layout=fleet`;
  - or has no `manifest checkpoint_matches=yes` and owner-matching
    `manifest_owner` line.
  So W3's `qual-e4` output, and a root-store or other-checkpoint output, are
  refused at `check`.
- **Tests.** `test_m5_lab02_observe.py` adds `FleetSourceSelection`. It builds
  the product's fleet tree from W3's IDs: the routing record, the owner store
  with the manifest (fields of `checkpoint.Source`), the ownership record and
  artifacts, and another owner without the checkpoint. It covers:
  - discovery and `OWNER=`;
  - none, ambiguous, root plus fleet, a symlinked owner, and a store holding
    only the ownership record;
  - a disk-owner or checkpoint mismatch, and an invalid manifest source
    generation or `created_at`;
  - incomplete provenance;
  - renewals after the suspend;
  - the default `STATE` on an M5-only node (fail closed).
  `test_m5_transition_chain.py` adds seven E.4 refusals.
- **Runbook.**
  - E.4's and F.5's `vmctl user checkpoint` calls now pass
    `--checkpoint <CHECKPOINT>`. Without it vmctl refuses
    `checkpoint ID required`. W3's operator added the flag by hand.
  - The prose mentions in I (S0, the cancel paths, the stop table) name it too.
  - E.4 has new pass lines, and [Phases](#phases) the exit-0 rule.
- **Pins.** The rows of the six changed files are `<pinned at merge>` until the
  pins PR, which also updates the G5 and G14 gap rows and `test_m5_g11b_pins.py`.
  `test_m5_g11b_pins.py` accepts exactly these six placeholders until then.
  **No window may start until the pins PR has merged.**
  **Filled:** the pins PR after #533 (merged `8945e4ac`) pins the six rows at
  that merge, whose bytes equal #533's final head `8b1eb440`. It empties
  `AWAITING_PINS` and names `8945e4ac` in the G5, G14 and G11b gap rows. The G14
  driver's embedded `OBSERVE_QUALIFICATION_SHA256` equals the
  `observe-qualification.sh` row (`f3be11b7…`).

### W3 resume from E.4 (same checkpoint `bd04633b…`)

The resumed window continues W3 on the **same** machine
`af63683a885a11cfe24e99bbc239c1b1` and checkpoint
`bd04633b65bb4f867418af627356ca3b`, suspended on helper A (stop-table row
"E (before F.3)").
- E.1–E.3 and E.4's suspend are **not** repeated. The machine is suspended.
  E.2 in particular is not repeated: a second `start` on the same machine
  refuses. The continuity baseline stays W3's `continuity-start.json` and
  `continuity-0.json` in W3's evidence directory
  (`$TOOLS/m5-lab02-w3-20261121`), under the same `$P/nonce`. J.2 and K.1
  compare against those files, not against anything in the resumed directory.
- Every send below is new, under a **new** evidence directory
  `E=$TOOLS/m5-lab02-w3b-<DAY>`. W3's directory is kept unchanged.

**Before the window.**
1. This PR is reviewed and merged, and its pins PR has merged (G5 rows, G14
   rows and the driver's embedded pin, `test_m5_g11b_pins.py` with no
   placeholder outside G10).
2. W3's closing parent comparison (`containers`, `firewall`: two `askio-v2-*`
   containers) is accepted under A.G by the coordinator and the user.
3. The user's approval for the resumed window (M5-H5).

**A, repeated in full.**
- A.G drain and A.1–A.4 with the M5 pass, and A.4's `observe-qualification.sh
  "${OQ[@]}"` (exit 0, `node_id=` = NODE, `pending_at_node=none`).
- **A.P again**: the resumed window writes the fault and the proof state.
- lab02 must still be on boot `d7a1d856-0f6c-4926-9782-064907e41b68`. The lab
  mount and loop device are not persistent, so any other boot is a stop: report
  it, never repair.
- A.4 also records the node journal's `Runtime reconciliation incomplete …
  assignment 8f361c2ee9ed1fe61c872cf6a80e5748: helper probe rejected` lines.
  They are **expected and not a stop**. They come from the node lifecycle
  loop's read-only lookup of the suspended source, which the helper answers
  with 409, and the loop returns before any desired-state action
  ([W3 report, journal-line review](../reports/m5-lab02-w3-2026-11-21.md#node-journal-line-a-expected-for-a-suspended-checkpoint-harmless),
  PR #531). A different message, or the line for any other assignment, is a
  deviation: stop and report it.
  - This holds only for a release **without** the typed suspended lookup
    (PR #541). REV_S `188b31a0` does not include it, so W3–W5 on REV_S
    still show the line.
  - A release that includes it answers the lookup with a typed `suspended`
    state, so the line disappears for a suspended source. That holds both on
    the helper that performed the suspend (which keeps the exited source
    session) and on a helper restarted since. On such a release the line for
    a suspended source is a deviation: stop and report it.
  - The line stays expected on every release once the capture is claimed by
    a resume (for example `resume_retiring` after a failed resume) or the
    transition history is unsettled. Those are recovery required, not
    suspended.
  - `REV_S2` `49a1a075` and `REV_T2` include #541. From W3′ to W5 the second
    rule applies, as the [REV_S2 node journal rule](#rev_s2-node-journal-rule)
    states (G12 delta review, condition 3).
  - Node agent and helper must both include it. A node agent without it,
    talking to a helper with it, logs `invalid helper response` instead
    (its strict decoder rejects the new field); that is a deviation too.
- Open a **new tunnel named `w3b`**. `w3` is used, and a name is never reused.
- Sessions expire at 22:48Z on 21 November. After that, log in again from
  `$P/{admin,operator}.password`.

**E.4, observation part only, re-run with the fixed payload.**
1. Read the checkpoint (read-only):

   ```bash
   "$V" user checkpoint "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --checkpoint bd04633b65bb4f867418af627356ca3b > "$E/checkpoint-1r.json"
   ```

   Pass:
   - state `suspended`;
   - `suspend_receipt.manifest.source.disk_owner_operation_id` =
     `8f361c2ee9ed1fe61c872cf6a80e5748` (= `OWNER`);
   - `machine_id` = `af63683a…`.
2. Run `observe-runtime.sh` and `observe-holds.sh` as in E.4. Pass: no VMM,
   checkpoint reservation held.
3. Run the selection into the new name `qual-e4r`:

   ```bash
   compose "$E/qual-e4r.sh" "$X5/observe-qualification.sh" "${OQ[@]}" CHECKPOINT=bd04633b65bb4f867418af627356ca3b; send "$E/qual-e4r" "$E/qual-e4r.sh"
   ```

   Pass: E.4's pass lines, with
   `checkpoint_store checkpoint=bd04633b65bb4f867418af627356ca3b owner=8f361c2ee9ed1fe61c872cf6a80e5748 layout=fleet source=discovered`.

**This re-observation is required.** W3's hand-derived candidate
(`716d64b6ec081d30ac085adb95770faf`, provenance `ef321179…`) is an observation
only. It used the CP's checkpoint time because the payload could not read the
manifest. It is not a pinned result and is never typed into anything.
`SOURCE_CHALLENGE` and `SOURCE_PROVENANCE` are the `source_challenge_id=` line
of `qual-e4r/output.txt`, and the G14 config's `source_selection_output` is
that file, never W3's `qual-e4`.

**Renewals since the suspend.** The node renews about every 14.5 minutes, so
several captures completed after the suspend. The rule picks the newest
capture that matches all of these:
- its lane generation equals the manifest's `source.node_generation_sha256`;
- it completed no later than the manifest's own `created_at`;
- it was accepted no later than `created_at` + 5 s.

The choice does not depend on when the payload runs. A renewal after the
suspend completed after `created_at` and is never the source
(`FleetSourceSelection.test_a_renewal_after_the_suspend_never_becomes_the_source`).
The expected selection is `716d64b6…`/`ef321179…`. The manifest's
`created_at` lies between that capture's completion (12:31:23Z) and the next
renewal (about 12:45:5xZ): the suspend command was issued at 12:37:16Z. Stop E
(read-only; the checkpoint stays as row "E (before F.3)") if any of these hold:
- the payload selects another capture than the hand candidate: report both,
  pick neither;
- it prints `source_challenge_id=none`;
- it prints any `source_selection=refused` line.

**Capture ceiling (time bound for W3–W5).** The helper keeps every capture,
never prunes, and refuses a new capture once 256 exist
(`qualification_provenance_files.go:106`; `docs/qualification-provenance.md`).
W3 counted 8 captures by 12:31:23Z on 21 November, at one renewal per
about 14.5 minutes. At that rate the 256th capture completes around
**24 November 00:30Z**. After it, renewals cannot record provenance, so the
acceptance lapses within 15 minutes and every later step that needs a fresh
acceptance stops (F.2, H's target qualification, I.2). This is an estimate from
the W3 cadence, not an observation. The coordinator schedules W3's resume, W4
and W5 well before it, and each window's A.4 records `captures_total=`.

**F and G as written**, with `OWNER=8f361c2ee9ed1fe61c872cf6a80e5748` (F.1
must discover the same owner) and suspend operation
`0b5a411dff0811f9f4a98ee4d85f87d2`.
- F.2 sets the fault right after a renewal on A. Ask **M5-H6(a)** at once,
  because the fault is already set.
- Send F.3's resume only after the answer **Go**. If the answer is anything
  but Go (stop, a condition, a question back, or no answer), send
  `fault-quota-clear.sh` `MODE=apply` and then `MODE=verify` **at once**,
  without the resume, as for a non-zero exit after `set.started`. The window
  then stops at row "E (before F.3)".
- M5-H6(b) and (c) are asked at F.4 and F.5, as in the W3 brief.

### Independent review of the W3 E.4 stop fixes (PR #533, 21 November)

The reviewer checked the PR against the product code and reproduced its
claims, without lab access. The payload is unchanged, so
`OBSERVE_QUALIFICATION_SHA256` stays `f3be11b7…`.
- **Fleet layout.**
  - `PersistentFleet.manager` (`internal/hostruntime/fleet.go:205-234`) gives
    the manager `<ws>/fleet/<owner>`. The store is that workspace's
    `checkpoint-artifacts`.
  - A resume's routing record keeps the previous owner (`fleet.go:602`), so the
    checkpoint never changes store before F.
  - `fleetLegacyClear` keeps the root store free of retained work on a fleet
    helper. A root-plus-fleet result is refused as ambiguous anyway.
  - Discovery is the same as `observe-ownership.sh`'s.
- **Selection rule.** It equals the helper's binding: a lane hash equal to the
  manifest's `source.node_generation_sha256`, `CompletedAt` ≤ `created_at`, and
  acceptance ≤ `created_at` + 5 s. This holds for both resolvers:
  - transition: `checkpoint_transition_provenance.go:66`,
    `checkpoint_transition_evidence.go:26,84`;
  - retirement: `checkpoint_resume_retirement_current_linux.go:127`.

  The helper accepts any capture that meets this binding and does not require
  the capture active at the suspend. "Newest" is the runbook's deterministic
  choice within that set.
- **Output contract.** The old (`bd8da50b…`) and new payloads were run on the
  same fixtures. With no `CHECKPOINT` the output is byte-identical apart from
  timestamps, ages and `free_mib`. A root-store `CHECKPOINT` run adds only the
  two new lines. The W3 fleet layout replaces `manifest=unreadable` with the
  selection.
- **Tests.**
  - Two mutants of 18 survived. A store that holds only the ownership record
    was not tested, and neither was an invalid manifest source generation.
  - Two tests were added and both mutants are now killed.
  - Every M5 suite passes under `/usr/bin/python3 -I`, and
    `test_m5_lab02_install` under `python3.11 -I`. `bash -n` passes under
    3.2.57.
- **Runbook fixes.**
  - The `helper probe rejected` line is expected, as #531's review found.
  - The E.2 baseline stays in W3's directory.
  - Any selection other than the hand candidate is a stop.
  - The provenance bound is the helper's 256 captures, not the payload's
    1,024 names. The capture-ceiling time bound is new.
- **Non-blocking follow-ups.**
  - The driver records the E.4 `source_owner` but does not compare it with the
    S0 manifest's `source.disk_owner_operation_id`. The resume's step 1 checks
    the same value by hand.
  - The selection does not filter acceptances by `node_id` (the helper does).
    This is unchanged from `bd8da50b…`. lab02's workspace has only this node's
    records.

## F.3 clear-gate revision (21 November)

**Why.** W3b ([report](../reports/m5-lab02-w3b-2026-11-21.md), PR #536, merged
`d4fd504d`) stopped at F.3. The runbook said to clear the G4 fault "at once"
after `vmctl user resume`. That call returns at the CP's admission (16:24:38.42Z);
the node's helper call started about 16:24:39Z, the clear ran at 16:24:39Z, the
CP issued refusal probe `5bcbddf2…` at 16:24:45.716Z (answered `ErrBusy`), and
the helper claimed at about 16:24:45.99Z, about 7 s after the admission. Its
`checkpointSpace` statfs came after the claim and saw the whole filesystem, so
the resume copied, prepared and launched. The fault mechanism was never
exercised; it was cleared too early.

**What changed.**
- **F.3** now ends with the [F.3 clear gate](#f3-clear-gate): bounded read-only
  rounds (10 s apart, 180 s, then a 15-minute watch at 60 s), and the fault is
  cleared only after the helper's own `checkpoint_resume_failure` event at
  `backend_start`/`recovery_required` for the attempt, with the ownership
  `resume_claimed` and no copy, prepared, launched or VMM evidence. Launch
  evidence clears at once; a timeout keeps the fault. The table, bounds and code
  derivation are in F.3. F.2's "takes well under the interval" is replaced.
- **`observe-runtime.sh`** (G5, read-only) gains one section, printed **only
  with `OPERATION`**: `===RESUME-EVENTS`, between `===UNIT-PROCESSES` and the
  cgroup, process and workspace scans. Every other line is unchanged, and
  without `OPERATION` the output is byte-identical to `bbe4fff5…`. It reads the
  newest 20,000 lines of this boot's helper and node unit journals
  (`journalctl -u <unit> -b -n 20000 -o short-iso-precise --no-pager -q`) and
  prints only fixed-form fields. No existing payload could serve:
  `observe-ownership.sh` shows the claim but not that the claiming call ended
  (in W3b the claim was durable from 16:24:45.99Z and the call ran until
  16:25:03Z); the CP shows `resuming` both during the call and after a refusal,
  and its refusal probe was issued during the call that launched;
  `observe-state.sh` prints only the node journal's last 5 lines, which the
  reconciliation lines displace, and never the helper's.
- **Stop table.** "F.3 resume launched" now settles by `vmctl user stop` and
  `vmctl user checkpoint-delete`: an ordinary `vmctl user delete` is refused
  while the consumed checkpoint's reservation is held
  (`internal/machines/deletion.go:89-95`). New rows "F.3 gate timeout (fault
  kept)" and "F.3 claimed, refusal not at the space check".
- **r4** (`internal/m3teardown`, a lab tool, not REV_S) accepts the settled W3b
  fault record beside the rerun's, and counts W3b's checkpoint and resume
  attempt ([below](#r4-and-the-w3b-records)).
- **G4 design note**: the clear condition and the new interruption rows.
- **Pins.** `observe-runtime.sh`, `test_m5_lab02_observe.py` and
  `scripts/lab/m5_lab02/README.md` are `<pinned at merge>` until the pins PR,
  which also updates the G5 gap row and empties `AWAITING_PINS` in
  `test_m5_g11b_pins.py`. **No window may start until the pins PR has merged.**
  **Filled:** the pins PR after #537 (merged `b43d2180`) pins the three rows at
  that merge, whose bytes equal #537's final head `0d68c344`
  (`observe-runtime.sh` `e9b169c8…`, `README.md` `fbe91ddc…`,
  `test_m5_lab02_observe.py` `38283d64…`). It empties `AWAITING_PINS` and names
  `b43d2180` in the G5 and G11b gap rows. The G14 driver embeds no
  `observe-runtime.sh` pin; its `OBSERVE_QUALIFICATION_SHA256` and
  `DELIVER_SHA256` are unchanged and still equal their rows.

### W3 rerun after the missed fault (W3c)

One window, **W3c**, settles W3b's machine and then reruns W3 from E.1 with a
new machine. The capture ceiling now lands about **24 November
00:10–00:20Z** (W3b review: 24 captures at 16:23:11Z, one per 14:26–14:27);
W3c, W4 and W5 must all finish before it.

**Before the window.**
1. This PR is reviewed and merged, and its pins PR has merged.
2. **M5-H5 for W3c**, naming both parts: the settlement of machine
   `af63683a885a11cfe24e99bbc239c1b1` by stop and checkpoint-delete, and the
   rerun E–G.
3. Names. Evidence `E=$TOOLS/m5-lab02-w3c-<DAY>`; tunnel `w3c`; every vmctl
   request name of the window is `m5-$DAY-w3c-<step>` (W3 and W3b used
   `m5-20261121-*`; a request name with another body is refused as a conflict).
   `DAY_D` stays `20261121`: the sealed, unused F.0 stage
   `/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261121` is reused, and
   `delivery-stage.sh` refuses a second `dir`/`seal` for it.

**A, repeated in full** (A.G drain, A.1–A.4, A.P), on boot
`d7a1d856-0f6c-4926-9782-064907e41b68` (any other boot is a stop). Until the
settlement completes A.4 may show the running machine's lines; after E.4 the
`helper probe rejected` lines of the **new** owner are the expected ones, as
before. As above, that is true only on a release without the typed suspended
lookup. REV_S `188b31a0` is such a release; `REV_S2` is not (the
[REV_S2 node journal rule](#rev_s2-node-journal-rule) applies to the re-run).

**Settlement (S.1–S.5), W3b's machine.** `M=af63683a885a11cfe24e99bbc239c1b1`,
`CK=bd04633b65bb4f867418af627356ca3b`, `OWNER=8f361c2ee9ed1fe61c872cf6a80e5748`,
resume operation `1e58894a6bab02811d2e2b27f6b07079`.

S.1. Read-only, before anything:
- `vmctl user machines` and `vmctl user checkpoint --checkpoint $CK`
  (`"$E/settle-0-machines.json"`, `"$E/settle-0-checkpoint.json"`): machine
  `running`/`running`, generation 2, current operation `1e58894a…`;
  checkpoint `running` with a `resume_receipt` for `1e58894a…`, refusal probe
  `5bcbddf2…` (expired) and no refusal observation.
- `observe-ownership.sh CHECKPOINT=$CK` (`settle-0-ownership`): expected
  `version=1 revision=3 phase=resume_running`, `resume=1e58894a…`,
  `runtime=present`, `resume_exit=absent`, and an entry
  `persistent-checkpoints/1e58894a….resumed.json`. Last observed in W3b at
  revision 2 before the result completed; the helper's `success` return comes
  after `RecordResumeRunning` and the `.resumed.json` write
  (`persistent_checkpoint_manager.go`, `ownership_running`, `resume_receipt`).
  Anything else: stop, report, do not settle.
- `observe-runtime.sh OPERATION=1e58894a6bab02811d2e2b27f6b07079`
  (`settle-0-runtime`): one Firecracker in `…/persistent/1e58894a…`;
  `===RESUME-EVENTS` with `helper=0` and a node `outcome=success` line (if still
  within the 20,000 lines).
- `observe-holds.sh MACHINE=$M` (`settle-0-holds`): compute held, machine disk
  3584, checkpoint 10944; no retirement, disposal, copy-release or transition
  row.
- **Do not send `fault-quota-clear.sh` for `$CK`.** Its `MODE=verify` now prints
  `owner_child_added=checkpoint-network` and `set_or_partial`: the resume
  created `checkpoint-network/` in the machine directory after the clear. That
  is the product's own record, not a fault residue. The fault's state is
  settled by `record=cleared` (W3b `fault-cleared`) and `project_46104=absent`;
  r4 reads only the record files and the quota report.

S.2. Stop:

```bash
"$V" user stop "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --machine $M --request m5-$DAY-w3c-settle-stop > "$E/settle-stop.json"
"$V" user watch "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --operation <STOP_OP> --interval 2s --timeout 5m > "$E/settle-stop-watch.json"
```

Pass: the stop operation succeeds; `vmctl user machines` shows `stopped`/`stopped`;
`observe-runtime.sh OPERATION=1e58894a…` shows `vmm_processes=0`,
`kvm_holders=0`, `runtime_uid_processes=0` and no process in
`…/persistent/1e58894a…`; `observe-holds.sh` shows `compute_holds=0`, machine
disk 3584 and checkpoint 10944 still held; `observe-ownership.sh` shows
`phase=resume_exited` (revision 4) with `resume_exit=present`.

S.3. Checkpoint-delete (the cleanup also deletes the machine):

```bash
"$V" user checkpoint-delete "${C[@]}" --state-dir "$P/state-operator" --project <TARGET> --machine $M --request m5-$DAY-w3c-settle-delete > "$E/settle-delete.json"
```

The reply is checkpoint `$CK` in state `cleaning` with a `cleanup_command`
pinning exactly `$CK`, `start_operation_id` `1e58894a…` and
`disk_owner_operation_id` `$OWNER`. The node delivers it itself (ordinary
checkpoint phase `cleanup`). Poll `vmctl user checkpoint --checkpoint $CK` every
10 s for at most 5 minutes (`managed_checkpoint_fixture.py` uses 300 s) until
state `retired` with `cleanup_receipt.artifacts_removed: true`. A replay of the
same request returns the same operation. Any refusal or timeout: stop; the
cleanup is idempotent on the helper and the CP replays it, but a second request
name is a review decision.

S.4. Pass after the cleanup:
- `vmctl user machines`: the machine `deleted`/`deleted` (or absent);
- `observe-holds.sh MACHINE=$M`: `OPEN-HOLDS` all zero (compute, machine disk,
  checkpoint, cold source, resume copy); the checkpoint reservation released
  with `release_recorded t`; the attempt `1e58894a…` with `resume_recorded t`
  and `additional_disk_mib 0`; no retirement, disposal or transition row;
  `NODE-HOLDS` held 0 vCPU / 0 MiB;
- `observe-runtime.sh`: no VMM, no KVM holder, no runtime-UID process;
- `observe-ownership.sh CHECKPOINT=$CK`: `phase=retired`; the checkpoint's
  payloads gone (the manifest may print `absent`); record the entries.

This also ends the exposure of W2's continuity nonce in this checkpoint's
memory image. `$P/nonce` is retired: never reused.

S.5. **What r4 sees afterwards** (checked against its queries):
- r3's CP snapshot (`internal/m3teardown/sql.go`): the machine deleted, no
  unreleased machine or checkpoint reservation, the checkpoint `retired`
  (not open): nothing refused.
- r4's `transitionSettled` (`m5_host.go`): an ordinary stop and
  checkpoint-delete creates no retirement, disposal, transition, lifecycle,
  owner-observation, grant, preparation or cancellation row, and leaves the
  checkpoint retired: nothing open.
- r4's exact lifecycle equality: W3b adds one checkpoint and one resume
  attempt; the spec now expects `Checkpoints: 3, ResumeAttempts: 4`.
- r4's G4 stage: two record directories (W3b's and the rerun's); see below.
- The workspace drain (r4 step 03, `vmctl node network-recover`): `fleet/$OWNER`
  ends in an ordinary checkpoint cleanup (`checkpoint-deletions/{intent,completed}.json`),
  which the drain verifies with `VerifyCollectedCheckpointHistory`
  (`internal/serviceinstall/forwarding_runtime_linux.go:84-125`), not the
  transition verifier; each owner is judged by its own history. Tested in the
  #537 review: `TestDrainFleetWithOrdinaryAndTransitionCleanedOwners`
  (`internal/hostruntime`, root) builds that owner (suspend, resume, resume
  exit, checkpoint cleanup) with its two fleet routes beside a
  transition-cleaned owner and runs the installed drain
  (`TestTwoOwnerDrainFixture`, `internal/serviceinstall`) over the whole
  workspace: accepted, and a foreign capture in either owner, an ordinary
  cleanup beside the transition cleanup, a changed or re-owned route and a
  third unresolved owner are each refused. The `checkpoint-network/` records
  are verified too (`verifyCheckpointNetworkHistory` admits only a networked
  resume's exact request/ack/active records). If the real drain still refuses,
  r4 stops at step 03 before any change (an escalation, not a silent pass).
- The CP side of S.2–S.4 is pinned by `TestResumedCheckpointStopAndDeleteSettlesForR4`
  (`internal/machines`, integration): the plain delete is refused while the
  checkpoint is held; checkpoint-delete pins exactly the consumed checkpoint
  with the resume as start operation and the original disk owner; after the
  cleanup receipt the machine is `deleted`/`deleted`, every hold is released,
  and r3's and r4's snapshot queries (read from their source) show one
  checkpoint and one resume attempt and nothing else.

#### r4 and the W3b records

r4's `FaultState` check accepted exactly one record directory
(`m5_plan.go`, `case s.FaultState`), and the rerun's F.2 creates a second one.
Options:
- **Archive or remove W3b's record** before F.2: a new mutating lab02 payload,
  and r4 would no longer prove that W3b's quota was cleared. Rejected.
- **Reuse it**: `fault-quota-set.sh` refuses an existing record for the
  checkpoint, and the rerun's checkpoint is new. Not possible without changing
  a pinned payload. Rejected.
- **Chosen: r4 binds both.** `M5Spec.FaultSettled` lists W3b's record
  (`bd04633b…`, owner `8f361c2e…`, observed values). Plan requires, for the
  proof's record and for each settled one, the same five files including
  `cleared` and a `record` naming that checkpoint, its owner and project 46104;
  it refuses any third directory, any subdirectory, symlink or deeper path
  inside a record, a duplicate or a settled record naming the proof's
  checkpoint; the manifest binds the settled paths
  (`g4_settled_fault_records`) and apply re-checks them. The whole directory is
  still archived as `g4-fault`. `fault-quota-set.sh` already allows a new record
  when every other one is `cleared`, which W3b's is.

Tests (`internal/m3teardown`, root, `golang:1.27.3` container, not privileged):
the fixture adds the settled record as the clear leaves it (`set.started`,
`set.done` too); new refusals for a settled record not cleared, missing, of
another owner or project, a third record, a nested path, an empty
subdirectory in either record (review: it was accepted, for the proof's
record too, before), a symlink and a settled record naming the proof's
checkpoint; the end-to-end apply archives both; a manifest
without the settled path is refused at apply. Mutations, all killed: no
`only` check, proof record only, no owner line, no `cleared`, duplicates
allowed, no manifest binding, nested paths allowed, no project line (8/8).

**Rerun, E.1 onwards.** E.1–E.4 as written, with the new request names. E.2
writes a **new** nonce file `NONCE=$P/nonce-w3c` (`m5_continuity.py start`
creates it `O_EXCL`); J.2 and K.1 use `$NONCE` and W3c's `continuity-start.json`
and `continuity-0.json`, not W3's. E.2a's memory gate and E.3 as written. E.4's
selection on the new checkpoint (a fresh `qual-e4`). F.0 is not repeated:
`deliver.sh` checks the sealed wrapper's hash and the `NODE_UNIT_SHA` at every
delivery. F.1 must discover the new owner (the new machine's create operation).
F.2 after a renewal; F.3 with the clear gate. **M5-H6(a), (b) and (c) are asked
again**: W3b's Go is spent. G closes W3c. The G14 config's
`source_selection_output` is W3c's `qual-e4/output.txt`.

## H–K preflight review (22 November)

A desk check of parts H–K against `REV_S` `188b31a0` and the real W1, W2,
W3b and W3c evidence, before W4. It was done because W3 hit two defects that
such a check would have caught. Each step's commands and flags were checked
against `cmd/vmctl` and `cmd/node-agent` at `REV_S`, its paths against the M5
layout, its inputs against earlier outputs, its pins against the pin table,
and its pass lines against what the product emits.

**Fixed here.**
1. **G14 S1 could never pass (W5 blocker).** The driver required the node's
   persisted acceptance to print `ready=true`. The CP writes `Ready: false`
   into every qualification result (`internal/enrollment/qualification.go:156`),
   and all eleven real `observe-qualification.sh` outputs of W2, W3b and W3c
   print `node_accepted … ready=false`. The fake printed `ready=true`, so the
   tests and the dry run passed. Every real run would have stopped at S1 with
   `target_qualification_invalid` (exit 2). The driver now reads readiness from
   the CP node row that the payload already prints (`===NODE`, the
   `node_inventory` view): this node, `inventory_state` `Ready`,
   `readiness_scope` `linux_microvm`, `qualification_id` = the newest
   acceptance, and not revoked (a 13-token row; a revoked node, a NULL validity
   or a changed header is refused). The acceptance's `ready` is ignored. The
   fake now prints the real `===NODE` header and row and `ready=false`.
   New tests:
   - the parser runs on a verbatim W3c `===NODE` section;
   - the header must equal the payload's own `SELECT` column names, and the
     product source must still say `Ready: false`;
   - `ready` false and true both pass;
   - six CP-row variants each stop.

   Mutations, all killed (6/6): no inventory check, no qualification-ID
   check, no node check, no scope check, the old `ready=true` check, and a
   `>= 13` token count. A dry run with the real W3c IDs (checkpoint
   `077b6672…`, node `d4d897ac…`, project, machine, `HELPER_B`, `DT`) and
   W3c's real `qual-e4/output.txt` passes. Before the fix, the same dry run
   with `ready=false` stopped exactly as a real run would have.
2. **J.2 and K.1 named the retired nonce and a missing probe.** J.2 compared
   `"$E/continuity-0.json"` (W5's evidence directory has none) under
   `$P/nonce`, which W3c retired. Both now use `NONCE=$P/nonce-w3c` and W3c's
   `continuity-0.json` (machine `62315312…`).
3. **H.4 had no command.** It now derives policy B from W2's public
   registration response (only `helper` changes, and both values are
   asserted). It also runs before H.2: without B the node stays `Validating`
   after the handoff, and H.3 and the new S1 check both need `Ready`
   (`migrations/0008_qualification_retirement.sql`: approval is any unrevoked
   policy equal to the qualified artifacts, so B does not affect A).
4. **Timing note.** `check`'s go/no-go is necessary, not sufficient. I.2
   additionally needs the acceptance to be at most
   `900 − 285 − 3c − launch_allowance_s` seconds old ([timing](#timing-of-i2i5),
   item 2).

**Pins.** The rows of `m5_transition_chain.py`, `test_m5_transition_chain.py`
and `testdata/m5_chain_fakes/fake_lab.py` are `<pinned at merge>` and listed
in `AWAITING_PINS` (`test_m5_g11b_pins.py`). **W4 may start after this PR has
merged**, because H uses none of the three files. **W5 may start only after
its pins PR has merged.** `DELIVER_SHA256` and `OBSERVE_QUALIFICATION_SHA256`
are unchanged. No lab02 payload changed.
  **Filled:** the pins PR after #543 (merged `f917bcd4`) pins the three rows at
  that merge, whose bytes equal #543's final head `31159576`
  (`m5_transition_chain.py` `c3832861…`, `test_m5_transition_chain.py`
  `9e3e9fbf…`, `fake_lab.py` `b0a41213…`). It empties `AWAITING_PINS` and names
  `f917bcd4` in the G14 and G11b gap rows. The driver's embedded
  `OBSERVE_QUALIFICATION_SHA256` (`f3be11b7…`) and `DELIVER_SHA256`
  (`7e20b288…`) are unchanged and still equal their rows.

**Checked, no defect.**
- **H.1 (`handoff-stage.sh`, handoff tool `--validate-config`).** These match
  the real installation:
  - the release B node-agent path `release-m3-da882443-20261121/extracted/bin/node-agent`
    is root-owned, its parent is 0700, and it hashes to `b2aab4a4…` (W1
    `release-verify-da882443`);
  - the units as `service-apply` rendered them (W2 `plan`) name the
    node-agent once each and `Restart=on-failure` once, with no
    `ExecStop`/`ExecStopPost`;
  - the eight configs are under `/etc/agents-cloud-services/`;
  - `helper.json` has `smoke_profile_file`, `runtime_trust_file`,
    `resource_policy` and `runtime_capacity` (`internal/serviceinstall/apply.go`);
  - the journal is `<data_dir>/service-install/complete.json`.
- **H.2 (`handoff-run.sh`).** Its receipt lines are the ones the H.2 pass and
  the driver's `recorded_inputs` read.
- **I.1.** `checkpoint-transition-policy-approve` takes `--request` and
  `--input-file` only. The policy fields and UTC times match
  `CheckpointTransitionPolicy.Valid`.
- **I.2–I.5.** The driver's vmctl argv match `userCheckpointTransitionCommand`:
  - prepare and resume take `--project` `--machine` `--request` `--input-file`;
  - command-hash takes `--kind transition-resume`;
  - the owned 0600 inputs pass `readOwnedFile`;
  - the prepare, admission, evidence, accept and launch response fields match
    `httpapi` and `cmd/node-agent`.

  The admin profile is owner of `m5-target` (W2 `projects-admin.json`), as
  read and prepare need.
- **The other paths.** The upload target `…/m5-delivery-ec0c3532-20261121/inputs/`
  is accepted by `upload.py` (`/opt/agents-cloud-lab/` only). W3c's
  `qual-e4/output.txt` passes `recorded_inputs`: one fleet store,
  owner `a65ea46d…`, the manifest owner matches.
- **J and K.** The `checkpoint-transition-collect` and `checkpoint-transition-cleanup`
  flags match: collect takes `--checkpoint`, cleanup `--machine`, and both
  take `{}`. So do the `command-hash` kinds `transition-collect` and
  `transition-cleanup`, the `deliver.sh` phases and gates h6f and h6g, and the
  node receipt `phase`/`operation_id`. The flags of `m5_continuity.py`
  match its parser.
- **Pins.** All the other rows equal the files. `DT` is `ec0c3532…`, the
  sealed stage of W3b. `HELPER_A` and `HELPER_B` are W1's values.
- **Open input, not a defect.** W3c's evidence has no F.4/F.5 delivery yet.
  The driver's `check` refuses until both `deliver-retire` and
  `deliver-dispose` outputs exist and pass.

## REV_S2 step 7: G3 re-pin for release A2 and the dependent values (22 November)

Step 7 of the [re-freeze revision](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix),
and condition 2 of the G12 delta review (its D6 reuse list). Every value
comes from W1′'s B.2 ([W1′ report](../reports/m5-lab02-w1p-2026-11-22.md))
and was also re-read from W1′'s Mac build directory, read only: `shasum` of
release A2's four `dist` files, the signed manifest parsed, and the key ID
recomputed from `release-signing-test.pub.pem`. No lab access was used.
**This PR does not merge before the W1′ report records C.2 as passed on
lab02.** `test_m5_lab02_install.py` enforces that: it reads the committed W1′
report (PR #568), which must have no `TBD` left and must name the C.2 stage
`/opt/agents-cloud-lab/release-m3-49a1a075-20261122`. Every value below was
re-checked against that final report (head `c970c028`), and again against the
merged report (#568 merged as `9cd669dd`, head `2db7ef61`; its review changes
no value).

**G3 tool constants** (`scripts/lab/m5_lab02_install.py`, the block from
`PLACEHOLDER` to `GUEST_AGENT_SHA`, nothing else):

| Constant | Release A2 (`REV_S2` `49a1a075`) | Release A (first pair; history) |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.49a1a075` | `v0.0.0-lab+m5.188b31a0` |
| `RELEASE_DIR_NAME` | `release-m3-49a1a075-20261122` | `release-m3-188b31a0-20261121` |
| `RELEASE_ARCHIVE_SHA` | `87a794e3002d5ae37fce47385f5c79c8a9ef9e7ecbf652f4cbc9b59c1e298c0c` | `8880aa69…` |
| `RELEASE_MANIFEST_SHA` | `57ad24f35c65c37a2a1846b939dba0ef41477f55fd14fd41a88f9b73420b0b0d` | `117e9b5e…` |
| `RELEASE_COMPANION_SHA` (= `bin/vmctl`) | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | `68c46778…` |
| `RELEASE_KEY_ID` (W1′'s disposable A2 key) | `84fb6c06ed8c30c027d7bb4869c6fd01a3957d401a967ea33ae0bcef182ceca7` | `8712ed27…` |
| `RELEASE_PINS` `bin/control-plane` | `beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2` | `bc7b83b4…` |
| `RELEASE_PINS` `bin/vmctl` | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | `68c46778…` |
| `RELEASE_PINS` `bin/node-agent` | `HELPER_A2` `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` | `HELPER_A` `d9784ab0…` |
| `RELEASE_PINS` unit, sysusers | `6178afe7…`, `648519ac…` (unchanged) | the same |
| `GUEST_AGENT_SHA` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` (unchanged) | the same |
| `CANDIDATE_NAME`, `CANDIDATE_PINS` | `candidate-aXSTmFd4`, unchanged (reused, G12 D4) | the same |

The retirement policy that `node-prepare` writes names `HELPER_A2` at
`/opt/agents-cloud-services/releases/<HELPER_A2>/node-agent`, and
`apply-verify` checks that the installed node-agent and vmctl are release A2's.
No receipt key, journal line or layout constant changed.

**First pair kept as history.** The frozen copies under
`internal/m3teardown/testdata/install-m5-20261121/` are unchanged: r4's
`InstallM520261120` still binds `273c19d5…`/`dc544891…`, and the first-pair
audit stays at `ee2eec9e…`. `TestM5InstallInputsAreFrozen` required the live
tool and its test to equal those copies byte for byte, which any step-7
re-pin breaks. It now allows a difference only inside the two release-pin
regions: the tool's constants block, and the test's `# ---- pins` section up
to `# ---- capacity`. Each region must occur exactly once in both copies. In
the tool's block only pinned values and comments may differ: with comments
dropped and every 64-hex or 8-hex value replaced by one token, both blocks
must be the same lines, so the block cannot rebind any other constant. r4's
text checks read the frozen tool with its block cut out, so they hold for the
live tool byte for byte. (Review of #567: 19 mutations, the seven that the
first form let through, such as an added `FS_LABEL = …` line inside the block,
now fail.) The
handoff and delivery tools must still equal their copies byte for byte. The
W2′ install gets its own frozen copies and `Installation` in step 9.

**Install test** (`test_m5_lab02_install.py`, 71 tests, only its pins
section changed):
- The tool carries W1′'s values, and the retirement policy names
  `HELPER_A2`. None of the first pair's release values is left in the live
  tool.
- The REV_S2 audit is at `audit_evidence_sha256` `baeb7650…`, and its A2.2
  rows (`HELPER_A2`, `HELPER_B2`, control-plane, vmctl, guest-agent) equal
  the pins.
- Release A2's signed manifest, verbatim in the W1′ report's appendix (plus
  its newline), hashes to `RELEASE_MANIFEST_SHA`. Its version, source commit,
  `key_id`, archive and file entries equal the pins.
- The pins equal the W1′ report's tables: `REV`, `VER`, `DAY` → the release
  directory name, archive, manifest, companion, `key_id`, every signed file
  row of A2 with B2 `same`, and `bin/node-agent` A2/B2 =
  `HELPER_A2`/`HELPER_B2`. The report must also contain `manifest_cmp=0` and
  the printed `helper_a`/`helper_b`. The C.2 table names the A2 release
  directory on lab02, and the guest-agent line names its extracted
  `bin/guest-agent`.
- The candidate is W1's, unchanged (W1 resume report).
- The frozen r4 copy still carries release A, and those values equal the
  manifest in the first-pair audit at `ee2eec9e…`. The live tool equals the
  frozen copy outside the release block.

**Dependent value re-pins.** Per G12 D6, no other committed file changes
bytes. These values change for W2′–W6, wherever the runbook has a
placeholder or a first-pair value:

| Where | Placeholder or name | Re-run value |
| --- | --- | --- |
| D.1–D.6 (G3) | `TOOL_SHA`, `TOOL8`, `S` | `TOOL_SHA` = `a2f00b25fd185b6e453cea99f34e240d7a7698f68fd4b15cf8ce6599b5f88966`, the G3 tool's row in the [pins table](#pins-of-the-committed-m5-files) (filled by this step's pins PR at `d88f2923`); `TOOL8=a2f00b25`; `S=/opt/agents-cloud-lab/m5-install-a2f00b25-<W2′ DAY>`. W2's `273c19d5…` stays r4's history (`InstallM520261120`) and is never sent again |
| Mac variables (every window) | `RA`, `V` | `RA=~/.local/share/agents-cloud-tools/m3-release-49a1a075-20261122` (W1′ B.2), so `V=$RA/tools/vmctl-darwin`, built from `REV_S2`: `7fd838b79260db8c0e05c0e8d45bec44d691de6a4cb27e56cbfdeec6bc15c529` (W1′ report). `bin/vmctl` changed in `REV_S2`, so W1's `vmctl-darwin` `d95032db…` is never used in the re-run |
| G14 chain configuration | `vmctl_sha256` | `7fd838b7…c529`, the `V` above |
| D.6 `node-plan.sh` / `apply-verify`, F.0, F.4, F.5 (`NODE_SHA`), H.1, H.4, I.1 | `HELPER_A`, `<HELPER_A>` | `HELPER_A2` `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` |
| F.0 → every delivery before the handoff; H.4 | `NODE_UNIT_A`; policy A (`67160d90…` was W2's) | W2′'s values: F.0's `node_unit_sha256`, and W2′'s `$I/artifact-policy-register.json` (not known before W2′) |
| G7 delivery wrapper, handoff tool | `DT`, `HT` | unchanged: `ec0c3532…`, `407fc408…` (bytes reused, G12 D6) |
| H.1 `handoff-stage.sh` | `REL_T`, `DAY_T`, `HELPER_A`, `HELPER_B` | `a10be53c`, `20261122`, `HELPER_A2`, `HELPER_B2` `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e`; release B2's node-agent is `/opt/agents-cloud-lab/release-m3-a10be53c-20261122/extracted/bin/node-agent` |
| I.1 policy | `source_helper_sha256`, `target_helper_sha256`, `audit_evidence_sha256` | `HELPER_A2`, `HELPER_B2`, `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8` (never `ee2eec9e…`) |
| H.2–H.4 (`<HELPER_B>`), G14 driver configuration (I.2–I.5), K deliveries (`NODE_SHA`) | `helper_b`, `HELPER_B`, `<HELPER_B>` | `HELPER_B2`; `NODE_UNIT_B` from H |
| G14 driver embedded pins | `DELIVER_SHA256`, `OBSERVE_QUALIFICATION_SHA256` | unchanged: `7e20b288…`, `f3be11b7…`, equal to their rows (`test_m5_g11b_pins.py`) |
| G16 minimal payloads, candidate | `CANDIDATE`, `AGENT` | unchanged (`candidate-aXSTmFd4`, `656c6a33…`); no B.3 |
| Fresh-cycle and loopback pin tables (11 rows) | — | unchanged (G12 D6) |

The G14 driver and the G7 payloads embed no helper value. They take
`helper_b` and `NODE_SHA` from their inputs, so "re-pinned regardless" in
G12 D6 means these values, not their bytes.

**G5 rows.** #564 merged as `7b4d34b1` (head `93654711`, reviewed). Its
three files are byte-identical at the head, at the merge and at this PR's
base (`5523bec6`, the merge of #565). This PR fills their rows:
- `observe-runtime.sh` `d4690844…`
- `README.md` `87605c5c…`
- `test_m5_lab02_observe.py` `2632fce0…`

They leave `AWAITING_PINS`. The two G3 tool rows replace them there.

**Pins PR (after this PR merges).** It fills the two G3 rows with the
SHA-256 of the merged `m5_lab02_install.py` and `test_m5_lab02_install.py`.
The tool's row is the new `TOOL_SHA`. The PR also checks that the merged
bytes equal this PR's reviewed head, names the merge in the G3 gap row
(`test_m5_g11b_pins.py` `G11B_FILES`) and empties `AWAITING_PINS`. The G3
tool is a Python file sealed by its hash, not a built binary, so there is
nothing to build twice.

**Pins PR, done (22 November).** #567 merged as
`d88f2923e850325a220dfc9427feaf81b5b3c4a0` (head `fec7b6f3`, reviewed; the
review fixes were the value-only check of the tool's release block and the
`RA`/`V`/`vmctl_sha256` rows above). The merged bytes of both files equal that
head (`git diff fec7b6f3 d88f2923` is empty). The #567 reviewer wrote this pins
PR:
- **`TOOL_SHA`** (D.1, the G3 tool's row) =
  `a2f00b25fd185b6e453cea99f34e240d7a7698f68fd4b15cf8ce6599b5f88966`, so
  `TOOL8=a2f00b25`. Its test is
  `43dc5494360289b6c09868657efac59128118ab08d7494292d733893a621c239`.
- `test_m5_g11b_pins.py` names `d88f2923` for both files, the G3 gap row names
  that merge, and `AWAITING_PINS` is empty.
- **Every other `TOOL_SHA` site is history and stays.** This covers the first
  pair's `273c19d5…`/`dc544891…`: r4's `InstallM520261120` and its tests, the
  W2 and M-A2 reports, the G11b and M.0 sections above, and the frozen copies.
  It also covers the M3 tool's `f18bcf15…` in the M3 runbooks, the M3 teardown
  and the docstring of `m5_lab02_install.py`. No payload or test embeds the
  M5 tool's hash: D composes `TOOL_SHA` from this row.

## Re-freeze revision (22 November): REV_S2 after the F.4 product fix

**Superseded for the next pass (23 November):** W5 stopped at I.2 on the
REV_S2 install. The third pass follows the
[REV_S3 re-freeze revision](#re-freeze-revision-23-november-rev_s3-after-the-preflight-digest-fix).
This section is kept unchanged as the record of the second pass.

**Why.** W3c's F.4 found a product bug in `REV_S` `188b31a0` (PR #544): the
retirement prepare refuses while the same helper process holds the suspended
source's session. F.4 cannot pass on any install of release A, so every proof
step from F.4 on needs a release built from a fixed source. The coordinator's
decision (2026-11-22, under the user's delegation): fix the product, re-freeze,
re-run the needed windows on a fresh install, and tear the stuck install down
first ([M-A](#m-a-abandon-teardown-of-the-w3c-stuck-installation-r4-abandon-mode-22-november)).
This section lists exactly what is redone and what is reused. Where it and an
earlier section disagree, this section wins for the re-run.

### Order and what is redone

| # | Step | Redo or reuse | Depends on | Wall time (estimate) |
| --- | --- | --- | --- | --- |
| 0 | **M-A** abandon teardown of the stuck install | new (this PR, its review, the pins PR with `TEARDOWN_SHA`, one lab window) | nothing below; it frees lab02 | review 2–4 h, pins 1 h, window 45–60 min |
| 1 | **Product fix** (retained suspended session vs retirement prepare), with a test that starts from exactly what `Suspend` leaves (#544's reproduction turned into a regression test under v1 and v2) | new (separate delegate) | — | 0.5–1 day incl. review |
| 1b | **Capture-retention fix** (the helper never prunes qualification captures and refuses the 257th, `qualification_provenance_files.go:106`) | new, **optional for REV_S2**: if it is not merged by the freeze, REV_S2 goes without it and the ceiling below applies. **Merged as #554 (`f140e13d`) before the freeze, so it is in REV_S2** ([REV_S2 time bound](#rev_s2-time-bound)) | — | (separate) |
| 2 | **REV_S2** = the integration tip after (1) and, if ready, (1b) merge; frozen by commit SHA | new | 1 (1b) | 10 min |
| 3 | **G12 delta review** `REV_S..REV_S2` (`docs/runbooks/m5-rev-s-review.md` gets a dated addendum, not a rewrite) | new, **delta only**: the 35 required merges and R1–R4/O1–O3 findings of the REV_S review carry over because REV_S is an ancestor of REV_S2 (verify with `git merge-base --is-ancestor 188b31a0 <REV_S2>`); the review covers every commit in `git log 188b31a0..<REV_S2>` that changes a release binary's sources (cmd/{control-plane,control-plane-recovery,node-agent,guest-agent,vmctl} and their dependency closure, `go.mod`/`go.sum`), reproduces the five release binaries' hashes twice, and states which binaries changed (expected: node-agent, vmctl and the CP if `internal/hostruntime`/`internal/serviceinstall`/`internal/machines` changed; guest-agent only if its closure changed) | 2 | 2–4 h |
| 4 | **G9 REV_T2**: the same marker commit (`cmd/node-agent/build_marker.go`, #511's content) on top of REV_S2, and the audit. That is a separate dated document, [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md), not an addendum, because the first-pair audit's bytes (`ee2eec9e…`) are bound by the G3 install tests and the W1–W3b records. It holds `HELPER_A2`, `HELPER_B2`, the marker-only diff, the cold reproduction and the new `audit_evidence_sha256`. **Done:** #559, #562; `audit_evidence_sha256` = `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8` (commit `9992d12b`) | redo (the marker file is reused byte for byte; every hash is new) | 2 | 2–3 h incl. review |
| 5 | **M5-H2** for the new pair and audit: `REV_T2`, [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md) and its `audit_evidence_sha256` `baeb7650…` (commit `9992d12b`). The W5 transition policy (I.1) uses this value, not `ee2eec9e…` | redo (the coordinator under the delegation) | 4 | minutes |
| 6 | **W1′**: B.2 builds and signs **both releases** A2 (REV_S2) and B2 (REV_T2), C.2 verifies them on lab02 (`release-m3-<REV_S2_8>-<DAY>`, `release-m3-<REV_T2_8>-<DAY>`); B.3 only if the candidate is not reusable (below). The W1′ **report**, not the audit document, records `manifest_cmp`, the signed manifests' `bin/node-agent` = `HELPER_A2`/`HELPER_B2`, and A2's `bin/guest-agent`. The first pair's Pending B.2 filled the audit; this run does not, so the step-4 hash stays valid. A mismatch stops the run until a new dated audit, a new hash and a new M5-H2 exist. **Done (22 November, [W1′ report](../reports/m5-lab02-w1p-2026-11-22.md)):** `manifest_cmp=0`; all five A2 signed rows equal the addendum's hashes, B2 differs only in `bin/node-agent` (`HELPER_A2` `c0ec99dc…`, `HELPER_B2` `cc3de14f…`); both verified and extracted on lab02 as `release-m3-49a1a075-20261122` and `release-m3-a10be53c-20261122`; C.2's extracted `bin/guest-agent` is `656c6a33…`, so `candidate-aXSTmFd4` is reused and B.3 was skipped; parent comparison equal | redo B.2/C.2; B.3 conditional | 3, 4 | 1–1.5 h (B.3 adds 30–45 min) |
| 7 | **G3 pins update**: release A2's pins (`CP`, `vmctl`, `HELPER_A2`, `GUEST_AGENT_SHA` unchanged only if reused), the candidate (unchanged if reused), new `TOOL_SHA`; then the dependent pins that name `HELPER_A`/`HELPER_B` or `TOOL_SHA` (G11b fresh-cycle/loopback tables, G7 delivery and handoff values, the G14 driver's embedded values, G16 if the candidate changes). `scripts/lab/test_m5_lab02_install.py` still binds the first-pair audit (`AUDIT_EVIDENCE_SHA` `ee2eec9e…`, with release A's manifest read from that file). The re-pin points it at release A2's signed manifest in the W1′ report, and that changed test file gets its own pin. The frozen copy under `internal/m3teardown/testdata/install-m5-20261121/` is not changed | redo | 6 | 2–3 h incl. review |
| 8 | **W2′** fresh install (D). **Done (22 November, [W2′ report](../reports/m5-lab02-w2p-2026-11-22.md)):** D.1–D.8 passed from release A2 with `TOOL_SHA` `a2f00b25…`. Node `4f11d9de8b85b2f0cf620a6014facd66` was **Ready at D.7, 2026-11-22T15:07:18Z**, which starts the ~10.3-day lane-journal bound ([REV_S2 time bound](#rev_s2-time-bound); about 2026-12-02 22:19Z). Database `ac_m5_77b353e6872a` (role `ac_m5_0e7cff70c615`); CP UID 987 from `cp-prepare`; forwarding account 999/988; target `31660dd8…`; policy A `0ee1d8e9…`; template `225ccf3e…`. A fresh image on `/dev/loop1`, mount 62, created after A.P passed (margin 74.2 GiB). `candidate-aXSTmFd4` was re-verified read-only (`CANDIDATE_OK`), and `captures_total=1`. The parent comparison was equal. New evidence directory `m5-lab02-install-20261122` with its own key and sessions | redo, new install day | 0, 7 | 1 h |
| 9 | **r4 success-path binding** for the W2′ install: a new `Installation` (the pattern of `InstallM520261120` in the #542 pin draft; `InstallM520261120` and `InstallM5W3cAbandon` stay as historical records). **Done (22 November):** `InstallM520261122` = `CurrentM5`, name and stage `m5-20261122`, frozen copies `install-m5-20261122`; W3′–W5 values pending ([step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)) | new | 8 | 2–3 h incl. review (W2′ values), later pin PR after W5′ |
| 10 | **W3′** (E–G: E.1–E.4, F.0–F.5, G). **Done (22 November, [W3′ report](../reports/m5-lab02-w3p-2026-11-22.md)), passed with deviations accepted by the coordinator:** machine `83ca84e4…`, checkpoint `c7fdb796…` (owner `ccd2c3b7…`, source capture `9d266cee…`/`3abfcdf9…`); F.0 stage `m5-delivery-ec0c3532-20261122`, `NODE_UNIT_A2` `ccb16955…`; F.3 gate row G in round 2, fault cleared byte-exact; F.4 retirement `e1f688a6…` and F.5 disposal `d659864b…` each executed once by the node daemon's own worker, while both `deliver.sh` runs found them `not pending` (`tool_exit=1`: a daemon-versus-wrapper race, runbook gap); checkpoint `resume_retryable`, machine `suspended`/`suspended`; condition 3 met (no source-owner line while merely suspended), two resume-op reconciliation messages recorded as a rule gap; condition 4 passed; no #572 line; parent comparison equal | redo in full; F.0's delivery stage is re-sealed (its `NODE_UNIT_SHA` and `NODE_SHA` are release A2's) | 8 | 1.5–2.5 h (F.3's gate and M5-H6(a)–(c) answered promptly under the delegation) |
| 11 | **W4** (H: handoff A2 → B2). **Done (23 November, [W4 report](../reports/m5-lab02-w4-2026-11-22.md)):** H.1 sealed (`CONFIG_SHA` `f306d28b…`, `NODE_UNIT_B` `462f5164…`, target helper unit `ea600d30…`, target preflight `8b69db50…`); H.4 `POLICY_B` `82ed6a50…` (policy A's artifacts, `helper` = `HELPER_B2`); H.2 at 07:33:16Z, 32 s after a renewal on A2, with the delivery revision's precondition met: receipt `completed` (`2d238627…`), helper cgroup inode 90129 → 102477, helper 232318 and node 232339 on `HELPER_B2`, `NRestarts=0`, network not restarted; H.3 epoch-2 challenge `f8207393…` accepted 07:33:38Z on generation `9d7c6363…`, CP node `Ready`; only the named `cc7e8370…` journal lines, no source-owner line; checkpoint `c7fdb796…` `resume_retryable`; parent comparison equal. It ran at the second attempt: the first (22 November 21:27Z) stopped at A.1, with the Mac in clamshell DarkWake and nothing sent | first run | 10 | 1 h |
| 12 | **W5** (I–K: transition, continuity, successor lifecycle). **Stopped at I.2 (23 November, [W5 report](../reports/m5-lab02-w5-2026-11-23.md)); no admission was sent:** I.1 policy `b48da1380d3f76383928c37b4ffff3dc` approved (07:56:04Z–12:56:04Z, audit `baeb7650…`, `policy_sha256` `a74a8f5b…`); G14 driver runs `r1` (08:17:25Z) and, after a reviewed coordinator decision, `r2` (08:32:12Z) each passed every pre-chain check (condition 4 clean, 11/11 captures) and stopped at I.2: the evidence CLI exited 1 with `node agent failed: helper probe rejected` (a non-200 helper answer, 409 by the code trace; `error.txt` `76fad210…` both times; daemon restored), `delivery_uncertain_before_admission`. Likely cause (code-traced hypothesis, not observed; under separate diagnosis): the handoff rewrites `preflight.json`'s node-agent pin, the helper's `PreflightPolicySHA256` hashes that config, and `ValidateCheckpointTransitionDiff` forbids that field to differ, so no B2 target matches the A2 source; escalated for a product or handoff-tool fix and a re-freeze. lab02 unchanged (checkpoint `c7fdb796…` `resume_retryable`, no transition rows), parent comparison equal; J and K not run | first run | 11 | 1.5–2 h |
| 13 | **W6** (M: r4 success path on the W2′ install, decisions as [W6](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9)) | first run; r4 pin PR from W2′–W5 evidence first | 12 | pin PR 2–3 h, window 1 h |

Critical path without waiting for answers: about **3–4 working days**
(1 → 2 → 3/4 in parallel → 6 → 7 → 8 → 10 → 11 → 12 → 13), with M-A done in
parallel with 1–4.

### What is reused, and the checks that allow it

- **The minimal candidate `candidate-aXSTmFd4`** (root `5b763472…`, data
  `93016547…`) **only if release A2's `bin/guest-agent` is byte-identical to
  release A's `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`**
  (the candidate embeds that binary, B.3; `minimal-admission.sh` and the G3
  tool bind `GUEST_AGENT_SHA`). How to check:
  1. *Early (no build, decides whether to plan B.3):* if
     `git diff --name-only 188b31a0 <REV_S2> -- $(go list -deps -f '{{.Dir}}' ./cmd/guest-agent | sed "s|^$PWD/||" | grep -v '^/') go.mod go.sum`
     is empty (run in a REV_S2 worktree; the list is guest-agent's own
     packages, the standard library is the pinned toolchain), the reproducible
     release build (`-trimpath`, `-buildid=`, same `golang:1.27.3` image) gives
     the same bytes.
  2. *Binding (W1′ B.2):* release A2's signed manifest row for
     `bin/guest-agent` must equal `656c6a33…`, and C.2's extracted
     `bin/guest-agent` on lab02 too. If either differs, the candidate is **not**
     reused: B.3 builds a new one with A2's agent, and G16/G3 pins follow it.
  The candidate directory survives M-A (r4 keeps release and candidate
  inputs) and `minimal-verify.sh` re-verifies it read-only before W2′.
- **Kept on lab02 by M-A** (r4 never removes inputs): the Firecracker/jailer
  release `release-v1.16.0-x86_64`, the kernel, the old releases
  `release-m3-188b31a0-20261121` and `release-m3-da882443-20261121` (evidence;
  never installed again), the W1 build stage.
- **The data XFS on `/dev/vdb` (M5-H11)** and its sizing: unchanged. The lab
  XFS **image itself is not reused**: M-A archives the lab filesystem and
  removes the image (09d) and the mount point (09e); W2′'s `data-fs` creates a
  fresh, fully allocated image (minutes) after A.P confirms the margin (the
  data XFS gets the 64 GiB back at M-A). Reusing it would carry the abandoned
  workspace and its capture store.
- **Not reused:** the **node identity** `d4d897ac…` (revoked at M-A.2, M5-H7;
  W2′ enrolls a new node with a new ticket), the database and role (dropped
  after the dump), the forwarding account (removed; `useradd --system` gives
  999/988 again), the CP UID (from W2′'s `cp-prepare` receipt), the nonce
  files (`$P/nonce`, `$P/nonce-w3c` are retired; E.2 creates a new one), every
  W3/W3b/W3c checkpoint and fault record, and the G4 records (archived by M-A;
  W3′ starts `m5-g4-fault` empty, so r4's `FaultSettled` for the W2′ install is
  empty unless W3′ settles a missed fault again).
- **Reused unchanged unless their sources change between REV_S and REV_S2**
  (check `git diff 188b31a0 <REV_S2> -- <file>` for each before W1′): the G7
  delivery wrapper (`DT` `ec0c3532…`) and handoff tool (`HT` `407fc408…`), the
  G4 fault payloads, G5 observe payloads, G8 continuity probe, G19 parent
  capacity, the G14 driver (its embedded helper and payload values are
  re-pinned in step 7 regardless), the G18 cancel paths. A changed file is
  re-pinned in step 7.
  `observe-runtime.sh` (G5) changed after REV_S: it gained the resume-event
  summary ([F.3 clear gate](#f3-clear-gate), "Resume-event summary"), with
  its tests and its README row. Those three pin rows are `<pinned at merge>`
  (`test_m5_g11b_pins.py` `AWAITING_PINS`) until their pins PR, which goes with
  step 7's.
- **Decisions that carry over:** M5-H1, M5-H3 (minimal profile), M5-H4
  (quota option D), M5-H11, the W6 end-of-run decisions, and the coordinator's
  authority under the 2026-11-22 delegation for M5-H5/M5-H6. M5-H2 is re-given
  (step 5).

### Conditions of the G12 delta review (REV_S2)

The G12 delta review approved `REV_S2` =
`49a1a075f98e798b0024433520bb9ae8edbd7d59` **with conditions**
([addendum](m5-rev-s-review.md#addendum-rev_s2-delta-review-2026-11-22),
PR #563). None of them changes a release binary, so `REV_S2` stays frozen.
This subsection is how the re-run meets conditions 1 and 3–5; condition 2 is
step 7 (the addendum's D6 reuse list), and condition 6 (R5: the two
`internal/m5purge` lock sites in the owner-lock guard's `nonOwnerLockSites`)
is a test-only change that merges before W1′. Where an earlier section
disagrees, this subsection wins from W1′ to W6.

#### REV_S2 release bindings in the W1′ report

The addendum's condition 1 (A2's rows, C.2's guest agent, and B2 differing from
A2 only in `bin/node-agent`) is recorded **in the W1′ report**, as step 6
says, never in either audit document (each stays at the bytes its
`audit_evidence_sha256` hashes). Beyond step 6's `manifest_cmp` and
node-agent check, the W1′ report has one table covering all five rows, filled from B.2's signed manifests and C.2's
extraction on lab02:

| Row | Required value | Release A2 (`REV_S2`) | Release B2 (`REV_T2`) |
| --- | --- | --- | --- |
| `bin/control-plane` | `beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2` | equal | equal to A2 |
| `bin/control-plane-recovery` | `d155d526514e64d0e5e0dcda643c177b7107b291f69161ad7c87974d331f2cff` | equal | equal to A2 |
| `bin/guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` (also C.2's extracted file) | equal | equal to A2 |
| `bin/node-agent` | A2: `HELPER_A2` = `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f`; B2: `HELPER_B2` = `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e` | `HELPER_A2` | `HELPER_B2` (the only row that differs) |
| `bin/vmctl` | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | equal | equal to A2 |

The report states the comparison as measured, not as "as expected": each
signed row printed in full, and B.2's `m5_manifest_compare.py` of A2 against
B2 with `differs` naming only `bin/node-agent` and the normalized supply-chain
files, `helper_a`/`helper_b` equal to `HELPER_A2`/`HELPER_B2`, and
`manifest_cmp=0`. Any row of A2 that differs from the required value, or any
B2 row other than `bin/node-agent` that differs from A2's, is a W1′ stop
before step 7 (a `bin/node-agent` mismatch stops the run as step 6 says). If only `bin/guest-agent` differs, the candidate is not reused:
B.3 runs and the G16/G3 pins follow it ([what is reused](#what-is-reused-and-the-checks-that-allow-it)).

**Policy value.** The re-run's `audit_evidence_sha256` is the one M5-H2,
G9, [C](#c-helper-pair-audit-no-lab-access), I.1 and steps 4–6 above give:
`baeb7650…` of [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md)
(commit `9992d12b`). The value `25512ec7…` of an earlier #562 draft is void,
and the first pair's `ee2eec9e…` is never used in the re-run.

#### REV_S2 node journal rule

`REV_S2` and `REV_T2` include the typed suspended lookup (#541). The helper
answers the node lifecycle loop's read-only lookup of the **current,
unclaimed** suspended source with a typed `suspended` object instead of 409,
on helper A2 (which keeps the exited source session after E.4) and on any
restarted helper. So, from W3′ to W5:

- While the checkpoint is merely suspended (after E.4 and before F.3's claim:
  `observe-ownership.sh` shows version 1, revision 1, `source_exited`, no
  resume), a node journal line
  `Runtime reconciliation incomplete … assignment <OWNER>: helper probe rejected`
  for the source owner is a **deviation**: stop and report it (stop table).
  The REV_S wording of [W3 resume from E.4](#w3-resume-from-e4-same-checkpoint-bd04633b)
  and W3c ("expected and not a stop") does **not** apply to the re-run.
- Once a resume has claimed the capture (F.3 on: `resume_claimed`,
  `resume_retiring`), or the transition history is unsettled, the line is
  expected and not a stop: that state is recovery required, not suspended.
  Record it. After F.5 (`resume_retryable`, no resume) the helper may answer
  the typed `suspended` state again, so the line may disappear in W4 and W5;
  record which holds, and neither is a stop.
- A different message, or the line for any assignment other than the source
  owner, is a deviation at every step, as before.

The [delivery revision](#journal-lines-named-for-w4w6) names the three
further messages that W3′ recorded for the resume op, `checkpoint resume
requires dedicated authority`, `helper probe rejected` and the bare
`control-plane request failed`, with exactly when each is expected (W4–W6).
It also names the K.2 and K.3 lines and the one transition line that is a
stop.

The evidence is the node journal lines that A.4 and every `observe-state.sh`
call record. In W3′ the merely suspended interval is F.1–F.3, so F.1 takes one
`observe-state.sh` (`"$E/state-f1"`) beside `observe-ownership.sh`; a resumed
window that opens on a merely suspended source applies the rule at its A.4.

#### W2′ start-up disposal line

W2′'s D.8 tail held `Checkpoint disposal incomplete; retaining exact durable
operation for retry` once. It is not a `Runtime reconciliation incomplete`
line, so the [REV_S2 node journal rule](#rev_s2-node-journal-rule)'s "another
message" does not cover it. This section does.

**Cause (code at `REV_S2` `49a1a075`, unchanged since `REV_S`).**
- The line is the error callback of the resume-disposal worker
  (`cmd/node-agent/main.go:457-467`). It prints a fixed text on any failed
  iteration; it does not mean that an operation exists.
- On a fresh install the unit runs `run --ensure-enrolled`
  (`internal/serviceinstall/units.go:23`) with only a ticket. The workers start
  before the main loop enrolls (`main.go:536-541`).
- So the worker's first iteration has no certificate. With no local record it
  goes straight to `resume-disposal-next`, and `checkpointPost` fails locally
  with `invalid node identity` (`internal/nodeclient/client.go:514-518`,
  `checkpoint_io.go:84-89`). No request is sent, and no file or row is written.
  The next iteration, 2 s later, has the identity and finds no disposal.
- Which start-up lines land in `observe-state.sh`'s five-line tail depends on
  goroutine order. The 19 November M3 fresh install listed this line; W2's
  tail held five other start-up lines, so W2 neither shows nor excludes it.

**Durable effect: none.** No `checkpoints/` record and no
`checkpoint_resume_disposals` row, so r4's success counts (`resume_disposals`
1 from F.5, `resume_disposals_incomplete` 0) are unaffected. The only trace is
the in-memory `agents_cloud_node_worker_errors_total{worker="resume_disposal"}`
counter, which no payload reads.

**From W3′ on.**
- The race needs an empty identity, so it cannot recur on this installation.
  A node restart reloads the stored identity.
- A.4: the `observe-state.sh` tail holds no `Checkpoint disposal incomplete`
  line. The start-up line is outside its `--since -10min` window.
- Before F.5 the machine has no disposal row (`observe-holds.sh`'s
  `===DISPOSALS` section is empty), so the line means that the worker's CP
  call or the local checkpoint inventory failed. A failing worker prints one
  line per iteration: 2 s apart plus the call (at most the 15 s HTTP client
  timeout), longer only while another checkpoint phase holds the shared
  `checkpointMu`. `observe-state.sh` drops `Heartbeat accepted` lines, so a
  persistent fault soon fills its tail.
  - Two or more of these lines in one tail: a persistent fault, with or
    without `Control plane unavailable` lines. Stop before the next step and
    report it (stop table).
  - Exactly one, with or without `Control plane unavailable` lines: one line
    cannot tell a transient CP error from a fault that began just before the
    read. Before the next step, send `observe-state.sh` once more, at least
    60 s later, into `"$E/state-<step>-disposal"`. If that tail holds the line
    again, stop (stop table). If not, record both tails (a CP outage when
    `Control plane unavailable` lines are present) and go on.
- From F.5 on, the line can come from the delivered disposal's retry. Record
  it; F.5's own pass conditions decide.

#### REV_S2 capture-store check

Under #554 every source binding scans the whole
`<workspace>/qualification-provenance/` directory
(`requireQualificationSourceWindow`). One record there that the helper cannot
read strictly refuses F.4's retirement proof, I.2's transition evidence and
the I.5 launch provenance (and ordinary resume recovery) with
`ErrRecoveryRequired`. F.5's disposal binds no source capture, so it is not
affected. It fails closed, and only the helper writes there, but the run must
see a bad record before an irreversible step (G12 delta review, condition 4):

- **Before F.4** (after the F.3 clear gate passed, before
  `checkpoint-resume-retire`): `observe-qualification.sh "${OQ[@]}"` into
  `"$E/qual-f4"`.
- **Before I.2 and I.5**: a hand-run `observe-qualification.sh "${OQ[@]}"`
  into `"$E/qual-i2"` just before the G14 driver's `run`. I.2–I.5 is one timed
  chain and no hand-run step fits between I.4 and I.5, so this one check stands
  for both. After the run, the driver's own S1 output
  (`$E/chain/<run>/qga/observe-qualification/output.txt`) is checked the same
  way and recorded; the driver itself checks none of these fields.

Pass, besides the usual hand-run rules (`state=`, `database=`, `node_id=`,
QGA exit 0, no `observation=refused`), all of:

- the `provenance_dir` line is `uid=0 mode=700 kind=dir` (not
  `provenance_dir=unreadable`; the helper refuses any other owner or mode of
  the directory, `captureDirectory`);
- `unexpected_names=0` on the `provenance_entries=` line, and `unreadable=0`
  on the `captures_total=` line;
- **no** `captures_omitted_oldest=` line (only the newest 48 records are
  printed; an omitted record is not shown, so the store is not proven);
- every `capture challenge=…` line shows `uid=0 mode=600 nlink=1`,
  `version=1`, `receipt_operation_matches=yes` and `canonical=yes`, and its
  continuation line `lane_hash_matches_receipt=yes`;
- every `accepted challenge=…` line shows `uid=0 mode=600 nlink=1`,
  `version=1` and `challenge_matches=yes`, and its continuation line
  `generation_matches_capture=yes receipt_matches_capture=yes provenance_matches_capture=yes`.

The two counters alone are not enough: the helper's scan
(`readQualificationProvenanceMode`, `readQualificationAcceptanceMode`) also
refuses a wrong owner, mode or link count, a version other than 1, a receipt
whose generation is not the lane's hash, non-canonical bytes and an
acceptance that does not match its capture, which the counters do not count.
Anything else is a stop before the step (stop table). A capture without an
acceptance (the renewal in flight) is not by itself a failure.

The check is necessary, not sufficient. The helper also refuses what the
observation does not print: a capture whose `root` names another workspace
(device and inode, `qualificationWorkspacePin.matches`), the rest of
`QualificationProvenance.Valid`, a non-canonical or over-4096-byte acceptance,
and the acceptance's own validity. A refusal after a clean check is therefore
possible for those causes too; the "refused with recovery required … after a
clean capture-store check" stop row covers it.

**Known transient cause.** The helper writes a new capture outside the fleet
lock: it creates `<id>.capture.json` with `O_EXCL` and then writes it
(`qualification_provenance_files.go:117-128`). In that short window during a
renewal the file is empty, so a source binding scanning at that moment refuses
once (fail-closed), and an observation can show that capture as `unreadable`.
This is a possible cause of a refused F.4 retirement proof or I.5 launch even
after a clean check. It changes nothing, but it is still a stop: record the
receipt and a read-only `observe-qualification.sh` taken after the renewal,
follow the stop table, and never resend the payload. Whether the step is
retried is a review decision.

#### REV_S2 time bound

This replaces the 256-capture ceiling and its "about 60 h after W2′'s D.7".

- **The 256-capture ceiling does not apply to `REV_S2`** (nor to `REV_T2`, its
  child): the capture-retention fix (#554, `f140e13d`, step 1b) is in it.
  Before each renewal the helper prunes superseded, unreferenced captures and
  keeps the source window of every checkpoint manifest on disk, so the E.4
  source stays bindable through F.4 and I.2–I.5 (addendum D5). The cap at
  `qualification_provenance_files.go:106` stays as the backstop.
- **The next ceiling is the qualification lane journal**: 2048 entries, which
  is 1024 renewals or about **10.3 days after W2′'s D.7**. The fix (#557) is not
  in `REV_S2`. W2′ through W6 must therefore finish within about 10 days of
  W2′'s D.7; a window that would end later is not started (escalate).
- Every window's A still records `captures_total` (from A.4's
  `observe-qualification.sh`). A count that grows without bound across windows
  means the prune is not running: report it.

### REV_S2 step 9: r4 binding of the W2′ install (22 November)

Step 9 of the [re-freeze revision](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix).
r4 gets a new `Installation`, `InstallM520261122` (`internal/m3teardown/m5.go`),
and `CurrentM5` now binds it. `InstallM520261120` (the first install) and
`InstallM5W3cAbandon` (M-A, derived from it) are unchanged records: same
values, same pending list, never pinned. The values come from the
[W2′ report](../reports/m5-lab02-w2p-2026-11-22.md) (PR #571; its "What step 9
needs from D" table) and the [W1′ report](../reports/m5-lab02-w1p-2026-11-22.md).
They were read from the reports only. No lab access was used, and no
`private/` directory was opened.

**Recorded values** (bound by `TestM5W2pRecordedValues`, which rebuilds the
report's rows from the installation; 57 one-value mutants in
`TestM5W2pRecordedValuesCatchMutations` each fail it):

| r4 field | W2′ value |
| --- | --- |
| `Name`, `Stage` | `m5-20261122`, `/opt/agents-cloud-lab/m5-teardown-20261122` (new: see below) |
| `Day`, `JournalFrom`–`JournalTo` | `2026-11-22`, `15:02:00`–`15:07:00` (around the command starts 15:02:41–15:06:07; `node-prepare` ended 15:06:09) |
| `CommandStarts` | `data-fs 15:02:41`, `route-account 15:03:06`, `cp-prepare 15:04:02`, `cp-start 15:04:23`, `node-prepare 15:06:07` |
| `ReceiptPrefixes` | the five full hashes `ab9579b2…`, `f17d2a7b…`, `a41bac2b…`, `e6b82cba…`, `cd753b51…`; `JournalPrefix` `""` (the M.0 line-sequence binding, as for W2) |
| `BootID` | `d7a1d856-0f6c-4926-9782-064907e41b68` (unchanged) |
| `ReservedNodeID` | `4f11d9de8b85b2f0cf620a6014facd66` |
| `DatabaseName`, `DatabaseRole` | `ac_m5_77b353e6872a`, `ac_m5_0e7cff70c615` (the CP account 987/987 is read from the `cp-prepare` receipt at plan, as before) |
| `ToolDir`, `TicketSource` | `/opt/agents-cloud-lab/m5-install-a2f00b25-20261122`, `…/node.ticket` |
| `ToolSHA256`, `ToolTestSHA256` | `a2f00b25…`, `43dc5494…` (the test is not on lab02; its rule stays `Optional`) |
| `ToolKeyMode`, `ToolKeySHA256` | `0400`, `ec30286e…` (W2′'s new key) |
| `CPUnitSHA256`, `ControlPlaneSHA256`, `VMCTLSHA256`, `NodeAgentSHA256` | `6178afe7…` (unchanged), `beef175e…`, `f9114147…`, `HELPER_A2` `c0ec99dc…` |
| `ServicePlanPrefix`, `AuthorizedKeyPrefix`, `FragmentSHA256` | `cfe6ff2e…` (the file hash, not `plan_sha256` `f1fa0103…`), `5ab055a0…`, `5be9bc98…` (= W2) |
| `SSHActive`, `RelayProjectPercent`, forwarding account | `true`, `50`, 999/988 (`m5Layout`, unchanged) |
| `Inputs` | A2 `release-m3-49a1a075-20261122`, B2 `release-m3-a10be53c-20261122`, `candidate-aXSTmFd4`, `release-v1.16.0-x86_64`. The first pair's releases stay on lab02 as evidence, and this installation does not bind them |
| `M5` lab filesystem | `/dev/loop1`, mount `62`, data XFS mount `46` on `253:16`, the image at `…/lab-m5-workspace-fs/workspace.xfs` of 68,719,476,736 B, label `ac-m5-ws`, `/dev/vdb` (the same numbers as W2: M-A freed them on this boot; the image is new) |
| `M5` candidate, kernel, Firecracker, jailer | unchanged (W2′'s `minimal-verify` pins equal W1's) |
| `M5.HelperA`, `M5.HelperB` | `HELPER_A2` `c0ec99dc…`, `HELPER_B2` `cc3de14f…` |
| `M5.HandoffToolSHA256`, `M5.DeliveryToolSHA256`, `M5.FaultState` | unchanged: `407fc408…`, `ec0c3532…`, `/opt/agents-cloud-lab/m5-g4-fault` |
| `M5.FaultSettled` | empty. M-A archived the first install's records, and W3′ starts `m5-g4-fault` empty |

**Pending until the W6 pin PR** (`M5.Pending`, each a stand-in; `plan` and
`apply` refuse first, as since #542):
- W3′: `M5.DeliveryStage` (F.0 re-seals the delivery stage: `…/m5-delivery-ec0c3532-<DAY_D>`), `M5.FaultCheckpoint`, `M5.FaultOwner` (F.2);
- W4: the seven handoff values;
- W5: `M5.Transition`, held at `m5RerunSuccessTransition`.

The first part of the W6 pin PR (23 November, while W5 ran) filled the W3′
and W4 values from the raw evidence ([checklist](#r4-pin-pr-checklist)
items 1, 2 and 5). Only `M5.Transition` is still pending, so `plan` and
`apply` still refuse. The payloads and `TEARDOWN_SHA` are unchanged.

**New name, stage and anchors.** The first install's `m5-20261120` anchors
and its stage `/opt/agents-cloud-lab/m5-teardown-20261120` were used by M-A,
and they are still on lab02. r4 never reuses an anchor, and a used stage is
never restaged (`teardown-stage.sh`). The W2′ installation's are therefore
`m5-20261122`: the anchors `/etc/.agents-cloud-recovery-m5-20261122`,
`/opt/…`, `/var/lib/…` and `/var/lib/agents-cloud/.recovery-m5-20261122`, and
the stage `/opt/agents-cloud-lab/m5-teardown-20261122`. This also meets the
[W6 binding](#w6-binding-checklist)'s rule that the W6 `Name` differs from
`m5-20261120`. The three G10 payloads named the M-A stage and anchors until
the [M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november)
PR moved them to these (its abandon binding of this install has nothing
pending). `TestM5PayloadsNameTheStageOnlyOncePinned` requires that the
payloads stay as pinned while both this installation and its abandon binding
are pending, and that they name the new stage and anchors otherwise.

**Transition counts.** The W2′ database is fresh, so it does not hold W3b's
checkpoint `bd04633b…` or its launched resume `1e58894a…`. The expected
success path is the M.0 table less those two rows: `checkpoints` **2**
(W3′'s source at E.4 and the successor at K.1) and `resume_attempts` **3**
(F.3, the I.4 admission and the K.1 resume). Every other count is the same.
`m5RerunSuccessTransition` holds this, and a test binds it to
`m5SuccessTransition`. The pin PR copies the observed counts, as before.

**Frozen copies.** `internal/m3teardown/testdata/install-m5-20261122/` holds
the bytes W2′ ran (the G3 tool `a2f00b25…` and its test `43dc5494…`) and the
unchanged handoff and delivery tools (`407fc408…`, `ec0c3532…`).
`TestM5InstallInputsAreFrozen` now compares the live files with this copy
**strictly**, byte for byte. The first install's copies in
`install-m5-20261121/` are history. They stay bound to `InstallM520261120`,
and they are compared with the new copy only inside #567's release-pin
regions (values and comments only in the tool's block).

**The r4 binary changes.** `CurrentM5` changed, so a binary built from this
PR is not `ac5440b3…` (the M-A pin). It is not pinned here: the W6 pin PR
rebuilds it twice from its own merge and fills `TEARDOWN_SHA`. #566 already
noted that a fresh r4 build from that day's base differs from `ac5440b3…`.
That is expected, and it is resolved the same way. Until then the payloads
refuse the new binary, because its hash is not `TEARDOWN_SHA`. A binary built
from this PR also plans nothing, because of the pending values.

**Tests.** `plan` and `apply` refuse first, with nothing written, for both
installations: while values are pending, and again with `Pending` emptied but
a stand-in left, the delivery stage included
(`TestM5UnpinnedRefusesAtPlanAndApply`). The command refuses `plan` of the
pending W2′ binding (`TestPlanRefusesPendingValues`). The root fixture suites
now run over `CurrentM5`'s names. 22 code mutants were all killed:
- `CurrentM5` back to the first install, its name or stage;
- a dropped pending entry, or a filled stand-in;
- the rerun counts;
- a copied settled record;
- the guard off;
- B2, the release-A input;
- changes to the first install's record;
- a byte of the live tool (release value, comment), its test, or a frozen copy;
- the README;
- a payload moved early;
- the checklist.

## Delivery revision before W4 (22 November): node daemon workers and the wrapper

**Why.** In W3′ ([report](../reports/m5-lab02-w3p-2026-11-22.md), PR #575)
the node daemon's own background workers executed F.4's retirement and F.5's
disposal, exactly once each, 4.4 s and 1–2 s after the CP admitted them. The
`deliver.sh` runs came after that and got `requested … is not pending`
(`tool_exit=1`, `node_receipt=absent`). The coordinator accepted both as
passes on product evidence. This section derives, from the code at `REV_S2`
`49a1a075`, which later delivery the daemon can also execute. It then sets
every delivery's pass on product state and names the journal lines that W3′
left unnamed. Where it and an earlier section disagree, this section wins
for W4–W6. Release `REV_S2` and the deliver payload, the wrapper and r4 are
unchanged. Only the G14 driver changes.

### Which deliveries the daemon can also execute

How the daemon finds work:
- **The daemon and a CLI run exclude each other.** Both take the node state
  directory's exclusive lock (`internal/nodeclient/client.go:302-304`).
  `checkpoint_transition_delivery.py` therefore stops the daemon before the
  CLI runs, and restores it afterwards.
- **The checkpoint worker** (`cmd/node-agent/main.go:450`,
  `RunCheckpointWorker`, `checkpoint.go:1159`) runs every 2 s and polls
  `/v1/nodes/checkpoints/next`. That endpoint offers only the states
  `discovering`, `suspending`, `resuming`, `cleaning`, `aborting`,
  `collecting` and `resume_retiring`, the last four first
  (`internal/machines/checkpoint_delivery.go:394`). The worker maps each to an
  ordinary phase. It has no transition phase (`checkpoint.go:685-720`).
- **The resume-disposal worker** (`main.go:462`,
  `checkpoint_resume_disposal_worker.go:77-93`) runs every 2 s and polls
  `resume-disposal-next`. That returns any disposal without a result
  (`machines/checkpoint_resume_disposal.go:294`).
- **The lifecycle loop** (`main.go:563`, every 30 s) works the local command
  inbox. `commands/next` adds a command only while the machine's observed
  state is `pending` (`machines/delivery.go:164`).

| Step | Delivery | Can the daemon execute it too? | Daemon first | Wrapper first | Pass |
| --- | --- | --- | --- | --- | --- |
| F.4 | `checkpoint-recovery-deliver PHASE=resume-retirement` | **yes**: admission sets `resume_retiring`, offered first, and the checkpoint worker executes it | the CLI fails `requested retirement is not pending` (`checkpoint_recovery_delivery.go:68-69`); `tool_exit=1`. Inside the ≈2 s before the daemon compacts its completed record (`checkpoint.go:1066`), the CLI finds it and prints a typed receipt (`:57-58`) | the CLI executes; the restored daemon finds the record completed and compacts it | [product rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute) |
| F.5 | `checkpoint-recovery-deliver PHASE=resume-disposal` | **yes**: the resume-disposal worker | `requested disposal is not pending` (`:82-83`), `tool_exit=1`; the typed receipt inside the same ≈2 s window (`checkpoint_resume_disposal_worker.go:32`) | as F.4 | product rule |
| H.2 | none: `checkpoint_transition_handoff.py` runs only `systemctl` | no CLI. Daemon B's workers start when the tool reopens admission (`checkpoint_transition_handoff.py:555`), and they execute any operation the CP still offers | — | — | H.2 as written, plus the new precondition (H.2 below) |
| I.2 | `checkpoint-transition-evidence` | **no**: a local helper call only, with no CP request (`cmd/node-agent/checkpoint_transition_evidence.go:68`) | — | read-only; nothing is left | the typed receipt (its `output.json` is the product output) |
| I.3 | `checkpoint-transition-accept` | **no**: only the CLI calls `transition-preparation-accept` | — | nothing local; a repeat before admission returns the same row (`machines/checkpoint_transition_preparation.go:291`) | typed receipt, and `observe-holds.sh` `TRANSITION-PREPARATIONS` shows the preparation with `node_accepted_at` set |
| I.4 | (CP admission, no delivery) | admission sets the checkpoint `transitioning` and the machine `resuming` (`checkpoint_transition_admission.go:178,185`). Neither `checkpoints/next` nor `commands/next` offers that | — | — | unchanged |
| I.5 | `checkpoint-transition-resume` | **no**: the v7 command first enters the node inbox through this CLI (`checkpoint_transition_resume.go:255`) | — | the restored daemon only re-sends an acknowledgement for a record that has a result | typed receipt, then J.1 and J.3 (product), and `TRANSITION-GRANTS` one row for the attempt |
| after G18 | the discard delivery | **no**: a canceled attempt is back to `resume_retryable`, which no worker polls | — | — | unchanged (`tool_exit=1` with exactly the `ErrTransitionCanceled` line) |
| K.1 | ordinary suspend and resume (vmctl) | **daemon only** (checkpoint worker); no wrapper | — | — | product, as written |
| K.2 | `checkpoint-transition-deliver PHASE=transition-collect` | **no execution**, but a side effect: the collect admission sets the old checkpoint to `collecting` without a `collect_command` (`machines/checkpoint_transition_collect.go:163`). `checkpoints/next` offers it first, and the worker refuses it locally (`invalid checkpoint delivery`, `checkpoint.go:718`) before it writes anything | — | as I.5: the restored daemon only re-sends the completion for a `transition-collect` record that has a result | typed receipt, and product (K.2 below) |
| K.3 | ordinary stop, then `checkpoint-transition-deliver PHASE=transition-cleanup` | the stop: **daemon only** (lifecycle loop). The cleanup: **no**: `transition_cleaning` is not offered (`checkpoint_transition_cleanup.go:195`) | — | as I.5, for a `transition-cleanup` record that has a result | typed receipt, and product (K.3 below) |
| W6 | r4 | **no node delivery**: steps 01/02 stop the units (`apply.go:606`), and the node is revoked before plan (exit 77, M5-H7) | — | — | unchanged |

So **only F.4 and F.5 race the daemon**, and both are done. For I.2, I.3,
I.5, K.2, K.3 and the discard delivery, a `requested … is not pending`
answer cannot come from the daemon. A wrapper result other than the step's
pass is a stop, as before.

**The one thing the daemon does finish** (review of #576). Before it polls
`checkpoints/next`, the checkpoint worker flushes the first local journal
record that holds a helper result but no CP acknowledgement, for every phase
(`checkpoint.go:1075-1086`, `result()` `:154-246`), including
`transition-resume`, `transition-collect` and `transition-cleanup`. For such a
record `flushTransitionResume`/`flushTransitionCollect`/`flushTransitionCleanup`
skip the helper call and only post `…-complete` (I.5 also re-reserves its
inbox entry). So when an I.5, K.2 or K.3 CLI executed on the helper but lost
its completion reply (a non-zero `tool_exit`), the restored daemon completes
the CP side within about 2 s. That is the CLI's single execution being
acknowledged, not a second one. The step is still its uncertain row, never a
pass: settle it from the CP state, which may already show the step completed,
and the node journal. A record without a result (intent or authority only) is
never flushed by a worker.

### Pass rule for a delivery the daemon can also execute

This applies to F.4 and F.5, and to any later window that reruns them. The
wrapper's outcome must be exactly one of:

1. **A typed receipt**: `tool_exit=0`, `delivery_pass=true`,
   `node_receipt=typed`. The CLI either executed the operation or found the
   daemon's completed record.
2. **The W3′ form**, and nothing else: `tool_exit=1`,
   `receipt_stage=restored`, `daemon_restored=true`, `command_exit=1`,
   `command_result=exit-code`, `node_receipt=absent`, `delivery_pass=false`,
   an empty `output.json` (`e3b0c442…`), and `error.txt` exactly one line:
   - F.4: `node agent failed: requested retirement is not pending`
     (`65d1faf5…`);
   - F.5: `node agent failed: requested disposal is not pending`
     (`383513e7…`).

   The helper `MainPID` must be unchanged and the node unit active with
   `NRestarts=0`.

In both cases the pass is **product state**. Read it after the wrapper, with
`observe-holds.sh`, `observe-ownership.sh` and `vmctl user checkpoint`:
- **F.4:**
  - `RETIREMENTS`: the retirement `completed` `t`;
  - `RETIREMENT-EXECUTIONS`: exactly one row (sequence 1);
  - ownership version 2, `resume_retryable`, one more retired attempt (the
    resume op);
  - the machine `suspended`/`suspended`;
  - the checkpoint `resume_retryable`, with its `resume_retirement_receipt`.
- **F.5:**
  - `DISPOSALS`: the disposal `completed` `t`;
  - `DISPOSAL-EXECUTIONS`: exactly one row;
  - the attempt copy released from the checkpoint reservation (W3′:
    10,944 → 7,296 MiB), with the checkpoint still held;
  - no copy-release, transition or cancellation row;
  - the machine `suspended`/`suspended`.

Any other wrapper outcome is the stop row "F.4/F.5 delivery uncertain". So
is a W3′ form whose product state is not exactly this: for example no
execution row, two rows, or the operation still incomplete.

### The G14 driver (changed; needs a pins PR)

The driver's preflight required both `w3_delivery_outputs` to be passing
deliveries (`tool_exit=0`, `delivery_pass=true`). W3′'s two outputs would
have stopped `check` and `run` at `refused: W3 delivery output … is not a
measured passing delivery` (exit 2, nothing sent), so W5 could not start.

The driver now also accepts the exact W3′ form above:
- `w3_delivery_form`, with each printed file's SHA-256 checked;
- the same `printed_file` parser that reads `output.json`.

What it records:
- the wall time, as before;
- `w3_delivery_forms` in the go record (`steps/01-preflight.json`).

What a not-pending output measures:
- It measures the wrapper's own cost: daemon stop, a CLI that refuses,
  daemon restore with its 2 s settle. W3′ took 3,255 ms and 3,206 ms. It does
  not include a CLI that worked, so it can understate I.2 and I.3.
- That is safe. The delivery cost is the larger of this estimate and every
  chain delivery measured so far. So the I.4 and I.5 gates use I.2's and
  I.3's real wall times, and an understatement can only stop the chain at a
  step boundary before the admission (`before_admission`, exit 3, a new
  preparation after review).
- The 10-minute go/no-go (`3 × max + launch_allowance_s ≤ 600 s`) is then
  dominated by `launch_allowance_s`.

The driver's chain steps are unchanged:
- No worker can execute I.2, I.3 or I.5. A `tool_exit=1` there is still
  `delivery_uncertain`/`launch_uncertain` (`Driver.deliver`), which is
  correct.
- The driver checks only the wrapper receipt and the CLI's `output.json`. The
  product checks after the chain are J.1, J.3, and the I.3/I.5 rows in the
  table above, which the report records from `observe-holds.sh`.

Pins:
- `m5_transition_chain.py` and `test_m5_transition_chain.py` are
  `<pinned at merge>`, listed in `test_m5_g11b_pins.py` `AWAITING_PINS`.
- After this merge, a pins PR:
  - fills both rows from the merged bytes;
  - changes their `G11B_FILES` merge to this PR's merge;
  - names that merge in the G14 gap row;
  - empties `AWAITING_PINS`.
- No window starts before that pins PR merges.
- **Filled:** the pins PR after #576 (merged `91c85830`, final head
  `0c5b6ca8`, whose bytes equal the merge's) pins `m5_transition_chain.py`
  `4867c289…` and `test_m5_transition_chain.py` `2f5f2084…`, names `91c85830`
  in the G14 and G11b gap rows and empties `AWAITING_PINS`. The driver's
  embedded `DELIVER_SHA256` (`7e20b288…`) and `OBSERVE_QUALIFICATION_SHA256`
  (`f3be11b7…`) are unchanged and still equal their rows.
- These are unchanged, so nothing on lab02 is re-staged and r4's
  `DeliveryToolSHA256` stays `ec0c3532…`:
  - `deliver.sh` (`DELIVER_SHA256` `7e20b288…`);
  - `checkpoint_transition_delivery.py` (`DT` `ec0c3532…`, sealed on lab02);
  - the handoff tool and its payloads;
  - the G18 rows.

### H.2: nothing may be pending when daemon B starts

The handoff restarts the node daemon on release B, and its workers execute
whatever the CP offers. So H.2's precondition adds a read-only
`observe-holds.sh` right before the handoff:
- `RETIREMENTS` and `DISPOSALS`: every row `completed` `t`;
- `CHECKPOINTS`: the checkpoint `resume_retryable`, no other checkpoint row
  in `discovering`, `suspending`, `resuming`, `cleaning`, `aborting`,
  `collecting` or `resume_retiring`;
- `TRANSITION-PREPARATIONS` and `TRANSITION-ATTEMPTS` empty.

Anything else stops before H.2 (read-only; nothing to settle). W3′ left
exactly this state ([state left](../reports/m5-lab02-w3p-2026-11-22.md#state-left)).

### Journal lines named for W4–W6

These extend the [REV_S2 node journal rule](#rev_s2-node-journal-rule).

**How the lines are printed.** All reconciliation lines come from one print
(`main.go:575`, `Runtime reconciliation incomplete; retaining durable work
for the next iteration: <err>`). `<err>` is the `errors.Join` of the tick's
failures (`lifecycle.go:134,145`):
- journald puts the first failure on the prefixed line and each later one on
  its own line;
- assignment failures carry `assignment <id>: `;
- the rotating recovery probe's failure has no prefix.

`RESUME_OP` is the W3′ resume `cc7e8370a61df573b77ad7d69c41e599` and
`SOURCE_OP` is the source owner `ccd2c3b795065d4e6451f4b39a2eea8e`.

| Message | Emitted by | Expected when | Not expected (stop) |
| --- | --- | --- | --- |
| `assignment <RESUME_OP>: checkpoint resume requires dedicated authority` | lifecycle `start` path for the machine's current op, desired `running`. The helper lookup answers 200 not-found, because helper A2 still held the exited source session, so the loop refuses a v5–v7 resume locally (`runtime.go:78-79`). It sends nothing and writes nothing | **only** while the resume is claimed (`resume_claimed`/`resume_retiring`, F.3 → F.4) on the helper process that suspended the source | from F.4's retirement on. The retirement drops the session (`checkpoint_resume_retirement_linux.go:419`) and the CP sets desired `suspended` (`machines/checkpoint_resume_retirement.go:240`), so in W4–W6 this line never names `RESUME_OP` |
| `assignment <RESUME_OP>: helper probe rejected` | the lifecycle lookup of the retired resume op: alias kept, no session, `Inspect` recovery-required, lookup 409 (`localhelper/runtime.go:342-344`, `client.go:88-89`) | from F.4 on, every lifecycle tick (about 30 s), through F.5, W4 (helper B also has the alias and no session), and W5 until I.5's successor session is live. After I.5 it stops (traced in the #576 review): with a live session, `Inspect` of another op reads only the owner's history (`hostruntime/persistent.go:229-231,303-315`), which has no record of the never-launched resume, so the lookup answers 200 not-found, and the CP's desired state for a non-current op is `superseded` (`machines/desired.go:49`), which the loop skips. It may return during K.1 (next row) and after K.3 ends the session; record it | for any op other than `RESUME_OP` and, per the REV_S2 rule, `SOURCE_OP`, outside K.1 |
| `control-plane request failed` (bare line) | the rotating v5 recovery probe `observeFailedCheckpoint` (`checkpoint_recovery_probe.go:35-91`; rotation `:96-112`). Its helper `Inspect` of `RESUME_OP` fails, so it asks the CP for read-only recovery authority, and the CP refuses: 409 while the checkpoint is not `running`, 403 once I.4 moves `resume_operation_id` to the transition. `RequestError` prints only this text (`rotation.go:28`). On a 409 the node next asks for a refusal probe (`checkpoint_recovery_probe.go:61-62`), which the CP also refuses outside `resuming` (`machines/checkpoint_prelaunch.go:20-22,52-55,64`); either refusal prints this bare line | from F.4 on, while the v5 command stays in the node inbox (never pruned), until the node stops at W6's revocation: every tick while `RESUME_OP` is the only v5 command in the inbox (all of W4, W5 until K.1). K.1's ordinary resume adds a second v5 command, so after it the probe alternates and the line appears about every other tick (`K1_RESUME_OP` answers `Inspect` while it runs, and prints the same line while its `Inspect` fails, during K.1's resume and after K.3). Record the pattern; a gap is not a stop. Read-only: a refused probe stores nothing (`machines/checkpoint_prelaunch.go:84`) | before F.4 (W3′: that slot printed `helper probe rejected`) |

Transition and successor lines:
- **`assignment <TRANSITION_OP>: checkpoint resume requires dedicated authority`
  is not expected.** The v7 command reaches the inbox only through I.5's CLI,
  while the daemon is stopped, and after a passing launch the lookup finds
  the successor. Seen after I.5, it means the lifecycle lookup finds no
  runtime: stop before J and report it, with J.1's `observe-runtime.sh`.
- **K.1 (added in the #576 review): lookup lines for the machine's ops are
  expected from the successor suspend request until the K.1 resume is
  `running`.** They are recorded, not a stop, when K.1 passes on product
  state. During K.1 the daemon's checkpoint worker runs the ordinary suspend
  and resume, while the lifecycle tick (about 30 s, not serialized with them:
  `prepareCheckpointResume` holds `lifecycleMu` only for the inbox write,
  `checkpoint_lifecycle.go:28-29`) still looks up every inbox op. So:
  - `assignment <op>: helper probe rejected` for any of `SOURCE_OP`,
    `RESUME_OP`, `TRANSITION_OP` and `K1_RESUME_OP`. `PersistentFleet.Inspect`
    answers `ErrBusy` while the owner's checkpoint-activity gate is held by
    the suspend or the resume (`hostruntime/fleet.go:653-659`), the helper
    lookup turns that into 409 (`localhelper/runtime.go:342-344`) and the
    client into this line (`localhelper/client.go:89`). Between the suspend
    and the resume no session is live, so a non-current op's `Inspect` is
    recovery-required as before I.5.
  - `assignment <K1_RESUME_OP>: checkpoint resume requires dedicated
    authority`. The K.1 resume command enters the inbox before the helper
    writes its fleet alias (`hostruntime/fleet_checkpoint.go:237`), so a tick
    in that gap gets a 200 not-found lookup and the same local v5 refusal as
    W3′ (`runtime.go:78-79`).
  - the bare `control-plane request failed` for `K1_RESUME_OP` (the table).

  Once the K.1 resume is `running`, these lines for `TRANSITION_OP` or
  `K1_RESUME_OP` are a deviation again, as the REV_S2 rule says.
- **K.2: `Checkpoint reconciliation incomplete; retaining exact durable
  operation for retry` is expected.** It repeats every 2 s from the collect
  admission until K.2's delivery completes, because of the `collecting` side
  effect (table). It writes nothing, but it blocks every other
  `checkpoints/next` operation on the node, so **send no ordinary suspend,
  resume or other checkpoint operation between K.2's admission and its
  delivery**. K.2 runs right after its command hash. After K.2 (the
  checkpoint `retired`) the line must stop. Two or more of these
  lines in an `observe-state.sh` tail taken at least 60 s after K.2's
  delivery is a stop.
- **K.3: `assignment <K1_RESUME_OP>: missing desired deletion operation`
  may appear.** The cleanup request sets desired `deleted` without a delete
  operation, and the lifecycle loop returns this error, read-only
  (`lifecycle.go:184`), if it gets that far for the current command.
  Whether it does after the stop record (`:253`) is not determined from the
  code. Record it; it is not a stop. K.3's pass is product state.

Everything else follows the REV_S2 rule: another message, or a line for any
other assignment, is a deviation at every step.

### The `fleet_source`/`busy` resume event (W3′ 16:38:47Z)

- **Where it comes from.**
  - `PersistentFleet.resume` sets stage `fleet_source` and refuses with
    `ErrBusy` when the source owner's in-memory checkpoint-activity gate is
    held (`internal/hostruntime/fleet_checkpoint.go:179-187`).
  - `checkpointSourceLocked` in the same range returns no busy, so the
    report's attribution is right.
  - `probe=none` means the event carries no `probe` field. Only stage
    `network_probe` sets one
    (`internal/localhelper/checkpoint_resume_diagnostic.go:12-28`).
- **Who holds that gate.**
  - Checkpoint operations take it (`beginCheckpointLocked`): discovery,
    suspend, resume itself, collect, cleanup and shutdown.
  - Recovery observations take it too
    (`beginRecoveryObservationLocked`,
    `checkpoint_recovery_probe_manager.go:147`): the recovery probe, and
    every pre-launch call through `checkpointPrelaunchManager`
    (`checkpoint_abort_manager.go:281`), including the refusal probe
    `ProbeCheckpointResumeRefusal`, abort, retirement and disposal.
  - Lookups (`Inspect`, `LookupSuspended`, `LookupResume`) only test the
    gate. The qualification lane, provenance capture and heartbeat never
    touch it.
- **Most plausible holder: the lifecycle tick's refusal probe.** Not proven.
  - While the attempt was claimed, the rotating probe's recovery request was
    refused with 409 (not `running`).
  - The node then asked for a refusal probe, which the CP issues for a
    `resuming` checkpoint (`machines/checkpoint_prelaunch.go:20-27,64`).
  - The helper's `ProbeCheckpointResumeRefusal` holds the gate while it
    inspects the disk.
  - It runs on the lifecycle goroutine. The checkpoint worker's redelivery
    normally waits for it on `lifecycleMu` (`checkpoint_lifecycle.go:29`). A
    `fleet_source` busy needs the probe to take the gate in the short gap
    after the worker released `lifecycleMu`, which fits a single event.
- **Harmless.**
  - The refusal comes before `LookupResume`, the alias write (`:237`), the
    worker's own gate (`:244`) and the claim, so nothing was written, copied
    or launched.
  - The node kept the delivery's intent and redelivered about 2 s later. The
    following events are `manager_claim`/`recovery_required` again, as W3′
    shows.
- **Guidance.**
  - **Before I.5** no resume is delivered: the checkpoint is
    `resume_retryable`. So `observe-runtime.sh` lists no helper resume event
    dated after W3′'s last one (16:39:38.58Z, `manager_claim`) in W4 and W5
    until I.5. Any later one is a stop: report it.
  - Judge by the event time, not the count. The payload reads the last
    20,000 lines of the helper unit's journal for the boot (`journalctl -u
    … -b -n 20000`), so older events can roll out of the window. H.2's
    restart keeps the unit name, so helper A2's events stay in it.
  - **At K.1**, one or more `fleet_source`/`busy` events for the ordinary
    resume are recorded, not a stop, if the same resume operation then
    reaches `running` (K.1's pass) within 2 minutes. They are the daemon's
    own 2 s redelivery, and the operator sends nothing.
  - **Stop at K.1** on a `recovery_required` at any stage, or on a busy at
    any other stage, as K.1 already says.

### r4 and W6: the two restored runs need no change

`runs/retire/` and `runs/dispose/` (each with `receipt.json`
`stage=restored`, the CLI's exit 1, an empty `output.json` and a one-line
`error.txt`), with their `*.delivery.json` and `*.deliver.stdout|stderr`
siblings, are accepted by r4 as they are:
- **What r4 checks.** Its delivery-stage check
  (`internal/m3teardown/m5_plan.go:533-568`, `m5CheckStage`) binds only:
  - root ownership and no group or world write, for every path;
  - the four fixed paths: the stage `0700`, the wrapper `0400` at
    `DeliveryToolSHA256`, `inputs/` `0700` and `runs/` `0700`;
  - that nothing lies outside `inputs/` and `runs/`.
- **What it does not read:** run names, receipts and their content.
  `checkpoint_transition_delivery.py` writes every run file root `0600` in a
  `0700` directory (`:352-356`, `:80-93`), and `deliver.sh` runs under
  `umask 077`.
- **Where execution is bound:** in the database counts
  (`m5RerunSuccessTransition`: `ResumeRetirements 1`, `ResumeDisposals 1`,
  every row complete, `transitionSettled`, `m5_host.go:81`). They count one
  retirement and one disposal row however each was executed.

What the W6 pin PR does:
- **No r4 rule change.** Its checklist item 1 fills `M5.DeliveryStage` as
  written.
- **The PR text records** that `runs/` holds these two restored exit-1 runs,
  from the W3′ report.
- **If a later review wants r4 to bind the delivery outcome**, the minimal
  change is a new case in `m5CheckStage`, a rule change for its own PR. For
  each `runs/<W>/receipt.json` it would require:
  - a strict decode, `version` 1, `stage` `restored`, `daemon_restored`;
  - `cli_exit` `{ExecMainCode 1, ExecMainStatus 0, Result success}`, or, for
    `W` ∈ {`retire`, `dispose`} only, `ExecMainStatus 1` / `Result
    exit-code` with an empty `output.json` and `error.txt` byte-equal to the
    step's line above;
  - the receipt's output hashes equal to the files.

  This revision does not propose it.

### Validation

- **Code.** Read at `49a1a075` for:
  - `cmd/node-agent/main.go` (worker setup);
  - `internal/nodeclient`: `checkpoint.go`,
    `checkpoint_resume_disposal_worker.go`,
    `checkpoint_recovery_delivery.go`, `checkpoint_transition_*.go`,
    `lifecycle.go`, `runtime.go`, `checkpoint_recovery_probe.go`,
    `rotation.go`;
  - `internal/machines`: `checkpoint_delivery.go`, `delivery.go`,
    `checkpoint_transition_{admission,collect,cleanup,preparation}.go`,
    `checkpoint_resume_retirement.go`, `checkpoint_prelaunch.go`;
  - `internal/hostruntime`: `fleet_checkpoint.go`,
    `checkpoint_recovery_probe_manager.go`;
  - r4 at the integration tip.
- **Not observed in the lab.** The K.2 `collecting` side effect was found by
  reading the code; no test covers it.
- **Driver tests.** `test_m5_transition_chain.py` (66 tests after the #576
  review, `python3 -I`) adds:
  - the W3′ form as a measured input (`check` and `run`, with the forms
    recorded);
  - the real W3′ `error.txt` hashes;
  - the node CLI's message source;
  - thirteen refused variants: exit, pass flag, receipt, stage, daemon,
    CLI exit, result, wall time, an error byte, missing `error.txt`, a
    wrong `output.json` hash, a non-empty stdout and another CLI error;
  - (review) the node CLI's three other `requested … is not pending`
    refusals are refused too, and the form is read only in
    `recorded_inputs`. A chain delivery in the W3′ form stays `uncertain` in
    `Driver.deliver` (`tool_exit=1` is neither pass nor the exit-4 failure).
- **Mutants.** Four predicate mutants were all killed: the empty-stdout
  check, the error-line check, the `daemon_restored` field, and the
  empty-file hash. The #576 review killed 18 more: each of the seven `want`
  fields dropped, a non-empty stdout or any error accepted, a swallowed hash
  failure, the empty file hashed as a newline, the wall-time check dropped,
  the preflight check bypassed, the forms not recorded, the error line
  without its newline, the `node_receipt=` boundary dropped, a pass on
  `tool_exit` alone, and `tool_exit` 4 accepted as the W3′ form.

## Re-freeze revision (23 November): REV_S3 after the preflight-digest fix

**Why.** W5 stopped at I.2 twice on the W2′ install
([W5 report](../reports/m5-lab02-w5-2026-11-23.md), PR #582). The cause is
confirmed in the [design note](../m5-transition-preflight-digest.md) (PR #583,
merged `40479151`):
- the W4 handoff re-pins `preflight.json`'s node-agent artifact from A2 to B2;
- the helper hashes the whole installed config into
  `HostGeneration.PreflightPolicySHA256`;
- `ValidateCheckpointTransitionDiff` requires that digest to be equal.

The user chose **(b′)**, the self-relative digest (preimage version 2). A
node-agent pin that is exactly the running helper's own release is hashed as
`self`, and every other pin is hashed literally. PR #587 implements it
(in review; head `aa73e139` at this section's review, based on `40479151`).
The validator, the CP, the node CLI, the launch check and `reboot_v3` stay
unchanged.

**A second product fix is in `REV_S3` (coordinator, 23 November): the
renewal fix.** M-B attempt 1 found the W2′ node agent `failed/failed`. The
read-only diagnosis (PR #594, `docs/m5-node-renewal-crash.md`) points to a
product defect in `node-agent run`: a clean but failed renewal smoke receipt
is fatal (`qualification smoke failed; retained receipt requires recovery`),
every restart exits the same way, and systemd's start limit stops the unit.
Any REV_S2 node agent can hit it on any renewal (about 100 a day), so W4″/W5″
could too. The fix makes that refusal non-fatal (`QualificationDeferred`:
heartbeats, reconciliation and the revocation exit keep running while
readiness is withheld). It is a separate, reviewed product PR, named here
**the renewal fix**, and `REV_S3` waits for it as it waits for #587.

The W2′ source capture of checkpoint `c7fdb796…` binds the v1 digest forever,
so (b′) cannot finish on that install. The re-run is a fresh install from a
release built after both fixes. This section is the plan for that third pass:

| Item | Name used here |
| --- | --- |
| Windows | W1″–W5″ (file and directory names use `pp`, e.g. `m5-lab02-w1pp-<DAY>`) |
| Revisions | `REV_S3`, `REV_T3` |
| Releases | A3, B3 |
| Helpers | `HELPER_A3`, `HELPER_B3` |

**Status: preparation only.** Nothing here has run, and every `<…>` value is
filled by the step that produces it. Where this section and an earlier one
disagree, this section wins from the REV_S3 freeze to the final purge. That
includes the [REV_S2 re-freeze revision](#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix),
which stays as the record of the second pass.

### REV_S3 order and dependencies

Steps 0 and 0b run in parallel with steps 1–7. They must be finished before
step 8 (W2″).

| # | Step | Redo or reuse | Depends on | Wall time (estimate) |
| --- | --- | --- | --- | --- |
| 0 | **M-B** abandon teardown of the W2′ install ([M-B](#m-b-abandon-teardown-of-the-w5-stuck-w2-installation-r4-abandon-mode-w5-i2-23-november)). **Attempt 1 stopped at M-B.1** (node unit `failed/failed`, `NRestarts=6`, [report](../reports/m5-lab02-mb-2026-11-23.md)). Attempt 2 follows the [M-B attempt-2 route](#m-b-attempt-2-route-step-0) below: PR #594's `node-journal.sh` once, then the coordinator's decision, and starts again at M-B.1. REV_S3 does not gate M-B (M-B.0 item 4). [Node unit failure](#node-unit-failure-during-a-window) applies to every attempt | first run (attempt 2) | #594 and its pins PR merged; the coordinator's route decision; the M-B r4 pin `c3e863d2…` unless route 3 re-pins it | #594 review + pins 0.5 d; the journal send 15 min (done 23 November, PR #599); the reviewed `reset-failed`/`start` payload `node-unit-restart.sh` + pins 2–3 h; the M-B window 45–60 min |
| 0b | **m-b purge**, after M-B.7 passed ([plan](#m5-h9-for-m-b-the-m-b-purge-binding-plan)). The binding PR (`MB`, `Teardowns = {MA, MB, W6}`, the `w6` row re-pointed to the REV_S3 install), then a pins PR (`lab-m5-purge` built twice, new `PURGE_SHA`), then **part L** (`TEARDOWN=m-b`, one run). **Part M** (`m5-lab02-install-20261122/private`) comes after W2″'s D, not before: see below | new | 0 | binding 2–3 h, pins 1 h, part L 30 min, part M 15 min |
| 1 | **The (b′) fix**: PR #587 merges after its independent review. Before the G12 delta approves (step 3), its "still missing" full `internal/hostruntime` run must be recorded. That is base (`REV_S2` or #583's merge) against the branch, to completion, with FAIL/SKIP lists identical by name except #587's own tests. It belongs in #587's body or in the delta addendum | new (separate delegate) | — | review 0.5 d; the full run about 3 h on the lab-host runner (gate open only) |
| 1a | **The renewal fix** (coordinator, 23 November): a separate product PR from #594's diagnosis that makes a failed renewal smoke receipt (and the other "retained progress requires recovery" refusals of `node-agent run`) non-fatal, wrapped in `QualificationDeferred`, so heartbeats, reconciliation and the revocation exit keep running while readiness stays withheld until `node-agent qualification-recover`. It merges after its independent review, with a test that drives `run`/`Heartbeat` through a failed receipt and survives it. Before the G12 delta approves, a full `internal/nodeclient` and `cmd/node-agent` run, base against branch, is recorded as in step 1. It does not wait for #594's lab send: the code defect stands whatever H1–H5 the journal confirms, and the send only says whether lab02 hit it | new (separate delegate) | — | write + review 0.5–1 d, in parallel with step 1 |
| 1b | **REV_S3 G5 change**: the [preflight digest print](#rev_s3-g5-change-the-preflight-digest-print). It is a lab payload, not a release source, so it does not gate the freeze. It must merge before step 6's pins PR, which also pins it | new | — | 2–3 h incl. review |
| 2 | **Freeze `REV_S3`**: the `codex/network-retention-integration` tip right after **both** #587 and the renewal fix have merged (whichever merges second), recorded as a full SHA. #557 and #577 are already in it. Checks: `git merge-base --is-ancestor 49a1a075 <REV_S3>`, `git merge-base --is-ancestor <#587 merge> <REV_S3>` and `git merge-base --is-ancestor <renewal fix merge> <REV_S3>`. Anything merged later is not in `REV_S3`; #591 is held until after the freeze | new | 1, 1a | 10 min |
| 3 | **G12 delta review `REV_S2..REV_S3`**: a dated addendum to [m5-rev-s-review.md](m5-rev-s-review.md), not a rewrite. The `REV_S` review and the `REV_S2` addendum carry over, because `49a1a075` is an ancestor. Scope: every commit in `git log 49a1a075..<REV_S3>` that changes a release binary's sources: #557, #577, #587 and the renewal fix. See [what the delta covers](#what-the-g12-delta-reviews) | new, delta only | 2 (and the full runs of steps 1 and 1a) | 5–7 h (larger than REV_S2's: #557 and #577 changed `internal/hostruntime`, and the renewal fix changes `internal/nodeclient`) |
| 4 | **G9 `REV_T3`**: one commit on `REV_S3` adding exactly `cmd/node-agent/build_marker.go` and `build_marker_test.go`, the blobs `9d289932…` and `a8a1cbe7…` (byte-identical to `REV_T`/`REV_T2`). Check: `diff <(git diff <REV_S3> <REV_T3>) <(git diff 49a1a075 a10be53c)` prints nothing. It is a DO-NOT-MERGE PR like #511 and #559. The audit is a **new dated file**, `docs/runbooks/m5-helper-pair-audit-rev-s3.md`, in the form of [m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md) (A3.1 revisions, A3.2 cold reproduction twice on the lab host, `HELPER_A3`/`HELPER_B3`, the marker-only diff), with a new `audit_evidence_sha256` (the file's SHA-256 at its commit). The REV_S2 audit stays byte-identical at `baeb7650…`, because W1′–W5 and `test_m5_lab02_install.py` (until step 6) bind it | redo (marker reused byte for byte; every hash new) | 2 (in parallel with 3) | 2–3 h incl. review |
| 5 | **M5-H2** by the coordinator, under the 2026-11-22 delegation: `REV_T3`, the REV_S3 audit and its `audit_evidence_sha256`. The W5″ I.1 policy uses this value. Never `baeb7650…` or `ee2eec9e…` | redo | 3, 4 | minutes |
| 6 | **W1″**: B.2 on the Mac builds and signs A3 (`REV_S3`) and B3 (`REV_T3`). It also rebuilds `vmctl-darwin` from `REV_S3`: `vmctl` changes, so a new `RA`/`V`. C.2 verifies both releases on lab02 as `release-m3-<REV_S3_8>-<DAY1>` and `release-m3-<REV_T3_8>-<DAY1>`. The W1″ report records the five-row table of [W1″ release bindings](#w1-release-bindings), `manifest_cmp=0`, and the [guest-agent reuse check](#what-is-reused-and-the-checks-that-allow-it-rev_s3). A mismatch stops the run before step 6b. **C.2 runs after M-B.7, or before M-B.4's plan, never in between** (see [why](#when-w1-c2-may-run-relative-to-m-b)). B.2 needs no lab and may run as soon as step 5 is done | redo B.2/C.2; B.3 only if the guest agent changed | 5; C.2 also 0 | 1–1.5 h (B.3 adds 30–45 min) |
| 6b | **Step-7-style value re-pins**: see [REV_S3 value re-pins](#rev_s3-value-re-pins). The PR changes the G3 tool's release block, its test and `TestM5InstallInputsAreFrozen`; its pins PR fills `TOOL_SHA` and the G3 rows, together with step 1b's G5 and driver rows | redo | 6, 1b | 2–3 h incl. review, pins 1 h |
| 7 | **Gate before W2″** (no lab action). All of these hold: M-B.7 passed; m-b part L passed; the boot is still `d7a1d856…` (or a reboot was reviewed); step 6b's pins PR merged | — | 0, 0b (part L), 6b | — |
| 8 | **W2″** fresh install (D) from A3 with the new `TOOL_SHA`. A.P runs first: M-B frees the 64 GiB image. New day `DAY2`, which differs from `20261120` and `20261122`. New evidence directory `m5-lab02-install-<DAY2>` with its own key, sessions and ticket. The node is Ready at D.7. [REV_S3 time bound](#rev_s3-time-bound) | redo | 7 | 1 h |
| 8b | **m-b part M** on the Mac, after W2″'s D.8. The M5-H9(c) precondition ([part M](#part-m-mac-separate-after-part-l-passed)) requires that the reinstall has started from fresh keys and sessions in its own `$I` | new | 8 | 15 min |
| 9 | **r4 installation binding** for the W2″ install (the binding the M-C abandon teardown uses; REV_S4 re-freeze, #785), in the [REV_S2 step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november) form. It adds `InstallM5<DAY2>` = `CurrentM5` with name and stage `m5-<DAY2>`, and new frozen copies `internal/m3teardown/testdata/install-m5-<DAY2>/` (the G3 tool at the new `TOOL_SHA` and its test, `HT` `407fc408…`, `DT` `ec0c3532…`). The W3″–W5″ values stay pending. `InstallM520261122` and `InstallM5W5Abandon` stay as records. It merges **after M-B is applied**: changing `CurrentM5` changes the r4 binary. If M-B took route 3 (an r4 revision), rebase on that pins PR. **Drafted 27 November** ([REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)): M-B was applied on 23 November ([report](../reports/m5-lab02-mb3-2026-11-23.md)) by attempt 3, which took route 3: the r4 dead node form (#607, pins PR #612 at `0762d7bc`, `TEARDOWN_SHA` `7b36a639…`). Step 9 is based on a tip that contains #612 | new | 8, 0 | 2–3 h incl. review (in parallel with W3″) |
| 10 | **W3″** (E–G: E.1–E.4, F.0–F.5, G). F.0 re-seals the delivery stage `m5-delivery-ec0c3532-<DAY_D″>` with `NODE_UNIT_A3`. E.4 records the source capture's digest ([preflight print](#rev_s3-g5-change-the-preflight-digest-print)). The F.3 clear gate, the capture-store check before F.4, and the daemon-versus-wrapper pass rule for F.4/F.5 all apply, as listed in [what carries over](#what-carries-over-from-rev_s2) | redo in full | 8 (and 1b's pins) | 1.5–2.5 h |
| 11 | **W4″** (H: handoff A3 → B3). The handoff tool (`HT` `407fc408…`, unchanged) still re-pins `preflight.json`'s node-agent artifact to `releases/<HELPER_B3>/node-agent`. Under (b′) that pin is B3's self pin, so the digest stays the same. **New H.3 pass condition:** the [digest equality](#w5-precondition-preflight-digest-equality-before-i2) on the first B3 capture. If it is not equal, stop before W5″ | redo | 10 | 1 h |
| 12 | **W5″** (I–K). I.1 is a new policy A3 → B3 with the REV_S3 audit hash. **New precondition before I.2:** [digest equality](#w5-precondition-preflight-digest-equality-before-i2), read-only. Then the G14 driver (I.2–I.5), J and K | redo | 11 | 1.5–2 h |
| 13 | **W6 r4 pin PR**: the W3″, W4″ and W5″ values from raw evidence ([checklist](#r4-pin-pr-checklist)), `M5.Transition` from W5″'s counts, r4 rebuilt twice from the merge, `TEARDOWN_SHA` and the G10 rows | new | 12, 9 | 2–3 h |
| 14 | **W6** (M.1–M.6, the success path) on `InstallM5<DAY2>`, with the [W6 decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9) | first run | 13 | 1 h |
| 15 | **Final purge**: the [W6 binding](#w6-binding-checklist) PR from the W6 receipt, `PURGE_SHA` pins, part L (`TEARDOWN=w6`), then part M (`m5-lab02-install-<DAY2>/private`) | new | 14 | 2–3 h plus two short runs |

**Superseded from W3″ (step 10) on** by the [REV_S4 re-freeze revision](#re-freeze-revision-27-november-rev_s4-after-the-snapshot-create-fix) (in force from its merge in #785), after W3″ stopped at E.4 on 27 November.

#### M-B attempt-2 route (step 0)

Set by the coordinator on 23 November. Nothing in it is automatic: every
lab02 change is a reviewed, pinned payload, and the route choice is the
coordinator's decision, recorded verbatim in the M-B report.

| # | Action | Pass, or what it decides |
| --- | --- | --- |
| R1 | **Route 1: diagnose read-only.** After PR #594 (`scripts/lab/m5_lab02/node-journal.sh`, `docs/m5-node-renewal-crash.md`) and its pins PR have merged, send `node-journal.sh` **once**, as #594's runbook section says, with `SINCE=2026-11-23T09:55:00Z UNTIL=2026-11-23T10:25:00Z CHALLENGE=0aff1a8ecdc974dc8bfbc91b2cd375bd`. The window can be attempt 2's M-B.1 | QGA exit 0 and `complete=yes`. #594's §5 table maps the output to H1–H5. Never act on the output in the same send |
| R2 | **Coordinator decision row (not automatic).** If the output confirms **H1** (`agent_failed … qualification smoke failed; retained receipt requires recovery`, the start-limit line `Start request repeated too quickly` with the unit `failed/failed` `Result=exit-code` `NRestarts=6`, `receipt … success=no`; systemd keeps `exit-code` when an automatic restart hits the start limit, so `start-limit-hit` is not expected; corrected by coordinator decision after the [node-journal report](../reports/m5-lab02-node-journal-2026-11-23.md), which observed exactly this) **and** challenge `0aff1a8e…` has expired (it expired at 10:17:44Z), the coordinator-chosen route is route 2: a **reviewed** payload runs `systemctl reset-failed agents-cloud-node.service` and `systemctl start agents-cloud-node.service`, once, and prints the unit state. Under H1 the agent checks the expiry before the retained receipt (`qualification.go:204` before `:224`), so it should stay up, deferred | the coordinator's written choice, quoted in the report. Any other hypothesis, `complete=no`, or a challenge that is not expired: no route 2; escalate (route 3, an r4 revision that accepts a `failed` unit with a CP-only revoke, or another reviewed route) |
| R3 | **Route 2 payload** `scripts/lab/m5_lab02/node-unit-restart.sh` ([section](#node-unit-reset-failed-and-start-m-b-attempt-2-route-2-23-november)), pinned like any lab02 payload (its pins PR merged, `shasum` = its row), **sent once** in the attempt-2 window after M-B.1 passed, with `BOOT_ID=d7a1d856-0f6c-4926-9782-064907e41b68`. It refuses unless the unit is exactly `failed/failed` and the helper (read only; the node unit `Requires=` it) is `active/running`. Then it runs one `reset-failed` and one `start` and observes for at most 120 s. Never resent, under this or another name | QGA exit 0, `complete=yes`, `actions=reset-failed,start`, `ended=gate-met`, and `r3 … helper_kept=yes verdict=pass`: `active/running`, `NRestarts=0`, `Result=success`, and at least two deferred heartbeat lines (`Heartbeat accepted; qualification unavailable or awaiting recovery …`, about 30 s apart, at least 20 s) with no new `node agent failed` line, all confirmed against the printed `final unit=` and journal lines. Anything else (a `refused:` or `stopped:` line, `gate-lost`, `deadline`, `complete=no`): stop per the section's stop table; **never revoke** a unit that is not running, never a second reset or start |
| R4 | **Revoke while it runs:** M-B.2 at once, in the same window, then M-B.2b onward unchanged | M-B.2's pass row: node `Revoked`, the unit `inactive/dead` (exit 77 or collected), `NRestarts=0`, `revoked.json`. If the agent failed again before `node_revoked`, the revoke is spent: stop and escalate |

Route 2 only helps if the agent stays up until `node_revoked`. A crash loop
with the same cause would end `failed` again, which is why R3 waits for
deferred heartbeats before the revoke.

**Outcome: tried and failed** (attempt 2, 23 November, PR #605): R3 ended
`verdict=fail` (`untrusted issued certificate`, the expired 1-hour node
certificate). R3's payload is spent. Attempt 3 takes the
[r4 dead node form](#m-b-attempt-3-route-r4-dead-node-form-23-november)
instead.

**Part M timing (step 8b).** The brief asked for m-b's parts L and M before
W2″. Part L runs before W2″ (step 7). Part M cannot: the M5-H9(c)
precondition (coordinator, 22 November, applied to M-A) allows an old
`private/` to be purged only once the reinstall has started from fresh keys
and sessions. That is why M-A's part M waited for W2′. Part M therefore runs
right after W2″'s D.8. W2″ reads only its own new `$I`, so the order changes
nothing that W2″ uses.

#### When W1″ C.2 may run relative to M-B

- **No precedent.** W1′ ran after M-A, so no r4 plan has yet run with an
  extra, unbound `release-m3-*` directory under `/opt/agents-cloud-lab`.
- **The code read (r4 at `91c152d3`, the source of `c3e863d2…`; done in
  #593's review).** `/opt/agents-cloud-lab` (`LabRoot`) is one of r4's
  `preservedListings()` (`internal/m3teardown/spec.go:589-600`). The plan
  records its direct children (`plan.go:607-622`) and refuses none by name:
  the only check there collects `orphaned_ownership_after_account_removal`
  for entries owned by the install's accounts, which C.2's root-owned
  release directories are not. `guard`, re-run before every mutating apply
  step (`teardown.go:795-797`), calls `checkListings` (`:807`,
  `teardown.go:703-722`). That refuses any recorded child that changed and
  any **new** child (`unexpected new path: /opt/agents-cloud-lab/…`). The M5
  lab-filesystem inventory (`m5_plan.go:675-690`) is of `RuntimeRoot`, not
  `LabRoot`.
- **So:**
  - C.2 **before M-B.4** (the plan) is safe for r4. The two directories are
    recorded and preserved, and M-B removes nothing there that is not its own.
  - C.2 **after M-B.7** is safe.
  - C.2 **between M-B.4 and M-B.7** makes the apply refuse at its first guard.
    Never do that.
- **The rule.** C.2 runs after M-B.7 by default. If M-B is still blocked when
  W1″ is otherwise ready, the coordinator may let C.2 go before attempt 2's
  M-B.4, on this code read. The W1″ report records that decision. A new r4
  (route 3) needs this read repeated at its source.
- **B.2 does not wait.** It touches only the Mac.

### What the G12 delta reviews

- **The commits.** Every commit in `git log 49a1a075..<REV_S3>` that changes
  `cmd/{control-plane,control-plane-recovery,node-agent,guest-agent,vmctl}`,
  their dependency closure, `go.mod` or `go.sum`. Read at the preparation tip
  `f6163f95` plus #587's head (`f93e0dc7` when written, `aa73e139` at
  #593's review), those are:
  - **#557** (`36399907`): qualification lane journal and network-pool
    retention. It was "not in `REV_S2`" (addendum, "Not in `REV_S2`").
  - **#577** (`f5950659`): its follow-ups.
  - **#587**: `internal/installer/policy_digest.go`,
    `internal/localhelper/{policy,server}.go`, `internal/hostruntime/policy.go`.
  - **The renewal fix** (step 1a, not yet written): expected in
    `internal/nodeclient` (`qualification.go`, `client.go`) and possibly
    `cmd/node-agent/main.go`. The delta reviews that the deferred form covers
    exactly the "retained progress requires recovery" refusals. Readiness must
    stay withheld until `qualification-recover`: a deferred heartbeat never
    reports a failed receipt as qualified. The revocation exit 77
    (`node_revoked`) must still fire while deferred. Every other fatal exit
    must be unchanged.

  Since `49a1a075`, the non-test Go sources changed in
  `internal/hostruntime` (17 files, plus the doc `qualification_lane.md`) and
  `internal/localhelper` (2 files), all from #557 and #577. The other merges
  in `49a1a075..f6163f95` that touch Go sources (#573, #585) change only
  `internal/m3teardown`, `internal/m5purge` and `cmd/lab-m5-teardown`. The
  rest change tests, docs or `scripts/lab`. #593's review checked this with
  `go list -deps` of the five commands (`GOOS=linux GOARCH=amd64
  CGO_ENABLED=0`, the release-build environment of
  `internal/releasebuild/build.go:139`, plus `vmctl` for `darwin/arm64`) at
  `f6163f95`. None of `internal/m3teardown`, `internal/m5purge` or
  `cmd/lab-m5-teardown` is in any of those closures. No release package embeds
  a changed non-Go file. #591 is held until after the freeze. #590 and #592
  (merged after `f6163f95`, at `f611573e`) and #589 change no non-test Go
  source: if they are in `REV_S3`, they add nothing to the release delta. The reviewer
  recomputes this list at `<REV_S3>`.
- **Expected changed binaries** (from those closures, to be confirmed by the
  reproduction):
  - `node-agent` and `vmctl` (they import `hostruntime`, `localhelper`,
    `installer` and, for the renewal fix, `nodeclient`);
  - `control-plane` and `control-plane-recovery` (they import `hostruntime`,
    but not `localhelper`, `installer` or `nodeclient`);
  - **not** `guest-agent`: its closure is 19 internal packages
    (`internal/checkpoint`, `runtimeprofile`, `networkprofile`, the
    `guest*`/`android*` packages) plus `golang.org/x/sys/unix`. None of their
    files, `go.mod` or `go.sum` changed in `49a1a075..f6163f95`, at #587's
    head `aa73e139`, or at #594's head `279cc2ed`. The renewal fix's
    packages are not in it either.

  So every A3 row except `bin/guest-agent` is expected to change. The W1″
  table binds the measured values, not this expectation.
- **The reproduction.** The five release binaries are built twice from
  `<REV_S3>` (cold, `golang:1.27.3`), as in the REV_S2 addendum. The addendum
  records their hashes. These are the "required values" of the W1″ table.
- **The (b′) contract at `<REV_S3>`.** These tests must exist and pass:
  - the strict tests `TestAssembleTransitionEvidenceRefusesPreflightDigestDrift`,
    `TestCheckpointTransitionValidDigestDrift` and
    `TestCheckpointTransitionEveryGenerationField`;
  - `TestW4HandoffSelfRepinPassesTransitionDiff`.

  `ValidateCheckpointTransitionDiff`, the CP preparation, the node CLI, the
  launch check and `rebootGenerationComparable` must be byte-unchanged since
  `49a1a075`. That is #587's claim, checked by `git diff`.
- **The handoff rewrite is the self pin.** `checkpoint_transition_handoff.py`
  and the W4 seal payload write the node-agent artifact as path
  `/opt/agents-cloud-services/releases/<target helper>/node-agent` with
  sha256 `<target helper>`, byte for byte. That is exactly #587's self pin.
  So `HT` `407fc408…` and the handoff runbook's H.1 stay unchanged. Check:
  `git diff 49a1a075 <REV_S3> -- scripts/lab/checkpoint_transition_handoff.py`
  is empty.
- **#557's effect on the REV_S2 conditions.**
  - **Time bound.** Confirm, at `<REV_S3>`, the statement in
    [REV_S3 time bound](#rev_s3-time-bound): the retention rule, its
    deferral conditions, and the 2048/1024 caps as backstops.
  - **Capture-store check.** It is still sufficient: say whether
    `requireQualificationSourceWindow` and the provenance scan changed, and
    whether `observe-qualification.sh`'s fields still cover what the helper
    refuses.
  - **Journal rule.** It still holds: say whether the typed suspended lookup
    and the lifecycle messages changed.

### What is reused, and the checks that allow it (REV_S3)

- **The minimal candidate `candidate-aXSTmFd4`**, only if A3's
  `bin/guest-agent` is byte-identical to `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`.
  It is checked in the [REV_S2 way](#what-is-reused-and-the-checks-that-allow-it),
  with `49a1a075` as the base:
  1. **Early check (no build).** Run
     `git diff --name-only 49a1a075 <REV_S3> -- $(GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list -deps -f '{{.Dir}}' ./cmd/guest-agent | sed "s|^$PWD/||" | grep -v '^/') go.mod go.sum`
     in a `REV_S3` worktree. The environment is the release build's; a plain
     `go list` on the Mac would list the darwin closure. It must print
     nothing. At this preparation it prints nothing for `f6163f95`, #587's
     head `aa73e139` and #594's head `279cc2ed` (#593's review, `go list`
     on the lab-host runner).
  2. **Binding check (W1″).** A3's signed manifest row for `bin/guest-agent`
     and C.2's extracted `bin/guest-agent` both equal `656c6a33…`. If not,
     B.3 builds a new candidate, and the G16 and G3 pins follow it.

  M-B keeps the candidate (r4 keeps its inputs). `minimal-verify.sh`
  re-verifies it read-only in W2″.
- **Kept on lab02 by M-B:** the Firecracker/jailer release, the kernel, the
  candidate, and the first-pair and A2/B2 release directories. The A2/B2
  directories stay as evidence and are never installed again.
- **The data XFS on `/dev/vdb`** (M5-H11) and its sizing are unchanged. The
  lab XFS image is **not** reused: M-B removes it, and W2″'s `data-fs`
  creates a new one after A.P.
- **Unchanged files.** At `<REV_S3>` each of these must equal its pin row
  (`test_m5_g11b_pins.py`, `test_m5_g16_pins.py`, `test_m5_g11a_pins.py`,
  `test_m5_purge_pins.py` pass at the freeze; at the preparation tip
  `f6163f95` they do):
  - the G7 delivery wrapper (`DT` `ec0c3532…`) and `deliver.sh`/`delivery-stage.sh`;
  - the handoff tool (`HT` `407fc408…`) and `handoff-*.sh`;
  - the G4 fault payloads, the G8 continuity probe, G19 parent capacity and
    the G18 cancel paths;
  - the G16 minimal payloads and the G11a release verify;
  - the G5 observers other than `observe-qualification.sh` and
    `observe-runtime.sh` (which changes only by step 1b's fold-ins, item 6 of
    the [G5 change](#rev_s3-g5-change-the-preflight-digest-print); the
    node-unit diagnosis is #594's separate `node-journal.sh`);
  - the fresh-cycle and loopback tables.

  The G14 driver changes only in its embedded `OBSERVE_QUALIFICATION_SHA256`
  and step 1b's W3 binding fold-in
  ([G5 change](#rev_s3-g5-change-the-preflight-digest-print), items 3 and 6). Its
  `DELIVER_SHA256` `7e20b288…` is unchanged.
- **Not reused**, because everything of the W2′ install is gone after M-B:
  - the node identity `4f11d9de…`;
  - the database and role;
  - the forwarding account (W2″'s `useradd --system` gives 999/988 again);
  - the CP UID (from W2″'s `cp-prepare` receipt);
  - the nonce and keys;
  - checkpoint `c7fdb796…` and every W3′–W5 record;
  - the G4 records (W3″ starts `m5-g4-fault` empty);
  - the delivery and handoff stages (re-sealed under W3″'s and W4″'s days);
  - policy `b48da138…` (expired).
- **Decisions that carry over:** M5-H1, M5-H3, M5-H4, M5-H11, the W6
  end-of-run decisions (revoke, drop after a verified dump, archive then
  purge), and the coordinator's authority under the 2026-11-22 delegation
  (M5-H5, M5-H6). M5-H2 is given again (step 5).

### W1″ release bindings

The W1″ report holds the table of
[REV_S2 release bindings](#rev_s2-release-bindings-in-the-w1-report), with
the G12 delta's reproduced hashes as the required values:

| Row | Required value | A3 (`REV_S3`) | B3 (`REV_T3`) |
| --- | --- | --- | --- |
| `bin/control-plane` | `<delta>` | equal | equal to A3 |
| `bin/control-plane-recovery` | `<delta>` | equal | equal to A3 |
| `bin/guest-agent` | `656c6a33…` if reused, else `<delta>` (also C.2's extracted file) | equal | equal to A3 |
| `bin/node-agent` | A3 `HELPER_A3` = `<delta>`; B3 `HELPER_B3` = the REV_S3 audit's | `HELPER_A3` | `HELPER_B3` (the only row that differs) |
| `bin/vmctl` | `<delta>` | equal | equal to A3 |

The report gives each signed row in full. It also gives
`m5_manifest_compare.py` of A3 against B3, with `differs` naming only
`bin/node-agent` and the normalized supply-chain files, the printed
`helper_a`/`helper_b`, and `manifest_cmp=0`. Any other difference is a W1″
stop before step 6b.

### REV_S3 value re-pins

Every value comes from W1″'s B.2 and C.2. As in #567, each is re-read from
W1″'s Mac build directory, read-only. The PR does not merge before the W1″
report records C.2 as passed. `test_m5_lab02_install.py` reads that report: it
must have no `TBD`, and it must name the C.2 stage
`/opt/agents-cloud-lab/release-m3-<REV_S3_8>-<DAY1>`.

**G3 tool constants.** These live in `scripts/lab/m5_lab02_install.py`, in the
block from `PLACEHOLDER` to `GUEST_AGENT_SHA` and nothing else:
- `RELEASE_VERSION` = `v0.0.0-lab+m5.<REV_S3_8>`;
- `RELEASE_DIR_NAME` = `release-m3-<REV_S3_8>-<DAY1>`;
- `RELEASE_ARCHIVE_SHA`, `RELEASE_MANIFEST_SHA`, `RELEASE_COMPANION_SHA`
  (= `bin/vmctl`) and `RELEASE_KEY_ID` (W1″'s disposable A3 key);
- `RELEASE_PINS`: `bin/control-plane`, `bin/vmctl`, and `bin/node-agent` =
  `HELPER_A3`. The unit and sysusers rows stay `6178afe7…` and `648519ac…`:
  `internal/serviceinstall` has no non-test change since `49a1a075`, and the
  delta confirms it.
- `GUEST_AGENT_SHA`, `CANDIDATE_NAME` and `CANDIDATE_PINS` stay unchanged if
  the candidate is reused.

**Install test** (`test_m5_lab02_install.py`, only its pins section changes):
- `AUDIT` points to `m5-helper-pair-audit-rev-s3.md` and its new hash. Its A3
  rows equal the pins.
- A3's signed manifest is checked verbatim in the W1″ report's appendix.
- The W1″ report tables bind the values.
- The first pair (`ee2eec9e…`, frozen copy `install-m5-20261121`) stays
  history.
- The A2 values live on in the frozen copy `install-m5-20261122`.

**`TestM5InstallInputsAreFrozen`** (`internal/m3teardown/m5_testdata_test.go`)
compares the live tool with `CurrentM5`'s copy (`install-m5-20261122`)
strictly, byte for byte, so this re-pin breaks it. The PR relaxes it, as #567
did: until step 9 moves `CurrentM5`, a difference is allowed only inside the
two release-pin regions (values and comments only in the tool's block).
Step 9 makes it strict again against `install-m5-<DAY2>`. This is a test-only
change, so the r4 binary does not change.

**Dependent values for W2″–W6** (wherever the runbook shows a placeholder or
a W2′ value):

| Where | Placeholder or name | REV_S3 value |
| --- | --- | --- |
| D.1–D.6 (G3) | `TOOL_SHA`, `TOOL8`, `S` | `TOOL_SHA` = `7a26d05bacf4198ae56478d473865c87dde89ebe4bf5f5221bd5bc3c800a5562`, the G3 tool's row (filled by the pins PR at `e18e4755`); `TOOL8=7a26d05b`; `S=/opt/agents-cloud-lab/m5-install-7a26d05b-<DAY2>`. `a2f00b25…` stays r4 history (`InstallM520261122`) and is never sent again |
| Mac variables (every window) | `RA`, `V` | `RA=~/.local/share/agents-cloud-tools/m3-release-<REV_S3_8>-<DAY1>`, `V=$RA/tools/vmctl-darwin`, with the hash from the W1″ report. `7fd838b7…` (REV_S2) is never used again |
| G14 chain configuration | `vmctl_sha256` | the new `V` |
| D.6, F.0, F.4, F.5 (`NODE_SHA`), H.1, H.4, I.1 | `HELPER_A`, `<HELPER_A>` | `HELPER_A3` |
| F.0 → every delivery before the handoff; H.4 | `NODE_UNIT_A`; policy A | W2″'s and W3″'s values (F.0's `node_unit_sha256`, W2″'s `$I/artifact-policy-register.json`) |
| G7 delivery wrapper, handoff tool | `DT`, `HT` | unchanged: `ec0c3532…`, `407fc408…` |
| H.1 `handoff-stage.sh` | `REL_T`, `DAY_T`, `HELPER_A`, `HELPER_B` | `<REV_T3_8>`, `<DAY1>`, `HELPER_A3`, `HELPER_B3`; release B3's node-agent is `/opt/agents-cloud-lab/release-m3-<REV_T3_8>-<DAY1>/extracted/bin/node-agent` |
| I.1 policy | `source_helper_sha256`, `target_helper_sha256`, `audit_evidence_sha256` | `HELPER_A3`, `HELPER_B3`, the REV_S3 audit's hash |
| H.2–H.4, the G14 driver (I.2–I.5), K deliveries | `HELPER_B`, `NODE_UNIT_B` | `HELPER_B3`; `NODE_UNIT_B` from W4″'s H.1 |
| G14 driver embedded pins | `DELIVER_SHA256`, `OBSERVE_QUALIFICATION_SHA256` | `7e20b288…` unchanged; `OBSERVE_QUALIFICATION_SHA256` = the new G5 row, `45cb3fd5…` (step 1b's pins PR, at `86812892`) |
| Named journal lines ([W4–W6](#journal-lines-named-for-w4w6)) | `RESUME_OP`, `SOURCE_OP`, W3′'s last resume event `16:39:38.58Z` | W3″'s resume op, source owner and last helper resume event |
| G16 minimal payloads, candidate | `CANDIDATE`, `AGENT` | unchanged if reused; otherwise B.3's |

**The pins PR** (after the re-pin PR merges) fills, from the merged bytes:
- the two G3 rows (the tool's row is the new `TOOL_SHA`);
- the G5 rows of step 1b (`observe-qualification.sh`, `observe-runtime.sh`,
  their test, the README), unless step 1b's own pins PR filled them first;
- the G14 driver row, its test row and the two fake rows (`fake_lab.py`,
  `make_dry_run.py`), likewise;
- `G11B_FILES`, with the merges named;
- `AWAITING_PINS`, emptied.

The G3 tool and the driver are Python files sealed by their hash, so nothing
is built twice.

**Step 6b values (prepared 24 November, completed 27 November).** The re-pin
PR was drafted before M5-H2 and W1″. M5-H2 for the REV_S3 pair was given on
24 November (after condition 6, #641), and the W1″ report
([`m5-lab02-w1pp-2026-11-27.md`](../reports/m5-lab02-w1pp-2026-11-27.md),
#768, merged `0fad8fae`) records B.2 passed and C.2 passed in re-run r3. The
values come from the G12 REV_S3 delta (E4, reproduced twice), the REV_S3 audit
(`audit_evidence_sha256`
`9728bf92e17d259324a9bfd04d3cd5bb9e910ac2545334604444a10df3465960`;
`7a9bf7f1…` is void) and that report:

| Value | REV_S3 value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.3cadf7d1` | E4; W1″ B.2 `VER` |
| `RELEASE_PINS` `bin/control-plane` | `1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13` | E4; W1″ release bindings (equal) |
| `RELEASE_PINS` `bin/vmctl`, `RELEASE_COMPANION_SHA` | `8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8` | E4; W1″ release bindings and B.2 companion |
| `RELEASE_PINS` `bin/node-agent` (`HELPER_A3`) | `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` | audit A3.2; W1″ release bindings |
| `HELPER_B3` (install test, H.1, I.1) | `6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65` | audit A3.2; W1″ release bindings (B3) |
| unit, sysusers, `GUEST_AGENT_SHA`, `CANDIDATE_*` | unchanged (`6178afe7…`, `648519ac…`, `656c6a33…`, `candidate-aXSTmFd4`) | W1″ release bindings and C.2's guest-agent reuse check |
| `AUDIT`, `AUDIT_EVIDENCE_SHA` (install test) | `m5-helper-pair-audit-rev-s3.md`, `9728bf92…` | M5-H2 (step 5) |
| `RELEASE_ARCHIVE_SHA` | `bdaf753278515e18b6e2f01b2cfb2b2182fcda6e81fd9d8a1fc542c21dba2894` | W1″ B.2 archive |
| `RELEASE_MANIFEST_SHA` | `05edceb2e0f1777a26229d028eda6fce3ca3dc4679d9f4434fe32364fc27d982` | W1″ B.2 manifest; the appendix's verbatim manifest |
| `RELEASE_KEY_ID` | `7c09a3613a1bfb9abadbea53320aaee7d61f7fe7d195babcd3102a8d2d31762a` | W1″ B.2 `key_id` |
| `RELEASE_DIR_NAME` | `release-m3-3cadf7d1-20261124` (`DAY1` `20261124`) | W1″ frozen inputs (`DAY1`); C.2 r3 release dir on lab02 |
| `W1PP_REPORT` (install test) | `docs/reports/m5-lab02-w1pp-2026-11-27.md` | #768 |
| `RA`, `V`, the G14 `vmctl_sha256` | runbook values only, not in this PR: `RA=~/.local/share/agents-cloud-tools/m3-release-3cadf7d1-20261124`, `V=$RA/tools/vmctl-darwin` `89b1e70a…c951` | W1″ B.2 (`vmctl-darwin`) |
| `TOOL_SHA`, the two G3 pin rows | tool `7a26d05b…`, test `96092f6e…` | the pins PR at #623's merge `e18e4755` |

W2″ and later windows use lab02 boot `462f4777-1321-45d4-9d3e-eb7388c580bf`,
which the W1″ report records as accepted.

**Source drift after the freeze (27 November, coordinator decision).** Two
source-text checks read the working tree's product code, which moved on after
`REV_S3`. `d1c44ba4` (allow-probe retry) rewrote
`internal/machines/checkpoint_network.go` and added the `tenant_network`
retention outcome. Neither change is in release A3. W2″ and later install A3,
so the `REV_S3` sources are the ones that matter:
- **G3 install test** (this PR, re-pinned anyway). One more change outside
  the pins section: `test_image_sizes_and_manifest_are_the_minimal_builders`
  now binds the rebind-evidence refusal in either spelling. `REV_S3`'s
  `!evidence.NetworkRebind ||` matches, and so does the base's
  `qualificationRebindProof`/`sessionRebindProof`. With the refusal removed,
  it fails. `TestM5InstallInputsAreFrozen` allows exactly this second rewrite
  next to R6 (`m5REVS3Rewrites`), and step 9 drops both. The test passes at
  the PR head (73 tests, Python 3.11), and so do `./internal/m3teardown/` and
  `./internal/docscheck/`.
- **G5 observe test** (`test_m5_lab02_observe.py`, pinned at `86812892`, not
  changed). At the base, `Retention.test_the_enums_are_the_sources` fails on
  `tenant_network`, and `Runtime.test_summary_enums_are_the_sources` errors
  because the `switch failure.Stage` block it slices moved. Both pass at
  `REV_S3`. The payloads print exactly A3's enums, so they stay correct for
  W2″–W6. The fix moves to step 9, together with the strict
  `TestM5InstallInputsAreFrozen`.

**Pins PR, done (27 November).** #623 merged as `e18e4755` (head
`6a263a0e`; `git diff 6a263a0e e18e4755` is empty for both files):
- **`TOOL_SHA`** (D.1, the G3 tool's row) =
  `7a26d05bacf4198ae56478d473865c87dde89ebe4bf5f5221bd5bc3c800a5562`, so `TOOL8=7a26d05b`. Its test is
  `96092f6e35b80659520559084065582f6901e08552626695b8adedfde9af6ea2`.
- `test_m5_g11b_pins.py` names `e18e4755` for both files, the G3 gap row names
  that merge, and `AWAITING_PINS` is empty.
- Every other `TOOL_SHA` site is history and stays: A2's `a2f00b25…`
  (`InstallM520261122`, the frozen copy `install-m5-20261122`), the first
  pair's `273c19d5…`, and the M3 tool's `f18bcf15…`. No payload or test
  embeds the M5 tool's hash: D composes `TOOL_SHA` from this row.

### REV_S3 step 9: r4 binding of the W2″ install (27 November)

Step 9 of the [REV_S3 order](#rev_s3-order-and-dependencies), in the
[REV_S2 step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)
form. r4 gets a new `Installation`, `InstallM520261127`
(`internal/m3teardown/m5.go`), and `CurrentM5` now binds it.
It is the installation binding used by the M-C abandon teardown (REV_S4
re-freeze, #785), not a success-path binding: W3″ stopped at E.4, and the
W3″–W5″ values stay pending.
`InstallM520261122` (the W2′ install) and `InstallM5W5Abandon` (M-B, derived
from it, still `CurrentM5Abandon`) are unchanged records, as are
`InstallM520261120` and `InstallM5W3cAbandon`. The values come from the
[W2″ report](../reports/m5-lab02-w2pp-2026-11-27.md) (PR #777, merged
`126645da`, head `a272293b`; re-run r3, its "What step 9 needs from D" table) and the
[W1″ report](../reports/m5-lab02-w1pp-2026-11-27.md). The command starts and
the route-account receipt were also read from the raw evidence
`m5-lab02-install-20261127/` outside `private/`. No lab access was used, and
no `private/` directory was opened.

**M-B first.** M-B was applied on 23 November by attempt 3
([report](../reports/m5-lab02-mb3-2026-11-23.md)). Attempt 3 took route 3,
an r4 revision (#607, the `w5-i2` dead node form), whose pins PR #612 filled
the G10 rows at `0762d7bc` (`TEARDOWN_SHA` `7b36a639…`). Step 9's base
contains #612.

**Recorded values** (bound by `TestM5W2ppRecordedValues`, which rebuilds the
report's rows from the installation; 57 one-value mutants in
`TestM5W2ppRecordedValuesCatchMutations` each fail it):

| r4 field | W2″ value |
| --- | --- |
| `Name`, `Stage` | `m5-20261127`, `/opt/agents-cloud-lab/m5-teardown-20261127` (new: M-A's `m5-20261120` and M-B's `m5-20261122` anchors and stages are still on lab02) |
| `Day`, `JournalFrom`–`JournalTo` | `2026-11-27`, `16:10:00`–`16:14:00` (around the command starts 16:10:05–16:13:15; `node-prepare` ended 16:13:17) |
| `CommandStarts` | `data-fs 16:10:05`, `route-account 16:10:38`, `cp-prepare 16:11:34`, `cp-start 16:11:55`, `node-prepare 16:13:15` |
| `ReceiptPrefixes` | the five full hashes `cf904050…`, `63adcb60…`, `ab2836d1…`, `78e8425e…`, `74f0242f…`; `JournalPrefix` `""` (the M.0 line-sequence binding) |
| `BootID` | `462f4777-1321-45d4-9d3e-eb7388c580bf` (**new**: lab02 was rebooted after M-B; the W1″ report accepted it) |
| `ReservedNodeID` | `0eabb6edc0672556cb4795cbfb0a2277` |
| `DatabaseName`, `DatabaseRole` | `ac_m5_4a3825f4b439`, `ac_m5_2cee2c8ed52e` (the CP account 987/987 is read from the `cp-prepare` receipt at plan) |
| `ToolDir`, `TicketSource` | `/opt/agents-cloud-lab/m5-install-7a26d05b-20261127`, `…/node.ticket` |
| `ToolSHA256`, `ToolTestSHA256` | `7a26d05b…`, `96092f6e…` (the test is not on lab02; its rule stays `Optional`) |
| `ToolKeyMode`, `ToolKeySHA256` | `0400`, `63124203…` (W2″'s new key) |
| `CPUnitSHA256`, `ControlPlaneSHA256`, `VMCTLSHA256`, `NodeAgentSHA256` | `6178afe7…` (unchanged), `1df716ae…`, `8a89e642…`, `HELPER_A3` `6f5f440d…` |
| `ServicePlanPrefix`, `AuthorizedKeyPrefix`, `FragmentSHA256` | `155cf540…` (the file hash, not `plan_sha256` `b527d974…`), `71fc0ae2…`, `5be9bc98…` (= W2, W2′) |
| `SSHActive`, `RelayProjectPercent`, forwarding account | **`false`** (route-account: `ssh_service_was` `inactive`, `reloaded` `false`, `run_sshd_created` `true`; W2′ was `active`), `50`, 999/988 (`m5Layout`, unchanged) |
| `Inputs` | A3 `release-m3-3cadf7d1-20261124`, B3 `release-m3-a21b46a3-20261124`, `candidate-aXSTmFd4`, `release-v1.16.0-x86_64`. The older releases stay on lab02 as evidence, and this installation does not bind them |
| `M5` lab filesystem | **`/dev/loop0`, mount `53`, data XFS mount `48`** on `253:16` (new numbers after the reboot), the image at `…/lab-m5-workspace-fs/workspace.xfs` of 68,719,476,736 B, label `ac-m5-ws`, `/dev/vdb` |
| `M5` candidate, kernel, Firecracker, jailer | unchanged (W2″'s `minimal-verify` output is byte-equal to W2′'s) |
| `M5.HelperA`, `M5.HelperB` | `HELPER_A3` `6f5f440d…`, `HELPER_B3` `6859487c…` |
| `M5.HandoffToolSHA256`, `M5.DeliveryToolSHA256`, `M5.FaultState` | unchanged: `407fc408…`, `ec0c3532…`, `/opt/agents-cloud-lab/m5-g4-fault` |
| `M5.FaultSettled` | empty. M-B archived W3′'s record, and W3″ starts `m5-g4-fault` empty |

**The SSH fields.** The W2″ report requires them from r3's own
route-account receipt, not W2′'s. With `SSHActive` false, r4 expects
route-account's `directory /run/sshd` journal line and no `reload`, and
leaves `/run/sshd` in place (`LeftInPlace`), as for the 18 November M3
install. At teardown r4 reloads `ssh.service` only if it is active then, so a
socket-started `ssh.service` at W6 changes nothing here.

**Pending until the r4 pin PR after W5″** (`M5.Pending`, each a stand-in;
`plan` and `apply` refuse first):
- W3″: `M5.DeliveryStage` (F.0 re-seals `…/m5-delivery-ec0c3532-<DAY_D″>` with `NODE_UNIT_A3`), `M5.FaultCheckpoint`, `M5.FaultOwner` (F.2);
- W4″: the seven handoff values;
- W5″: `M5.Transition`, held at `m5RerunSuccessTransition` (the database is fresh, as W2′'s was).

**New name, stage, anchors and boot.** r4 never reuses an anchor, and a used
stage is never restaged. The W2″ installation's are therefore `m5-20261127`:
the anchors `/etc/.agents-cloud-recovery-m5-20261127`, `/opt/…`,
`/var/lib/…` and `/var/lib/agents-cloud/.recovery-m5-20261127`, and the stage
`/opt/agents-cloud-lab/m5-teardown-20261127`. The [W6 binding](#w6-binding-checklist)
rule (a `Name` other than `m5-20261120` and `m5-20261122`) holds. The three
G10 payloads still name M-B's stage, anchors and boot `d7a1d856…`; the r4
pin PR moves them ([checklist](#r4-pin-pr-checklist), item 7, now including
`teardown-run.sh`'s `BOOT=`). `TestM5PayloadsNameTheStageOnlyOncePinned` now
requires the payloads to name the binding last pinned: M-B's while
`CurrentM5` is pending, `CurrentM5`'s once it is not.

**Frozen copies; step 6b's allowances end.**
`internal/m3teardown/testdata/install-m5-20261127/` holds the bytes W2″ ran
(the G3 tool `7a26d05b…`, 78,996 B, and its test `96092f6e…`, both at their
`e18e4755` pins) and the unchanged handoff and delivery tools (`407fc408…`,
`ec0c3532…`). `TestM5InstallInputsAreFrozen` compares the live files with
this copy **strictly** again. The release-pin region allowance and the two
`m5REVS3Rewrites` (R6 and the rebind refusal) no longer apply to the live
files. They now only describe how the W2′ copy differs from the W2″ one, in
the history chain `install-m5-20261121` → `install-m5-20261122` →
`install-m5-20261127` (each step: release-pin regions only, plus the two
rewrites for the last).

**The G5 observe test** (`test_m5_lab02_observe.py`), the drift step 6b
moved here ([source drift after the freeze](#rev_s3-value-re-pins)). Two
source checks fail at the base and pass at `REV_S3`. Step 6b named the first
symptom of each; the full drift, measured against `3cadf7d1`, is:
- `Retention.test_the_enums_are_the_sources`: #635 (`89f673dd`) added the
  tenant network prune, whose name `tenant_network` and class `owner_busy`
  are new;
- `Runtime.test_summary_enums_are_the_sources`: CKP-12 (`f8275ee3`) moved
  the stage and probe `switch` cases into the `resumeDiagnosticStages`/
  `resumeDiagnosticProbes` `enumSet` tables (the same values), and the
  helper's `response_validation`/`invalid_result` case from `localhelper`
  into `hostruntime.FailureCause`.

Neither change is in release A3, and the payloads print exactly A3's enums,
so the four G5 payloads and the README do not change. The test binds each
property in either spelling: the payload sets must equal A3's, and the base
may add exactly `tenant_network` with `owner_busy` (both or neither), or must
hold the same stage and probe sets in the tables. It passes at the base and
against `REV_S3`'s sources, and eight source mutants fail it. Its pinned row
(`5a5e8a3f…` at `86812892`) goes to `<pinned at merge>` (`AWAITING_PINS`).

**The r4 binary changes.** `CurrentM5` changed, so a binary built from this
PR is not `7b36a639…` (M-B's pin). The G10 rule since #607 is that an r4
change resets the pins: `test_m5_g10_pins.py` `AWAITING = True`, the five
G10 rows and both payloads' `TEARDOWN_SHA` are `<pinned at merge>`, and the
payloads refuse every binary until the pins PR. (REV_S2 step 9 left the pins
as they were and deferred the rebuild to the W6 pin PR, before #607 made the
reset the rule.) A binary built from this PR also plans nothing, because of
the pending values.

**Pins PR after the merge:**
- M.1: build `lab-m5-teardown` twice from `git archive <merge>` in fresh
  `golang:1.27.3` containers (empty caches, no volumes, release flags), and
  require two equal hashes;
- fill `TEARDOWN_SHA` in `teardown-stage.sh` and `teardown-run.sh` (one
  value) and the five G10 rows from the merged bytes;
- in `test_m5_g10_pins.py`, set `AWAITING = False`, `G10_MERGE` and
  `TEARDOWN_SHA`, and decide `SUPERSEDED`. `7b36a639…` is staged in M-B's
  used stage, never in this one, so `SUPERSEDED_SHA` stays `1dc47bd4…`
  unless review decides otherwise;
- record the fill in the G10 gap row and the M-B.0-style sentence the test
  reads;
- fill the `test_m5_lab02_observe.py` row at the merge, name the merge in
  `G11B_FILES` and the G5 gap row, and empty `AWAITING_PINS`.

That pin stages nothing on lab02 yet. The payloads still name M-B's used
stage, so a stage attempt refuses until the r4 pin PR after W5″ moves them.

### REV_S3 G5 change: the preflight digest print

**What is missing.** No observer prints the preflight digest today:
- `observe-qualification.sh` prints each capture's root and lane helper,
  envelope presence, boot and lane generation, but not
  `root.preflight_policy_sha256` or `lane.preflight_policy_sha256`;
- the CP rows hold only the generation hash;
- `observe-ownership.sh` prints the manifest's `node_generation_sha256`, a
  hash over the whole lane.

The design note says the same (§2.5, "What is not covered"). Without a
print, the first place that can see a digest mismatch is I.2's 409, which is
what W5 hit. Step 1b is therefore this change:

1. **`observe-qualification.sh`** (G5). Read-only, bounded and
   pattern-checked like its other values. Every existing line stays
   byte-identical in format, so the driver's and the tests' parsers do not
   change.
   - After each capture's `  lane_generation=…` line, a new continuation
     line: `  root_preflight=<64 hex|none|invalid> lane_preflight=<64 hex|none|invalid> preflight_root_equals_lane=yes|no`.
     The values come from the capture's `root` and `lane` objects; `none`
     means the key is absent.
   - **The data is on disk.** Each `<id>.capture.json` in
     `qualification-provenance/` holds `root` and `lane` as full
     `HostGeneration` objects (`internal/hostruntime/qualification_provenance.go:15-16`),
     and `HostGeneration` carries `preflight_policy_sha256` (`generation.go:22`,
     `omitempty`). The payload already parses both objects (`root_helper`,
     `lane_helper`), so no new file is read. These are the two values
     `ValidateCheckpointTransitionDiff` compares pairwise
     (`Source.Root`/`Target.Root` and `Source.Qualification`/`Target.Qualification`,
     `checkpoint_transition.go:99`). The target root at I.2 is a fresh
     observation by the same helper, so the capture's root is its proxy.
   - After the capture list, one summary line over the printed captures:
     `preflight_digests distinct=<n> newest_accepted_lane=<64 hex|none|invalid>`.
     `n` counts the distinct `lane_preflight` values among readable captures,
     with `none` and `invalid` each counted as a value.
     `newest_accepted_lane` is the lane value of the capture that the existing
     `newest_acceptance` line names.
   - With `CHECKPOINT`, after the `source_challenge_id=` line:
     `source_preflight=<64 hex|none|invalid>`, the selected source capture's
     lane value. It is `none` when no source is selected. The selected source
     is the accepted capture whose lane generation is the checkpoint
     manifest's `source.node_generation_sha256` (an A3 capture), not the
     newest one.
   - Retention lines, for the [REV_S3 time bound](#rev_s3-time-bound):
     `retention_incomplete lines=<n> shown=<m> last_at=<journal time|none> last_prune=<word|none> last_outcome=<deferred|busy|not_run|failed|none> last_class=<word|none> last_consecutive_incomplete=<n|none> last_non_deferred=<n|unknown|none>`,
     then one line per event for the newest 16:
     `  retention_event n=<i> at=<journal time> prune= outcome= class= consecutive_incomplete= non_deferred=<n|unknown>`.
     They count this boot's `agents-cloud-helper.service` journal lines whose
     whole message is the helper's `log.Printf` line,
     `YYYY/MM/DD HH:MM:SS {"version":1,"event":"qualification_retention_incomplete",…}`
     (`internal/localhelper/qualification_retention_log.go`, standard `log`
     flags), and print fixed words and counts only.
   - **How to read them (G12 REV_S3 condition 3).** A completed prune logs
     **nothing** and resets the helper's `consecutive_incomplete` to 0
     (`qualification_retention_report.go` `record`), so `last_…` is the
     newest *incomplete* prune of the boot, not the current state; `last_at`
     shows its age. `consecutive_incomplete` counts deferrals too, so
     `non_deferred` is the number of the prune's current streak that were not
     deferrals, this one included. An event continues its prune's streak only
     when its count is that prune's previous event's + 1, and a count of 1
     starts one; any other count prints `non_deferred=unknown`.
   - **Line budget.** The Python section prints at most 260 lines
     (`awk 'NR<=260'`, then `files_truncated=`). Today a full list of 48
     accepted captures takes about 4 lines each, plus about 25 other lines.
     With the new line it takes 5 each, which is about 270 lines, so the
     tail would be cut, including `source_…`, `preflight_digests` and the
     driver's lines. In steady state the capture prune (#554) keeps about
     10 captures, so this matters only when retention stalls, which is
     exactly when the print is needed. The PR raises the cap (for example to
     320) and adds a test with 48 accepted captures and a selected source that
     checks no line is truncated. **As built:** the cap is 320; the worst case
     tested (72 accepted captures, 48 printed, every one with both digests, a
     prepended-owner fleet selection and 20 retention events, 16 printed)
     prints 285 lines, so 35 are left.
2. **No node exit print here: PR #594 covers it.** The node-unit diagnosis
   that M-B route 1 and the
   [node unit failure](#node-unit-failure-during-a-window) stop need is
   #594's read-only `scripts/lab/m5_lab02/node-journal.sh`. It is its own
   payload, with its own pin table and tests. It prints `systemctl show` of
   the node, helper, CP and network units (`Result`, `ExecMainCode`/`Status`,
   `NRestarts`, timestamps), the windowed and redacted journals, kernel
   OOM/trap lines, and, with `CHALLENGE`, the smoke receipt's fields.
   No `===NODE-EXIT` section is added; `observe-runtime.sh` changes only by
   the fold-ins of item 6.
3. **`m5_transition_chain.py`.** `OBSERVE_QUALIFICATION_SHA256` changes to
   the new bytes (the W3 binding is item 6's fold-in), and `test_m5_transition_chain.py`'s pin test follows it.
   If `scripts/lab/testdata/m5_chain_fakes/` embeds `observe-qualification.sh`
   output, it gains the new lines. The driver checks none of the new fields;
   the operator does, below.
4. **Tests** (`test_m5_lab02_observe.py`):
   - captures with equal, different, absent and malformed digests;
   - `distinct` with 1 and 2 values;
   - a selected source with and without the key;
   - the retention line with no event, a deferred event and a failed one;
   - 48 accepted captures with a selected source, nothing truncated;
   - golden output of every existing line unchanged;
   - the README row.
5. **Pins** with step 1b's own pins PR, or step 6b's if that comes first
   (`AWAITING_PINS` until then). It is required before **W3″** (E.4 records
   the source digest), and in any case before W4″.
6. **Fold-ins in the same pin round** (no lab02 behaviour that any window
   relied on changes):
   - `observe-runtime.sh`: each per-event `resume_event` line prints `stage`,
     `class` and `outcome` only as the frozen enums the #564 summary uses
     (`STAGES`, `CLASSES`, `OUTCOMES`), any other value as `<unlisted>`. Journal
     output is split at `\n` only (not U+2028, U+2029, U+0085 or the other
     `str.splitlines()` breaks), and an event is a whole message: the log
     date and time, then the helper's JSON object or the node's
     `INFO helper_call …` record, never one embedded in another message. So
     an event with a raw U+0085 in its JSON is counted once, and a forged
     entry after a separator inside another message is not counted.
   - The G14 driver: `w3_delivery_outputs` is exactly two outputs, F.4's then
     F.5's (distinct clean absolute paths, distinct outputs), and each W3′
     "not pending" form must carry its own step's refusal: F.4 the retirement
     one, F.5 the disposal one (the #576 review gap).
   - This runbook: M-B.1's pass row names the node unit state, and a stop
     row covers a node unit that is not `active/running` (the #588 review
     gap; #593 and #605 did not add it).

   **Implemented (step 1b PR).** Eight rows are `<pinned at merge>` and in
   `AWAITING_PINS`: `observe-qualification.sh`, `observe-runtime.sh`, the
   README, `test_m5_lab02_observe.py`, the driver, its test, `fake_lab.py`
   and `make_dry_run.py` (the two fakes gain the new lines). The driver's
   embedded `OBSERVE_QUALIFICATION_SHA256` is the new payload's hash, and
   `test_m5_g11b_pins.py` binds it to the file while the row awaits its pin
   and to the row once filled. The #564 differential (every
   `test_m5_lab02_observe.py` send of either payload also run against the
   base payloads, with the same fixture) compared 166 sends: with the new
   lines removed, every `observe-qualification.sh` output equals the base's,
   and only the four fold-in tests' `observe-runtime.sh` outputs differ, in
   the intended lines only.

   **Filled** by step 1b's pins PR, from #611's merge `86812892` (final head
   `c6e0435f`, whose eight files equal the merge's): `observe-qualification.sh`
   `45cb3fd5…`, `observe-runtime.sh` `b4c92718…`, the README `1f536bed…`,
   `test_m5_lab02_observe.py` `5a5e8a3f…`, the driver `32c184bf…`, its test
   `25a41c89…`, `fake_lab.py` `c008da76…` and `make_dry_run.py` `59e19138…`.
   The driver's embedded `OBSERVE_QUALIFICATION_SHA256` is `45cb3fd5…`, the
   row; `DELIVER_SHA256` `7e20b288…` is unchanged. `AWAITING_PINS` is empty,
   and step 6b's pins PR has no step 1b row left to fill. The #611 reviewer
   wrote this pins PR; the coordinator spot-checks it.

### W5″ precondition: preflight digest equality before I.2

**Where it is checked.** A read-only check, in three places:

| Place | When | Output | Rule |
| --- | --- | --- | --- |
| W3″ E.4 | the source is suspended | `"$E/qual-e4"` | record `source_preflight`. Pass: 64 hex, `preflight_root_equals_lane=yes` on every capture, `distinct=1` |
| W4″ H.3 | the first B3 capture is accepted | H.3's hand-run, with `CHECKPOINT=<C> OWNER=<O>` added | the rule below. This is the earliest point a handoff defect can show |
| W5″ before I.2 | just before the G14 driver's `run` | the capture-store check's hand-run `"$E/qual-i2"`, `"${OQ[@]}" CHECKPOINT=<C> OWNER=<O>` | the rule below |

**Pass** (W4″ H.3 and W5″ before I.2):
- every printed capture's `preflight_root_equals_lane=yes`;
- `source_preflight` (the checkpoint's A3 source capture) is 64 hex and
  equals `newest_accepted_lane`, which is a B3 capture: its `root_helper` and
  `lane_helper` are `HELPER_B3`;
- `preflight_digests distinct=1`. The A3 and B3 captures share one digest:
  same boot, no remount, and the handoff's re-pin is self on both sides;
- W5″ only: the value equals the one W3″ E.4 recorded.

**After the run.** The driver's own S1 output
(`$E/chain/<run>/qga/observe-qualification/output.txt`) is checked the same
way and recorded. A difference there is reported. It is not retroactively a
stop, because I.2 has then already answered.

Anything else is a stop before the step (stop table, "REV_S3 preflight
digest" row). Nothing is sent and nothing settles: no I.1 approval after
H.3, and no chain before I.2. Escalate with the output.

Under (b′) a mismatch means one of these:
- the installed config changed outside the handoff;
- the handoff's target pin is not B3's self pin;
- a host field changed (a remount);
- the helper is not computing v2.

A redelivery or a new chain cannot fix any of them.

**Why this matters.** The capture-store check alone does not prove the pair
comparable. W5's captures all passed it, and I.2 still refused.

### What carries over from REV_S2

From W1″ to W6, these hold as written. Wherever a value is a W2′ one, it is
replaced by the W2″/W3″ value of the same name:

| Carried over | Where | REV_S3 note |
| --- | --- | --- |
| Condition 1: release bindings in the W1 report | [REV_S2 release bindings](#rev_s2-release-bindings-in-the-w1-report) | the [W1″ table](#w1-release-bindings) |
| Condition 2: value re-pins | REV_S2 step 7 | [REV_S3 value re-pins](#rev_s3-value-re-pins) |
| **Condition 3**: node journal rule (#541) | [REV_S2 node journal rule](#rev_s2-node-journal-rule) | unchanged for `REV_S3`/`REV_T3` (the G12 delta confirms that the typed lookup did not change). A `helper probe rejected` line for the source owner while merely suspended is a stop; once a resume claimed the capture, it is recorded |
| **Condition 4**: capture-store check before F.4 and before I.2/I.5 | [REV_S2 capture-store check](#rev_s2-capture-store-check) | unchanged, and now joined by the digest check above |
| Condition 5: time bound | [REV_S2 time bound](#rev_s2-time-bound) | replaced by the [REV_S3 time bound](#rev_s3-time-bound) |
| **#572**: start-up disposal line | [W2′ start-up disposal line](#w2-start-up-disposal-line) | W2″'s D.8 tail may show it once, and it has no durable effect. From W3″ on, the two-line and re-read rule applies |
| **#576**: journal lines named for W4–W6, H.2 "nothing pending", the daemon-versus-wrapper pass rule for F.4/F.5, and no CLI failure ever passing at I.2/I.3/I.5/K.2/K.3 | [delivery revision](#delivery-revision-before-w4-22-november-node-daemon-workers-and-the-wrapper) | `RESUME_OP`, `SOURCE_OP` and the `fleet_source`/`busy` cutoff time are W3″'s |
| **F.3 clear gate** (#537) | [F.3 clear gate](#f3-clear-gate) | unchanged: the two-owner drain and stop/delete rules, rows G, G′, L and R |
| A, A.G drain, A.P (before W2″ and W3″), the `OQ` STATE/DB rule, the tunnel per window | [Phases](#phases) | unchanged. Tunnel names are new: `w3pp`, `w4pp`, `w5pp` |
| **A.1**, including the 30-minute rule after a reboot or a thermal event, and the clamshell rule | [fresh-cycle A.1](m3-lab02-fresh-cycle.md#a1-mac-power-state), [gates](#gates-that-still-apply) | [window hygiene](#window-hygiene-for-w1w6) |
| **Colima light during lab windows** | new here | [window hygiene](#window-hygiene-for-w1w6) |

### Window hygiene for W1″–W6

**A.1 after a reboot or a thermal event.** M-B attempt 1 is the reason: a
Thermal Emergency Sleep and reboot at 12:44:34–12:45:09Z, 6 s after the gate
closed.
- **Pass condition.** A.1 passes only if both of these are more than 30
  minutes old:
  - the newest `Sleep`/`DarkWake`/`Wake` line in `pmset -g log` (any reason,
    including `Thermal Emergency Sleep`);
  - the boot, `sysctl -n kern.boottime`.
- **A reboot or thermal sleep inside a window** is the brief's "Mac slept":
  - stop at a safe point;
  - send nothing irreversible before boot + 30 min and a full A.1;
  - restart `caffeinate` with a new bound;
  - record it as a deviation.
- **After a reboot,** restore the gate file with the window's original
  `closed …` line. Re-check that `K`, the window helpers and the evidence are
  under `~/.local/share/agents-cloud-tools/`, never under `/private/tmp`
  (a reboot empties `/private/tmp`). Any delegate's orphaned lab-host
  containers are removed by their owner, never by the window operator; the
  window waits for the A.G drain.
- **The lid stays open on AC** for every window. The clamshell rule of
  [gates](#gates-that-still-apply) is kept as written.

**Colima light during lab windows.** The thermal reboot came with Colima at
about 119% CPU from another delegate's container, while Spotlight
reindexed. While the lab gate reads `closed`:
- the Mac's Colima runs nothing but the window's own short containers (the
  parent comparison, and an r4 or tool build the step needs). No test suites,
  no builds and no other delegate's containers;
- builds a window needs are done before the window (W1″'s B.2 is the
  exception: it is the window's own work, and it runs before C.2's lab
  sends);
- delegates run suites on the lab-host runner only while the gate is
  `open`. With the gate `closed`, they queue their runs and do not move them
  to Colima;
- A.1 also records `docker ps` on Colima, the load averages
  (`sysctl -n vm.loadavg`) and the top three processes by CPU. If a
  non-window container runs, or the 1-minute load is above `hw.ncpu`, A.1
  waits until it clears. Any of these inside the window is recorded.

### Node unit failure during a window

This closes M-B attempt 1's gap. Its stop row did not name the node unit
state, and no row gave a route.

**When it applies.** In any window from M-B attempt 2 to W6, and in any
observation, `agents-cloud-node.service` is one of:
- not `active/running`;
- `failed/failed` (M-B's form: `NRestarts=6` after a crash loop);
- `NRestarts` higher than in the previous observation in the same install.

There are two expected exceptions:
- the revoked exit after M5-H7: `inactive/dead`, exit 77 or collected,
  `NRestarts=0`, `revoked.json`;
- the restarts that H.2 itself performs.

**What to do:**
- **Stop before the next step.** Send no further mutating payload.
- **Do not revoke.** M5-H7 is not spent: r4 accepts only a running node, or a
  revoked one that is `inactive/dead` with `NRestarts=0` and `revoked.json`
  (`m5NodeUnitAccepted`, `revokedNodeExit`). A failed agent cannot reach that
  state. The one exception is M-B attempt 3's
  [dead node form](#m-b-attempt-3-route-r4-dead-node-form-23-november)
  (`--abandon w5-i2` only), whose A3.2 revokes via the CP once.
- **Do not touch the unit by hand.** No `reset-failed`, `start` or `restart`,
  and no edit of the unit.
- **Diagnose read-only.** Take `observe-qualification.sh "${OQ[@]}"`,
  `observe-runtime.sh`, and PR #594's `node-journal.sh` (once pinned; a
  window of at most 3600 s around the failure, with `CHALLENGE` set to the
  pending challenge). Record the unit's `NRestarts`, `Result`, last start,
  the pending challenge and the CP node state. With the renewal fix in
  `REV_S3`, a failed renewal smoke no longer ends the process, so a failure
  from W2″ on is a new cause: report it as such.
- **The route is the coordinator's decision**, recorded verbatim. For M-B
  attempt 2 the routes are the [attempt-2 route](#m-b-attempt-2-route-step-0)
  rows. Later, they are the same forms (a reviewed `reset-failed`/`start`
  payload, an r4 revision) or a reinstall. Anything that changes lab02 needs
  a reviewed payload.
- **In W5″ the driver's printed `settlement_row` governs** if the failure is
  seen during I.2–I.5. A transition step whose node CLI may have run is never
  resent.

### REV_S3 time bound

- **Capture ceiling.** The 256-capture ceiling does not apply: #554 is in
  `REV_S3`.
- **Lane-journal ceiling: removed as a time bound in steady state.** #557
  and #577 are in `REV_S3` (read at `f6163f95`,
  `internal/hostruntime/qualification_history_retention.go`,
  `docs/qualification-history-retention.md`).
  - Before each renewal, after the capture prune, the helper prunes every
    settled lane operation that meets all of these: no capture or acceptance
    on disk, not among the 16 newest receipts, completed more than 24 h ago,
    not the challenge about to run, and with only a released
    `ac-qualification-<id>` pool claim.
  - The journal then holds about 200 entries and the pool about 300
    qualification records (one day of renewals). The 1250-renewal test
    peaks at 200 journal entries.
  - The 2048-entry journal cap and the 1024-allocation pool cap stay as
    backstops only.
- **What still bounds time.**
  - **A deferred prune.** The prune is skipped while a checkpoint
    publication is in flight or a transition, retirement or recovery
    session is prepared. While skipped, the journal grows about 200 entries
    a day, so about 9 days of continuous deferral would reach 2048. No REV_S3
    window holds such a session for long: I.2–I.5 settle within the run, and
    a prepared session left behind is already a stop.
  - **A failing prune.** Each prune that does not complete logs one helper
    journal line `YYYY/MM/DD HH:MM:SS {"event":"qualification_retention_incomplete",…,"consecutive_incomplete":n}`
    (`internal/localhelper/qualification_retention_log.go`). A completed
    prune logs nothing and resets the count, and the count includes
    deferrals (G12 REV_S3 condition 3).
  - **Tenant allocations** in the shared pool are not pruned. They grow with
    tenant starts, not with time, and W3″–W5″ add a handful.
- **CP qualification-row ceiling: a time bound for every `REV_S3` install**
  ([CP qualification row retention](../cp-qualification-row-retention.md),
  #628). #557 and #577 prune only the helper's stores. Nothing prunes the
  CP's `node_qualifications` table or the node agent's own
  `qualification-history` directory, and both are capped at 1,024 per node.
  - Each renewal adds one CP row and one node-local archive. The M-B cycle
    was 867.5 s (14 min 10.96 s from acceptance to the next challenge, plus
    a 16.56 s smoke), about 99.6 rows a day, so the CP cap is reached
    10.15–10.55 days after the node's first challenge (nominal 10.3 days).
  - At the CP cap `Challenge` answers 409 `unavailable`
    (`internal/enrollment/qualification.go:95`). The agent defers, keeps
    heartbeating and rotating, and the node stays `Validating` for good
    (retired rows still count).
  - The node-local archive cap (`internal/nodeclient/recovery.go:259` at
    `REV_S3`) is a plain error, so `node-agent run` exits 1 and crash-loops
    until the 1-h certificate expires (the M-B attempt-2 shape). It is
    normally hit one renewal after the CP cap, at once if the generation
    changes after the CP cap (H.2), and earlier if any key-only progress was
    ever archived.
  - **Bound:** W6's M5-H7 revoke must be sent within **9 days of W2″'s D.7**
    (D.7 is within minutes of the first challenge). That is at most about
    910 rows, with 1.15–1.55 days of margin. A window whose A would start
    later than D.7 + 9 days is not started
    ([stop table](#settlement-and-stop-table)). W4″'s handoff does not reset
    the count: the count is per node ID for the node's whole life.
  - Every later window's A records `d7_plus_9d=<UTC>` (W2″'s D.7 plus 9
    days) next to the window's start time.
    The planned path (W2″ to W6 in about 1–2 days of windows) is well inside
    it; the bound only matters if M5 stalls.
  - The fix (CP pruning with tombstones plus node-local archive retention,
    shipped together) is for the release after `REV_S3`; no re-freeze.
- **The rule for W2″–W6.** The lane-journal 10-day window from D.7 is
  dropped; the 9-day CP qualification-row bound above replaces it.
  Instead of the journal window:
  - every window's A records `captures_total`, the `retention_incomplete`
    line and its `retention_event` lines (A.4's `observe-qualification.sh`;
    item 1 of the [G5 change](#rev_s3-g5-change-the-preflight-digest-print)).
  - **Only new events count.** A completed prune logs nothing, so the
    `last_…` fields keep the boot's newest incomplete prune for as long as the
    boot lasts. W5″'s expected deferrals during I.2–I.5, for example, are
    still the last lines at W6's A. Never decide on `last_outcome` alone. The
    new events are those whose `at=` is later than the previous window's A
    on the same boot; after a reboot, every event is new.
  - A `captures_total` that grows across windows stops the next window.
  - So does a new `failed`, `busy` or `not_run` event with `non_deferred=`
    of 2 or more, or `unknown`. `consecutive_incomplete` also counts
    deferrals, so `busy` or `failed` right after a deferral already reads
    2; `non_deferred` leaves the deferrals out. Report it, because retention
    is then not running.
  - A new `deferred` event (`class=in_flight_session`) is expected while a
    session is prepared. It is recorded. It is a stop only when two
    consecutive windows' A both show new deferrals while no session was
    expected.
  - More new events than `shown=` (more than 16 since the previous A) is a
    stop. The older ones are not printed, and that many incomplete prunes
    means retention is not keeping up.

  If the G12 delta finds that the code at `<REV_S3>` differs from this, the
  REV_S2 bound (finish within about 10 days of W2″'s D.7) applies
  conservatively until this subsection is corrected. The 9-day CP
  qualification-row bound above applies in every case.

### Wall time

| Path | Estimate |
| --- | --- |
| #587 review and merge (incl. the full hostruntime run) ‖ the renewal fix written, reviewed and merged (incl. its nodeclient run) | 0.5–1 d (the later of the two sets the freeze) |
| Freeze; G12 delta (four PRs) ‖ `REV_T3` + audit; M5-H2 | 0.5–0.75 d |
| W1″ (B.2 at once; C.2 after M-B.7, or before M-B.4 by decision) | 1–1.5 h |
| Value re-pins + G5 change, pins | 0.5 d |
| W2″ → W3″ → W4″ → W5″ (step 9 in parallel) | about 1 d of windows (W1′–W5 took about 1 day after the REV_S2 freeze) |
| W6 pin PR, W6, final purge | 0.5 d |
| **Critical path** | **about 3.5–4 working days**, if M-B attempt 2 and m-b part L finish within the first 2 days, in parallel with the two fixes, the freeze and W1″ B.2. M-B's path: #594 review + pins, the journal send, the coordinator's decision, a reviewed `reset-failed`/`start` payload + pins, then the M-B window and part L |

The PR as first written gave 3–3.5 days with #587 as the only fix. #593's
review added the renewal fix (coordinator, 23 November). Done in parallel
with #587, it adds up to 0.5 d to the freeze and a little to the delta.

M-B is the risk. If its route needs an r4 revision (route 3: review, pins
and a window), W2″ waits for it and the path grows by about 0.5–1 day.

### Validation of the REV_S3 revision

Docs only. No product code, payload or pin changed. No lab access was used.

**Read** at `f6163f95` (the merge of #588) and at #587's head `f93e0dc7`
(the review re-checked at `aa73e139` and #594's head `279cc2ed`):
- this runbook's REV_S2 re-freeze, step 7, step 9, the delivery revision, M-B
  and the purge sections;
- the M-B attempt-1 report;
- the design note;
- `observe-qualification.sh`, `observe-ownership.sh`, `observe-holds.sh` and
  `observe-runtime.sh` (none prints `preflight_policy_sha256`);
- `internal/m3teardown/m5_testdata_test.go`;
- the non-test import closure of the five release commands.

**Suites** run on this revision (23 November):
- `scripts/lab/test_m5_*.py` under `/usr/bin/python3 -I` (with `scripts/lab`
  on `sys.path`): every suite `OK`. The skips are the usual environment
  skips: `delivery_systemd` 9, `g10_pins` 1, `lab02_fault` 2,
  `lab02_teardown` 2.
- `test_m5_lab02_install.py` under `python3.11 -I`: 71 tests, `OK`.
- `go test -count=1 -v -run TestM5 ./internal/m3teardown/` on the guarded
  lab-host runner (`golang:1.27.3`, PostgreSQL 16 on tmpfs, gate `open`):
  84 pass, 0 fail, 0 skip.

## Node agent journal observation after the M-B.1 stop (23 November)

**Why.** M-B attempt 1 stopped at M-B.1 because the node unit was
`failed/failed` (`NRestarts=6`, last start 10:13:52Z), during the 10:12:44Z
renewal (challenge `0aff1a8e…`, never accepted). No pinned M5 payload prints
the node agent's exit lines (PR #588, "What the node failure looks like"). The
code diagnosis and the hypotheses are in
[the crash note](../m5-node-renewal-crash.md). This section is route 1 of that
report: one read-only send that prints the exit reason.

**Payload.** `scripts/lab/m5_lab02/node-journal.sh` is read-only and bounded.
- **Values.** It needs `SINCE` and `UNTIL` (UTC, `YYYY-MM-DDTHH:MM:SSZ`, at
  most 3600 s apart). `CHALLENGE` is optional.
- **Refusals.** It refuses a malformed or missing value, and a host other
  than lab02 (root, hostname, SMBIOS UUID), before it runs anything.
- **Output, this boot only:**
  - `systemctl show` of the node, helper, control-plane and network units;
  - each of the node, helper and control-plane journals in the window,
    redacted and bounded, with a per-unit summary;
  - after each printed helper `checkpoint_suspend_timing` line (REV_S5; it
    is longer than the 400-character line bound), a `suspend_timing` line
    with its fields whole in fixed forms, `stages_ms` and `snapshot_create`
    included (G12 REV_S5 delta N8);
  - this window's kernel OOM, segfault and trap lines;
  - with `CHALLENGE`, the helper's smoke-journal intent and receipt fields for
    that operation;
  - `complete=yes|no` last.
- **Never printed:** a PEM, a JWT or an Authorization/Bearer/Cookie line, a
  line with a credential word followed by a value-like word (`token X`), URL
  userinfo (also without a scheme) or query strings, values after
  credential-like keys (a quoted value through its closing quote), opaque
  base64-like runs, and the receipt's host-generation body.

**Send.** The payload is read-only, so it needs no approval beyond the window
itself.
- **Window:** a window with the gate closed, A.1 and A.2 as for any lab02
  send. It can be the next M-B attempt's M-B.1.
- **Check:** the payload's SHA-256 equals its row below. A `<pinned at merge>`
  row means it is not sent.
- **Send it once**, from the window's operator shell (the fresh-cycle
  variables and the `compose`/`send` helpers of `mbenv.sh`; `send` refuses an
  existing name and needs this window's gate line):

  ```bash
  K=<clean checkout at or after this payload's pins merge>
  NJ=$K/scripts/lab/m5_lab02/node-journal.sh
  shasum -a 256 "$NJ"                     # = the node-journal.sh row below, else stop
  E=$TOOLS/m5-lab02-<phase>-$DAY          # this window's evidence directory (0700); in an M-B attempt, that attempt's
  compose "$E/node-journal.sh" "$NJ" SINCE=2026-11-23T09:55:00Z UNTIL=2026-11-23T10:25:00Z CHALLENGE=0aff1a8ecdc974dc8bfbc91b2cd375bd
  send "$E/node-journal" "$E/node-journal.sh"   # once; never resent, under this or another name
  ```

  The window covers the last good renewal at 09:58Z, the crash and the
  challenge's expiry at 10:17:44Z.
- **Evidence:** `$E/node-journal.sh` (the composed payload), `$E/node-journal/`
  (`output.txt`, `qga.json`, `stderr.txt`), and `node-journal.sent`,
  `.returned` and `.send.txt`, all listed in the window's
  `evidence-sha256.txt`. The output is redacted but stays in the evidence
  directory; the report quotes its lines.

**Pass.** QGA `exitcode` 0 and `complete=yes`. The crash note's §5 table maps
the output lines to each hypothesis.

**Stops:**
- **Any `refused:` line, `complete=no`, or a wrong boot:** record it, do not
  resend in that window, and report. The journals are read for this boot only
  (`-b`): the crash was in boot `d7a1d856-0f6c-4926-9782-064907e41b68`, so a
  different `boot_id=` means lab02 rebooted and the journal part is void (the
  `===SMOKE-JOURNAL` fields still stand).
- **The node journal prints `lines=0`:** the journal was rotated away. The
  `===SMOKE-JOURNAL` receipt fields still decide H1 against H2. Report it as
  such.
- **Never act on the output in the same window.** A `reset-failed`/`start` or
  a revoke needs its own decision.

### Pins of the node journal observer

Filled by this payload's pins PR with the SHA-256 of both files at the
payload's merge commit `12415ec8` (PR #594; `scripts/lab/test_m5_node_journal_pins.py`
`AWAITING` is now false; while it was true both rows were `<pinned at merge>`). The flag is in
that separate test, so filling the rows changes neither pinned file. These rows
are outside the G5/G11b table, so no other pin changes.

The N8 change (the `suspend_timing` line, G12 REV_S5 delta N8) changed both
files after `5314712c…`/`be094c58…`; its pins PR filled both rows from its
merge commit `3a7b1650` (PR #911; `AWAITING` is false again; while it was true
both rows were `<pinned at merge>`).

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m5_lab02/node-journal.sh` (read-only) | `3320aabc86f0ea61f4c873a2946849921fae1d017d9df8603558eed590b5798b` |
| `scripts/lab/test_m5_lab02_node_journal.py` (its tests) | `4c8ed4bbfd2e21f4c915fcf089bcf9cd6cf56b7fe23343ea620a940256f93a54` |

## Node unit reset-failed and start (M-B attempt-2 route 2, 23 November)

**Why.** Route 1's single read-only send confirmed H1 ([report](../reports/m5-lab02-node-journal-2026-11-23.md),
PR #599): the node unit is `failed/failed` (`Result=exit-code`, `NRestarts=6`)
because each start found the retained failed renewal receipt. Challenge
`0aff1a8e…` expired at 10:17:44Z, so after a `reset-failed` and a `start` the
agent should heartbeat deferred (`errQualificationExpired` comes before the
retained-receipt check) and never run another smoke. The coordinator accepted
R2 with `Result=exit-code` and chose route 2. This payload is row R3 of the
[M-B attempt-2 route](#m-b-attempt-2-route-step-0). M-B.2 (R4) revokes the
running node at once after it.

**Payload.** `scripts/lab/m5_lab02/node-unit-restart.sh`, as root over QGA.
- **Value.** `BOOT_ID`, the lowercase boot UUID of the window
  (`d7a1d856-0f6c-4926-9782-064907e41b68` while lab02 stays on the crash boot).
- **Refusals, before anything runs.** A missing or malformed `BOOT_ID`, a host
  other than lab02 (root, hostname, SMBIOS UUID), or another boot.
- **It does only this, in order:**
  1. `systemctl show agents-cloud-node.service`. Unless it is exactly
     `ActiveState=failed SubState=failed`, it prints `refused: the node unit is
     not exactly failed/failed …; nothing changed` and exits 2 with
     `actions=none`. Then `systemctl show agents-cloud-helper.service`, read
     only (`helper_before` line). The node unit has
     `Requires=agents-cloud-helper.service`, so a `start` would also start a
     stopped helper. Unless the helper is `active/running` with a main PID, it
     prints `refused: the helper unit is not active/running …; nothing
     changed` and exits 2 with `actions=none` (review of #603).
  2. `systemctl reset-failed agents-cloud-node.service`, once. Unless that
     returns 0 and leaves the unit `inactive/dead` with `NRestarts=0`, it
     prints `stopped: …; not started` and exits 3 (`actions=reset-failed`).
  3. `systemctl start agents-cloud-node.service`, once.
  4. Observes for at most 120 s, every 3 s. It reads the unit's state (each
     change prints a `sample` line, at most 60) and the node journal since
     just before step 2. It ends when the R3 gate is met (`ended=gate-met`), when the gate
     can no longer be met (`ended=gate-lost`: a `node agent failed` line, a
     `Main process exited` line, a revocation line, `NRestarts>0`, or the
     unit not active), or at 120 s (`ended=deadline`).
  5. Prints the final `systemctl show` of the node unit, then of the helper
     (`helper_final`, read only), the node journal lines since step 2,
     redacted by node-journal.sh's own block (byte for byte, checked by the
     tests) and bounded (first 150 and last 50 lines), a summary (deferred
     and plain heartbeat lines, `agent_failed`, exits, results, restart
     counter, start limit), then one `r3` line, `ended=`, `actions=` and
     `complete=yes|no` last.
- **Never:** an action on another unit (it acts only on
  `agents-cloud-node.service`; the helper is only read, twice, with
  `systemctl show`), a revoke, `qualification-recover`, the node
  agent binary, a second reset or start, or a restart loop. A second send
  finds the unit no longer `failed/failed` and refuses. If the agent fails
  again, only systemd's own `Restart=on-failure` acts.

**The `r3` line.**

```
r3 active_state=… sub_state=… nrestarts=… result=… main_pids=… heartbeat_deferred=N deferred_from=node-agent[PID] deferred_span_s=S heartbeat_accepted=N agent_failed=N exits=N revoked=N helper_kept=yes|no verdict=pass|fail
```

`verdict=pass` means all of: `active/running`, `NRestarts=0`,
`Result=success`, one main PID over every read (the final one included), at
least two deferred heartbeat lines (`Heartbeat accepted; qualification
unavailable or awaiting recovery …`), all from `node-agent[<that PID>]`, whose
first and last are at least 20 s apart (the agent's loop is about 30 s), no
`node agent failed`, exit or revocation line, and `helper_kept=yes`: the
helper is still `active/running` with the `MainPID` and `InvocationID` of its
`helper_before` line. The observation deadline uses the monotonic clock. The
journal's `--since` is the wall clock: a clock step can only drop lines or add
lines of other processes, and both fail the gate. The operator judges R3 from
the printed lines; the verdict is the payload's own reading of the same lines.

**Send** (route 2, the attempt-2 window, after M-B.1 passed and before M-B.2).
- **Preconditions:**
  - the coordinator's route-2 decision is quoted in the M-B report;
  - M-B.1's observers passed;
  - the gate is closed for this window, and A.1 and A.2 hold;
  - the payload's SHA-256 equals its row below. A `<pinned at merge>` row means
    it is not sent.
- **Send it once**, from the window's operator shell (the `compose`/`send`
  helpers of `mbenv.sh`; `send` refuses an existing name and needs this
  window's gate line):

  ```bash
  K=<clean checkout at or after this payload's pins merge>
  NR=$K/scripts/lab/m5_lab02/node-unit-restart.sh
  shasum -a 256 "$NR"                     # = the node-unit-restart.sh row below, else stop
  E=$TOOLS/m5-lab02-mb2-$DAY              # the attempt-2 window's evidence directory (0700)
  compose "$E/node-unit-restart.sh" "$NR" BOOT_ID=d7a1d856-0f6c-4926-9782-064907e41b68
  send "$E/node-unit-restart" "$E/node-unit-restart.sh"   # once; never resent, under this or another name
  ```

- **Evidence:**
  - `$E/node-unit-restart.sh` (the composed payload);
  - `$E/node-unit-restart/` (`output.txt`, `qga.json`, `stderr.txt`);
  - `node-unit-restart.sent`, `.returned` and `.send.txt`.

  All are listed in the window's `evidence-sha256.txt`.

**Pass (R3).** QGA `exitcode` 0, `complete=yes`, `actions=reset-failed,start`,
`ended=gate-met`, and an `r3 … helper_kept=yes verdict=pass` line whose
values the operator confirms against the printed `final unit=`,
`helper_before`/`helper_final` and journal lines. Then R4:
M-B.2 **at once**, in the same window.

**Stops (route 2):**

| Output | State left | What to do |
| --- | --- | --- |
| `refused: BOOT_ID …`, `run as root`, `not lab02 …`, `not the boot …` | nothing changed | stop and report; a different boot voids the M-B.1 observations: escalate |
| `refused: the node unit is not exactly failed/failed …` (exit 2, `actions=none`) | nothing changed | stop and report the `before` line. Never send again, and never revoke on it: someone or something acted on the unit, so escalate |
| `refused: the helper unit is not active/running …` (exit 2, `actions=none`) | nothing changed; the node unit is still `failed/failed` | stop and report the `helper_before` line. Never start the helper or resend: M-B.1 saw it running, so something changed. Escalate |
| `stopped: reset-failed did not succeed` or `stopped: the unit is not inactive/dead …` (exit 3, `actions=reset-failed`) | reset attempted, not started; the unit may be `inactive/dead` | stop. No start by hand, no resend, no revoke. Escalate (route 3) |
| `ended=gate-lost` or `ended=deadline`, `verdict=fail` (including `helper_kept=no`), or `complete=no` (exit 0 or 4) | the unit was started once; systemd may be restarting it on its own | stop. **Never revoke** a unit that has not passed R3; no second reset or start. Report the `r3`, `sample` and journal lines; escalate (route 3, or a fix to the cause) |
| QGA did not return or exited otherwise | unknown | stop; a read-only observation (`node-journal.sh` is spent; a new reviewed read) needs its own decision |

### Pins of the node unit restart payload

Filled by this payload's pins PR with the SHA-256 of both files at the
payload's merge commit `bd89eca0` (PR #603, review head `8bd5a9f3`;
`scripts/lab/test_m5_node_unit_restart_pins.py` `AWAITING` is now false; while
it was true both rows were `<pinned at merge>`). The flag is in that separate
test, so filling the rows changes neither pinned file. These rows are outside the G5/G11b table, so no
other pin changes.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m5_lab02/node-unit-restart.sh` (route 2: one reset-failed and start) | `04792e7f4d02febb331b15a5186399d597c393f08af889cc0896726e90b5b5fd` |
| `scripts/lab/test_m5_lab02_node_unit_restart.py` (its tests) | `1efe5a06c0d292f327ac3b753409be670bb2a9942dd7f17374efa43421076e94` |

## Re-freeze revision (27 November): REV_S4 after the snapshot-create fix

**Status: in force from its merge (#785, reviewed 27 November).** This
section is the runbook authority for the REV_S4 cycle. Every `<…>` value is
filled by the step that produces it.

**Progress (27 November, about 21:05Z).**
- Done: step 1 (the fix PR #786), step 1b (#787, #789) and step 2 (`REV_S4`
  frozen, [below](#rev_s4-and-rev_t4)).
- In review: M-C (#788) by rv788. #783 merged at `e7abe3ec`.
- Not started: step 3 onwards, and every lab action of the ‴ windows.

**Why.** W3″ stopped at E.4 on 27 November
([W3″ report](../reports/m5-lab02-w3pp-2026-11-27.md), #782, merged at
`a7446def`). The
suspend of machine `18e16529…` was admitted at 16:32:23Z and never finished.
Checkpoint `1189de3d…` stays `suspending`, and the helper call
`checkpoint_suspend` for operation `7faf37bd…` failed 33 times.

The cause was inferred from the source in #784 (read at head `a16b2edd`,
based on `fc5730fd`; merged since as `6a969415`, head `ff9f4ad5`, whose
`client.go` is the same blob). The lines below are at `3cadf7d1`:
- Every persistent session builds its Firecracker client with a 2 s
  per-call bound (`internal/hostruntime/persistent_linux.go:299`), and
  `PUT /snapshot/create` used the same bound
  (`internal/vmm/firecracker/client.go:217-226`).
- Firecracker answers that request only after it has written the whole
  memory file. On 27 November that took more than 2 s, so the first call was
  cut off (3,603 ms). The cut came after `Pause` and after the suspend intent
  was made durable.
- So the guest is paused and the intent is retained. Each retry refuses at
  once on that intent.
- About 2 minutes later the CP's `runtime_current` expired. From then on the
  node fails at `suspend-authorize` and never calls the helper again.

W3′ suspended on A2, which had the same 2 s bound, in about 26 s end to end.
So the snapshot create was under 2 s on 22 November and over 2 s on
27 November. Heavy writes by another tenant to the parent disk are a likely
factor, but the evidence does not show it.

**The decisions (the user, 2026-11-27).**
- **Re-freeze to `REV_S4` with a snapshot-create fix.** A3 is frozen, and
  checkpoint `1189de3d…` cannot be settled by any typed path. So the re-run
  is a fresh install on lab02, after the M-C teardown of the W2″ install.
- **D4, decided: "Backport onto REV_S3 (Recommended)".** The option text
  was: "REV_S4 = 3cadf7d1 + the minimal snapshot-create timeout fix, on its
  own release branch. REV_T4 = that plus the usual marker-only commit.
  Fastest path to W3‴, about 2–3 days counting teardown, rebuild, audit and
  reinstall. Your M5-H2 approval of the new pair is still needed. The full
  fix stays on the main base for later releases."

So `REV_S4` is `REV_S3` plus one small fix. It is not the integration tip.
The base keeps #784 for later releases: the same `client.go`, plus host-only
failure details in `internal/hostruntime` (`checkpoint_backend_linux.go`,
`failure_cause.go`) and the helper's bounded `checkpoint_suspend_failure`
event (`internal/localhelper`). Those diagnostics are not in `REV_S4`.

| Item | Name used here |
| --- | --- |
| Windows | W1‴–W5‴, then W6 (file and directory names use `ppp`, e.g. `m5-lab02-w1ppp-<DAY>`) |
| Revisions | `REV_S4`, `REV_T4` |
| Releases | A4, B4 |
| Helpers | `HELPER_A4`, `HELPER_B4` |

Where this section and an earlier one disagree, this section wins from the
REV_S4 freeze to the final purge. That includes the
[REV_S3 revision](#re-freeze-revision-23-november-rev_s3-after-the-preflight-digest-fix),
which stays as the record of the third pass (W1″–W3″).

### REV_S4 and REV_T4

- **The release branch** `release/m5-rev-s4-base` pointed at `REV_S3`
  `3cadf7d139225b77975d1ff7a94beeb27099c567` until the fix merged. It is
  kept as the release record: it is never deleted or force-pushed.
- **The fix PR, #786** (`codex/rev-s4-snapshot-timeout` into that branch,
  head `312521b5`), carries only the minimal Firecracker
  `PUT /snapshot/create` timeout fix:
  - the create gets its own `http.Client` on the same transport, bounded by
    `SnapshotCreateTimeout` (60 s, or the per-call timeout if larger);
  - the transport's `ResponseHeaderTimeout` is raised to that bound;
  - the caller's context (the checkpoint grant) still bounds it;
  - there is no diagnostics hunk of #784: its `client.go` is the same blob
    as #784's (`b4457e9a…`).
- **Step 1 done (27 November, 20:51Z): #786 merged** after its independent
  review (rv786, recorded on #786):
  - `gofmt -l`, and `go vet ./internal/vmm/... ./internal/hostruntime/...`:
    clean. `go test -v ./internal/vmm/... -count=3` and `-race -count=3`:
    pass.
  - `go test -run 'Persistent|Checkpoint' ./internal/hostruntime/` at the
    head and at `3cadf7d1` fails identically on both: the same 13
    top-level `TestCheckpointCold*` tests, with `operation not supported`
    (ext4 on the lab host, no reflink). Nothing else fails.
  - The reviewer's 19 mutants: 15 killed, 2 equivalent (`ResponseHeaderTimeout: 0`,
    `>` → `>=`). The 2 non-equivalent survivors are test gaps, not defects:
    the snapshot client on a separate transport (`transport.Clone()`), and
    the snapshot client without the no-redirect policy. A follow-up test PR
    can pin both (`c.snapshot.Transport == c.http.Transport`, and the
    redirect case against `CreateFullSnapshot`). It is not in `REV_S4` and
    does not change it.
- **Step 2 done: `REV_S4` = `1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350`**, the
  merge commit of #786 into `release/m5-rev-s4-base`. The four freeze checks
  were recorded in the rv786 review comment on #786, and all held:
  - before the merge, the base was at `3cadf7d1`;
  - `git diff 3cadf7d1 <REV_S4> --stat` lists only
    `internal/vmm/firecracker/client.go` (+35 −6) and `client_test.go`
    (+184). Any other path would have been a stop. Every "unchanged" in this
    section rests on this check;
  - `client.go` at `<REV_S4>` is byte-equal to `a16b2edd`'s;
  - `<REV_S4>^1` = `3cadf7d1…` and `<REV_S4>^2` = `312521b5…`.

  Nothing merged into `codex/network-retention-integration` after
  `3cadf7d1` is in `REV_S4`, by construction. No merge hold is needed there,
  and a later PR into the release branch does not change the recorded SHA.
- **`REV_T4`** is one commit on `REV_S4`, built like `REV_T3`. It adds exactly
  `cmd/node-agent/build_marker.go` and `build_marker_test.go`, the blobs
  `9d289932…` and `a8a1cbe7…`, byte-identical to `REV_T`, `REV_T2` and
  `REV_T3`.
  - Check: `diff <(git diff <REV_S4> <REV_T4>) <(git diff 49a1a075 a10be53c)`
    prints nothing.
  - It is a DO-NOT-MERGE PR into `release/m5-rev-s4-base`, like #511, #559
    and #608.
  - `cmd/node-agent` is unchanged between `REV_S3` and `REV_S4`, so the
    marker compiles as it did at `REV_T3`. The audit still records that the
    marker test passes at `REV_T4`.

### What the G12 REV_S4 delta reviews

A dated addendum "REV_S4 delta review" to
[m5-rev-s-review.md](m5-rev-s-review.md), in the E1–E8 form. Its scope is
`git diff 3cadf7d1 <REV_S4>`: the one fix, in `internal/vmm/firecracker`.
The `REV_S`, `REV_S2` and `REV_S3` reviews carry over, because `3cadf7d1` is
the first parent.

**Who reaches the changed code** (read at `3cadf7d1`):
- Outside test files, `internal/vmm/firecracker` is imported only by:
  - `internal/hostruntime`: `checkpoint_backend_linux.go`,
    `persistent_boot.go`, `persistent_linux.go`,
    `persistent_snapshot_restore.go` and `runner_linux.go`;
  - `cmd/lab-runtime`, which is not a release command.
- The only release caller of `CreateFullSnapshot` is `CaptureCheckpoint`
  (`checkpoint_backend_linux.go:176`, after `Pause` at `:163` and the paused
  check at `:166`). `cmd/lab-runtime/main.go:94` also calls it, with a
  caller-chosen timeout. The release clients are built with 2 s at
  `persistent_linux.go:299` and `runner_linux.go:252`.
- The only path to it is the helper's `checkpoint_suspend` handler
  (`localhelper/runtime_checkpoint.go:212`), then
  `PersistentManager.Suspend`, then `CaptureCheckpoint`
  (`persistent_checkpoint_manager.go:186`). The qualification renewal does
  not take it.
- No test outside the package serves `/snapshot/create` (`git grep`).

These callers are unchanged. The delta re-reads them against the client's
new behaviour.

**The re-checks:**
1. `CreateFullSnapshot` uses its own client, bounded by the snapshot bound:
   60 s, or the per-call timeout if that is larger. Every other request
   keeps the per-call bound (2 s).
2. The caller's context still bounds the create. The helper runs the suspend
   under the checkpoint grant, at most 30 s, so the effective ceiling is
   about 28 s. The [E.4 rule](#e4-under-rev_s4-a-suspend-that-fails-after-pause)
   covers a create that still runs past it.
3. The shared transport. The fix raises the transport's
   `ResponseHeaderTimeout` to the snapshot bound, as #784 does. That must be
   inert for every other request, because each `http.Client.Timeout` bounds
   its whole exchange (rv786 found the `ResponseHeaderTimeout: 0` mutant
   equivalent for this reason).
4. The single connection. The transport keeps `MaxConnsPerHost: 1`, so
   while a create is in flight any other request on the same client waits
   for it under its own 2 s bound. The delta confirms that the suspend
   sequence in `checkpoint_backend_linux.go` (Pause, the paused check, the
   create) is serial, and that nothing else uses that session's client
   during it.
5. Nothing else moves:
   - the create is never retried;
   - Pause, the paused check, `LoadSnapshot` and the helper's error text are
     unchanged;
   - there is no new log line, so A4's helper says nothing about a failed
     suspend, exactly like A3's (W3″).

**Tests** (lab-host runner):
- `go test -count=1 ./internal/vmm/firecracker/` at `3cadf7d1` and at
  `<REV_S4>`. The FAIL/SKIP lists must be identical by name. The fix's new
  tests must pass, also under `-count=5`. At `REV_S4` these are
  `TestSnapshotCreateOutlivesPerCallTimeout`,
  `TestSnapshotCreateTimeoutIsAtLeastPerCallTimeout`,
  `TestSnapshotCreateCancelAbortsExchange`,
  `TestSnapshotCreateCancelFreesConnection` and
  `TestOtherRequestsKeepPerCallTimeout`. #786's review ran them
  `-count=3` and under `-race`; the delta runs them itself.
- `go vet ./...` at `<REV_S4>` in the release environment
  (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`). This compiles every package and
  its tests against the changed client.
- **No new full `internal/hostruntime`, `localhelper` or `nodeclient` run.**
  Their sources are byte-identical to `3cadf7d1`, where REV_S3 condition
  6's full run is recorded complete (E7 note, reviewed in #641). No test
  outside the package serves `/snapshot/create`. The only one that reaches
  it, `TestManagedCheckpointActualRAMContinuity` (through `Suspend`, with a
  real Firecracker), skips without the explicit protected lab profile, so it
  does not run in the lab-host runner. #786's review also ran the
  hostruntime `Persistent|Checkpoint` tests at both trees, with identical
  results (above).

These runs are a hard gate before step 5 (M5-H2).

**The reproduction.** The five release binaries are built twice, cold
(`golang:1.27.3`, release flags), from `<REV_S4>`. `REV_S3` is rebuilt once,
and it must reproduce E4. These are the "required values" of the W1‴ table.
- `guest-agent` is expected to equal `656c6a33…`. Its closure has no
  `internal/vmm/firecracker` (below).
- The other four are expected to change. The table binds the measured
  values, not this expectation.

**The verdict** lists its conditions, as E8 did. It says which
[REV_S3 conditions](#rev_s3-conditions-against-rev_s4) hold, with the
evidence.

### REV_S3 conditions against REV_S4

Every "unchanged" row rests on the freeze check: `git diff --name-only
3cadf7d1 <REV_S4>` lists only `internal/vmm/firecracker/` files. The delta
records it once.

| Condition (G12 REV_S3 verdict, and the REV_S2 ones it carried) | Against `REV_S4` |
| --- | --- |
| 1. W1″ release binding | **Replaced** by the W1‴ binding, in the same [form](#w1-release-bindings), with the REV_S4 delta's reproduced hashes. `bin/guest-agent` must still be `656c6a33…` |
| 2. Step 6b: value re-pins only | **Carries over.** The [REV_S4 value re-pins](#rev_s4-value-re-pins) are values only. No G3 or G5 payload, unit or sysusers row changes bytes. `observe-suspend.sh` is a new file, not a re-pin |
| 3. N3, the retention observation rule | **Carries over unchanged.** `qualification_retention_report.go`, `localhelper/qualification_retention_log.go` and the G5 observers are unchanged |
| 4. N4, deferred renewal lines as a stop before a step that needs `Ready` | **Carries over unchanged.** `cmd/node-agent/main.go` and `internal/nodeclient` are unchanged. The sibling stop row stays |
| 5. R6 in step 6b | **Done** (#623). The install test changes only in its pins section |
| 6. Full `internal/hostruntime` run before M5-H2 | **Met for `REV_S3`** (E7 note, #641). It carries over because the `hostruntime` sources are unchanged; their behaviour changes only through `CreateFullSnapshot`, which no runner test reaches (rv786's `Persistent|Checkpoint` run failed identically on both trees, the 13 reflink tests). For `REV_S4` the delta's firecracker runs are the hard gate before M5-H2 |
| REV_S2 condition 3, the node journal rule (#541) | **Carries over unchanged** (`persistent_suspended_lookup.go`, `nodeclient` and `localhelper` are unchanged) |
| REV_S2 condition 4, the capture-store check | **Carries over unchanged** |
| The (b′) contract | **Carries over unchanged** (`checkpoint_transition.go`, `reboot_v3.go`, `installer/policy_digest.go`) |
| The handoff rewrite is the self pin (`HT` `407fc408…`) | **Carries over unchanged** |
| The renewal fix (`QualificationDeferred`) | **Carries over unchanged** |
| The 9-day CP qualification-row bound | **Carries over unchanged**, re-derived in [REV_S4 time bound](#rev_s4-time-bound) |

### Base drift and the source-text checks

The integration branch kept moving after `REV_S3`. At `fc5730fd` it has 165
first-parent merges more (176 at `d080c192`), including #635 (the
`tenant_network` prune and the `owner_busy` class), CKP-12 (the `enumSet`
tables and `hostruntime/failure_cause.go`) and #784. None of this is in A4.
- **The payloads follow A4, and A4 has REV_S3's enums.** No G3 or G5 test
  or payload reads `internal/vmm/firecracker` (`grep` over `scripts/lab`).
  So A4's sources equal `REV_S3`'s for every file those tests read. The G5
  observers print exactly A4's sets and stay as pinned.
- **The tests read the working tree of `K`**, and `K` for the ‴ windows is
  the REV_S4 pins merge on the integration branch: the drifted base.
  - The G3 install test already binds the rebind refusal in either
    spelling (step 6b).
  - The G5 test `test_m5_lab02_observe.py`, as pinned at `86812892` (and
    at `7ae4f376`, #787), failed at the base: 1 FAIL
    (`Retention.test_the_enums_are_the_sources`, `tenant_network`) and 1
    ERROR (`Runtime.test_summary_enums_are_the_sources`, the moved
    `switch failure.Stage` block). It passes at `REV_S3`.
  - **#783 fixed it** (merged at `e7abe3ec`). The test now reads the
    sources in either spelling, and the payloads must still print exactly
    A3's sets:
    - retention accepts exactly `({}, {})` or
      `({tenant_network}, {owner_busy})`, both or neither;
    - runtime accepts exactly one spelling, the REV_S3 switch cases or
      CKP-12's `enumSet` tables;
    - `response_validation`/`invalid_result` must be found in exactly one
      place: `localhelper` at REV_S3, or hostruntime's `FailureCause` on
      the base.

    At `d080c192` all 104 observe tests pass. The file's G5 row is
    `<pinned at merge>` again (`AWAITING_PINS`), and the single G10 pins PR
    after M-C fills it (coordinator's decision, [step 9](#step-9-and-783-under-rev_s4)).
    That PR merges before step 6b's pins PR.
  - **What still fails at the base:** `scripts/lab/test_release_n_install_pins.py`,
    3 tests, identical at `e7abe3ec^1` and at `d080c192` and untouched by
    #783. It is G3 drift since step 6b: the A3 version is missing from its
    forbidden list, its G3 test pin `43dc5494` is not the current
    `96092f6e`, and the source-drift allow-list. It is not a `test_m5_*`
    suite and no M5 window reads it. It is a pre-existing base failure, not
    a gate of this plan.
- **The check that matters is against `REV_S4`, not `K`:**
  `git diff --name-only 3cadf7d1 <REV_S4> -- <every product file the G3 and G5 tests read>`
  prints nothing. The freeze check makes it true.
- **Later base drift never changes a payload.** If a later change to the
  base breaks an either-spelling test at a new `K`, the fix is a reviewed
  test PR. It is never a payload change, and never an action inside a
  window.

### REV_S4 order and dependencies

The teardown chain (steps 0 and 0b) runs in parallel with the release chain
(steps 1–6b). Both must be finished before step 7.

| # | Step | Redo or reuse | Depends on | Wall time (estimate) |
| --- | --- | --- | --- | --- |
| 0 | **M-C** abandon teardown of the W2″ install that W3″ left stuck. It is designed in its own PR, "M-C: abandon teardown of the W3″-stuck installation": the r4 form for a `suspending` checkpoint with a live, paused VMM, the node and CP state, and the route. It builds on #783's installation binding ([step 9 and #783](#step-9-and-783-under-rev_s4)). It runs on A3 with the REV_S3 payloads. `REV_S4` does not gate it. [Node unit failure](#node-unit-failure-during-a-window) and window hygiene apply. **Status (27 November):** #783 merged at `e7abe3ec`; the M-C design and r4 revision is #788 ("M-C: r4 abandon mode w3pp-e4…"), under review by rv788 | first run | #783 merged (**done**), #788 merged, the single G10 pins PR that covers #783 and M-C, and the coordinator's route decision | M-C review 0.5 d; G10 pins 0.5 d; window about 1 h |
| 0b | **m-c purge, part L**, after M-C's last step has passed: the binding PR (`MC`, `Teardowns = {MA, MB, MC, W6}`, the `w6` row re-pointed to the REV_S4 install), a pins PR (new `PURGE_SHA`), then part L (`TEARDOWN=m-c`, one run). **Part M** (`m5-lab02-install-20261127/private`) is step 8b, because M5-H9(c) allows it only once the reinstall has started from fresh keys. **Status (30 November):** the binding is written ([M5-H9 for M-C](#m5-h9-for-m-c-the-m-c-purge-binding-accept-loss), the m-c binding PR #823): `MC` with a `Loss` binding for MC-R r4's accept-loss receipt, merged as `bf29e5dc`; its pins PR filled `PURGE_SHA` `300992d5…` and the M5-H9 rows (`AWAITING` false), so part L is one run | new | 0 | binding 2–3 h, pins 1 h, part L 30 min |
| 1 | **The fix PR** (`codex/rev-s4-snapshot-timeout` into `release/m5-rev-s4-base`) merges after its independent review, with its runs recorded. **Done (27 November):** #786 merged at `1931f0d5`, rv786's runs and mutants recorded on #786 ([REV_S4 and REV_T4](#rev_s4-and-rev_t4)) | new | — | done |
| 1b | **`observe-suspend.sh`**, a new G5 observer, with its pins PR and new G5 rows. It is required at E.4 and K.1 ([E.4 rule](#e4-under-rev_s4-a-suspend-that-fails-after-pause)). It is a lab payload, so it does not gate the freeze. It must be pinned before step 7. **Done (27 November):** #787 merged at `7ae4f376`, and its pins PR #789 pinned it there: `observe-suspend.sh` `8b3b12df…`, its test `fcc7f844…`. It ran read-only on the W2″ (A3) install in the m5-obs-e4 window, and its six lines were the predicted ones. It is also M-C.1's pinned observer (M-C.0 item 2) | new | — | done |
| 2 | **Freeze `REV_S4`**: the merge commit of step 1, with the [freeze checks](#rev_s4-and-rev_t4). **Done: `REV_S4` = `1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350`**, all four checks held | new | 1 | done |
| 3 | **G12 delta review `REV_S3..REV_S4`** ([what it reviews](#what-the-g12-rev_s4-delta-reviews)) | new, delta only | 2 | 3–5 h (the two cold reproductions on the lab-host runner, the re-read, the review) |
| 4 | **G9 `REV_T4`** (the DO-NOT-MERGE PR), then **W1‴ B.2** on the Mac: build and sign A4 (`REV_S4`) and B4 (`REV_T4`), and rebuild `vmctl-darwin` from `REV_S4` (new `RA`/`V`). B.2 touches only the Mac and signs with disposable keys, and nothing from it reaches lab02 before step 5. If M5-H2 is refused, B.2's output is discarded (the coordinator's decision: B.2 may run before M5-H2). **B.3 is skipped** ([reuse](#what-is-reused-and-the-checks-that-allow-it-rev_s4)) | redo (marker reused byte for byte) | 2 | `REV_T4` 15 min; B.2 1–1.5 h |
| 4b | **The helper-pair audit `docs/runbooks/m5-helper-pair-audit-rev-s4.md`**, in the form of [the REV_S3 audit](m5-helper-pair-audit-rev-s3.md): A4.1 revisions and checks, A4.2 cold reproduction twice on the lab host (`HELPER_A4`, `HELPER_B4`, which B.2's `bin/node-agent` rows must equal), A4.3 the marker-only diff and the binary analysis, A4.4 what the M5-H2 approver checks. Its **`audit_evidence_sha256`** is the file's SHA-256 at its commit. The REV_S3 audit stays byte-identical at `9728bf92…`, because W1″–W3″, M-C and the install test until step 6b bind it | redo (every hash new) | 2, 4 (in parallel with 3) | 2–3 h incl. review |
| 5 | **M5-H2: HUMAN STEP, the user's approval** (not under the coordinator's 2026-11-22 delegation). The user approves `REV_T4`, `HELPER_A4`/`HELPER_B4`, and the REV_S4 audit with its `audit_evidence_sha256`, having read A4.4 and the step 3 verdict. The approval is quoted verbatim in the W1‴ report. The W5‴ I.1 policy uses this hash, never `9728bf92…`, `baeb7650…` or `ee2eec9e…`. **Hard gate:** it is not asked before step 3's runs are recorded complete | redo | 3, 4b | the user's time |
| 6 | **W1‴ C.2**: verify both releases on lab02 as `release-m3-<REV_S4_8>-<DAY1‴>` and `release-m3-<REV_T4_8>-<DAY1‴>`. The W1‴ report records the W1‴ release bindings, `manifest_cmp=0` and the guest-agent reuse check. **C.2 runs after M-C's last step, or before M-C's r4 plan by the coordinator's decision, never in between** ([why](#when-w1-c2-may-run-relative-to-m-b); M-C's r4 source needs that read repeated) | redo | 5; also 0 | C.2 45 min; W1‴ report PR 1–2 h |
| 6b | **REV_S4 value re-pins** ([below](#rev_s4-value-re-pins)) and their pins PR | redo | 6, 1b, #783's G5 part | 2–3 h incl. review, pins 1 h |
| 7 | **Gate before W2‴** (no lab action). All of these hold: M-C's last step passed; m-c part L passed; the lab02 boot is still `462f4777…` (or a reboot was reviewed); step 1b's and step 6b's pins PRs merged; the M5-H5 approval for A.P (D2) is given; the lab host's free space is plausible against the [A.P arithmetic](#lab-host-capacity-for-w2-and-w3) | — | 0, 0b, 1b, 6b | — |
| 8 | **W2‴** fresh install (D) from A4 with the new `TOOL_SHA`. A.P first, under D2. New day `DAY2‴`, different from `20261120`, `20261122` and `20261127`. New evidence directory `m5-lab02-install-<DAY2‴>` with its own key, sessions and ticket. The node is Ready at D.7, which starts the [REV_S4 time bound](#rev_s4-time-bound) | redo | 7 | 1 h |
| 8b | **m-c part M** on the Mac, after W2‴'s D.8 (the M5-H9(c) precondition) | new | 8 | 15 min |
| 9 | **r4 success-path binding** for the W2‴ install ([step 9 and #783](#step-9-and-783-under-rev_s4)). **Drafted 30 November** ([REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)): M-C was applied on 30 November (MC-R r4, `49f6cfa3…`); W2‴ needs r4's third route-account shape | new | 8, 0 | 2–3 h incl. review (in parallel with W3‴) |
| 10 | **W3‴** (E–G). A.P runs again, under D2. F.0 re-seals the delivery stage with `NODE_UNIT_A4`. E.4 follows the [E.4 rule](#e4-under-rev_s4-a-suspend-that-fails-after-pause), with `observe-suspend.sh` required, and records the source capture's digest. The F.3 clear gate, the capture-store check before F.4 and the F.4/F.5 daemon-versus-wrapper rule all apply | redo in full | 8 | 1.5–2.5 h |
| 11 | **W4‴** (H: handoff A4 → B4). The H.3 digest equality applies as in REV_S3 | redo | 10 | 1 h |
| 12 | **W5‴** (I–K). I.1 is a new policy A4 → B4 with the REV_S4 audit hash. The digest equality is checked before I.2. K.1's suspend follows the E.4 rule | redo | 11 | 1.5–2 h |
| 13 | **W6 r4 pin PR** from the W3‴–W5‴ raw evidence ([checklist](#r4-pin-pr-checklist)) | new | 12, 9 | 2–3 h |
| 14 | **W6** (M.1–M.6) on `InstallM5<DAY2‴>`, with the [W6 decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9) | first run | 13 | 1 h |
| 15 | **Final purge**: the W6 binding PR, `PURGE_SHA` pins, part L (`TEARDOWN=w6`), then part M (`m5-lab02-install-<DAY2‴>/private`) | new | 14 | 2–3 h plus two short runs |

**Superseded from W5‴ (step 12) on** by the [REV_S5 re-freeze revision](#re-freeze-revision-1-december-rev_s5-after-the-transition-launch-fix) (in force from its merge), after W5‴ stopped at I.5 on 30 November. Steps 13–15 are not run for the W2‴ install: M-D tears it down.

B.2 before M5-H2 differs from REV_S3, where B.2 waited for step 5. It costs
nothing if M5-H2 is refused, and it takes about 1.5 h off the path. The
coordinator decided it (27 November): B.2 may run before M5-H2, Mac only,
and its output is discarded if M5-H2 is refused.

### Step 9 and #783 under REV_S4

**#783: merged** (27 November, `e7abe3ec`, head `ff3861a2`), after its Go
and Python runs on the lab host and its review (rv788, which also reviews
M-C). It is the REV_S3 step 9 binding of the W2″ install:
- `InstallM520261127` = `CurrentM5`;
- the frozen copies `install-m5-20261127/` and a strict
  `TestM5InstallInputsAreFrozen`;
- the either-spelling G5 observe test;
- a G10 reset (`AWAITING = True`), with a follow-up pins PR.

**What it becomes: the installation binding that M-C needs.** The W2″ install
will never reach W3″–W5″. Its 11 pending values stay pending, and M-C tears
it down.
- M-C's r4 abandon form needs an `Installation` record for that install,
  and #783 is that record. So M-C builds on #783. #783's title and body are
  re-scoped by the coordinator from "success-path binding" to "the W2″
  installation that M-C abandons". Whether M-C's form reads it as
  `CurrentM5`, as a new `CurrentM5Abandon` or by name is M-C's design.
- Its G5 part is again the right fix: A3 and A4 both have REV_S3's enums,
  and the base has drifted ([base drift](#base-drift-and-the-source-text-checks)).
  Step 6b depends on it.
- Its G10 reset and M-C's r4 revision both change the r4 binary. **The
  coordinator decided:** one G10 pins PR after M-C, covering #783 and M-C,
  not two. It also fills the G5 `test_m5_lab02_observe.py` row.

**REV_S4 step 9** is then the success-path binding of the W2‴ install, in the
[REV_S2 step 9](#rev_s2-step-9-r4-binding-of-the-w2-install-22-november)
form:
- `InstallM5<DAY2‴>` = `CurrentM5`, with name and stage `m5-<DAY2‴>`;
- new frozen copies `internal/m3teardown/testdata/install-m5-<DAY2‴>/` (the
  G3 tool at the new `TOOL_SHA` and its test, `HT` `407fc408…`, `DT`
  `ec0c3532…`), and `TestM5InstallInputsAreFrozen` strict again;
- the W3‴–W5‴ values stay pending;
- `InstallM520261127` stays as a record, like `InstallM520261122`.

It merges after M-C is applied and is rebased on M-C's pins. It has no G5
item: #783 carried it.

### REV_S4 step 9: r4 binding of the W2‴ install (30 November)

Step 9 of the [REV_S4 order](#rev_s4-order-and-dependencies), in the
[REV_S3 step 9](#rev_s3-step-9-r4-binding-of-the-w2-install-27-november)
form (#783). r4 gets a new `Installation`, `InstallM520261130`
(`internal/m3teardown/m5.go`), and `CurrentM5` now binds it: the
success-path binding of the W2‴ install. The W3‴–W5‴ values stay pending.
`InstallM520261127` (the W2″ install) and its M-C abandon bindings
(`InstallM5W3ppAbandon`, `InstallM5W3ppColdAbandon`, still
`CurrentM5Abandon`, and `InstallM5W3ppColdAttachAbandon`) are unchanged
records, as are `InstallM520261122`, `InstallM5W5Abandon`,
`InstallM520261120` and `InstallM5W3cAbandon`. The values come from the
[W2‴ report](../reports/m5-lab02-w2ppp-2026-11-30.md) (#827, merged
`f3cdc110`; its "What step 9 needs from D" table) and the
[W1‴ report](../reports/m5-lab02-w1ppp-2026-11-27.md). They were copied by
script from the raw evidence `m5-lab02-install-20261130/` outside
`private/` (each command's `output.txt` receipt line and start, `seal`,
`plan`, `ids.txt`). No lab access was used, and no `private/` directory was
opened.

**M-C first.** M-C was applied on 30 November by MC-R r4 (r4 `49f6cfa3…`,
`w3pp-e4-cold`, accept-loss route; [report](../reports/m5-lab02-mc-2026-11-28.md#mc-r-r4-pass-accept-loss-teardown-applied-30-november)),
and m-c part L passed. Step 9's base contains the pins PR that filled the
G10 rows at `d3f761a2`.

**Recorded values** (bound by `TestM5W2pppRecordedValues`, which rebuilds the
reports' rows from the installation; the one-value mutants in
`TestM5W2pppRecordedValuesCatchMutations`, mostly to the W2″ value, each
fail it):

| r4 field | W2‴ value |
| --- | --- |
| `Name`, `Stage` | `m5-20261130`, `/opt/agents-cloud-lab/m5-teardown-20261130` (new: M-A's, M-B's and M-C's anchors and stages are still on lab02) |
| `Day`, `JournalFrom`–`JournalTo` | `2026-11-30`, `15:36:00`–`15:40:00` (the report's window around the command starts 15:37:04–15:39:00; `node-prepare` ended 15:39:02) |
| `CommandStarts` | `data-fs 15:37:04`, `route-account 15:37:20`, `cp-prepare 15:37:54`, `cp-start 15:38:07`, `node-prepare 15:39:00` |
| `ReceiptPrefixes` | the five full hashes `2a1f0624…`, `4782974f…`, `969a709a…`, `f5682b26…`, `d5a90374…`; `JournalPrefix` `""` (the M.0 line-sequence binding) |
| `BootID` | `c1613882-bc6d-4db9-8b52-352ee9565fe3` (the boot accepted for MC-R; W1‴ C.2 ran on it) |
| `ReservedNodeID` | `e316599210fc843bb25cb386148ce1d0` |
| `DatabaseName`, `DatabaseRole` | `ac_m5_fb8193ae1888`, `ac_m5_0ddf865f654b` (the CP account 987/987 is read from the `cp-prepare` receipt at plan) |
| `ToolDir`, `TicketSource` | `/opt/agents-cloud-lab/m5-install-784d3044-20261130`, `…/node.ticket` |
| `ToolSHA256`, `ToolTestSHA256` | `784d3044…`, `dfa26a42…` (the test is not on lab02; its rule stays `Optional`) |
| `ToolKeyMode`, `ToolKeySHA256` | `0400`, `aa259aac…` (W2‴'s new key) |
| `CPUnitSHA256`, `ControlPlaneSHA256`, `VMCTLSHA256`, `NodeAgentSHA256` | `6178afe7…` (unchanged), `12c01bac…`, `c511f9dc…`, `HELPER_A4` `e126d95e…` |
| `ServicePlanPrefix`, `AuthorizedKeyPrefix`, `FragmentSHA256` | `79d89cff…` (the file hash, not `plan_sha256` `b4c14a20…`), `5a723462…`, `5be9bc98…` (= W2–W2″) |
| `SSHActive`, `RunSSHDFound`, `RelayProjectPercent`, forwarding account | **`false`, `true`** (route-account: `ssh_service_was` `inactive`, `reloaded` `false`, `run_sshd_created` **`false`**; W2″ was `inactive`, `false`, `true`), `50`, 999/988 (`m5Layout`, unchanged) |
| `Inputs` | A4 `release-m3-1931f0d5-20261127`, B4 `release-m3-98d28e2b-20261127`, `candidate-aXSTmFd4`, `release-v1.16.0-x86_64`. The older releases stay on lab02 as evidence, and this installation does not bind them |
| `M5` lab filesystem | **`/dev/loop0`, mount `52`**, data XFS mount `48` on `253:16`, the image at `…/lab-m5-workspace-fs/workspace.xfs` of 68,719,476,736 B (new; MC-R r4 removed W2″'s), label `ac-m5-ws`, `/dev/vdb` |
| `M5` candidate, kernel, Firecracker, jailer | unchanged (the guest-agent reuse check; W2‴'s `minimal-verify` output is byte-equal to W2″'s) |
| `M5.HelperA`, `M5.HelperB` | `HELPER_A4` `e126d95e…`, `HELPER_B4` `189d7110…` |
| `M5.HandoffToolSHA256`, `M5.DeliveryToolSHA256`, `M5.FaultState` | unchanged: `407fc408…`, `ec0c3532…`, `/opt/agents-cloud-lab/m5-g4-fault` |
| `M5.FaultSettled` | empty |

**The route-account shape: r4's third.** W2‴'s `route-account` found
`ssh.service` inactive, as W2″ did, but `/run/sshd` was already there: MC-R
r4's plan had made it on this boot and left it in place. The G3 tool journals
only its own `mkdir`, so the receipt says `run_sshd_created` `false` and the
journal has neither a `route-account` `directory /run/sshd` line nor a
`reload`. r4 had two shapes, both tied to `SSHActive` (`run_sshd_created` =
`!SSHActive`), and neither binds this receipt. Step 9 adds a third, as the
field `Installation.RunSSHDFound` (only with `SSHActive` false; `false` for
every earlier installation, so their bindings are unchanged):
- `checkReceipts` requires `run_sshd_created` = `!SSHActive && !RunSSHDFound`
  and `reloaded` = `SSHActive`; both keys must be present (a missing key no
  longer reads as `false`, which is this shape's value), and a binding that
  is both active and found refuses;
- the expected journal has the `route-account` `directory /run/sshd` line
  only when route-account created it, so this shape's journal is 69 lines
  (route-account 6);
- `/run/sshd` is left in place, as found (`LeftInPlace`), and the allowlist
  says "ssh.service was inactive and /run/sshd already present (no journal
  directory /run/sshd; no reload)".

`TestM5RouteAccountShapes` checks the three shapes' receipts (every
combination of `ssh_service_was`, `run_sshd_created` and `reloaded`), their
journals and their allowlist text. `TestM5PlanBindsTheFoundRunSSHDShape`
plans the fixture in this shape, and refuses it with `run_sshd_created` or
`reloaded` true, `ssh_service_was` `active`, either key missing, a stray
`/run/sshd` or `reload` journal line, or W2″'s route-account journal.

**Pending until the r4 pin PR after W5‴** (`M5.Pending`, each a stand-in;
`plan` and `apply` refuse first):
- W3‴: `M5.DeliveryStage` (F.0 re-seals `…/m5-delivery-ec0c3532-<DAY_D‴>` with `NODE_UNIT_A4`), `M5.FaultCheckpoint`, `M5.FaultOwner` (F.2);
- W4‴: the seven handoff values;
- W5‴: `M5.Transition`, held at `m5RerunSuccessTransition` (the database is fresh).

**New name, stage, anchors and boot.** The W2‴ installation's are
`m5-20261130`: the anchors `/etc/.agents-cloud-recovery-m5-20261130`,
`/opt/…`, `/var/lib/…` and `/var/lib/agents-cloud/.recovery-m5-20261130`, and
the stage `/opt/agents-cloud-lab/m5-teardown-20261130`. The
[W6 binding](#w6-binding-checklist) rule (a `Name` other than `m5-20261120`,
`m5-20261122` and `m5-20261127`) holds. The three G10 payloads still name
M-C's stage, anchors and boot; the r4 pin PR moves them
([checklist](#r4-pin-pr-checklist), item 7).
`TestM5PayloadsNameTheStageOnlyOncePinned` requires the payloads to name
`CurrentM5Abandon`'s (M-C's) while `CurrentM5` is pending, and `CurrentM5`'s
once it is not.

**Frozen copies; step 6b's allowance ends.**
`internal/m3teardown/testdata/install-m5-20261130/` holds the bytes W2‴ ran
(the G3 tool `784d3044…`, 79,280 B, and its test `dfa26a42…`, both at their
`254175f3` pins) and the unchanged handoff and delivery tools (`407fc408…`,
`ec0c3532…`). `TestM5InstallInputsAreFrozen` compares the live files with
this copy **strictly** again. The release-pin region allowance of REV_S4
step 6b now only describes how the W2″ copy differs from the W2‴ one, in the
history chain `install-m5-20261121` → `install-m5-20261122` →
`install-m5-20261127` → `install-m5-20261130` (each step: release-pin regions
only, plus the two `m5REVS3Rewrites` between the W2′ and W2″ copies).

**No G5 item.** #783 carried it ([step 9 and #783](#step-9-and-783-under-rev_s4)).

**The r4 binary changes.** `CurrentM5` and the route-account check changed,
so a binary built from this PR is not `49f6cfa3…` (MC-R r4's pin). Under the
#607 rule this PR resets the pins: `test_m5_g10_pins.py` `AWAITING = True`,
and the five G10 rows and both payloads' `TEARDOWN_SHA` are
`<pinned at merge>`. A binary built from it also plans nothing, because of
the pending values.

**`SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…`.**
`49f6cfa3…` was used: MC-R r4 staged it on M-C's stage
`m5-teardown-20261127` and applied it. It is not added, as REV_S3 step 9 did
not add `7b36a639…`: a used stage is never restaged, so `WHAT=replace` never
needs to remove it there, and adding it would let a send remove the binary
M-C's applied teardown ran with from M-C's stage. The W2‴ stage
`m5-teardown-20261130` has never held a binary; the r4 pin PR after W5‴,
which moves the payloads to it, decides the list for that stage.

**Pins PR after the merge:**
- M.1: build `lab-m5-teardown` twice from `git archive <merge>` in fresh
  `golang:1.27.3` containers on the lab host (empty caches, no volumes, no
  `--privileged`, 4 CPU / 8 GB, release flags), and require two equal hashes;
- fill `TEARDOWN_SHA` in `teardown-stage.sh` and `teardown-run.sh` (one
  value) and the five G10 rows from the merged bytes;
- in `test_m5_g10_pins.py`, set `AWAITING = False`, `G10_MERGE` and
  `TEARDOWN_SHA`, keeping the four `SUPERSEDED`;
- record the fill in the G10 gap row and in the M-C.0-style
  "**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line the test reads.

That pin stages nothing on lab02 yet. The payloads still name M-C's used
stage, so a stage attempt refuses until the r4 pin PR after W5‴ moves them.

### What is reused, and the checks that allow it (REV_S4)

- **The guest agent and the minimal candidate `candidate-aXSTmFd4`: reused.
  B.3 is skipped.** The guest-agent sources are unchanged from `REV_S3`:
  - At this preparation, an import read of `cmd/guest-agent` at
    `3cadf7d1` finds 20 packages (the command and the 19 internal packages
    of REV_S3's E2). It is a superset over every `GOOS`, with no Go
    toolchain here. `internal/vmm/firecracker` is not among them, and the
    freeze check limits the diff to that package.

  The checks stay, in the [REV_S3 way](#what-is-reused-and-the-checks-that-allow-it-rev_s3),
  with `3cadf7d1` as the base:
  1. **Early check (no build), in the delta.** In a `REV_S4` worktree,
     `git diff --name-only 3cadf7d1 <REV_S4> -- $(GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list -deps -f '{{.Dir}}' ./cmd/guest-agent | sed "s|^$PWD/||" | grep -v '^/') go.mod go.sum`
     prints nothing.
  2. **Binding check (W1‴).** A4's signed manifest row for
     `bin/guest-agent` and C.2's extracted `bin/guest-agent` both equal
     `656c6a33…`.

  A mismatch in either is a stop before step 6b: the build is not the one
  the delta reviewed. B.3, with its G16 and G3 candidate pins, then runs
  only by the coordinator's decision. M-C keeps the candidate (r4 keeps its
  inputs). `minimal-verify.sh` re-verifies it read-only in W2‴.
- **The G7 delivery wrapper (`DT` `ec0c3532…`, `deliver.sh`,
  `delivery-stage.sh`) and the handoff tool (`HT` `407fc408…`,
  `handoff-*.sh`)**: reused byte for byte. The node CLI, helper responses
  and config schema they depend on are unchanged.
- **The G5 observers: unchanged**, because A4 has REV_S3's enums. That
  includes `observe-qualification.sh` and `observe-runtime.sh`, and so the
  G14 driver's `OBSERVE_QUALIFICATION_SHA256` `45cb3fd5…` and
  `DELIVER_SHA256` `7e20b288…`. The base-drift note
  [above](#base-drift-and-the-source-text-checks) stays.
- **Unchanged pinned files.** `test_m5_g11b_pins.py`, `test_m5_g16_pins.py`,
  `test_m5_g11a_pins.py` and `test_m5_purge_pins.py` pass at each pins merge.
  That covers the G4 fault payloads, G8, G19 parent capacity, the G18 cancel
  paths, the G16 minimal payloads and the G11a release verify.
- **`observe-suspend.sh`** (step 1b) is a **required G5 observer at every
  suspend from W3‴ on**: E.4 and K.1, on pass and on stop. W3″ showed that no
  pinned payload prints anything about the suspend's helper call.
  - A4's helper, like A3's, logs nothing about a failed suspend. Each call's
    outcome and `duration_ms` therefore come from the node's
    `helper_call … call=checkpoint_suspend` lines (`node-journal.sh`), not
    from this observer.
  - The observer (#787, inputs `OWNER=`, `CHECKPOINT=`, `SUSPEND_OP=`)
    prints the helper-side state, in six lines: `suspend_intent` (present,
    size, mode, uid, whether the checkpoint and start op match, `issued_at`),
    `suspend_receipt present=`, `capture_dir present= entries=`,
    `jail_snapshot memory_bytes= state_bytes=`,
    `vmm_paused pid= vcpu_threads= utime_stime_delta=` and
    `artifact_store ck_present= ownership_present=`. So it shows whether the
    intent is retained and the VMM is paused.
- **Kept on lab02 by M-C:** the Firecracker/jailer release, the kernel, the
  candidate, and the release directories of earlier passes, as evidence.
- **The data XFS on `/dev/vdb`** (M5-H11) is kept. The lab XFS image is not
  reused: W2‴'s `data-fs` creates a new one.
- **Not reused:** everything of the W2″ install. That is node `0eabb6ed…`,
  database `ac_m5_4a3825f4b439`, the accounts, keys, sessions and nonce
  files, policy A `01dc1c42…`, template `47a3418b…`, machine `18e16529…`,
  checkpoint `1189de3d…` and the continuity nonce `$P/nonce-w3pp`.
- **Decisions that carry over:** M5-H1, M5-H3, M5-H4, M5-H11 and the W6
  end-of-run decisions. Given again: M5-H2 (the user's, step 5) and the
  M5-H5 A.P approval (D2).

### REV_S4 value re-pins

This is the [REV_S3 value re-pins](#rev_s3-value-re-pins) form (step 6b),
applied to A4. Every value comes from W1‴'s B.2 and C.2, the delta's E4 and
the REV_S4 audit, each re-read read-only. The PR does not merge before the
W1‴ report records C.2 as passed.

**G3 tool constants** (`scripts/lab/m5_lab02_install.py`, only the block from
`PLACEHOLDER` to `GUEST_AGENT_SHA`):

| Value | REV_S4 value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.<REV_S4_8>` | delta E4; W1‴ B.2 `VER` |
| `RELEASE_PINS` `bin/control-plane` | `<delta>` | E4; W1‴ release bindings |
| `RELEASE_PINS` `bin/vmctl`, `RELEASE_COMPANION_SHA` | `<delta>` | E4; W1‴ release bindings and B.2 companion |
| `RELEASE_PINS` `bin/node-agent` (`HELPER_A4`) | `<audit A4.2>` | audit A4.2; W1‴ release bindings |
| `HELPER_B4` (install test, H.1, I.1) | `<audit A4.2>` | audit A4.2; W1‴ release bindings (B4) |
| unit, sysusers | **unchanged**: `6178afe7…`, `648519ac…` | `internal/serviceinstall` is unchanged since `3cadf7d1` (freeze check) |
| `GUEST_AGENT_SHA`, `CANDIDATE_NAME`, `CANDIDATE_PINS` | **unchanged**: `656c6a33…`, `candidate-aXSTmFd4` | the reuse checks |
| `RELEASE_ARCHIVE_SHA` | `<W1‴>` | W1‴ B.2 archive |
| `RELEASE_MANIFEST_SHA` | `<W1‴>` | W1‴ B.2 manifest; the report's verbatim manifest |
| `RELEASE_KEY_ID` | `<W1‴>` (a new disposable A4 key) | W1‴ B.2 `key_id` |
| `RELEASE_DIR_NAME` | `release-m3-<REV_S4_8>-<DAY1‴>` | W1‴ frozen inputs; C.2's release dir on lab02 |

**Install test** (`test_m5_lab02_install.py`, only its pins section):
- `AUDIT` = `m5-helper-pair-audit-rev-s4.md` and `AUDIT_EVIDENCE_SHA` = its
  hash. Its A4 rows equal the pins.
- The W1‴ report path, in place of `W1PP_REPORT`.
- The source anchors stay in their `REV_S3` spelling, which is also
  `REV_S4`'s. The either-spelling rebind check of step 6b stays.

**`TestM5InstallInputsAreFrozen`** is relaxed to the two release-pin regions
against `CurrentM5`'s copy: `install-m5-20261127` once #783 has merged, as
#567 and step 6b did. Step 9 makes it strict again.

**Dependent values for W2‴–W6:**
- `TOOL_SHA`, `TOOL8` and `S` (D.1–D.6, G3): `TOOL_SHA` =
  `784d3044b9a551eece1a834a743ce9205ec27f962e274712be11d08b5b5669ca`, the G3 tool's row in the
  [pins table](#pins-of-the-committed-m5-files) (filled by the pins PR at
  `254175f3`); `TOOL8=784d3044`;
  `S=/opt/agents-cloud-lab/m5-install-784d3044-<DAY2‴>`. `7a26d05b…` stays r4
  history (`InstallM520261127`) and is never sent again.
- `RA`/`V` and the G14 `vmctl_sha256`: from W1‴'s `vmctl-darwin`.
  `89b1e70a…` (REV_S3) is never used again.
- `HELPER_A4`/`HELPER_B4` everywhere `HELPER_A3`/`HELPER_B3` stood.
- `NODE_UNIT_A`/`NODE_UNIT_B`: from W3‴'s F.0 and W4‴'s H.1.
- The I.1 policy: `HELPER_A4`, `HELPER_B4` and the REV_S4 audit hash.
- H.1: `REL_T` = `<REV_T4_8>`, `DAY_T` = `<DAY1‴>`.
- The named journal lines: W3‴'s `RESUME_OP`, `SOURCE_OP` and last resume
  event.
- Unchanged: `DT`, `HT`, `DELIVER_SHA256` `7e20b288…` and
  `OBSERVE_QUALIFICATION_SHA256` `45cb3fd5…`.

**The pins PR** fills, from the merged bytes:
- the two G3 rows (the tool's row is the new `TOOL_SHA`);
- `G11B_FILES`, with the merges named;
- `AWAITING_PINS`, emptied.

No G14 driver or G16 row changes.

**Step 6b values (prepared 28 November, completed 30 November).** The re-pin
PR was drafted after W1‴ B.2 and M5-H2, and before W1‴ C.2, which ran after
M-C's last step. The W1‴ report
([`m5-lab02-w1ppp-2026-11-27.md`](../reports/m5-lab02-w1ppp-2026-11-27.md),
#794, merged `1a3da354`) records B.2 passed (27 November) and C.2 passed on
lab02 (30 November, boot `c1613882…`). M5-H2 for the REV_S4 pair
was given on 28 November. The user's answer, verbatim: "Approve M5-H2". Its
option text: "Approve the pair, the audit hash 7f7d3c99…, and the E.4 rule
exactly as stated in audit section A4.4. Your answer will be quoted word for
word in the W1‴ report, and the W5‴ I.1 policy uses this hash." The values come
from the G12 REV_S4 delta (F4; #793, merged `e22d18b5`), the REV_S4 audit
(#795, merged `064a90c6`; `audit_evidence_sha256`
`7f7d3c99f6aa1cdada67c12030caa39b1c5fdbb07a27ce8131f10ea48fae31d8`) and the
W1‴ report. C.2 confirmed the two values only it could, and filled none:

| Value | REV_S4 value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.1931f0d5` | F4; W1‴ B.2 `VER` |
| `RELEASE_PINS` `bin/control-plane` | `12c01bac218033515f555b5d279c54b62c41b8672bba163bbc67f68b67219256` | F4; W1‴ release bindings (equal) |
| `RELEASE_PINS` `bin/vmctl`, `RELEASE_COMPANION_SHA` | `c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551` | F4; W1‴ release bindings and B.2 companion |
| `RELEASE_PINS` `bin/node-agent` (`HELPER_A4`) | `e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11` | audit A4.2; F4; W1‴ release bindings |
| `HELPER_B4` (install test, H.1, I.1) | `189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f` | audit A4.2; W1‴ release bindings (B4) |
| unit, sysusers | unchanged (`6178afe7…`, `648519ac…`) | W1‴ B.2 (both releases) |
| `GUEST_AGENT_SHA`, `CANDIDATE_*` | unchanged (`656c6a33…`, `candidate-aXSTmFd4`) | signed half: F4, audit A4.2 and W1‴ release bindings; extracted half: C.2's guest-agent reuse check (holds in both extracted releases; B.3 not run) |
| `AUDIT`, `AUDIT_EVIDENCE_SHA` (install test) | `m5-helper-pair-audit-rev-s4.md`, `7f7d3c99…` | M5-H2 (step 5) |
| `RELEASE_ARCHIVE_SHA` | `ff945d7699c94a3aad6c2bdae1725867edfa0758ba9ce7234245221ead5fb1e4` | W1‴ B.2 archive |
| `RELEASE_MANIFEST_SHA` | `6cb047b2b079227274d3fab3c82910a90efcda2d4fd69a0abb4c3baa6515e01e` | W1‴ B.2 manifest; the appendix's verbatim manifest (2,236 B with its newline) |
| `RELEASE_KEY_ID` | `0d5a31413b8fb2d278905b019e326e200a1fdd714ef250796f9bb863ebac89ee` | W1‴ B.2 `key_id` |
| `RELEASE_DIR_NAME` | `release-m3-1931f0d5-20261127` (`DAY1‴` `20261127`) | W1‴ frozen inputs (`DAY1‴`); C.2's release dir on lab02 (`/opt/agents-cloud-lab/release-m3-1931f0d5-20261127`) |
| W1‴ report (install test `W1PPP_REPORT`) | `docs/reports/m5-lab02-w1ppp-2026-11-27.md` | #794, merged `1a3da354`; C.2 passed |
| `RA`, `V`, the G14 `vmctl_sha256` | runbook values only, not in this PR: `RA=~/.local/share/agents-cloud-tools/m3-release-1931f0d5-20261127`, `V=$RA/tools/vmctl-darwin` `edba74cc381ece77c004d88683319c702d4d871b10912f9f04a9fe4558fde1da` | W1‴ B.2 (`vmctl-darwin`) |
| H.1 `REL_T`, `DAY_T` | `98d28e2b`, `20261127` | W1‴ B.2 |
| `TOOL_SHA`, the two G3 pin rows | tool `784d3044…`, test `dfa26a42…` | the pins PR at #799's merge `254175f3` |

**The C.2-dependent items: resolved.** The tool holds every value above, so
`require_pins()` passes; C.2 confirmed two of them and filled nothing. While
C.2 was pending, `test_m5_lab02_install.py` kept `W1PPP_REPORT = None`, and
`W1PPP_C2_PENDING` named `W1PPP_REPORT`, `RELEASE_DIR_NAME` and
`GUEST_AGENT_SHA`, so each test that reads the report failed in
`w1ppp_report()` with "W1‴ C.2 pending". With the report merged, the re-pin
PR sets `W1PPP_REPORT`, empties `W1PPP_C2_PENDING` and reads the C.2 labels
(the release dir on lab02, the guest-agent reuse sentence) from the merged
report, as #623 did for W1″. C.2's extracted `bin/guest-agent` is
`656c6a33…` in both releases, so the candidate is reused and B.3 is not run.
`CurrentM5` stays `InstallM520261127` until REV_S4 step 9 binds the W2‴
install, so `TestM5InstallInputsAreFrozen` keeps the two-region allowance
against `install-m5-20261127`.

**Source drift.** #783 (REV_S3 step 9, merged `e7abe3ec`) already fixed the
G5 observe test, and `test_m5_lab02_observe.py` passes at this base. The
install test's two REV_S3 rewrites are part of the W2″ frozen copy, so this
re-pin changes nothing outside the tool's release block and the test's pins
section. `TestM5InstallInputsAreFrozen` allows only those two regions against
`install-m5-20261127`. #797 (test-only `hostruntime` infrastructure, merged
`3b437c77`) and the M-C and W1‴ C.2 merges up to `1a3da354` touch no G3 or G5
file, so they do not change this step.

**Pins PR, done (30 November).** #799 merged as `254175f3` (head
`6d37ee37`; `git diff 6d37ee37 254175f3` is empty for both files):
- **`TOOL_SHA`** (D.1, the G3 tool's row) =
  `784d3044b9a551eece1a834a743ce9205ec27f962e274712be11d08b5b5669ca`, so `TOOL8=784d3044`. Its test is
  `dfa26a4298da6c75727bbea649f331475abb7d37c7be0870ed8d9853a6cfd010`.
- `test_m5_g11b_pins.py` names `254175f3` for both files, the G3 gap row names
  that merge, and `AWAITING_PINS` is empty.
- W2‴'s stage is `S=/opt/agents-cloud-lab/m5-install-784d3044-<DAY2‴>`.
- Every other `TOOL_SHA` site is history and stays: A3's `7a26d05b…`
  (`InstallM520261127`, the frozen copy `install-m5-20261127`), A2's
  `a2f00b25…` (`InstallM520261122`), the first pair's `273c19d5…`, and the M3
  tool's `f18bcf15…`. No payload or test embeds the M5 tool's hash: D composes
  `TOOL_SHA` from this row.

### E.4 under REV_S4: a suspend that fails after Pause

**The failure mode, now known.** These facts hold at `REV_S3`, and the fix
does not change the shape:
1. Once `Pause` has run, every failure retains the suspend intent and never
   resumes the guest (`checkpoint_backend_linux.go:161-178`).
2. The checkpoint stays `suspending`. The VMM stays alive and paused, and
   the machine and checkpoint reservations stay held.
3. Retries refuse at once on the retained intent. So a success after a
   failure means that the failure came before Pause.
4. About 2 minutes after the admission, `runtime_current` expires. From then
   on the node fails at `suspend-authorize` and stops calling the helper.

No typed path settles it. The fix makes the create's own cut-off unlikely,
but the checkpoint grant still caps the create at about 28 s, and after that
the same failure follows. A4's helper logs no reason, so a node failure line
cannot say whether it came before or after Pause. **A failure that is not
followed by a success is treated as post-Pause.**

**Rule (W3‴ E.4, W5‴ K.1, and any suspend from W3‴ to W6).** It replaces
E.4's "Pass: the operation succeeds" sentence for the ‴ pass. The rest of
E.4 (`qual-e4`, the selection lines) is unchanged.
`observe-suspend.sh` is required at S2 and S3.

| Point | Action | Pass, or stop |
| --- | --- | --- |
| S0 | Send the suspend once. Record the admission time (CP 202) and the `df` line ([capacity](#lab-host-capacity-for-w2-and-w3)) | — |
| S1 | At admission + 60 s, read `vmctl user checkpoint` (read-only) | `suspended` → go to S2. Otherwise go to S3 now; do not wait for the 5-minute `watch` |
| S2 | `observe-runtime.sh`, `observe-holds.sh` `MACHINE=<MACHINE>` and **`observe-suspend.sh`** with `OWNER=<OWNER> CHECKPOINT=<CHECKPOINT> SUSPEND_OP=<SUSPEND_OP>` (the observer takes no `OPERATION=`), and `node-journal.sh` with `SINCE=` at most 60 s before the admission and `UNTIL=` now (at most 3600 s apart, its own refusal) for the `helper_call` lines | **Pass**, in addition to E.4's existing lines: the node's `helper_call … call=checkpoint_suspend` lines for the operation end in exactly one `outcome=success`, and the time from admission to `suspended` is recorded. Failures before the success came before Pause (fact 3). They are recorded as a deviation for the review. A time over 20 s is reported, because the 30 s grant is the next ceiling |
| S3 | **Stop at once**, at the first of these: not `suspended` at S1; two consecutive node `checkpoint_suspend` failures for the operation in any read; a failure with no later success at S2; a `vmctl user watch` timeout | Send nothing that changes state: no resend, no restart of node, helper or CP, no VMM kill, no `checkpoint-delete`, no M5-H6 step. Take **one** read-only round, with pinned payloads only: `observe-suspend.sh`, `observe-runtime.sh`, `observe-holds.sh MACHINE=`, `observe-qualification.sh` with `CHECKPOINT=`, one `node-journal.sh` send from at most 60 s before the admission to now (at most 3600 s; if more has passed, its last 3600 s, and the gap is reported), the lab01 check and `df`. On a checkpoint with no manifest, `observe-qualification.sh` with `CHECKPOINT=` exits 3 (`checkpoint_store_none`, the fail-closed refusal of W3″'s `qual-g` and m5-obs-e4's `qual-obs`). That is the expected answer, not a second stop, and it is not resent without `CHECKPOINT=`. Then close, reopen the gate with a line naming the operation and checkpoint, and report the node lines verbatim |
| S4 | **Settlement** (the coordinator, not the operator) | No typed path exists after Pause. The install is abandoned with an M-C-style abandon teardown (r4's form for this state; M-C's revision covers it if it is general), then a fresh install. A failure with the guest provably still running is a review decision, because the stop table's E row fits neither case |

Stop row, in force with this section for W3‴–W6 (the frozen
[stop table](#settlement-and-stop-table) is not edited; this section wins):
"W3‴ E.4 or W5‴ K.1: the suspend fails after Pause (S3)". The state is `suspending`, the
VMM is paused, the intent is retained and the reservations are held. The
action is none: stop, take the read-only round, and leave the settlement to
the coordinator (an abandon teardown).

**Follow-up (open, D5, not in `REV_S4`): a typed recovery for a post-Pause
failure.** [CKP-105](../security/findings-register.md#ckp-105) stays
`fixed (#784)`, and its open follow-up points to the design
[checkpoint-post-pause-recovery.md](../design/checkpoint-post-pause-recovery.md)
(#791, merged at `d080c192`, status **Proposed**, not implemented). That
design belongs to D5. The candidate forms this plan started from:
- **(a) Resume-from-paused.** The helper proves that the VMM is the same
  process (PID, start ticks, cgroup) and is paused. It removes the partial
  snapshot files, resumes, clears the intent, and reports a typed suspend
  abort. The CP then marks the checkpoint failed, releases its reservation
  and puts the machine back to `running`.
- **(b) Abort to stopped.** Kill the VMM, release everything, and fail the
  checkpoint. This loses the guest's memory state.

Both need CP state, node reconciliation that survives the 2-minute
`runtime_current` expiry, and crash tests. #791 proposes (a) as a typed
suspend abort commanded by the CP, with its own grant scope instead of
`runtime_current`, only when a signed read-only probe proves the exact live
owner, and a held `suspend_recovery_required` state for every other residue.
It is for a later release on the base. Nothing in it changes `REV_S4` or
this plan's S3 stop.

### REV_S4 time bound

**REV_S3's 9-day bound applies to `REV_S4` unchanged:** W6's M5-H7 revoke is
sent within **9 days of W2‴'s D.7**, and no window's A starts after
D.7 + 9 days.

Re-derived, following the [REV_S3 time bound](#rev_s3-time-bound):
- **The code is the same.** Each of these is unchanged between `3cadf7d1` and
  `REV_S4` (freeze check):
  - the CP's 1,024-row cap (`internal/enrollment/qualification.go:95`);
  - the node-local archive cap (`internal/nodeclient/recovery.go:259`);
  - the renewal cycle in `internal/nodeclient`;
  - the helper's lane-journal and pool retention (#557, #577).

  A.1 (`0069`), `0071`, A.2 and #635 are not in `REV_S4`. So, as at
  `REV_S3`, nothing prunes the CP's `node_qualifications` table or the node's
  `qualification-history` directory.
- **The rate is the same.**
  - The renewal does not reach the changed call. Its smoke builds its
    client through the changed `New` (`runner_linux.go:252`, 2 s) but never
    calls `CreateFullSnapshot`, and its other requests keep the 2 s bound
    (re-check 3). No qualification source calls the checkpoint suspend.
  - So the cycle stays M-B's 867.5 s: 851.0 s from acceptance to the next
    challenge, plus a 16.6 s smoke.
  - 86,400 / 867.5 = 99.6 rows a day, so 1,024 rows take 1,024 / 99.6 ≈
    10.3 days (10.15–10.55 over the measured spread).
  - Had the renewal reached the create, the fix could only lengthen a step,
    so the rate could only fall.
- **The bound is the same.**
  - 9 days is at most about 910 rows, so 1.15–1.55 days of margin before the
    CP cap.
  - The archive cap follows one renewal later, at once if H.2 changes the
    generation after the CP cap.
  - W4‴'s handoff does not reset the count, because the count is per node
    ID.
- **The rule for W2‴–W6 is REV_S3's:**
  - Every window's A records `d7_plus_9d=<UTC>` (W2‴'s D.7 plus 9 days).
  - It also records the retention observation rule (condition 3, N3) with
    its `captures_total` and `retention_event` reads.
  - The lane-journal limits stay backstops: about 9 days of continuous
    deferral to the 2,048-entry journal, a failing prune, and fences.
    Tenant allocations are still not pruned in A4 (#635 is not in it).
- **Other limits constrain the windows, but are not this bound.** The W2‴
  sessions expire 12 h after login (W2″'s expired at 04:12Z the next
  morning). The planned path is about 1–2 days of windows, well inside
  9 days.

### Lab host capacity for W2‴ and W3‴

**Observed.** The parent's `/` is shrinking because other tenants are
writing; W2″ and W3″ attributed it to the fiscal-central-pilot postgres:

| Time (27 November, UTC) | `avail` | Source |
| --- | --- | --- |
| 13:40 | about 148 GB | the coordinator |
| 15:32 | 132,248,170,496 B (123.2 GiB) | W2″ r2 A.P |
| about 15:59 | 120,897,974,272 B (112.6 GiB) | W2″ r3 A.P |
| 16:30 | 117,346,418,688 B (109.3 GiB) | W3″ A.P |
| 16:41:49 | 116,973,412,352 B (108.9 GiB) | W3″ close `df` |
| 17:00 | about 109 GB | the coordinator; read here as `df -h`'s `109G`, consistent with 16:41's 108.9 GiB |
| about 19:50 | about 109 GB | the coordinator, when it lowered the labci gate to 100 GB |
| 21:05:15 | 113,585,061,888 B (105.8 GiB) | #785's review, `df -B1 --output=avail /` on the lab host |

The fall is bursty. It was about 11 GB in the 27 minutes to 15:59, and about
0.4 GB in the last 12 minutes of W3″. No rate can be predicted from it.

**A.P arithmetic (W2‴ and W3‴).** The approved form is that of W2″ r3 and
W3″, where `G` is lab02's `vda` plus `vdb` `remaining_growth_bytes`:

```text
approved_margin = avail − G ≥ 32,212,254,720 B (30 GiB)

G at W3″'s A.P = 15,735,324,672 + 60,481,568,768 = 76,216,893,440 B (70.98 GiB)
pass line      : avail ≥ 76,216,893,440 + 32,212,254,720 = 108,429,148,160 B (100.98 GiB)
at 16:41:49Z   : 116,973,412,352 − 76,216,893,440 = 40,756,518,912 B (37.96 GiB), so 8,544,264,192 B (7.96 GiB) above the pass line
in-window stop : avail − G < 10 GiB, i.e. avail < 86,954,311,680 B (80.98 GiB)
```

- **M-C does not lower `G`'s basis.** Deleting the lab XFS image inside
  lab02 frees no host allocation without a discard path. So `G` stays at
  most 76.2 GB, and W2‴'s new image reuses guest blocks. W3‴'s A.P uses its
  own `G`, which can only be equal or smaller.
- **Actual writes are small.** lab02's allocations grew by about 1.5 MB
  between W2″ r3 and W3″. The `G` bound is the worst case, and
  `pause_on_enospc` is the backstop.
- **The labci test guard no longer blocks the plan.** The coordinator
  lowered `labci-run.sh`'s guard from 120 GB to 100 GB at about 19:50Z on
  27 November. Other tenants hold the parent at about 109 GB, and test
  containers are transient. The guard reads `df -BG`, so it refuses below
  100 GiB (107,374,182,400 B), which is still under the A.P pass line
  above. #783's runs (step 0) and #786's runs (step 1) have run under it.
  The delta's reproduction and `go vet` (step 3) and A4.2's cold
  reproduction (step 4b) need it too. The runs leave caches and images on
  the parent, and their owners clean them up before step 7's arithmetic is
  read.
- **A.P before W2‴ and W3‴ is still the capacity gate.** At 21:05:15Z,
  `avail − G` (with W3″'s `G`) was 37,368,168,448 B (34.80 GiB), so
  5,155,913,728 B (4.80 GiB) above the pass line. Each A.P computes it again
  from its own reads, under D2. A failed A.P is a stop before the window,
  never a reason to lower the 30 GiB threshold inside one.

**Where the user's decision is needed (D2, D3).**
- **D2: M5-H5 for A.P.** This needs a **new approval**, not an extension.
  The recorded text covers "W2″, and for the check before W3″" only.
  - Proposed: one approval for the A.P before W2‴ and before W3‴, with the
    same six conditions (a)–(f), lab01 still off with autostart disabled,
    and the 30 GiB threshold kept.
  - It also carries the coordinator's `df` monitoring rule (at every step
    boundary, stop below 10 GiB of `avail − G`) for every window from W2‴ to
    W6.
- **D3: parent free space.** Freeing space on the parent is outside this
  runbook. It means other tenants' data or more disk, which is the user's
  call. Since the labci guard is 100 GB, D3 no longer blocks the Go runs.
  It still decides whether each A.P can pass: about 4.8 GiB of headroom at
  21:05Z is a few of the bursts seen on 27 November.
  - Recommended: free or add space so that each A.P has clear headroom
    above the pass line (`avail` ≥ 108,429,148,160 B with W3″'s `G`).
  - A lower A.P threshold is not recommended. It would only be a window
    approval (D2), never an action inside a window.

### What carries over from REV_S3

These rows hold as written, with ‴ values in place of ″ ones:
- the [REV_S3 rows](#what-carries-over-from-rev_s2), including conditions 3
  and 4, unchanged;
- the [digest equality](#w5-precondition-preflight-digest-equality-before-i2)
  at W3‴ E.4, W4‴ H.3 and W5‴ before I.2;
- [window hygiene](#window-hygiene-for-w1w6). A.1 runs under the user's
  `disablesleep` deviation only if the user restates it for the ‴ windows
  (D6);
- [node unit failure during a window](#node-unit-failure-during-a-window),
  with condition 4's deferral lines as its sibling row;
- the F.3 clear gate, and the #576 delivery rules.

Tunnel names are new: `w3ppp`, `w4ppp`, `w5ppp`.

### Owner decisions (for docs/decisions-brief.md)

**D1, D2, D3, D5 and D6 are the user's decisions, and none is taken here.**
D4 is decided. The coordinator's decisions are listed after the table.

| # | Decision | Blocks | Recommended | Cost |
| --- | --- | --- | --- | --- |
| D1 | **M5-H2 for `REV_S4`/`REV_T4`** (the user's, step 5): `REV_T4`, `HELPER_A4`/`HELPER_B4`, the REV_S4 audit and its `audit_evidence_sha256` | W1‴ C.2 and everything after | approve after reading A4.4 and the G12 REV_S4 verdict, once its runs are recorded | Cheap |
| D2 | **M5-H5 A.P approval for W2‴ and W3‴** (the user's): a new lab01-exclusion approval, plus the `df` stop rule for W2‴–W6 | W2‴, W3‴ | the same six conditions, 30 GiB kept, one approval for both A.Ps | Cheap |
| D3 | **Parent free space** (the user's): other tenants' writes leave about 106–109 GB. The labci guard is now 100 GB (the coordinator, about 19:50Z), so Go runs are not blocked; the A.P pass line is 100.98 GiB, about 4.8 GiB below `avail` at 21:05Z | each A.P (W2‴, W3‴) | free or add space with the other tenant's owner, for headroom at each A.P; do not lower the A.P threshold | Mixed (another project's data) |
| D4 | **Decided (the user, 2026-11-27): "Backport onto REV_S3 (Recommended)".** `REV_S4` = `3cadf7d1` + the minimal snapshot-create timeout fix on `release/m5-rev-s4-base`; `REV_T4` = that plus the marker-only commit | — | — | — |
| D5 | **Typed recovery for a suspend that fails after Pause** (the user's): resume-from-paused, or abort. Open. The design is #791 (`docs/design/checkpoint-post-pause-recovery.md`, Proposed, merged at `d080c192`); its HUMAN items (§8) are this decision | nothing in `REV_S4` | review and decide #791's design for a release after `REV_S4`; until then an S3 stop means an abandon teardown and a reinstall | Costly (CP state, wire) |
| D6 | **A.1 under `disablesleep 1` for the ‴ windows** (the user's; their deviation of 27 November) | every ‴ window's A.1 | restate it once for W1‴–W6, or revert and keep the lid-open rule | Cheap |

Coordinator decisions, not the owner's.

**Given (27 November):**
- B.2 may run before M5-H2 (step 4). It is Mac-only, and its output is
  discarded if M5-H2 is refused;
- a single G10 pins PR after M-C, covering #783 and M-C (it also fills the
  G5 `test_m5_lab02_observe.py` row);
- CKP-105 stays `fixed (#784)`, with its follow-up pointing to the #791
  design (D5);
- the re-scope of #783 as M-C's installation binding (#783 merged with that
  wording);
- `observe-suspend.sh` is required at E.4 and K.1, as this section's
  E.4 rule says (approved with this section's merge).

**Still open:**
- M-C's route, and whether W1‴ C.2 runs before M-C's r4 plan;
- the object-store D.1 waiver for W2‴, if the store is still inactive;
- whether other tenants' container churn in the parent comparison (W3″'s
  fiscal-central-pilot `api-1`/`worker-1`) counts as attributed when A.G's
  conditions 1–4 hold.

### Wall time (REV_S4)

| Path | Estimate |
| --- | --- |
| Parent space (D3) | no longer blocks the Go runs (labci guard 100 GB); each A.P still needs its arithmetic |
| **Teardown chain** (#783 merged): M-C review (#788) → the single G10 pins PR → M-C window → m-c binding, pins, part L | 1–2 d |
| **Release chain** (fix PR and freeze done): G12 delta ‖ `REV_T4` + B.2 → audit | 0.5–1 d |
| M5-H2 (the user) | the user's time |
| W1‴ C.2 and its report → value re-pins + pins PR | 0.5 d |
| Gate (step 7) → W2‴ → W3‴ (step 9 in parallel) | about 0.5 d |
| W4‴ → W5‴ | about 0.5 d |
| W6 pin PR, W6, final purge | 0.5 d |

**Critical path: the teardown chain.** The release chain plus C.2 and the
re-pins (about 1–1.5 d plus the user's time) finishes inside the teardown
chain (1–2 d), if M5-H2 comes within about half a day of the delta. So,
counted from 27 November evening (steps 1, 1b and 2 done, #783 merged):
- step 7 is reached after about 1–2 working days;
- W3‴ after about 1.5–2.5 days, inside the D4 option text's 2–3 days;
- the final purge after about 3–3.5 days.

The path grows if:
- #788's review finds a defect;
- M-C needs more than one r4 revision (0.5 d each);
- M5-H2 waits;
- W3‴'s E.4 stops again at S3, which means another abandon teardown and a
  reinstall: about 1.5 d more.

### Validation of the REV_S4 plan

Docs only. No product code, payload or pin changed. No lab02 or lab01
access was used, and no evidence `private/` folder was opened.

**At preparation** (before #786 existed), read at `fc5730fd`, and at
`3cadf7d1` where noted:
- this runbook's REV_S3 revision and the M-B sections;
- the G12 REV_S3 addendum (E1–E8 and its conditions);
- the W3″ report (#782, `codex/m5-w3pp-report`);
- #784 (head `a16b2edd`), its `internal/vmm/firecracker` diff in full;
- #783 (head `440592f9`): its body, file list and review state;
- at `3cadf7d1`: the importers of `internal/vmm/firecracker`, the callers
  of `CreateFullSnapshot` and `firecracker.New`, the tests that serve
  `/snapshot/create`, and the import closure of the five release commands
  (an import read with no Go toolchain, so a superset over every `GOOS`);
- `git ls-remote`: `release/m5-rev-s4-base` = `3cadf7d1…`, and
  `codex/rev-s4-snapshot-timeout` not yet pushed.

**Review (#785, 27 November, about 21:05Z).** The branch was brought up
to `d080c192` with a merge commit, and the facts above were folded in.
Read again, at `3cadf7d1` and `1931f0d5`:
- the four freeze checks (`git rev-parse`, `git diff --stat`, the
  `client.go` blob `b4457e9a…` at `a16b2edd`, `ff9f4ad5` and `REV_S4`);
- every file:line this section cites, at `3cadf7d1`;
- the importers of `internal/vmm/firecracker`, the callers of
  `CreateFullSnapshot` and `firecracker.New`, and the tests that reach
  `/snapshot/create`;
- #786's and #783's reviews, and the #791 design's status;
- the G5 payloads' inputs (`observe-holds.sh` requires `MACHINE=`,
  `node-journal.sh` at most 3600 s), and W3″'s and m5-obs-e4's
  `observe-qualification.sh` exit 3 on the stuck checkpoint;
- the A.P and time-bound arithmetic, recomputed, and one `df` of the lab
  host (read-only, no lab02 or lab01 access);
- the guest-agent closure at `REV_S4`, on the lab-host runner
  (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list -deps`, run `rv785-closure`):
  `cmd/guest-agent` and 19 internal packages, without
  `internal/vmm/firecracker`, and `git diff --name-only 3cadf7d1 <REV_S4>`
  over them, `go.mod` and `go.sum` prints nothing. The other four release
  commands each import `internal/vmm/firecracker`. The delta still runs the
  early check itself.

Anchors: every in-file anchor link in this section resolves, and so do the
links to `m5-rev-s-review.md`, `m5-helper-pair-audit-rev-s3.md`, the W3″
report (merged at `a7446def`), the findings register and the #791 design: an
anchor check of the section's 40 links and of the superseded pointer
(GitHub heading slugs), 0 unresolved. `docscheck` itself checks the
findings register. Tests: `go test ./internal/docscheck/` on the lab-host
runner, and every `scripts/lab/test_m5_*.py` under Python 3.11; results in
#785's review comment.

## Re-freeze revision (1 December): REV_S5 after the transition-launch fix

**Status: in force from its merge (reviewed before merge).** This section is
the runbook authority for the REV_S5 cycle. Every `<…>` value is filled by
the step that produces it. M-D (step 0) runs under its own
[section](#m-d-abandon-teardown-of-the-w5-stuck-installation-r4-abandon-mode-w5ppp-i5-30-november),
which this section does not change.

**Progress (1 December, about 06:40Z).**
- Merged: the W5‴ report (#869, `8f4f1b4e`), the diagnosis (#870,
  `ac03a2de`), the CKP-107/CKP-108 fix on the integration branch (#872,
  `87dddebe`), the M-D sections (#875, `81e50b69`) and the C5 suspend timing
  (#853, `d158a1b2`).
- Merged since (review, about 08:00Z): the M-D pins PR #878 (`1bb2ed7c`; G10
  `TEARDOWN_SHA` `dd5c5150…` and the three G5 rows, at `81e50b69`).
- **M-D (step 0) stopped at M-D.4** ([status](#m-d-status-1-december)).
- Being opened in parallel: the S5-FIX PR, `codex/rev-s5-transition-launch`
  into `release/m5-rev-s5-base`. Both branches now exist on the remote
  (`git ls-remote`, about 08:00Z). `release/m5-rev-s5-base` is at `1931f0d5`,
  and the fix branch is at `eeb3e6c0` (12 commits, 52 paths), with no PR yet.
  It carries `console_tail_linux.go` ([N1](#human-inputs-and-decisions-for-rev_s5))
  and one test-only path under `internal/httpapi/` (freeze check 3).
- Not started: step 1 onwards, and every lab action of the ⁗ windows.
- **Status (4 December):** steps 0, 0b, 1, 2 and 3 are done, as the status
  notes in the [order table](#rev_s5-order-and-dependencies) record: M-D
  passed (#883), m-d part L passed (#903), #888 merged, **`REV_S5` is frozen
  as `209328d6`**, and the G12 delta #891 merged with APPROVE WITH
  CONDITIONS. lab02's accepted boot is now `629495c4…` (step 7's status).
  Open, not a freeze condition: `namespacePresent` and lab02's iproute2
  6.1.0, which prints nothing (not `[]`) for `ip -j netns list` when no
  namespace exists
  ([G12 open item](../reports/m5-rev-s5-g12-delta-2026-12-03.md#open-item-does-not-block-the-freeze-namespacepresent-on-lab02s-iproute2));
  its analysis PR is pending.
- **Status (4 December, later):** step 4's `REV_T5` (#902, `5047af9b`) and
  step 4b (#904, `audit_evidence_sha256` `c5c8924c…`) are done, and the user
  approved M5-H2 (step 5) at 06:10:59Z. W1⁗ (B.2, then C.2) is next. The
  user also decided A.1 for W1⁗–W6
  ([human inputs](#human-inputs-and-decisions-for-rev_s5)).

| Item | Name used here |
| --- | --- |
| Windows | W1⁗–W5⁗, then W6 (file and directory names use `pppp`, e.g. `m5-lab02-w1pppp-<DAY>`) |
| Revisions | `REV_S5`, `REV_T5` |
| Releases | A5, B5 |
| Helpers | `HELPER_A5`, `HELPER_B5` |

Where this section and an earlier one disagree, this section wins from its
merge to the final purge. That includes the
[REV_S4 revision](#re-freeze-revision-27-november-rev_s4-after-the-snapshot-create-fix),
which stays as the record of the fourth pass (W1‴–W5‴).

### Why REV_S5

**The W5‴ I.5 stop.** W5‴ stopped at I.5 on 30 November
([W5‴ report](../reports/m5-lab02-w5ppp-2026-11-30.md), #869). I.1–I.4
passed, and the admission was sent (`TRANSITION_OP`
`8f6031a36244d5309715b25455eb6fdf`, command `e776c0d9…`). The CP issued the
launch preparation and a launch grant (authorized 17:23:17.689Z). Then the
node CLI exited 1 with `node agent failed: helper probe rejected`, and the
G14 driver stopped with `launch_uncertain`. Nothing was launched: no VMM, no
KVM holder, `8f6031a3….prepared.json` and no launched record, and an empty
runtime cgroup. The grant expired at 17:23:47.689Z. lab02 is still on boot
`c1613882-bc6d-4db9-8b52-352ee9565fe3`, with checkpoint `85953374…`
`transitioning` and machine `32e8d6cd…` `running`/`resuming`.

**The cause, CKP-107** ([register](../security/findings-register.md#ckp-107);
lines at `REV_S4` `1931f0d5`, confirmed in the rv872 review on #872):
- A restricted-network transition launch writes
  `checkpoint-network/<op>.request.json` inside its guarded boot
  (`internal/hostruntime/persistent_linux.go:249` →
  `checkpoint_network_linux.go:88`). That is after the last pre-boot
  `verify(true)` and before the before-spawn guard (`persistent_linux.go:285-286`).
- The guard (`checkpoint_transition_launch_linux.go:206-226`) runs the
  source fence (`checkpoint_transition_launch_fence_linux.go:16-22`), which
  reads the accounting projection (`checkpoint_projection.go:84`, history at
  `:803`).
- That history allowed journal records of ordinary resumes only
  (`checkpoint_network_journal.go:53-103`). The drain inventory then refuses
  the unlisted `<op>.request.json` (`checkpoint_drain.go:197-203`). So the
  guard refused, on every restricted-network transition launch, and every
  later projection reader refused too.
- It is deterministic, not specific to the B4 handoff. I.2 and I.3 passed
  only because the file did not exist yet.

**Why REV_S4 cannot be settled** ([diagnosis](../reports/m5-w5ppp-i5-diagnosis-2026-11-30.md) §4.1, CKP-108):
- `never_launched`, repair and no-delivery refuse at stage `absence` on the
  kept `prepared.json`, runtime cgroup and namespace
  (`checkpoint_transition_never_linux.go:68-114`, called at `:180-181`).
- Ambiguous refuses while the preparing helper is alive
  (`checkpoint_transition_ambiguous_linux.go:29`, `:66`). After a helper stop,
  systemd removes the empty runtime cgroup, and ambiguous then refuses at
  `:51`.
- The G18 cancel is refused with `transition_launch_authorized`, because a
  grant row exists (`internal/machines/checkpoint_transition_cancel.go:246`).
- A REV_S4 helper never writes CKP-108's unspawned record, so a REV_S5
  helper could not settle this state either (CKP-108's "Not fixed" text). The
  W2‴ install is torn down by M-D, and the transition proof needs a fresh
  install on a fixed release.

**What REV_S5 changes** ([launch doc](../checkpoint-transition-launch.md#a-launch-refused-before-its-spawn-ckp-107-ckp-108)):
- CKP-107: the history validates a transition resume's journal in writer
  order (`checkpoint_network_journal.go`).
- CKP-108: the guarded boot writes `persistent-ownership/<op>.unspawned.json`
  before its prepared record and unlinks it as the last step before
  `command.Start` (at `9c35f2e7`: `persistent_linux.go:307`, `:312`, `:327`;
  `persistent_unspawned_linux.go:23-28`). A refused boot drains its own
  preparation and returns no backend, and `never_launched` accepts what is
  left (`checkpoint_transition_never_linux.go:79`, `:614-622`).
- CKP-12 on the helper and node: the refusal cause is logged and sent in a
  header ([below](#ckp-12-without-the-control-plane-side)).
- C5: one helper timing line per suspend (#853,
  [decision note](../design/checkpoint-suspend-grant-timing.md)).

The diagnosis's closing note still holds: REV_S5 makes a repeat refusal
diagnosable and settleable, but does not by itself prove that I.5 passes. The
[W5⁗ I.5 plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind) allows for one more.

### REV_S5 and REV_T5

**Coordinator decisions (1 December, under the user's delegation):**
- **`REV_S5` = `REV_S4` `1931f0d5` plus helper- and node-only backports**:
  CKP-12 (helper and node parts), CKP-107, CKP-108 with its review fixes, and
  the C5 timing port. It is not the integration tip.
- **No control-plane migration.** #663's migration 0074 sits on 0069–0073,
  which `REV_S4` lacks, and migrations stay contiguous on a release branch.
  The CP stays `REV_S4`'s: it refuses the node's cause report, and the cause
  is still in the helper journal and the response header.

**The commit list** (the rv872 review on #872, verified there on a local
scratch branch that was not pushed):
1. `f8275ee3` and `459da6b1` (#663, CKP-12), helper and node parts only: no
   migration 0074, no CP store or route, no `internal/httpapi` change. Only
   the `machines.CheckpointResumeFailureReport` types stay, so the node client
   builds.
2. `27952296` (CKP-12 on the transition routes), the same way, without the R3
   `refuseRetiredRouteReuse` and root-history admission hunks.
3. `5c5a3150` (CKP-107), `8eb021a3` (CKP-108, without
   `persistent_create_interrupt_linux_test.go`) and `d416d16d`.
4. The review fixes `06790c40`, `bf29d510`, `48858edc` (with
   `checkpoint.OpenReader` replaced by `checkpoint.Open`) and `8b1d2a8d`.
   `0d6c8711` does not apply: `REV_S4` has no tenant guard.
5. A test-only adaptation: one localhelper test computes the generation
   digest itself, because `REV_S4` has no `HostGeneration.SHA256`.
6. **The C5 port** (rv851's review comment on #853). #853 does not
   cherry-pick: five files conflict, because `REV_S4` lacks #784's helper half
   (`pauseAndSnapshot`, `logCheckpointSuspendFailure`). The helper-only port
   carries the timer (`internal/hostruntime/checkpoint_suspend_timing.go`),
   the manager split (`persistent_checkpoint_manager.go`), inline stage marks
   in `CaptureCheckpoint` and the timing log
   (`internal/localhelper/checkpoint_resume_diagnostic.go`,
   `runtime_checkpoint.go`), with adapted tests. On `REV_S5` that log is the
   helper's only suspend line: there is no `checkpoint_suspend_failure` event.

rv872's scratch composition passed on labci: gofmt, vet and build;
localhelper and nodeclient; the targeted transition, never, repair,
no-delivery, disposal, network-journal and failure-cause tests; every
source-scan guard and `^Test(Reboot|Transition)`; and D3 in a privileged
container. rv851's port on top of it passed gofmt, vet, the timing and manager
tests and localhelper. Its one failure, `TestCheckpointColdClonesOnlyAuthenticatedDisks`,
is a reflink error: `REV_S4` predates #797's test fallback.

**What the composition also carries, and the plan must bind.** The scratch
composition (`git diff --name-only 1931f0d5` on rv851's local trial port,
54 paths) includes `internal/hostruntime/console_tail_linux.go` from
`f8275ee3`. At `9c35f2e7` every persistent launch opens a console tail
(`persistent_linux.go:326`) under the fixed root
`/var/lib/agents-cloud-helper/console` (`console_tail_linux.go:41`): escaped
guest console bytes, 32 KiB × 2 per runtime, 4 runtimes per owner, 64
owners. The helper unit is not sandboxed (no `ProtectSystem` in its unit at
`1931f0d5`, `internal/serviceinstall/units.go:54-74`), so a REV_S5 helper
creates that path on lab02 at W3⁗'s first launch. r4 does not know it. `/var/lib`
is one of r4's preserved listings (`internal/m3teardown/spec.go:609-616` at
`9c35f2e7`), so W6's plan would record `/var/lib/agents-cloud-helper` and
leave it in place, outside the archive. The step 3 delta records whether the
S5-FIX PR carries the tail. If it does, step 9 decides, by review, how r4 and
M5-H9 treat that directory (see [new decisions](#human-inputs-and-decisions-for-rev_s5)).

**The release branch and the fix PR.**
- `release/m5-rev-s5-base` is created at `REV_S4`
  `1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350`. It is kept as the release
  record: never deleted or force-pushed.
- The S5-FIX PR, `codex/rev-s5-transition-launch` into that branch, carries
  exactly the commit list above. It merges after its independent review
  (step 1).

**Step 2: freeze `REV_S5`** = the merge commit of the S5-FIX PR into
`release/m5-rev-s5-base`. The freeze checks, recorded in the S5-FIX review
comment, must all hold:
1. Before the merge, the base is at `1931f0d5`.
2. `<REV_S5>^1` = `1931f0d5…` and `<REV_S5>^2` = the reviewed fix PR head.
3. `git diff --name-only 1931f0d5 <REV_S5>` lists only the reviewed paths.
   None may be under `migrations/`, `internal/httpapi/`,
   `internal/enrollment/`, `internal/serviceinstall/`, `internal/installer/`,
   `internal/vmm/`, `internal/checkpoint/` or `cmd/`. Under
   `internal/machines/` only `checkpoint_resume_failure.go` (the report types)
   may appear. The one exception is the test-only
   `internal/httpapi/checkpoint_resume_failure_unrouted_test.go`, if the
   reviewed PR keeps it: it is in no binary, and it pins the REV_S4 CP's answer
   to the report (fix branch `eeb3e6c0`). Any other path is a stop. Every
   "unchanged" in this section rests on this check.
4. `git log --format=%s 1931f0d5..<REV_S5>^2` maps one to one onto the commit
   list, plus that test-only commit if it is kept. The review records any
   adaptation hunk by hunk.

Nothing merged into `codex/network-retention-integration` after `1931f0d5` is
in `REV_S5` unless the list names it.

**`REV_T5`** is one commit on `REV_S5`, built like `REV_T4` (#792). It adds
exactly `cmd/node-agent/build_marker.go` and `build_marker_test.go`, the
blobs `9d289932…` and `a8a1cbe7…`
([REV_S4 and REV_T4](#rev_s4-and-rev_t4)).
- Check: `diff <(git diff <REV_S5> <REV_T5>) <(git diff 49a1a075 a10be53c)`
  prints nothing.
- It is a DO-NOT-MERGE PR into `release/m5-rev-s5-base`, like #511, #559,
  #608 and #792.
- `cmd/node-agent` is unchanged between `REV_S4` and `REV_S5` (freeze check
  3), so the marker compiles as at `REV_T4`. The audit still records that the
  marker test passes at `REV_T5`.

### CKP-12 without the control-plane side

What a REV_S5 node and helper do with a refused helper call (read at
`9c35f2e7`; the delta re-reads each at `REV_S5`):
- **The helper** logs one JSON line per refused transition prepare or launch,
  event `checkpoint_transition_resume_failure`, with `phase`, the IDs and
  command digest, and the cause's `stage`, `class`, optional `probe`,
  `errno`/`errno_name` and a host-only `message` of at most 96 bytes
  (`internal/localhelper/checkpoint_resume_diagnostic.go:50`;
  `internal/hostruntime/failure_cause.go:13-44`). It sends the same cause in
  the `X-Agents-Cloud-Failure-Cause` header (`checkpoint_resume_diagnostic.go:157`).
  The ordinary `checkpoint_resume_failure` event keeps its v1 fields and adds
  the optional `errno`, `errno_name` and `message`.
- **The node** keeps the fixed text `helper probe rejected`
  (`internal/localhelper/rejection.go:36`), so `error.txt` is unchanged. It
  journals `checkpoint_resume_failure_cause` with `cause=helper` and the
  cause's fields, or `cause=unavailable`, plus `attempt_kind=transition` and
  `phase` on the transition routes
  (`internal/nodeclient/checkpoint_resume_failure.go:41-71`). With a cause
  (never after `cause=unavailable`, `:57-60`), it then posts the report
  once, bounded by 5 s (`:13-15`), and journals
  `checkpoint_resume_failure_report` with its outcome (`:90-103`). The
  delivery's own error is returned either way.
- **The CP** (`REV_S4`) has no route and no table for the report. The code's
  comment says that a CP without the route answers `403 invalid_origin`,
  journaled as `outcome=not_recorded status=403` (`:94-98`; #663's review
  corrected 404 to 403). The delta confirms this on the REV_S5 node against
  the REV_S4 CP. The fix branch's test-only commit `eeb3e6c0` pins the
  CP's side: the report never reaches node authentication or the database.
  It is charged to the reporting address's anonymous bucket (burst 120,
  20/s, `internal/config/limits.go:128` at `1931f0d5`), so it is answered 429
  `rate_limited` only once that bucket is spent.

**What the delta must show for the gap:**
1. The refused report changes nothing on the CP: no row, and no change to
   any count r4 binds (the database counts of [M.0](#m0-r4-as-built-g10)).
2. The report never changes a delivery's outcome, exit code or `error.txt`.
3. The 5 s bound is the most it adds to a failed delivery's wall time. It runs
   only on a failure, so no pass path's timing changes.
4. The reports are journaled at the call sites: an ordinary resume failure
   (`internal/nodeclient/checkpoint.go:1021`), a transition prepare failure
   (`checkpoint_transition_resume.go:212`) and a launch failure (`:267`).
   F.3's fault makes every resume redelivery fail, so from W3⁗ on these
   lines appear there ([journal lines](#journal-lines-under-rev_s5)).

### What the G12 REV_S5 delta reviews

A dated addendum "REV_S5 delta review" to
[m5-rev-s-review.md](m5-rev-s-review.md), in the E1–E8 form. Its scope is
`git diff 1931f0d5 <REV_S5>`. The `REV_S` to `REV_S4` reviews carry over,
because `1931f0d5` is the first parent.

**The re-reads:**
1. The freeze checks, and each adapted hunk against its integration original.
2. CKP-107 and CKP-108 as composed on `REV_S4`, including the paths the
   integration branch has and `REV_S4` lacks (R3 route retirement, the root
   history budget, the tenant guard): nothing in the backport may depend on
   them.
3. The CKP-12 control-plane gap ([above](#ckp-12-without-the-control-plane-side)).
4. The C5 port: the suspend cannot be blocked or slowed by the timer, and
   the line carries no secret (as rv851 found for #853).
5. The console tail: present or not, and if present, its paths and bounds.
6. The renewal path. `generation_linux.go`, `runner_support_linux.go`,
   `network_linux.go`, `network_pool_linux.go` and
   `network_pool_restore_linux.go` change only in failure-cause wrapping. The
   delta confirms that the qualification renewal's success path is unchanged
   ([time bound](#rev_s5-time-bound)).
7. The G5 sources. The observers print A4's enum sets. The delta runs the
   base's `Runtime.test_summary_enums_are_the_sources` and
   `Retention.test_the_enums_are_the_sources` against a REV_S5 tree, and they
   must pass. `observe-runtime.sh` reads only events named exactly
   `checkpoint_resume_failure` and only their fixed fields
   (`scripts/lab/m5_lab02/observe-runtime.sh:267-280`), so the new events and
   fields print nothing. The delta confirms this on sample lines.
8. The node CLI's exits and `error.txt` for every G7 phase the M5 windows
   use, and the delivery wrapper's receipt fields: unchanged.

**Tests** (lab-host runner):
- gofmt, and `go vet ./...` at `<REV_S5>` in the release environment
  (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`).
- **A full `internal/hostruntime` run at `<REV_S5>`.** REV_S3 condition 6
  is redone, because the hostruntime sources change. Use the 19 groups of
  the base's `scripts/ci/hostruntime-chunks.sh` (copied into the REV_S5 tree,
  which lacks it), with its `check` passing first, one group per container,
  `mkdir -m 0700 /root/tmp && TMPDIR=/root/tmp`, and a machine ID. Any failure
  must also fail, by name, in the same group at `1931f0d5`, or be one of the
  known environment failures (the 19 reflink fixtures, `TestColdContained*`
  and `TestCheckpointCold*`, of the REV_S review's environment table, which
  predate #797's fallback; and #880's runner artefacts). Anything else
  is a stop before step 5.
- `./internal/localhelper`, `./internal/nodeclient` and `./cmd/node-agent`,
  also under `-race`. `TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry`
  fails under `-race` on the base too (rv872).
- **D3 at `<REV_S5>`**: `TestTransitionSpawnGuardRefusalSettlesOnRealBoot`
  through `scripts/ci/privileged-transition-guard.sh`, in a privileged
  container (Colima, then the lab privileged runner).
- The C5 timing tests and `test_managed_checkpoint_suspend_timing.py`.

These runs are a hard gate before step 5 (M5-H2).

**The reproduction.** The five release binaries are built twice, cold
(`golang:1.27.3`, release flags), from `<REV_S5>`. `REV_S4` is rebuilt once,
and it must reproduce the REV_S4 delta's values. These are the "required
values" of the W1⁗ table.
- `guest-agent` is expected to equal `656c6a33…`
  ([reuse](#what-is-reused-and-the-checks-that-allow-it-rev_s5)).
- `node-agent`, `vmctl` and `control-plane` import packages the backport
  changes (`internal/hostruntime`, `internal/localhelper`,
  `internal/nodeclient`, `internal/machines`; run `s5plan-closure` at
  `1931f0d5`), and are expected to change. `control-plane-recovery` is
  measured too. The table binds the measured values, not this expectation.

**The verdict** lists its conditions, as E8 did, and says which REV_S4
conditions hold:

| Condition | Against `REV_S5` |
| --- | --- |
| W1‴ release binding | **Replaced** by the W1⁗ binding, in the same form. `bin/guest-agent` must still be `656c6a33…` |
| Step 6b: value re-pins only | **Carries over**, plus the release-N follow-up ([6b](#rev_s5-value-re-pins)). `internal/serviceinstall` is unchanged (freeze check 3), so the unit and sysusers pins stay |
| N3, the retention observation rule | **Carries over** if `qualification_retention_report.go`, `localhelper/qualification_retention_log.go` and the G5 observers are unchanged (freeze check 3 and re-read 7) |
| N4, deferred renewal lines | **Carries over** if re-read 6 holds: `cmd/node-agent` is unchanged, and the nodeclient renewal files are not in the diff |
| Full `internal/hostruntime` run before M5-H2 | **Redone** at `<REV_S5>` (above) |
| REV_S2 condition 3, the node journal rule (#541) | **Re-read.** `localhelper/client.go` and `rejection.go` change; the lookup's 409 must still print `helper probe rejected`, and the typed suspended lookup must answer as before |
| REV_S2 condition 4, the capture-store check | **Carries over** (the qualification provenance files are not in the diff) |
| The (b′) contract, the handoff self pin, the renewal fix | **Carry over** (`checkpoint_transition.go`, `reboot_v3.go`, `installer/policy_digest.go`, the handoff tool and `QualificationDeferred` are unchanged) |
| The snapshot-create fix (REV_S4) | **Carries over** (`internal/vmm/` is not in the diff) |
| The E.4 rule under REV_S4 | **Carries over**, with the timing line ([carried rules](#carried-rules-under-rev_s5)) |
| The 9-day bound | **Re-derived** ([time bound](#rev_s5-time-bound)) |

### REV_S5 order and dependencies

The teardown chain (steps 0 and 0b) runs in parallel with the release chain
(steps 1–6b). Both must be finished before step 7.

| # | Step | Redo or reuse | Depends on | Wall time (estimate) |
| --- | --- | --- | --- | --- |
| 0 | **M-D**: the abandon teardown of the W2‴ install that W5‴ left stuck, exactly as its [section](#m-d-abandon-teardown-of-the-w5-stuck-installation-r4-abandon-mode-w5ppp-i5-30-november) says ([M-D.0](#m-d0-before-the-window-no-lab-access), [M-D.1–M-D.7](#m-d1m-d7-run-one-window-same-boot-c1613882)). It runs on A4 with the REV_S4 payloads, and `REV_S5` does not gate it (M-D.0 item 3). **Deadline: M-D.6 completes before `d7_plus_9d` = 2026-12-09T15:39:45Z** (M-D.0 item 4). A.P runs under the user's item 5 ([lab01 rule](#lab-host-capacity-and-the-lab01-ap-rule-for-rev_s5)). **Stopped at M-D.4 on 1 December** ([status](#m-d-status-1-december)). **Status (4 December):** the resumed M-D **passed** M-D.1′–M-D.7 on 1 December ([report](../reports/m5-lab02-md-2026-12-01.md), #883) | first run, then [resumed](#m-d-resume-after-the-r4-argument-fix-1-december) without a second revoke | #875 merged (**done**); its combined pins PR #878 merged `1bb2ed7c` (**done**); for the resume, the r4 argument fix #885 (merged `48b5191f`) and its pins PR #886 (merged `38e129e6`); boot `c1613882…`, helper PID 54105 and cgroup inode 24035 unchanged (M-D.0 item 2) | resumed window about 1 h |
| 0b | **m-d purge, part L**, after M-D.7: the `m-d` binding PR ([binding](#m5-h9-for-m-d-the-m-d-purge-binding)), its pins PR (new `PURGE_SHA`), then part L (`TEARDOWN=m-d`, one run). **Part M** (`m5-lab02-install-20261130/private` on the Mac) is step 8b: M5-H9(c) allows it only once the REV_S5 reinstall has started from fresh keys and sessions, as with m-c. **Status (3 December):** the binding merged as `1127d764` (#889); its pins PR filled `PURGE_SHA` `75e00db2…` and the M5-H9 rows (`AWAITING` false), so part L is one run. **Status (4 December):** part L **passed** on 2026-12-03, gate reopened 23:59Z, on boot `629495c4…`: plan `c7d5249b…`, receipt `8ddd9242…`, 9 removed, L.6 `secret_matches=0` ([report](../reports/m5-lab02-purge-l-md-2026-12-03.md), #903, merged `96321963`). Part M stays step 8b | new | 0 | binding 2–3 h, pins 1 h, part L 30 min |
| 1 | **The fix PR** (`codex/rev-s5-transition-launch` into `release/m5-rev-s5-base`) merges after its independent review, with its runs recorded: gofmt, vet, build, the targeted tests, D3, mutants on the adapted hunks. **Status (3 December):** #888 merged as `209328d6` (merge commit, 22:53:01Z) after its independent review rv888: the full `internal/hostruntime` run (recorded complete, [G12 G7](../reports/m5-rev-s5-g12-delta-2026-12-03.md)), D3 PASS, 16/16 mutants killed | new | the coordinator's composition decision (**given**) | review 0.5–1 d |
| 2 | **Freeze `REV_S5`**: the merge commit of step 1, with the [four freeze checks](#rev_s5-and-rev_t5). **Status (3 December, coordinator freeze record): `REV_S5` FROZEN = `209328d6618d8d6483592f865946e9ef4307084a`.** The four freeze checks hold: `^1` = `1931f0d5…`, `^2` = `eeb3e6c0…` (the reviewed head), tree `3720ee00…` = `eeb3e6c0`'s | new | 1 | 15 min |
| 3 | **G12 delta review `REV_S4..REV_S5`** ([what it reviews](#what-the-g12-rev_s5-delta-reviews)), including the CKP-12 CP-gap behaviour and the console tail. **Status (4 December):** merged as #891 (`21c01dd7`, [report](../reports/m5-rev-s5-g12-delta-2026-12-03.md)), **APPROVE WITH CONDITIONS**. The W1⁗ required values (G4, reproduced cold again from `209328d6` by rv891): `control-plane` `d376d41e…`, `control-plane-recovery` `0da52c66…`, `guest-agent` `656c6a33…` (reused, B.3 skipped), `node-agent` (`HELPER_A5`) `855d0e2e…`, `vmctl` `3ffc35b3…`. Conditions 3 and 4 are the coordinator's [N1 and N8 decisions](#human-inputs-and-decisions-for-rev_s5); condition 5 is the [N9–N12 notes](#journal-lines-under-rev_s5) | new, delta only | 2 | 0.5–1 d (the 19 hostruntime groups, two cold reproductions, D3, the re-reads, the review) |
| 4 | **G9 `REV_T5`** (the DO-NOT-MERGE PR on `REV_S5`), then **W1⁗ B.2** on the Mac: build and sign A5 (`REV_S5`) and B5 (`REV_T5`), and rebuild `vmctl-darwin` from `REV_S5` (new `RA`/`V`). Mac only, disposable keys; nothing reaches lab02 before step 5, and B.2's output is discarded if M5-H2 is refused (the REV_S4 coordinator rule). **B.3 is skipped** ([reuse](#what-is-reused-and-the-checks-that-allow-it-rev_s5)) **Status (4 December):** `REV_T5` = `5047af9bcfbfbe3f1f7bf76b4d590d95ffdba775`, [#902](https://github.com/ccycv/agents-cloud/pull/902) (DO NOT MERGE): one commit on `209328d6`, the marker only ([audit A5.1](m5-helper-pair-audit-rev-s5.md#a51-revisions)). W1⁗ B.2 is not recorded here: it runs in the W1⁗ window, and the W1⁗ report records it | redo (marker reused byte for byte) | 2 | `REV_T5` 15 min; B.2 1–1.5 h |
| 4b | **The helper-pair audit `docs/runbooks/m5-helper-pair-audit-rev-s5.md`**, in the form of [the REV_S4 audit](m5-helper-pair-audit-rev-s4.md): A5.1 revisions and checks, A5.2 cold reproduction twice on the lab host (`HELPER_A5`, `HELPER_B5`, which B.2's `bin/node-agent` rows must equal), A5.3 the marker-only diff and the binary analysis, A5.4 what the M5-H2 approver checks. Its **`audit_evidence_sha256`** is the file's SHA-256 at its commit. The REV_S4 audit stays byte-identical at `7f7d3c99…`, because the W1‴–W5‴ reports and the install test until step 6b bind it **Status (4 December):** done. #904 merged as `0489616d` (the audit file at `242f0597`), **`audit_evidence_sha256` = `c5c8924c977aad36d3af4346123594a4aea7ec9be0af1c5de07abf401eeada02`**. A5.2's cold reproduction gives `HELPER_A5` = `855d0e2e…aa17` (G12's G4 value) and `HELPER_B5` = `e6b0e4ef…ab61` ([A5.2](m5-helper-pair-audit-rev-s5.md#a52-cold-reproduction-lab-host-release-target)). The REV_S4 audit is still `7f7d3c99…` | redo (every hash new) | 2, 4 (in parallel with 3) | 2–3 h incl. review |
| 5 | **M5-H2: HUMAN STEP, the user's approval** ([question](#human-inputs-and-decisions-for-rev_s5)). The user approves `REV_T5`, `HELPER_A5`/`HELPER_B5`, the REV_S5 audit with its `audit_evidence_sha256`, and the carried E.4 rule for W3⁗–W6, having read A5.4 and the step 3 verdict. It is quoted verbatim in the W1⁗ report. The W5⁗ I.1 policy uses this hash, never `7f7d3c99…` or an earlier one. **Hard gate:** it is not asked before step 3's runs are recorded complete **Status (4 December):** **APPROVED by the user** (answer 2026-12-04T06:10:59Z), after step 3's runs were recorded complete: `REV_T5` `5047af9b…`, `HELPER_A5` `855d0e2e…`, `HELPER_B5` `e6b0e4ef…`, the REV_S5 audit with `audit_evidence_sha256` `c5c8924c…`, and the carried E.4 rule. The question and answer are quoted verbatim in the W1⁗ report (to come) | redo | 3, 4b | the user's time |
| 6 | **W1⁗ C.2**: verify both releases on lab02 as `release-m3-<REV_S5_8>-<DAY1⁗>` and `release-m3-<REV_T5_8>-<DAY1⁗>`. The W1⁗ report records the release bindings, `manifest_cmp=0` and the guest-agent reuse check. **C.2 runs after M-D.7, or before the resumed M-D's M-D.4 by the coordinator's decision, never in between** ([why](#when-w1-c2-may-run-relative-to-m-b); that read must be repeated at the r4 source the resumed M-D stages, not `81e50b69`, before C.2 goes first) | redo | 5; also 0 | C.2 45 min; W1⁗ report PR 1–2 h |
| 6b | **REV_S5 value re-pins** ([below](#rev_s5-value-re-pins)) and their pins PR, **including the G3 re-pin** (new `TOOL_SHA`) and the release-N follow-up that forbids A5 and B5 | redo | 6 | 2–3 h incl. review; pins 1 h |
| 7 | **Gate before W2⁗** (no lab action). All of these hold: M-D.7 passed; m-d part L passed; the lab02 boot is still `c1613882…` (a reboot needs a new coordinator review, [reuse](#what-is-reused-and-the-checks-that-allow-it-rev_s5)); step 6b's pins PR merged; the M5-H5 A.P approval (the user's item 5) is in force; the lab host's free space is plausible against the [A.P arithmetic](#lab-host-capacity-and-the-lab01-ap-rule-for-rev_s5); if the console tail is in `REV_S5`, its r4 treatment is decided. **Status (4 December):** M-D.7 and m-d part L passed; the console tail's treatment is decided (N1). Boot `c1613882…` is retired. After the lab host reboots of 2026-12-03, the coordinator's written review accepted boot `629495c4-9033-4325-9a62-40d07e9e9bba` (lab02 was shut off and started with `virsh start`, not rebooted from our side), and this condition now names that boot | — | 0, 0b, 6b | — |
| 8 | **W2⁗** fresh install (D) from A5 with the new `TOOL_SHA`. A.P first, under item 5. New day `DAY2⁗`, different from `20261120`, `20261122`, `20261127` and `20261130`. New evidence directory `m5-lab02-install-<DAY2⁗>` with its own key, sessions and ticket. The node is Ready at D.7, which starts the [REV_S5 time bound](#rev_s5-time-bound) | redo | 7 | 1 h |
| 8b | **m-d part M** on the Mac, after W2⁗'s D.8 (the M5-H9(c) precondition) | new | 8, 0b | 15 min |
| 9 | **r4 success-path binding** for the W2⁗ install, in the [REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november) form: `InstallM5<DAY2⁗>` = `CurrentM5`, new frozen copies `install-m5-<DAY2⁗>/`, `TestM5InstallInputsAreFrozen` strict again, the W3⁗–W5⁗ values pending. `InstallM520261130` and `InstallM5W5pppAbandon` stay as records. Its route-account shape is whichever of r4's three W2⁗'s receipt shows. It also binds the console tail decision, if any. **Status (4 December):** drafted ([REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december)): `InstallM520261204` = `CurrentM5`, r4's inactive, created route-account shape (W2⁗'s receipt `run_sshd_created` `true`), and N1 bound (r4 archives `/var/lib/agents-cloud-helper` into the `/var/lib` anchor and removes it; plan fails closed when it is absent). Its pins PR follows the merge | new | 8, 0 | 2–3 h incl. review (in parallel with W3⁗) |
| 10 | **W3⁗** (E–G). A.P runs again, under item 5. F.0 re-seals the delivery stage with `NODE_UNIT_A5`. E.4 follows the [carried E.4 rule](#carried-rules-under-rev_s5), with `observe-suspend.sh` required, and records the source capture's digest. The F.3 clear gate, the capture-store check before F.4 and the F.4/F.5 daemon-versus-wrapper rule all apply | redo in full | 8 | 1.5–2.5 h |
| 11 | **W4⁗** (H: handoff A5 → B5). The H.3 digest equality applies | redo | 10 | 1 h |
| 12 | **W5⁗** (I–K). I.1 is a new policy A5 → B5 with the REV_S5 audit hash. The digest equality is checked before I.2. I.5 follows the [W5⁗ I.5 plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind). K.1's suspend follows the E.4 rule | redo | 11 | 1.5–2 h (plus 0.5 d if I.5 is settled) |
| 13 | **W6 r4 pin PR** from the W3⁗–W5⁗ raw evidence ([checklist](#r4-pin-pr-checklist)). **Status (4 December):** drafted ([REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december)): every W3⁗–W5⁗ value filled from the raw evidence (W3⁗ #919, W4⁗ #922, W5⁗ #925), `M5.Pending` empty, `c1613882…` retired, the payloads moved to the W2⁗ stage, anchors and boot `629495c4…` with no `ABANDON`, and the G10 pins back to `<pinned at merge>`. It merges after #925; its pins PR follows the merge | new | 12, 9 | 2–3 h |
| 14 | **W6** (M.1–M.6) on `InstallM5<DAY2⁗>`, with the [W6 decisions](#w6-end-of-run-decisions-m5-h7-m5-h8-m5-h9) | first run | 13 | 1 h |
| 15 | **Final purge**: the [W6 binding](#w6-binding-checklist) PR, `PURGE_SHA` pins, part L (`TEARDOWN=w6`), then part M (`m5-lab02-install-<DAY2⁗>/private`). Then the D6 reminder ([human inputs](#human-inputs-and-decisions-for-rev_s5)). **Status (4 December):** the D6 reminder no longer applies: by the user's decision, A.1 for W1⁗–W6 is the runbook's own form, with `SleepDisabled` 0 ([human inputs](#human-inputs-and-decisions-for-rev_s5)) | new | 14 | 2–3 h plus two short runs |

#### M-D status (1 December)

Step 0 stopped at M-D.4. The draft report #883
(`docs/reports/m5-lab02-md-2026-12-01.md`) is under review.
- r4's plan refused at argument parsing with `plan requires
  --accepted-boot-id`. `cmd/lab-m5-teardown/main.go:88-94` at `81e50b69`
  requires the M-C post-reset accepted-boot pair for every `--abandon`, and
  `AcceptBoot` refuses that pair for `w5ppp-i5`.
- Node `e3165992…` was revoked once at M-D.2, so M5-H7 is spent. The stage
  holds r4 `dd5c5150…` only. Nothing else on lab02 changed.
- Needed before M-D can go on, as the
  [M-D resume](#m-d-resume-after-the-r4-argument-fix-1-december) says:
  1. the reviewed r4 argument fix (MD-FIX): **merged** as #885
     (`48b5191f`);
  2. its pins PR, with `SUPERSEDED_SHA` gaining `dd5c5150…`: **merged** as
     #886 (`38e129e6`; `TEARDOWN_SHA` `58a3b7f3…`);
  3. M-D resumed from M-D.1′ with no revoke, M-D.3′ `WHAT=replace`, and
     M-D.6 still before 2026-12-09T15:39:45Z.

Steps 0b and 7 wait for the resumed M-D.7.

**Critical path: the release chain**, no longer the teardown. The teardown
chain now takes about 1 d: the resumed M-D window, then m-d part L. Steps 1–4b take about 1.5–2 d, mostly the fix
review and the 19 hostruntime groups on the shared lab host. Counted from
1 December, with M5-H2 within about half a day of the delta:
- step 7 after about 2.5–3 days;
- W5⁗ after about 3–3.5 days;
- the final purge after about 3.5–4 days.

The path grows if:
- the S5-FIX review finds a defect, or a hostruntime group fails at `REV_S5`
  only;
- M5-H2 waits;
- W3⁗'s E.4 stops at S3 (another abandon teardown and a reinstall: about
  1.5 d more);
- W5⁗'s I.5 refuses again ([plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind)).

The M-D deadline (2026-12-09T15:39:45Z) is about 8 days away and is not on
the critical path.

**Status (4 December).** The teardown chain is done. The resumed M-D passed
M-D.1′–M-D.7 on 1 December, on boot `c1613882…`
([report](../reports/m5-lab02-md-2026-12-01.md), #883), before the
2026-12-09T15:39:45Z deadline. m-d part L passed on 2026-12-03
([report](../reports/m5-lab02-purge-l-md-2026-12-03.md), #903). Step 0b no longer waits; step 7 waits only for the release chain
([order table](#rev_s5-order-and-dependencies)). The critical-path estimate
above is the 1 December one.

### REV_S5 step 9: r4 binding of the W2⁗ install (4 December)

Step 9 of the [REV_S5 order](#rev_s5-order-and-dependencies), in the
[REV_S4 step 9](#rev_s4-step-9-r4-binding-of-the-w2-install-30-november)
form (#840). r4 gets a new `Installation`, `InstallM520261204`
(`internal/m3teardown/m5.go`), and `CurrentM5` now binds it: the
success-path binding of the W2⁗ install. The W3⁗–W5⁗ values stay pending.
`InstallM520261130` (the W2‴ install) and its M-D abandon binding
`InstallM5W5pppAbandon` (still `CurrentM5Abandon`) are unchanged records, as
are `InstallM520261127` and its M-C bindings, `InstallM520261122`,
`InstallM5W5Abandon`, `InstallM520261120` and `InstallM5W3cAbandon`. The
values come from the [W2⁗ report](../reports/m5-lab02-w2pppp-2026-12-04.md)
(#914; its "What step 9 needs from D" table) and the
[W1⁗ report](../reports/m5-lab02-w1pppp-2026-12-04.md) (#908). They were
copied from the raw evidence `m5-lab02-install-20261204/` outside `private/`
(each command's `output.txt` receipt line and start, `seal`, `ids.txt`). No
lab access was used, and no `private/` directory was opened.

**Recorded values** (bound by `TestM5W2ppppRecordedValues`, which rebuilds
the reports' rows from the installation; the one-value mutants in
`TestM5W2ppppRecordedValuesCatchMutations`, mostly to the W2‴ value, each
fail it):

| r4 field | W2⁗ value |
| --- | --- |
| `Name`, `Stage` | `m5-20261204`, `/opt/agents-cloud-lab/m5-teardown-20261204` (new: M-A's to M-D's anchors and stages are still on lab02) |
| `Day`, `JournalFrom`–`JournalTo` | `2026-12-04`, `10:58:00`–`11:01:00` (the report's window around the command starts 10:58:39–11:00:31; `node-prepare` ended 11:00:33) |
| `CommandStarts` | `data-fs 10:58:39`, `route-account 10:58:55`, `cp-prepare 10:59:30`, `cp-start 10:59:41`, `node-prepare 11:00:31` |
| `ReceiptPrefixes` | the five full hashes `dcc4930e…`, `bb6e77b8…`, `02d6e928…`, `5114acc2…`, `ec1d9575…`; `JournalPrefix` `""` (the M.0 line-sequence binding) |
| `BootID` | `629495c4-9033-4325-9a62-40d07e9e9bba` (the boot the coordinator accepted after the lab host reboots of 3 December; W1⁗ C.2 ran on it) |
| `ReservedNodeID` | `4ba417f76dbd9104c07deb8793d80490` |
| `DatabaseName`, `DatabaseRole` | `ac_m5_7b62d52aa70b`, `ac_m5_8911b51ed52a` (the CP account 987/987 is read from the `cp-prepare` receipt at plan) |
| `ToolDir`, `TicketSource` | `/opt/agents-cloud-lab/m5-install-bcc52486-20261204`, `…/node.ticket` |
| `ToolSHA256`, `ToolTestSHA256` | `bcc52486…`, `c93e8daf…` (the test is not on lab02; its rule stays `Optional`) |
| `ToolKeyMode`, `ToolKeySHA256` | `0400`, `81654dfa…` (W2⁗'s new key) |
| `CPUnitSHA256`, `ControlPlaneSHA256`, `VMCTLSHA256`, `NodeAgentSHA256` | `6178afe7…` (unchanged), `d376d41e…`, `3ffc35b3…`, `HELPER_A5` `855d0e2e…` |
| `ServicePlanPrefix`, `AuthorizedKeyPrefix`, `FragmentSHA256` | `a383aa67…` (the file hash, not `plan_sha256` `285be0f4…`), `791a0d82…`, `5be9bc98…` (= W2–W2‴) |
| `SSHActive`, `RunSSHDFound`, `RelayProjectPercent`, forwarding account | **`false`, `false`** (route-account: `ssh_service_was` `inactive`, `reloaded` `false`, `run_sshd_created` **`true`**: r4's inactive, created shape, W2″'s; W2‴ was the found shape), `50`, 999/988 (`m5Layout`, unchanged) |
| `Inputs` | A5 `release-m3-209328d6-20261204`, B5 `release-m3-5047af9b-20261204`, `candidate-aXSTmFd4`, `release-v1.16.0-x86_64`. The older releases stay on lab02 as evidence, and this installation does not bind them |
| `M5` lab filesystem | **`/dev/loop0`, mount `56`**, data XFS mount `48` on `253:16`, the image at `…/lab-m5-workspace-fs/workspace.xfs` of 68,719,476,736 B (new; M-D.6 removed W2‴'s), label `ac-m5-ws`, `/dev/vdb` |
| `M5` candidate, kernel, Firecracker, jailer | unchanged (the guest-agent reuse check) |
| `M5.HelperA`, `M5.HelperB` | `HELPER_A5` `855d0e2e…`, `HELPER_B5` `e6b0e4ef…` |
| `M5.HandoffToolSHA256`, `M5.DeliveryToolSHA256`, `M5.FaultState` | unchanged: `407fc408…`, `ec0c3532…`, `/opt/agents-cloud-lab/m5-g4-fault` |
| `M5.FaultSettled` | empty (M-D archived W3‴'s cleared record with the fault stage) |
| `M5.ConsoleTail` | **`true`** (N1, below) |

**The route-account shape: r4's existing inactive one.** On boot `629495c4…`
`/run/sshd` was absent and `ssh.service` inactive, so `route-account`
created and journalled `/run/sshd` (`run_sshd_created` `true`, no reload).
That is W2″'s shape: no new shape is needed, the expected journal is 70
lines (route-account 7), and `/run/sshd` is left in place.
`TestM5PlanBindsTheW2ppppRouteShape` plans the fixture in this shape and
refuses W2‴'s receipt (`run_sshd_created` `false`), a reload, or W2‴'s
route-account journal. r4's three shapes stay as they were
(`TestM5RouteAccountShapes`); the found shape's plan test now runs over a
copy of the binding with `RunSSHDFound` set.

**N1: the console tail, archived and removed.** By the coordinator's N1
decision (3 December; [G12](../reports/m5-rev-s5-g12-delta-2026-12-03.md)
condition 3), r4 archives and removes the REV_S5 helper's guest console tail.
`internal/m3teardown/m5_console.go` binds it, for an installation with
`M5.ConsoleTail` only (the W2⁗ install; no earlier installation or abandon
binding):
- **One more archive move**: `/var/lib/agents-cloud-helper` (the tail's root
  `console/` and the parent its `MkdirAll` makes) is renamed whole into the
  `/var/lib` anchor as `helper-console`, just before the install journal.
  `/var/lib` is a preserved listing, and `agents-cloud-helper` becomes one of
  the names that may leave it. Nothing of the tail is left under `/var/lib`.
- **Required (fail closed).** W3⁗'s create opens a tail before W6, so plan
  refuses `required installation path missing` when the tree is absent, and
  `helper console tail path missing` when `console/` is.
- **The tail's own shape**, at plan: every path is the helper's
  `root:61002` (the helper unit is `User=root`, `Group=61002`,
  `internal/serviceinstall/units.go` at `209328d6`, and neither the helper
  nor the tail changes a group or chowns; W2⁗'s D.7 guard read the helper's
  `/run/netns` as `directory 700 0:61002` the same way). The tree is 0700
  holding exactly `console/` (0700); below it only `<owner>/` (0700, a
  32-hex ID or `base`) and `<runtime>.log` or `<runtime>.log.1` (0600, a
  32-hex ID, at most 32 KiB); at most 4 runtimes per owner and 64 owners.
  These are the bounds of `console_tail_linux.go` at `209328d6`, whose bytes
  are frozen in `testdata/rev-s5-console-tail/` (`28e66f65…`). The owner
  policy is `root:61002` only (a `root:root` or node-owned path refuses), and
  a symlink, hardlink or nested path refuses. An empty
  `<TRANSITION_OP>.log` from a launch refused before its spawn (N12) is
  accepted.
- **Exact, not settled.** The tail is written only by a running jailer and
  opened only at a persistent boot, and plan requires a drained workload, so
  any byte that changes after plan refuses at `06-paths-settled`, before the
  database step and before any rename.
- **The allowlist** prints the binding line `binding: helper guest console
  tail /var/lib/agents-cloud-helper (N1: required; …)` and the archive step
  `… -> /var/lib/.agents-cloud-recovery-m5-20261204/helper-console
  [product_helper_runtime,exact]`.

The tests are `TestM5ConsoleTailIsTheHelpersTree` (the frozen and live tail
source: root, modes, names and bounds; no other product source names the
tree), `TestM5ConsoleTailBindsOnlyTheREVS5Install`, `TestCheckConsoleTailShape`,
`TestM5ConsoleTailIsArchivedAndRemoved` (plan lists and hashes the tree;
apply renames it into the anchor with every inode, mode and hash; the
receipt records it; `/var/lib` no longer lists it),
`TestM5ConsoleTailRefusesAtPlan` and `TestM5ConsoleTailChangedAfterPlanRefuses`.
The archived tail holds guest console bytes, not secrets: the final purge's
W6 binding (step 15) decides whether it is kept with the anchors or removed.

**Pending until the r4 pin PR after W5⁗** (`M5.Pending`, each a stand-in;
`plan` and `apply` refuse first; **filled by [REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december)**):
- W3⁗: `M5.DeliveryStage` (F.0 re-seals `…/m5-delivery-ec0c3532-<DAY_D⁗>` with `NODE_UNIT_A5`), `M5.FaultCheckpoint`, `M5.FaultOwner` (F.2);
- W4⁗: the seven handoff values;
- W5⁗: `M5.Transition`, held at `m5RerunSuccessTransition` (the database is fresh).

**New name, stage, anchors and boot.** The W2⁗ installation's are
`m5-20261204`: the anchors `/etc/.agents-cloud-recovery-m5-20261204`,
`/opt/…`, `/var/lib/…` and `/var/lib/agents-cloud/.recovery-m5-20261204`, and
the stage `/opt/agents-cloud-lab/m5-teardown-20261204`. The
[W6 binding](#w6-binding-checklist) rule (a `Name` other than the four
earlier ones) holds. The three G10 payloads still name M-D's stage, anchors
and boot `c1613882…`; the r4 pin PR moves them
([checklist](#r4-pin-pr-checklist), item 7).
`TestM5PayloadsNameTheStageOnlyOncePinned` requires the payloads to name
`CurrentM5Abandon`'s (M-D's) while `CurrentM5` is pending, and
`TestPayloadArgvReachesThePlanStage` now takes the success path's payload
boot by the same rule: the success-path argv `teardown-run.sh` composes
today names `c1613882…` and reaches the plan and apply stages (the pending
refusal); the r4 pin PR moves `BOOT=` to `629495c4…` and that check then
binds the success path's own boot. (Not changed here: `retiredBoots` and
`teardown-run.sh`'s list do not yet name `c1613882…`, retired by the lab host
reboots of 3 December. The r4 pin PR that moves `BOOT=` is the place to add
it. [REV_S5 step 13](#rev_s5-step-13-the-w6-r4-pin-pr-4-december) moved the payloads and `BOOT=` and added it.)

**Frozen copies; step 6b's allowance ends.**
`internal/m3teardown/testdata/install-m5-20261204/` holds the bytes W2⁗ ran
(the G3 tool `bcc52486…`, 79,330 B, and its test `c93e8daf…`, both at their
`160d0404` pins) and the unchanged handoff and delivery tools (`407fc408…`,
`ec0c3532…`). `TestM5InstallInputsAreFrozen` compares the live files with
this copy **strictly** again. The release-pin region allowance of REV_S5
step 6b now only describes how the W2‴ copy differs from the W2⁗ one, in the
history chain `install-m5-20261121` → `…20261122` → `…20261127` →
`…20261130` → `…20261204` (each step: release-pin regions only, plus the two
`m5REVS3Rewrites` between the W2′ and W2″ copies).

**The r4 binary changes.** `CurrentM5` and the allowlist changed, so a
binary built from this PR is not `58a3b7f3…` (#886's pin). Under the #607
rule this PR resets the pins: `test_m5_g10_pins.py` `AWAITING = True`, and the
five G10 rows and both payloads' `TEARDOWN_SHA` are `<pinned at merge>`. A
binary built from it also plans nothing, because of the pending values.

**`SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…
dd5c5150…`.** `58a3b7f3…` was used: M-D.3′ staged it on M-D's stage
`m5-teardown-20261130` and M-D applied it. It is not added, as REV_S4 step 9
did not add `49f6cfa3…`: a used stage is never restaged. The W2⁗ stage
`m5-teardown-20261204` has never held a binary; the r4 pin PR after W5⁗,
which moves the payloads to it, decides the list for that stage.

**Pins PR after the merge** (the REV_S4 step 9 form): M.1 builds
`lab-m5-teardown` twice from `git archive <merge>` in fresh `golang:1.27.3`
containers on the lab host and requires two equal hashes; it fills
`TEARDOWN_SHA` in `teardown-stage.sh` and `teardown-run.sh` and the five G10
rows, sets `AWAITING = False`, `G10_MERGE` and `TEARDOWN_SHA` in
`test_m5_g10_pins.py` (keeping the five `SUPERSEDED`), and records the fill in
the G10 gap row and in the "**Filled from #… merge `<merge>`:**
`TEARDOWN_SHA`" line the test reads. That pin stages nothing on lab02: the
payloads still name M-D's used stage, so a stage attempt refuses until the r4
pin PR after W5⁗ moves them.

   **Filled from #921's merge `cb9dcfa7`:** `TEARDOWN_SHA`
   `98b519ccedb2e59c2b1cf52aede4227b5ef58a1a0e6af953c1d2767cf1ed4cf7`
   (16,247,972 B), the r4 binary of REV_S5 step 9 (`CurrentM5` =
   `InstallM520261204`, its W3⁗–W5⁗ values pending, r4's inactive, created
   route-account shape, and the N1 console tail archived and removed).
   - Built twice in the same way: `git archive cb9dcfa7` (6,582 files) piped
     into its own fresh `golang:1.27.3` container on the lab host, no
     volumes, empty `GOCACHE` and `GOMODCACHE`, no `--privileged`, container
     removed, 4 CPU / 4 GB; amd64, `CGO_ENABLED=0`, `-trimpath
     -buildvcs=false -ldflags=-buildid=`. Both builds gave the same bytes.
   - `teardown-stage.sh` and `teardown-run.sh` are this pins PR's bytes;
     `teardown-observe.sh` and `test_m5_lab02_teardown.py` are at `cb9dcfa7`.
   - `SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…
     dd5c5150…`; `58a3b7f3…` and `49f6cfa3…` stay out.

### REV_S5 step 13: the W6 r4 pin PR (4 December)

Step 13 of the [REV_S5 order](#rev_s5-order-and-dependencies): the
[r4 pin PR checklist](#r4-pin-pr-checklist) for `InstallM520261204`, the
W2⁗ install that `CurrentM5` binds since
[REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december). Every
value is copied from the raw evidence outside `private/`
(`m5-lab02-w3pppp-20261204`, `m5-lab02-w4pppp-20261204`,
`m5-lab02-w5pppp-retry-20261204`) and compared by script with the reports:
[W3⁗](../reports/m5-lab02-w3pppp-2026-12-04.md) (#919),
[W4⁗](../reports/m5-lab02-w4pppp-2026-12-04.md) (#922) and
[W5⁗](../reports/m5-lab02-w5pppp-2026-12-04.md) (#925, which this PR waits
for). No lab access was used, and no `private/` directory was opened.

**Recorded values** (bound by `TestM5W3ppppW5ppppRecordedValues`, which
rebuilds the reports' rows from the installation; each one-value mutant in
`TestM5W3ppppW5ppppRecordedValuesCatchMutations`, mostly to the W2‴ value,
fails it):

| r4 field | Value | Raw evidence |
| --- | --- | --- |
| `M5.DeliveryStage` | `/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261204` | W3⁗ `dstage-dir/output.txt` (`root:root 700 …`, `delivery_stage_dir_created`); `dstage-seal` `node_unit_sha256=ec06162c…` (`NODE_UNIT_A5`). Its `runs/` holds W3⁗'s restored `retire` and `dispose` runs and W5⁗'s `evidence-r1`, `accept-r1`, `launch-r1`, `collect` and `cleanup`, with `inputs/selectors-r1.json`; `m5CheckStage` binds only root protection and the `inputs/`/`runs/` location |
| `M5.FaultCheckpoint`, `M5.FaultOwner` | `86fe833ff113e1b14218083851ad8959`, `1fa77f996d48bd20b243694bc062a517` | W3⁗ `fault-set/output.txt` line 3 (`mode=apply checkpoint=… owner=… project=46104`); `fault-cleared` `record=cleared` |
| `M5.FaultSettled` | empty | F.3 passed at the first attempt |
| `M5.HandoffStage`, `M5.HandoffWork` | `/opt/agents-cloud-lab/m5-handoff-407fc408-20261204`, `handoff` | W4⁗ `hstage-dir/output.txt`; `handoff-run.sh WORK=handoff` |
| `M5.HandoffConfigSHA256` | `19318eb4e00a769043fb72d051fc229b562c1cce21bdf706fc3907e62d9a5bd4` | the SHA-256 of the 3,110 B `handoff.json` `hstage-seal` printed, equal to its `handoff_config_sha256` |
| `M5.HandoffReceiptSHA256` | `d6c133bb19c27748607c668c7d5a0444aa18bab80ac4ad2ecea02490d5102aa2` | the SHA-256 of the 6,090 B `handoff-run/output.txt` printed between `== receipt handoff.json` and `receipt_stage=`, the file's own final newline included (`json.dumps(indent=2) + "\n"` of the parsed bytes gives them back exactly; without the newline it would be `574a6df8…`, which a mutant refuses). `stage` `completed`; `config.installed_binary` `HELPER_A5`, `config.target_binary` `HELPER_B5`. r4's plan reads the file and refuses any other bytes |
| `M5.TargetNodeUnitSHA256`, `M5.TargetHelperUnitSHA256`, `M5.TargetPreflightSHA256` | `85bd85a1…` (`NODE_UNIT_B5`), `d51570e8…`, `32d1d561…` | `hstage-seal` `target_node_unit_sha256`, `target_helper_unit_sha256`, and `handoff.json`'s `target_preflight` |
| `M5.Transition` | `m5RerunSuccessTransition` (kept) | W5⁗ `holds-close/output.txt` (= `holds-k3`): checkpoints `86fe833f…` and `56b71e55…`, both `retired`; resume attempts `5112fca0…` (F.3), `b01ab9ee…` (I.4), `eaf6b211…` (K.1); the retirement `5443589e…` and the disposal `8994c5f9…`, complete; the transition attempt `b01ab9ee…`, completed; the preparation `3fe1546c…`; collection `b3288383…` and cleanup `1b58b3c2…`, complete; no cancellation, owner observation or open hold. The grant expired at 19:15:35Z; the preparation and the policy `033f9590…` expire before W6 |

`M5.Pending` is empty, and no stand-in is left
(`TestM5PendingValuesAreTheOnlyStandIns`). `plan` and `apply` now go on to
their own checks: a pending entry or a stand-in put back refuses again
(`TestM5UnpinnedRefusesAtPlanAndApply`).

**Retired boot (rv921, rv926).** Lab02's boot `c1613882-bc6d-4db9-8b52-352ee9565fe3`
(MC-R, the W2‴ install and M-D) ended with the lab host reboots of 3
December. It joins r4's `retiredBoots`, so `AcceptBoot` refuses it, and the
payload tests' list of retired boots; `teardown-run.sh` names no retired boot
(`TestRetiredBootsEqualThePayload`).

**The payloads (item 7).** `teardown-stage.sh` `S=/opt/agents-cloud-lab/m5-teardown-20261204`,
`teardown-run.sh` `T=…/m5-teardown-20261204/teardown-r4/lab-m5-teardown`
and `BOOT=629495c4-9033-4325-9a62-40d07e9e9bba`, and `teardown-observe.sh`'s
four `m5-20261204` anchors and `…/m5-teardown-20261204/state/database.dump`
(`TestM5PayloadsNameTheStageOnlyOncePinned`). The decisions the checklist
leaves to this PR:
- **`ABANDON` is no longer taken.** M-D is applied and its boot retired, so
  `ABANDON=w5ppp-i5` could only refuse at r4's boot check. `teardown-run.sh`
  refuses any `ABANDON`, as it refuses M-C's post-reset inputs, and composes
  only the success path's argv. r4 itself still binds `--abandon w5ppp-i5`
  as M-D's record (`CurrentM5Abandon`); no payload sends it.
- **`SUPERSEDED_SHA` stays `3b1c5a40… 853f12d1… bc5c119c… 2d7f3050…
  dd5c5150…`.** The W2⁗ stage `m5-teardown-20261204` has never held a
  binary. `98b519cc…` (#926's pin of #921's merge) was never staged: the
  payloads still named M-D's used stage. A pin that was never staged is not
  added (M-B's attempt-3 pins PR kept `c3e863d2…` out for the same reason),
  and the used `58a3b7f3…` stays out (a used stage is never restaged).

**The argv, end to end.** `TestPayloadArgvReachesThePlanStage` composes the
plan and apply argv from `teardown-run.sh` itself (each M5-H7/M5-H8 pair) and
runs them into a fake tree: plan reaches the host identity check and apply
the reviewed manifest, past the pending values.
`TestBuiltCommandParsesEveryPayloadArgv` runs the real `main()` with them in
a child process. `test_m5_lab02_teardown.py`'s
`test_run_argv_parses_in_the_built_tool` execs the built binary through the
payload. The off-lab dry run of the built binary, in the M-D.2c′ form, is
recorded in the PR.

**Pins.** The r4 binary and both payloads change, so the five G10 rows and
both payloads' `TEARDOWN_SHA` are `<pinned at merge>` and
`test_m5_g10_pins.py` has `AWAITING = True`. **Pins PR after the merge**
(the REV_S5 step 9 form): M.1 builds `lab-m5-teardown` twice from
`git archive <merge>` in fresh `golang:1.27.3` containers on the lab host and
requires two equal hashes; it fills `TEARDOWN_SHA` in `teardown-stage.sh` and
`teardown-run.sh` and the five G10 rows, sets `AWAITING = False`,
`G10_MERGE` and `TEARDOWN_SHA` in `test_m5_g10_pins.py` (keeping the five
`SUPERSEDED`), and records the fill in the G10 gap row and in a
"**Filled from #… merge `<merge>`:** `TEARDOWN_SHA`" line here. W6 stages
only that binary, on the new stage with `WHAT=dirs`, after that pins PR
merges.

### What is reused, and the checks that allow it (REV_S5)

- **The guest agent and the minimal candidate `candidate-aXSTmFd4`: reused.
  B.3 is skipped.**
  - At this preparation, `go list -deps ./cmd/guest-agent` at `1931f0d5`
    (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`, run `s5plan-closure` on the
    lab-host runner) lists the command and 19 internal packages. None is
    `internal/hostruntime`, `internal/localhelper`, `internal/nodeclient`,
    `internal/machines` or `internal/vmm/firecracker`.
  - The scratch composition's 54 paths touch none of those 20 packages.
  - The checks stay, in the [REV_S4 way](#what-is-reused-and-the-checks-that-allow-it-rev_s4),
    with `1931f0d5` as the base:
    1. **Early check (no build), in the delta.** In a `REV_S5` worktree,
       `git diff --name-only 1931f0d5 <REV_S5> -- $(GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list -deps -f '{{.Dir}}' ./cmd/guest-agent | sed "s|^$PWD/||" | grep -v '^/') go.mod go.sum`
       prints nothing.
    2. **Binding check (W1⁗).** A5's signed manifest row for
       `bin/guest-agent` and C.2's extracted `bin/guest-agent` both equal
       `656c6a33…`.

    A mismatch in either is a stop before step 6b. B.3, with its G16 and G3
    candidate pins, then runs only by the coordinator's decision.
- **The G7 delivery wrapper** (`DT` `ec0c3532…`, `deliver.sh`,
  `delivery-stage.sh`) **and the handoff tool** (`HT` `407fc408…`,
  `handoff-*.sh`): reused byte for byte, if re-read 8 finds the node CLI's
  exits, `error.txt` and receipts unchanged.
- **The G5 observers: unchanged**, if re-read 7 passes. That includes
  `observe-qualification.sh` and `observe-runtime.sh`, so the G14 driver's
  `OBSERVE_QUALIFICATION_SHA256` `45cb3fd5…` and `DELIVER_SHA256` `7e20b288…`
  stay. `observe-suspend.sh` stays required at every suspend from W3⁗ on.
  `observe-transition.sh` (#875, pinned by #878) is available as a
  read-only observer at a W5⁗ I.5 stop.
- **Unchanged pinned files.** `test_m5_g11b_pins.py`, `test_m5_g16_pins.py`,
  `test_m5_g11a_pins.py` and `test_m5_purge_pins.py` pass at each pins merge.
- **Kept on lab02 by M-D:** the Firecracker/jailer release, the kernel, the
  candidate and the release directories of earlier passes, as evidence.
  **The data XFS on `/dev/vdb`** (M5-H11) is kept. M-D removes the lab XFS
  image (M-D.6), and W2⁗'s `data-fs` creates a new one.
- **The boot `c1613882-bc6d-4db9-8b52-352ee9565fe3`** is reused if lab02 is
  not rebooted. It was accepted for MC-R by the coordinator's written review
  ([the accepted boot](#the-accepted-boot-of-w3pp-e4-cold)); W1‴ C.2 and W2‴–W5‴
  ran on it, and M-D runs on it. W2⁗'s `data-fs` receipt records the boot, and r4
  refuses another one. **A reboot of lab02 at any point before W6 needs a
  new written coordinator review** of the then-current boot before the next
  lab02 step. Before M-D.7 it is also an M-D stop (M-D.0 item 2).
- **Not reused:** everything of the W2‴ install. That is node
  `e3165992…`, database `ac_m5_fb8193ae1888`, the accounts, keys, sessions
  and nonce files, policy `dede2aea…`, machine `32e8d6cd…`, checkpoint
  `85953374…`, the transition `8f6031a3…` and every pending r4 value of
  `InstallM520261130`.
- **Redone:** `REV_T5`, B.2, the audit, C.2, the value re-pins, W2⁗–W6, and
  every hash that depends on A5 or B5.
- **Decisions that carry over:** M5-H1, M5-H3, M5-H4, M5-H11 and the W6
  end-of-run decisions. Given again: M5-H2 (the user's, step 5). Given
  already: the M5-H5 A.P approval for M-D, W2⁗ and W3⁗ (the user's item 5).

### REV_S5 value re-pins

This is the [REV_S4 value re-pins](#rev_s4-value-re-pins) form (step 6b),
applied to A5. Every value comes from W1⁗'s B.2 and C.2, the delta's E4 and
the REV_S5 audit, each re-read read-only. The PR does not merge before the
W1⁗ report records C.2 as passed.

**G3 tool constants** (`scripts/lab/m5_lab02_install.py`, only the block from
`PLACEHOLDER` to `GUEST_AGENT_SHA`):

| Value | REV_S5 value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.<REV_S5_8>` | delta E4; W1⁗ B.2 `VER` |
| `RELEASE_PINS` `bin/control-plane` | `<delta>` | E4; W1⁗ release bindings |
| `RELEASE_PINS` `bin/vmctl`, `RELEASE_COMPANION_SHA` | `<delta>` | E4; W1⁗ release bindings and B.2 companion |
| `RELEASE_PINS` `bin/node-agent` (`HELPER_A5`) | `<audit A5.2>` | audit A5.2; W1⁗ release bindings |
| `HELPER_B5` (install test, H.1, I.1) | `<audit A5.2>` | audit A5.2; W1⁗ release bindings (B5) |
| unit, sysusers | **unchanged**: `6178afe7…`, `648519ac…` | `internal/serviceinstall` unchanged (freeze check 3) |
| `GUEST_AGENT_SHA`, `CANDIDATE_NAME`, `CANDIDATE_PINS` | **unchanged**: `656c6a33…`, `candidate-aXSTmFd4` | the reuse checks |
| `RELEASE_ARCHIVE_SHA`, `RELEASE_MANIFEST_SHA`, `RELEASE_KEY_ID` | `<W1⁗>` (a new disposable A5 key) | W1⁗ B.2 |
| `RELEASE_DIR_NAME` | `release-m3-<REV_S5_8>-<DAY1⁗>` | W1⁗ frozen inputs; C.2's release dir on lab02 |

**Install test** (`test_m5_lab02_install.py`, only its pins section):
`AUDIT` = `m5-helper-pair-audit-rev-s5.md`, `AUDIT_EVIDENCE_SHA` = its hash,
and the W1⁗ report path. **`TestM5InstallInputsAreFrozen`** is relaxed to the
two release-pin regions against `CurrentM5`'s copy, `install-m5-20261130`,
as REV_S4 step 6b did. Step 9 makes it strict again.

**The G3 re-pin.** The tool's bytes change, so its G3 row and its test's G3
row get new pins in the pins PR, as #799 did for A4 (merged `254175f3`).
- `TOOL_SHA` = the new G3 tool row,
  `bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e` (filled by the pins PR at
  `160d0404`); `TOOL8=bcc52486`;
  `S=/opt/agents-cloud-lab/m5-install-bcc52486-<DAY2⁗>`.
- `784d3044…` (A4, `InstallM520261130`) stays r4 history and is never sent
  again, like `7a26d05b…` and `a2f00b25…`.

**The release-N follow-up (#862).** It goes in the same PR as the runbook
edit that first names A5's release directory, because the tests read the
runbook:
- `scripts/lab/test_release_n_install_pins.py:298-314`
  (`test_forbidden_lists_cover_g3`) collects every
  `release-m3-<rev8>-<day>` the M5 runbook names. It fails until
  `FORBIDDEN_RELEASE_VERSIONS` in the release-N install tool (the test's
  `TOOL`, `:36`; its tuple at lines 181-183 at `9c35f2e7`) lists
  `v0.0.0-lab+m5.<REV_S5_8>` **and** `v0.0.0-lab+m5.<REV_T5_8>`. That is A5
  and B5, added beside A4's `1931f0d5` and B4's `98d28e2b`. (This runbook
  does not name that tool's path: the same test's
  `test_existing_g3_pins_are_unchanged`, `:220-227`, forbids it.)
- The same file pins G3's test (`:64-71`, `G3_TEST_PIN` and
  `G3_TEST_COUNT`) to the runbook's G3 row. The pins PR updates them to the
  re-pinned test.
- Run the release-N Python suites with the M5 ones on Python 3.11 or later
  (the labci README rule for any PR that touches the M5 runbook).

**Dependent values for W2⁗–W6:**
- `RA`/`V` and the G14 `vmctl_sha256`: from W1⁗'s `vmctl-darwin`.
  `edba74cc…` (REV_S4) is never used again.
- `HELPER_A5`/`HELPER_B5` everywhere `HELPER_A4`/`HELPER_B4` stood.
- `NODE_UNIT_A`/`NODE_UNIT_B`: from W3⁗'s F.0 and W4⁗'s H.1.
- The I.1 policy: `HELPER_A5`, `HELPER_B5` and the REV_S5 audit hash.
- H.1: `REL_T` = `<REV_T5_8>`, `DAY_T` = `<DAY1⁗>`.
- The named journal lines: W3⁗'s `RESUME_OP`, `SOURCE_OP` and last resume
  event.
- Unchanged: `DT`, `HT`, `DELIVER_SHA256` `7e20b288…` and
  `OBSERVE_QUALIFICATION_SHA256` `45cb3fd5…`.

**The pins PR** fills, from the merged bytes: the two G3 rows (the tool's row
is the new `TOOL_SHA`), `G11B_FILES` with the merges named, and
`AWAITING_PINS`, emptied. No G14 driver or G16 row changes.

**Step 6b values (prepared and completed 4 December).** The re-pin PR was
drafted after W1⁗ B.2 and C.2 and M5-H2, from the W1⁗ report
([`m5-lab02-w1pppp-2026-12-04.md`](../reports/m5-lab02-w1pppp-2026-12-04.md),
#908, merged `c40f31b2`), which records B.2 passed (Mac, 4 December) and C.2
passed on lab02 (4 December, boot `629495c4…`). Every value below was
re-checked against the merged report; its review changed one deviation note
and no value. M5-H2 for the REV_S5 pair was given on 4 December. The user's answer,
verbatim: "Approve M5-H2 (Recommended)". Its option text: "Approve the REV_S5
pair, the audit hash c5c8924c… and the carried E.4 rule. I start W1⁗ (Mac
build/sign, then C.2 on lab02) and quote your answer verbatim in the W1⁗
report." The values come from the G12 REV_S5 delta (G4; #891, merged
`21c01dd7`), the REV_S5 audit (#904, merged `0489616d`;
`audit_evidence_sha256`
`c5c8924c977aad36d3af4346123594a4aea7ec9be0af1c5de07abf401eeada02`) and the
W1⁗ report. C.2 confirmed the two values only it could, and filled none:

| Value | REV_S5 value | Source |
| --- | --- | --- |
| `RELEASE_VERSION` | `v0.0.0-lab+m5.209328d6` | G4; W1⁗ B.2 `VER` |
| `RELEASE_PINS` `bin/control-plane` | `d376d41eefbde1c30b9e1c11f919f01223e506c25e1dbdf311826bde5851214e` | G4; W1⁗ release bindings (equal) |
| `RELEASE_PINS` `bin/vmctl`, `RELEASE_COMPANION_SHA` | `3ffc35b3be2330ce44114ca032e879fbf8787db7ef94f49cbc15c38bcfc210de` | G4; W1⁗ release bindings and B.2 companion |
| `RELEASE_PINS` `bin/node-agent` (`HELPER_A5`) | `855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17` | audit A5.2; G4; W1⁗ release bindings |
| `HELPER_B5` (install test, H.1, I.1) | `e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61` | audit A5.2; W1⁗ release bindings (B5) |
| unit, sysusers | unchanged (`6178afe7…`, `648519ac…`) | W1⁗ B.2 (both releases) |
| `GUEST_AGENT_SHA`, `CANDIDATE_*` | unchanged (`656c6a33…`, `candidate-aXSTmFd4`) | signed half: G4, audit A5.2 and W1⁗ release bindings; extracted half: C.2's guest-agent reuse check (holds in both extracted releases; B.3 not run) |
| `AUDIT`, `AUDIT_EVIDENCE_SHA` (install test) | `m5-helper-pair-audit-rev-s5.md`, `c5c8924c…` | M5-H2 (step 5) |
| `RELEASE_ARCHIVE_SHA` | `3ea160e5e9b07cb6a8b54f0d6f8a4d5279a0a0da01e15d8cf8d37d9d447c050d` | W1⁗ B.2 archive |
| `RELEASE_MANIFEST_SHA` | `69edba3e864181387715f206bc46e3000469a13811cdea60e17a2a190e242163` | W1⁗ B.2 manifest; the appendix's verbatim manifest (2,236 B with its newline) |
| `RELEASE_KEY_ID` | `067de7fccf9d35550a9b436e06631a691178e7a6236f61d7625c8d283c5bf809` | W1⁗ B.2 `key_id` |
| `RELEASE_DIR_NAME` | `release-m3-209328d6-20261204` (`DAY1⁗` `20261204`) | W1⁗ frozen inputs (`DAY1⁗`); C.2's release dir on lab02 (`/opt/agents-cloud-lab/release-m3-209328d6-20261204`) |
| W1⁗ report (install test `W1PPPP_REPORT`) | `docs/reports/m5-lab02-w1pppp-2026-12-04.md` | #908, merged `c40f31b2`; C.2 passed |
| `RA`, `V`, the G14 `vmctl_sha256` | runbook values only, not in this PR: `RA=~/.local/share/agents-cloud-tools/m3-release-209328d6-20261204`, `V=$RA/tools/vmctl-darwin` `29bd75d27aa6aa53d0fbdfc67320b08f566f9e8800bb50d3351a2f46c7e0f5e1` | W1⁗ B.2 (`vmctl-darwin`) |
| H.1 `REL_T`, `DAY_T` | `5047af9b`, `20261204` | W1⁗ B.2; C.2's B5 release dir on lab02 (`/opt/agents-cloud-lab/release-m3-5047af9b-20261204`) |
| `TOOL_SHA`, the two G3 pin rows | tool `bcc52486…`, test `c93e8daf…` | the pins PR at #909's merge `160d0404` |

**The C.2-dependent items: resolved.** The tool holds every value above,
so `require_pins()` passes; C.2 confirmed two of them and filled nothing.
`test_m5_lab02_install.py` reads the W1⁗ report through `w1pppp_report()`,
which fails with "W1⁗ report pending" while the report is absent from the
tree the test runs in. #908 merged as `c40f31b2`, the re-pin PR merged its
base, and the report tests pass. C.2's extracted `bin/guest-agent` is `656c6a33…` in both
releases, so the candidate is reused and B.3 is not run. `CurrentM5` stays
`InstallM520261130` until REV_S5 step 9 binds the W2⁗ install, so
`TestM5InstallInputsAreFrozen` keeps the two-region allowance against
`install-m5-20261130`.

**The release-N follow-up, in this PR.** This record is the first runbook
edit that names A5's release directory, so `FORBIDDEN_RELEASE_VERSIONS`
gains `v0.0.0-lab+m5.209328d6` (A5) and `v0.0.0-lab+m5.5047af9b` (B5).
`G3_TEST_PIN`, `G3_TEST_COUNT` and the release-N install tool test's
`G3_TOOL_SHA` follow the G3 rows: the pins PR sets them. Until then the
release-N tests that read G3's rows fail on the `<pinned at merge>` rows,
as the G3 rows do.

**Source drift.** The install test binds the G12 REV_S5 delta in its own
report (`docs/reports/m5-rev-s5-g12-delta-2026-12-03.md`, G4) instead of
`m5-rev-s-review.md`, whose F4 binds REV_S4. The W1⁗ report's labels for
`DAY1⁗` ("B.2 build day") and its bindings heading (with "audit A5.4 item
4") are read as written. This re-pin changes nothing outside the tool's
release block and the test's pins section.

**Pins PR, done (4 December).** #909 merged as `160d0404` (head
`ce81bde7`; `git diff ce81bde7 160d0404` is empty for both files):
- **`TOOL_SHA`** (D.1, the G3 tool's row) =
  `bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e`, so `TOOL8=bcc52486`. Its test is
  `c93e8daf29af6dbb8c65fb9f9b37f1fb2a1d89dc8667b363aacc638c6b59c184` (75 tests).
- `test_m5_g11b_pins.py` names `160d0404` for both files, the G3 gap row names
  that merge, and `AWAITING_PINS` is empty.
- The release-N tests follow the G3 rows: `G3_TEST_PIN` `c93e8daf…`,
  `G3_TEST_COUNT` 75 and the release-N install tool test's `G3_TOOL_SHA`
  `bcc52486…`.
- W2⁗'s stage is `S=/opt/agents-cloud-lab/m5-install-bcc52486-<DAY2⁗>`.
- Every other `TOOL_SHA` site is history and stays: A4's `784d3044…`
  (`InstallM520261130`, the frozen copy `install-m5-20261130`), A3's
  `7a26d05b…` (`InstallM520261127`), A2's `a2f00b25…` (`InstallM520261122`),
  the first pair's `273c19d5…`, and the M3 tool's `f18bcf15…`. No payload or
  test embeds the M5 tool's hash: D composes `TOOL_SHA` from this row.

### Carried rules under REV_S5

**The E.4 rule, for W3⁗ E.4, W5⁗ K.1 and any suspend from W3⁗ to W6.** The
[E.4 under REV_S4](#e4-under-rev_s4-a-suspend-that-fails-after-pause) rule
and its stop row apply unchanged: S0–S4, `observe-suspend.sh` at S2 and S3,
stop at S3, and the settlement is the coordinator's (an abandon teardown).
`REV_S5` has no typed post-Pause recovery (D5 is open), so facts 1–4 still
hold. One addition, from the C5 port:
- A5's and B5's helper log one `checkpoint_suspend_timing` line per suspend
  that reached the manager (`internal/localhelper/checkpoint_resume_diagnostic.go:113`
  at `9c35f2e7`): `outcome`, the last `stage`, `grant_budget_ms`, `total_ms`
  and `stages_ms`, `snapshot_create` included. A failed suspend ends in the
  stage that failed.
- **S2** records these values from the `node-journal.sh` helper unit section,
  beside the node's `helper_call … call=checkpoint_suspend` lines. A
  `snapshot_create` over 10,000 ms, or `grant_budget_ms − total_ms` under
  10,000 ms, is reported (the C5 note's proposed trigger). The timing line is
  evidence, not a pass condition. A missing line is recorded as `no_event`,
  not a stop.
- **S3** reports the timing line's `outcome` and `stage` with the node lines.
  The line does not say whether a failure came before Pause unless its stage
  does (`dispatch` to `pause`).
- **(Coordinator decision N8 (G12 #891 condition 4), 4 December.)**
  `node-journal.sh` prints lines of at most 400 characters and the first 150
  and last 50 helper lines of the window
  (`scripts/lab/m5_lab02/node-journal.sh:84`, `:90`). Every timing line is
  longer, so it is cut. From the N8 payload's pins on, the `suspend_timing`
  line printed right after it gives the event's fields whole, and S2 takes
  its values from that line. A timing line with no `suspend_timing` line
  after it, or one with `suspend_timing invalid`, is recorded with
  `snapshot_create=cut`, and with its `outcome`, `stage`, `grant_budget_ms`
  and `total_ms` as the cut line shows them. A line in the skipped middle is
  recorded as `no_event`; no unpinned read replaces it.

**The digest equality** ([REV_S3](#w5-precondition-preflight-digest-equality-before-i2))
at W3⁗ E.4, W4⁗ H.3 and W5⁗ before I.2, unchanged:
`internal/installer/policy_digest.go` is not in the diff.

**Window hygiene, node unit failure, the F.3 clear gate and the #576 delivery
rules** carry over as in the [REV_S4 list](#what-carries-over-from-rev_s3),
with ⁗ values in place of ‴ ones. A.1 runs under the user's D6 deviation
([human inputs](#human-inputs-and-decisions-for-rev_s5)). The object-store
waiver and `run_gid_61002=[]` are carried-over coordinator deviations, as
the W5‴ brief recorded them (W5‴ report, "The brief's approvals"); each
window's brief restates them. Tunnel names are new: `w3pppp`, `w4pppp`,
`w5pppp`.

**Status (4 December):** A.1 no longer runs under the D6 deviation. By the
user's decision, W1⁗–W6 use the runbook's own A.1 form
([human inputs](#human-inputs-and-decisions-for-rev_s5)).

#### Journal lines under REV_S5

The [named lines](#journal-lines-named-for-w4w6) apply with W3⁗'s
`RESUME_OP`, `SOURCE_OP` and last resume event. The old table is not
edited. Two REV_S5 clarifications follow.

**1. Between F.3 and F.4, `RESUME_OP` may print either line** (rv829, the
W3‴ report review on #829; the code is byte-identical between `REV_S2` and
`REV_S4` on this path, and the backport does not touch `fleet.go`,
`fleet_checkpoint.go` or `nodeclient/runtime.go`). The table's "expected
when" column for `dedicated authority` names only that line for the claimed
interval. Either is expected there:
- `assignment <RESUME_OP>: checkpoint resume requires dedicated authority`,
  when the tick's lookup falls between resume redeliveries (lines at
  `1931f0d5`: `PersistentFleet.Inspect` → 200 not-found →
  `internal/nodeclient/runtime.go:69-79`);
- `assignment <RESUME_OP>: helper probe rejected`, when the lookup lands
  during a redelivery. The redelivery holds the owner's checkpoint-activity
  gate from `fleet_activity` to return
  (`internal/hostruntime/fleet_checkpoint.go:243-250`, including
  `manager_compatibility`, `persistent_checkpoint_manager.go:328-329`). The
  lookup gets `ErrBusy` (`fleet.go:653-659`), then 409
  (`internal/localhelper/runtime.go:342-344`), then `helper probe rejected`
  (`client.go:85-89`). The helper logs `inspect failed: smoke busy` at the
  same instant. The tick is not serialized with the redelivery
  (`internal/nodeclient/checkpoint_lifecycle.go:28-29`).

W3‴ showed both (16:09:56Z and 16:11:01Z busy; 16:10:29Z dedicated
authority). Neither is a stop before F.4. From F.4 on, the table's rows hold
unchanged: `dedicated authority` for `RESUME_OP` is a stop in W4⁗–W6.
`client.go` changes in `REV_S5` (CKP-12): re-read 8 confirms that a 409
still prints `helper probe rejected`.

**2. New REV_S5 lines.** These are recorded, not stops, where this list
expects them. Anywhere else they are a deviation, reported with the step:

| Line | Unit | Expected when |
| --- | --- | --- |
| `checkpoint_resume_failure_cause … operation_id=<RESUME_OP> … cause=helper stage=… class=…` and `checkpoint_resume_failure_report operation_id=<RESUME_OP> outcome=not_recorded status=403` | node | F.3 → F.4: once per failed resume redelivery (the fault). Another `outcome` or `status` is a deviation: the CP-gap behaviour differs from the delta's |
| the helper's `checkpoint_resume_failure` event with the optional `errno`, `errno_name`, `message` | helper | as before REV_S5 (F.3's `resume_event` lines); `observe-runtime.sh` reads only the fixed fields |
| `checkpoint_suspend_timing` (JSON) | helper | each suspend: E.4, K.1 |
| `checkpoint_transition_resume_failure` (JSON) with `operation_id=<TRANSITION_OP>`, and the node's `checkpoint_resume_failure_cause … attempt_kind=transition phase=prepare\|launch …` and `checkpoint_resume_failure_report` | helper, node | only with a refused I.5 ([W5⁗ I.5 plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind)) |
| `checkpoint_resume_failure_cause … cause=unavailable` | node | never on `REV_S5` (both helpers send a cause): a deviation |

**Notes from the G12 REV_S5 delta** (condition 5; N9–N12 of the
[report](../reports/m5-rev-s5-g12-delta-2026-12-03.md), #891). They record
what its re-reads 3, 5 and 8 found. The table above and the
[W5⁗ I.5 plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind)
are not edited; read them with these notes:
- **N9, `cause=unavailable`.** The table's "never on `REV_S5`" is too strong.
  The line can legitimately appear when the helper refused before its manager
  (an ordinary resume's 400 or 403), or when the helper call itself failed
  (socket, transport, deadline). No `checkpoint_resume_failure_report`
  follows it. It stays a deviation, reported with the step, not a stop.
- **N10, the daemon at I.5 settlement** (`REV_S4` behaviour, unchanged). No
  daemon worker takes a transition terminal or disposal from the CP, but the
  restored node daemon re-flushes a node-journal record with a helper result
  of either phase, so it can complete a journaled I.5 terminal or disposal.
  The I.5 plan's "No daemon worker takes it" (step 3) holds only for
  CP-offered work. The
  [daemon pass rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute)
  applies to steps 3 and 4 alike, which answers step 4's open question.
- **N11, what the CKP-12 lines can show.** A transition prepare refused at
  the helper's configuration or grant check (`transition_validation`,
  `transition_authority`) sends the cause header but leaves **no** helper
  journal line; the node's `checkpoint_resume_failure_cause` line is then
  the only record. And `node-journal.sh` cuts lines at 400 characters: the
  helper's `checkpoint_transition_resume_failure` line is about 345
  characters plus its `message`, so a message near the 96-byte cap is cut.
  `phase`, `stage` and `class` come before `message` and survive. The
  node's cause line carries the same `message` and is about 13 characters
  shorter.
- **N12, the console tail of a refused launch.** The tail is opened before
  the before-spawn guard, so a CKP-108 refusal at I.5 leaves an empty
  `/var/lib/agents-cloud-helper/console/<owner>/<TRANSITION_OP>.log`. It is
  outside every ownership family, so `never_launched` neither sees nor needs
  it. If read, it is recorded as expected. N1's r4 treatment covers it.

### W5⁗ I.5 under REV_S5: one more refusal of the CKP-108 kind

**Until I.5 nothing changes.** I.1–I.4 and the G14 driver are as in W5‴. If
I.5 passes, J and K follow as written.

**If the driver stops at I.5 with `launch_uncertain`** (the node CLI exit 1,
`error.txt` `node agent failed: helper probe rejected`):
- No resend, no second driver run and no new chain (R4).
- One read-only round with pinned payloads only:
  - `observe-runtime.sh OPERATION=<TRANSITION_OP>`;
  - `observe-holds.sh MACHINE=<MACHINE>`;
  - `observe-ownership.sh CHECKPOINT=<CHECKPOINT> OWNER=<SOURCE_OP>`;
  - `observe-transition.sh OWNER=<SOURCE_OP> CHECKPOINT=<CHECKPOINT> OPERATION=<TRANSITION_OP> DB=<cp-prepare database>`
    (once #878 has pinned it; its expected lines were written for the REV_S4
    shape, so here its output is read, not passed or failed);
  - `observe-qualification.sh "${OQ[@]}"`;
  - `node-journal.sh` from at most 60 s before I.4 to now.
- Then close, and reopen the gate with a line naming `TRANSITION_OP`.

**What the CKP-12 logging lets the operator read** from that round, none of
which REV_S4 printed:
- The helper unit's `checkpoint_transition_resume_failure` line for
  `TRANSITION_OP`: `phase` (`prepare` or `launch`), `stage`, `class`,
  optional `probe`, `errno`/`errno_name`, and a host-only `message`. A
  provenance refusal names its step (`host generation`, `helper cgroup
  delegation`, `resource envelope`, `preflight policy` or `checkpoint
  compatibility`) or the differing fields, for example `lane host generation
  changed: differs cgroup_inode`
  ([launch doc](../checkpoint-transition-launch.md#a-launch-refused-before-its-spawn-ckp-107-ckp-108)).
- The node's `checkpoint_resume_failure_cause` line with the same fields, and
  `checkpoint_resume_failure_report … outcome=not_recorded status=403`.
- The CP holds no copy of the cause (no migration 0074).

**It is of the CKP-108 kind** (a refusal before the spawn) only when all of
these hold:
- `phase=launch`;
- `observe-runtime.sh`: `launched=0` for `TRANSITION_OP`, no VMM, no KVM
  holder, no runtime-UID process;
- `observe-holds.sh`: one launch grant for the attempt, no lifecycle row;
- the helper state is one of:
  - **self-drained**: no `<op>.prepared.json` and no `<op>.unspawned.json`
    in `ownership_records`, no `ac-persistent-<op>` namespace, host link or
    `acpn_` table, no runtime cgroup, and the pool record released;
  - **drain interrupted**: `<op>.unspawned.json` present in
    `ownership_records`, with or without `<op>.prepared.json` and partial
    network or cgroup objects.

Other shapes are not this route:
- `phase=prepare`: no launch grant. That is the `admitted_not_launched` row
  and its G18 cancel ([stop table](#settlement-and-stop-table)).
- `<op>.launched.json`, a VMM, or a prepared record with no unspawned record:
  the dead-exit or ambiguous families. Escalate; nothing here applies.

**Settlement route: `never_launched`, then its disposal through CKP-108's
unspawned record.** It needs the coordinator's review decision and the
M5-H6 `settle` go-ahead. These are the existing G7 forms
([DELIVERY.md](../../scripts/lab/m5_lab02/DELIVERY.md) row
`PHASE=transition-…`, gate `settle`;
[recovery transport](../checkpoint-transition-execution.md#explicit-transition-recovery-transport)),
in the F.4 command style:

1. **Wait for the grant to expire.** The CP admits a terminal only when the
   attempt has no unexpired grant and no completed terminal
   (`internal/machines/checkpoint_transition_terminal.go:199`, at
   `1931f0d5`). `observe-holds.sh` must show the grant's `expires_at`
   before lab02's clock. The grant is 30 s.
2. **The terminal input**: `"$P/terminal.json"` holds exactly
   `{"kind": "never_launched", "expected_ownership": <the ownership_json= line of observe-ownership.sh, exactly>}`.
   That line must show version 3, phase `transition_claimed`, the transition
   `TRANSITION_OP`. The CP compares it with the ownership it derives from the
   attempt (`checkpoint_transition_terminal.go:70-80`). A plain
   `never_launched` needs no `authority`: the CP accepts kinds
   `never_launched` and `dead_exit` (`:130`), and the helper binds the
   attempt through its own transition intent
   (`checkpoint_transition_never_linux.go:198` at `9c35f2e7`). That is the
   form `TestTransitionUnspawnedLaunchSettlesThroughNeverLaunched` settles.
   Repair and no-delivery are not used.
3. **Admit, select and deliver the terminal** (on B5's node unit):
   ```bash
   "$V" user checkpoint-transition-terminal "${C[@]}" "${A[@]}" --request m5-$DAY-terminal --project <TARGET> --machine <MACHINE> \
     --input-file "$P/terminal.json" > "$E/terminal-admit.json"
   "$V" checkpoint command-hash --kind transition-terminal --input-file "$E/terminal-admit.json"   # TERMINAL_OP, TERMINAL_SHA
   deliver deliver-terminal MODE=deliver WORK=terminal GATE=settle NODE_SHA=<HELPER_B5> NODE_UNIT_SHA=<NODE_UNIT_B> \
     COMMAND=checkpoint-transition-deliver PHASE=transition-terminal OPERATION=<TERMINAL_OP> COMMAND_SHA=<TERMINAL_SHA>
   ```
   Pass: `tool_exit=0` (`receipt_stage=restored`, `daemon_restored=true`,
   `node_receipt=typed`, `delivery_pass=true`). Then `observe-holds.sh`: the
   lifecycle `never_launched` row has a result, and the machine is
   `suspended`/`suspended` (`checkpoint_transition_terminal_delivery.go:236`).
   An uncertain result gets `deliver.sh MODE=recover GATE=recover WORK=terminal`
   once, after inspection. No daemon worker takes it: `checkpoints/next`
   does not offer a `transition_terminal` checkpoint
   (`internal/machines/checkpoint_delivery.go:394`).
4. **Admit, select and deliver the disposal** of the target copy. The CP
   requires a completed `never_launched` terminal
   (`checkpoint_transition_disposal.go:121`). `"$P/tdispose.json"` holds
   exactly `{"terminal_operation_id": "<TERMINAL_OP>"}`
   (`internal/httpapi/checkpoint_transition_recovery_request.go:126-130`):
   ```bash
   "$V" user checkpoint-transition-disposal "${C[@]}" "${A[@]}" --request m5-$DAY-tdispose --project <TARGET> --machine <MACHINE> \
     --input-file "$P/tdispose.json" > "$E/tdispose-admit.json"
   "$V" checkpoint command-hash --kind transition-disposal --input-file "$E/tdispose-admit.json"   # TDISPOSE_OP, TDISPOSE_SHA
   deliver deliver-tdispose MODE=deliver WORK=tdispose GATE=settle NODE_SHA=<HELPER_B5> NODE_UNIT_SHA=<NODE_UNIT_B> \
     COMMAND=checkpoint-transition-deliver PHASE=transition-disposal OPERATION=<TDISPOSE_OP> COMMAND_SHA=<TDISPOSE_SHA>
   ```
   Pass: as step 3. Then `observe-transition.sh` shows `target_work present=no`.
   Whether a daemon worker can also execute a transition disposal is
   re-read 8's to confirm. If one can, the
   [daemon pass rule](#pass-rule-for-a-delivery-the-daemon-can-also-execute)
   applies.
5. **No predecessor disposal.** F.5 already disposed W3⁗'s retired copy, and
   the CP refuses a predecessor disposal whose copy has a completed disposal
   (`checkpoint_transition_predecessor_disposal.go:57-62`).

**Refusals stop the route.** A refusal of the terminal preparation (the
helper's stages, `checkpoint_transition_never_linux.go:154-337`) is a stop:
escalate with the receipt, and admit nothing more. Two cases can be foreseen
from the CKP-12 line:
- a refusal whose cause is a changed compatibility is expected to refuse
  again at the terminal's `compatibility` stage (`:205-209`);
- a leftover the record does not explain refuses at `absence` (`:201-204`).

No repair, no-delivery or ambiguous request is admitted without its own
review.

**After a settlement:**
- M5's transition is not proven in this run, and R4 allows no new chain.
- r4's success path does not tear down a lineage settled through the
  terminal families ([M.0 step 02](#m0-r4-as-built-g10); the I.5-uncertain
  row of the [stop table](#settlement-and-stop-table)). Its teardown is its
  own reviewed r4 form, as M-D was.
- Whether to re-freeze again, from the cause the CKP-12 line names, is the
  user's decision.

### REV_S5 time bound

**REV_S4's 9-day bound applies to `REV_S5`, counted from W2⁗'s D.7:** W6's
M5-H7 revoke is sent within 9 days of it, and no window's A starts after
D.7 + 9 days. Every window's A records `d7_plus_9d=<UTC>`.

Re-derived, following the [REV_S4 time bound](#rev_s4-time-bound):
- **The caps are unchanged.** Freeze check 3 keeps `internal/enrollment`
  out of the diff, and `internal/machines` changes only by the report types,
  so the CP's 1,024-row cap
  (`internal/enrollment/qualification.go:95` at `1931f0d5`) is A4's. The
  backport does not touch `internal/nodeclient/recovery.go`, so the
  node-local archive cap (`:259`) is unchanged. Nothing in the list prunes
  the CP's `node_qualifications` or the node's `qualification-history`.
- **The rate is unchanged, under re-read 6.** The renewal's changed files
  change only failure-cause wrapping, for example `generation_linux.go`'s one
  line (`d416d16d`: `withHostDetail("resource envelope", e)`). The success
  path does the same work. So the cycle stays M-B's 867.5 s (99.6 rows a
  day), and 1,024 rows take about 10.3 days (10.15–10.55). If the delta
  finds a success-path change, it re-derives the rate before step 5.
- **The bound is the same.** 9 days is at most about 910 rows. W4⁗'s
  handoff does not reset the count (it is per node ID).
- **The W2‴ install's own bound** (2026-12-09T15:39:45Z) still governs M-D,
  which must finish before it.

### Lab host capacity and the lab01 A.P rule for REV_S5

**Observed.** The parent's `/` is far above the REV_S4 levels:

| Time (UTC) | `avail` | Source |
| --- | --- | --- |
| 2026-11-30 about 15:57 | 289,253,416,960 B (269.4 GiB) | W3‴ A.P ([W3‴ report](../reports/m5-lab02-w3ppp-2026-11-30.md), (d) arithmetic) |
| 2026-12-01 06:36:56 | 244,489,019,392 B (227.7 GiB) | this plan, one read-only `df -B1 --output=avail /` on the lab host |

**A.P arithmetic** (M-D, W2⁗ and W3⁗), the approved form, with `G` =
lab02's `vda` plus `vdb` `remaining_growth_bytes`:

```text
approved_margin = avail − G ≥ 32,212,254,720 B (30 GiB)

G at W3‴'s A.P = 15,661,531,136 + 60,476,346,368 = 76,137,877,504 B (70.91 GiB)
pass line      : avail ≥ 76,137,877,504 + 32,212,254,720 = 108,350,132,224 B (100.91 GiB)
at 06:36:56Z   : 244,489,019,392 − 76,137,877,504 = 168,351,141,888 B (156.79 GiB)
in-window stop : avail − G < 10 GiB, i.e. avail < 86,875,295,744 B (80.91 GiB)
```

- M-D's image removal inside lab02 frees no host allocation without a
  discard path, so `G` keeps its basis. Each A.P computes `G` again from its
  own reads.
- The labci guard (95 GiB, `labci-run.sh`) is below the pass line, so the
  owners of step 3's and step 4b's runs remove their caches and images before
  step 7's arithmetic is read.
- A failed A.P is a stop before the window, never a reason to lower the
  threshold inside one.

**The lab01 A.P rule: the user's item 5** (recorded by the coordinator at
2026-12-01T06:27:45Z), verbatim:

> 5. M5-H5 lab01 exclusion at A.P, extended again (recorded by the coordinator at 2026-12-01T06:27:45Z). The question (AskUserQuestion): "Can M-D's disk-space check (A.P) on the lab host leave lab01's disk out, under the same rules you approved for M-C, W2‴ and W3‴? ... Same rules: lab01 stays shut off with autostart disabled; there must be 30 GiB of headroom even with lab01 left out; nothing is deleted; the run stops if lab01's state changes. ... I'd also like to cover the coming REV_S5 install and checkpoint runs (W2⁗, W3⁗) now, so you aren't asked again."
>    The user's answer: "Extend to M-D, W2⁗, W3⁗ (Recommended)". The option text: "Same wording and rules as your earlier approval, for M-D's A.P and the REV_S5 W2⁗/W3⁗ A.P checks. The run still stops before changing anything if lab01's state changes or headroom drops under 30 GiB."
>    The conditions (a)–(f) and the disk-monitoring rule in briefs/w2pp-mh5-lab01.txt apply unchanged.

How it applies at A.P, as W3‴ applied it (W3‴ report, "The approval's
conditions"):
- The pinned A.P observer runs unchanged with threshold 30. Its output is
  kept, and it prints `parent_capacity_ok=false` while lab01 is counted.
- The approved pass needs all of:
  - (a) `problems=` only `lab01_blkerror_unreadable` and/or
    `margin_below_threshold`;
  - (b) the lab01 domain line `state=shut_off`;
  - (c) `virsh -r dominfo agents-cloud-m0-01` shows `Autostart: disable`
    and `State: shut off`, and `virsh -r list --all` shows no running domain
    but lab02, at the window's start and at its close;
  - (d) the approved margin above, from the observer's own lines, with the
    arithmetic in the report;
  - (e) lab02's `vda` and `vdb` `write_error_action` `pause_on_enospc` or
    `pause_on_any_error`;
  - (f) `mac_check=pass` and no SSH failure.
- **The disk-monitoring rule**, for every window from M-D to W6: a read-only
  `df -B1 --output=avail /` on the lab host at every step boundary. Below
  10 GiB of `avail − G`, stop at the next safe point. W4⁗, W5⁗ and W6 have no
  A.P but keep this rule, with W3⁗'s `G`.
- Never start, stop or change lab01. Never delete anything.

### Human inputs and decisions for REV_S5

**M5-H2 (the user's, step 5).** Proposed question, once step 3's runs are
recorded complete and the audit is merged:

> M5-H2 for the REV_S5 pair. Do you approve `REV_T5` `<REV_T5_8>…`, `HELPER_A5` `<…>` and `HELPER_B5` `<…>`, and the REV_S5 helper-pair audit with `audit_evidence_sha256` `<…>`? This also approves the runbook's "E.4 under REV_S4" stop rule, as carried for W3⁗–W6. Without this approval, W1⁗ C.2 on lab02 and everything after it can't start, and the Mac build is thrown away if you refuse.

**Status (4 December): M5-H2 approved.** The coordinator asked it once
step 3's runs were recorded complete and #904 had merged, with the values
filled in (`REV_T5` `5047af9b…`, `HELPER_A5` `855d0e2e…aa17`, `HELPER_B5`
`e6b0e4ef…ab61`, `audit_evidence_sha256` `c5c8924c…`) and the
`namespacePresent` open item named as a caveat. The user answered "Approve
M5-H2 (Recommended)" at 2026-12-04T06:10:59Z. The question and the answer
are quoted verbatim in the W1⁗ report (to come).

**D6, the Mac sleep deviation (the user's item 2).** Item 2 names "M-C, W1‴
C.2, W2‴, W3‴–W5‴ (and W6)". The coordinator reads it as covering every lab
window through W6, M-D and the ⁗ windows included, and each window's brief
records that reading. **Reminder: after W6, the last lab window, the user
turns the deviation off with `sudo pmset -a disablesleep 0`.** No agent runs
it.

**Status (4 December):** the Mac's `pmset` `SleepDisabled` reads 0, so
windows use the runbook's own A.1 form unless the user restores the
deviation (m-d part L used that form, by the coordinator's decision,
[report](../reports/m5-lab02-purge-l-md-2026-12-03.md)).

**Decided (the user, 4 December, answer 2026-12-04T06:10:59Z): A.1 for
W1⁗–W6 is the runbook's own form.** `SleepDisabled` stays 0, and every
remaining window uses the runbook's standard A.1 check: the lid closed only
while `AppleClamshellCausesSleep` is No, AC power, no Sleep, DarkWake or
Wake line, and a bounded `caffeinate -dims`. So the D6 paragraph above,
the carried-rules sentence "A.1 runs under the user's D6 deviation" and the
post-W6 `disablesleep 0` reminder (step 15) no longer apply. They are kept
as written, as a record.

**Decided (the coordinator, 1 December, under the user's delegation):**
- `REV_S5` = `REV_S4` `1931f0d5` plus the helper- and node-only backports
  listed above;
- no control-plane migration: the CP refuses the node's cause report, and the
  cause stays in the helper journal and the response header;
- the C5 port is in `REV_S5` (rv851).

**Decided (the coordinator, 3 December, about 15:19Z; G12 conditions 3 and 4,
[report](../reports/m5-rev-s5-g12-delta-2026-12-03.md)):**
- **N1: keep the console tail in `REV_S5`.** W6's r4 archives and removes
  `/var/lib/agents-cloud-helper/console`, bound in step 9.
  **Bound (step 9, 4 December):** [REV_S5 step 9](#rev_s5-step-9-r4-binding-of-the-w2-install-4-december),
  `m5_console.go`.
- **G12 N8** (every `checkpoint_suspend_timing` line is longer than
  `node-journal.sh`'s 400 characters and is cut before
  `stages_ms.snapshot_create`): **no product change.** The observation
  script is fixed, with its pins, and S2 records `snapshot_create=cut`,
  before W3⁗ E.4.

**New decisions:**

| # | Decision | Whose | Blocks | Recommended |
| --- | --- | --- | --- | --- |
| N1 | **The console tail**, if the S5-FIX PR carries `console_tail_linux.go`: how W6's r4 and the final purge treat `/var/lib/agents-cloud-helper/console` (escaped guest console bytes, outside r4's scope today) | coordinator, by review | step 7 (decided), step 9 (bound) | either drop the tail from the S5-FIX PR, or have r4 archive it with the lab filesystem and remove it, bound in step 9 |
| N2 | **Settling a W5⁗ I.5 refusal** of the CKP-108 kind through `never_launched` and its disposal ([plan](#w5-i5-under-rev_s5-one-more-refusal-of-the-ckp-108-kind)), with the M5-H6 `settle` go-ahead | coordinator, under the user's delegation | only if I.5 refuses | settle; admit nothing else without review |
| N3 | **After a settled W5⁗ refusal**: another re-freeze from the cause the CKP-12 line names, or close M5 unproven on this pass | the user | only if I.5 refuses | decide after the cause is read |
| D5 | **Typed recovery for a suspend that fails after Pause** (#791): still open, unchanged | the user | nothing in `REV_S5` | as the REV_S4 table |

D2 is given (item 5). D3 no longer constrains: 156.79 GiB of approved margin
at 06:36:56Z.

### Validation of the REV_S5 plan

Docs only. No product code, payload or pin changed. No lab02 or lab01
access was used, no lab VM was touched, and no evidence `private/` folder
was opened. One read-only `df` ran on the lab host, and one `go list` run
ran in the lab-host runner.

Read for this plan:
- at `9c35f2e7` (the integration tip, #862's merge): this runbook's REV_S4
  and M-D sections, the stop table and the named lines; the W5‴ report; the
  diagnosis; the launch and execution docs; the C5 decision note; the
  findings register rows CKP-107 and CKP-108; `node-journal.sh`,
  `observe-runtime.sh` and `observe-transition.sh`; the CKP-12 helper and
  node code; the release-N tests;
- at `1931f0d5` (`REV_S4`): every CP, httpapi, `hostruntime` and `nodeclient`
  line this section cites at that commit, read with `git show`;
- #872's body and its rv872 review comment, #853's rv851 review comment,
  #829's rv829 review, #878's body, and the user approvals file (items 2 and
  5);
- the commit list's file sets (`git show --name-only`), and rv851's local
  trial port's `git diff --name-only 1931f0d5` (54 paths, read only).

Runs:
- `s5plan-closure` (lab-host runner, `golang:1.27.3`, at `1931f0d5`):
  `go list -deps` of `cmd/guest-agent`, `cmd/node-agent`,
  `cmd/control-plane` and `cmd/vmctl`. The results are above.
- `df -B1 --output=avail /` on the lab host, 2026-12-01T06:36:56Z.
- The arithmetic in this section, recomputed.
- `go test ./internal/docscheck/` on the lab-host runner (run
  `s5plan-docscheck`), every `scripts/lab/test_m5_*.py`, and the release-N
  suites, on this branch. Results are in the PR.
- An anchor check of this section's links (GitHub heading slugs), with 0
  unresolved.

The independent review (rv884, 1 December) added:
- the [M-D status](#m-d-status-1-december) (#883, then #885 and #886) to
  step 0, step 6 and the critical path;
- #878's merge;
- the fix branch's state at `eeb3e6c0`, with its test-only `internal/httpapi`
  path in freeze checks 3 and 4;
- the node's report rule after `cause=unavailable`;
- the reflink count of the REV_S review's environment table.
