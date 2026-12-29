# Controller evidence for the first networked checkpoint run

The raw lab harness summary is not closed-gate acceptance. Only the controller's
`acceptance.json` with `completed: true` establishes the combined local gate and
external witness checks. A missing file, `failure.json`, failed command, missing
released marker, unmatched CP operation, inadequate samples or unstable clock
bounds leaves the gate incomplete.

**[L08N](../plans/completion/delegation.md#l08n) remains held.** L07, S29, an
independent witness and a [reviewed empty-host slot](../reports/release-n-capacity-2026-12-13.md#what-can-be-staged-before-l01)
remain prerequisites. The disk pass alone does not authorize network testing.
Keep lab01 off. For lab02, verify the SSH parent and the QGA name and UUID
against [the inventory](../../scripts/lab/lab_identity.py) before both commands.
Run the controller on the operator machine. Keep SSH identities there.
Verify that the witness alias reaches the approved independent endpoint.

The controller opens its own warmed SSH multiplex connections under separate
private `/tmp/ac-clock-*/socket` paths. It uses strict host-key verification and
batch authentication, does not adopt existing multiplex sockets, and closes its
masters on exit. The VM name is rechecked with `virsh domuuid` before each read and QGA commands
use that pinned UUID. The lab clock is read with QGA `guest-get-time`; reports are read
through bounded QGA guest-exec calls with no shell, fixed report paths, no-follow
file opens and stable inode/content checks. No direct lab SSH endpoint is assumed.

Example, after building and pinning the selected source and preparing the private
network configuration and a reviewed controller-local launcher:

```sh
python3 scripts/lab/checkpoint_network_witness_controller.py \
  --witness-ssh-alias agents-cloud-network-test \
  --parent-ssh-target "${PARENT_SSH_TARGET:?set the verified parent target}" \
  --lab-vm agents-cloud-m0-02 \
  --lab-vm-uuid cb9d447f-5fc1-4e42-9358-4db0d7925d83 \
  --run-id RUN_ID_FROM_PRIVATE_NETWORK_CONFIG \
  --output-directory /absolute/new/controller-evidence-directory \
  --cycles 2 \
  -- /absolute/path/to/reviewed-two-cycle-lab-launcher
```

The explicit launcher runs the selected source in the isolated lab using the
normal service-split fixture with `--managed-checkpoint --checkpoint-io-reliability
--checkpoint-io-cycles 2 --checkpoint-network --checkpoint-network-config ...`,
plus its existing candidate/initrd/install flags. Its private network config must
include `closed_gate`, `qualification_observer` and all five binary pins. Keep any access-bearing
values out of command arguments; reference existing protected files. The launcher
must wait for the lab fixture's exit, propagate its exit code, and leave the
fixture's final JSON summary as its last nonempty stdout line. An asynchronous
QGA launch acknowledgment is not a completed run. The controller does not build,
deploy, reset the witness, or authorize a different VM.

For a lab with explicitly configured direct SSH, `--lab-ssh-alias ALIAS` can be
used instead of the parent/QGA options. Both paths use warmed private masters.

The sampler must produce its first run-bound record before the launcher starts.
The controller records clock bounds for both witness and lab before and after
the run. The lab archives the actual `released.json` marker before deleting its
disposable work directory, at:

```
/var/lib/agents-cloud/reports/service-split-ID/checkpoint-gate-released.json
/var/lib/agents-cloud/reports/service-split-ID/result.json
```

The report pins the marker's SHA-256 and byte length. The controller binds its
operation and command SHA-256 to the first CP-accepted `resume_runtime` and the
network restore request. It requires successful managed/network cycles and typed
cleanup, continuous external witness samples covering the held interval, no
sequence advancement during that interval, and sequence advancement after release.
It saves the exact validated sample prefix and raw report/marker alongside the
proof; the proof includes their SHA-256 values and the measured clock bounds.

Inspect `failure.json`, `run-stdout.log`, `run-stderr.log`, `witness-stderr.log`,
clock records and partial samples when a run fails. They contain no copied SSH or
witness keys. The controller terminates its read-only sampler on failure. It does
not kill a timed-out or interrupted launcher, because doing so could bypass lab
cleanup: `run-process.json` and `failure.json` retain its local PID and whether it
was still running. Reconcile that exact launcher and the lab's owned runtime before
starting another attempt. Do not infer released capacity from controller exit.
Preserve failed artifacts and use a fresh output directory for every attempt.

After a successful first two-cycle gate, the separately tracked 100-cycle run is
still required for sustained disk/network reliability. Neither a two-cycle proof
nor previously completed disk-only cycles count as that network reliability run.

### Explicit two-cycle QGA launcher

The reusable controller command is `scripts/lab/checkpoint_network_two_cycle_launcher.py`.
It takes no shared active-run pointer. Prepare a new delivered source bundle, its
independently verified `source-sha256.json` digest, a newly qualified network image,
and a private network config with `closed_gate`; then replace the controller's
command after `--` with:

```sh
python3 scripts/lab/checkpoint_network_two_cycle_launcher.py \
  --parent-ssh-target "${PARENT_SSH_TARGET:?set the verified parent target}" \
  --lab-vm agents-cloud-m0-02 \
  --lab-vm-uuid cb9d447f-5fc1-4e42-9358-4db0d7925d83 \
  --bundle /opt/agents-cloud-lab/NEW_NETWORK_SOURCE_BUNDLE \
  --source-manifest-sha256 VERIFIED_MANIFEST_SHA256 \
  --source-commit VERIFIED_SOURCE_COMMIT \
  --candidate /var/lib/agents-cloud/linux-images/NEW_NETWORK_CANDIDATE \
  --network-config /opt/agents-cloud-lab/PRIVATE_NETWORK_CONFIG.json \
  --snapshot-initrd /opt/agents-cloud-lab/snapshot-bin/guest-initramfs-v2.cpio \
  --state-directory /absolute/new/local-launch-state --cycles 2
```

These paths are placeholders requiring root's delivery and review. This command
starts real work when invoked. Use it only through the controller in an approved slot.
Use the cycle-dependent default timeouts below; any explicit override must preserve
the controller evidence-fetch margin above the launcher observation timeout.
The launcher verifies source inventory before and after execution, checks the five
binary pins through the private config loader, requires closed-gate configuration,
and requests two cycles for the first gate. A separate run must explicitly select
`--cycles 100` on both controller and launcher. Guest stdout/stderr is captured
locally inside the guest and not relayed; only the successful terminal JSON summary
is emitted after post-run verification. Owned fixture reports retain diagnostics.

`launch-intent.json` is durable before the single launch attempt. `live-handle.json`
records the QGA PID and exact VM UUID immediately after acknowledgement.
`terminal.json` exists only after QGA reports actual process exit. Any observation
failure writes `observation-failure.json`, exits nonzero, and never restarts or kills
the guest command. A lost launch acknowledgement is explicitly uncertain even if
there is no PID file: reconcile the exact VM and lab state before any new attempt.
An observation timeout retains the handle for manual `guest-exec-status` polling.
Never treat the initial QGA PID receipt as managed-run completion.

### Separate 100-cycle acceptance

The follow-up source supports `--cycles 2` (default) or `--cycles 100` on both the
controller and its launcher. Pass the same explicit value to both. The launcher
checks the full terminal report's managed and network cycle arrays before emitting
its summary; the controller independently requires those exact counts and the
matching launcher summary. Its proof records `requested_cycles` and `observed_cycles`.
Two cycles, 99 cycles, or mismatched managed/network counts cannot satisfy 100.

Both the two-cycle and 100-cycle joint runs require the
[local backing check](release-n-linux-100-cycle.md#e2-progress-observation-read-only)
after each resume and any predecessor collection. Require `sha256-v1`,
a true `backing_rehashed` flag and a nonnegative read duration per cycle.
Require both `current_backing` entries with distinct device and inode
pairs. The resumed VMM must start on the same host boot, with a different
process identity and a start tick at least as large as the source tick.
The proof checks these records. It does not read guest memory remotely.

Before clearing forwarding state, the [joint verifier](../../scripts/lab/checkpoint_network_cycle_count.py)
requires the candidate and managed records to agree on the machine and
its distinct peer. Both must report completed cleanup and released
reservations. Require unchanged source images and a typed deletion
receipt for the final resumed runtime. Its operation, command digest and
profile must agree with the cleanup command. Even a matching command
and receipt for an earlier resume cannot satisfy the final stop.
Recovery retention or cleanup errors invalidate the report. The launcher
and controller also require the final host cleanup flag, which comes
after forwarding cleanup. Replay applies the same checks to retained
reports. Preserve missing or inconsistent evidence for review.

The launcher retains its historical `checkpoint_network_two_cycle_launcher.py`
name. Keep the RAM client running across cycles. A 100-cycle run requires
a new run ID, endpoint state, protected configuration, independently pinned
bundle and new local directories. Preserve every diagnostic artifact.
Verify matching binary and guest image digests on each attempt. A timeout
changes the observation window only. It cannot change the cycle count
or establish that an interrupted launcher has stopped.

The [default budgets](../../scripts/lab/checkpoint_network_cycle_count.py) are in seconds.

| Cycles | Guest fixture | Launcher | Controller | Sampler |
|---|---:|---:|---:|---:|
| 2 | 2,520 | 4,320 | 4,920 | 5,040 |
| 100 | 37,800 | 39,600 | 40,200 | 40,320 |

Allow time for staging, review, recovery and cleanup outside these budgets.

At ten samples per second the longest sampler window allows up to
403,201 rows. The client uses a 250 ms interval, a 200,000-exchange
limit and a 128 MiB limit per ledger. Verify the client, endpoint,
reader binaries and Python sources against the same reviewed limits.
Keep earlier witness journals, controller outputs and disk qualification
sources intact. Each completed network run must have its own matching
evidence and independently verified witness identity.

The historical `0e317a372c9a` bundle lacks the shared cycle-count module.
Keep its original controller and launcher with that evidence. For either
new run, check for `scripts/lab/checkpoint_network_cycle_count.py` and
`scripts/lab/checkpoint_joint_capacity.py`, pin the full source
commit and use the matching controller and launcher. Include the
[identity modules and qualification observer](#fresh-qualification-provenance-prerequisite).
Verify the 1 MiB source manifest limit, 10,000-entry ceiling and 512 MiB
inventory limit before delivery. Check OS disk space for the transfer
archive and extracted tree separately.

The witness sampler must report the fresh endpoint journal's exact
`max_sequence: 200000` before the controller starts the lab command.
The controller checks that cap again in every accepted sample. A prior
100,000-cap endpoint fails preflight. Preserve its journal and provision
a new reviewed run with independent sequence-zero evidence.

Allow 384 MiB on the controller for three 128 MiB sample files,
plus report and log space. The [controller](../../scripts/lab/checkpoint_network_witness_controller.py)
retains `witness-samples.jsonl`, `collected-witness-samples.jsonl` and
`validated-witness-samples.jsonl`. The latter two can have identical
contents and still require separate storage.

## Retained empty-source preflight failure

The `8cff6bd5c010ee1e81365f1989f9a2f3fddf4b18` two-cycle launch terminated in
preflight with `AssertionError`, exit 1, and neither stdout nor stderr truncation.
Private terminal evidence is retained at
`$HOME/.local/share/agents-cloud-network-two-cycle-8cff6bd-5ad656aafa6c8b5a0960ae1d41f24a7a-launcher/terminal.json`.
This is a failed launch, not network acceptance or permission for an automatic
retry. The source inventory includes the legitimate zero-byte tracked file
`docs/reports/evidence/m5-cold-launch-recovery/cold-uncertain-native-vet.log`, while
the launcher's digest previously required every inventoried file to be nonempty.

## Exact source delivery before launch

Use a fresh, root-owned bundle under exclusive custody from staging through
the final check. Keep the delivery archive, credentials, config, candidate
and reports outside the bundle. Keep the independently reviewed digest
outside it too. Preserve the previous immutable bundle and its original
evidence. An interrupted or uncertain transfer never authorizes reuse of an
older harness. Reconcile the failed transfer before a fresh attempt. The
single-launch and lost-acknowledgment rules above still apply.

The [network launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py)
reads the approved `source-sha256.json` bytes once per check. The
[renderer](#render-the-compact-inventory-offline) maps canonical relative
paths to lowercase SHA-256 hex strings. If that map exceeds 1 MiB, the
renderer writes a JSON object with one field, `sha256_base64`. Its value
is the same path map with each full 32-byte digest encoded as 44 characters
of standard padded Base64. The guest checks the encoding and converts those
digests back to hex before comparing files. Keep the independent digest of
the manifest itself in lowercase hex. Older launchers accept only the flat
hex map. Use the launcher from the same reviewed revision as the renderer.

Include every regular file except that manifest. Use at most 64 path
components per entry and 128 MiB per file within the aggregate limits above.
Include only directories needed for these files. Each file must have one
link. Symlinks, bytecode, duplicate names, unlisted files and paths writable
by group or others fail verification. Tracked empty files such as the log
above are permitted outside the required inputs.

Git tar entries can carry group-write permission. In a fresh protected
directory, use a restrictive umask such as `077` and GNU tar options
`--no-same-owner --no-same-permissions` when extracting as root. Check
the resulting ownership and modes before verification. After a staging
failure, preserve the evidence and reconcile the transfer before retrying.

Use `network_inputs()` from the reviewed launcher for the minimum nonempty
set. It includes the five network binaries, the qualification observer,
the harness entrypoint and its required modules. Include every other file
in the selected reviewed export in the manifest too. A missing file, an obsolete
harness digest or an unexpected import location stops launch. The guest
runs Python with `-I -B` and verifies the exact inventory again before
emitting success. This assumes exclusive custody because the harness
reopens files after the first check.

The [offline tests](../../scripts/lab/test_checkpoint_network_two_cycle_launcher.py)
exercise the guest with a synthetic entrypoint, interrupted input, fresh
retry and post-run drift. A separate test imports the actual reviewed
entrypoint without calling it. These tests do not establish remote delivery
or qualify a live network run.

## Fresh qualification provenance prerequisite

Fresh checkpoint-network fixtures now enable the helper resource envelope during
installation independently of `--resource-envelope`. That latter option remains
the separate mutually exclusive fault/restart qualification mode. The normal
network run must retain its original node-process replay guarantees; it does not
borrow an intentional restart or drift mutation from the envelope fixture.
Preinstalled-runtime verification now expects the actual configured policy.

Build `./scripts/lab/qualification-provenance-observer` for Linux amd64 and deliver
it as `bin/qualification-provenance-observer` in the new immutable source bundle.
Add this non-secret pin to the protected network configuration, retaining all
existing five production binary pins and closed-gate configuration:

```json
"qualification_observer": {
  "path": "/opt/agents-cloud-lab/REVIEWED_BUNDLE/bin/qualification-provenance-observer",
  "binary_sha256": "INDEPENDENTLY_VERIFIED_BINARY_SHA256"
}
```

The observer must be exactly in the selected bundle's bin directory. Its binary,
`qualification_provenance_fixture.py` and observer Go source must be present in the
verified source inventory. Deliver the full reviewed Python dependency tree,
including the existing bounded-process utility in `persistent_user_workflow.py`;
no new unbounded output spool or remote executor is introduced. Missing or foreign
observer pins refuse during service-split preflight before installation. Historical
configuration decoding remains supported, but cannot launch this fresh acceptance
without the new observer pin.

After ordinary node qualification is accepted, and before artifact approval,
capacity/template mutation or tenant workload creation, the harness writes a
private expected-evidence file containing node ID, accepted challenge/epoch,
generation, unchanged receipt and acceptance metadata. The read-only observer
opens the actual root workspace's
`qualification-provenance/CHALLENGE.capture.json` with protected ancestor walking,
no-follow file opens, root0600/single-link checks and a64KiB limit. It rejects
unknown/duplicate JSON fields and replacement or metadata drift. Both root and
lane directories must match their recorded device/inode, owner and private mode,
including a second named-path check.

The observer uses production `QualificationProvenance.Valid()`, `SHA256()` and
`RootToLaneBindingSHA256()`; Python does not reconstruct their canonical hashes.
It matches the capture's unchanged receipt and generation against the accepted
challenge/epoch/receipt hash and bounded acceptance times. The harness also checks
both resource envelopes against the installed policy, fleet and qualification
reserve. A missing historical capture fails; no capture is synthesized, normalized
or backfilled. The observer never changes services, runtime state or CP metadata.

The report retains the full capture, both Go digests and accepted metadata under
`linux_product_candidate.qualification_provenance`, explicitly `authority:false`.
This is fresh root observation evidence only. It is not the separately signed
`QualificationProvenanceAcceptance`, helper acceptance journal, transition
permission or proof of installed network lifecycle success.

Validation:20 focused Python configuration/launcher/proof checks pass. Three Go
observer checks cover strict input, protected-file refusal and accepted-binding
mismatch; existing positive fresh-capture/no-backfill production contract tests
also pass. Linux amd64 observer cross-build succeeds. These local checks do not
credit an installed fresh capture or two/100-cycle acceptance.


The [loader](../../scripts/lab/checkpoint_network_config.py) requires exactly
`control-plane`, `shapebox`, `node-agent`, `guest-agent` and `lab-network-io`
in `binary_sha256`. Pin the closed-gate symbol resolver separately.
The helper check binds `shapebox-helper.service` to
`/opt/shapebox-services/releases/<node-agent SHA-256>/node-agent`.
A legacy CLI pin or helper path cannot qualify the current build.

Include `scripts/lab/lab_identity.py` and `scripts/lab/labidentity/identity.go`
in the inventory. Verify the approved database, local storage, BusyBox,
cpio, snapshot initrd, rebind profile and guest image. The [reproducible
image builds](../reports/desktop-rebuild-2026-12-13.md) still require
fresh qualification against the exact release. Keep protected files for
the lab client separate from the witness host's SSH identity. Before launch,
verify the independent endpoint starts at sequence zero. Recheck capacity
and reconcile the prior run before each new attempt.

## Replay a complete current controller directory offline

Use [the replay tool](../../scripts/lab/checkpoint_network_witness_replay.py)
on the operator machine after the controller and sampler have exited. Keep
the original private directory under trusted ancestors with mode 0700,
owned by the operator. Evidence files must be single-link regular files
with mode 0600. Supply the run ID and requested cycle count from the reviewed
plan and the exact SHA-256 of `acceptance.json` retained independently at
collection. Use the reviewed controller source for this run. The tool reads
local files only and needs no SSH configuration or witness credential.

```sh
python3.12 -IB scripts/lab/checkpoint_network_witness_replay.py "$CONTROLLER_DIRECTORY" \
  --run-id "$EXPECTED_RUN_ID" --cycles "$EXPECTED_CYCLES" \
  --acceptance-sha256 "$RETAINED_ACCEPTANCE_SHA256"
```

Replay compares the launcher summary, lab report, released marker, clock
windows and both endpoint clock files. It requires the validated samples
to match the collected prefix and the beginning of the original stream.
It reruns the controller's clock and held-gate checks, reconstructs the
terminal client receipt and compares both that file and the complete
acceptance file byte for byte. Failure or clock-error markers block replay.

The [controller and replay](../reports/s29-network-cycle-evidence-2026-12-14.md)
now share the [per-cycle checks](../../scripts/lab/checkpoint_network_cycle_evidence.py).
Keep that module with the reviewed controller sources. The controller
requires sequence zero before starting the launcher. Preserve the private
directory on failure, including any report, marker and collected samples.
A failed attempt cannot contribute cycles to a later run.

Both paths check for an initial sequence of zero, the held sequence
between the first cycle's guest observations and a final witness observation
covering the last guest acknowledgement. For every cycle it compares the
resume command and operation, machine generation and assignment, and the
previous resumed runtime with the next source exit. It checks checkpoint
and resume uniqueness, network client identity, advancing ledger lengths
and sequences, byte counters and deterministic payload digests. The
checkpoint client explicitly requests `--payload-bytes 32768` to match
the witness. Review that invocation and the current fixture pins before
a new window. Require valid nonzero UTC timestamps for process start and
receipt commit in the Go client's RFC3339Nano format. A growing ledger
must have a new prefix digest at every observation. An unchanged sequence
can repeat while polling only if the observation is identical. A correct
count alone cannot establish that the middle of a long run is consistent.

Each resumed machine must report `running`. The host boot ID must
stay constant and the VMM must change at every resume. Compare each
PID and start tick pair with the original VMM and every earlier resume.
A reused PID is valid only with a different start tick. Preserve the
complete runtime records, including cgroup identity and each source
exit receipt digest. The initial operation must stay the machine owner.
Each resume must have its own current operation.

Keep the [managed RAM counter observations](../reports/s29-network-cycle-evidence-2026-12-14.md#managed-ram-counter-continuity)
before and after every resume, including their host execution times.
The same process must advance on the guest boot identified by the network
rebind. The next cycle must start with the exact preceding result.
Preserve incomplete older reports unchanged when replay refuses them.

Success emits a small summary with `authority=false`. The replay cannot
verify witness MACs, actual ledger contents, process exit or qualification
provenance independently. It cannot grant a gate, authorize endpoint
rotation or clear a lab hold. Preserve discrepancies for investigation.
Older evidence without these files stays under its original review process.

Run [synthetic regression tests](../../scripts/lab/test_checkpoint_network_witness_replay.py)
locally with a simulated launcher and sampler.

```sh
python3.12 -B -m unittest discover -s scripts/lab -p test_checkpoint_network_witness_replay.py -v
```

## Render the compact inventory offline

The [full inventory exceeded the limit](../reports/s29-joint-flow-2026-12-14.md#full-inventory-limit-reached)
at `23533ebbe`. Measure again at the selected revision. If the full
render is refused for size, keep the full archive for comparison and
use the separate network-only procedure below in a fresh directory.
Never use output from a failed render.

Use the [renderer](../../scripts/lab/checkpoint_network_manifest.py) from a
trusted checkout matching the reviewed source commit. Supply the exact
uncompressed Git tar that will be extracted into the fresh bundle. Keep
the archive and a private working directory outside the delivery tree.
The binary directory supplies the five network programs and the qualification
observer. Check their hashes against the separately reviewed pins.
The renderer reads only those six names. Copy only those files into
`bin/` and keep any extra build outputs outside the delivery tree.

```sh
set -eu
set -C
git archive --format=tar "$REV" > "$WORK/source.tar"
python3 -I -B scripts/lab/checkpoint_network_manifest.py --binaries "$BIN" \
  < "$WORK/source.tar" > "$WORK/source-sha256.json"
shasum -a 256 "$WORK/source-sha256.json"
```

The [full export rehearsal](../reports/network-manifest-5319f8aec-2026-12-14.md)
covered the full `5319f8aec` export plus six programs, 8,168 entries
in total. The flat hex map exceeded the limit by 1,595 bytes. The new
renderer automatically switched to Base64 and left 161,747 bytes free.
This switch preserves every file. Try the full export first, and
distinguish a successful encoding change from a failed render.

Record the hash of these exact bytes independently. Do not reformat the
JSON or add a newline. A failed render requires a new output file. Require
the normal inventory, source commit, binary, observer and config checks on
delivery. The renderer cannot authenticate an archive or grant permission
to launch. For an independent comparison, decode each Base64 value to
32 bytes and compare its lowercase hex form with the SHA-256 of the named
file. Reject missing or additional entries. If neither format fits, stop
before delivery and review the separate export option below.

For a **fresh network-only bundle**, the [reviewed smaller export](../reports/s29-joint-flow-2026-12-14.md#network-only-export-review)
can omit historical evidence. Keep the full source for builds, CI,
audits and retention. Use a new private work directory and the same
verified six binaries. From the repository root, render the selected
export separately.

```sh
set -eu
set -C
git archive --format=tar "$REV" -- . ':(exclude)docs/reports/evidence/**' \
  > "$WORK/network.tar"
python3 -I -B scripts/lab/checkpoint_network_manifest.py --binaries "$BIN" \
  < "$WORK/network.tar" > "$WORK/network-sha256.json"
shasum -a 256 "$WORK/network.tar" "$WORK/network-sha256.json"
```

Record the full commit and both tar digests. Independently enumerate
and hash regular files in both archives. Require the exact difference
to be the evidence subtree, with every retained path and digest unchanged.
Check that no runtime dependency needs the omitted files. Verify the
selected inventory against the selected tar and all six binary pins.
Rehearse the launcher and configuration checks in isolated Linux before
delivery. Stop on any mismatch or missing input.

Extract only the selected tar into an empty protected directory. Install
the corresponding manifest as `source-sha256.json` unchanged. Pin its
digest independently. Never filter an existing bundle. The same size,
entry, ownership, observer, configuration and preflight checks apply.
Verify the entire selected inventory before and after the run.

On 14 December at `5c066ec4d`, a clean export plus six synthetic executable
files produced 8,076 entries. Default Python JSON spacing took 1,055,377
bytes, exceeding the launch limit. Compact output used 1,039,226 bytes,
leaving 9,350 bytes. The launcher's `verify_inventory` accepted the compact
manifest in a network-disabled Linux ARM64 container with a root-owned
temporary tree. The synthetic binaries were never executed. Recheck both
size and digest after each source or artifact change. If compact output
exceeds the limit, stop before delivery and review the source inventory.
Do not omit files from an existing bundle or raise the launcher limits.
