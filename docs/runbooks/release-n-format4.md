# Release N format 4 lab build and offline check

Use the reviewed `scripts/lab/release_n_build.py` from a trusted checkout on
an ARM64 Mac. This covers B.1 for a fresh Linux amd64 Shapebox candidate.
Keep historical M5 inputs and their pinned tooling separate. This procedure
grants no installation or publication approval.

Use the matching trusted verifier revision for historical format 4
records too. At `1072f7adf` the packaged sysusers example changed to
an absolute path. Its account declaration is unchanged. The new helper
rejects the earlier file digest. Preserve both the original archive
and its original pins when checking an earlier release.

## Capture the build record

Use Python 3.12, Git, Docker, Go 1.27.3 and OpenSSL 3 with Ed25519 support.
Override the helper defaults with `--mac-go` and `--openssl` as needed, using
trusted absolute paths. Set `REV` to the reviewed full lowercase commit ID,
`DAY` to YYYYMMDD and `TOOLS` to a protected absolute directory. Set `EVIDENCE`
to a separate private directory outside the checkout and `TOOLS`. Anyone who
can replace the candidate must be unable to change the retained digest.

The two local verifier builds must match byte for byte. The helper checks
the exact path and Go version in the build report, the Shapebox command
package, Darwin ARM64 with cgo disabled, and one clean Git revision equal
to `REV`. The helper refuses a missing or repeated required field before
Docker starts. Text inside unrelated flags cannot supply a missing field.

From the checkout root in zsh, review the plan before running the build.

```sh
set -eu
set -C
umask 077
args=(--checkout "$PWD" --rev "$REV" --day "$DAY" --tools "$TOOLS" --key-mode disposable-lab)
record="$EVIDENCE/release-n-$REV-$DAY.json"
python3 -I -B scripts/lab/release_n_build.py plan "${args[@]}"
```

```sh
python3 -I -B scripts/lab/release_n_build.py build "${args[@]}" > "$record"
shasum -a 256 "$record"
```

Only accept a zero exit. Save the SHA-256 with the approved revision and day
in independently controlled evidence. The exact stdout bytes, including the
final newline, match `release-n-build.json` in the plan's release directory
(`R`). Never obtain the expected digest from a received `R`. If the independent
copy is lost, stop and rebuild in a new directory.

Dependency preparation can use the network. The offline signing container
creates one disposable Ed25519 key in tmpfs for both builds and discards it on
exit. Never supply a custody key. Keep `R` private and free of concurrent writers
through verification. The helper leaves the detached worktree at `R/src`.

## Recheck offline

Set `RECORD_SHA256` to the independently retained 64 lowercase hex characters.
Use the same arguments and trusted helper. No Docker or network is needed.

```sh
python3 -I -B scripts/lab/release_n_build.py check "${args[@]}" --record-sha256 "$RECORD_SHA256"
```

Keep `R` and `R/tools` as real directories. The offline check requires
regular files with a single link for the record, public key, Mac verifier,
both build receipts, upgrade result, guest bootstrap, inventory inspector,
build script, source pack and migration list. It checks their types before
opening any of them. Continue to exclude concurrent writers throughout
verification because a path can change after this check.

Require exit 0. The checker hashes the record before trusting its public key
and Mac verifier digests. Keep both `build-a.result.json` and
`build-b.result.json` in `R`. Each must list exactly the archive, manifest,
signature and companion for the selected version under its own container
directory (`/out/build-a/` or `/out/build-b/`). The checker compares these
paths with the expected inventory before invoking either verifier.
It rejects duplicate manifest fields and compares the two matching
builds against both digest maps in the independently pinned record.
Identical substitutions in both directories must fail before bootstrap.
Keep the four files directly inside each build directory. Rechecking
rejects subdirectories, symbolic links and files with additional hard
links, including links between matching outputs. Preserve the two
independent build results until the comparison is complete.
The pinned bootstrap script verifies the Linux
companion without executing it. The Mac verifier checks the archive and
rejects a wrong version. Both verification and extraction must return
exit 1 for the wrong version with empty stdout and exactly one stderr
line ending in LF. The expected message is `release verify failed: invalid release artifact`
or `release extract failed: invalid release artifact` respectively.
The checker refuses duplicate fields, noncanonical
formatting and invalid success flags before either verifier runs. The
reconstructed record must match the original stdout byte for byte.

This proves consistency with a trusted build. Both builds share a toolchain,
container image and signing key. The record cannot establish builder integrity,
production signing authority, image or kernel provenance, or freshness.
This lab release omits `compat.json` and counts as security epoch 0. Keep
upgrade decisions and [release signing](../signed-release-archives.md) separate.

### Relocate a Linux AMD64 build

Use the [Linux verifier profile](release-n-lab02-install-tooling.md#disposable-linux-verifier)
on both hosts. Keep the original successful build stdout, its SHA-256,
full revision and UTC build day independently of the transfer. Never
derive the expected digest from the received files.

Copy exactly 19 regular files over a private channel into a fresh
`release-n-<rev8>-<day>` under the destination's absolute `TOOLS` path.
Keep directories private and exclude other writers. Require owner execute permission
on the verifier. Reject setuid, setgid, sticky and group or other write
bits even when the file digest matches. Each file must have one link, including identical outputs.

| Directory | Files |
| --- | --- |
| Release root | `release-n-build.json`, `release-signing-test.pub.pem`, `build-a.result.json`, `build-b.result.json`, `upgrade-check-dry.txt`, `guest-bootstrap`, `reboot-inventory-inspect`, `build.sh`, `src.pack`, `migrations.json` |
| `tools/` | `shapebox-linux-amd64` |
| `build-a/` and `build-b/` | Four files each with basename `shapebox-v0.0.0-lab+m5.<rev8>-linux-amd64` and suffixes `.tar.gz`, `.manifest.json`, `.manifest.sig`, `.shapebox` |

Stage the 19 files in their own directory on the sender. Set the release
directory and its three subdirectories to mode 0700. Use a trusted
checkout on both hosts. On the sender, set `RELEASE` to the staging
directory and retain the following stdout independently of the files.

```bash
python3 -IB scripts/lab/release_n_transfer.py --release "$RELEASE" \
  --rev "$REV" --record-sha256 "$RECORD_SHA256"
```

Require exit zero. Repeat on the receiver with `RELEASE` pointing to the
destination. Compare the entire sorted checksum list byte for byte with
the sender's copy before running the transferred verifier. The inventory
checks layout, record digest and verifier permissions. The following
release check authenticates the artifacts and full revision.

On the destination, use the same trusted checkout revision. Set `LINUX_GO`
to the absolute Go 1.27.3 path and `record` to the independent stdout copy.

```bash
set -euo pipefail
common=(--tools "$TOOLS" --rev "$REV" --day "$DAY" --linux-go "$LINUX_GO"
        --record-sha256 "$RECORD_SHA256")
python3 -IB scripts/lab/release_n_build.py check "${common[@]}" \
  --checkout "$PWD" --key-mode disposable-lab | cmp - "$record"
python3 -IB scripts/lab/release_n_extract.py "${common[@]}"
```

Before retiring the source, require a byte match and successful extraction
of 17 files, wrong-version refusal and scratch removal. This verifies
release replay only. Keep any Android plan, its independent receipt and
disk evidence separately. Rechecking grants no installation or signing authority.

Use the same explicit `--linux-go "$LINUX_GO"` option for
`release_n_lab02_install_v4.py`, Android qualification replay,
`specs-v4`, `template-v4` and the [DR identity check](../reports/s32-current-dr-identity-2026-12-14.md).
The Linux profile defaults to `/usr/bin/openssl`. Omitting the flag
selects Darwin ARM64. Rebuild and independently pin the native
[service plan verifier](#optional-comparison-with-the-generated-service-plan)
on the review host. A changed verifier requires a new approval and replay
digest. Keep the candidate and approval pins tied to the same build.

## Rehearse extraction on the Mac

Keep the protected tools directory free of other writers. The
[extraction rehearsal](../../scripts/lab/release_n_extract.py) repeats
the offline recheck, then uses the pinned Mac CLI to extract the Linux
archive into a temporary directory beside the build.

```sh
python3 -I -B scripts/lab/release_n_extract.py --tools "$TOOLS" \
  --rev "$REV" --day "$DAY" --record-sha256 "$RECORD_SHA256"
```

If needed, supply the same trusted absolute OpenSSL path with `--openssl`.
Require exit zero, the expected record and archive digests, 17 verified
files, refusal of the wrong version and scratch removal. Keep the output
with the rehearsal record. After interruption inspect any leftover scratch
before retrying. Do not treat this as installed Linux evidence. See the
[separate companion check](../reports/format4-rebuild-2026-12-14.md#offline-extraction-rehearsal).

## Bind the lab data mount

The [offline installer review](../../scripts/lab/release_n_lab02_install_v4.py)
defaults to `/var/lib/shapebox`. On the existing lab02 XFS device, set
`data_dir` in the independently pinned approval to the exact `LAB_DATA`
constant from the linked reviewer after checking the actual mount. This
exception applies only to the retained lab volume.
The observed value must match exactly. Changing the path changes the reviewed
digest. The same approval still binds the boot, filesystem UUID, mount ID,
device, inode and host identity. The data inputs, workspace and agent state follow
the selected mount. The service names, CLI, account, bind target and ticket
paths stay on the current Shapebox layout.

The [fixture checks](../../scripts/lab/test_release_n_lab02_install_v4.py)
reject a substituted observation, alternate spelling or unapproved directory.
They do not authorize a live installation.

Compare `control_plane.packaging_sha256` with the four reviewed
`FORMAT4_UNIT_PINS` in the [build helper](../../scripts/lab/release_n_build.py).
The keys are release archive paths for the main unit, backup service,
backup timer and sysusers file. The hashes identify packaged bytes only.
They establish no installed account, enabled timer or running service.
Repeat the offline review and retain a fresh `review_sha256` if the old
review predates this field. Keep the prior receipt for its original run.
See the [packaging recheck](../reports/s05-offline-artifact-bounds-2026-12-14.md#control-plane-packaging).

Every offline installer review checks the [artifact size limits](../reports/s05-offline-artifact-bounds-2026-12-14.md),
including reviews without a preflight snapshot or smoke profile. The node
agent, Firecracker, jailer, kernel and any initramfs must each fit within
512 MiB. For a non-restore review, use a fixture without an `initrd` entry.
Even a dangling link at that name prevents replay.

If the fixture includes direct copies of `node-agent`, `shapebox` or
`guest-bootstrap`, the reviewer checks each against the verified release
and records its digest in `staged_binaries_sha256`. Repeat the offline
review if you add or remove a copy or if an older review omitted a copy
that was present. Keep the release and approval pins unchanged. Fixtures
without copies retain their previous review digest.

The reviewer compares the fixture directory and recognized input metadata
before and after each review. A change to an inode, owner, group, mode,
link count, size, modification time or status-change time can prevent a
receipt. These local values stay out of the replay digest. Keep the fixture
exclusive throughout review. The [two checks](../reports/s05-staged-binary-replay-2026-12-14.md#changes-during-review-15-december)
cannot establish that inputs remained unchanged between observations or
after review.

A top-level `.incoming-` prefix blocks review. Preserve the failed stage
and retry in a fresh directory. Always check the receiver's successful
exit and the source of the inputs independently. See the
[staged binary replay checks](../reports/s05-staged-binary-replay-2026-12-14.md).

## Replay control-plane file evidence offline

The [reader](../../scripts/lab/release_n_cp_replay.py) compares a private
file journal with an independently collected inventory for the same
control-plane host. It does not assume the node runs on that host.
Use an exclusive physical directory with mode `0700` and exactly three
single-link regular files owned by the reviewer, each `0400` or `0600`.

* Save the exact successful format 4 installer review as `installer.json`.
  Retain its `review_sha256` independently. The reader checks the review
  and package layout without rerunning the release verifier.
* In `journal.json`, record `review_sha256`, the control-plane
  `machine_id_hash`, `config_sha256` for the intended configuration,
  `account` and `files`. Keep the actual configuration and secrets out.
  Use lowercase SHA-256 hex. Record the actual `uid` and `gid`, even if
  sysusers allocated a fallback. Both `name` and `group` are `shapebox-cp`,
  with `home` set to `/nonexistent` and `shell` to `/usr/sbin/nologin`.
* In `observed.json`, supply the same fields from the independent check.
  Include `absent`, a list of the exact paths confirmed missing, empty
  if all four files exist. A failed or partial read cannot prove absence.
  Pin each evidence file separately by its exact bytes.

The journal records completed files in this order under
`/opt/shapebox/bin/` — `control-plane`, `control-plane-recovery`, then
`shapebox`. The last path is `/etc/systemd/system/shapebox-control-plane.service`.
Use the [fixture](../../scripts/lab/test_release_n_cp_replay.py) for the
JSON representation. Each entry has an absolute `path`, release `sha256`,
`kind` of `regular`, numeric `uid` and `gid` of zero, `nlink` of one,
a distinct `device` and `inode` pair and integer `mode` of 493 for a
binary or 420 for the unit. Observations may be unordered.

```sh
python3.12 -IB scripts/lab/release_n_cp_replay.py --fixture "$DIR" \
  --review-sha256 "$REVIEW" --journal-sha256 "$JOURNAL" --observed-sha256 "$OBSERVED"
```

The three files establish a snapshot. For each continuation, add a fourth
file named `previous.json` containing the exact journal from the last
successful review. Apply the same ownership, mode and link rules. Supply
its independently retained pin with `--previous-journal-sha256 "$PREVIOUS"`.
Keep that pin outside the new evidence directory. The reader accepts
the same entries or one additional path in order. It refuses regression,
skipped steps, changes to prior file identities and changes to the host,
configuration, release review or account. Retain the current journal and
its pin for the next step. The reader cannot establish whether an operator
supplied the latest journal.

For identical evidence, repeat with `--replay-sha256` and the retained
`replay_sha256`. Any difference requires a fresh review. Preserve unexpected
files for investigation even if their bytes match. A null `next_path`
means all four file records matched. The output always has `applicable`
set to false. The reader cannot establish observation completeness on
the host, create the account, write a durable journal, check migrations
or drop-ins, or verify service activation. Follow the separate
[installation procedure](../operator/install.md#control-plane-service-unit)
only within an authorized window.

## Review the lab02 reinstall baseline offline

This check covers only the existing lab02 mount identified by `LAB_DATA`
above. It grants no host access or installation approval.
For a new review, use version 2 of the
[offline baseline checker](../../scripts/lab/release_n_reinstall_preflight.py).
Version 1 accepts manually summarized archive and journal flags. It cannot
check the original counts or detect a failed marker probe. The checker
without arguments still accepts version 1 for historical comparisons.

1. Obtain the original stdout and process exit status from the same
   [read-only marker observation](../../scripts/lab/teardown-baseline/main_linux.go).
   Retain them together with the reviewed executable digest, host, boot and
   direct DATA mount identity. Check these independently and exclude concurrent
   changes. The observer takes no installer lock. Stop if evidence is missing,
   transport failed or the observer returned 2.
2. Use a private JSON file of at most 64 KiB. Follow the
   [input schema and tests](../../scripts/lab/test_release_n_reinstall_preflight.py)
   for the account, paths, units and storage fields. Supply actual sanitized
   results from completed checks. Set the top-level `version` to `2`. Under
   `teardown`, embed the original stdout object as `markers` without rewriting
   fields, and set `marker_rc` to the observed integer exit status. Include the
   sanitized `teardown-verify` result for the exact prior receipt in
   `verification` when available. Use `null` if absent. Never include a
   receipt, credentials or private keys.

The [13 December observation](../reports/release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
would yield this **blocked** `teardown` object.

```json
{
  "marker_rc": 1,
  "markers": {
    "system_anchors": 24,
    "data_anchors": 8,
    "teardown_journal_present": false
  },
  "verification": null
}
```

The observer returns 0 only for zero anchors and no journal. Any matching
name requires 1. The three system directories each allow up to 65,536
entries. The DATA mount point consumes one slot under `/var/lib`, so at
most 196,607 system entries can be anchors. DATA has the same per-directory
limit and the journal consumes one entry there.
The checker rejects inconsistent counts and exit codes.

Run the following command on the review machine, with `BASELINE` naming
the complete private input file.

```sh
python3 -I -B scripts/lab/release_n_reinstall_preflight.py --require-v2 < "$BASELINE"
```

Exit 2 with JSON lists blockers. Exit 2 without JSON indicates invalid or
incomplete input. Either outcome requires a stop. A verified receipt cannot
clear prior markers. Preserve all archives and the dedicated account.

When `previous_teardown_requires_review` appears, the checker includes
a `retained_review` object in its output only. Both `installation_attribution`
and `two_admin_approval_per_installation` say `not_verified` because
this baseline checks neither. It always reports `archive_changes_authorized`
as `false` in that object. The same rule applies to the default mount
below. A target approval covers only the target and mount in this check.

Marker counts describe matching names. They cannot tell you how many
installations created them. Follow the [separate review rule](../design/teardown-inventory-issuer.md#installation-boundaries-after-reinstall)
under each original installation's verified `DATA` lock. Require a separate
two-administrator approval and audit event per export. Unassigned or
ambiguous history still blocks teardown. Keep all records in place.

Exit 0 covers only the supplied baseline subset and still reports
`applicable=false`. The checker cannot establish freshness, receipt
provenance, workspace ownership, released holds or an authorized
[teardown inventory](../design/teardown-inventory-issuer.md). INS-46
and the installed teardown and reinstall drill remain open.

## Review a default-mount baseline

Version 3 models an empty replacement environment on `/var/lib/shapebox`.
Keep the existing lab02 archives intact and the L01 and L14 holds in place.
The pinned lab02 executable only checks the retained `LAB_DATA` mount.
Its stdout cannot supply the version 3 observation.

The [replacement baseline collector](../../scripts/lab/default-mount-markers/main_linux.go)
has separate marker and storage modes. Both have synthetic
test coverage. A live result still requires a separately approved, quiescent
Ubuntu 24.04 amd64 host, exclusive custody and independent target verification.
Never run it on lab02. Build from a trusted checkout for Linux amd64 with
`GOOS=linux GOARCH=amd64 go build -o default-mount-markers ./scripts/lab/default-mount-markers`.
Verify the binary digest on the replacement host. Run each mode as root,
using the approved lowercase SHA-256 of the staged
`/opt/shapebox-input/node-agent` as `AGENT_SHA256`. Capture each stdout
privately with its exact exit status.

- Run `./default-mount-markers "$AGENT_SHA256"` for `teardown.markers`
  and `teardown.marker_rc`. Exit 0 means no markers. Exit 1 means retained
  evidence blocks the baseline.
- Run `./default-mount-markers --storage-only "$AGENT_SHA256"` separately
  for `storage`. Exit 0 meets the 64 GiB baseline floor. Exit 1 reports
  insufficient space. The [storage check](../../scripts/lab/default-mount-markers/default_storage_linux.go)
  walks from the filesystem root without following links. Ancestors must
  be root:root without group or other write permission. DATA and its
  immediate children `reports` and `runs` must be root:root mode 0700 on the
  same XFS mount. Available bytes come from `fstatfs` on the checked DATA
  descriptor. Physical backing, workload capacity and quotas still require
  separate verification.

Each invocation repeats installer preflight before and after its read-only
observation. Both preflights must pass and agree on the six identity fields
below. The collector requires `lstat` to report ENOENT on the legacy root
before and after. These checks cannot rule out intervening changes. They use
minimal memory and disk thresholds solely to observe identity.
Keep the original stdout object for either exit 0 or 1. On any other status,
transport failure or incomplete output, stop and reject the result.

Collect the remaining fields in the same quiescent window. Use the
[account observer](release-n-baseline-account.md) for `account` only on
systems where local files are authoritative. It refuses configurations
such as `files systemd`. Leave name service settings unchanged. Use the
[path and unit observer](release-n-baseline-units.md) for `paths` and
`units`. Keep both successful outputs and exit statuses privately.
If either check refuses, stop. Do not infer absence from a failed lookup.

On the review machine, use a protected, writer-exclusive fixture with
the independently retained SHA-256 of its private format 4 `approval.json`.
Set `BASELINE` to the complete private observation, including independent
account, path, unit and storage observations. Keep synthetic inputs separate
from host evidence.

```sh
python3 -IB scripts/lab/release_n_reinstall_preflight.py \
  --require-v3 "$FIXTURE/approval.json" "$APPROVAL_SHA256" < "$BASELINE"
```

The [synthetic test](../../scripts/lab/test_release_n_reinstall_preflight.py)
shows the exact fields. Start with the version 2 account, unit, storage and
marker count conventions above, then make these changes.

- Set top-level `version` to 3. Include `data_dir` and `target` in
  `storage`. Supply the marker observation under `teardown.markers`
  with exactly `version` (3), `data_dir`, `target`, `legacy_root_absent`
  (true) and `counts`. The latter contains the three marker fields from
  version 2. Keep `marker_rc` and `verification` alongside `markers`.
- Both observations must name the exact default DATA directory and match
  the approved machine ID hash, boot ID, filesystem UUID, mount ID, device
  and inode. The approval can omit `data_dir` to select the default.
- In `paths`, keep the system paths for both names. Check the five DATA
  children under the default root, plus `service-upgrade`, `workspace`, `recovery-registry`
  and `release-n-runtime`. Require independent absence of the legacy root
  itself. Even an empty directory or a dangling link blocks the comparison.

The output scope is `offline-default-mount-baseline-v3`. Exit 2 requires
a stop. Exit 0 still reports `applicable=false`. This comparison inspects
only the target and DATA selection from the approval. Full installer review,
fresh measurement of physical capacity, authenticated observations, host
identity approval and teardown authority remain separate prerequisites.

## Compare a complete preflight capture

For a review backed by the [node installer](../../cmd/shapebox/install.go),
retain the exact successful `node install --preflight` JSON output as a
private `preflight-snapshot.json` in the fixture. The [staging receiver](release-n-staging.md)
accepts this name. Record its SHA-256 independently and include a `preflight`
object in the approved fixture. Set `snapshot_sha256` to that digest and
`min_memory_bytes` and `min_disk_bytes` to the approved positive integer
floors. Keep the original `observed.json` for the separate ticket, trust,
permission and reflink checks.

Capture the direct JSON output of `/opt/shapebox/bin/shapebox node install
--preflight --config /etc/shapebox-input/preflight.json`. The [installer](../../internal/installer/preflight.go)
observes the source at `/opt/shapebox-input/node-agent`. Its digest and byte
count must match the verified manifest entry `bin/node-agent`, within the
installer limit of 1 byte through 512 MiB. The installed executable later
uses `/opt/shapebox-services/releases/<sha256>/node-agent`. The separate
`node service-plan` command writes `/root/service-plan.json` in the
[fresh-install drill](r8-fresh-install-drill.md). Its enclosing plan is a
different document.

The reviewer compares host and mount identity, platform, cgroup controllers
and available resources. Both memory counters are byte conversions of KiB
values. A successful probe still reports two fixed observations about
unverified reflink and pending qualification. Changed details require
review. The output preserves the capture time and pin. Replay with a changed
capture or policy requires a new review.

The capture time must be nonzero, as required by the Go installer when
building a plan. Earlier synthetic fixtures omit both `preflight` and
`preflight-snapshot.json` and give no evidence of a complete capture. The
reviewer refuses a snapshot without an approval pin, including during
replay of an earlier fixture.

Both paths remain offline. The reviewer cannot authenticate the source host,
prove that a saved observation is current, or establish that a reflink worked.
Recheck the live host and the independently approved runtime inputs before
any installation.

## Compare the fresh node configuration offline

For the colocated Linux profile in the [fresh-install drill](r8-fresh-install-drill.md),
the reviewer can now compare three private files with the complete preflight
capture and approved release. Keep them in the operator's fixture directory,
owned by the reviewer, mode 0600, single link, UTF-8 JSON, at most 16 KiB
each. Use a protected directory without other writers. The staging
allowlist is unchanged. This check needs no ticket, private key or CA file.

Add a `service_inputs` object to the independently pinned `approval.json`.
Supply the first five fields. The last three are optional.

| Field | Reviewed source |
| --- | --- |
| `preflight_sha256` | Exact bytes of `preflight.json`, the installer configuration. Keep the separate `preflight.snapshot_sha256` for the output. |
| `node_sha256` | Exact bytes of `node.json` for the reserved node. |
| `runtime_trust_sha256` | Exact bytes of `runtime-trust.json` with that node ID and the current public key only. |
| `execution_public_key_sha256` | SHA-256 of the 32 decoded public key bytes from the independently authenticated control-plane execution key. The trust file uses canonical unpadded URL-safe base64. |
| `enable_service` | Explicit boolean matching the reviewed boot choice. The reboot drill requires `true`. |
| `services_sha256` | Optional SHA-256 of the exact `services.json` bytes. The file and this pin must appear together. |
| `smoke_profile_sha256` | Optional SHA-256 of the exact `smoke-profile.json` bytes. Requires `services_sha256`. |
| `metrics_listen` | Optional OPS-10 approval. Only `127.0.0.1:9465` is accepted, with the same setting in `node.json`. |

Use lowercase hexadecimal digests. The reviewer checks the single node agent,
its source path, both resource floors, the chosen data mount and
`/etc/shapebox-input/node.json`. It expects the control plane at
`https://127.0.0.1:18443`, distinct server and node CA paths, the input
ticket path, the helper socket and the service-agent state path. This
profile enables automatic qualification, runtime, lifecycle, exec and file
reconciliation, terminal, desktop and file-stream relays, with an explicit
project percentage from 1 through 100. See the [synthetic configuration](../../scripts/lab/test_release_n_lab02_install_v4.py)
for the exact keys. A different profile requires separate review.

### Optional OPS-10 node metrics

Omit `metrics_listen` from both files by default. Record **not configured**
for [LW4 section O](lw4-create-family-kills.md) in that case. To prepare
for a reviewed metrics observation before a fresh install, first verify
that port 9465 is available and the local trust boundary allows an
unauthenticated listener. Keep it on loopback with no external forwarding.

1. Add `"metrics_listen": "127.0.0.1:9465"` at the top level of the
   private `node.json` and inside `approval.json` under `service_inputs`.
   This profile rejects `metrics_filesystems`. The node includes its state
   filesystem automatically.
2. Update `service_inputs.node_sha256` for the exact new bytes. Regenerate
   any dependent service plan and pins, independently approve the new
   approval digest and repeat offline review and replay. The reviewed
   `service_inputs` must include the listener. Review alone never installs
   or starts a service. Do not edit an installed configuration in place.
3. For an independently approved observer, verify the running node owns
   the listener before using `METRICS=127.0.0.1:9465`. For `FILESYSTEMS`,
   use `state=` followed by the reviewed host `node.state_directory`
   ending in `/service-agent`. The [unit](../../internal/serviceinstall/units.go)
   binds it to `/var/lib/shapebox-node` inside the service. Outside that
   namespace the bind target can measure a different filesystem.

This option does not approve any [observer candidate](../reports/format4-lab-payloads-2026-12-15.md)
or change dispatch pins. Reproduce the offline configuration checks on Python 3.12 with
`python3 -IB scripts/lab/test_release_n_lab02_install_v4.py`.

### Optional desktop services configuration

To include `services.json`, protect it like the other three files and add
`service_inputs.services_sha256`. Even a dangling link at that name is
refused without the pin. This check covers a narrow subset of the
[Linux workflow](linux-user-workflow.md) for the R8 reboot drill.

* `installer` must reproduce the reviewed preflight configuration with
  `enable_service` set to `true`. Under `/etc/shapebox-input/`,
  `helper_preflight_file`, `smoke_profile_file` and `runtime.trust_file`
  must name `preflight.json`, `smoke-profile.json` and `runtime-trust.json`
  respectively.
* `runtime.capacity` must satisfy Go fleet limits and fit at least one
  [desktop](../../examples/linux-onboarding/desktop-template.json).
  `runtime.qualification_reserve` must separately provide exactly 2 vCPUs,
  2560 MiB of memory including overhead and 12288 MiB of disk including
  snapshot space.
* Supply a version 1 `resource_policy` with one transfer slot and zero swap.
  The node memory limit must fit its reserve. The runtime budget must cover
  both capacities in bytes. System, helper and node reserves plus that budget
  must fit the captured `memory_total_bytes`.
* Optional flags are `resource_envelope`, `helper_memory_limit` and
  `managed_ipv4_forwarding`. Managed forwarding requires a captured 6.8.x
  kernel. Enabling the helper memory limit or supplying a
  [version 2 retirement policy](service-install.md) in
  `resume_retirement_policy` requires the envelope. That policy must bind
  the reviewed agent digest and installed path with empty historical
  provenance. Publication stays excluded. Recovery requires the separate
  [opt-in review](#optional-xfs-recovery-layout) below.

### Optional restricted smoke profile

To review profile contents, include a protected `smoke-profile.json` and
its independent `service_inputs.smoke_profile_sha256` pin alongside the
pinned services configuration. An unpinned file is refused. Omitting both
leaves the services check limited to the profile path.

By default the reviewer accepts the desktop template's runtime shape and Go shape
digest, profile version 1, `restricted_network: true`, UID and GID 61001,
the selected workspace (normally `DATA/workspace`) and the delegated cgroup root
`/sys/fs/cgroup/system.slice/shapebox-helper.service`. The optional
`qualification_allow_probe_retry` must be a boolean. Each artifact's path
must be `DATA/inputs/<role>` and its digest must match the independently
reviewed fixture bytes. Include `initrd` exactly when `restore` is true.
The combined logical size of `rootfs` and `data_disk` must fit 6144 MiB.
Firecracker, jailer, kernel and any initrd are each limited to 512 MiB.

### Optional minimal Linux comparison

For an offline comparison of the [G3 minimal Linux profile](../reports/release-n-minimal-sizing-2026-12-13.md),
include the top-level member `"linux_profile": "minimal"` in the independently
pinned `approval.json`. This is the only accepted value. Omit the field for
desktop or managed Android. Include the complete preflight comparison and
pin both `services.json` and `smoke-profile.json` under `service_inputs`.
The reviewer checks the same restricted networking, paths, artifact pins
and restore choice as above. It records `linux_profile` in the review digest.

The [fixed shape](../../scripts/lab/minimal-capacity/testdata/synthetic.json)
uses version 1, one vCPU, 512 MiB memory, 512 MiB overhead, 3072 MiB disk,
512 MiB snapshot space and 64 PIDs. Its Go digest is
`0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1`.
Each disk has an exact logical size, 2 GiB for `rootfs` and 1 GiB for
`data_disk`. The fleet must fit at least one such guest. Reserve exactly
one additional vCPU, 1024 MiB memory and 3584 MiB disk for qualification.
All artifacts, a second Firecracker copy and 177 MiB of metadata must fit
that disk reserve. Firecracker and jailer each have a 128 MiB limit.

The result remains `applicable: false`. Check the proposed host policy,
actual capacity and installation sequence separately. The
[sizing tool](../../scripts/lab/minimal-capacity/main.go) requires its own
fixed G3 policy. This comparison grants no approval to install or launch.

### Managed Android service inputs

For an offline [managed Android](android-managed-acceptance.md) review,
add the following top-level member to the independently pinned approval.
Omitting both `android` and `linux_profile` keeps the desktop rules above.

```json
"android": {
  "cycles": 2,
  "candidate_manifest_sha256": "<SHA-256 of the approved B.3a SHA256SUMS file>",
  "guest_profile_sha256": "1e93d09886ebf031f91b873678c937f5ee547319b6801e57d4d2e64c94cfcb93"
}
```

Before qualification, copy the exact `SHA256SUMS` and
`android-profile.json` from the verified B.3a disk build to the private
fixture root. Set `candidate_manifest_sha256` from the independently
retained build record. Keep the original file order and line endings.
The reviewer checks the manifest against the release guest agent,
both staged images and the raw profile. Rebuild the disk pair if the
agent has changed. At registration the reviewed manifest digest must
also match the separately published candidate pin.

For qualification only, the [compressed package option](release-n-lab02-install-tooling.md#review-android-disks-without-expanding-them)
lets the reviewer stream both images. Keep the four other artifacts and
the two metadata files in the fixture. Omit the loose disk files and use
the same `--android-archive` and `--android-archive-sha256` arguments for
input review, plan review and [capture replay](android-qualification-review.md#replay-on-the-trusted-workstation).
Registration and template commands require a separate loose disk review.

The `guest_profile_sha256` field covers the canonical guest profile used by
[hostruntime](../../internal/hostruntime/android_profile.go). Keep the
separate SHA-256 of the exact candidate file, including its final newline,
for candidate verification. The two hashes differ. Use 100 only for a
separate review after the two-cycle run passes. The reviewer binds this
choice into the replay digest.

* Set `restore` to true. Supply the verified release bootstrap initrd,
  pinned Android kernel, 4 GiB root and 8 GiB data images. Include the
  preflight observation, service inputs, services configuration and smoke
  profile with all their pins. Use the same paths, UID, GID and cgroup
  as above. The smoke profile must contain the managed Android shape
  and `android_boot` binding to the kernel, both disks and canonical guest
  profile. Omit persistent networking and preview ports.
* Use the [managed contract](../../scripts/lab/android_managed_contract.py)
  for both cycle counts. The fleet requires exactly 4 vCPU, 12288 MiB RAM
  and 147840 MiB disk. The qualification reserve separately requires
  2 vCPU, 6144 MiB RAM and 24576 MiB disk. Allow at least 18 GiB for
  the runtime budget before system, helper and node reserves.
* Set the installer minimums to at least 20992 MiB available RAM and
  201088 MiB free data space, expressed in bytes. Capture after staging
  the immutable images. The Go service plan comparison checks these
  same minimums again against its later observation.

The reviewer checks the smoke profile and configuration before any
optional service plan comparison. Require the full comparison and replay
before considering registration. Separately verify the actual qualifying
initrd, CPU affinity of at least six, physical
disk headroom, project quota, historical collection and exec retirement.
After a separately authorized installation, compare the [current Android
qualification receipt](android-qualification-review.md) with the full replay
before submitting any initrd pin change.
These offline checks grant no host approval, registration or run authority.

### Optional XFS recovery layout

For a fresh desktop rehearsal requiring reboot recovery, use the following
layout under the approved XFS data mount. This is an offline review option.
It does not authorize applying a plan, adopting an existing registry or
rebooting a guest. Without this option, omit `reboot_recovery` and keep
`DATA/workspace`. The R8 commands for that workspace apply only to the
original layout.

| Path | Owner and mode | Independent evidence |
| --- | --- | --- |
| `DATA/recovery-registry` | `0:61002`, `0700` | Empty at fresh planning, inode recorded as `state_inode` |
| `DATA/release-n-runtime` | `0:0`, `0700` | Sole allowed parent, inode recorded as `parent_inode` |
| `DATA/release-n-runtime/workspace` | `0:0`, `0700` | Protected workspace in the pinned smoke profile |

Use absolute paths with the actual mount substituted for `DATA`. Confirm
that no nested mount changes the backing filesystem. Record the first two
inodes independently of the plan in a top-level `recovery` object in
`approval.json`. Use positive unsigned 64-bit JSON integers, distinct
from each other and the data root inode. Require the complete preflight,
services, smoke profile and generated plan comparisons. In `services.json`
set `reboot_recovery.state_directory` to the registry and
`reboot_recovery.allowed_parents` to the one-element parent array.

The [directory checks](../../scripts/lab/internal/recoveryreview/lab_recovery_layout.go)
bind both records to the approved device, filesystem UUID and boot.
An older external registry on the root filesystem cannot satisfy the
[current installer](../../internal/serviceinstall/plan.go). Keep existing
registries intact. Verify emptiness for fresh planning and inspect actual
directory permissions separately. Neither follows from a sealed plan.

The [protocol test](../../scripts/lab/release-plan-review/integration_test.go)
uses a synthetic sealed plan and the compiled verifier. It covers both
inode substitutions. It does not exercise a live installer. Rebuild and
repin the verifier and all changed inputs. Retain the protected review
files separately from the staging allowlist.

### Optional comparison with the generated service plan

Use this step after reviewing the services configuration and smoke profile.
Keep the exact protected `service-plan.json` written by `node service-plan`
in the private fixture, including its final newline. The 16 KiB limit also
applies here. The staging allowlist stays unchanged.

Build the [local verifier](../../scripts/lab/release-plan-review/main.go)
for the review machine from a trusted checkout matching the candidate's Go
installer code. Use a new private directory outside the fixture, with no
other writers. Never run a verifier supplied by the target.

```sh
verifier="$EVIDENCE/release-plan-review"
go build -trimpath -o "$verifier" ./scripts/lab/release-plan-review
chmod 0700 "$verifier"
shasum -a 256 "$verifier"
```

Add the top-level `service_plan` object to the independently pinned
`approval.json`. Supply all five digests as lowercase SHA-256 hex.

| Field | Reviewed source |
| --- | --- |
| `verifier_sha256` | Exact reviewer-owned, single-link verifier executable built above. |
| `file_sha256` | Exact bytes of the generated `service-plan.json`. |
| `plan_sha256` | The approved Go plan digest, computed with the digest field cleared. |
| `server_ca_sha256` | Exact `server-ca.pem` bytes from the trusted issuer. |
| `node_ca_sha256` | Exact `node-ca.pem` bytes from the trusted issuer. |

Keep both CA digests independent of the generated plan. Pass
`--plan-verifier "$verifier"` to the offline installer reviewer. It refuses
an unpinned plan or verifier. It passes the exact plan bytes and the
reviewed projections through stdin. The verifier checks the encoding from
`serviceinstall.WritePlan`, calls `serviceinstall.ValidatePlan` and compares
the typed configuration, agent, automatic qualification and six source
pins. The comparison covers generated units, proposed actions and the Go
digest. It opens no paths from the plan.

Service planning repeats preflight. The observation can be later and free
memory and disk can change within the approved floors. All other snapshot
fields must match. The plan creation time must follow or equal the new
observation. Managed forwarding must refer to the same boot and kernel.
Each captured IPv4 configuration group, including `all` and `default`,
must include both `forwarding` and `accept_redirects`, as required by the
[Linux observer](../../internal/serviceinstall/forwarding_linux.go).
A device without IPv4 may appear only in the interface inventory. These
comparisons cannot prove inventory completeness, establish freshness or
authenticate either capture.

Retain the new `review_sha256` independently. Any byte change requires a
new approval and review. An older fixture without these files can still
check the earlier layout. It cannot establish the configuration binding.

The review remains `applicable: false`. Only the optional plan comparison
checks CA file digests. The reviewer cannot authenticate certificates, verify
execution-key custody, establish the actual ticket reservation or show that
the observed host used these bytes. Keep the Go `plan_sha256`, exact file
digest and `review_sha256` separate. Independently approve the service plan,
host and release evidence and CA pins. Run the helper's profile checks against the actual
protected workspace and installed artifacts. Verify that the smoke IDs
are reserved. Check CPU and disk capacity, memory availability, cgroup
enforcement and networking on the target. The offline checks only compare supplied data.
Keep ticket transport, enrollment, installed replay, retirement and
ticketless reboot under their separate gates.

## Verifier provenance check on 25 December

At `871cd98ab8be7cb6d766f80761c1b3f4f7b4531b`, the Mac helper built
the Darwin ARM64 command twice from a clean checkout with Go 1.27.3.
The binaries matched byte for byte with SHA-256
`48d82fbf1441ee469e607c475be4b099f5e4a7834b451c5a6e40df3108762555`.
The metadata check accepted the real report at a path containing a space.
The Python suite passed 25 tests and skipped the opt-in Linux release
reproduction. This digest identifies only the local verifier. No candidate
archive was produced or signed in this check.
