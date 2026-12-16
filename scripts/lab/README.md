# M0 jailed Linux boot smoke harness

Run only as root **inside `agents-cloud-m0-01`**, never on the parent or a production host. Python 3.11+ required. This deliberately small Python lab driver does not change the Go backend decision.

Prerequisites: the prepared XFS mount at `/var/lib/agents-cloud`, matching Firecracker/jailer 1.16.0 under `/opt/agents-cloud-lab/release-v1.16.0-x86_64`, pinned static `/usr/bin/busybox`, `mkfs.ext4`, `debugfs`, `ip`, cgroups v2 and nested KVM. Digests are checked before creating a runtime. Go is not needed by this smoke harness.

Place `boot_smoke.py`, `lab_identity.py`, `network.py` and `artifacts.json` from the same reviewed revision together in `/opt/agents-cloud-lab/harness/`. Download the exact `kernel.url` from `artifacts.json` into `/var/lib/agents-cloud/artifacts/` under its recorded filename; verify its SHA-256 against the manifest before use. Upstream CI provenance is recorded; this is not a signed production image or a compatibility guarantee.

Both Python helpers are imported even for a networkless run. Check the
four staged files against the reviewed checkout. Run this command only
inside the prepared lab VM:

```sh
python3 /opt/agents-cloud-lab/harness/boot_smoke.py
```

The harness takes an exclusive lock, refuses low storage headroom, creates fresh run IDs and builds a minimal BusyBox ext4 root disk plus a separate data disk without mounting either on the host. It boots one 256 MiB/one-vCPU microVM through jailer under UID/GID 61000 with a 768 MiB process memory limit, one CPU quota and 64-process limit. A new network namespace has no guest network device or TAP. Existing firewall rules are not changed. A 45-second readiness deadline and subprocess deadlines bound normal execution.

Guest init mounts the data volume, writes and syncs a known marker, then emits readiness. The driver verifies jail-root inode identity, unprivileged identity, seccomp on all VMM threads, network namespace separation and cgroup membership/settings. It terminates the VMM and reads the data marker with `debugfs`. This tests flushed writes, not graceful guest shutdown or crash durability. Root-image filesystem metadata may differ between builds; source inputs and harness are pinned, not bit-for-bit filesystem output.

### Collect evidence

Keep `serial.log` and `result.json` private in
`/var/lib/agents-cloud/reports/<run-id>/`. They may contain guest output,
identifiers and error details. Collect `summary.json` for review. The harness
prints the same restricted set of fields to stdout. Archive it alongside
the source commit and run exit status. Check that the exit status is zero,
`passed` and `cleanup_verified` are true, and that both verification flags
for the jail and data disk are present and true. Check the vsock and
restricted network flags as well when those options were requested.

The summary records the Python version, verified runtime and BusyBox pins,
harness digest and the four setup file hashes in `staged_sha256`. Compare
these hashes to the reviewed checkout even for networkless runs. They
describe files on disk and cannot attest to the Python interpreter's
loaded modules. Once staging completes, `prelaunch_sha256` covers the kernel,
config and both disks before launch. The optional agent digest covers the
copy inserted into the root tree. Compare disk digests only to those exact
prelaunch images. A rebuild or a boot can change the bytes. A missing
summary, including a failure before a run ID is allocated, gives no pass.

On the workstation, compare only the restricted summary with a separately
verified checkout of the staged source. Supply the original process exit
status, run ID and three-part Python version from independent records.

```bash
python3 -IB scripts/lab/boot_summary_review.py plain "$RUN_ID" "$BOOT_EXIT" "$BOOT_PYTHON" < "$SUMMARY"
```

For an agent run, replace `plain` with `vsock` or `network` and add the
independently retained agent SHA-256 after the version. Require exit zero.
The [reviewer](boot_summary_review.py) compares the four setup files,
runtime pins, kernel, BusyBox, rendered config and mode-specific checks.
It checks only the format and distinctness of the disk digests. Preserve
the original launch measurements. Never supply private result or serial
logs. This comparison cannot attest to host identity or prove a boot.

After network setup and before starting jailer, the harness rechecks the
four setup files, runtime binaries and four launch files against the
earlier hashes. It also checks that the run cgroup is still absent.
A mismatch stops the launch. The hashes describe observations at check
time. Keep the staging area exclusive throughout the run because these
checks cannot prevent a later replacement.

### Cleanup

If the cgroup still holds a process, cannot be inspected or remains
without a launch handle, the harness records incomplete cleanup. For an
empty leaf after process exit, removal and an absence check must both
succeed before releasing the network and run files. On uncertainty,
retain the namespace, network protection and files for inspection. Stop and
review the private receipt before another run.

For restricted networking, an unconfirmed namespace, firewall table or
link creation also leaves cleanup incomplete. A command may have created
the resource before timing out. The driver cannot infer ownership from
the name alone. It leaves an uncertain resource untouched and keeps
the namespace and firewall protection if the link might still exist.
Stop the run sequence and verify ownership against the original host
inventory before any manual cleanup. A second cleanup call cannot
resolve an unconfirmed creation.

On an ordinary exit with confirmed ownership and no remaining processes,
the driver removes the disposable disks, jail directories, namespace and
child cgroup. The empty project cgroup parent and lock file are intentionally retained. SIGTERM/KeyboardInterrupt unwind through cleanup; SIGKILL/host failure cannot, so inspect the recorded run ID before removing any leftover resources. Never use global process or network cleanup. Reports are retained for this bounded first-boot exercise; set a retention policy before repeated/100-cycle runs.

This is an administrator-operated lab tool, not an API for untrusted paths/artifacts. Do not run Python with optimization; the driver refuses it because it disables assertions. The BusyBox kernel probe is not a production template, guest agent, vsock test, DNS/egress test, memory snapshot or Android test.

## Optional Go guest protocol

Build `cmd/guest-agent` statically inside the isolated Linux builder, then pass `--guest-agent /opt/agents-cloud-lab/guest-agent` to the harness. It injects the binary into the trusted root image, configures vsock CID3/port1024, verifies readiness and a bounded exec against the data marker, and records the binary digest. See [protocol](../../internal/guestprotocol/README.md). This does not add guest TCP networking.

## Android interaction and container persistence

The separate [Android candidate pipeline](../../docs/architecture/android-kernel-candidate.md) prepares verified kernel/rootfs/image-cache inputs. With the reviewed imported cache inside `agents-cloud-m0-01`, run:

```sh
sudo python3 scripts/lab/android_smoke.py \
  --image-dir /var/lib/agents-cloud/android-images/candidate-importedbbad07fcc4a9 \
  --cached-import --android --input-persistence
```

The mode verifies Settings focus, sends HOME and requires launcher focus, records decoded before/after screenshots, writes and syncs a known marker and changed setting, stops/starts the same container, then reconnects ADB and verifies retained values. It records stop exit status and restarted process identity. This is container restart inside the same microVM, not full VM cold boot or RAM restoration. The final visually accepted run used a forced container stop after its deadline (exit 137), so it must not be described as graceful shutdown. [Results and preserved failed attempt](../../docs/reports/m0-android-input-persistence-2026-11-06.md).

## Pinned second Linux lab

Linux entrypoints now require root and an exact hostname/SMBIOS pair:
`agents-cloud-m0-01` / `7d884427-4524-4109-a73b-fc847229a72d`, or
`agents-cloud-m0-02` / `cb9d447f-5fc1-4e42-9358-4db0d7925d83`.
The UUID is read from `/sys/class/dmi/id/product_uuid`; environment variables and
arbitrary identity files cannot authorize another machine. Swapped UUIDs fail.
Android-specific acquisition/build/boot guards remain unchanged.

Deliver the complete reviewed source inventory, including `lab_identity.py` and
`labidentity/identity.go`. The network launcher explicitly requires both inventory
entries and checks its selected hostname/UUID before sourcing private guest
configuration. Select02 using its exact `--lab-vm` and `--lab-vm-uuid`; original01
defaults remain compatible. The Linux/desktop builder guard is self-contained,
so its copied worker retains the same check without an untracked dependency.
Lab ACK overlays and preview/file observers use the shared Go guard; ACK build
provenance records that guard's source hash. Rebuild and repin those binaries.

These guards authorize only the named isolated lab, not a particular workload or
retained-state mutation. Existing fixture ownership, absent-installation, capacity,
source pin and cleanup checks remain required. Source tests and Linux cross-builds
do not establish any installed02 acceptance result.

### Verified package seeds for pinned Linux candidates

`build-linux-rootfs.sh [--package-cache /absolute/private-cache] STATIC_GUEST_AGENT --network-rebind`
starts a new candidate; it never resumes or modifies failed candidates. The optional
cache is a root-owned0700 directory with only `manifest.json` and the declared
regular, single-link, root-owned0400/0600 `.deb` files. All ancestors must be real
root-owned directories without group/world write permission. The manifest is:

```json
{"version":1,"packages":[{"file":"libbpf1_1%3a1.3.0-2build2_amd64.deb","package":"libbpf1","version":"1:1.3.0-2build2","architecture":"amd64","bytes":123,"sha256":"<exact 64 lowercase hex digest>"}]}
```

The example size/digest are placeholders, not valid inputs. Obtain Package,
Version and Architecture using `dpkg-deb -f`; do not split filenames to infer
epochs. Build a separate cache from copies, preserving failed candidates and logs.
Limits are512 packages,128MiB each,512MiB total and1MiB manifest. Unknown entries,
symlinks/hardlinks, malformed records and changed contents fail closed.

Staging copies are not trusted installation inputs. Every new candidate still
runs the unchanged signed APT update against snapshot20261111T000000Z. Before
seeding APT archives, the verifier checks every file's size/hash and actual deb
control fields, then requires matching Package/Version/Architecture/SHA256/Size
from that candidate's fresh APT metadata. Every seed must validate before any is
published. APT then installs the same requested version pins and performs its own
archive verification. Missing cache packages remain ordinary authenticated APT
fetches; the cache does not permit alternate repositories, snapshots or versions.

`package-cache-provenance.json` retains the admitted package records and manifest
digest; it and the staged manifest are bound into `build-inputs.sha256`. The verifier
source is also pinned there. Cache validation is not candidate qualification.

### Pinned local snapshot metadata

For the exact20261111T000000Z snapshot, optionally add
`--snapshot-cache /absolute/private-snapshot-cache` together with
`--package-cache /absolute/private-package-cache` before the guest-agent argument.
The default network path remains unchanged. This is a new candidate build, not
an in-place resume. Ubuntu Base acquisition still uses its existing online,
digest/signature-verified path.

The metadata directory must be root0700 with root0400/0600 single-link regular
files and protected real ancestors. It contains only `manifest.json` (exact JSON
value of `linux_snapshot_pins.json`) and its nine declared files: three
`suite.InRelease` and six `suite.component.Packages` files. The source pins bind
113,559,026bytes selected from the preserved successful metadata downloads;
all three historical copies were independently observed byte-identical (QGA5693).
QGA5619 verified the signed Release-to-index chain, and QGA5635 verified the pinned
Ubuntu archive signer. The keyring digest and fingerprint are fixed in the helper,
not supplied by cache users. A release date need not equal the snapshot date.

The helper checks all exact content pins, runs gpgv against the pinned distribution
archive keyring, and checks expected Release identity plus signed SHA256/size
bindings for both indexes in each suite. It then constructs a fresh local file
repository. APT performs a new signed update with translations disabled and plain
Packages acquisition/storage forced; neither trusted=yes nor insecure repositories
are enabled. Historical Check-Valid-Until:no remains unchanged. PR253's package
control-field/hash/size verification then runs against the fresh local APT indexes.
Installation uses --no-download: missing packages fail without network fallback.

The build preserves three *_InRelease and six *_Packages inputs for existing
candidate verification. `snapshot-cache-provenance.json` and the verifier/pin
sources are bound through build-inputs.sha256; build-manifest.json also records
snapshot_acquisition mode and provenance digest. Its snapshot_url remains the
original upstream identity. Before image creation the temporary repository is
removed and the guest's original upstream sources restored. Local acquisition is
not described as a fresh network download, reproducibility proof or qualification.

Validation: `python3 scripts/lab/test_verified_snapshot_cache.py` covers parser and
fail-closed input boundaries. `test_local_snapshot_apt.py` requires an isolated
Linux container with no network, APT/gpg/gpgv/python3/dpkg-deb; it uses a generated
fixture-only key and injected test pins, never production trust. It actually updates
from signed file metadata, installs one cached package with an epoch, refuses a
missing archive and tampered index/signature, and checks the retained filename
shape. Native architecture is irrelevant to this no-code Architecture:all fixture;
production metadata remains pinned amd64. Tests do not qualify the real lab image.

### Fresh lab harness storage prerequisites

Before the first service-split workload, lab setup must explicitly prepare the
data root `/var/lib/agents-cloud` plus `/var/lib/agents-cloud/reports` and
`/var/lib/agents-cloud/runs` as real root:root
mode0700 directories on the dedicated data mount. Verify exact lab hostname/UUID,
mount and absence of the selected paths before creating them. Do not recursively
chown/chmod an existing tree or adopt a symlink. Existing protected directories and
historical evidence are preserved. The harness checks the data root, both subdirectories and their
root-owned, non-group/world-writable real ancestors immediately after lab identity,
before creating its work/report directories or provisioning services. Missing or
unsafe storage produces a clear refusal; the harness does not create/adopt it.

## M0 baseline measurement tools

`boot_timing.py` times jailed boots in cold/cached pairs, with preparation timed
separately and page-cache residency checked per sample. `interaction-latency-client/`
measures terminal echo and desktop pointer-to-frame latency through the product
routes. Both are NOT DRILLED; see
[the runbook](../../docs/runbooks/m0-baseline-measurement-tools.md).


The boot timing harness reserves a new run directory, sample directory and
cgroup leaf exclusively. It pins their identities and the namespace after
a successful creation reply. It checks each identity before removal and
verifies absence afterwards. After the process check, it rechecks the
cgroup identity and removes the leaf first. If that removal fails or
cannot be confirmed, the namespace and run files remain for review.
If the run directory cannot be removed, the receipt
records a failed run even when individual samples passed. Keep the lab
exclusive through cleanup. The checks cannot prevent simultaneous renames
by another privileged writer. Offline tests use fake cgroup files and
namespace paths. Verify that the pinned jailer configures the reserved
leaf on the next authorized installation before using any timing results.
