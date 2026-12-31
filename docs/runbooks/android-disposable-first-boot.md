# Android first boot on a disposable KVM guest

Use this check to diagnose a new Android guest before scheduling a managed
installation. It starts one fresh pair of writable disk clones with the
normal initramfs and verifies typed readiness, startup measurements and
shutdown. Even on success the result has `qualified: false` and
`managed_cycles: 0`. It grants no enrollment, template or promotion credit.

See the [30 December first-boot record](../reports/android-first-boot-2026-12-30.md)
and the [31 December input result](../reports/android-builder-2026-12-31.md#isolated-input-result)
for the reviewed input hashes, observed startup stages and teardown checks.

## Prepare a separate plan

Start with an approved Linux amd64 coordinator and a clean, reviewed
revision that contains the launcher and the guest startup observer.
Use a fresh B.1 release, the [disposable B.3a build and both independent
comparisons](release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline).
Retain the original receipt and the unmounted disk readback. Keep the
verified images immutable. Never use an existing installation or either
pinned M0 lab as this guest.

Use the same release variables and the original builder plan digest
`PLAN_SHA256`. Set `RECEIPT_SHA256` from the independent comparison,
`INITRD_SHA256` from the [initramfs builder](../../scripts/lab/build-guest-initramfs.py)
on the corresponding `guest-bootstrap`, and `XFS_UUID` to a new UUIDv4
reserved for the scratch filesystem. Set `COLD_PLAN` to a new private
file outside the checkout and all build directories.

```bash
set -euC
umask 077
python3 -ISB scripts/lab/android_disposable_cold.py plan \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" --linux-go "$LINUX_GO" \
  --record-sha256 "$RECORD_SHA256" --bundle "$BUNDLE" --bundle-sha256 "$PLAN_SHA256" \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  --receipt "$CANDIDATE_RECEIPT" --receipt-sha256 "$RECEIPT_SHA256" \
  --candidate "$CANDIDATE_NAME" --initrd-sha256 "$INITRD_SHA256" \
  --data-uuid "$XFS_UUID" > "$COLD_PLAN"
sha256sum "$COLD_PLAN"
```

The [launcher](../../scripts/lab/android_disposable_cold.py) generates a
new SMBIOS UUID, verifies the release, bundle, receipt and 14 manifest
entries, and reconstructs the initramfs digest. Independently retain the
plan bytes, digest and source inventory. Check the trusted interpreter and
launcher digest **before** running either command in the guest.

## Optional input checks on disposable clones

To test the guest's actions on an empty Android home screen, add
`--check-inputs` **when creating the plan**. Verify that both the plan and
admission carry the scope `disposable Android normal first boot and input checks`.
For this mode only, use
`--confirm "android-cold-input:$SMBIOS_UUID:$BOOT_ID"` in the run command
below. The default confirmation cannot enable this mode.

On the same isolated VMM the launcher uses the typed Android guest protocol
with a local disposable device ID. It confirms portrait geometry, requires
the fixed text probe to be refused before delivery, and rotates to
landscape. It attempts a rotation using the stale portrait epoch, requires
an explicit refusal and verifies the landscape epoch is unchanged. The
final rotation must restore portrait with a third distinct epoch. Every
successful action must match the boot, agent, profile, container, startup
epoch and operation. An uncertain reply fails the run without retry.

If a request fails, `input_probe` records only the last step reached
and its monotonic duration in milliseconds, capped at 1,320,000. The
fixed status distinguishes liveness, transport, timeout and reply
handling. A recognized rejection needs an exact error envelope with the
matching operation ID and integer protocol version. An execution reply
alone cannot confirm delivery or refusal. Keep raw replies and guest
identifiers out of this diagnostic. Use a fresh plan and disks after a
failure. Never repeat an uncertain operation.

Only on a matching `android_action_unconfirmed` reply to the text probe,
the observer may spend up to 12 seconds of the remaining budget on
read-only checks. It compares the startup identity and container epoch
before and after the checks. On a mismatch discard all observations.

- `listener` counts the IME's named listening socket in the container.
  `single_match` and `no_match` describe only that instant.
- `marker` is `observed` only for the original operation's zero-length
  regular file with one link and the current package UID. Its presence
  alone cannot prove persistence, dispatch or refusal.
- `client_exit` is `zero` or `nonzero` only if a filtered Docker event
  sample contains a single exact client start for that UID and a later
  exit with the same execution ID. A zero exit cannot establish what
  the guest received on stdout.

Missing, malformed or ambiguous evidence remains `unknown`. Discard
event IDs, command output, the UID and paths. Never connect to the
listener, repeat an operation or change the failed result.

After a matching unconfirmed orientation reply, the same time and
identity limits apply. The observer may read the user rotation lock,
the ignore-orientation flag and the fixed rotation mode once, then
request one Android readiness observation. `wm_user_rotation`,
`wm_ignore_orientation_request` and `wm_fixed_rotation` report only
recognized values or `unknown`. `rotation_observation` reports a readiness
stage, `portrait`, `landscape` or `unconfirmed`. A changed identity,
invalid observation or expired budget discards the sample. The original
request remains failed even if a later frame has the requested geometry.

Require `inputs_checked` in the private result, with
`no_editor_refused` and `stale_epoch_refused` true, `distinct_display_epochs`
equal to 3 and `final_orientation` equal to `portrait`. The two original
startup readings must also match a fresh reading after the actions.
These checks do not exercise control-plane authorization, APK installation,
focused typing or a managed lifecycle. The run still records zero cycles.

## Verify the host and guest

The operator must approve the window, verify parent capacity and inspect
the live hypervisor configuration independently. Account for sparse disk
growth, other reservations and retention on failure. Exclude concurrent
writers, snapshots and identity reuse. Allocate an external time limit
that includes shutdown and disposal.

- Use a new Ubuntu 24.04 amd64 KVM guest with its own OS disk as the only
  boot target, nested KVM, cgroup v2, a private serial console, Python
  3.12, xfsprogs, iproute2, coreutils and util-linux. Select
  `shapebox-android-cold` as its hostname and the exact planned UUID.
  A starting size is 4 vCPUs, 12 GiB RAM and a 40 GiB data volume.
- Provide no NIC, shared folder, host vsock, guest agent, virtio serial
  device, remote login, host credentials or unrelated data. Only loopback
  may exist in the outer guest. Verify zero TCP listeners. A local
  resolver stub can prevent admission. Keep the guest offline.
- Provide an empty protected `/run/netns` and leave the
  [lab runtime's cgroup root](../../scripts/lab/boot_smoke.py) (`CGROUP`)
  absent. Stage exactly the eight sources
  listed in the plan plus the original `plan.json` in
  `/root/shapebox-android-cold`. Put only the pinned Firecracker and
  jailer v1.16.0 executables in
  `/opt/agents-cloud-lab/release-v1.16.0-x86_64`, mode 0755.
- Mount a fresh writable, executable XFS volume with the planned UUID and
  reflink enabled at the fixed `BASE` path in the verified launcher.
  The [Firecracker jailer](https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/src/jailer/src/env.rs)
  creates `/dev/kvm` inside the jail. Both admissions reject `nodev`
  on this volume. Keep the read-only installation media `nodev`.
  Use this layout only in the empty guest. Use no nested mounts. Stage the
  following exact contents as root, with directories 0700, single-link
  regular files 0600 and no symbolic links.

| Path on the volume | Contents |
| --- | --- |
| `runs/`, `reports/` | Empty directories |
| `boot-smoke.lock`, `checkpoint-cycles.lock` | Empty files |
| `artifacts/` | `vmlinux-6.1.167-android-nft-candidate` and `initrd` |
| `android-images/$CANDIDATE_NAME/` | Separate verified copy of the 14 candidate files and `SHA256SUMS` |

## Admit, run once and retire

On the isolated console use the independently retained plan digest.

```bash
cd /root/shapebox-android-cold
python3 -ISB android_disposable_cold.py admit --plan-sha256 "$COLD_PLAN_SHA256"
```

Review both capacity samples and the guest identities. Each sample needs
at least two CPUs in affinity, 8 GiB available memory and 16 GiB free run
space. Retain the exact first admission, its digest, the boot ID and the
SMBIOS UUID separately. Recheck parent headroom, device inventory and
isolation. On that same boot, after approval, run once.

```bash
python3 -ISB android_disposable_cold.py run --plan-sha256 "$COLD_PLAN_SHA256" \
  --admission-sha256 "$ADMISSION_SHA256" --confirm "android-cold:$SMBIOS_UUID:$BOOT_ID"
```

The second admission repeats the measurements and verifies the source
pins. A new report directory and durable intent precede the nested KVM
probe. The jailed VMM receives two vCPUs, 4096 MiB RAM, two distinct
reflink clones, vsock and no network device. The guest must reach a
720 × 1280 ready display. During startup the display can be landscape
while the service installs the input method and sets orientation. The
observer waits within the original deadline and requires a fresh portrait
sample between two successful active service checks on the same container.
Two fixed startup observations must agree
across a fresh readiness query. Acknowledgment must include drain and
sync, followed by a clean VMM exit.

On a failed readiness poll, the private result may include
`readiness_probe`. It counts up to 65,535 attempts or outcomes per fixed
label. It records time to launch and check the jail, elapsed polling time
and, if observed, the time from the first poll to a usable container ID.
Timings use monotonic milliseconds capped at 1,320,000. The lookup is
limited to Docker containers. A partial reply at timeout has no authority.

If the startup unit reports an exit-code failure, the isolated observer
makes one bounded read of the current boot's volatile journal for that
unit and guest executable. Only one exact, recognized failure message can
supply a stage label. An unavailable, ambiguous or malformed response
yields `unknown`. The report excludes journal text, command output, raw
IDs and exception messages from this diagnostic. It cannot grant readiness,
change the deadline or trigger another start.

Require exit zero, `passed` and `cleanup_verified` true, `work_retained`
false, and exactly one `reports/cold-*/result.json` matching the returned
`result_sha256`. Verify source pins and both jail samples in the private
record. A missing result or cleanup error fails the attempt. Preserve the
redacted result, admission digests and stage sequence. Keep serial output
private. Failed work may remain for diagnosis. Never retry a used plan,
delete an uncertain backing file or reuse a partial admission. After
recording the outcome, power off the outer guest and verify retirement of
its disposable storage on every path.
