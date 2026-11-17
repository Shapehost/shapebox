# Retained d03 installation teardown: plan refused, nothing applied

This records the first lab02 run of the reviewed
[retained d03 installation teardown](../runbooks/retained-d03-installation-teardown.md)
(`cmd/lab-d03-teardown`, PR #330, integration merge `cce1e563`). It continues the
[peer cleanup report](retained-d03-peer-cleanup-2026-11-17.md#boundary-and-what-remains)
(item 1).

**Outcome:** `plan` refused before it wrote a manifest:

```text
lab-d03-teardown: refusing symlink /var/lib/agents-cloud/runs/managed-service-split-3577d3e36f91/tree/bin/mount
```

Because `plan` refused, `apply` was never run. Nothing on lab02 changed apart
from the new staged binary directory and the plan state directory with its empty
lock. The installation, helper,
forwarding and account 61002 are all still in place. Teardown is therefore **not**
done, witness retirement stays blocked, and lab02 is **not** ready for
execution-order step 2 (M3).

A [second attempt at 17:12 UTC](#second-attempt-1712-utc-survey-stopped-before-plan)
stopped before `plan` after a read-only survey: nothing would refuse, but the
plan's `install_file_drift` would include the enrollment ticket, which the
runbook does not allow. Nothing was staged, planned or applied.

All lab actions used the established path: strict SSH to the LAN parent,
`virsh domuuid` pinned to lab02 `cb9d447f-5fc1-4e42-9358-4db0d7925d83`, then QGA
`guest-exec`. Nothing ran on lab01 or the witness endpoint. On the parent, only
the `virsh` calls carrying the QGA commands and the read-only parent observations
ran. Lab02 was not rebooted.

## Binary

The tool was built from merge commit `cce1e5637d68bc9cf3de7f2e4492f112c5ec84d6` in
a disposable `golang:1.27.3` container:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o lab-d03-teardown ./cmd/lab-d03-teardown
```

- SHA-256: `cad3d3d4e73c6d7ba75e08e80e879ba99b7fecf7d2395d36aaee450052eedca1`, 11,228,713 bytes.
  This **matches** the independent reviewer build.
- It was staged through UUID-pinned QGA file writes into a new root-only (0700)
  directory, `/opt/agents-cloud-lab/recovery-a0432516-20261117/private/teardown-cce1e5637d68/`.
  The binary is `root:root`, mode 0500, single-link. Its hash was re-verified in a
  separate QGA call.
- The QGA command lines named no installation path or run ID.

## Pre-check (read-only, 16:51 UTC)

| Check | Result |
| --- | --- |
| Boot | `d7a1d856-0f6c-4926-9782-064907e41b68`, matching the pinned boot. Hostname and SMBIOS UUID also match |
| Helper | `agents-cloud-helper.service` active/running, MainPID 19789, start ticks 2000812, `Restart=no`, exe under the recovery `bin` |
| Units | Network unit active/exited. Node unit loaded/inactive, MainPID 0. Restricted CP unit `not-found` |
| Stop coupling | Helper: every reverse dependency and trigger property is empty. Network: `RequiredBy=agents-cloud-helper.service` only (an installation unit); everything else is empty |
| Object store | `agents-cloud-local-object-store.service`, PID 1011, UID 61003, started at boot 07:44:39. Left untouched |
| Account | Exactly `agents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin`, group `agents-cloud:x:61002:` with no members, `/nonexistent` absent |
| `userdel` side effects | No `USERDEL_CMD` in `/etc/login.defs`. `/etc/subuid` and `/etc/subgid` hold no `agents-cloud` or 61002 entry. No crontab, at-job or mail spool for the account |
| 61002 in `/tmp`, `/var/tmp`, `/dev/shm` | None |
| 61002 in `/run` (tmpfs, outside the tool's scope) | 5 root-owned entries carry group 61002: `/run/agents-cloud-helper/` and its `helper.sock`, `/run/netns/` (empty), `/run/agents-cloud-helper-network.lock`, `/run/agents-cloud-fleet-identity.lock` |
| `/var/lib/agents-cloud` top level | Only `service-agent` (allowlisted, archive-09) is 61002-owned. Everything else is root-owned. Listings compare kind, inode, owner and mode only, so XFS directory-size changes cannot cause drift |
| Forwarding and firewall | `ip_forward=1` (prepared). No nftables lines. 0 iptables and 0 ip6tables `-A` rules. No network namespaces. Links are `lo` and `enp1s0` only |

The `/run` entries would keep a dangling GID after account removal. They are on
tmpfs, and the step-1 guard already requires `/run/agents-cloud-helper` to be
absent after the helper stops. The two lock files and `/run/netns` are not
covered by the tool's orphaned-ownership report; this report records them instead.

## Allowlist

`allowlist` (QGA, 16:52 UTC) printed the same 4 service steps, 13 archive moves,
`units-unloaded` and `account-remove` as the runbook. It also printed the same 4
anchors, the same state directory and the same retained schema, backup, report
and receipts pins.

## Plan: refused

`plan --boot-id d7a1d856-0f6c-4926-9782-064907e41b68` (QGA, 16:52 UTC; the same
payload re-checked the boot ID first) printed the allowlist, then exited 1 with the
symlink refusal shown at the top. No manifest SHA-256 was produced, so there was
nothing to review or apply.

A follow-up read-only QGA observation at 16:52:34 UTC found the following:

- **Cause.** The managed run's minimal fixture root tree holds exactly three
  relative, root-owned symlinks:
  - `tree/bin/sh -> busybox`
  - `tree/bin/mount -> busybox`
  - `tree/bin/sleep -> busybox`

  They are the only symlinks in the managed run. `inventory()` (`internal/d03teardown/fs.go`,
  `record`) accepts a symlink only for the two exact enablement-link entries, so
  archive-12 cannot be planned. The PR #330 tests never modeled this fixture tree.
- **Other sources.** The other seven archive sources hold no symlinks, hardlinked
  files, special files or setuid/setgid/sticky bits. The managed run itself has no
  special files, hardlinks or special mode bits. Plan stopped at the first
  refusal, so its later checks were not evaluated by the tool.
- **No mutation.** Plan left only the state directory
  `…/private/installation-teardown-d03d/` (root, 0700) with an empty `lock`. There
  is no `manifest.json` and no journal. No anchor, `.creating` directory or target
  exists. The helper (19789) is still active, the network unit is active/exited and
  `ip_forward` is still 1.

The plan's `install_file_drift` and `orphaned_ownership_after_account_removal`
outputs were never produced, so they were not reviewed.

## Parent preservation

The parent observations are scoped and private, taken with `parent-observe.py`:

- **Before:** 16:52:10 UTC (`0808c3a5…`). It matches the 15:59 peer-final
  observation on containers, services and firewall hash
  (`2d9b4f10afab0d1e019a250450da8215df4f5342c5acdbb8aca8bf4e597713c3`, 8 containers,
  54 running services). The quarantined lab01 UUID is
  `7d884427-4524-4109-a73b-fc847229a72d`.
- **After:** 16:52:51 UTC (`445ff443…`).

`lab-d03-teardown parent-compare --before … --after …` exits 0 with
`equal_except_observed_at: true`. The comparison ran from a native local build of
the same source, because the linux/amd64 binary cannot execute on the operator's
machine. It does not touch any host.

## Independent absence observation

None was taken: no teardown happened. The 16:52:34 read-only observation shows the
installation is still present and unchanged. It must not be used for witness
`absence` fields.

## Witness retirement

Not attempted. Its preconditions are unmet:

- `services_absent`, `install_paths_absent`, `account_absent` and
  `forwarding_removed` are all false on lab02.
- No independent post-teardown absence observation exists.

The witness endpoint was not contacted. Root access on the endpoint was not
checked in this run, and the fresh endpoint observation is still missing. The
original witness, failed report `8a17711d…`, consumed journal and typed receipts
`ce4c1483…` are unchanged.

## What is needed to continue

1. **A reviewed source change to `internal/d03teardown`.** Merged as PR #337
   (merge `e4cb36cbb43ea9402989135ef2f5159d66e87fde`). Its test fixture models the
   `tree/bin` links and busybox only, not the full tree listed below. For archive-12 only,
   accept exactly `tree/bin/sh`, `tree/bin/mount` and `tree/bin/sleep` as `root:root`
   symlinks with literal target `busybox`. Record each `Target` in the inventory and
   verify it after the move. Every other symlink must still be refused, and the
   change needs a refusal test for any other symlink or target. Add a fixture test
   modeling the managed-run tree (`tree/{bin,data,dev,etc,proc,sys,init}`, plus
   `runtime/`, `root.ext4`, `data.ext4` and the pinned `firecracker`/`jailer` copies).
2. Rebuild from merge `e4cb36cb`, record the new hash, and stage it into a new
   `teardown-<rev12>` directory. Re-run `plan` on boot `d7a1d856…`; the empty state
   directory and lock from this run are expected to be reused by `plan`. Then review
   the manifest and continue with the runbook's apply and observation steps.
   `plan` hashes every regular file and refuses any file larger than 2 GiB. This
   run did not record the sizes of `root.ext4` and `data.ext4`, so another refusal
   there is possible. If one happens, it needs its own reviewed change.
3. Do not reboot lab02 in the meantime. The forwarding rollback contract and the
   tool's boot pin both require boot `d7a1d856…`.

## Retained state

Lab-side state: the staged binary directory `private/teardown-cce1e5637d68/`, and
the empty plan state directory and lock under `private/installation-teardown-d03d/`.

Private operator evidence is under `agents-cloud-network-run-d03ddde7/`:

- `labop-teardown-pre-20261117-1`
- `labop-teardown-stage-dir-20261117-1`
- `labop-teardown-stage-verify-20261117-1`
- `labop-teardown-stage-hash-20261117-1`
- `labop-teardown-allowlist-20261117-1`
- `labop-teardown-plan-20261117-1`
- `labop-teardown-plan-refusal-readonly-20261117-1`
- `labop-teardown-parent-before-20261117.json`
- `labop-teardown-parent-after-20261117.json`
- `labop-teardown-parent-compare-20261117.txt`

The build tree and binary are under
`agents-cloud-tools/d03-teardown-cce1e563/`.

## Second attempt, 17:12 UTC: survey stopped before `plan`

The second attempt was meant to use a binary rebuilt from PR #337 (merge
`e4cb36cbb43ea9402989135ef2f5159d66e87fde`). It began with a read-only lstat
survey of every allowlisted source and both preserved trees, to find anything the
tool would refuse before running the one-run `plan`.

**Outcome:** the survey found nothing that `plan` would refuse. It did find that
`plan` would write a manifest whose `install_file_drift` differs from what the
runbook allows apply to proceed with. `plan` is one-run: once a manifest exists,
a second `plan` is refused. The run therefore **stopped before building, staging
or planning**. No binary was built or staged, `allowlist`, `plan` and `apply` were
not run, and lab02 is unchanged since the first attempt. Teardown is still **not**
done, witness retirement stays blocked, and lab02 is **not** ready for
execution-order step 2 (M3).

All three survey calls were read-only QGA `guest-exec` calls on the established
path (strict SSH to the LAN parent, `virsh domuuid` pinned to
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`). Nothing ran on lab01, the witness endpoint
or the parent beyond the `virsh` transport. Lab02 was not rebooted.

### Host state (17:12–17:14 UTC)

| Check | Result |
| --- | --- |
| Boot, host | `d7a1d856-0f6c-4926-9782-064907e41b68` (the pinned boot), `agents-cloud-m0-02`, SMBIOS UUID matches |
| Helper | Active/running, MainPID 19789, start ticks 2000812, exe is the recovery `bin/node-agent` |
| Units | Network active/exited, node loaded/inactive, restricted CP `not-found`. Enablement links are both absent (optional entries). No drop-ins, shadow fragments or other links name an installation unit |
| Stop coupling | Helper: all reverse-dependency and trigger properties are empty. Network: `RequiredBy=agents-cloud-helper.service` only |
| Object store | PID 1011, started 07:44:39 UTC, unchanged |
| Processes | Apart from the survey shell, the only process that matches the tool's owned-process rules (61002 or runtime UID/GID, VMM, installation or recovery executable, owned cgroup, cmdline naming an installation path, helper child) is the helper itself |
| Forwarding and firewall | `ip_forward=1`, no nftables lines, 0 iptables and 0 ip6tables `-A` rules, no network namespaces |
| Account | Exact `agents-cloud` 61002 nologin entry, group with no members, `/nonexistent` absent |
| Anchors and targets | None of the 4 anchors, their `.creating` names, or any archive target exists |
| State directory | Still only the empty `lock` from the first attempt. No manifest and no journal. The first attempt's `private/teardown-cce1e5637d68/` is still present |

### Refusal survey

Each tree was walked with `find`, without following links, over every entry
including the root:

| Source | Entries | Owners | Notes |
| --- | --- | --- | --- |
| 3 unit files | 1 each | `0:0` | Regular, 0644, single-link. Node and network unit hashes match their pins |
| `/etc/agents-cloud-services` | 10 | `0:0` | |
| `/opt/agents-cloud-services` | 4 | `0:0` | Release `node-agent` 22,866,439 bytes |
| `/opt/agents-cloud-lab/service-split-…` | 365 | `0:0` | Largest file 403,556 bytes |
| `/var/lib/agents-cloud-node` | 1 | `0:0` | Empty directory |
| `/var/lib/agents-cloud/service-agent` | 376 | `61002:61002` | Both consumed recovery tickets are present |
| `/var/lib/agents-cloud/service-install` | 3 | `0:0` | |
| `/var/lib/agents-cloud/service-network` | 4 | `0:0` | Exactly the root, the boot directory, `intent.json` and `complete.json` |
| Managed run | 1,381 | 21 `0:0`, 1,360 `0:61002` | The only symlinks are `tree/bin/{sh,mount,sleep} -> busybox`, all `0:0`. Largest files: `root.ext4` 67,108,864 bytes, `data.ext4` 33,554,432 bytes |
| Preserved report tree | 4 | `0:0` | `result.json` hash matches its pin |
| Preserved backup tree | 14 | `0:0` | `attempt-2/schema.dump` hash matches its pin |

Across all of these trees:

- **No refusal-class entry:** no other symlink, hardlinked file, special file
  (block, char, FIFO or socket), or setuid/setgid/sticky bit.
- **Size and ownership:** no file over the 2 GiB bound (largest 64 MiB), no
  foreign owner under the per-entry policy, and no entry on another device.
- **Inventory and manifest size:** the largest tree has 1,381 entries against the
  32,768-entry bound. About 2,170 inventory records in total put the manifest
  well below the 8 MiB record bound.
- **Pinned files:** all ten pinned preserved files are `0:0` with no group or
  world write bit, single-link, and their hashes match their pins.
- **Placement:** every source shares its device and mount ID with the directory
  that will hold its anchor. `/`, `/etc`, `/opt` and `/var/lib` sit on the root
  mount (ID 29), and the `/var/lib/agents-cloud` entries on the data mount (ID 46).
  Every ancestor up to `/` is a `root`-owned directory with no group or world
  write bit.
- **Mounts:** the only mount below `/var/lib/agents-cloud` is the object store's
  `local-object-store`. It is not at or under any source, target or anchor, so
  `checkMounts` does not refuse it.
- **Predicted `orphaned_ownership_after_account_removal`:** empty. In the four
  recorded listings, the only 61002-owned child is `service-agent`, an
  allowlisted source. The preserved trees hold no 61002-owned entry. Two
  ownership effects fall outside this report:
  - The 1,360 `0:61002` managed-run entries will carry a dangling GID inside the
    archive.
  - The 5 `/run` entries with group 61002 from the first attempt are still there.

### Stopping finding: `install_file_drift` would include the enrollment ticket

The install journal (`service-install/complete.json`) has 13 file records. The
survey compared each against the current file:

- 11 are unchanged.
- `/etc/systemd/system/agents-cloud-helper.service` drifts, as expected: it runs
  the recovery unit until it is restored.
- `/etc/agents-cloud-services/ticket` has **no `sha256` field**. The file is
  present, `0:0`, 0600 and single-link.

The missing hash is product behaviour. `serviceinstall` writes the enrollment
ticket as a secret input (`inputFile{configRoot + "/ticket", …, true}` in
`internal/serviceinstall/apply.go`), and its journal record omits the hash
(`json:"sha256,omitempty"`). `installBinding` (`internal/d03teardown/teardown.go`)
compares `cur != f.SHA256`. The file's real hash never equals the empty string, so
`plan` would list the ticket as drift and print:

```text
install_file_drift: ["/etc/agents-cloud-services/ticket", "/etc/systemd/system/agents-cloud-helper.service"]
```

The runbook (plan step 4) requires `install_file_drift` to be exactly
`["/etc/systemd/system/agents-cloud-helper.service"]` before apply. The tool's
test fixture (`teardown_linux_test.go`, installed files list) records the ticket
*with* a hash, so the exact-drift assertion in `TestPlanApplyCompletesAndReplays` passes without
modelling the real journal.

`apply` does not read `InstallFileDrift`, so this changes no apply behaviour; it
is a review-gate mismatch. Running `plan` anyway would have used up the one-run
manifest on output that the runbook says not to apply. A tool-side change would
then also need a reviewed way past the existing manifest, which the tool
deliberately refuses. Stopping before `plan` keeps both resolutions open.

### What is needed to continue

The coordinator chooses one of these:

1. **Runbook-only.** Amend the expected drift to exactly
   `["/etc/agents-cloud-services/ticket", "/etc/systemd/system/agents-cloud-helper.service"]`,
   with the reason that `serviceinstall` journals secret inputs without a hash.
   The tool stays at `e4cb36cb`, and the next run builds, stages, plans and applies
   as the runbook describes.
2. **Tool change.** Make `installBinding` treat an install record with no hash
   for the known secret input `ConfigRoot + "/ticket"` as unhashed rather than
   drift. It must still require the path to be present, regular and inside
   archive-05, and every other record without a hash must still count as drift.
   Make the test fixture write the ticket record without a hash, as the real
   journal does, and keep the exact-drift assertion. This needs review, a new
   merge, a rebuilt binary and a new `teardown-<rev12>` staging directory.

Either way, the next run re-checks the boot ID (`d7a1d856…`) first. Do not reboot
lab02 in the meantime.

**Resolution (after this attempt):** option 2 was taken. PR #341 (merge
`ddb2bd5bceab4774cd419b17aeb31ca764377b1c`) lists `ticket` and
`publication-credentials.json` under a new manifest field
`install_secret_inputs_unhashed` when their journal record has no hash and the
file is present as a regular file. A hashed secret input, a missing one, or any
other journal record without a valid hash now refuses `plan` before a manifest is
written, rather than becoming drift. The survey matched 11 records to their
recorded hash and found the helper unit differing; `serviceinstall` hashes every
non-secret record, so the expected `plan` output is `install_file_drift` exactly
`["/etc/systemd/system/agents-cloud-helper.service"]` and
`install_secret_inputs_unhashed` exactly `["/etc/agents-cloud-services/ticket"]`.
The next run builds from that merge. This report records no lab02 action after
the survey.

### Evidence

Private operator evidence is under `agents-cloud-network-run-d03ddde7/`:

- `labop-teardown2-survey-20261117-1`: full tree, placement, unit, account,
  process and forwarding survey. Its special-file count in this call was invalid
  because a `find -type D` predicate is unsupported; call 2 replaced it.
- `labop-teardown2-survey-20261117-2`: special-file count, install-journal drift
  preview, process-rule scan and stop coupling.
- `labop-teardown2-survey-20261117-3`: listing ownership and the ticket record
  shape.

No parent observation was taken. Nothing was staged or run on lab02 beyond the
read-only survey, and the first attempt's before/after pair still applies.
