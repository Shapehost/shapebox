# Retained d03 installation teardown: two stopped attempts, third applied

This records the first lab02 run of the reviewed
[retained d03 installation teardown](../runbooks/retained-d03-installation-teardown.md)
(`cmd/lab-d03-teardown`, PR #330, integration merge `cce1e563`). It continues the
[peer cleanup report](retained-d03-peer-cleanup-2026-11-17.md#boundary-and-what-remains)
(item 1).

**First-run outcome:** `plan` refused before it wrote a manifest:

```text
lab-d03-teardown: refusing symlink /var/lib/agents-cloud/runs/managed-service-split-3577d3e36f91/tree/bin/mount
```

Because `plan` refused, `apply` was never run. Nothing on lab02 changed apart
from the new staged binary directory and the plan state directory with its empty
lock. The installation, helper,
forwarding and account 61002 are all still in place. Teardown is therefore **not**
done after this run, witness retirement stays blocked, and lab02 is **not** ready
for execution-order step 2 (M3).

A [second attempt at 17:12 UTC](#second-attempt-1712-utc-survey-stopped-before-plan)
stopped before `plan` after a read-only survey: nothing would refuse, but the
plan's `install_file_drift` would include the enrollment ticket, which the
runbook does not allow. Nothing was staged, planned or applied.

A [third attempt at 17:23 UTC](#third-attempt-1723-utc-teardown-applied-and-independently-observed)
used a binary rebuilt from PR #341 (merge `ddb2bd5b`). `plan` matched the runbook
exactly, `apply` completed every step, and a separate read-only observation
confirmed the installation is gone. **Teardown is done.** Witness retirement is
still pending (see that section).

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

## Third attempt, 17:23 UTC: teardown applied and independently observed

The third attempt used a binary rebuilt from PR #341 (merge
`ddb2bd5bceab4774cd419b17aeb31ca764377b1c`) and followed the runbook procedure.

**Outcome:** `plan` printed exactly the expected review fields, `apply` ran
every step and wrote its receipt, and a separate read-only QGA observation
confirmed the installation is absent and the preserved items are unchanged. The
parent comparison is equal. **Teardown is done.** Witness retirement was **not**
attempted (see [below](#witness-retirement-after-the-third-attempt)).

Every lab action used the established path: strict SSH to the LAN parent, then
`virsh domuuid` pinned to `cb9d447f-5fc1-4e42-9358-4db0d7925d83` and QGA
`guest-exec`. Each QGA payload re-checked boot `d7a1d856-0f6c-4926-9782-064907e41b68`
first. Nothing ran on lab01 or the witness endpoint, and on the parent only the
`virsh` transport and the read-only `parent-observe.py` collector ran. Lab02 was
not rebooted.

### Pre-check (read-only, 17:23:55 UTC)

The boot ID was still `d7a1d856-0f6c-4926-9782-064907e41b68`. The second
attempt's survey payload was re-run unchanged, apart from dropping the
unsupported `find -type D` predicate. Its output was byte-identical to the
17:12 survey except for the timestamp. That output covers:

- the helper (PID 19789, start ticks 2000812, recovery `bin/node-agent`);
- the unit states and object store PID 1011;
- every tree's entry count, owners, symlinks, hardlinks, special files, mode
  bits, devices and largest files;
- the pinned hashes, placement and ancestor chains;
- the absence of anchors and targets;
- the state directory, which held only the empty lock;
- the account, the process scan, and forwarding and firewall state.

The only symlinks were still the three `tree/bin` fixture links.

### Binary

Built from `ddb2bd5bceab4774cd419b17aeb31ca764377b1c` (`git archive` of the merge)
in a disposable `golang:1.27.3` container:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o lab-d03-teardown ./cmd/lab-d03-teardown
```

- SHA-256 `cdb3eb28ce04b4d8574a89bad782d12e0eb81dc32523f3dd53b5d234c9a0b24b`,
  11,234,076 bytes. A second build in a fresh container gave the same hash.
- It was staged into a new root-only 0700 directory,
  `/opt/agents-cloud-lab/recovery-a0432516-20261117/private/teardown-ddb2bd5bceab/`,
  as the only entry, `root:root`, mode 0500 and single-link. A separate QGA
  call re-verified the hash.
- `parent-compare` ran from a darwin/arm64 build of the same source tree, because
  the linux/amd64 binary cannot execute on the operator's machine. It does not
  touch any host.

### Allowlist and plan (17:25 UTC)

`allowlist` matched the first attempt's output line for line. The one addition
is PR #337's line naming the three `tree/bin/{mount,sh,sleep} -> busybox` fixture
links. `plan --boot-id d7a1d856-0f6c-4926-9782-064907e41b68` exited 0, printed
the same allowlist, and wrote the manifest:

| Review field | Plan output | Runbook expectation |
| --- | --- | --- |
| `install_file_drift` | `["/etc/systemd/system/agents-cloud-helper.service"]` | Exactly this |
| `install_secret_inputs_unhashed` | `["/etc/agents-cloud-services/ticket"]` | Exactly this |
| `orphaned_ownership_after_account_removal` | empty (`null`) | Review; the 17:12 survey predicted empty |
| Entries | Both enablement links absent (optional), and the other 11 present. Inventory counts: 1, 1 and 1 for the units, configuration 10, installation 4, work 365, node mount target 1, service-agent 376, service-install 3, service-network 4, managed run 1,381 | Matches the survey |
| `manifest_sha256` | `89a9360e7653331ca120a56bdeba38c0e29958e1f9fe4b78a5bc98ab0cab122d` | |

A separate read-only QGA call found the manifest `root:root` 0600, 560,120 bytes,
with a file hash equal to the printed one. It holds the expected host, boot and
run bindings, 13 entries, 12 preserved pins and 4 listings. Its install plan
hash is `beec032c…`. The manifest holds inode and credential-file hashes and stays
private.

### Apply (17:26:04–17:26:14 UTC)

`apply --manifest-sha256 89a9360e…` exited 0. Its receipt, `complete.json`
(`1a2f15b80d7bcd5075aef936e04da1c38e8b904560d45aeafe7dcc0bad46378e`, which is
also the exact stdout), records:

- the helper stopped (PID 19789, start ticks 2000812, exe `3193d51c…`, unit `845caf6f…`);
- the original helper unit restored (`27e54106…`) and then archived;
- forwarding rolled back, with `ip_forward` and every `forwarding` value 0 in the
  same-boot snapshot;
- the network unit stopped;
- all 13 archive entries, the two optional enablement links recorded as absent;
- `services_absent`, `install_paths_absent`, `account_absent` and
  `forwarding_removed` all true;
- `schema_actions: none`, no unrelated running service added, and
  `original_run_passed: false`, `runtime_acceptance: false`.

The state directory holds an intent and a completion for each of the 18 executed steps
(`01`–`04`, `05-anchors`, `06-archive-02`…`12`, `07`, `08`; the absent optional enablement links `archive-00`/`01` have none). The rollback step's
completion is the only large one. Each of the four anchors holds an `owner.json`
bound to manifest `89a9360e…`.

### Independent absence observation (17:27:12 and 17:27:31 UTC)

Two read-only QGA calls that did not use the tool:

| Check | Result |
| --- | --- |
| Boot, host | `d7a1d856…`, `agents-cloud-m0-02`, SMBIOS UUID matches |
| Units | Node, helper, network and restricted CP units all `not-found`. The only `agents-cloud-*` unit file or loaded unit is the object store, still PID 1011 and started 07:44:39 UTC. No unit fragment, drop-in or link for the three installation units remains under `/etc`, `/run`, `/usr/lib` or `/lib` |
| Installation paths | All 13 sources absent, and `/run/agents-cloud-helper` absent |
| Anchors | All four are `root:root` 0700 with no `.creating` name. The archived entry counts match the plan; service-network has 6 because `network-recover` added `rollback.json` and `rolled-back.json`. The archived helper, node and network units hash to `27e54106…`, `9db2e080…` and `a242f3f3…` |
| Account | `agents-cloud`, UID 61002 and GID 61002 resolve to nothing. No 61002 entry in `passwd`, `group`, `shadow`, `gshadow`, `subuid` or `subgid` |
| Processes | PID 19789 absent. No process with UID/GID 61002 or 200000–200099, no firecracker, jailer, node-agent, vmctl or control-plane process, and no executable under the release root, recovery `bin` or work directory. The only command line naming an installation path was the observation shell itself |
| Cgroups | No helper, node, network, restricted CP or firecracker cgroup |
| Forwarding, rules, namespaces | `ip_forward=0`, IPv4 `all` and `default` forwarding 0, IPv6 `all` forwarding 0. No nftables lines, 0 iptables and 0 ip6tables `-A` rules, no network namespaces. Links are `lo` and `enp1s0` only. No mount at or under a source or anchor |
| CP schema `node_smoke_614ebe8acf34` | Present in `agents_cloud_test`, with 317 relations and a catalog column fingerprint `c4228b87…` over 1,181 columns. PostgreSQL has run since 07:44:02 UTC, with no other session on the database. The latest table vacuum or analyze was 13:18:48 UTC, and nothing listens on the restricted CP port 40133. The tool issues no SQL |

Preserved items, hashed in the same observation:

| Item | SHA-256 |
| --- | --- |
| Failed report `result.json` | `8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a` (report tree still 4 entries) |
| Backup dump `attempt-2/schema.dump` | `c3136301395ae547524c52a1a8bd51af064da6fe8c10bc79df13d5b0155eeb1e` (backup tree still 14 entries) |
| Typed receipts `final-typed-receipts-1/receipts.json` | `ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb` |
| Original and proposed helper units | `27e54106…`, `845caf6f…` |
| Recovery `bin/node-agent`, `vmctl`, `control-plane`, `failed-network-terminal` | `3193d51c…`, `6afd6a7f…`, `6a500c2c…`, `1c9e9c26…` |

All of these are `root:root`, single-link and unchanged from the plan's pins.

**Residue outside the tool's scope.** Three root-owned tmpfs entries still carry
the now-unmapped GID 61002:

- `/run/netns` (empty)
- `/run/agents-cloud-helper-network.lock`
- `/run/agents-cloud-fleet-identity.lock`

The first attempt had already recorded them. They are not installation paths and
were left in place. The 1,360 managed-run entries with group `61002` are now
inside the archive with the same dangling GID.

### Parent preservation

- **Before:** 17:25:29 UTC (`0c2e5922…`).
- **After:** 17:27:15 UTC (`e0ee8c13…`).

Both observations show 8 containers, 54 running services, firewall hash
`2d9b4f10afab0d1e019a250450da8215df4f5342c5acdbb8aca8bf4e597713c3` (the same as
the earlier attempts) and lab01 UUID `7d884427-4524-4109-a73b-fc847229a72d`.
`lab-d03-teardown parent-compare` exits 0 with `equal_except_observed_at: true`.

### Witness retirement after the third attempt

Not attempted. Two of the [witness runbook](../runbooks/failed-d03-witness-retirement.md)
preconditions now hold:

- the four absence booleans are true in the apply receipt and the 17:27
  observation (these do not replace the fresh `absence` input below);
- the typed receipts exist (`ce4c1483…`).

The documented root SSH alias for the endpoint exists in the operator SSH
configuration. It was not used. These inputs are still missing:

1. **A private `observation.json` in the planner's strict schema.**
   - `cp_acceptance`: a fresh CP observation that binds the cleanup and peer
     deletion IDs and digests, deleted primary and peer, and zero machine and
     checkpoint holds. The restricted CP is stopped, so this needs a reviewed
     read-only collection method.
   - `absence`: built from a fresh lab02 observation, including
     `controller_qga_pid` 4268, `installation_plan_sha256` and
     `parent_baseline_preserved`.
2. **Root review of these observations**, and the reviewed
   `failed-network-terminal` validator and collector built, pinned and
   deployed.
3. **A fresh endpoint observation in the failed-endpoint schema.** It needs the
   consumed journal at sequence 8249 or later, the ownership lock and the exact
   service PID and start ticks. It must be within five minutes of the lab02
   observation at planning and again at archival.
4. **A separate execution review.** The planner always emits
   `execution_allowed: false` and `requires_separate_execution_review: true`.
   Only after that review may root run `archive_network_d03_witness.py` on the
   endpoint.

**Ordering constraint for step 2.** The absence evidence must be fresh, within
five minutes of planning and archival. M3 reinstalls the same fixed service
identity and installation paths on lab02. Once it does, `services_absent`,
`install_paths_absent` and `account_absent` can no longer be observed as true.
Retire the witness before step 2 installs on lab02, unless the coordinator
explicitly re-scopes retirement.

### Retained state and evidence

Lab-side:

- the four anchors and their archives;
- the state directory, with the manifest, the 18 step intent/completion pairs and `complete.json`;
- both staged binary directories, `teardown-cce1e5637d68/` and `teardown-ddb2bd5bceab/`.

Private operator evidence is under `agents-cloud-network-run-d03ddde7/`:

- `labop-teardown3-presurvey-20261117-1`
- `labop-teardown3-stage-dir-20261117-1`
- `labop-teardown3-stage-verify-20261117-1`
- `labop-teardown3-stage-hash-20261117-1`
- `labop-teardown3-allowlist-20261117-1`
- `labop-teardown3-plan-20261117-1`
- `labop-teardown3-manifest-review-20261117-1`
- `labop-teardown3-apply-20261117-1`
- `labop-teardown3-absence-20261117-1` (output `e7c33b09…`)
- `labop-teardown3-absence-20261117-2` (output `e25121ae…`)
- `labop-teardown3-parent-before-20261117.json`
- `labop-teardown3-parent-after-20261117.json`
- `labop-teardown3-parent-compare-20261117.txt`

The build tree and binaries are under `agents-cloud-tools/d03-teardown-ddb2bd5b/`.
