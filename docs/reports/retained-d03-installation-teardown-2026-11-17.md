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
