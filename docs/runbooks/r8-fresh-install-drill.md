# R8 fresh install drill: a real install and teardown under the new on-host names

**28 December 2026 UTC** · The [transfer check](../reports/r8-release-transfer-2026-12-28.md)
on `b2cde99f3` passed step 1 with a non-executable companion. A wrong
version stopped before permission changes. The authenticated working copy
verified and extracted all 17 files.

**15 December 2026 UTC** · The [sixth Paris run](../reports/r8-fresh-install-drill-2026-12-15-sixth.md)
on `9545c0926` passed the installed sequence through step 11, including
running renewal, stop, deletion, automatic reboot recovery, teardown and
reinstall. Four sweeps had no residual matches. One running journal match
was classified only to the frozen backup family. The [automated step 12
check](../reports/r8-fresh-install-drill-2026-12-15-sixth.md#native-compose-evidence)
passed separately on the same source revision.

**15 December 2026 UTC** · The [fifth Paris run](../reports/r8-fresh-install-drill-2026-12-15-fifth.md)
on `c6b5bf1e0` captured consecutive heartbeats 120.014929 seconds apart.
Step 6 stopped before registration. Teardown, revocation and cleanup passed.

**15 December 2026 UTC** · The [fourth Paris run](../reports/r8-fresh-install-drill-2026-12-15-fourth.md)
on `24b2f59b5` passed image preparation and enrollment. A missed
heartbeat sequence stopped step 6 before capacity registration.
Teardown, revocation and removal of the guest, server and key passed.

**15 December 2026 UTC** · The [third Paris run](../reports/r8-fresh-install-drill-2026-12-15-third.md)
on `208a27134` passed the backup check. Image preparation exited 100.
All three Ubuntu snapshot indexes subsequently returned HTTP 503.
The operator workstation retrieved all three pinned files at 10:41 UTC.
The node was never enrolled. Guest, server and key removal passed.

**15 December 2026 UTC** · The [first Paris run](../reports/r8-fresh-install-drill-2026-12-15.md)
reached Running and renewed qualification. Stop stayed pending after VMM exit.
The [second run](../reports/r8-fresh-install-drill-2026-12-15-second.md)
failed during artifact preparation before launch. Stop of the already
stopped machine, deletion, teardown and revocation passed. Both rentals
and temporary keys were removed. Those runs left running stop and reboot open.

**14 December 2026 UTC** · [The fourth Paris rehearsal](../reports/r8-fresh-install-drill-2026-12-14-fourth.md)
passed step 5 on `52ecfca9c`. Both source disk checks passed. The heartbeat
expired before step 6 could register capacity. The node was revoked and
the installation was torn down. The helper exited with a recovery error.

**14 December 2026** · [The third Paris rehearsal](../reports/r8-fresh-install-drill-2026-12-14-third.md)
failed at step 5 on `d59f16339`. IPv6 denial passed. The runtime could
not verify that both source images were unchanged. Later checks matched
both digests. The cause remains unresolved. Teardown and revocation passed.
Steps 6–9 and 12 did not run.

**14 December 2026** · [The second Paris rehearsal](../reports/r8-fresh-install-drill-2026-12-14-second.md)
failed at step 5 on `ce6daa1ff`. The IPv6 measurement completed without
verifying denial. Teardown and revocation passed. Steps 6–9 did not run.

**14 December 2026** · [The Paris rehearsal](../reports/r8-fresh-install-drill-2026-12-14.md)
confirmed the helper readiness fix. Step 5 failed during qualification
after enrollment. No workload ran.

**13 December 2026** · [The fourth drill](../reports/r8-fresh-install-drill-2026-12-13.md)
passed the R8 install through revocation on `eb20ab604`. The report also
covers a separate post-resume snapshot failure outside the R8 steps.

The first drill (10 and 11 December 2026,
[report](../reports/r8-fresh-install-drill-2026-12-10.md)) was FAIL: the node steps failed on a
product bug (P1), and the teardown tool refused twice (P2, P3). The second drill (11 December 2026,
[report](../reports/r8-fresh-install-drill-2026-12-11.md)) ran this page on a release with the
fixes and **passed** every step as written, with clean sweeps; its runbook findings are applied
below. A third run (11 December 2026, [P4 confirmation](../reports/r8-p4-confirmation-2026-12-11.md))
ran this page on a release with #1044 and **passed**: step 10 reached plan, check, apply, verify
and the reinstall on an enrolled node that had qualified and run a machine. In all three runs no
old on-host name was found. This page credits no register row and changes no task status.

**The release under test must contain these PRs.** Check the commit before step 1
(`git merge-base --is-ancestor <sha> HEAD` for each merge commit):

| PR | What it fixes | Without it |
|---|---|---|
| [#1034](https://github.com/Shapehost/shapebox/pull/1034) (merged) | the `shapebox-*` document kinds (teardown plan, decision, anchor and receipt; diagnostics format) | steps 9 and 10 see `agents-cloud-*` kinds, and a decision record with the new kind is refused |
| [#1037](https://github.com/Shapehost/shapebox/pull/1037) (merged, CKP-119) | P2: a never-enrolled install whose helper created `workspace/qualification` can be torn down | a failed install with a smoke profile is `planned_not_applicable` |
| [#1038](https://github.com/Shapehost/shapebox/pull/1038) (merged, INS-42) | P1: the node unit no longer sets `RestrictSUIDSGID=yes`, which made every `openat2` fail with `ENOSYS` | the node agent cannot start, and `service-apply` fails |
| [#1040](https://github.com/Shapehost/shapebox/pull/1040) (merged, INS-43) | P3: the install plan records the boot ID and the data filesystem's UUID, so the mount ID is compared only within one boot | after the reboot of step 8, `teardown-plan` is refused with `host_changed` |
| [#1044](https://github.com/Shapehost/shapebox/pull/1044) (merged, CKP-120) | P4: an enrolled node that qualified or ran a machine is attributed without an inventory request (`drain_verified_retained`), so step 10 reaches apply, verify and the reinstall | step 10 ends at `inventory_request_required` on the workspace, and a reinstall is refused (the pre-fix case in step 10) |

Do not run the drill on a release that lacks one of them. Do not stand in for a fix with a
drop-in or another hand change: the first drill's pass B did that with approval, and its results
are not product state.

The [rename plan](../design/rename-shapebox.md) (§6 row R8, §7 "a missed on-host
name splits the install") requires one real fresh install and teardown on a lab
host before the rename release is called done. Unit tests and the residue guard
(`internal/docscheck/onhost_names_test.go`) read the repository. Only a real host
shows a name that the product builds at run time, or one that an installed file
carries.

**The drill answers one question:** after a fresh install, a running workload, a
reboot and a teardown, does anything on the host still carry a pre-rename name
that is not on the short list in [the frozen identifiers](#frozen-identifiers)?

## Window and host

- **Window: about 3 h hands-on. Linux must stay up for about 4 h** (margin for one
  retry of the node apply). The lab host is dual-boot, so agree the window with
  the owner first and say how long Linux must stay up.
- **Target:** a fresh, disposable Ubuntu 24.04 amd64 VM with KVM (nested, for
  example `host-passthrough`), cgroup v2 and an XFS data filesystem on **its own
  mount** at `/var/lib/shapebox`, root-owned, mode `0700`. Preflight must be able
  to read the data filesystem's XFS UUID (#1040); if it cannot, preflight is
  `Blocked` with `storage.uuid`. Nothing pre-rename may ever
  have been installed on it. Do not reuse an existing lab VM image. The first
  drill used 8 vCPU, 12 GiB RAM, a 40 GiB OS disk and a separate 40 GiB data disk
  (XFS with `reflink=1`, mounted with `prjquota`).
- **Hostname: neutral, with no old name in it.** This page uses `drill-node-01`;
  any neutral name works (the first drill used `shapebox-drill-01`). Replace it
  everywhere below if you choose another. A hostname that holds an old name
  appears in the journal, in receipts and in the teardown plan, and hides real
  findings in the sweep. Set it before step 2:

  ```sh
  hostnamectl set-hostname drill-node-01
  ```

- **Update and reboot before step 2.** A fresh cloud image has pending updates.
  Once they are installed, `/var/run/reboot-required` exists, node preflight
  answers `NeedsReboot` (`kernel.reboot_required`) and `service-plan` refuses
  ([install](../operator/install.md)). Install every package this page needs
  (`postgresql-16`, `bpftrace`, `python3`) in the same pass. Stop automatic
  upgrades for the drill too: `unattended-upgrades` can install a package
  during the window and create `/var/run/reboot-required` again. Then reboot:

  ```sh
  apt-get update && apt-get -y full-upgrade && apt-get install -y postgresql-16 bpftrace python3
  systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer
  systemctl reboot
  # after the reboot:
  test ! -e /var/run/reboot-required && echo no-reboot-required
  ```

  Run the `test` line again before step 5 and before step 8. If the file is
  back, record it and reboot before going on.

- Steps 1 and 12 run off the VM and are outside the Linux window.
- Run every on-host command as root. Keep one evidence directory:

  ```sh
  install -d -m 0700 /root/drill
  D=/root/drill
  ```

- **Lab host.** Record the free space on the lab host's `/` in GiB before the VM
  is created and after it is deleted (`df -BG /`). Create nothing on the lab host
  but the VM, its disks, its seed image and its key, and remove all of them at
  the end (step 13). Do not touch any other lab VM.

Stop and record a finding when a step does not give its expected result. Do not
repair the host by hand to get past a step: an unexpected state is the result
of the drill. **Never change, move or delete workspace content**
(`/var/lib/shapebox/workspace`), not even to make a teardown plan applicable.
Only this page's sweeps and content checks read it.

## Inputs to prepare before the window

For the pinned December Ubuntu builder, check the three InRelease files
from the operator host before renting hardware. Run from the checkout root
with Python 3 and curl 8.4 or newer.

```sh
python3 -B scripts/lab/r8_snapshot_check.py
```

Expect three `matched` values and exit zero. The [check](../../scripts/lab/r8_snapshot_check.py)
uses bounded HTTPS requests without redirects and compares sizes and
SHA-256 against the reviewed snapshot pins. Defer a paid run on failure.
A match only establishes index availability from this host at check time.
Keep the guest's signed APT verification and package checks. During the
build, use the [stage reporter](../reports/r8-guest-build-stage-2026-12-15.md)
before the temporary filesystem disappears. Preserve the original status.

| Input | Source | Note |
|---|---|---|
| A format-4 release built from the commit under test | step 1 | Lab test key only |
| Control-plane configuration, TLS files and database URLs | [install §2](../operator/install.md#2-control-plane), [role split](../operator/audit.md#database-role-split) | Paths under `/etc/shapebox` |
| Backup schedule, wrapping key and verify role | [backup schedule](control-plane-backup-schedule.md) | Paths under `/etc/shapebox` |
| Node service configuration with `enable_service: true`, `auto_qualification: true` and a restricted-network smoke profile | [split-service install](service-install.md), [runtime installation](../runtime-installation.md) | `enable_service: true` is needed for step 8 |
| Kernel, root filesystem, Firecracker and jailer for the smoke profile and one Linux template | [Linux user workflow §3](linux-user-workflow.md#3-bind-the-desktop-profile-and-make-it-available) | **Give every input file a neutral name.** A kernel or image file whose name holds an old name is a self-inflicted sweep finding. Keep the root and data images on the data filesystem (the second drill used `/var/lib/shapebox/drill-inputs`, root-owned `0755`): the helper reflinks them into each jail, which works only within one XFS filesystem |
| Policy, capacity, quota and template JSON | `examples/linux-onboarding/` | |

Build the [offline failure summary](../../scripts/lab/r8-failure-summary/main.go)
from the same checkout as the release, on the build host. Record its hash,
stage it separately in the guest at `/root/drill/r8-failure-summary` with
mode `0700` and check its hash there before use. This lab tool stays outside
the signed release. Use a new private directory outside the checkout
so the release builder still sees a clean tree.

```sh
summary_dir=$(mktemp -d /tmp/r8-summary.XXXXXXXX) || exit 1
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$summary_dir/r8-failure-summary" ./scripts/lab/r8-failure-summary
shasum -a 256 "$summary_dir/r8-failure-summary"
```

The guest image itself still carries guest-side names (rename slice R9, at the
next image rebuild). They are inside the image, not on the host. They reach the
host only as text in the guest console tail (step 9). An image built by the
current builder writes three of them there: the guest hostname and two guest
unit descriptions (see the table below). The first drill built its root and data
images from the release's `bin/guest-agent` with a reduction of
`scripts/lab/build-linux-rootfs.sh` ([`guest-image-build.sh`](../reports/evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh)),
named `linux-root.ext4` and `linux-data.ext4`. The snapshot mirror can answer
`503` for a package; the script retries.

## Frozen identifiers

These are the only pre-rename names that may appear, and only as **content**:
inside a binary, a backup or receipt file, or guest console text. None of them
may appear as a file, directory, unit, account, cgroup, interface, namespace or
table name on the host.

| Identifier | Where it may appear | Why it stays |
|---|---|---|
| `agents-cloud/<name>/vN` and `agents-cloud/<group>/<name>/vN` | Inside the binaries | Hashed and signed domain separators (plan §4.3.3, Q5) |
| `agents-cloud-control-plane-backup-v1`, `-keys-v1`, `-backup-sealed-v1`, `-restore-receipt-v1`, `-restore-receipt-v2`, `-custody-identity-v1`, `-backup-verification-v1`, `-backup-status-v1` | The `format` field of backup, key and receipt files under `/var/lib/shapebox-backup` | Backup format tags (plan §4.4) |
| `agents-cloud-reboot-fence-v1`, `-v2`, `agents-cloud-reboot-root-v1`, `agents-cloud-reboot-collection-result-v1`, `agents-cloud-host-stack-v1`, `agents-cloud-wrapping-key-id`, `agents-cloud-preview-origin-v1` | Inside the binaries | Hashed separators of another shape (plan §4.3.3) |
| `agents-cloud-pty.slice`, `agents-cloud-pty-<32 hex>.scope`, `agents.slice/agents-cloud.slice` | Guest console text | Guest side, R9 |
| `/etc/agents-cloud` (in the guest) | Guest console text | Guest side, R9 |
| `.agents-cloud-file`, `.agents-cloud-file-stream`, `.agents-cloud-file-stream-quarantine`, `.agents-cloud-<id>.tmp`, `.agents-cloud-rebind-resolv`, `/run/agents-cloud-file-stream-identity` | Guest console text | Guest side, R9 |
| `agents-cloud bootstrap refused boot` | Guest console text | Guest side, R9 |
| `agents-cloud-linux` (the guest hostname: login prompt, `Hostname set to <agents-cloud-linux>`), `Agents Cloud Linux guest control` and `Agents Cloud guest file streaming` (guest unit descriptions) | Guest console text | Guest side, R9: written by the guest image the current builder makes, and renamed at the next image rebuild ([rename plan](../design/rename-shapebox.md) row R9). Seen in the first drill's console tail (finding RB4) |

The source of this list is the rename plan (§4.3.3, §4.4, §4.5),
`internal/docscheck/frozen_format_ids_test.go` and the first drill's console
tail. If the drill meets a name that is not in the table, it is a finding, even
when it looks harmless.

The teardown and diagnostics document kinds are not in the table: since #1034
they are `shapebox-node-teardown-{plan,decision,anchor,receipt}` and
`shapebox-diagnostics/v1`. An `agents-cloud-*` kind means the release lacks
#1034.

The sweep removes exactly these identifiers from each line and then looks for
what is left. Write the filter once:

```sh
cat > "$D/frozen.sed" <<'EOF'
s#agents-cloud/[a-z0-9-]+(/[a-z0-9-]+)?/v[0-9]+##g
s#agents-cloud-control-plane-(backup-sealed|backup-verification|backup-status|backup|keys|restore-receipt|custody-identity)-v[0-9]+##g
s#agents-cloud-reboot-(fence|root|collection-result)-v[0-9]+##g
s#agents-cloud-host-stack-v1##g
s#agents-cloud-wrapping-key-id##g
s#agents-cloud-preview-origin-v1##g
s#agents-cloud-pty(\.slice|-[0-9a-f]{32}\.scope)##g
s#agents\.slice/agents-cloud\.slice##g
s#/run/agents-cloud-file-stream-identity##g
s#\.agents-cloud-file(-stream(-quarantine)?)?##g
s#\.agents-cloud-[0-9A-Za-z-]+\.tmp##g
s#\.agents-cloud-rebind-resolv##g
s#/etc/agents-cloud##g
s#agents-cloud bootstrap refused boot##g
s#(^|[<[:space:]])agents-cloud-linux([>[:space:]]|$)#\1\2#g
s#Agents[[:space:]]Cloud[[:space:]]Linux[[:space:]]guest[[:space:]]control##g
s#Agents[[:space:]]Cloud[[:space:]]guest[[:space:]]file[[:space:]]streaming##g
EOF
r8_matches() { grep -aiE 'agents[-_ ]?cloud' || [[ $? == 1 ]]; }
old_names() ( set -o pipefail; sed -E -f "$D/frozen.sed" | r8_matches )
```

The hostname line removes `agents-cloud-linux` only as a whole word: at the
start or end of a line, between spaces, or inside `<…>` (`Hostname set to
<agents-cloud-linux>`, the login prompt). A host-side name that starts with it,
such as `agents-cloud-linux-rootfs.ext4` or an `agents-cloud-linux-image-….service`
unit, stays visible and is a finding. The last two `frozen.sed` lines are the
guest unit descriptions of the table,
with each space written as `[[:space:]]`; they match the console text the same
way.

`old_names` reads text and prints the lines that still hold an old name once
the frozen identifiers are gone. **Its output must be empty** wherever this page
uses it.

## The sweep

Steps 2, 7, 8 and 11 run this block: on the clean host, while a machine is
running, after the reboot and after the teardown. `find / -xdev` alone is not enough: it skips `/run`,
`/sys/fs/cgroup` and the separately mounted data filesystem, which is where the
product creates most of its names. The loop below walks every mounted
filesystem except the kernel's own pseudo-filesystems.

```bash
sweep() {  # sweep <label>
  case "$1" in baseline|running|rebooted|failed-install|torn-down) ;; *) return 1 ;; esac
  local target="$D/sweep-$1"
  [[ ! -e "$target" && ! -L "$target" ]] || return 1
  PRIVATE_MATCHES=$(mktemp "$D/.journal-matches-$1.XXXXXXXX") || return 1
  (
    umask 077
    set -o pipefail
    export LC_ALL=C
    out=$(mktemp -d "$D/.collect-$1.XXXXXXXX") || exit 1
    findmnt -rn -o TARGET,FSTYPE | awk '$2 !~ /^(proc|sysfs|devpts|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|mqueue|hugetlbfs|autofs|binfmt_misc|efivarfs|nsfs)$/ {print $1}' > "$out/mounts.txt" || exit 1
    while read -r m; do
      find "$m" -xdev \( -iname '*agents[-_]cloud*' -o -iname '*agentscloud*' \) -print || exit 1
    done < "$out/mounts.txt" > "$out/names.txt" 2>"$out/find-errors.txt" || exit 1
    {
      systemctl list-units --all --no-legend --no-pager &&
      systemctl list-unit-files --no-legend --no-pager
    } | r8_matches > "$out/units.txt" || exit 1
    {
      getent passwd && getent group &&
      ip -d link show &&
      ip netns list &&
      nft list ruleset &&
      ps -eo pid,user,cgroup:80,args &&
      ss -Hxl
    } | r8_matches > "$out/kernel-objects.txt" || exit 1
    pids=$(pgrep -f 'shapebox|node-agent|control-plane|firecracker|jailer' || [[ $? == 1 ]]) || exit 1
    for p in $pids; do
      tr '\0' '\n' < "/proc/$p/environ" |
        { grep -aiE '^agents_|agents[-_ ]?cloud' || [[ $? == 1 ]]; } |
        sed "s/^/pid $p: /" || exit 1
    done > "$out/environment.txt" || exit 1
    journalctl -b --no-pager -o cat | r8_matches >"$PRIVATE_MATCHES" || exit 1
    awk 'END {print NR}' <"$PRIVATE_MATCHES" >"$out/journal-unfiltered-count.txt" || exit 1
    sed -E -f "$D/frozen.sed" "$PRIVATE_MATCHES" | r8_matches >"$out/journal.txt" || exit 1
    # Keep only the rule 2 identifiers and multiplicities in the summary.
    { grep -aEo 'agents-cloud-control-plane-(backup-sealed|backup-verification|backup-status|backup|keys|restore-receipt|custody-identity)-v[0-9]+' "$PRIVATE_MATCHES" || [[ $? == 1 ]]; } |
      sort | uniq -c >"$PRIVATE_MATCHES.counts" || exit 1
    ip netns list | while read -r ns rest; do
      ip netns exec "$ns" sh -c 'ip -d link show && nft list ruleset' |
        sed "s/^/$ns: /" || exit 1
    done | r8_matches > "$out/netns-objects.txt" || exit 1
    wc -l "$out"/names.txt "$out"/units.txt "$out"/kernel-objects.txt "$out"/environment.txt "$out"/journal.txt "$out"/netns-objects.txt || exit 1
    printf 'journal unfiltered count: '
    cat "$out/journal-unfiltered-count.txt" || exit 1
    cat "$PRIVATE_MATCHES.counts" || exit 1
    printf 'find errors: '
    wc -l <"$out/find-errors.txt" || exit 1
    for required in / /run /sys/fs/cgroup /var/lib/shapebox; do
      hits=$(grep -Fxc "$required" "$out/mounts.txt") || exit 1
      [[ "$hits" == 1 ]] || exit 1
    done
    echo 4
    mv "$out" "$target"
  )
}
```

Use Bash in an exclusively controlled drill directory. Check the return
status before reading the counts. Stop on any failure, including a process
that disappeared during environment capture. Only a completed collection
moves into `sweep-<label>`. Preserve partial evidence privately. A successful
collection can still contain findings.

Expected: every `wc` count is 0, no `find` error, and the last line is `4`:
`mounts.txt` lists `/`, `/run`, `/sys/fs/cgroup` and the data mount. If the data
mount is not in `mounts.txt`, the host does not match this page: stop.

The netns loop looks inside each machine's network namespace (links and nft
tables), where the host's `ip` and `nft` do not see. Its commands exit at once,
so they do not hold a namespace open. The unfiltered journal count is for the
report only: it counts frozen tags too (in the first drill, the backup job's
status line with `agents-cloud-control-plane-backup-status-v1`). The check is
`journal.txt`, which must be empty.

Keep `D=/root/drill`, the `frozen.sed` block, `r8_matches`, `old_names` and `sweep` in one
file, `/root/drill/lib.sh`, and run `. /root/drill/lib.sh` after every login and
after the reboot of step 8 (the first drill's
[`lib.sh`](../reports/evidence/r8-fresh-install-drill-2026-12-10/lib.sh) is that
file before the RB4 lines were added).

`environment.txt` prints variable **names and values** of the product's
processes that match. It is expected to be empty. If it is not, read it before
copying it into the report: do not publish a secret.

## Steps

### 1. Release (20 min, off the VM)

Build from the merge commit under test, on a clean checkout, with the lab test
key. Use Go 1.27.3. Replace `/ABSOLUTE/NEW` with a fresh, owner-only
directory outside the checkout. Use a private working copy for verification
and keep the retained build unchanged.

```sh
set -eu
go build -o /ABSOLUTE/NEW/release-build ./cmd/release-build
/ABSOLUTE/NEW/release-build --repository . --output /ABSOLUTE/NEW/out \
  --version v0.0.0-drill.1 --signing-key-file /ABSOLUTE/PRIVATE/lab-test-key.pem
openssl pkey -in /ABSOLUTE/PRIVATE/lab-test-key.pem -pubout -out /ABSOLUTE/NEW/publisher.pem
```

Verify it the way an operator would ([install §1](../operator/install.md#1-verify-the-signed-release)).
Every input path must be **absolute**: both verifiers refuse a relative `--manifest`,
`--signature`, `--companion` or `--archive` (`Release bootstrap verification failed; no artifact
executed.` and `invalid release artifact`; [signed release archives](../signed-release-archives.md)),
even when the files are in the current directory. The second drill hit this.

A transfer may leave the companion with mode `0600`. Run the following
block as one script. A failed bootstrap must stop the script before any
permission change or execution. After authentication, give only the owner
execute permission on the verified copy if needed. Keep other writers
out of the directory through extraction.

```sh
set -eu
O=/ABSOLUTE/NEW/out
B=shapebox-v0.0.0-drill.1-linux-amd64
cd "$O"
python3 -IB /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap-v4.py --openssl /usr/bin/openssl \
  --trusted-key /ABSOLUTE/NEW/publisher.pem \
  --manifest "$O/$B.manifest.json" --signature "$O/$B.manifest.sig" \
  --companion "$O/$B.shapebox" --version v0.0.0-drill.1
if [ ! -x "$O/$B.shapebox" ]; then
  chmod u+x "$O/$B.shapebox"
fi
"$O/$B.shapebox" release verify \
  --manifest "$O/$B.manifest.json" --signature "$O/$B.manifest.sig" --archive "$O/$B.tar.gz" \
  --trusted-key /ABSOLUTE/NEW/publisher.pem --version v0.0.0-drill.1 --os linux --arch amd64
"$O/$B.shapebox" release extract \
  --manifest "$O/$B.manifest.json" --signature "$O/$B.manifest.sig" --archive "$O/$B.tar.gz" \
  --trusted-key /ABSOLUTE/NEW/publisher.pem --version v0.0.0-drill.1 --os linux --arch amd64 \
  --destination /ABSOLUTE/NEW/release
```

Check the names in the signed manifest and the extracted tree. The check
accepts grep status 1 for an empty result and fails on matches or read errors.

```sh
set -eu
manifest=/ABSOLUTE/NEW/out/shapebox-v0.0.0-drill.1-linux-amd64.manifest.json
release=/ABSOLUTE/NEW/release
require_no_old_names() {
  if grep "$@"; then
    echo 'Found a pre-rename name' >&2
    exit 1
  else
    status=$?
    [ "$status" -eq 1 ] || exit "$status"
  fi
}
names=$(grep -o '"share/[^"]*"' "$manifest")
printf '%s\n' "$names" | LC_ALL=C sort
require_no_old_names -ciE 'agents[-_ ]?cloud' "$manifest"
old=$(find "$release" -iname '*agents[-_]cloud*' -print -quit)
if [ -n "$old" ]; then
  printf '%s\n' "$old" >&2
  exit 1
fi
require_no_old_names -rIiE 'agents[-_ ]?cloud' "$release/share" "$release/LICENSE" "$release/NOTICE"
```

Expected: the manifest lists `share/systemd/shapebox-control-plane.service`,
`share/systemd/shapebox-control-plane-backup.service`,
`share/systemd/shapebox-control-plane-backup.timer` and
`share/sysusers.d/shapebox-control-plane.conf`; the count is `0`; `find` and the
last `grep` print nothing.

#### Compare the transfer before installation

For the 17-file format-4 drill, retain the full reviewed Git commit
(`REV`) and SHA-256 of the authenticated manifest (`MANIFEST_SHA256`)
independently of the transfer. From the trusted checkout on the build
side, check the exact tree to be copied. Use a protected directory without
other writers. Use absolute paths and run as the owner of the extraction
and the separate single-link manifest. This compares bytes and modes
without executing any received file. It requires the preceding signature
and archive verification.

```sh
python3 -IB /TRUSTED/CHECKOUT/scripts/lab/release_n_received.py --tree /ABSOLUTE/NEW/release \
  --manifest "$O/$B.manifest.json" --manifest-sha256 "$MANIFEST_SHA256" --rev "$REV"
```

Require exit zero, 17 files and matching revision, version, manifest and
archive digests. Preserve the receipt. For the transfer comparison, use
a protected reference copy on isolated Linux. Run this same check there
as root with a root-owned copy of the authenticated manifest. Require
`root:root` throughout the reference and destination trees. Keep the checkout off the drill
VM. Copy the reference to a fresh `/root/release` on the VM, preserving
modes. Keep both trees free of other writers through the comparison.

Run this Bash block on each Linux side with `TREE` set to the absolute,
physical path of its root-owned copy without a trailing slash. On the VM
set `TREE=/root/release`. Use matching GNU tar versions. This normalizes
timestamps and traversal order while keeping file names, content, types
and permissions. The transfer digest is separate from the archive digest.

```bash
(
set -eu -o pipefail
export LC_ALL=C
unset TAR_OPTIONS
cd -P -- "$TREE"
test "$(pwd -P)" = "$TREE"
bad=$(find . \( ! -uid 0 -o ! -gid 0 -o \( ! -type d ! -type f \) -o \( -type f ! -links 1 \) \) -print -quit)
test -z "$bad"
tar --sort=name --format=gnu --mtime=@0 --numeric-owner -cf - . | sha256sum
)
```

Require a successful exit on both sides and equal SHA-256 values before
using any files in step 3. Record both results. Stop on mismatch and
investigate before retrying with a fresh copy. The comparison does not
cover extended attributes or later changes. See the [isolated copy
rehearsal](../reports/format4-rebuild-2026-12-14.md#received-release-copy).

### 2. Clean-host baseline (5 min)

```sh
hostname
systemctl list-unit-files --no-legend --no-pager | grep -iE 'agents[-_ ]?cloud|shapebox'
getent passwd | grep -iE 'agents[-_ ]?cloud|shapebox'
getent group  | grep -iE 'agents[-_ ]?cloud|shapebox'
ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox* 2>/dev/null
sweep baseline
```

Expected: `drill-node-01`; the unit-file `grep` prints only
`var-lib-shapebox.mount` (`generated`, the data filesystem's mount unit); the
two `getent` greps print nothing; `ls` prints only `/var/lib/shapebox`, the data
mount you made; the sweep counts are 0. Any other hit means the VM is not fresh:
stop and rebuild it.

### 3. Control plane (30 min)

Install PostgreSQL 16 and create the roles and the database exactly as
[the role split](../operator/audit.md#database-role-split) shows: roles
`shapebox_owner` and `shapebox_cp`, database `shapebox`.

PostgreSQL 16 was installed before step 2. Give `systemd-sysusers` the
**absolute** path: with a relative argument it searches the system `sysusers.d`
directories, prints `Failed to open …, ignoring`, exits 1 and creates nothing
([install](../operator/install.md#control-plane-service-unit)).

```sh
cd /root/release
systemd-sysusers /root/release/share/sysusers.d/shapebox-control-plane.conf
id shapebox-cp
getent passwd shapebox-cp
install -d -o root -g root -m 0755 /opt/shapebox/bin
install -o root -g root -m 0755 bin/control-plane bin/control-plane-recovery bin/shapebox /opt/shapebox/bin/
```

Expected: `uid=61003(shapebox-cp) gid=61003(shapebox-cp)` and the GECOS field
`Shapebox control plane`.

Write `/etc/shapebox/control-plane.json` and the files it names as
[install §2](../operator/install.md#2-control-plane) describes, with
`database_runtime_role: "shapebox_cp"`, a `metrics.listen` on loopback and the
node CA from `shapebox node-ca-init`. Then:

```sh
/opt/shapebox/bin/shapebox db migrate --config /etc/shapebox/control-plane.json
install -o root -g root -m 0644 share/systemd/shapebox-control-plane.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/shapebox-control-plane.service
install -d -m 0755 /etc/systemd/system/shapebox-control-plane.service.d
printf '[Service]\nEnvironment=SHAPEBOX_LOG_FORMAT=json\n' > /etc/systemd/system/shapebox-control-plane.service.d/log-format.conf
systemctl daemon-reload
systemctl enable --now shapebox-control-plane.service
systemctl show -p Description -p User -p ActiveState shapebox-control-plane.service
journalctl -u shapebox-control-plane.service -b --no-pager -o cat | head -20
```

Expected: `Description=Shapebox control plane`, `User=shapebox-cp`,
`ActiveState=active`; the journal holds `Shapebox control plane is serving`.
That banner is a plain line by design (`cmd/control-plane/main.go:380`); the
`slog` records around it are JSON objects.

Check the metric names on the `metrics.listen` address of the configuration:

```sh
curl -s http://127.0.0.1:METRICS_PORT/metrics | grep -c '^shapebox_'
curl -s http://127.0.0.1:METRICS_PORT/metrics | grep -ciE 'agents[-_ ]?cloud'
```

Expected: a positive count, then `0`.

Issue the bootstrap token and create the administrator in the browser as
[install §2](../operator/install.md#2-control-plane) describes
(`shapebox bootstrap --config /etc/shapebox/control-plane.json --token-file NEW_FILE`,
run as the account that owns the configuration's secret files, `shapebox-cp`).
The VM has no browser: the first drill sent the form's one `POST /v1/bootstrap`
from the VM to the same origin, then logged the CLI in there. Record which way
you used.

### 4. Scheduled backup (15 min)

Prepare `/etc/shapebox/backup.json`, the wrapping key and the verify role as
the [backup schedule](control-plane-backup-schedule.md) describes. Add a test
off-site hook that records the **names** of its environment variables:

```sh
install -d -m 0755 /usr/local/libexec
cat > /usr/local/libexec/shapebox-backup-offsite <<'EOF'
#!/bin/sh
env | cut -d= -f1 | sort > /var/lib/shapebox-backup-metrics/offsite-env-names.txt
EOF
chmod 0755 /usr/local/libexec/shapebox-backup-offsite
```

and name it in `backup.json`:
`"offsite": {"command": "/usr/local/libexec/shapebox-backup-offsite", "timeout": "30m"}`.

```sh
cd /root/release
install -m 0644 share/systemd/shapebox-control-plane-backup.service /etc/systemd/system/
install -m 0644 share/systemd/shapebox-control-plane-backup.timer /etc/systemd/system/
install -d -o shapebox-cp -g shapebox-cp -m 0755 /var/lib/shapebox-backup-metrics
systemctl daemon-reload
systemctl enable --now shapebox-control-plane-backup.timer
systemctl start shapebox-control-plane-backup.service
journalctl -u shapebox-control-plane-backup.service -n 50 --no-pager
sudo -u shapebox-cp cat /var/lib/shapebox-backup/status.json
ls /var/lib/shapebox-backup-metrics/
cat /var/lib/shapebox-backup-metrics/offsite-env-names.txt
```

The hook writes beside the metrics file because that directory is the only
other path the unit may write (`ReadWritePaths=`), and the backup entry itself
must hold nothing but the backup.

Expected: `"success": true` in `status.json`; the metrics directory holds
`shapebox_backup.prom`; the hook's file lists `SHAPEBOX_BACKUP_ENTRY`,
`SHAPEBOX_BACKUP_NAME`, `SHAPEBOX_BACKUP_RECORD` and `SHAPEBOX_BACKUP_SEALED`
beside `PATH`, `LANG` and `LC_ALL`, and no other name that holds `BACKUP`.

`status.json` and the backup record carry `agents-cloud-control-plane-…-v1`
format tags. They are frozen (see the table). Check that nothing else is there:

```sh
grep -rIihE 'agents[-_ ]?cloud' /var/lib/shapebox-backup /var/lib/shapebox-backup-metrics | old_names
```

Expected: no output.

#### Check the backup evidence before cleanup

A successful local backup can leave a failed hook and an old names file.
Check the service exit and compare `started_at` with the drill's actual
start time independently. After the job finishes, copy the following
four files into a new private directory on the review computer. Use the entry named by this run's status. Do not copy
the backup itself, keys, configuration or environment values.

- `/var/lib/shapebox-backup/status.json`
- `/var/lib/shapebox-backup/<entry>/verification.json`
- `/var/lib/shapebox-backup-metrics/shapebox_backup.prom`
- `/var/lib/shapebox-backup-metrics/offsite-env-names.txt`

Use an absolute physical path without symlinks. The reviewer must own
the directory (0700) and all four regular files (0600 or 0400, single
link, at most 64 KiB each). Keep only these files and exclude writers.
From the trusted checkout run

```sh
python3 -IB scripts/lab/r8_backup_evidence.py "$BACKUP_COPY"
```

Record the exit and fixed message. On refusal, check the original files
and command results privately before proceeding. Never publish the copies.
The [offline check](../reports/r8-backup-evidence-2026-12-14.md) compares
the sealed entry record, scratch cleanup, hook result, selected metrics
and variable names. An internally consistent older set or a reused list
of identical names cannot be dated by this check alone. The local clock
must preserve the order of the backup and hook events. PostgreSQL may
use a separate clock. The check compares the snapshot timestamp across
records and metrics without assuming it falls between host events.
The local hook does not establish an offsite copy.

### 5. Node install and qualification (40 min)

Provision the account and check the data directory. The installer checks the
account and never creates it.

```sh
groupadd --gid 61002 shapebox
useradd --uid 61002 --gid 61002 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin shapebox
getent passwd shapebox
findmnt -no SOURCE,FSTYPE,TARGET --target /var/lib/shapebox
```

Expected: `shapebox:x:61002:61002::/nonexistent:/usr/sbin/nologin`, and an `xfs`
filesystem mounted for the data directory.

Issue the enrollment ticket and put the node inputs in place as the
[Linux user workflow §2](linux-user-workflow.md#2-enroll-and-install-the-node)
describes (`shapebox user enrollment-ticket … --pool lab --request enroll-drill-1
--ttl-seconds 600 --output NEW_FILE`).

**Before the plan, start two observers** and leave them running until step 7.
The first records every nftables table that appears in the host's network
namespace:

```sh
nohup setsid sh -c 'echo $$ > /root/drill/nft-monitor.pid; exec nft monitor tables' \
  > "$D/nft-monitor-host.log" 2>&1 < /dev/null &
```

Both observers must outlive the login session, so they run under `nohup` and
`setsid`, with standard input closed. A plain background job dies when the SSH
session that started it closes. `setsid` can fork, so `$!` is not the
observer's PID: the inner shell writes its own PID, then `exec` replaces it with
the observer.

The deny probe's own table, `inet shapebox_probe`, is **not** created in the
host's namespace. The helper creates it in the VM's network namespace
(`ac-qualification-<id>` or `ac-smoke-<id>`) for the deny phase only and removes
it right after (`internal/hostruntime/network_deny_probe_linux.go`).
`nft monitor` and `nft list tables` on the host never show it. Do **not** run a
long-lived command inside that namespace (`ip netns exec … nft monitor`): a
process there keeps the namespace alive and can make the helper's cleanup fail
closed. The second observer records the helper's own `nft` command lines
instead, from outside the namespace:

```sh
cat > "$D/nft-exec.bt" <<'EOF'
tracepoint:syscalls:sys_enter_execve /str(args->filename) == "/usr/sbin/nft"/ { time("%H:%M:%S "); join(args->argv); }
EOF
nohup setsid sh -c 'echo $$ > /root/drill/nft-exec.pid; exec bpftrace /root/drill/nft-exec.bt' \
  > "$D/nft-exec.log" 2>&1 < /dev/null &
sleep 5; ps -o pid=,args= -p "$(cat "$D/nft-monitor.pid")" -p "$(cat "$D/nft-exec.pid")"
```

Expected: both observers are listed (`bpftrace` was installed before step 2),
and `nft-exec.log` starts with `Attaching 1 probe...`.

Plan, review and apply:

```sh
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json \
  --output /root/service-plan.json
grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["snapshot"]; print(bool(s.get("boot_id")), bool(s.get("filesystem_uuid")))' /root/service-plan.json
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan.json
```

Expected: the count is `0`; `True True` (the plan records the boot ID and the
data filesystem's UUID, #1040; `False` means the release lacks #1040: stop before
the apply); apply ends without an error. Keep `/root/service-plan.json`: the
teardown needs it. If `service-plan` refuses with `NeedsReboot`, the host was
not rebooted after its updates, or a package was installed since (check that
automatic upgrades are off): reboot and plan again (this is not a finding).

**If apply fails, the node steps end here.** With
`service not verified active under owned unit` and
`node agent failed: openat2 /var/lib/shapebox-node/lock: function not implemented`
in `journalctl -u shapebox-node.service`, the release lacks #1038 (P1); any other
cause is a new finding. Record the unit state and the journal, run
`sweep failed-install`, and stop the two observers as in step 7. Do not add a
drop-in or change a unit. Leave the units as they are (the node unit reaches
`failed` by itself after its start limit) and tear the failed install down with
the tool, as the
[teardown apply](../operator/node-teardown-apply.md) page describes for a
never-enrolled install: cancel the ticket
(`shapebox user enrollment-ticket-cancel … --reason withdrawn`), write a decision
record with `"enrollment": "never_enrolled"`, then plan, check, apply and verify
as in step 10. In that record, `ticket_id`, `reserved_node_id` and
`"ticket_cancellation": "cancelled_withdrawn"` replace step 10's `node_id` and
`workload_teardown` ([teardown apply](../operator/node-teardown-apply.md) §1).
With #1037 the plan is `planned`, `"applicable": true`,
`"cp_binding": "ticket_cancellation_record"`, even with the smoke profile's
`workspace/qualification` lane. The planner keeps that lane with the workspace
only in the exact shape the helper's first start leaves: an empty directory,
mode `0700`, `root:shapebox`, and no fleet owner in the workspace. Any other
shape is `qualification_lane_not_initial`, and the plan is not applicable: a
finding. Then run step 11 and step 13. The first drill had to delete its VM at this point (P2);
a release with #1037 does not need that.

```sh
systemctl show -p Description -p ActiveState -p UnitFileState shapebox-network.service shapebox-helper.service shapebox-node.service
systemctl show -p ControlGroup shapebox-helper.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/
ls -l /run/shapebox-helper/helper.sock
ls /run/credentials/shapebox-node.service/
ls -ld /var/lib/shapebox-node
systemctl show -p BindPaths -p User -p RestrictSUIDSGID shapebox-node.service
ps -o user= -o group= -p "$(systemctl show -p MainPID --value shapebox-node.service)"
```

Expected:

- the helper and node units are `active` and `enabled`. With managed forwarding,
  `shapebox-network.service` is `active` and [`static`](../../internal/serviceinstall/forwarding.go#L111). Each description starts with `Shapebox`;
- `ControlGroup=/system.slice/shapebox-helper.service`, whose directory holds
  `supervisor`, `smoke` and `persistent`;
- the helper socket and the node's credentials directory exist;
- `/var/lib/shapebox-node` is an empty root-owned directory on the host, and
  `BindPaths=` binds `DATA/service-agent` onto it inside the unit;
- the unit names the account by number (`User=61002`), and `ps` resolves the
  running process to the `shapebox` user and group;
- `RestrictSUIDSGID=no`: the node unit does not set it (#1038). No drop-in
  directory `/etc/systemd/system/shapebox-node.service.d` exists.

Wait for enrollment, from the administrator's CLI session
([Linux user workflow §1](linux-user-workflow.md#1-install-the-control-plane-and-establish-trust)):

```sh
shapebox user nodes "${connection[@]}"
```

Expected: the node is listed under its reserved node ID, pool `lab`, state
`Validating`. It stays `Validating` until its artifact policy is approved, so
register the artifact policy now, with the command of
[Linux user workflow §3](linux-user-workflow.md#3-bind-the-desktop-profile-and-make-it-available)
(`shapebox user artifact-policy-register … --request drill-policy-v1 --spec-stdin`),
and list again. Wait until the node is `Ready` with `linux_smoke_current: true`
and `artifact_policy_approved: true` (about 25 s in the first drill); a running
service alone is not proof of enrollment or qualification.

**If qualification fails after enrollment**, stop polling when the node
journal reports a retained failed smoke requiring recovery. Record the
unit state and node inventory privately. Stop both observers as in step 7.
Do not start a workload, retry enrollment or cancel the redeemed ticket.
For the [14 December failure](../reports/r8-fresh-install-drill-2026-12-14.md),
the helper retained a terminal receipt before the readiness timeout.

For a fresh guest with one attempt, run this read-only content check as
root before teardown. Confirm privately that the operation belongs to
this attempt. Keep the receipt and journal on the guest.

```bash
(
  set -euC
  umask 077
  set -- /var/lib/shapebox/workspace/qualification/operations/*.receipt.json
  test "$#" -eq 1
  test -f "$1" && test ! -L "$1" || exit 1
  "$D/r8-failure-summary" < "$1" > "$D/qualification-failure.json"
)
```

Only use the output on exit zero. The tool reads one unchanged version 2
journal record, checks the generation and profile bindings and requires
`smoke_failed` with verified cleanup. It reports UTC times, guest readiness,
block probe verification and cleanup verification. Two optional flags help
interpret a failure even when no network stage was recorded.

- `source_images_unchanged` appears only when storage evidence records both
  root and data image clones. A false value means the runtime could not
  confirm both source digests. It cannot distinguish a mismatch from a
  read error or a timeout.
- `network_passed` appears whenever network evidence exists. It reports
  the aggregate result of `NetworkEvidence.Passed()`, including the mode,
  probe results, stage, counters and retry consistency. Missing counters
  can yield false even when all individual probes passed. This field
  excludes network rebind and does not establish why qualification failed.

An omitted flag leaves that result unknown. The recorded stage `ipv6-deny` includes the denial flag and
the last recorded drop count only if present. The producer updates the saved
counters on success. A failed check leaves the earlier count in place.
A false denial flag means the check did not verify denial.
For a failed `ipv6-deny` check, the optional `ipv6_observation` field
distinguishes an incomplete measurement (`incomplete`) from a completed
measurement that did not establish denial (`unverified`). Neither value
establishes the cause. Absence leaves the distinction unknown. Older
strict readers reject receipts containing this field. Use the summary
tool built from the same revision as the producer.
A failure at `ipv6-config` omits the denial flag and drop count. Before the single
denial attempt, setup checks that the guest route to `2001:db8::1`
selects `2001:db8::2` on eth0. Address assignment can return while the
address is tentative. Only route reads repeat, with up to 22 waits of
100 ms within the guest execution timeout. A configuration failure
provides no denial evidence. Other nonempty stages become `other`.
The summary omits identifiers, arbitrary strings and counter names.
It cannot prove origin, explain the failure or authorize teardown.
If the input is missing, ambiguous or refused, record that finding and
preserve the original evidence for review.

Follow the [enrolled teardown procedure](../operator/node-teardown-apply.md#1-before-you-start)
and step 10, checking for zero machines and zero owners before proceeding.
Verify the receipt and revoke the retired identity. Skip reinstall and
record steps 6–9 as unrun. Continue with steps 11 and 13.

**If qualification passes**, read the two observers (they keep running):

```sh
old_names < "$D/nft-monitor-host.log"
grep -c 'shapebox_probe' "$D/nft-exec.log"
old_names < "$D/nft-exec.log"
```

Expected: no output from either `old_names`; a positive count of helper command
lines that name `shapebox_probe` (the helper lists the table to read its
counters and deletes it after the deny phase). The trace does not show the
creation: the helper passes the table text to `nft -f -` on standard input.

### 6. Workload (25 min)

Start with the Ready observation from step 5. Poll `shapebox user nodes`
before setting capacity until two further heartbeat sequences have
advanced. Repeated reads of one sequence do not count. Preserve times,
sequences and any loss of readiness. Check the same node ID and pool,
Ready state, current Linux smoke, approved artifact policy and a heartbeat
less than two minutes old at each observation. If a sequence was missed,
record the gap. A later Ready sample cannot establish continuous readiness.
See the [offline heartbeat review](#offline-heartbeat-review) for the sample format.

Prepare the final readiness command before starting the series. Run it
immediately after the initial two sequence advances, without pausing for
manual review. Append the last observation to the same file and check
the entire series before setting capacity. The [fourth Paris run](../reports/r8-fresh-install-drill-2026-12-15-fourth.md#step-6-observation-gap)
missed a sequence in less than two minutes while the last read still
showed Ready.

If readiness fails before the first mutation, record step 6 as failed.
Review the [generation metrics](../generation-measurement.md) before
stopping the helper. Stop both observers as in step 7. Check the project
and all machine states, confirm no capacity or workload mutation occurred
and use the enrolled cleanup path in step 10. Do not cancel a redeemed
ticket. Skip steps 7–9 and 12 and record the reason.

Bind the cleanup review to the original refusal and private samples.
Distinguish a missing observation from a transition to Validating.
When comparing the boot ID with a saved value, read the bytes from
`/proc/sys/kernel/random/boot_id` into a stream first. Direct file
comparison can reject equal values because procfs reports a zero size.
Require a successful read and an exact nonempty match before teardown.

For this pre-workload path require zero owners, zero completed deletes,
zero accepted losses, retained qualification evidence and no unattributed
objects. Record any failed unit as a finding. For a stopped failed helper
follow [the teardown conditions](../operator/node-teardown-apply.md)
and verify no process, populated cgroup or runtime directory remains.
Never restart to clear an error. Verify the teardown receipt, revoke
the enrolled identity and confirm Revoked. Skip reinstall and complete
step 11 and the stopped-before-workload review in step 13.

The artifact policy is registered (step 5). Set the node capacity and project
quota, register the template, then create one persistent Linux machine and wait
until it runs, with the commands of the
[Linux user workflow §3 and §4](linux-user-workflow.md#3-bind-the-desktop-profile-and-make-it-available)
(`shapebox user node-capacity-set`, `project-quota-set`, `template-register`,
`create`, `watch` on the create operation, `machines`).

If creation fails, preserve the original watch and direct operation,
machine state, reservation, helper journal and node call timings. Check
for the [local artifact failure event](../observability.md) with
`path=start`. Its `elapsed_ms` covers the failed stage before cleanup.
It cannot identify a disk or prove cleanup. A missing event gives no
duration. Reconcile the terminal and ownership before any cleanup.
Do not retry creation or count a stop of an already stopped machine
as a running shutdown. The [failed create report](../reports/r8-fresh-install-drill-2026-12-15-second.md#step-7-cleanup-only)
records the evidence for one such cleanup.

For a failed ordinary create during artifact preparation, run the
[offline reviewer](../../scripts/lab/r8_create_review.py) only after
matching one create, one boot and one launch privately. Exclude overlapping
launches, retries, duplicate starts and service restarts. The helper event
has no machine ID. Stop if attribution or a required observation is uncertain.
Never paste raw records. Supply one newline-terminated JSON line of at most
2048 bytes to `python3 -IB scripts/lab/r8_create_review.py` on standard input.
This synthetic example illustrates the format.

```json
{"node_outcome":"canceled","node_elapsed_ms":200,"artifact":{"msg":"runtime_artifacts_failed","path":"start","step":"copy","active_item":"jailer","active_ms":11,"longest_step":"copy","longest_item":"firecracker","longest_ms":80,"elapsed_ms":101,"entry_budget_ms":90,"unwind_ms":12,"setup_ms":10,"copy_ms":91,"clone_ms":0,"root_verify_ms":0,"data_verify_ms":0,"sync_ms":0},"create":{"action":"machine.create","status":"failed","revision":1,"watch_status":"failed","watch_revision":1,"desired":"running","observed":"stopped","started_receipt":false,"cleanup_verified":true,"guest_ready":false,"compute_released":true,"disk_released":false},"delete":{"status":"succeeded","receipt":true,"resources_released":true,"disk_absent":true,"vmm":false,"veth":false,"namespace":false,"cgroup":false}}
```

- Copy the node's `runtime_start` helper call outcome and duration in
  milliseconds. A deadline can produce node outcome `canceled` and helper
  event `runtime_artifacts_failed`. Copy the [six step totals](../observability.md#artifact-failures)
  and cleanup timing exactly. Include all five interval fields from the
  helper. Only legacy records omit all five. In the example the earlier
  Firecracker copy took 80 ms and the interrupted jailer copy took 11 ms.
  This does not establish the cause. Use `artifact: null` for a missing event.
  The reviewer checks work through the latest possible occurrence of
  the interrupted item. For example, a root clone cannot include time
  verifying data or copying the optional initrd. Repeated items and
  legacy records can leave the exact interruption point ambiguous.
- Record the direct result, watch, inventory, journal and reservation
  before any cleanup stop. Require verified absence for a negative field.
  Check that compute was released and disk ownership remains.
- Use `delete: null` until a separately authorized deletion has succeeded.
  Match its receipt and verify the full reservation release and resource
  absence independently. Check the disk entry for dangling links too.

For bounded cancellation evidence, obtain the approved total window in
whole milliseconds independently from the plan. Use one monotonic observer
clock and boot. Verify the node and helper timing sources share that clock
domain. Start immediately before submitting create. Add a top-level
`timeline` object to the sanitized input with three integer offsets from
that start, in nanoseconds. For example, the following offsets describe a
synthetic 1.8 second observation.

```json
{"create_verified_ns":400000000,"delete_requested_ns":1200000000,"delete_verified_ns":1800000000}
```

Record the first offset after verifying the failed watch, direct operation,
cleanup and remaining reservations. Take the second immediately before a
separately approved delete and the last after the full resource sweep.
Include all intervening time. Leave both delete offsets null until the
deletion evidence is complete. Compare node elapsed time and helper work
plus unwind separately against the first offset because they can overlap.

```sh
python3 -IB scripts/lab/r8_create_review.py --window-ms "$APPROVED_WINDOW_MS" < "$SANITIZED_RECORD"
```

Exit 1 rejects the record. Exit 2 leaves cancellation, timing or deletion
unresolved or reports an overrun. Require exit 0 and `window_status=within`
for a consistent observation inside the approved window. Without the flag,
exit 0 checks historical consistency only. A single observation cannot
establish a general bound on blocking calls. No exit code establishes the
cause, authorizes deletion or turns a failed launch into a step 6 pass.

**Leave the machine running for step 7.** Track heartbeat times and
qualification renewal under workload. Check that the accepted qualification
advanced, rather than relying on repeated reads of the same receipt.
Keep the node agent's `heartbeat_preflight` and `heartbeat_generation`
helper call durations separately when available. They precede each
corresponding heartbeat submission. Compare them with the [observed
spacing](../generation-measurement.md#heartbeat-timing).
Record the node agent's `qualification_smoke` helper call duration
alongside receipt times when available. It includes validation before
the journal intent and may include work after receipt completion.
A successful helper request alone does not establish a successful
smoke. Exclude replays from fresh duration comparisons.
Record any demotion or missed interval, including during renewal. If
renewal is unobserved, leave sustained readiness open. Preserve time
for workload deletion and teardown.

While it runs:

```sh
ip -d link show | grep -B4 'alias shapebox:'
ls -l /run/shapebox-helper-network.lock /run/shapebox-fleet-identity.lock
ip netns list
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
```

Expected: one pool veth whose alias is `shapebox:<claim ID>`; both lock files
exist (`root:shapebox`, `0600`); a namespace `ac-persistent-<id>` and one runtime
cgroup for the machine. The neutral `ac` prefix of namespaces (`ac-…`), links
(`acpo…`, `acpi…`) and nft tables (`acpn_…`) stays (rename plan §4.4); it is not
a finding.

### 7. Old-name sweep with the machine running (10 min)

```sh
sweep running
```

Expected: every count is 0.

Then check the **content** of what the installer wrote, not only the names:

```sh
grep -rIiHE 'agents[-_ ]?cloud' /etc/systemd/system /etc/sysusers.d /usr/lib/sysusers.d \
  /etc/shapebox /etc/shapebox-services /etc/shapebox-input 2>/dev/null | old_names
systemctl cat shapebox-control-plane.service shapebox-control-plane-backup.service \
  shapebox-control-plane-backup.timer shapebox-network.service shapebox-helper.service \
  shapebox-node.service | grep -iE 'agents[-_ ]?cloud'
find /var/lib/shapebox -xdev -type f \( -name '*.json' -o -name '*.service' \) -size -1024k \
  -exec grep -IilE 'agents[-_ ]?cloud' {} +
```

Expected: no output from the first two. The only frozen identifier a
configuration file may hold is the format tag of the backup's custody identity
file under `/etc/shapebox`, which `old_names` removes. No unit holds one, so the
second command has no filter. For each file the third command prints, run
`old_names < FILE`: the receipts and records in the data directory may carry
frozen identifiers as content, and nothing else.

Stop the two observers:

```sh
kill "$(cat "$D/nft-monitor.pid")" "$(cat "$D/nft-exec.pid")"
old_names < "$D/nft-monitor-host.log"
old_names < "$D/nft-exec.log"
```

Expected: no output.

Then stop and delete the machine with the typed commands
([Linux user workflow](linux-user-workflow.md)), one operation at a time:

1. `shapebox user stop`. Its answer names the operation in
   `stop.operation_id`. Run `shapebox user watch … --operation <stop.operation_id>`
   and wait until it ends `succeeded`. **Do not request the delete before that.**
2. `shapebox user delete`. Its answer names the operation in
   `deletion.operation_id`. Watch it the same way to `succeeded`.
3. `shapebox user machines` shows the machine `deleted`.

The namespace, the veth and the runtime cgroup of step 6 must be gone:

```sh
ip netns list
ip -d link show | grep -c 'alias shapebox:'
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
```

Expected: no `ac-persistent-` namespace, `0`, and no output from `find`.

#### Stop watch timeout

If the five-minute stop watch expires, preserve the original operation
and all watch results. Do not resubmit stop, request deletion, restart
the helper or reboot. Read the same operation directly, inspect the
machine and compare the current boot, VMM exit, owned network and
cgroup evidence, persistent journal and node stop outbox. Check the
helper journal for `runtime_stop stage=source_verification outcome=deadline`.
That line records an expired source check. Its absence cannot identify
the cause. A vanished process or namespace cannot replace a receipt.

The [offline stop reviewer](../../scripts/lab/r8_stop_review.py) accepts
one sanitized JSON object per line for the same ordinary persistent
machine and stop attempt. Use the field definitions in the module.
Record only verified observations. Omit no failures, and never convert
unknown state into absence. For the step 6 workload, the VMM exits
before the helper removes the pool veth, then the namespace, then the
runtime cgroup. The reviewer rejects observations that contradict this
order, even if a later sample reports success. Keep the original records
private.

```sh
python3 -IB scripts/lab/r8_stop_review.py < "$STOP_OBSERVATIONS"
```

Exit 1 rejects unsupported or contradictory evidence. Exit 2 means
the stop or local acknowledgement remains incomplete. Exit 0 requires
a reported successful operation and durable completion. No result
authorizes deletion. Resume the watch on the same operation and require
the succeeded result and matching local evidence before proceeding.
If unresolved, preserve the partial sweeps and record the skipped steps.
A rental deadline still requires removal of disposable infrastructure.
Report that removal separately from application teardown.

### 8. Node reboot (10 min)

After step 7 drains the workload, record the boot ID and the installed node's
ID, sequence and last heartbeat immediately before reboot. Use the
administrator session for the node query and the guest root session for
the boot ID and reboot. Record the [paired observations](#offline-reboot-review)
before and after this step.

```sh
cat /proc/sys/kernel/random/boot_id
shapebox user nodes "${connection[@]}"
systemctl reboot
```

After the VM is back, as root, run `. /root/drill/lib.sh` again, and define
`connection` again in the administrator's CLI session. Start nothing by hand:

```sh
systemctl show -p ActiveState shapebox-control-plane.service shapebox-network.service shapebox-helper.service shapebox-node.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/
ls -l /run/shapebox-helper/helper.sock /run/credentials/shapebox-node.service/
shapebox user nodes "${connection[@]}"
sweep rebooted
```

Expected: every unit is `active` again without any manual start; the helper's
cgroup, socket and credentials are recreated under the same names; the node
heartbeats again and is `Ready`; every sweep count is 0. `/run` and
`/sys/fs/cgroup` are rebuilt at boot, so this is where a name that only the first
install created would go missing.

For [LAB-09](../security/findings-register.md#lab-09), distinguish a fresh
heartbeat from an old Ready row. Require a changed boot ID, the same node ID,
a higher sequence and a heartbeat after this boot less than two minutes old.
Check current Linux smoke and approved artifact policy. Record whether qualification
ran this boot. The current smoke flag alone cannot establish when it ran.

On the managed-forwarding install, collect these read-only observations as
root before any manual intervention. Keep the journal and identifiers private.

```sh
cat /proc/sys/kernel/random/boot_id
TZ=UTC uptime -s
systemctl show -p Id -p After -p Requires -p InvocationID -p Result \
  -p ExecMainStartTimestampMonotonic -p ExecMainExitTimestampMonotonic \
  shapebox-network.service shapebox-helper.service shapebox-node.service
journalctl -b --no-pager -o json -u shapebox-network.service \
  --output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_EXE,_BOOT_ID
journalctl -b --utc --no-pager -u shapebox-network -u shapebox-helper -u shapebox-node
cat /proc/sys/net/ipv4/ip_forward
sha256sum /etc/shapebox-services/network.json
python3 - <<'PYTHON'
import os, stat
try:
    mode = os.lstat('/run/netns').st_mode
except FileNotFoundError:
    print('namespace directory absent')
else:
    if not stat.S_ISDIR(mode):
        raise SystemExit('unexpected /run/netns type')
    print('namespace directory present')
PYTHON
ip -j netns list
```

- Verify that the helper requires and follows the network unit, which
  succeeded this boot. Under the installed `network.json` value of `data_dir`,
  inspect `service-network/<current-boot-id>/`. Expect only `intent.json` and
  `complete.json`. Both `config_sha256` values must match the installed file.
  Match `before.boot_id` and `after.boot_id` to this boot. Record
  `before.values.ip_forward`, `after.values.ip_forward` and the live value.
  Only `0 → 1 → 1` demonstrates restoration. `1 → 1 → 1` shows preservation.
- For a candidate with the [preparation observation](../../cmd/node-agent/main.go),
  locate the first managed network invocation of this boot. Check that it
  succeeded and that its executable matches the pinned node agent. Match
  the journal boot, unit and invocation IDs to systemd. Look for exactly
  one `network preparation complete` message with `netns_path_state`.
  Verify the network oneshot exited before the first helper start and the
  helper started before the first node start. Check the complete boot log
  for earlier starts or retries. Current systemd timestamps alone describe
  the latest invocation. A manual run or later restart cannot replace
  missing boot evidence.
- `absent` records a missing path at that instant. `directory` describes
  only the type. Neither value establishes a namespace count.
  Stop on `unexpected_type` or `unavailable`. If ordering or attribution
  cannot be established, leave prequalification absence unverified.
- An absent `/run/netns` can be normal before the first namespace creation.
  Record an explicit missing path separately from an empty directory.
  On a drained node require a successful empty namespace listing (zero
  bytes or `[]`). A later empty directory cannot prove earlier absence.
  If there is no observation of absence before automatic qualification,
  leave that case unverified.

On unexpected entries, read errors other than the missing namespace directory,
or inconsistent evidence, stop and preserve the results for
[forwarding review](../operator/uninstall.md#forwarding-recovery-after-a-reboot).
Do not create the directory, toggle forwarding or restart services to pass
the check.

After reboot, compare the installed plan with the current data mount.
Keep the raw identifiers private. The [teardown planner](../../internal/nodeteardown/planner_linux.go)
uses the [installer identity comparison](../../internal/installer/host_identity.go).
The machine identity, XFS UUID and data directory inode must still match.
Linux may assign a different mount ID or device number on a new boot.
Both must match within one boot. Legacy plans without a filesystem UUID
still require the original mount ID and device number across boots.
The check below requires a current plan from step 5. Stop on any error
and keep the original plan intact.

```sh
python3 - <<'PYTHON'
import hashlib, json, os, re, subprocess
from pathlib import Path

snapshot = json.loads(Path('/root/service-plan.json').read_bytes())['snapshot']
machine = Path('/etc/machine-id').read_bytes().strip()
if (not re.fullmatch(rb'[0-9a-fA-F]{32}', machine) or
        hashlib.sha256(machine).hexdigest() != snapshot['machine_id_hash']):
    raise SystemExit('machine identity mismatch')
boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
if not boot or not snapshot.get('boot_id') or boot == snapshot['boot_id']:
    raise SystemExit('new boot not established')
data = '/var/lib/shapebox'
if snapshot['data_dir'] != data:
    raise SystemExit('unexpected data directory')
mount, filesystem, kind = subprocess.check_output(
    ['findmnt', '-rn', '-M', data, '-o', 'ID,UUID,FSTYPE'], text=True).split()
info = os.stat(data, follow_symlinks=False)
if (kind != 'xfs' or filesystem != snapshot.get('filesystem_uuid') or
        info.st_ino != snapshot['data_inode']):
    raise SystemExit('data filesystem or inode mismatch')
print('machine, filesystem and inode matched across boots')
print('mount ID', snapshot['mount_id'], mount)
print('device number', snapshot['data_device'], info.st_dev)
PYTHON
```

Record any renumbering alongside the boot change. Step 10 needs a fresh
teardown plan for the current boot.

### 9. Diagnostics and the console tail (5 min)

```sh
/opt/shapebox/bin/shapebox diagnostics --config /etc/shapebox/control-plane.json > "$D/diagnostics-cp.json"
grep -o '"format": *"[^"]*"' "$D/diagnostics-cp.json"
old_names < "$D/diagnostics-cp.json"
/opt/shapebox-services/releases/*/node-agent diagnostics --config /etc/shapebox-services/node.json > "$D/diagnostics-node.json"
grep -o '"format": *"[^"]*"' "$D/diagnostics-node.json"
old_names < "$D/diagnostics-node.json"
```

Expected: `"format": "shapebox-diagnostics/v1"` from both, and no output from
`old_names`. That format is right for a release that contains #1034 (merged on
11 December). The first drill ran before it and saw the
pre-#1034 format. If `node-agent diagnostics` refuses the installed configuration
when it runs outside the unit, record the refusal: that is a finding about the
documented command, not about names. Read both files before they go into the report
([diagnostics](../operator/diagnostics.md) says what they redact).

The helper keeps the guest console tail under its state directory:

```sh
find /var/lib/shapebox-helper/console -type f | head
find /var/lib/shapebox-helper -xdev -iname '*agents[-_]cloud*'
cat /var/lib/shapebox-helper/console/*/*.log /var/lib/shapebox-helper/console/*/*.log.1 2>/dev/null | old_names
```

Expected: at least one `<owner>/<runtime>.log`; no old name in any file name;
no output from `old_names`. The console text is written by the guest and is
untrusted. It may hold the guest-side names of the table, and nothing else. With
an image from the current builder it holds the guest hostname and the two
guest unit descriptions of the table's last row (R9), which `frozen.sed`
removes. Any other old name in it is a finding.

### 10. Teardown (25 min)

The teardown tool archives a **drained** installation and deletes nothing
([teardown apply](../operator/node-teardown-apply.md)). The machine is already
deleted (step 7). Cordon the node, which the decision record attests, then stop
the node and the helper. `NODE_ID` is the node ID that `shapebox user nodes`
lists (step 5). In the administrator's CLI session (the node is the only one):

```sh
NODE_ID=$(shapebox user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"]; assert len(n) == 1, n; print(n[0]["id"])')
echo "$NODE_ID"
shapebox user node-maintenance-set "${connection[@]}" --node "$NODE_ID" --from active --to cordoned
```

Expected: a node ID, then `"mode":"cordoned"`. A node that never had a capacity
set (`node-capacity-set`) has no capacity row, and the transition answers `API
request rejected: conflict (reason: node_capacity_unset)` with a sentence saying
why (`internal/machines/node_maintenance_mode.go`). Such a node cannot take a
placement anyway; record the answer and go on. Then, as root
on the VM:

```sh
systemctl stop shapebox-node.service shapebox-helper.service
systemctl show -p ActiveState shapebox-node.service shapebox-helper.service
```

Expected: both `inactive`. The tool was built for a failed installation, whose
services do not run. Apply re-derives the plan and refuses any difference
(`plan_changed`), and a serving node agent keeps writing its state directory.
Stopping the two units first follows
[teardown apply](../operator/node-teardown-apply.md) §1. The first drill did that
in pass B up to the plan, and it also applied a plan made with the units left as
they were (node `failed`, helper `active`). Apply accepts units that are already
stopped: its stop steps always act, and its helper check needs only an
unpopulated cgroup and an absent `/run/shapebox-helper`. Do not start either
unit again between the plan and the apply, and do not reboot between them (a
fresh apply after a reboot refuses with `plan_changed`); if either happens, plan
again.

Make the first plan without a decision, to read the values the decision record
must name:

```sh
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json \
  --output /root/teardown-plan-0.json
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["host"]["hostname"], p["host"]["machine_id_hash"], p["install"]["plan_sha256"], p["cp"]["enrollment"], p["cp"].get("node_id",""))' /root/teardown-plan-0.json
```

Expected: `shapebox-node-teardown-plan drill-node-01 <64 hex> <64 hex> enrolled <node ID>`,
with the node ID of `$NODE_ID`. This plan is made after the reboot of step 8. A
refusal with `host_changed` here is a finding: with `"path": "mount"` the
install plan has no filesystem UUID and the release lacks #1040 (P3); any other
`path` (`machine`, `filesystem`, `data_device`, `data_inode`, `hostname`,
`boot`) names what differs. A refusal with `observation_failed` means the planner
could not read part of the host identity (for example the UUID or the boot ID):
also a finding. Record it and stop step 10; go on with step 11.

Write `/root/teardown-decision.json` (root-owned, mode `0600`) with those
values. The kind is `shapebox-node-teardown-decision`, right for a release that
contains #1034: a record of the old kind is refused with `invalid_decision`.
(The first drill ran before #1034 and had to write the old kind.)

```json
{"version": 1, "kind": "shapebox-node-teardown-decision", "use": "lab_drill",
 "hostname": "drill-node-01", "machine_id_hash": "<machine_id_hash>",
 "install_plan_sha256": "<plan_sha256>",
 "enrollment": "enrolled", "node_id": "<node ID>",
 "workload_teardown": "typed_teardown_completed",
 "reason": "R8 fresh install drill", "decided_by": "<operator>", "reference": "<window reference>"}
```

```sh
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json \
  --decision /root/teardown-decision.json --output /root/teardown-plan.json
```

**Expected: `"status": "planned"`, `"applicable": true`,
`"cp_binding": "decision_record"`, `"unattributed": 0`** (a release with the P4
fix, [design](../design/teardown-inventory-request.md)). The machine deleted in
step 7 leaves its history in an owner directory under the workspace's `fleet/`
(`fleet/<owner>/persistent-deletions`), and the node's qualification lane and
provenance captures are there too. The planner attributes them without an
inventory request, retains the workspace in place, and checks the record's
`typed_teardown_completed` on disk: each owner must be a completed machine delete
([teardown plan](../operator/node-teardown-plan.md#a-node-that-qualified-or-ran-machines)).
Record the workspace object and anything unattributed:

```sh
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["applicable"], p["cp"]["binding"]); [print(o["path"], o.get("attribution",""), o["disposition"], o["evidence"]) for o in p["objects"] if o["path"].startswith("/var/lib/shapebox/workspace")]; [print(u["object"], u["reason"]) for u in p["unattributed"] or []]' /root/teardown-plan.json
ls -lnR /var/lib/shapebox/workspace > /root/workspace-before.txt
```

Expected: `shapebox-node-teardown-plan True decision_record`, then
`/var/lib/shapebox/workspace drain_verified_retained retain` with evidence
`... owners 1 (completed deletes 1, loss accepted 0); qualification lane present;
qualification provenance present; tree sha256 <64 hex>`, and the lane and
provenance directories with the same attribution. Nothing is unattributed.

A finding, recorded with its reason and `path`, then go on with the control-plane
removal at the end of this step and step 11:

- `owner_not_deleted` on `/var/lib/shapebox/workspace/fleet/<owner>`: a machine
  of this node was not deleted (step 7 must delete it, not only stop it);
- `retained_object_shape`, `runtime_not_drained`, `checkpoint_dependency` or
  `inventory_request_required`: name the path;
- a `refused` plan.

Do not move or delete workspace content, and do not write an inventory request
by hand, to get past any of them.

**A release without #1044** answers `planned_not_applicable`, and the extraction
above prints `shapebox-node-teardown-plan False decision_record`, then one line,
`/var/lib/shapebox/workspace inventory_request_required`. That planner names the
workspace itself, not the owner directories under `fleet/`: with owners and no
inventory request it refuses the whole workspace (seen in the second drill). A
different reason or path is a finding. Record it and stop the step there, as the
second drill did: the check, apply and verify below cannot run, and the report
must say that apply, verify, the anchors and the receipt were not drilled on an
enrolled node. That installation then stays on the host: the tool cannot archive
it, and a new `service-apply` with a fresh plan is refused with `split service
installation requires explicit recovery`, because `DATA/service-install` holds
the first install's journal (seen in the second drill). Delete the VM in step 13.
This was product finding P4 of the second drill, fixed by #1044
([CKP-120](../security/findings-register.md#ckp-120)).

Run the rest of this step only when the plan is `planned` and
`"applicable": true`: with #1044, the enrolled node above; with or without it, a
never-enrolled install after a failed apply (step 5), or an enrolled one with no
qualification lane and no owner directories, as in pass E of the second drill,
where the workspace was absent. Take `<plan_sha256>`
from the plan's report, then check and apply:

```sh
/opt/shapebox/bin/shapebox node teardown-apply --check \
  --plan /root/teardown-plan.json --plan-sha256 <plan_sha256> --confirm drill-node-01 \
  --install-plan /root/service-plan.json --decision /root/teardown-decision.json
/opt/shapebox/bin/shapebox node teardown-apply \
  --plan /root/teardown-plan.json --plan-sha256 <plan_sha256> --confirm drill-node-01 \
  --install-plan /root/service-plan.json --decision /root/teardown-decision.json
/opt/shapebox/bin/shapebox node teardown-verify \
  --receipt /var/lib/shapebox/service-teardown/<plan_sha256>/receipt.json
```

Expected: `"status": "checked"`, then `"status": "applied"`, then
`"status": "verified"`. Then:

```sh
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*
cat /etc/.shapebox-node-teardown-*/.owner.json
grep -o '"kind": *"[^"]*"' /var/lib/shapebox/service-teardown/*/receipt.json
systemctl list-unit-files --no-legend --no-pager | grep -E 'shapebox-(node|helper|network)'
ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper 2>&1
getent passwd shapebox
```

Expected:

- one anchor per root, each named `.shapebox-node-teardown-<plan_sha256>`;
- the owner record's kind is `shapebox-node-teardown-anchor`, and the receipt's
  kind is `shapebox-node-teardown-receipt`;
- no node, helper or network unit file is left;
- the four paths are absent (`ls` reports each as missing);
- the `shapebox` account is still there. It is retained on purpose, like the
  runtime workspace, the anchors, `DATA/service-teardown` and
  `/var/lib/shapebox-helper/console`, which no teardown tool removes;
- the workspace is unchanged: `ls -lnR /var/lib/shapebox/workspace | diff
  /root/workspace-before.txt -` prints nothing.

Then the reinstall the P4 fix makes possible. Make a new enrollment ticket for the
same node configuration (step 5). The teardown archived `DATA/service-agent`, so the
new node agent has no identity and must redeem a ticket, and the new ticket reserves a
**new node ID**. Write that ID into `expected_node_id` in `node.json` and `node_id` in
`runtime-trust.json` ([install](../operator/install.md#trust-bootstrap-for-a-node) names both
fields), and replace the input ticket file.
Then:

```sh
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan-reinstall.json
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan-reinstall.json
```

Expected: the apply succeeds and does not answer `split service installation
requires explicit recovery` (the install journal is archived), and the helper and
node start over the retained workspace. A refusal is a finding: record it. Wait
until `shapebox user nodes` lists the new node ID `Ready` with smoke and policy
`true` (about 24 s after the apply started in the P4 confirmation run). The old node
record stays listed: it is cordoned and not revoked, because teardown does not touch
the control plane (`cp_unverified`). It also stays `Ready` until its last heartbeat is
2 minutes old (the `node_inventory` view). The old identity will not return, so revoke
it with `shapebox user node-revoke --node OLD --confirm OLD --reason decommission`
([nodes](../operator/nodes.md#revocation)). The CLI prints `"revoked":true`. Confirm with `shapebox user nodes` that
the old node is `Revoked` and the replacement remains `Ready`. Both states
were observed on 13 December. The helper's new qualification adds operation, receipt,
provenance and network records to the retained workspace, so the `diff` above
holds only before the reinstall. Stop both units again before the control-plane
removal. This reinstall row covers a workspace whose owners are
all completed deletes. A reinstall over a `loss_accepted` workspace (a stopped
machine with its route and disks still on the host) is not covered by this drill:
the installer's drain verifier accepts a cleanup-verified stopped owner, but what
the new node and the control plane then do with that retained machine has not
been exercised.

Remove the control plane as [uninstall](../operator/uninstall.md#control-plane)
describes. There is no product command for it: stop and disable the three
control-plane units, and record what is left.

```sh
systemctl disable --now shapebox-control-plane-backup.timer shapebox-control-plane.service
systemctl stop shapebox-control-plane-backup.service
systemctl show -p ActiveState -p UnitFileState shapebox-control-plane.service shapebox-control-plane-backup.timer
```

### 11. Old-name sweep after the teardown (5 min)

```sh
sweep torn-down
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null \
  | xargs -r -I{} find {} -iname '*agents[-_]cloud*'
```

Expected: every count is 0, and no archived object carries an old name. The
anchors keep the archived files under `NNN-<basename>`, so an old name inside an
archive would show here. When step 10 ended before apply (a finding, or a
release without the P4 fix) there are no anchors, the `find` prints nothing,
and the sweep covers the installed state with every unit stopped.

### 12. Compose surface (15 min, any Docker host, outside the window)

The development Compose bundle is the other install surface R8 renamed. Run it
on a Docker host of the build architecture, with the commands of
[development Compose](../control-plane-compose.md) (image build first). Type or
paste the commands one at a time into an interactive shell. Do **not** pipe this
block into `sh` or `bash`: `docker compose run` reads standard input and would
swallow the commands after it.

```sh
export COMPOSE_PROJECT_NAME=shapebox-dev
export SHAPEBOX_PLATFORM=linux/amd64
export SHAPEBOX_CONTROL_PLANE_IMAGE=YOUR_VERIFIED_CONTROL_PLANE_IMAGE
export SHAPEBOX_POSTGRES_IMAGE=YOUR_REVIEWED_POSTGRES16_IMAGE_AT_SHA256
export SHAPEBOX_HTTPS_PORT=8443
env | grep -i '^agents_'
docker compose -f packaging/compose.yaml config --quiet
docker compose -f packaging/compose.yaml config | grep -ciE 'agents[-_ ]?cloud'
docker compose -f packaging/compose.yaml --profile tools run --rm --no-deps initialize
docker compose -f packaging/compose.yaml up -d postgres control-plane
docker compose -f packaging/compose.yaml ps --format '{{.Name}} {{.State}}'
docker volume ls --format '{{.Name}}' | grep '^shapebox-dev_'
docker network ls --format '{{.Name}}' | grep '^shapebox-dev_'
docker compose -f packaging/compose.yaml exec postgres psql -U shapebox -d shapebox -Atc 'select current_database(), current_user'
docker compose -f packaging/compose.yaml cp control-plane:/run/shapebox/tls.crt "$HOME/compose-tls.crt"
curl -s -o /dev/null -w '%{http_code}\n' --cacert "$HOME/compose-tls.crt" https://localhost:8443/healthz
docker compose -f packaging/compose.yaml logs --no-color | grep -ciE 'agents[-_ ]?cloud'
```

Expected: `env` prints nothing (no old variable is set, so none is read);
`config --quiet` succeeds with only the `SHAPEBOX_*` variables; both counts are
`0`; both containers are `running`, and every container, volume and network
name starts with `shapebox-dev`; the database and its user are
`shapebox|shapebox`; the `cp` succeeds, which shows the configuration is mounted
at `/run/shapebox`, and `/healthz` answers `200`. The image is built
`FROM scratch` and has no shell or `ls`, so `exec control-plane ls …` cannot work.

This project is disposable. Remove it, its volumes and the copied certificate:

```sh
docker compose -f packaging/compose.yaml down --volumes
docker volume ls --format '{{.Name}}' | grep -c '^shapebox-dev_'
rm -f "$HOME/compose-tls.crt"
```

Expected: the count is `0`.

#### Automated native Compose check

The [hosted job](../../.github/workflows/r8-compose.yml) runs the
[noninteractive equivalent](../../scripts/ci/r8-compose.sh) for the
sixth Paris candidate on a fresh GitHub-hosted AMD64 runner. The job
runs on same-repository pull requests changing the workflow or script,
and by manual dispatch. The candidate checkout is separate from the
review scripts. The build uses the pinned Go image in its Dockerfile
and PostgreSQL 16.16 from the CI image index. All three executable
hashes must match the independent Linux AMD64 cross-build.

The script supplies each command separately with closed input and
disables pseudo-terminal allocation. It refuses inherited project
settings and requires an empty Docker host before initialization. Only
the aggregate checks go to the log. It never requests a bootstrap token.
It runs project cleanup on exit and checks that no containers, volumes or
custom networks remain. A canceled or incomplete run supplies no receipt.
Keep the candidate revision and binary hashes together when preparing a
new run. Browser setup and renewal use the separate [Compose acceptance
driver](../compose-acceptance-driver.md).

### 13. Record (20 min)

Write `docs/reports/r8-fresh-install-drill-<date>.md` with:

- the commit, the PRs of the status table it contains, the release version and
  the manifest's file list;
- every command of this page with its output, and each step's result;
- every sweep directory (`baseline`, `running`, `rebooted`, `torn-down`, and
  any extra one such as a failed install), with `mounts.txt` of each, the
  unfiltered journal count, and the Compose counts;
- every old-name string seen anywhere, classified as frozen, guest side (R9) or
  finding;
- every finding, including each name that is not in the frozen table, and any
  step that could not run and why;
- the lab host's free space on `/` in GiB before the VM was created and after it
  was deleted, and the reason for any difference.

Before the report leaves the VM, remove secrets: no ticket, key, password,
database URL or bootstrap token, and no value from `environment.txt` without
reading it. The repository is public: no internal address or hostname of the
lab either.

#### Check private transcripts before deleting the VM

Start a separate command tally for each of steps 1 through 12 before
the drill. Count retries and failures too. Keep this tally independently
of the transcript files. Before cleanup, compare the copied transcripts
against the tally. Do this even if qualification stopped the workload.

Use a separate private directory with the same permissions and path rules
as the sweep copy below. Keep exactly twelve UTF-8 files named
`step-01.jsonl` through `step-12.jsonl`, each at most 8 MiB. Keep larger
originals privately for manual review if the check cannot run. Never
truncate a transcript to fit. Record one JSON array per command in order,
with the command text, integer exit status and combined output. Escape
embedded newlines and end every record with a newline. A silent command
still needs its empty output string. For example, two records could be

```json
["printf 'ready\\n'",0,"ready\n"]
["true",0,""]
```

For a wholly skipped step, use one record with only a reason such as
`["Qualification failed before workload launch"]`. Record any individual
omissions in the step report. Run the following with your twelve actual
counts in order, comma separated, each from 0 to 999. Use zero only for
a wholly skipped step. At least one command must have run. Keep step 13
cleanup results separately.

```sh
python3 -IB scripts/lab/r8_sweep_review.py transcripts "$COUNTS" "$TRANSCRIPT_COPY"
```

Exit 0 confirms structure and counts only. Review every nonzero exit,
omission and output privately against the runbook. The check cannot
spot a substituted command or certify that output is complete or safe to
publish. On refusal, recover missing records before cleanup where possible.
Keep cleanup within the reservation and mark any remaining gap in the
report. Never commit the private files.

#### Review sweep copies offline before cleanup

Keep a private transcript of each command and its status. At each sweep,
review any unfiltered journal matches privately and retain the classification
of each name separately. The [14 December report](../reports/r8-fresh-install-drill-2026-12-14.md)
had one such match whose text could no longer be recovered from its count.
Before leaving each boot, check the exact frozen identifiers in the
original private classification input. The sweep sets `PRIVATE_MATCHES`
in the calling shell. Review that file before the next sweep or reboot.
Do not include it in the transferred sweep directory. For rule 2 the sweep also
writes `"$PRIVATE_MATCHES.counts"` and prints only identifier counts
to the private transcript. Keep this summary with the sweep label outside
the transferred directory. Check it against the original before reboot.
The [offline tests](../../scripts/lab/test_r8_sweep_collection.py) cover
the published Bash blocks with simulated command output.
Review each remaining line privately against the frozen list. Several
identifiers can occur on one line. The filtered journal and the raw line
count cannot recover the original subtype after guest removal.

For each VM, copy only its complete `sweep-*` directories into a new private
directory. Use mode `0700` for directories and `0600` for files, owned by
the reviewer. Use an absolute path without symlinks. On a stationary copy run
the [offline reviewer](../../scripts/lab/r8_sweep_review.py).

```sh
python3 -IB scripts/lab/r8_sweep_review.py standard "$SWEEP_COPY"
```

All layouts require `baseline` and `torn-down`. The `standard` layout also
requires `running` and `rebooted`. Use `failed-install` for the additional
step 5 failure sweep, or `stopped-before-workload` only when neither apply
failure nor workload sweeps apply. Never drop a directory to fit a layout.

Exit 0 reports seven empty result files, the unfiltered count and ordered
mount labels from the reviewer's fixed map. Retain the original mount lists
privately. Exit 1 requires private review, including for unexpected mounts,
missing files or any findings. The summary cannot establish command success,
classify journal strings, replace missing transcripts or award a drill verdict.

Once the evidence is off the VM, clean the lab host: shut down and delete the
VM with its disks, seed image, drill SSH key and any storage pool libvirt
defined for its directory, and remove the release output, the test signing key
and the saved guest images. Do not keep the VM as evidence. Check that no
domain, volume, pool or network of the drill is left, and touch nothing else on
the lab host. Then measure the free space for the report (`df -BG /`).

Then change the status line of this page to the date and verdict of the drill
and link the report.

## What this drill does not cover

- An upgrade from a pre-rename install: the rename release is a fresh reinstall
  (plan Q3).
- The guest-side names (R9) and the M0 lab tools' cgroup parent, which is a
  lab-tool name that the forwarding drain verifier still walks
  ([rename plan, R8 notes](../design/rename-shapebox.md)). The drill VM runs no
  lab script, so that cgroup must not exist on it; the sweep would report it.
- The privileged transition guard (`scripts/ci/privileged-transition-guard.sh`),
  which needs its own privileged run.
- Android machines, publications, checkpoints and a second node.

## Offline heartbeat review

For the single-node rehearsal, keep the full private output from the first
Ready observation through the last poll before registration. Record the
UTC Unix time in nanoseconds immediately after each successful CLI response.
Use a synchronized observer clock. Do not mix boots or substitute a new
baseline after a refusal. Stop collecting on command failure and preserve
the error separately. Never publish raw node capabilities.

A **heartbeat sequence gap** means two observed sequences advanced by
more than one. This can happen during a pause between commands even when
both reads show Ready. Preserve the entire series, including the final
read. Follow the step 6 cleanup path without registering capacity.

On the Linux observer, create a new private file on protected storage.
Use the same file for the whole series. Set `NODE_ID` independently from
the enrollment record. In Bash, with the existing connection arguments,
capture each sample using this function. Stop the procedure on any failure.

```bash
record_r8_heartbeat() {
  local inventory observed
  inventory=$(shapebox user nodes "${connection[@]}") || return 1
  observed=$(date -u +%s%N) || return 1
  printf '%s %s\n' "$observed" "$inventory" >> "${R8_SAMPLES:?}"
}
```

Each line contains the observation time, one ASCII space, the complete
one-line JSON object from the unpaginated command and a newline. Review
a private copy from the checkout with the same revision as the drill.

```sh
python3 -IB scripts/lab/r8_heartbeat_review.py "${NODE_ID:?}" < "${R8_SAMPLES:?}"
```

The reviewer requires the same lab node and generation, valid certificate,
current smoke and policy, and at least two consecutive sequence advances.
It checks each sample, including repeated sequences and any observations
after the second advance. It refuses missing sequences, future or stale
beats, and gaps of at least two minutes between samples or heartbeats.
It accepts up to 4,096 lines of at most 128 KiB each. Preserve the private
input when it refuses. The output summarizes sampled times only. It cannot
establish completeness, continuous readiness, authentic collection, or
successful renewal under workload. Recheck live readiness before mutation.

## Offline reboot review

At step 8 collect one sample immediately before reboot and one after
the node returns to Ready. Keep any intermediate failures and journal
observations separately. In the administrator session **on the Linux
guest**, create a new private file on persistent storage for this pair
only. Use the same file after reboot. Restore the connection arguments,
file path and function in the new session. Keep clocks synchronized.

```bash
record_r8_boot() {
  local boot started inventory observed
  boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
  started=$(awk '$1 == "btime" {print $2}' /proc/stat) || return 1
  inventory=$(shapebox user nodes "${connection[@]}") || return 1
  observed=$(date -u +%s%N) || return 1
  printf '%s %s %s %s\n' "$boot" "$started" "$observed" "$inventory" >> "${R8_BOOT_SAMPLES:?}"
}
```

Check the result of each call and stop on failure. Review the two lines
offline against the independently enrolled ID, using the drill checkout.

```sh
python3 -IB scripts/lab/r8_heartbeat_review.py --reboot "${NODE_ID:?}" < "${R8_BOOT_SAMPLES:?}"
```

Both observations must pass the single-node checks from step 6. Boot ID
and generation must change. The generation digest includes the boot ID.
The reboot must follow the first observation and the new heartbeat must
follow boot. Linux reports boot time in whole seconds. A heartbeat in
that same second is inconclusive, as is a reboot in the second of the
first observation. The reviewer refuses either case. The sequence must
advance but can skip values while the observer reconnects.

The report omits identifiers. It cannot authenticate the samples, prove
prompt collection, establish when qualification ran or verify startup
without manual intervention. Check units, networking, credentials,
journal and sweep results separately. Preserve the private records.

## Investigating an emulated extraction failure

If step 1 fails under emulation, keep the failure and the original signed
inputs. Compare them on a native host and use the [offline replay](../reports/heartbeat-spacing-2026-12-15.md#isolating-the-emulated-failure)
to narrow the failure. A successful diagnostic cannot replace step 1,
authorize installation or override a signature or digest mismatch.
