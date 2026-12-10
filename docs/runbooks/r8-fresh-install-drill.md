# R8 fresh install drill: a real install and teardown under the new on-host names

Status: **NOT DRILLED.** Nobody has run this page. Every command was checked
against the source (`cmd/shapebox`, `cmd/release-build`, `packaging/`) and
against the operator pages it links, but no output below has been observed.
The expected results come from reading the code. This page credits no register
row and changes no task status.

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
- **Target:** a fresh, disposable Ubuntu 24.04 amd64 VM with KVM, cgroup v2 and
  an XFS data filesystem on **its own mount**. Nothing pre-rename may ever have
  been installed on it. Do not reuse an existing lab VM image.
- **Hostname: neutral, with no old name in it.** Use `drill-node-01`. A hostname
  that holds an old name appears in the journal, in receipts and in the teardown
  plan, and hides real findings in the sweep. Set it before step 2:

  ```sh
  hostnamectl set-hostname drill-node-01
  ```

- Steps 1 and 12 run off the VM and are outside the Linux window.
- Run every on-host command as root. Keep one evidence directory:

  ```sh
  install -d -m 0700 /root/drill
  D=/root/drill
  ```

Stop and record a finding when a step does not give its expected result. Do not
repair the host by hand to get past a step: an unexpected state is the result
of the drill.

## Inputs to prepare before the window

| Input | Source | Note |
|---|---|---|
| A format-4 release built from the commit under test | step 1 | Lab test key only |
| Control-plane configuration, TLS files and database URLs | [install §2](../operator/install.md#2-control-plane), [role split](../operator/audit.md#database-role-split) | Paths under `/etc/shapebox` |
| Backup schedule, wrapping key and verify role | [backup schedule](control-plane-backup-schedule.md) | Paths under `/etc/shapebox` |
| Node service configuration with `enable_service: true`, `auto_qualification: true` and a restricted-network smoke profile | [split-service install](service-install.md), [runtime installation](../runtime-installation.md) | `enable_service: true` is needed for step 8 |
| Kernel, root filesystem, Firecracker and jailer for the smoke profile and one Linux template | [Linux user workflow §3](linux-user-workflow.md#3-bind-the-desktop-profile-and-make-it-available) | **Give every input file a neutral name.** A kernel or image file whose name holds an old name is a self-inflicted sweep finding |
| Policy, capacity, quota and template JSON | `examples/linux-onboarding/` | |

The guest image itself still carries guest-side names (rename slice R9, at the
next image rebuild). They are inside the image, not on the host. They reach the
host only as text in the guest console tail (step 9).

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

The source of this list is the rename plan (§4.3.3, §4.4, §4.5) and
`internal/docscheck/frozen_format_ids_test.go`. If the drill meets a name that
is not in the table, it is a finding, even when it looks harmless.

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
EOF
old_names() { sed -E -f "$D/frozen.sed" | grep -iE 'agents[-_ ]?cloud' || true; }
```

`old_names` reads text and prints the lines that still hold an old name once
the frozen identifiers are gone. **Its output must be empty** wherever this page
uses it.

## The sweep

Steps 7 and 11 run this block: once while a machine is running, and once after
the teardown. `find / -xdev` alone is not enough: it skips `/run`,
`/sys/fs/cgroup` and the separately mounted data filesystem, which is where the
product creates most of its names. The loop below walks every mounted
filesystem except the kernel's own pseudo-filesystems.

```sh
sweep() {  # sweep <label>
  out="$D/sweep-$1"; install -d -m 0700 "$out"
  findmnt -rn -o TARGET,FSTYPE | awk '$2 !~ /^(proc|sysfs|devpts|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|mqueue|hugetlbfs|autofs|binfmt_misc|efivarfs|nsfs)$/ {print $1}' > "$out/mounts.txt"
  while read -r m; do
    find "$m" -xdev \( -iname '*agents[-_]cloud*' -o -iname '*agentscloud*' \) -print
  done < "$out/mounts.txt" > "$out/names.txt" 2>"$out/find-errors.txt"
  {
    systemctl list-units --all --no-legend --no-pager
    systemctl list-unit-files --no-legend --no-pager
  } | grep -iE 'agents[-_ ]?cloud' > "$out/units.txt" || true
  {
    getent passwd; getent group
    ip -d link show
    ip netns list
    nft list ruleset
    ps -eo pid,user,cgroup:80,args
    ss -Hxl
  } 2>&1 | grep -iE 'agents[-_ ]?cloud' > "$out/kernel-objects.txt" || true
  for p in $(pgrep -f 'shapebox|node-agent|control-plane|firecracker|jailer'); do
    tr '\0' '\n' < "/proc/$p/environ" 2>/dev/null | grep -iE '^agents_|agents[-_ ]?cloud' | sed "s/^/pid $p: /"
  done > "$out/environment.txt"
  journalctl -b --no-pager -o cat | old_names > "$out/journal.txt"
  wc -l "$out"/names.txt "$out"/units.txt "$out"/kernel-objects.txt "$out"/environment.txt "$out"/journal.txt
}
```

Expected: every count is 0, and `mounts.txt` lists `/`, `/run`,
`/sys/fs/cgroup` and the data mount. If the data mount is not in `mounts.txt`,
the host does not match this page: stop.

`environment.txt` prints variable **names and values** of the product's
processes that match. It is expected to be empty. If it is not, read it before
copying it into the report: do not publish a secret.

## Steps

### 1. Release (20 min, off the VM)

Build from the merge commit under test, on a clean checkout, with the lab test
key. Use Go 1.27.3.

```sh
go build -o /tmp/release-build ./cmd/release-build
/tmp/release-build --repository . --output /ABSOLUTE/NEW/out \
  --version v0.0.0-drill.1 --signing-key-file /ABSOLUTE/PRIVATE/lab-test-key.pem
openssl pkey -in /ABSOLUTE/PRIVATE/lab-test-key.pem -pubout -out /ABSOLUTE/NEW/publisher.pem
```

Verify it the way an operator would ([install §1](../operator/install.md#1-verify-the-signed-release)):

```sh
cd /ABSOLUTE/NEW/out
python3 /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap-v4.py --openssl /usr/bin/openssl \
  --trusted-key /ABSOLUTE/NEW/publisher.pem \
  --manifest shapebox-v0.0.0-drill.1-linux-amd64.manifest.json \
  --signature shapebox-v0.0.0-drill.1-linux-amd64.manifest.sig \
  --companion shapebox-v0.0.0-drill.1-linux-amd64.shapebox --version v0.0.0-drill.1
./shapebox-v0.0.0-drill.1-linux-amd64.shapebox release verify \
  --manifest shapebox-v0.0.0-drill.1-linux-amd64.manifest.json \
  --signature shapebox-v0.0.0-drill.1-linux-amd64.manifest.sig \
  --archive shapebox-v0.0.0-drill.1-linux-amd64.tar.gz \
  --trusted-key /ABSOLUTE/NEW/publisher.pem --version v0.0.0-drill.1 --os linux --arch amd64
./shapebox-v0.0.0-drill.1-linux-amd64.shapebox release extract \
  --manifest shapebox-v0.0.0-drill.1-linux-amd64.manifest.json \
  --signature shapebox-v0.0.0-drill.1-linux-amd64.manifest.sig \
  --archive shapebox-v0.0.0-drill.1-linux-amd64.tar.gz \
  --trusted-key /ABSOLUTE/NEW/publisher.pem --version v0.0.0-drill.1 --os linux --arch amd64 \
  --destination /ABSOLUTE/NEW/release
```

Check the names in the signed manifest and in the extracted tree:

```sh
grep -o '"share/[^"]*"' shapebox-v0.0.0-drill.1-linux-amd64.manifest.json | sort
grep -ciE 'agents[-_ ]?cloud' shapebox-v0.0.0-drill.1-linux-amd64.manifest.json
find /ABSOLUTE/NEW/release -iname '*agents[-_]cloud*'
grep -rIiE 'agents[-_ ]?cloud' /ABSOLUTE/NEW/release/share /ABSOLUTE/NEW/release/LICENSE /ABSOLUTE/NEW/release/NOTICE
```

Expected: the manifest lists `share/systemd/shapebox-control-plane.service`,
`share/systemd/shapebox-control-plane-backup.service`,
`share/systemd/shapebox-control-plane-backup.timer` and
`share/sysusers.d/shapebox-control-plane.conf`; the count is `0`; `find` and the
last `grep` print nothing. Copy `/ABSOLUTE/NEW/release` to the VM as
`/root/release`.

### 2. Clean-host baseline (5 min)

```sh
hostname
systemctl list-unit-files --no-legend --no-pager | grep -iE 'agents[-_ ]?cloud|shapebox'
getent passwd | grep -iE 'agents[-_ ]?cloud|shapebox'
getent group  | grep -iE 'agents[-_ ]?cloud|shapebox'
ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox* 2>/dev/null
sweep baseline
```

Expected: `drill-node-01`; the three `grep` commands and `ls` print nothing; the
sweep counts are 0. A hit here means the VM is not fresh: stop and rebuild it.

### 3. Control plane (30 min)

Install PostgreSQL 16 and create the roles and the database exactly as
[the role split](../operator/audit.md#database-role-split) shows: roles
`shapebox_owner` and `shapebox_cp`, database `shapebox`.

```sh
apt-get install -y postgresql-16
cd /root/release
systemd-sysusers ./share/sysusers.d/shapebox-control-plane.conf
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
`ActiveState=active`; the journal holds `Shapebox control plane is serving` and
its log lines are JSON objects.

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
nohup nft monitor tables > "$D/nft-monitor-host.log" 2>&1 &
echo $! > "$D/nft-monitor.pid"
```

Both observers must outlive the login session, so they run under `nohup`. A
plain background job dies when the SSH session that started it closes.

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
apt-get install -y bpftrace
nohup bpftrace -e 'tracepoint:syscalls:sys_enter_execve /str(args->filename) == "/usr/sbin/nft"/ { time("%H:%M:%S "); join(args->argv); }' > "$D/nft-exec.log" 2>&1 &
echo $! > "$D/nft-exec.pid"
```

Plan, review and apply:

```sh
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json \
  --output /root/service-plan.json
grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan.json
```

Expected: the count is `0`, and apply ends without an error. Keep
`/root/service-plan.json`: the teardown needs it.

```sh
systemctl show -p Description -p ActiveState -p UnitFileState shapebox-network.service shapebox-helper.service shapebox-node.service
systemctl show -p ControlGroup shapebox-helper.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/
ls -l /run/shapebox-helper/helper.sock
ls /run/credentials/shapebox-node.service/
ls -ld /var/lib/shapebox-node
systemctl show -p BindPaths -p User shapebox-node.service
ps -o user= -o group= -p "$(systemctl show -p MainPID --value shapebox-node.service)"
```

Expected:

- the three units are `active` and `enabled`, each with a `Description=Shapebox …`
  line (`shapebox-network.service` exists only with managed forwarding);
- `ControlGroup=/system.slice/shapebox-helper.service`, whose directory holds
  `supervisor`, `smoke` and `persistent`;
- the helper socket and the node's credentials directory exist;
- `/var/lib/shapebox-node` is an empty root-owned directory on the host, and
  `BindPaths=` binds `DATA/service-agent` onto it inside the unit;
- the unit names the account by number (`User=61002`), and `ps` resolves the
  running process to the `shapebox` user and group.

Wait for enrollment and qualification, from the administrator's CLI session
([Linux user workflow §1](linux-user-workflow.md#1-install-the-control-plane-and-establish-trust)):

```sh
shapebox user nodes "${connection[@]}"
```

Expected: the node is listed under its reserved node ID. Wait until the
listing shows its qualification as accepted; a running service alone is not
proof of enrollment or qualification. Then read the two observers (they keep
running):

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

Register the artifact policy, node capacity, project quota and template, then
create one persistent Linux machine and wait until it runs, with the commands
of the [Linux user workflow §3 and §4](linux-user-workflow.md#3-bind-the-desktop-profile-and-make-it-available)
(`shapebox user artifact-policy-register`, `node-capacity-set`,
`project-quota-set`, `template-register`, `create`, `watch`, `machines`).

**Leave the machine running for step 7.** While it runs:

```sh
ip -d link show | grep -B4 'alias shapebox:'
ls -l /run/shapebox-helper-network.lock /run/shapebox-fleet-identity.lock
ip netns list
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
```

Expected: one pool veth whose alias is `shapebox:<claim ID>`; both lock files
exist; a namespace `ac-persistent-<id>` and one runtime cgroup for the machine.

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

Then stop and delete the machine with the typed commands, and watch each
operation to its end (`shapebox user stop`, `shapebox user delete`,
`shapebox user watch`). The namespace, the veth and the runtime cgroup of step 6
must be gone:

```sh
ip netns list
ip -d link show | grep -c 'alias shapebox:'
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
```

Expected: no `ac-persistent-` namespace, `0`, and no output from `find`.

### 8. Node reboot (10 min)

```sh
systemctl reboot
```

After the VM is back, as root (`D=/root/drill`, and define `old_names`,
`sweep` and, in the administrator's CLI session, `connection` again):

```sh
systemctl show -p ActiveState shapebox-control-plane.service shapebox-network.service shapebox-helper.service shapebox-node.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/
ls -l /run/shapebox-helper/helper.sock /run/credentials/shapebox-node.service/
shapebox user nodes "${connection[@]}"
sweep rebooted
```

Expected: every unit is `active` again without any manual start; the helper's
cgroup, socket and credentials are recreated under the same names; the node
heartbeats again; every sweep count is 0. `/run` and `/sys/fs/cgroup` are
rebuilt at boot, so this is where a name that only the first install created
would go missing.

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
`old_names`. If `node-agent diagnostics` refuses the installed configuration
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
untrusted. It may hold the guest-side names of the table, and nothing else.

### 10. Teardown (25 min)

The teardown tool archives a **drained** installation and deletes nothing
([teardown apply](../operator/node-teardown-apply.md)). The machine is already
deleted (step 7). Cordon the node, which the decision record attests, then stop
the node and the helper. `NODE_ID` is the node ID that `shapebox user nodes`
lists (step 5):

```sh
NODE_ID=<node ID>
shapebox user node-maintenance-set "${connection[@]}" --node "$NODE_ID" --from active --to cordoned
systemctl stop shapebox-node.service shapebox-helper.service
systemctl show -p ActiveState shapebox-node.service shapebox-helper.service
```

Expected: both `inactive`. The tool was built for a failed installation, whose
services do not run. Apply re-derives the plan and refuses any difference
(`plan_changed`), and a serving node agent keeps writing its state directory.
Stopping the two units first is this page's choice and, like the rest of the
page, has not been drilled. Apply accepts units that are already stopped: its
stop steps always act, and its helper check needs only an unpopulated cgroup
and an absent `/run/shapebox-helper`. Do not start either unit again between
the plan and the apply; if one starts, plan again.

Make the first plan without a decision, to read the values the decision record
must name:

```sh
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json \
  --output /root/teardown-plan-0.json
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["host"]["hostname"], p["host"]["machine_id_hash"], p["install"]["plan_sha256"], p["cp"]["enrollment"], p["cp"].get("node_id",""))' /root/teardown-plan-0.json
```

Expected: `shapebox-node-teardown-plan drill-node-01 <64 hex> <64 hex> enrolled <node ID>`.

Write `/root/teardown-decision.json` (root-owned, mode `0600`) with those
values. The kind is the new one: a record of the old kind is refused with
`invalid_decision`.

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

Expected: `"status": "planned"`, `"applicable": true`,
`"cp_binding": "decision_record"`. If the plan is `planned_not_applicable` or
`refused`, stop and record the reason. Do not move or delete anything to make
it applicable. `inventory_request_required` is the **likely result of this drill**, read
from the code: the machine deleted in step 7 leaves its deletion history in an
owner directory under the workspace's `fleet/`, and the planner then needs the
pinned inventory request of [teardown plan](../operator/node-teardown-plan.md)
(`--inventory-request FILE --inventory-request-sha256 SHA`, for the plan and for
the apply). No product command builds that request
([inventory diagnostic](../reboot-inventory-diagnostic.md)). Without one, record
the plan and its `unattributed[]`: the rest of this step cannot run, and the
report must say that apply, verify, the anchors and the receipt were not
drilled. Do not move or delete workspace content to get past it.

Take `<plan_sha256>` from that report, then check and apply:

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
  `/var/lib/shapebox-helper/console`, which no teardown tool removes.

Remove the control plane as [uninstall](../operator/uninstall.md) describes.
There is no product command for it: stop and disable the three control-plane
units, and record what is left.

```sh
systemctl disable --now shapebox-control-plane-backup.timer shapebox-control-plane.service
systemctl stop shapebox-control-plane-backup.service
```

### 11. Old-name sweep after the teardown (5 min)

```sh
sweep torn-down
find /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* -iname '*agents[-_]cloud*'
```

Expected: every count is 0, and no archived object carries an old name. The
anchors keep the archived files under `NNN-<basename>`, so an old name inside an
archive would show here.

### 12. Compose surface (15 min, any Docker host, outside the window)

The development Compose bundle is the other install surface R8 renamed. Run it
on a Docker host of the build architecture, with the commands of
[development Compose](../control-plane-compose.md) (image build first):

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
docker compose -f packaging/compose.yaml ps --format '{{.Name}}'
docker volume ls --format '{{.Name}}' | grep '^shapebox-dev_'
docker compose -f packaging/compose.yaml exec postgres psql -U shapebox -d shapebox -Atc 'select current_database(), current_user'
docker compose -f packaging/compose.yaml exec control-plane ls /run/shapebox
docker compose -f packaging/compose.yaml logs --no-color | grep -ciE 'agents[-_ ]?cloud'
```

Expected: `env` prints nothing (no old variable is set, so none is read);
`config --quiet` succeeds with only the `SHAPEBOX_*` variables; both counts are
`0`; every container and volume name starts with `shapebox-dev`; the database
and its user are `shapebox|shapebox`; the configuration is mounted at
`/run/shapebox`.

This project is disposable. Remove it and its volumes:

```sh
docker compose -f packaging/compose.yaml down --volumes
```

### 13. Record (20 min)

Write `docs/reports/r8-fresh-install-drill-<date>.md` with:

- the commit, the release version and the manifest's file list;
- every command of this page with its output, and each step's result;
- the four sweep directories (`baseline`, `running`, `rebooted`, `torn-down`),
  with `mounts.txt` of each, and the Compose counts;
- every finding, including each name that is not in the frozen table.

Before the report leaves the VM, remove secrets: no ticket, key, password,
database URL or bootstrap token, and no value from `environment.txt` without
reading it. The repository is public.

Then change the status line of this page to the date of the drill and link the
report.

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
