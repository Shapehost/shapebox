# LW4 create-kill tool (`lab-create-kill`)

Status: **NOT DRILLED.** The tool has unit tests only: fake process and
record states, and a synthetic directory tree. It has not run on any host.
This page credits no register row.

`cmd/lab-create-kill` is the G1 trigger and the G2 absence payload of the
[LW4 create-family kills](lw4-create-family-kills.md#gaps-before-this-window-can-run)
runbook. The logic is in `internal/createkill`. The tool is lab-only. It runs
as root on lab02 and nowhere else.

## `trigger` (G1)

```sh
lab-create-kill trigger --lab-confirm "$RUN" --run-id "$RUN" \
  --machine-id "$MID" --product-uuid "$UUID" --boot-id "$BOOT" \
  --kill K5 --target helper --operation "$OP" \
  --helper-config /etc/shapebox-services/helper.json [--timeout 5m]
# node rows add: --node-state "$NODE_STATE"   (K1 also: --command "$CMD")
```

Refusals. Nothing is frozen or signalled, and the decision is `refused:<why>`:

- `--lab-confirm` is missing or differs from `--run-id`;
- the row is not one of K1–K12 (step 8 is never a row), or `--target`
  differs from the row's unit;
- the ids are not 32 lowercase hex characters;
- the effective UID is not 0;
- the host's `/etc/machine-id`, DMI product UUID and boot ID differ from the
  arguments. The boot ID binds the run to one boot;
- the target unit is not `active/running`, or has been active for less than
  70 s (the pacing rule, `StartLimitBurst=5`);
- the frozen cgroup's `cgroup.freeze` does not read `0`;
- the unit's `MainPID` is not in its expected cgroup.

The marker loop polls about every 2 ms. It judges a record only when the
record is a regular file, non-empty, and parses as one JSON object. A
zero-length or partial record is never a marker. K3 and K4 are empty
directories. K4 also needs an empty `persistent/`, and K6 a non-empty disks
directory with no namespace.

At the marker, the tool freezes `$H/supervisor` (helper rows) or the node
unit's cgroup (node rows), and waits for `cgroup.events` to read `frozen 1`.
It then takes the record set. While the cgroup is frozen, it decides:

| Decision | When |
|---|---|
| `missed:W2` | any route, intent, started, stopped, ownership or network-claim record of the operation is zero-length or partial (LNX-19) |
| `missed:W1` | the namespace, host veth, cgroup leaf or a network claim exists and `prepared.json` is not complete (LNX-18) |
| `missed:child` | helper rows: `$H/supervisor/cgroup.procs` is anything other than exactly the helper's `MainPID` (an in-flight `ip netns add` would outlive the kill) |
| `missed:inbox` | node rows: any `command-inbox/*.json` is not complete |
| `missed:passed` | the records are already past the row's step |
| `missed:freeze`, `missed:deadline`, `missed:pid` | no frozen confirmation within 1 s; more than 4 s since the freeze; `MainPID` changed or left its cgroup between the pidfd open and the signal |
| `missed:hostile` | a name of the record set is a link or cannot be read |
| `missed:signal` | `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` reached the tool while the cgroup was frozen (the tool exits non-zero) |
| `killed` | otherwise: one `SIGKILL` through a pidfd opened on `MainPID`, sent while the cgroup is still frozen |

The tool then thaws the cgroup, on every path. The thaw is deferred before
the freeze write, so it also runs on a panic. From just before the freeze until
after the thaw, the tool holds off `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT`,
whose default action would skip the thaw. `SIGKILL` of the tool itself while
frozen cannot be caught: check `cgroup.freeze` reads `0` after every
invocation (runbook procedure step 4). After a miss the tool reads
`cgroup.freeze` back into `freeze_after`, and a value other than `0` makes it
exit non-zero. After a kill it waits up to
15 s for systemd to show `ExecMainPID` = the killed PID, `ExecMainCode=2` and
`ExecMainStatus=9`. It also checks that `cgroup.freeze` reads `0` again.
Without both proofs it exits non-zero and prints the receipt.

The tool makes three kinds of effect, and no others:

- the writes of `cgroup.freeze` (`WriteControl` refuses any other file, any
  path outside `/sys/fs/cgroup/` and any value other than `0` or `1`);
- the one signal;
- reads.

It never retries a kill. A second invocation refuses, because the unit is
restarting or is inside its pacing interval.

The receipt (`lw4-create-kill/v1`) holds:

- the host identity and the unit properties before the kill;
- the marker time and the freeze duration;
- the frozen record set (path, state, size for each record) and the
  supervisor PIDs;
- the step reached, judged from the records and not from the marker;
- the decision and the systemd kill proof.

## `absence` (G2)

```sh
lab-create-kill absence --run-id "$RUN" --machine-id "$MID" --product-uuid "$UUID" --boot-id "$BOOT" \
  --operation "$OP" --owner "$OWN" --mode restricted_ipv4_egress \
  --helper-config /etc/shapebox-services/helper.json \
  --c0 /root/lw4/c0.prom --metrics-url http://127.0.0.1:9464/metrics
```

The check is read-only. Its only commands are three fixed listings:

- `nft -j list tables`;
- `ip -n ac-persistent-<OP> -j link show`;
- `ip netns exec ac-persistent-<OP> nft -j list tables`.

It also makes one loopback `GET` of the CP's metrics. `--c0` is the A.2 metrics
text, which must be root-owned and mode 0600. Without `--c0` the CP class
reads `not_checked`, and the report then gives no verdict.

The check reports 13 classes. Each class is `gone`, `created`,
`not_applicable` (a network object that isolated mode never makes, observed
absent) or `mixed`:

- `route` (owner, operation, network mode and prepared command digest must agree)
- `owner_workspace`
- `lifecycle_records` (any other `<OP>.*` name in `persistent/`, such as a
  stop intent, is mixed)
- `disks_and_jail` (regular root and data disks at the prepared sizes)
- `ownership_records` (validated prepared and launched records, matching
  retained kernel intent if present, no receipt or extra record for a create)
- `network_claim` (a complete `.released.json` counts as gone)
- `netns`
- `host_veth`
- `nft_host`
- `netns_links` (`tap0` and `acpi…`)
- `nft_netns` (both `inet` and `arp acpn_…`, #705)
- `cgroup_and_vmm` (one matching process alone in the leaf, with the recorded
  boot ID, PID and start ticks)
- `cp_capacity` (vCPU, memory and disk must each equal C0 for cleanup or each exceed C0 for creation).

The verdict is one of three:

- `full_cleanup`: every class is gone or not applicable;
- `full_create`: every class is created or not applicable;
- `mixed`: anything else, including any link or unreadable name.

## Build and pin

Build from the reviewed merge commit. The build is reproducible: no VCS stamp,
no build ID and trimmed paths. Two builds from the same tree must give the
same hash.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
  -ldflags=-buildid= -o lab-create-kill ./cmd/lab-create-kill
sha256sum lab-create-kill
```

Record the pin in the LW4 run report: source commit, Go version
(`go 1.27.3`, from `go.mod`), the flags above and the SHA-256. The PR that adds
the tool records the hash of its own head. A later code change needs a new pin.

Recorded for PR #770: two builds in `golang:1.27.3` (linux/amd64) on the lab
host gave the same SHA-256,
`2f6fdec5312cf2433fce38ebdf854a5fb003753557072ab7d59bd9c0a14e9a41`. This hash
is for the PR's source **before review**. The review changed the source, so this
hash is **not a pin** and must not be delivered to lab02. Before the first LW4
use, rebuild from the reviewed merge commit of PR #770 (two builds, same hash),
and record that hash with the merge commit SHA in the LW4 run report. Only that
hash is the pin.

Delivery to lab02 follows the earlier lab tools
([retained D03 teardown, procedure step 3](retained-d03-installation-teardown.md#procedure-for-the-reviewed-lab-run)):

1. Deliver the binary into a new root-only run directory.
2. The binary must be root-owned, mode 0500, with a single link.
3. Verify the hash in a separate call before the first use.
4. Refuse to run a binary whose hash differs from the pin.

## Tests

`go test ./internal/createkill/` covers:

- record states;
- the step reached at every row;
- W1 and W2 detection;
- every refusal;
- each miss;
- the node-row freeze and the inbox rule;
- the empty-directory markers;
- the child rule;
- the kill proof;
- that the cgroup is thawed on every path;
- the absence report against synthetic trees (full create and full cleanup
  in both modes, each residue, each missing object of a full create);
- the closed listing set;
- the openat2 reader against a real tree with links.
