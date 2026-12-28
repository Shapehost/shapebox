# LW18: two-host lab (host admission, inventory, install, tunnel, object store, fence evidence)

**Installed drill pending.** The [16 December Paris inventory](../reports/lw18-paris-inventory-2026-12-16.md)
covered only the initial hardware worksheet. Both hosts and their keys
were removed. No pinned harness or installed workload ran. Pool admission
and the [LW18 gates](../lab-evidence-plan.md#groups-b-to-e) remain open.

The [M0/M2/M4 exit-gate audit](../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md#m0-b-single-host-work-to-start-now)
requires independent hosts. A new run needs fresh **H-HOST** approval.
`scripts/lab/lab_identity.py` still admits only `agents-cloud-m0-01` and
`agents-cloud-m0-02`. Each new host needs a separate reviewed pin (§2).

This runbook covers the following steps.

- **§0** human gates;
- **§1** host admission and inventory;
- **§2** the identity pin;
- **§3** a reproducible install on both hosts;
- **§4** the network tunnel to the CP;
- **§5** the object store;
- **§6** fence evidence;
- **§7** the P0-12 record and the M0 matrix;
- **§8** the two-host cases;
- **§9** stop conditions, teardown and evidence.

Durable suspend and fenced recovery have their own design: M5-06,
[`docs/design/m5-06-durable-suspend-fenced-recovery.md`](../design/m5-06-durable-suspend-fenced-recovery.md)
(status Proposed, merged in [PR #842](https://github.com/Shapehost/shapebox/pull/842)).
Only [synthetic publication tests](../reports/checkpoint-publication-2026-12-14.md)
exist for the upload path. This page does not
repeat that design. It prepares the hosts, the fence targets and the
fingerprints that design's §9 lab plan assumes, and it points to the design
by section. When #842 or a later version changes those sections, follow the
design.

## Terms

- **Host A**: the node of install A. In tier 1 this is lab02 on parent P. In
  tier 2 it is the first of two dedicated hosts.
- **Host B**: the new independent host (H-HOST).
- **CP**: install A's control plane. In tier 1 it runs on lab02, so lab02 is
  both host A and the CP. Every drill that makes a host unavailable must
  therefore make **host B** the unavailable source in tier 1, with host A as
  the destination (§8). Powering off lab02 would remove the CP that admits the
  restore.
- **Tier 1 / tier 2**: the two options for the second host in the
  [audit, "The second host: what to provide"](../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md#the-second-host-what-to-provide).
  Tier 1 is enough for M2 and M4, and for M0 if the owner accepts lab02 as
  host A. Tier 2 is what M0-01 says literally ("two dedicated test hosts").

## Rows this window targets

Rows are credited only when a merged report from a drilled run cites them.

| Row or task | What LW18 supplies | Section |
|---|---|---|
| M0-01, P0-09, [INS-03](../security/findings-register.md#ins-03) | Inventory of both hosts, CPU and runtime differences recorded, the homogeneous-pool answer | §1 |
| M0-02, P0-12 (part) | Two-host run instructions (this page, drilled), reproducible install on both hosts | §3, §7 |
| M0-11, D-02, [INS-18](../security/findings-register.md#ins-18) | The Host B column of the matrix; dedicated-host baselines (cold and cached boot, terminal and desktop latency) | §1, §7 |
| M0-09, M0-10 | 100 Linux and 100 Android cycles on representative hardware | §7 |
| [LNX-05](../security/findings-register.md#lnx-05), [LNX-17](../security/findings-register.md#lnx-17), [LNX-03](../security/findings-register.md#lnx-03) (two-host part) | Placement races on two real nodes, rescheduling after a host fault, isolation across hosts | §8 |
| M4-02, [SNP-04](../security/findings-register.md#snp-04) | Tier 1 restores a verified snapshot on host A (CP) with source host B unavailable. Tier 2 allows either direction. | §8 |
| M5-06, [CKP-08](../security/findings-register.md#ckp-08) | Durable suspend and fenced same-class recovery, per the M5-06 design §9 | §6, §8 |

## §0 Human gates

On 16 December 2026 the owner limited the two-host window to **24 hours
including cleanup**. Apply any shorter rental or cost limit first. Start
the clock at the first allocation request. Reserve cleanup time for both
hosts and their keys. Stop before starting any case that cannot finish
and be cleaned up inside the remaining window. Report unrun cases as
pending. The separate continuous 72-hour soak cannot fit here.

The first Paris pair had a **one-time** limit of four hours total elapsed
and €8.12 before VAT including cleanup. Approval covered Ubuntu setup on
the OS drive and the read-only §1 worksheet. It excluded data drive
formatting, firewall changes, test reboots, fencing, Shapebox installation
and workloads. That approval ended with cleanup.

Before each case, run the [offline time check](../../scripts/lab/lw18_window.py)
with UTC Unix seconds. Use the first request for either host and the
earliest rental deadline. Calculate the cost deadline independently from
the approved total, both rates and billing increments. Reserve enough
time to verify removal of both hosts and keys. Include observation and
failure handling in the case duration. Defer if any input is unknown.

This example uses synthetic times. One hour has elapsed. The earlier
cost deadline leaves three hours for the case and cleanup combined.

```sh
python3 -IB scripts/lab/lw18_window.py --first-request 1800000000 \
  --observed-now 1800003600 --rental-end 1800018000 --cost-end 1800014400 \
  --case-seconds 7200 --cleanup-seconds 3600
```

Exit 0 means the supplied durations fit. Here the margin is zero, so
even a one-second delay requires a new calculation. Exit 1 means defer
the case. Exit 2 means invalid input. Record the cutoff and margin with
the worksheet. The tool starts no work and always reports
`admission=false`.

Record each applicable gate in the report. Stop before a step if its
required approval or evidence is missing.

| Gate | Question | Needed by |
|---|---|---|
| H-HOST | Record the tier, provider, SKU, cost and approved scope for each host. Obtain written permission for data drive formatting, firewall changes and test reboots before the installed drill. | Allocation and inventory within scope, then §3 onward with installed approval |
| H-HOST-A | Tier 1 only: does lab02 on P count as host A for M0? (audit, M0 (c)) | §7 |
| H-PIN | Review and approve the Python and Go identity pins for each new host (§2) | Pinned §1 collector, §3 onward and every harness |
| H-TUN | Authorization for the tunnel end on P or lab02 (P is shared, so its firewall is not ours to change unasked) | §4 |
| H-OBJ | Use [the selected MinIO VM](../decisions-brief.md#storage-and-retention) with versioning enabled, independent of both hosts. Verify the actual endpoint and retention settings before use. For the M5-06 cases also object lock with a default retention, kept at least as long as the CP backup retention (the consumption marker's preconditions, M5-06 §4.6 and Q8) | §5, §8 M4 and M5 cases |
| H-PWR | Require explicit power control approval for each dedicated source via BMC or provider reset API. Never fence the host running the CP. | §6, §8 |
| M5-06 Q3, Q4 | **Blocked.** Keep remote suspend off. Before any real guest memory upload, including a canary, verify source encryption and the deployment's own external key manager, separate from storage. Use synthetic data to prove storage access cannot release keys and to test revocation, rotation and recovery ([design §2.5](../design/m5-06-durable-suspend-fenced-recovery.md#25-encryption-and-key-custody)) | §8 M5 RAM cases |
| M5-06 Q1, Q2 | M5-06 owner questions: whether lab03 counts as same-class, and who may attest fence evidence (design §10) | §6, §8 M5 cases |

## §1 Host admission and inventory

Run on each host before any install. Everything in this section is
read-only. Steps 1–8 of the
[M0 lab options admission checks](../m0-lab-options.md#admission-checks-before-scaling-a-provider-experiment)
apply unchanged. This section adds the inventory record.

### 1.1 Admission (refuse the host if any fails)

1. Bare metal, dedicated to this project, with no other tenants. Not a
   Hetzner Cloud VM, because nested virtualization is unavailable there. In
   tier 1, a nested cloud VM counts only as independent compute for M2 and M4.
2. `/dev/kvm` exists, KVM API 12, and `vmx` or `svm` is in the CPU flags.
3. cgroups v2 is mounted unified at `/sys/fs/cgroup`.
4. Ubuntu Server 24.04 LTS on x86_64. In tier 2, both hosts run the same
   kernel package.
5. A separate local NVMe data device of at least 500 GB (1 TB recommended)
   that we are authorized to format. It is not network block storage.
6. SSH keys only, and a rescue console or provider reset API (H-PWR).

### 1.2 Inventory record (both hosts, same commands)

Keep each host's inventory in a separate protected directory. Hash each
raw output and exclude secrets. Record the initial identity for §2 before
using a pinned harness. Once the identity change is approved and merged,
the [pre-install inventory procedure](lw18-preinstall-inventory.md)
covers part of this table on an eligible blank NVMe host. Capture before
formatting, retain the same-boot review and verify the independently
pinned inputs offline. The blank-device procedure does not cover an
already provisioned data volume or a nested reference host.

Collect the remaining facts separately. Add the XFS observations after
the data filesystem is prepared and KVM API evidence from the boot smoke.
Mark facts still unavailable at the time of collection as pending.

| Fact | Source |
|---|---|
| Hostname, SMBIOS system UUID | `hostname`, `/sys/class/dmi/id/product_uuid` |
| BIOS vendor, version, date | `/sys/class/dmi/id/bios_{vendor,version,date}` |
| CPU vendor, family, model, stepping, model name, flags | `/proc/cpuinfo` (first processor), `lscpu --json` |
| Microcode | `/sys/devices/system/cpu/cpu0/microcode/version`, and the `microcode` line of `/proc/cpuinfo` |
| Kernel | `uname -r`, `uname -v`, `/proc/cmdline` |
| KVM | `/sys/module/kvm_*/parameters/*` (nested, and so on), the KVM API from the boot smoke |
| Memory | `/proc/meminfo` (`MemTotal`), `dmidecode -t memory` (ECC) if allowed |
| Storage | `lsblk --json -o NAME,SIZE,MODEL,SERIAL,ROTA,TYPE,MOUNTPOINT`, `xfs_info` of the data mount |
| Network | `ip -j addr`, `ip -j route`, `ip -6 -j route`, the NIC driver and firmware (`ethtool -i`) |
| Packages | `dpkg-query -W` output, hashed and kept |

The checkpoint class tuple (CPU fingerprint, microcode fingerprint, host
kernel, Firecracker and jailer versions, device layout, plus a **KVM
platform** component: KVM supported CPUID, MSR lists and feature values, KVM
module parameters, TSC frequency and scaling, clock source, `address sizes`
and `bugs`) and its digest are defined in the **M5-06 design §3.1**. Record
the tuple for each host with the product's own `Compatibility` fields and the
helper's KVM platform observation, once a release that reports them is
installed (§3). No KVM platform collector exists today; the design's slices
S2 and S3 add it. Do not compute the tuple or the digest by hand here: the
§1.2 KVM and `/proc/cpuinfo` facts are inventory, not the class. The class rule decides
whether a RAM checkpoint may move. Disk restore (M4) has no CPU requirement.

**Homogeneous-pool answer (M0-01).** Compare host A and host B field by field.
In tier 1, lab02 is nested with host-passthrough vCPUs on P, so it never
matches a bare-metal host B for RAM restore, even with the same CPU model. In
tier 2, record either "candidate pool" (every class field equal) or the first
differing field.

## §2 The identity pin (separate reviewed change)

Every lab harness refuses an unpinned host. `lab_identity.py` and
`labidentity/identity.go` check the exact hostname and SMBIOS UUID. See
[the lab README, "Pinned second Linux lab"](../../scripts/lab/README.md#pinned-second-linux-lab).
Before using a pinned collector or starting §3, repeat these steps for
host B in tier 1 and for **both dedicated hosts** in tier 2.

1. From the initial §1 worksheet, take the host's hostname and `product_uuid`.
2. Open a PR that adds exactly one entry to both files, with tests that a
   swapped or changed UUID refuses. The PR must be reviewed, and H-PIN must
   approve it.
3. Rebuild and repin every Go lab binary that embeds the guard, as the README
   requires. Deliver the complete source inventory to that host.

Do not run a harness on a new host until its pin has merged.

## §3 Reproducible install on both hosts

The goal is one signed release N, installed from the same artifacts on both
hosts, with receipts that show it.

1. **Host A.** Tier 1: install A from [LW1](release-n-lab02-install.md)
   (release N, fresh install, enrollment, Ready). Tier 2: the same procedure
   on dedicated host A, with its own reviewed install-tool pin.
2. **Host B preparation** (P0-02, after the §2 pin):
   - format the data device as XFS with `reflink=1` and `prjquota`, and mount
     it at `/var/lib/agents-cloud`. The runtime needs same-filesystem reflinks
     and has no full-copy fallback;
   - create `reports/` and `runs/` as root:root mode 0700 directories, as in
     [the lab README, "Fresh lab harness storage prerequisites"](../../scripts/lab/README.md#fresh-lab-harness-storage-prerequisites);
   - add our own nftables table only, and change no other ruleset.
3. **Deliver release N to host B.** Use the same signed archive and the same
   digests as host A (LW1 B.1 and B.2). Check every digest on host B before
   use. A rebuild is not the same release: if the digests differ, stop.
4. **Pre-install slot on host B.** The Linux 100-cycle harness
   (`service_split_smoke.py`, used by the
   [release-N 100-cycle runbook](release-n-linux-100-cycle.md)) refuses a host
   that already has installation paths, a loaded node or helper unit, or the
   `agents-cloud` account. Run it on host B after the §2 pin and steps 2–3,
   and **before** step 5, as LW8 runs in slot S0 after release N is delivered
   and before install A. It also needs host B's own disposable localhost
   database `agents_cloud_test` (the harness refuses any other). A failed run
   that is `retained_for_recovery` keeps its installation paths and blocks
   step 5 until its typed recovery is done. In tier 2, reserve the same slot
   on host A before step 1's install. The cycle result is reported under §7.
   Running it after the install would need a reviewed installed-product
   driver, which does not exist today.
5. **Node install on host B.** Follow [service install](service-install.md)
   and [node enrollment](../node-enrollment-setup.md):
   - the CP issues an enrollment ticket for pool `lab`;
   - host B's agent enrolls over §4's tunnel with the pinned server CA and
     node CA;
   - run the split services (helper as root, node agent as its own account)
     and the same service-split checks as LW1 E.2.
6. **Ready.** Host B shows Ready, with `artifact_policy_approved` and
   `linux_smoke_current` true, within 5 minutes, as in LW1 E.3.
7. **Reproducibility evidence.** For both hosts:
   - the install receipts;
   - a digest comparison of every installed artifact (they must be equal);
   - the package lists from §1.2, with differences listed;
   - a repeat of the install apply, which must report `replayed: true`.

   Any difference other than host identity is a finding to explain before
   §8.

## §4 Network tunnel to the CP

Nodes enroll and heartbeat by outbound mTLS to the CP. In tier 1 the CP is on
lab02, behind libvirt NAT on P, and P's uplink is Wi-Fi. Host B cannot reach
it without a tunnel.

1. **Shape.** A WireGuard site-to-site tunnel. One end is on host B. The other
   end is on lab02 itself (preferred, because it touches no shared
   configuration on P), or on P with H-TUN. The CP's node listener is reachable
   from host B only through the tunnel. Expose nothing publicly.
2. **The listener does not accept tunnel traffic as installed.** The LW1
   install binds the CP to `127.0.0.1:18443` only, and its server certificate
   names only `127.0.0.1` (`scripts/lab/release_n_lab02_install.py`: `PORT`,
   `ORIGIN`, `control_plane_config()`, `server_tls()`, and the post-install
   check "CP must listen on loopback only"). A route to lab02's tunnel address
   alone therefore reaches nothing, and a node that dials the tunnel address
   fails certificate verification. Before §3 step 5, one of these must be
   reviewed and in place. Neither exists today:
   - **(a) Loopback-preserving forward, no install change.** On host B, a
     supervised forward from host B's `127.0.0.1:18443` to lab02's
     `127.0.0.1:18443`, carried over the tunnel. For example, an SSH local
     forward to a restricted account with `permitopen="127.0.0.1:18443"`, the
     same pattern as LW1's `route-account`. The node's `server_url` is then
     `https://127.0.0.1:18443`, so the certificate still matches. The forward
     needs its own systemd unit on host B with restart, and its own review.
   - **(b) Install-tool change.** A reviewed install-tool change that adds a
     listener on the tunnel address and a certificate SAN for it. This changes
     install A's shape, so it belongs to the H-N2 install-shape decisions of
     LW1, not to this window.
3. **Keys.** Generate the WireGuard keys on each end, and keep the private
   keys in root-only files outside Git and outside evidence folders. Record
   only the public keys and their SHA-256.
4. **Allowed IPs.** Allow only the two tunnel addresses and the CP's node
   listener port. The tunnel does not carry guest traffic, and it is not a
   route between the guest networks of the two hosts.
5. **MTU.** Set the MTU explicitly, then check it with a do-not-fragment
   probe of the TLS record size.
6. **Measure the link.** Before enrollment, and again at each window: RTT
   (p50/p95 of 100 probes), loss, and the CP's TLS handshake time measured
   from host B. These numbers are part of the M0 record, because every two-host
   latency includes them.
7. **Failure behaviour (observe, do not assume).** Bring the tunnel down for
   longer than the heartbeat bound on purpose, once, with no workload on host
   B. Record:
   - how host B's node state changes in the inventory;
   - that no machine is rescheduled because of it;
   - recovery after the tunnel returns.

   This rehearses only the node-state half of the partition case that M5-06
   §4.4 calls C6. With no workload on host B it cannot show C6's rule ("do not
   launch a second copy"); that needs a running machine and is not part of
   this step.
8. Tier 2: put both hosts on a private link in one datacenter, and move the
   CP to a host that both nodes reach without NAT. This section then reduces
   to steps 4–7, and option (b) of step 2 becomes the normal listener.

## §5 Object store

1. **Placement.** The store must not be on host A or host B, so that losing
   the source host does not lose the snapshot (D-05). It must be reachable
   from both nodes over TLS.
2. **Acceptance.** Run [object-store provider acceptance](object-store-provider-acceptance.md)
   P1–P3 against the chosen store (contract suite, versioning and object-lock
   check, least-privilege credentials) before any case that publishes to it.
3. **Credentials.** Keep them in root-only files on each node, separate per
   node where the provider allows it. They are never in Git, evidence or
   reports.
4. **Reachability.** From each host, record the store's TLS certificate chain
   digest and an authenticated `HEAD` latency (p50/p95).

## §6 Fence evidence

Recovery on host B from host A's state is allowed only with fence evidence.
CP epochs alone are not fencing (`docs/implementation-tracker.md`, M5 exit
gate). The evidence model (Part A authority closure, plus one of E1 power-off,
E2 boot change or E3 relinquish) and its refusal rules are defined in the
**M5-06 design §4**. This section only prepares the facts that model needs,
before any failure:

1. **Fence target per host.** Record, for each host, the power-control target
   that an operator would use:
   - For lab02, record the libvirt domain name and UUID on P.
   - For each dedicated host, record its BMC or provider server ID.
2. **Two views of one machine.** Record the SMBIOS UUID that the host itself
   reports (§1.2), and the UUID that the hypervisor, BMC or provider shows for
   the target. They must match, as the binding in M5-06 §4.2 requires. Until
   the `shapebox node fence-target` command and the heartbeat field of that
   design exist, keep the binding as a reviewed evidence file:
   `fence-targets.json`, with each host's node ID, kind, target ID, both UUID
   views, and who recorded it and when.
3. **Power authority.** Write down who holds H-PWR for each target, and the
   exact command or console action. Do one dry read of the power state
   (`virsh domstate`, BMC or provider status) and record it. Do not cut power
   in this section.
4. **E1 capture form.** Prepare a template that a later drill fills in:
   target ID, the UUID observed on the hypervisor or BMC side, the fence
   intent's nonce, power state before and after, timestamps from the
   controlling side (information only; M5-06 §4.1 orders by CP time), and the
   digest of the console or API output. For a libvirt target also record the
   state reason (`destroyed` or `shutdown`, never `saved`), that
   `virsh dominfo` shows no managed save, and that the domain has no snapshot
   with memory state; M5-06 §4.1 refuses a power-off that preserves memory. The drill itself belongs
   to §8 and M5-06 §9.

## §7 The P0-12 record and the M0 matrix

P0-12 requires: "two-host run instructions, exact dependency matrix, at least
100 Linux and 100 Android lifecycle cycles, failure analysis,
latency/resource measurements and reviewer disposition"
([prerequisites](../prerequisites.md)). Use the
[lab qualification report template](../lab-qualification-report-template.md)
and fill it as follows:

| P0-12 element | Where it comes from |
|---|---|
| Two-host run instructions | This page, as drilled, with every deviation recorded |
| Exact dependency matrix | §1.2 for both hosts. This adds the Host B column to the [baseline report](../reports/m0-baseline-and-compatibility-2026-11-17.md), plus the facts that report lists as not recorded |
| 100 Linux cycles | [Release-N Linux 100-cycle](release-n-linux-100-cycle.md) on host B (and on host A in tier 2), in the pre-install slot of §3 step 4, after the §2 pin |
| 100 Android cycles | [Android managed acceptance](android-managed-acceptance.md) on host B with cold readiness and 2 cycles, then a separate 100-cycle run. Host B must pass `admit()` of `scripts/lab/android_managed_contract.py` |
| Latency and resource measurements | The [M0 baseline measurement tools](m0-baseline-measurement-tools.md) (merged in [PR #854](https://github.com/Shapehost/shapebox/pull/854), NOT DRILLED): cold and cached boot timing per image, and terminal and desktop latency through the product route. Both need the §2 pin to run on host B. Record the §4 link numbers beside them |
| Failure analysis | Every failed run kept and diagnosed before a rerun (M0 gate: "without unexplained state loss") |
| Reviewer disposition | M0-12, with the owner's sign-off |

Where both hosts have verified inventories, attach the
[offline comparison](lw18-preinstall-inventory.md#compare-two-verified-inventories-offline)
and review each difference alongside the supplemental §1.2 observations.
The comparison cannot establish physical independence, admission or a RAM
checkpoint class. In tier 1, label lab02 as a nested reference. Only host B
provides dedicated-hardware measurements.

Record the Linux disk campaign separately from the
[network witness campaigns](network-checkpoint-witness-controller.md#separate-100-cycle-acceptance).
Keep the two-cycle and 100-cycle results distinct for network and Android.
Report Android cold readiness with its first two-cycle run. Link failures,
cleanup and reruns to each host's exact configuration.

For tier 2, the [offline campaign checker](../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
can help identify configuration differences.
If `linux_disk_100_max_host_aliases_per_context` is below two, no pair
of host aliases has complete disk runs with matching profile, release
and harness aliases. Identify and explain any differences. Even when
the maximum reaches two, verify which pair and release it covers using
the protected ledger, host inventories and installation receipts.
Supply the two reviewed host aliases and exact configuration in the
optional `selection` object. A `selected_linux_disk_100_complete_host_count`
below two means the ledger lacks a complete matching run for at least
one selected host. Even a count of two cannot prove that the aliases
represent independent physical machines.

For network checkpoints, provide `selection.linux_network` with the
host under test from the selected pair, profile, release and harness.
Check `selected_linux_network_2_complete` and
`selected_linux_network_100_after_2_complete` against the separate
[network witness proofs](network-checkpoint-witness-controller.md#separate-100-cycle-acceptance).
A complete campaign elsewhere can clear the overall missing campaign
list even when both selected results are false.

For the Android rows, include `selection.android` with the exact mobile
profile, release and harness. Check both `selected_android_2_complete`
and `selected_android_100_after_2_complete` against the original host B
receipts. Overall campaign totals include other hosts and releases.
Review the recorded order, cold readiness and cleanup separately.

Check `selected_android_100_missing_prior_two_cycle_context` and
`selected_linux_network_100_missing_prior_two_cycle_context` when selected.
Reconcile each count against all 100-cycle attempts that lacked an earlier
completed pilot for the exact host, profile, release and harness. Even if
a later pilot and long run both passed, review every earlier attempt.

Review the selected undiagnosed counts for disk, network and Android
alongside the historical completions. For example, a successful Android
pilot followed by a failed cold readiness check can leave
`selected_android_2_complete` true and
`selected_android_2_undiagnosed_runs` at one. Find that attempt in the
protected ledger and investigate before repeating the pilot. Reconcile
the global `undiagnosed_runs` separately for other hosts and releases.

Compare each historical completion with `selected_attempts` for that
disk host, pilot or long run. A host that passed 100 disk cycles and
later failed one of 100 can still contribute to the completed host count.
Even after diagnosis and successful cleanup, `latest_complete` stays
false until a later matching run completes. Check `latest_counts` against
the last matching row and reconcile the `incomplete_runs` count with
the original findings and reruns. If both latest fields are null, the
ledger contains no attempt for that selection.

Review `selected_cleanup` for each disk host and each selected pilot
and long run. Compare `failed_runs` with `latest_ok` and check every
failed cleanup against the protected receipts. A diagnosis or a clean
rerun cannot establish that earlier resources were removed.

For M0-12, present Linux, Android, storage and checkpoints for independent proceed or revise
decisions. Use measured throughput and remaining bookings to update the
delivery estimate.

## §8 Two-host cases

Run the M2 placement matrix below first. The remaining cases follow
their own procedures in the order listed after the matrix.

### M2 placement and contention (LNX-05)

**Pending installed evidence.** Apply §§0–4 and §9. This procedure grants
no access or allocation. Run only on an approved disposable pair with
workloads, configuration changes and read-only accounting in scope.
It involves no fault injection, power change or rescheduling.

1. Record the signed release, both installed identities, boots, node
   generations and qualification deadlines. Require exactly two eligible
   Ready nodes in the isolated pool. Both must accept the same approved
   Linux template. Record their order from the control plane's
   `ORDER BY n.id` as first and second, independently of labels A and B.
   Require a quiet baseline with no competing tenants or outstanding holds.
2. Save the original budgets. Use the [Linux workflow](linux-user-workflow.md)
   with separate administrator and operator sessions. Set each node to one
   slot with `shapebox user node-capacity-set`. A slot costs the template's
   vCPUs, memory plus overhead and disk plus snapshot allowance, in MiB
   for both byte budgets. Verify physical headroom separately, including
   the qualification reserve. Defer if either host cannot support the slot.
   Use `shapebox user project-quota-set` for two fixture projects P and Q
   in that pool. Allow P three slots and Q two, including machine counts,
   unless a row specifies less. Read back the effective limits.
3. For each request use `shapebox user create` with the operator's
   connection flags, `--project`, `--template` and a fresh `--request`.
   Use separate authenticated state directories for concurrent callers.
   For a race, release both callers from one barrier. Record monotonic
   send and response times on the same coordinator and corroborate
   overlapping requests with CP timing. Mark unproven overlap pending.
   Keep the same caller and state directory for the explicit replay only.
4. Start each row empty. Reconcile each sequential step and both sides of
   a race before cleanup. For every admission use `shapebox user watch`
   with `--project`, `--operation` and a bounded `--timeout`. Verify
   `shapebox user machines --project` with the same connection flags shows
   the admitted identity, `observed_state=running` and `runtime_current=true`.
   Check the assigned host's VMM and network ownership and absence on
   the other host using the [LW4 read set](lw4-create-family-kills.md#b-names-and-reads).

| Case | Requests | Required observations |
|---|---|---|
| Sequential spill | Create in P three times, waiting for each result | One node, then the remaining node, then HTTP 409 `no_capacity`. Both slots remain occupied. |
| Last node slot | Admit one in P on either node. Race P against Q for the other slot | Exactly one new admission on the remaining node and one HTTP 409 `no_capacity`. Replay the winner's identical create while full. Require the original operation, machine, generation and assignment with no additional charge or launch. |
| Last project slot | Limit P to one machine with two slots of resource quota. Race two distinct creates in P | One admission and one HTTP 409 `quota_exceeded`. A subsequent Q create must occupy the other node. |

The [scheduler](../../internal/machines/admission.go) can skip locked
candidates and can return `no_capacity` on retry exhaustion. A refusal
alone cannot establish saturation. Record any departure from ID order
and leave the order check pending if a skipped lock cannot be ruled out.
Confirm HTTP status in correlated control-plane evidence. The CLI shows
the refusal code. Check only resources applicable to the network mode. For every observation use one
read-only repeatable-read snapshot. Reconcile [usage](../../internal/machines/store.go)
by node and project against the recorded ceilings. Check the
[admission invariants](../../internal/machines/scheduling_capacity_integration_test.go)
for this run before deletion. Each winner needs one create operation,
one matching incarnation, one unreleased reservation and one
`operation.requested` outbox event. Match the watch history to that
operation. Refused requests must leave no new admission rows or events.

After each row, use `shapebox user stop` then `shapebox user delete`
with the connection flags, project, machine and distinct request names.
Watch each operation to completion. Verify compute release after stop,
disk release after delete and return to baseline on both hosts including
disks, VMMs, cgroups, TAPs, namespaces and network claims. Preserve
required journals. Restore and verify saved budgets before leaving the
case. On uncertainty, unexpected results or lost observation stop under
§9, preserve evidence and reconcile before any further mutation.
Report each row separately with times, identities, request outcomes,
charge deltas, cleanup and evidence digests under §9. This leaves
LNX-04 pressure, LNX-17 interruption and LNX-03 isolation separate.

### Two-host case order

1. **M2 (LNX-05, LNX-17, LNX-03 part).** Placement races and spill across the
   two Ready nodes. Rescheduling of an interrupted create after a host fault on
   the node without the CP (host B in tier 1), with the same absence checks as [LW4](lw4-create-family-kills.md)
   on both hosts. Hostile-guest isolation across hosts with the
   [LW6](lw6-hostile-guest-network.md) probes. LNX-18 and LNX-19 stay blocked
   on decision N3.
2. **M4-02 (SNP-04).** In tier 1: publish a verified snapshot from **host B**
   to §5's store, make host B unavailable with H-PWR, and restore on host A,
   where the CP keeps running. In tier 2, with the CP on neither node, either
   direction works. Apply the evidence requirements below.
3. **M5-06 (CKP-08).** Fingerprints, class canary, C2 failover with E1, the
   tripwire, the C3 refusal, the source's return, tamper and cleanup: in the
   order of the M5-06 design §9. The design's sketch powers off "A". In tier 1,
   read that as **host B** (the source) and restore on lab02, because lab02
   carries the CP. In tier 1 a same-class pair also needs the class digests of
   §1 to match, which a nested lab02 and a bare-metal host B do not (§1.2). So
   the RAM cases need tier 2, or the owner's M5-06 Q1 answer that a nested
   lab03 on P counts as same-class (then the pair is lab02 and lab03 under
   H-VM2, not host B). Keep these cases off until §2.5 of the design is verified
   and the design's source slices
   (through S7b and S8) are merged, in one release installed on both hosts.
4. **M0.** §7's cycles and baselines, then the M0-12 review.

### M4-02 installed restore evidence

Keep each case pending until §0 approvals cover the hosts, power actions
and independent store. Use only disposable test publications. Obtain
explicit owner approval for each fault and its repair, including any
retained versions. Never change retained archives or bypass host pins.

For the same-host paired fixture, stage `publication_import_abort_fixture.py`
and `publication_crash_fixture.py` with `paired_snapshot_fixture.py`
even for runs without an abort. The reader compares the local ready
record and seals to the catalog, including source and captured disk
hashes and sizes. It does not reread disk bodies. Verify the stopped
machine, disk owner, command and shutdown evidence against the manifest
before using that snapshot.

Use a fresh 128-bit challenge for each run. Keep its SHA-256 with the
queue and marker observations. Verify both original markers and the
captured queue on source restart before changing either. Check that
each marker belongs to its expected filesystem and that root and data
are distinct. Device numbers can change across boots. Same-host reads
do not establish source loss or independent recovery.

- **Before source loss.** Write and sync distinct synthetic markers on
  the guest root and data disks. Record each path, mount and SHA-256,
  both node IDs, the publication ID and the verified manifest SHA-256.
  For an interrupted upload, record the interruption before manifest
  commit, absence of a restorable publication and successful retry under
  the same publication ID before proceeding.
- **Source unavailable.** Record §6 power evidence before restore and
  through guest verification. Distinguish loss after staging release
  from loss after verification while source staging is still held.
  For the latter, show the CP still holds the source reservation and
  transfer reference during target recovery. Verify their release on
  the source's approved return. If the release raced ahead, leave the
  pre-release case pending.
- **Separate refusal cases.** [LW9 A6](object-store-provider-acceptance.md#a6-a-tampered-chunk-is-refused-before-any-import)
  covers a corrupt chunk (`integrity_mismatch`). Its driver cannot
  stage a missing chunk. That case needs a separately reviewed fixture
  and an authenticated 404 with S3 `NoSuchKey` for the referenced
  object (`store_missing`). A generic HTTP 404 is inconclusive.
  A permissions probe, timeout or 403 cannot establish this result.
  For each fault record the target operation ID, five counted failures,
  automatic abort, no import seal or guest start, release of target
  reservations and preservation of the remote charge.
- **Successful control.** After each approved repair, verify the original
  manifest pin and both disks' referenced objects. Where lab02 is an
  approved active verifier, use [LW9 signed reads](object-store-provider-acceptance.md#verify-stored-objects).
  If lab02 must remain off, use a separately reviewed verifier on the
  approved target. Preserve all host pins. Use a new restore
  request. Record the target machine and operation IDs, boot on the
  independent target and guest reads matching both original marker
  hashes on their respective mounts. A `running` state alone is
  insufficient. Keep the source off until these reads finish.

## §9 Stop conditions, teardown and evidence

Stop, record the state and ask the coordinator when:

- a §1 admission check fails, or a §1.2 fact changes between windows
  (provider maintenance or migration);
- a §3 digest differs, or an install is not reproducible;
- the tunnel carries anything other than CP node traffic, or the CP becomes
  reachable outside it;
- a fence target's two UUID views disagree;
- a drill would power off the host that carries the CP;
- any harness refuses identity on either host. Do not work around the pin.

**Teardown.** Take down the host B install with the reviewed teardown tool for
release N, then remove the tunnel (both ends, keys destroyed), revoke the
object-store credentials, and read back their absence. Host A follows its own
teardown procedure. Verify removal of each rented server and its temporary
keys within the shared window. Record the end state of
both hosts.

**Evidence layout.** Keep public receipts and digests under the report's
evidence folder. Keep anything with secrets or tenant bytes (keys, tickets,
credentials, raw console captures) only in the window's `private/` folder,
never in Git. Reports cite such files by digest.

## What this page does not do

- It adds no host pin and does not authorize any host, provider or firewall
  change.
- It does not define the fencing, class or durable-checkpoint rules. Those
  are in the M5-06 design (#842).
- It runs nothing, and it credits no row.
