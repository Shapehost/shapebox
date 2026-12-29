# A separate minimal Linux rehearsal on lab02, 13 December 2026

**Hold installation.** The smallest useful rehearsal is a single restricted
minimal guest on an otherwise empty installation. It would test placement,
a guest job and a typed stop and delete. The full
[L01 procedure](../plans/completion/delegation.md#l01), the desktop
workflows and the reviewed order remain mandatory. No host was contacted.

The [profile review](release-n-profile-sequence-2026-12-13.md) identifies
a specific obstacle to doing this early on lab02. A completed teardown
leaves anchors that can block the next teardown. Before using any fresh
baseline, demonstrate how to return it to the required state without
disturbing retained evidence or consuming the only clean L14 slot. A
separately approved disposable environment may be needed. Recompute all
bounds there. The calculator below models the recorded lab02 hardware only.

## Offline arithmetic

Use the [calculator](../../scripts/lab/minimal-capacity/main.go) on a
private, sanitized observation. The [example](../../scripts/lab/minimal-capacity/testdata/synthetic.json)
is entirely synthetic. It has exactly zero remaining XFS margin after
its illustrative growth allowance and the shared floor. It supplies no
evidence of usable space or readiness on lab02.

```sh
go test -race -count=1 ./scripts/lab/minimal-capacity
go run ./scripts/lab/minimal-capacity <scripts/lab/minimal-capacity/testdata/synthetic.json
```

Supply one UTF-8 JSON object of at most 16 KiB on stdin. Keep the example's
field order and explicit counters. Whitespace can vary. The compiled command
returns 0 if all modeled inequalities hold, 1 with a list of shortfalls, or
2 for invalid input or an output error. Use the compiled command when
checking exit codes. A zero exit covers arithmetic only.

Both scenarios assume the 2 GiB root and 1 GiB data image already reside on
the selected direct XFS. Both budget a matching initrd for the proposed
restore-capable profile, even during the single-create control. Use logical
artifact bytes. The [qualification calculation](../../internal/hostruntime/qualification_lane.go)
counts Firecracker twice, jailer, kernel, initrd, both disks and 177 MiB
inside the separate 3,584 MiB allowance. With those disks the other files
including both Firecracker copies have **335 MiB** left. Each of the
Firecracker and jailer executables must also fit the [128 MiB version
probe limit](../../internal/hostruntime/checkpoint_backend_linux.go#L382).
With the explicit profile and resource envelope, qualification [runs
that probe](../../internal/hostruntime/qualification_lane.go#L185) even
for the single-create control. Reserve one vCPU and 1,024 MiB for
qualification as well. Supply total and available memory as whole KiB
converted to bytes, matching the [installer observation](../../internal/installer/preflight.go#L407).

| Scenario | Slots | Tenant vCPUs / memory / disk | Visible CPUs | Available RAM | Live XFS floor | Initial XFS |
|---|---:|---|---:|---:|---:|---:|
| `single-create` | 1 | 1 / 1,024 / 3,584 | 2 | 2,304 | 7,936 | 32,512 |
| `bounded-peak` | 4 | 2 / 2,048 / 25,280 | 3 | 3,328 | 29,632 | 75,904 |

Memory and disk use MiB. The table sets the helper fleet exactly to each
tenant minimum. The tool prices the **configured ceiling** even when fewer
guests run. Changing only the scenario leaves the proposed fleet unchanged.
The second case bounds two active guests among four retained machines with
one checkpoint charged at three copies of 3,648 MiB. It excludes extra
snapshots, checkpoint retries, cold recovery and publication. See the
[workload accounting](release-n-capacity-2026-12-13.md#workload-accounting)
before considering other overlaps. Neither row budgets the full schedule.

Use available XFS bytes from the selected workspace filesystem and include
all additional staging, image copies and unrelated growth in
`other_growth_bytes`. The initial requirement doubles the sum of fleet
disk and reserve, then adds a 768 MiB helper floor, 1,024 MiB state
allowance and 16,384 MiB shared floor. The live floor counts fleet disk and
reserve once plus 768 MiB. The [fresh boot](../../internal/hostruntime/persistent_boot.go)
and [restore](../../internal/hostruntime/checkpoint_backend_linux.go)
checks require at least 11 and 13 free inodes respectively with an initrd.
These per-operation minima cannot guarantee space for all journal,
metadata and concurrent allocations. Recheck at each admission.

## Checking control-plane limits

The example omits control-plane inputs, so its result reports
`"placement_limits_checked":false`. To compare the proposed limits for one
empty project on one empty node, append this optional member after
`initrd_bytes` in the input object. These synthetic values cover the
bounded peak exactly.

```json
{
  "placement": {
    "node": {
      "resource_policy_sha256": "d8bbbe38faec7c1d7932b3548978fe7a099e2d10f1a1afed781271ca113ca2e5",
      "vcpus": 2, "memory_mib": 2048, "disk_mib": 25280, "maintenance": false
    },
    "project": {
      "pool": "lab", "machines": 4, "vcpus": 2, "memory_mib": 2048, "disk_mib": 25280
    }
  }
}
```

Supply the effective [node capacity and project quota](../../internal/machines/types.go)
together. Include the effective policy pin whenever set, including a pin
retained from an earlier configuration. The [capacity check](../../internal/machines/resource_capacity.go)
compares that pin with the envelope and bounds the **entire** node allocation
by the helper fleet. The calculator also checks maintenance, the G3
`lab` pool, machine slots and each compute and disk minimum for
[placement](../../internal/machines/admission.go). A larger project quota
is allowed. `placement_limits_checked` records whether the comparison ran.
Inspect the exit code and shortfalls for its result. Zero prior usage is
assumed. This calculation cannot establish actual placement or replace
the live checks below.

## Before requesting a rehearsal

1. Confirm the empty-host campaign has settled independently. Reserve the
   window, candidate, scope, exclusive operator, reviewed rollback and
   cleanup path. Verify the parent identity and all peer states against
   the current authorization. During the December exception only, require
   at least 100 GiB actual free and 30 GiB projected after authorized growth.
   Exclude future growth only for the named powered-off lab01 with autostart
   disabled. Keep the allocated CI guest running. Preserve the unadjusted
   observation and separate calculation. Stop new work on state changes or
   a missed floor. Renew approval before the window expires.
2. Pin the signed release, role assignments, boot, volume, workspace,
   artifacts, profile, node executable and approved configuration. Verify
   UID and GID reservations, restricted networking, XFS mount identity,
   writable state, project quotas, reflink, OS storage and remaining holds.
   The [format 4 comparison](../runbooks/release-n-format4.md#optional-minimal-linux-comparison)
   now accepts an explicitly pinned minimal Linux profile offline. Review
   the service plan, enrollment and recovery inputs independently before
   any rehearsal. Preserve every anchor.
3. Derive proposed limits from the reviewed policy. For pre-install estimates
   label unobserved values as proposals. Once qualified, supply the matching
   [resource envelope](../../internal/hostruntime/resource_envelope.go) and
   fresh counters from the same boot. Verify executable and policy digests
   against independent pins, cgroup identities, effective CPU availability,
   swap and PID ceilings and absence of concurrent reservations. The tool
   checks the typed envelope, the exact G3 shape and reserve arithmetic.
   It cannot authenticate evidence, verify freshness or enforce OS policy.
4. Require the current Ready generation, matching artifact policy and shape,
   exact intended node, approved tenant quota and project slots. Bound node
   capacity by the observed fleet. Check actual tenant and qualification
   accounting under lock. Stop on a changed generation, resource mismatch,
   ambiguous response or unexplained residual owner. Preserve failed state
   for typed recovery. Verify final charges, holds, guest exit, teardown
   receipt, unchanged protected material and parent comparison independently.

## Verification

Go 1.27.3 on macOS arm64 passed the [race suite](../../scripts/lab/minimal-capacity/main_test.go)
and vet. The cases include exact boundaries, one-unit shortfalls,
configured fleet growth, incomplete observations, invalid ancestors,
reserve mismatch and malformed records. Independent review reproduced
six incorrectly accepted inputs. The checker now refuses either executable
one byte above the probe limit in both scenarios and rejects fractional KiB
in each memory counter. The compiled tool returned 0 for
the example, 1 when visible CPUs fell to two and 2 for an empty object.
The added placement tests cover each resource one unit below its minimum,
node capacity one unit above each fleet ceiling, a mismatched policy pin,
maintenance, pool, quota slots and incomplete input pairs. A static Linux
amd64 cross-build succeeded. No Linux execution or live
capacity measurement is claimed.
