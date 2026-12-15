# Format 4 compatibility of pinned lab payloads, 15 December 2026

**Hold eleven payloads for format 4.** All fifteen shell files in the
five directories below matched the SHA-256 values in their seven runbooks
at `2d234e9d506026b3b94ff4f6340d4d3ebee87de9`. Eleven address an earlier
installation layout. An absent legacy unit can yield a refusal or a
misleading observation. A legacy unit that still exists could direct a
fault at the wrong service. No payload was executed or changed.

## What differs

The [installer](../../internal/serviceinstall/plan.go) uses
`shapebox-helper.service`, `shapebox-node.service` and
`/etc/shapebox-services`. The [unit definitions](../../internal/serviceinstall/units.go)
and [cgroups](../../internal/serviceinstall/memory.go) use the same names.
The [helper socket](../../internal/serviceinstall/apply.go) is
`/run/shapebox-helper/helper.sock`. The [diagnostic header](../../internal/localhelper/checkpoint_resume_diagnostic.go)
is `X-Shapebox-Failure-Cause`.

| Assignment and runbook | Pinned shell file and lines | Conflict on the candidate |
| --- | --- | --- |
| [L01H](../runbooks/ckp22-host-stack-drill.md) | [ckp22-observe.sh](../../scripts/lab/ckp22_lab02/ckp22-observe.sh) 50, 96, 526 | The state allowlist excludes the default data root. Even with the lab data override, the smoke profile and both unit probes use the earlier layout. |
| [L02](../runbooks/m3-fault-drivers-p1-s1-v1-n1.md) | [n1-node-partition.sh](../../scripts/lab/m3_fault_psvn/n1-node-partition.sh) 71 | The MainPID and cgroup membership checks refer to the legacy node. |
| L02 | [p1-guest-parser.sh](../../scripts/lab/m3_fault_psvn/p1-guest-parser.sh) 60 | The persistent VM leaf is derived from the legacy helper cgroup. |
| [L04](../runbooks/lw4-create-family-kills.md) | [lw4-ops10-observe.sh](../../scripts/lab/lw_lab02/lw4-ops10-observe.sh) 48, 106 | The cgroup and process probes used to compare metrics refer to the earlier helper. |
| [L05](../runbooks/checkpoint-fault-gates.md) | [lw5-helper-kill.sh](../../scripts/lab/lw5_lab02/lw5-helper-kill.sh) 90–93 | The unit, cgroup and smoke profile select the earlier helper. |
| L05 | [lw5-stale-grant.sh](../../scripts/lab/lw5_lab02/lw5-stale-grant.sh) 60–67, 223, 266 | The unit, cgroup, profile, helper config and socket differ. Even after correcting paths, the response lookup would miss the typed failure cause. |
| [L06](../runbooks/lw6-hostile-guest-network.md) | [lw6-net-observe.sh](../../scripts/lab/lw_lab02/lw6-net-observe.sh) 39 | Network observations read the legacy smoke profile. |
| [L07](../runbooks/lw7-oom-drill.md) | [lw7-observe.sh](../../scripts/lab/lw_lab02/lw7-observe.sh) 44–45 | Memory and unit observations address the earlier helper and node. |
| L07 | [lw7-memory-max.sh](../../scripts/lab/lw_lab02/lw7-memory-max.sh) 85–87 | The helper and cgroup used for memory limits differ. |
| [L09](../runbooks/object-store-provider-acceptance.md) | [lw9-store-partition.sh](../../scripts/lab/lw9_lab02/lw9-store-partition.sh) 110–111 | The node unit and its credential directory use the earlier name. |
| L09 | [lw9-upload-kill.sh](../../scripts/lab/lw9_lab02/lw9-upload-kill.sh) 65–66 | Both the unit and the node cgroup used for process attribution differ. |

The scan found none of these five literal references in
`lw4-mem-balloon.sh`, `lw5-dm-fsync.sh`, `lw7-cp-vmm-exit.sh` or
`lw9-store.sh`. These four still require review of inputs, target identity,
permissions and recovery. The scan omits full-line comments and cannot
recognize arbitrary computed names or establish that a line executes.
The table includes manual review of how the matching values are used.

## Reproduction and limits

From a clean checkout containing [the reviewer](../../scripts/lab/review_format4_payloads.py)
at `99d1b7f8a`, run the commands separately.

```sh
python3 -IB scripts/lab/test_review_format4_payloads.py
python3 -IB scripts/lab/review_format4_payloads.py
```

The two tests passed on Python 3.9.6 and 3.12.13, including changed bytes,
missing or repeated pins and an extra file. The five existing pin suites
passed all 16 cases on Python 3.12.13. The reviewer returned **1** for
the eleven matches. Exit 2 indicates an incomplete comparison. Exit 0
means no known literal matches. The reviewer reads the checkout directly
and provides no installation or dispatch authorization.

For a new installation, prepare separate reviewed format 4 payloads and
publish their pins after merge. Keep historical inputs intact. In
particular, distinguish [the permitted lab data override](../../scripts/lab/release_n_lab02_install_v4.py)
from the installed config directory, and preserve the hashed identifiers
and baseline source in [hoststack](../../internal/hoststack/hoststack.go).
The missing sanction and stack-change payloads still block L01H. Each
installed assignment retains its own prerequisites and approval scope.
