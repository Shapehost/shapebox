# Generation-bound resource envelope

The explicit resource-envelope mode passed [isolated live acceptance](reports/m1-resource-envelope-2026-11-14.md) as run `eaf9219c9536` at source `5f34677`. This bounded evidence does not qualify natural sizing, compressed-v2 or the original milestone exit gates.

An installer configuration explicitly opts in with `resource_envelope: true`, alongside a runtime contract and an explicit resource policy. Existing configurations omit this flag and keep their previous generated helper configuration and plan replay behavior. This increment does not upgrade an existing installation in place.

The initialized root helper observes host memory, its approved installed executable, the running node's identity and effective cgroup limits when producing fresh generation evidence. The envelope binds the full configured tenant fleet, optional qualification reserve, policy, executable digest and seven stable cgroup paths. Process PID, start ticks and observation-time cgroup inode identities fence each read but do not enter the envelope hash. An otherwise unchanged node restart therefore need not change the generation. Existing generation identity fields retain their prior behavior.

The paths are the cgroup root, system.slice, node service, helper service and the helper's supervisor, persistent and smoke children. The root's absent memory controller files mean unlimited; unexpected root controller files or missing nonroot controls fail observation. Node memory.max must equal the explicit policy and memory.swap.max must be zero. Compatible ancestor limits are checked without changing them.

Let S be the system reserve, H the helper reserve, N the node reserve, R the runtime budget, T the configured tenant memory and Q the optional qualification memory:

- T + Q must fit within R.
- S + H + N + R must fit within observed host memory and shared ancestor limits.
- The helper branch must accommodate H + R, its supervisor H, its persistent child T and its smoke child Q.
- N must cover the node's enforced leaf limit. Qualification is disabled when the opted-in envelope has no qualification reserve.

These are compatibility and accounting checks. They do not reserve memory against unrelated applications, enforce a new helper cap, establish natural worker sizing or create CPU/storage guarantees.

The administrator may pin a capacity row with `resource_policy_sha256`. A nonempty pin must be a canonical policy digest matching current accepted generation evidence. Omitted or null values preserve an existing pin; an empty string is rejected. A present valid envelope constrains CPU, memory and disk capacity to the helper's tenant fleet even when no pin was configured. Qualification reserve is separate from tenant capacity and is not deducted again. Legacy unpinned rows remain compatible with legacy evidence.

Fresh admission and dispatch paths require matching current evidence. Historical authenticated stop, cancellation, drain and release remain available during drift. An administrator can enable maintenance with unchanged capacities and an omitted pin even when fresh evidence is unavailable; this exception cannot increase capacity, change the pin, re-enable scheduling or release reservations.

Evidence is observed by the helper and relayed by the enrolled node over its authenticated connection. This is not an independently signed root attestation and does not protect against a malicious enrolled reporter or host root. Fresh compressed-v2 publication remains disabled. Independent storage, source-unavailable restore, natural sizing and the original milestone exit gates require separate acceptance.

## Drift between observation and start

A control plane can still have the last accepted generation when the
local resource envelope changes. The [helper start handler](../internal/localhelper/runtime.go)
requests another observation before dispatch. The
[INS-16 regression](../internal/localhelper/resource_envelope_drift_test.go)
uses a signed test request, the fleet generation checks and a recording
runtime manager. The boot ID, executable and policy stay fixed in both
limit-change cases.

| Local evidence at start | Result |
| --- | --- |
| A compatible finite limit replaces unlimited memory on `system.slice` | Valid generation with a different digest |
| The node memory limit rises 4096 bytes above policy | Invalid envelope |
| The previously present envelope disappears | Different generation digest |
| Observation fails | No fresh evidence |

In each case the helper returned HTTP 409 and made zero start calls.
A historical stop still reached the manager without another generation
read. After the fixture restored the baseline, the same unexpired start
request reached the manager exactly once.

On 14 December 2026 the following selection passed three times with
Go 1.27.3 on the `39524513a` base plus the linked test. macOS arm64
with race detection passed 24 top-level test executions. An isolated
non-root Linux arm64 container with networking disabled passed 33
without race detection, including the Linux descriptor and controller
checks. Neither selection skipped tests.

```sh
go test -count=3 -v -run '^Test(ResourceEnvelope|RuntimeStartChecksAuthorityBeforeManager)' ./internal/localhelper ./internal/hostruntime
```

The observation inputs are synthetic. This test does not change host
cgroups, start a VM, exercise an installed grant or invalidate the
control plane's last observation. INS-16 remains open.
