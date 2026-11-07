# Host-generation-bound helper smoke

Final run `service-split-325fa9a8ecb7` passed in 11.044107 seconds inside `agents-cloud-m0-01`, with cleanup and normalized lab-network preservation. The installed helper returned a version-2 receipt bound to the tested execution environment. Nodes remain `Validating`; all smoke responses remain `ready:false`.

## Behavior

A generation includes host boot UUID, hashed machine identity, architecture, kernel release/build, stable per-processor CPU identity/features/microcode, running helper executable digest, protected smoke-profile digest, workspace device/inode and filesystem type. The profile digest transitively binds artifact pins, runtime identities and the restricted-network requirement. CPU frequency and feature enumeration order are excluded; processor count and heterogeneous processor identities remain bound. The observer is currently limited to the qualified Linux amd64 path.

The helper observes this generation under the workspace lock before writing an intent. It stores its digest in both intent and receipt, and the complete fingerprint in the receipt. After runtime cleanup it observes the generation again; changed or unavailable identity makes the attempt fail. Initial observation failure creates no journal or runtime resources, allowing a later safe retry.

The same operation ID replays its exact receipt only under the same profile and generation. A changed generation returns a conflict without launching a replacement. A new operation ID is required to qualify the new environment. Legacy version-1 receipts remain historical records: their old operation IDs cannot be accepted as current generation evidence, but a workspace containing clean legacy receipts may run a new operation. Malformed, mismatched or incomplete journals still block the workspace for explicit recovery. A generation hash is an integrity binding within root-protected local state, not a cryptographic attestation against a malicious host administrator.

The receipt additionally records effective `memory.max=805306368`, `cpu.max=100000 100000` and `pids.max=64` read from the jailed process's cgroup. Success requires those exact values plus actual process membership and the existing isolation checks. This proves configured kernel enforcement points; it does not claim an OOM, fork-limit or sustained CPU-throttling stress test.

This fingerprint is deliberately distinct from a checkpoint migration compatibility contract, a control-plane challenge, node assignment generation, capacity reservation or Ready grant. It does not yet bind every mutable host network/storage setting or enforce a qualification age. Control-plane acceptance must add those policy requirements and cannot use receipt success alone to make a node schedulable.

## Validation

Go 1.27.3 on the isolated Ubuntu 24.04 lab:

```sh
go test -p 2 -race -count=1 ./internal/hostruntime ./internal/vmm/firecracker ./internal/localhelper ./internal/serviceinstall
go vet ./internal/hostruntime ./internal/vmm/firecracker ./internal/localhelper ./internal/serviceinstall
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network
```

All passed. Package race-test durations were 1.775, 1.102, 6.262 and 1.028 seconds. Tests cover boot/machine/kernel/CPU/helper/workspace/filesystem invalidation, no relaunch on stale replay, new-generation execution with a new ID, mid-run identity change/unavailability, initial observation failure without allocation, legacy receipt rejection, corrupt generation blocking, absent/wrong cgroup limits, and live observer stability. CPU parsing tests reject incomplete/duplicate identity fields and distinguish frequency-only changes from feature/count changes.

The [live receipt](evidence/m1-host-generation/service-split-325fa9a8ecb7.json) proves the helper fingerprint matches the lab boot, installed binary and profile. The existing real jailed boot/block/isolation/network checks passed, as did exact success replay, service-stop cancellation cleanup and failed receipt replay after restart. [126 source/module/harness hashes](evidence/m1-host-generation/tested-source-sha256.json) were fetched from the tested VM and compared with the final source. No source changes followed that verification. Python syntax and diff checks passed.

Host boot was `66ccc48c-2eaf-46b3-8014-4ba0bb4b0249`; the tested helper digest was `7a387a0af1408a62b4e4df64585b67c03ac8adc5e0cb47eb9d868af2f831dd28`. Kernel, CPU digest, workspace identity and binary/module hashes are retained in the receipt and manifest.

## Preservation and open gates

The fresh read-only [parent observation](evidence/m1-host-generation/parent-observation.json) again found all eight baseline container ID/name pairs and normalized firewall rules unchanged. 54/55 baseline services were running; the previously recorded `rtkit-daemon.service` discrepancy persists. Its cause remains unknown, and no parent service was changed or restarted. `uuidd.service` was additionally running; the previously observed PackageKit service was no longer in the running list. No causal conclusion is drawn from these transient services.

Next work is control-plane challenge/acceptance with expiry and invalidation, mandatory readiness orchestration, inventory integration and runtime reconciliation. Resource stress, supported installation/recovery, independent-host/off-host evidence, Android full-VM cycles and the remaining M0–M7 gates remain open.
