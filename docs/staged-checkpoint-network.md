# Staged network ownership for checkpoint restore

Status: architecture and isolated host-network foundation in progress. Networked checkpoint restore remains disabled. This document does not authorize a public endpoint deployment, modify tenant egress policy, or claim guest NIC or M5 acceptance. The current disk-only 100-cycle run is separate evidence.

## Decision and scope

A resumed execution generation receives a fresh owned network claim. Its transit link remains down until the restored guest has been rebound to that claim and the host has verified the gate, ownership and policy. The original runtime releases its network during suspend through the existing exact process-exit and resource-drain path. A suspended machine retains checkpoint storage, not a scarce network slot.

This follows the [source plan's resume transaction](../firecracker-orchestrator-implementation-plan.md): recreate network devices, load device/RAM state while paused, resume the guest, run recovery hooks and readiness checks, then mark it running. Connections are expected to reconnect. The platform does not promise preservation of arbitrary pre-suspend TCP sessions or NAT state.

Keeping the original slot reserved across suspension was considered and rejected for this slice. It would consume one of the 32 local slots for every suspended machine and introduce transfer/release obligations in abort, cold recovery, delete and historical collection. It would also require preserving the restored guest's permanent gateway-neighbor mapping across recreated host interfaces. A fresh claim fits the existing source-drain and target-allocation accounting model and avoids suspended-slot holds.

The initial implementation is limited to host-side staged allocation and activation primitives. Existing ordinary network setup remains unchanged. `CurrentCheckpointCompatibility` and `startCheckpointPersistentSession` keep their `isolated_no_nic` guards. No lifecycle caller may treat this foundation as completed networked warm restore.

## Required restore sequence

1. Authenticate the checkpoint and exclusive resume authority, reserve target resources, and verify the source runtime has exited and drained its owned network.
2. Allocate a fresh slot under the existing pool lock. Create the target namespace/TAP and transit interfaces, install the existing host and namespace policies, and observe exact interface identities and policy digests. Keep the host-side transit link down; preferably keep both transit ends down until activation. Persist the complete staged claim before launching the VMM.
3. Start the jailed VMM and load the snapshot while paused using the deterministic guest device and jail paths. Verify the VMM, cgroup, namespace, staged network and closed egress gate before resuming CPU execution.
4. Resume CPU execution while egress remains blocked. Establish the existing host-owned vsock path, verify the same guest boot identity, and synchronize the guest clock. Guest code may execute here, but it cannot bypass the host-controlled transit gate.
5. Execute the bounded trusted rebind hook through vsock. Bring guest `eth0` down; remove old IPv4 routes, stale neighbor entries (including the prior permanent gateway entry) and addresses; set the new assigned MAC and IPv4 address; disable guest-interface IPv6 and set DNS to `1.1.1.1`. Bring the guest interface up to establish its connected subnet route, then install the new default route and permanent gateway-neighbor mapping. The separate host transit gate remains down throughout. Read back the actual address, MAC, route and neighbor state before acknowledging completion. Do not accept a guest-supplied machine identity as host authority.
6. Persist a rebind proof bound to the exact resume command, runtime incarnation, guest boot and staged claim. Reverify the host interfaces, alias/ifindex, policy digests and closed gate. Persist activation intent before bringing up only the owned transit link, verify activation, then persist its completion receipt.
7. Run required network readiness and deny probes. Publish the successful resume receipt and mark the machine `Running` only after readiness. Fresh access sessions and application reconnection follow ordinary generation fencing.

The first slice implements host allocation/activation only. It neither performs the guest hook nor invents a guest-rebind proof. The future lifecycle caller must enforce steps 3–7 before invoking activation or returning readiness.

## MAC, ARP and policy semantics

The slot determines guest IPv4, gateway, subnet and guest MAC through `persistentPoolAddresses`. A new claim may happen to reuse the source's numerical slot, but it always has a new execution owner. Tests must force a different slot so accidental address reuse cannot conceal a missing rebind.

The restored kernel contains its previous NIC configuration and neighbor cache. Fresh host TAP interfaces can have different gateway MACs. The hook must use the observed new TAP gateway MAC and explicitly replace the old permanent neighbor state; merely replacing the IPv4 address is insufficient. Existing `poolGatewayMAC`, `poolGatewayNeighbor` and `poolGuestConfiguration` are relevant building blocks, but the restore hook needs explicit readback and stale-neighbor handling.

The host and namespace anti-spoof policies continue to accept only the newly assigned source IP/MAC. Private, host, metadata, peer, IPv6 and other denied destinations remain denied. There is no temporary permissive policy during rebind. Host-input denial remains effective while the guest runs behind the down transit gate. Old TCP flows may fail and reconnect; preserving connection state is outside this contract.

The deterministic `eth0`/`tap0` device path must be verified against the pinned Firecracker restore behavior. A network-specific device-layout fingerprint must distinguish NIC and no-NIC snapshots while preserving the existing no-NIC fingerprint bytes. Adding a typed host-device override is necessary only if the pinned API and actual restore path require it; it is not assumed to solve guest IP/MAC rebinding.

## Journal and receipt obligations

The pool journal must distinguish resource allocation from permission to transmit. A staged claim occupies a slot, but is not an active-egress receipt. Base claim identity is immutable once `PersistentOwnership.NetworkClaimSHA256` references it; activation must append evidence rather than rewrite that identity. Existing version-1 ordinary intent/active/released journals retain their semantics and hashes.

The proposed foundation API is `SetupForRestore(ctx, uid)` returning a typed `PersistentNetworkStage`, `VerifyClosedForRestore(ctx, stage)` for the future pre-resume boundary, and `ActivateForRestore(ctx, stage)` returning a typed `PersistentNetworkActivation`. The stage binds operation, namespace, slot/configuration, host ifindex, claim hash and both policy digests. These are host-only receipts. The activation method must verify current kernel ownership and the exact stage, not trust caller-supplied interface names or a previous observation.

The selected pool phase sequence is `.intent.json` → `.staged.json` → `.activation-intent.json` → `.active.json` → `.released.json`; ordinary allocation remains `.intent.json` → `.active.json` → `.released.json`. The full claim is identical across staged, activation-intent and active records. `poolEntry.Staged` and `ActivationIntent` are explicit; `Active` is false until activation completes.

Activation intent is durable before the link-up operation. An intent without completion means the interface may already be up; it is never evidence that the gate is down. An uncertain activation must not automatically replay link-up or release capacity. Typed owned cleanup may drain either the observed up or down state after validating identities. A completed exact replay returns the same receipt only after current ownership/state verification.

The vertical integration must extend or explicitly bind these existing evidence paths:

| Evidence path | Required network binding |
| --- | --- |
| Pool claim and phase records | Immutable allocation identity, staged gate, activation intent/completion, exact release; bounded inventory and valid transitions. |
| `PersistentOwnership` and launched ownership | Pin the staged claim before launch; preserve its hash after activation. Staged and ordinary active claims must not be conflated. |
| Guest rebind and activation receipt | Exact resume command/runtime, same guest boot, assigned/read-back configuration, host claim and policy identity, ordered completion. |
| `ResumeResult` / `PersistentStatus.Evidence` | Require the network rebind/activation/readiness evidence for networked restore; absent evidence cannot satisfy `ValidFor`. |
| `SuspendResult` / source exit receipt | Bind exact source network claim and verified release/drain. A dead PID alone is insufficient. Preserve historical no-NIC receipt compatibility. |
| `checkpointRecoveredExit` / `RecoveryReceipt` | Recognize staged or possibly activated target resources and prove their exact drain without enabling networking. |
| Historical collection and final deletion | Validate old claims are released, preserve the current claim, and retain debt until actual target cleanup succeeds. |
| Forwarding rollback walker | Authenticate every pool phase and require all claims released; do not ignore new filenames by suffix. |

The control-plane compute/checkpoint reservation model does not gain a suspended-network reservation. A target staged claim consumes local slot capacity until activation or verified cleanup. A suspended source has no remaining slot after its completed exit/drain receipt. Failed or uncertain cleanup retains the slot and reports recovery required; no timeout silently frees it.

## Reader compatibility and recovery

`network_pool_linux.go` owns pool parsing, setup, close and absence verification. Its bounded file count must account for the new monotonic records while rejecting unknown, mismatched or impossible transitions. The allocator treats every unreleased staged or active claim as occupied.

`persistent_ownership_linux.go:ownershipNetworkClaim` and `persistent_recovery_linux.go:inspectNetwork` currently require `.active.json`. They must continue rejecting staged claims until the corresponding lifecycle integration explicitly teaches them the new receipt contract. The host-only foundation must have no production restore caller that circumvents these readers.

`serviceinstall/forwarding_runtime_linux.go` currently filters selected intent suffixes and compares generic network intent/released fields. It cannot silently ignore staged and activation metadata. `VerifyReleasedPersistentNetworkHistory(workspace)` must validate the complete pool journal and require all entries released before forwarding rollback skips that directory. This is metadata validation; the surrounding rollback still owns independent live-resource absence checks. Foreign, partial or unreleased records block rollback.

Failure boundaries include allocation before launch, snapshot load, CPU resume before rebind, partial rebind, rebind proof before activation, link-up before activation completion, readiness failure and helper loss. Each boundary needs a defined retained owner, bounded resources, a replay/refusal outcome and a typed cleanup route. No recovery path may infer no launch from missing completion metadata or release capacity based on an elapsed grant.

## Phased implementation and acceptance

The first phase implements and tests the isolated host gate: staged allocation, exact activation, monotonic journal validation, release and forwarding-reader compatibility. Fake command/kernel observations and temporary-file tests must cover no premature link-up, unchanged deny policy, foreign/stale identity refusal, exact replay, bounded capacity and every journal/link-up interruption. Existing ordinary setup and released-history tests remain valid.

The second phase integrates the trusted guest rebind and lifecycle receipts, including readiness, failure cleanup, restart recovery and checkpoint history. Network checkpoint guards remain until the complete vertical path is ready. Source/device-layout compatibility must reject unsupported modes without changing historical no-NIC behavior.

The third phase validates real Linux namespaces and link gating on an isolated test target, then boots and restores a networked microVM. It must show that traffic cannot escape before rebind, a forced new slot is applied, peer/host/private denial still holds, guest RAM/process/boot identity persists, and every failure path drains only owned resources. Local host-gate tests alone do not establish these properties.

The final sustained-network qualification uses an explicitly authorized isolated public endpoint and the [controlled network I/O fixture](network-io-fixture.md). Verify acknowledged payload continuity, expected reconnection, repeated checkpoint cycles, normal cleanup and unrelated application preservation. The endpoint prerequisite was delivered separately in [PR #125](https://github.com/Shapehost/shapebox/pull/125): an isolated Hetzner witness passed outer-lab connectivity. That deployment does not provide microVM checkpoint evidence.

Initial validation, reported by the root coordinator on 15 November 2026:

- The Linux arm64 forwarding integration matrix passed all 17 cases; its isolated container command took 0.109 s.
- The focused hostruntime network tests passed; their isolated container command took 0.173 s.
- All nine pre-existing running containers were preserved.

Final implementation `bd3e32f0fdaa2478a18f46caedb148db19b231a0` passed affected Linux arm64 root suites: `TestRestoreNetwork` (0.136964 s container command) and the 17-case `TestForwardingDrainNetworkPhaseHistory` (0.110245 s). The former includes successful link-up followed by an injected command error, refusal to replay uncertain activation, and owned drain. Exact source and binary hashes, logs and container preservation are in the [evidence index](reports/evidence/staged-checkpoint-network/index.json). Linux amd64 cross-compilation and vet passed. Two source reviews of the exact implementation found no blocking issues.

These tests exercised temporary journals and fake kernel commands inside Linux, not real namespace creation, packet enforcement or guest NIC restore. The new restore APIs currently have only test callers and all checkpoint no-NIC guards remain intact. Guest rebind, lifecycle wiring, real packet gating and sustained-network qualification remain required. The disk-only run and endpoint tests remain distinct; full M5 and independent-host/storage qualification remain open.

## Linux restore host-route ordering correction

Root's isolated Linux probes for failed run `13345ca8d8d1` confirmed that adding
the guest-subnet gateway route while its outer veth is DOWN returns exit2
`Nexthop has invalid gateway`. An UP control succeeds; `onlink` and an explicitly
added connected route do not make the DOWN-device ordering valid. The retained
network creation/release timestamps precede the observer's20-second wait, so the
GDB error is downstream of a confirmed setup failure. Original failed reports
and separate cleanup uncertainty remain retained.

Restore setup now keeps the outer interface DOWN **and omits the guest-subnet
host route**. Closed-stage verification requires that route absent; active
verification requires exactly one matching route. Ordinary fresh-boot networking
retains its existing ordering. After the existing exact authenticated guest ACK
has been durably persisted, activation writes its typed intent, brings the owned
outer link UP and then installs the exact guest route. No ACK or activation gate
is bypassed.

An activation error, including a successful kernel mutation with a lost reply,
uses an independent bounded five-second cleanup context to close only the pinned
owned interface, remove only its exact route and reverify the closed kernel
state. The activation intent remains; the failure is not replayable or credited
as active/released. Foreign interface identity, failed DOWN observation, route
ambiguity or rollback failure returns recovery-required while retaining the
intent. There is no claim that the gate closed if those checks fail; explicit
owned drain remains mandatory. No debugger timeout changes are included.

Validation prepared: existing native `TestCheckpointNetwork` tests pass,
including ACK durability before activation. Linux compilation succeeds. The
pool fake now rejects gateway routes through DOWN links so it reproduces the
kernel constraint rather than concealing it. Linux contract tests additionally
cover closed-route absence, premature-route refusal, successful activation/replay,
route refusal, route-commit/lost-reply, DOWN refusal, foreign-link refusal and
retained non-replayable intent with explicit cleanup.

`TestRestoreRouteKernelOrdering` is an opt-in actual Linux test. With
`AGENTS_CLOUD_ROUTE_KERNEL_TEST=1`, it launches the same test binary under
`unshare --net`, verifies the child namespace differs from the parent, creates
only an anonymous namespace-local veth pair and reproduces the DOWN-route failure.
It then exercises the production link-up/route-add and close/remove helpers,
including an actual route commit followed by an injected lost reply. It does not
change host links, routes, firewall, sysctls or named namespaces. Missing root or
namespace privileges fail when explicitly opted in; only an omitted opt-in skips.
Root must run the immutable reviewed binary privately before runtime integration.
This narrow kernel proof is not full installed microVM or two-cycle acceptance.


Actual kernel validation: root verified the immutable LinuxAMD64 test binary
SHA256 `30601a90f2dcb636af7f233677fa5fb37ad90e70d1e316fda2d6768971c6af68`
from exact source `04dc4e5cf2461c930130eedcd05a7391ee76542f`, then ran
`TestRestoreRouteKernelOrdering` in the private lab runner. QGA70466 exited0;
the test passed in0.03s with no skip, proving actual DOWN-route refusal,
corrected production helper activation/exact route, closure and committed-route
lost-reply closure inside an anonymous isolated network namespace. The durable
local QGA receipt is
`/Users/cristian/.local/share/agents-cloud-tools/route-kernel-04dc4e5-result.json`;
the retained lab log is
`/opt/agents-cloud-lab/route-kernel-04dc4e5/kernel.log`.
Root also ran `^(TestRestoreNetwork|TestCheckpointNetwork)` from that same
immutable binary under `unshare --net`, enabling forwarding only inside the
anonymous namespace: QGA70535 passed all13 top-level tests (six checkpoint,
seven restore) without skips. The durable receipt is
`/Users/cristian/.local/share/agents-cloud-tools/route-mocks-04dc4e5-result.json`;
`contracts.log` is retained beside `kernel.log` in the lab. Root final source
review remains separate. No fresh microVM run or two-cycle acceptance follows
from the kernel and contract results.
