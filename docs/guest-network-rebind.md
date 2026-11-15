# Typed guest network rebind

The guest protocol now has an explicitly enabled, bounded network rebind operation for a future warm-restore path. It remains disabled by default; both `--firecracker-network-rebind` and `--firecracker-shutdown` are required. Neither the image builder nor host checkpoint no-NIC guards changed in this increment.

The listener retains transition state in RAM across connections. Requests bind the guest boot, agent epoch, resume command, runtime and staged network claim. The first source configuration must match observed state; pending retries must be exact. Completed replay re-observes the kernel without mutating it. The rebind sequence starts at 1 and is independent of the control-plane machine generation. These bindings rely on the existing trusted host-vsock boundary; the guest does not independently verify control-plane grants or attest the host egress gate.

Configuration is restricted to the allocated IPv4 pool, fixed `eth0`, exact unicast MACs and DNS `1.1.1.1`. Source qualification requires IPv6 disabled and the documented regular-file resolver shape; arbitrary images or network daemons are not silently adopted. The backend preserves interface identity, removes stale routes and permanent neighbors, changes MAC/address, brings the guest link up, installs the default route and permanent gateway neighbor, then checks exact resulting state. The separate host gate must remain closed through the entire transition. See the [staged host architecture](staged-checkpoint-network.md) and [protocol contract](../internal/guestprotocol/README.md).

## Verified behavior

Implementation `2b94d1a` passed native race tests, Linux amd64 compilation/vet, and focused actual Linux guest-protocol contracts. The real-kernel test ran in the isolated Ubuntu lab with `unshare --net`, verified a separate namespace initially containing only loopback, and created only disposable dummy interfaces.

The real namespace test passed slot 1 → slot 2, changed MAC and IP, replacement of the default route and permanent gateway neighbor, removal of stale source state, preservation of the peer interface/routes/neighbors, and read-only completed replay. The parent and child test each reported 0.05 s. DNS hooks were injected; the outer resolver was not modified. All three uploaded test binaries were removed after their exact hashes were verified.

The first real test at `9158141` failed. Diagnostic revision `33bc7da` established that Linux rejects the new default route while the interface is down because the connected route does not yet exist. `2b94d1a` corrected the ordering and added a fake-kernel regression that rejects the former sequence. Both failed logs remain alongside the successful run; they were not relabeled as passing evidence.

[Evidence index, exact source and binary hashes, and raw logs](reports/evidence/guest-network-rebind/index.json). Source review of the final implementation found no blocking issues; subsequent documentation does not extend the validation scope.

## Remaining acceptance

Real namespace configuration is not microVM networking acceptance. Required next steps are resolver filesystem validation, qualified image enablement, host lifecycle/receipt integration, real virtio-net MAC behavior, proof that the host gate prevents all traffic before validated rebind, private/peer/host isolation, public authenticated workload continuity across checkpoints, and normal owned cleanup. Existing checkpoint no-NIC restrictions remain in force until that vertical path is implemented and verified.
