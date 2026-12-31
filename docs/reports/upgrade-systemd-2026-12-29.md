# Fleet handoff and agent revocation on 29 December 2026

Three fresh Ubuntu guests passed the [activation drill](../testing/upgrade-systemd-guest.md)
with the fleet gate. A fourth passed the [agent revocation drill](../testing/revocation-systemd-guest.md).
All four guests powered down cleanly. The launcher verified removal of their
disposable storage.

## Source and environment

All binaries came from `4664ec495d8715afce7415469001e96165baeebc`
with Go 1.27.3 on Linux amd64, `CGO_ENABLED=0` and `-buildvcs=false`.
The rollback test binary also used `-tags integration`. The table records the
SHA-256 digests verified inside the guests.

| Executable | SHA-256 |
| --- | --- |
| `serviceinstall.test` | `8b46e80bc9a209a1338bc8fe272c05d057ee550d11a6d0bc9de6b0c6944cd665` |
| `hostruntime.test` | `7e5f2c19a7dd5ade648416c5bd95550bce0fe4f0e8cd82543814e853e3f9a603` |
| `rollback.test` | `2283152713e101e5b5c1efedc370b9459a777a232c3a36be32be35f23bb5229c` |
| `node-agent` | `b76858ee86435262d2af3cdc889e0913f81c04cbbdf919406773640d2be07788` |
| `node-agent.test` | `75256400116f6ac8a54d499389c56a372641b80620038724cf07edb791927525` |

Each KVM guest used a new overlay on the same signed Ubuntu 24.04 image
(`ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`),
kernel `6.8.0-155-generic` and systemd `255.4-1ubuntu8.19`. Each had two
virtual CPUs, 3072 MiB of memory, no network adapter and no host directory
shares. The launcher checked the image before boot and the test media was
read-only. Each run had a distinct launch identity and a 480-second limit.

## Installer and service manager

`TestActivationVMIdentity` and `TestUpgradeActivatingDisposableVM` passed on
all three boots with `disposable-ubuntu-24.04-kvm-fleet-v2`. Each run covered
`node_policy`, `helper_activation`, `skipped_helper` and `gated_notify`.
The gated case took 0.35, 0.34 and 0.37 seconds respectively.

The transient peer acquired the fleet lock through the host runtime. The
installer checked the exclusive holder against the activating service,
then checked it again after `READY=1`. The same process and invocation
reached the running state. The skipped helper never acquired a main PID.
Afterward the launcher found no probe fragments, units, leases, sockets,
peers or sleepers.

The same three boots ran `TestRollbackHostGroups` and
`TestRollbackHostUnits` once, once and three times respectively. All five
observations passed, including pstore, modules-load and timer-triggered
tmpfiles-clean. These checks read live service and cgroup state.
The three guests recorded 43 passes counting parent tests and subtests,
with no skips.

## Revoked node

The fourth guest ran `TestRevocationVMIdentity` and
`TestRevokedAgentDisposableVM` with the actual node-agent binary and a
loopback test issuer. Both passed. Two distinct transient invocations
exited with status 77, which systemd classified as success. The marker
survived the second invocation. The issuer saw one enrollment and one
heartbeat in total. Both 30-second collection checks passed. No temporary
agent service or process remained.

## Remaining installed evidence

The fleet peer runs test code. This exercise covers the real service
manager and fleet lease handoff without starting a workload. It does
not replace an installed two-release upgrade, rollback from a failed
start, the subsequent authorized heartbeat or an installed revocation
observation. Those require separate evidence.
