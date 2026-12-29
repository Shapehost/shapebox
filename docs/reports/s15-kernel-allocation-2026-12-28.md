# Isolated S15 network allocation and cleanup

The [opt-in Linux test](../../internal/hostruntime/network_pool_lifecycle_kernel_linux_test.go)
runs the production pool allocator and cleanup code against a real kernel.
It uses two concurrent allocations in a disconnected virtual machine.
Neither TAP has a guest attached. The test sends no probe traffic.

## Scope

- Allocate slots A and B. Check distinct addresses and MACs, the default
  limits in the active claims, host and namespace policy digests, the ARP
  guard and all 18 named inet counters. Each counter starts at zero.
  Read the five limit rules back from nftables. Compare each threshold,
  direction, packet and connection bursts, counter and verdict with
  [the expected rules](../../internal/hostruntime/network_limits_adversarial_test.go)
  for the active profile.
- Check the TAP and transit link addresses and their IPv6 settings. Record
  B’s TAP index, MAC and inner link index. Close A, run `VerifyGone`, then
  remove the empty namespace. Inspect the remaining allocation’s routes,
  host interface and policy with `InspectHeldPersistentNetwork`.
- Allocate C on A’s released slot. Repeat A’s close. Confirm C and B still
  match their claims and B’s recorded link identities have survived.
  Release C and compare B’s inventory with the previous observation.
- Release B. Check each allocation’s intent, active and release records.
  Compare links, IPv4 routes, named namespaces and nftables with the
  initial empty inventory.

## Reproduction

Use an offline Linux amd64 builder with Go 1.27.3 and a populated module
cache. The test build used a clean source archive at `/src` and wrote to
`/out`. Transfer the binary to the guest on read-only test media.

```sh
CGO_ENABLED=0 go test -mod=readonly -p 2 -c -o /out/hostruntime.test ./internal/hostruntime
```

Use a fresh disposable Ubuntu 24.04 VM with no network adapter, no host
shares, no installed Shapebox services and the SMBIOS product name
`shapebox-s15-disposable`. The guest needs `unshare`, `ip`, `nft`,
`sysctl`, `/dev/net/tun` and kernel support for dummy links, veth,
nftables ARP, limits and connection counts. Run as root inside this VM.

```sh
install -d -m 0700 /opt/sb-tests /run/s15
install -m 0700 /mnt/sbtest/hostruntime.test /opt/sb-tests/hostruntime.test
SHAPEBOX_TEST_POOL_LIFECYCLE=disposable-vm TMPDIR=/run/s15 HOME=/root \
  /opt/sb-tests/hostruntime.test -test.v -test.count=1 -test.timeout=90s \
  -test.run '^TestPersistentNetworkKernelLifecycle$'
```

The test starts a child in private mount and network namespaces and
verifies the namespace identities before mounting a private `/run`.
Only the child provisions forwarding and a default route into a dummy
link. Its namespace and tmpfs disappear when the child exits. Compare
the VM’s own links, routes, named namespaces, nftables and IPv4 forwarding
setting before and after each run. Require a pass with no skips.

## Evidence and limits

This VM used 2 vCPUs, 2 GiB of RAM, Linux `6.8.0-155-generic`,
nftables 1.0.9 and iproute2 6.1.0. The Ubuntu Noble cloud image
matched the signed manifest with SHA-256
`ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
The test executable had SHA-256
`110aeca3b34e55d29f20b3d7922d86b8b5a0f0d0e97e1ed2661bb4660e37c241`.

During development, numeric nftables output displayed a bitmask where
the assertion expected `ct state new`. The test now compares the standard
listing against the same five expected rule strings as the renderer test.

The disconnected boot logged a network wait timeout and a cloud-init
schema warning before the test stage. Two separate transient services
each passed the test with no skips and identical before and after VM
inventories. The guest powered off and QEMU exited successfully.

[SEC-02](../security/findings-register.md#sec-02) still needs measured
packet, bandwidth and connection limits, peer continuity under load,
host connection tracking capacity and tuned defaults.
[SEC-25](../security/findings-register.md#sec-25) still needs real
Firecracker IPv6 isolation observations and matching counter changes.
These checks provide no installed [L06 qualification](../plans/completion/delegation.md#l06),
live guest connectivity, cross-host isolation or release approval.
The rule readback uses nftables text with quotes removed. Other versions
may display equivalent rules differently.
