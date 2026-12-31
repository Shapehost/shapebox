# Verify effective upgrade policies in a disposable guest

See the [three fleet handoffs on 29 December](../reports/upgrade-systemd-2026-12-29.md).

The [guest test](../../internal/serviceinstall/upgrade_activating_vm_linux_test.go)
uses the same [systemd probes](../../internal/serviceinstall/upgrade_activating_live_linux_test.go)
as the hosted activation fixture. It reads a temporary node unit while
inactive. A temporary helper runs `/usr/bin/sleep`. A separate helper runs
`/usr/bin/false` as an `ExecCondition` so its main process never starts.
The [notify probe](../../internal/serviceinstall/upgrade_notify_vm_linux_test.go)
also starts a [test peer](../../internal/hostruntime/fleet_notify_vm_linux_test.go)
under a temporary unit. The peer must take the fleet lease through the
real startup gate before notifying systemd. An installed helper, exclusive
service ownership, a complete upgrade and rollback still need separate
evidence.

Use the [installed helper test](upgrade-installed-helper.md) in a separate
VM to compare the live helper with a signed release and an authenticated
control-plane generation.

## Prepare a fresh guest

1. On a trusted Linux amd64 builder, use the reviewed revision and the
   pinned Go toolchain. Record the revision and both executable hashes.

   ```sh
   CGO_ENABLED=0 go test -buildvcs=false -c -o serviceinstall.test ./internal/serviceinstall
   CGO_ENABLED=0 go test -buildvcs=false -c -o hostruntime.test ./internal/hostruntime
   sha256sum serviceinstall.test hostruntime.test
   ```
2. Independently verify the Ubuntu 24.04 amd64 image against its signed
   manifest. Start an unprivileged KVM guest on a new, disposable overlay.
   Use no NIC, shared directories, forwarded ports or credentials. Pass
   a fresh UUIDv4 as `-uuid "$VM_UUID"` and a separate random 16-byte
   lowercase hex value through `-smbios "type=1,serial=sb-activation-$VM_NONCE"`.
   Place both executables side by side on read-only media. Mount it with
   execution enabled at a clean absolute path visible to PID 1, for
   example `/mnt/probe`. Set a hard lifetime on the VM. The test can
   check its guest identity and visible
   environment. The launcher owns image verification and isolation.
3. In the fresh guest only, verify both binary digests. Require that both
   the name `shapebox` and numeric ID 61002 are unused for users and
   groups. Provision a locked, non-login account with UID and primary
   GID 61002, group name `shapebox`, no extra groups, home
   `/nonexistent` and shell `/usr/sbin/nologin`. Leave the home absent.
   Stop on existing service roots, units, drop-ins, a fleet identity lock
   or a start gate socket. Require a private tmpfs at `/run` and an unused
   range of 1,024 UIDs and GIDs starting at 200000.

## Exercise both policies

Pass the launcher's expected UUID, nonce and `hostruntime.test` SHA-256
into the guest independently of the DMI and executable readbacks.
Run the verified installer test directly as root in the
guest's initial namespaces with a clean environment.

```sh
env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  SHAPEBOX_TEST_ACTIVATING_VM=disposable-ubuntu-24.04-kvm-fleet-v2 \
  SHAPEBOX_TEST_FLEET_PEER_SHA256="$PEER_SHA256" \
  SHAPEBOX_TEST_VM_UUID="$VM_UUID" SHAPEBOX_TEST_VM_NONCE="$VM_NONCE" \
  SHAPEBOX_TEST_VM_BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)" \
  /mnt/probe/serviceinstall.test -test.v -test.timeout=3m \
  -test.run '^Test(ActivationVMIdentity|UpgradeActivatingDisposableVM)$'
```

Require explicit passes for both top-level tests and all four subtests.
Treat a skip, missing result or timeout as inconclusive.

- `node_policy` reads the inactive node policy. `helper_activation` checks
  the helper policy during a real start job.
- In `skipped_helper` the blocking start command must return zero, the
  waiting gate must abort before its deadline and the service must remain
  inactive without a main process, pending job or restart.
- In `gated_notify` the installer dispatch functions must observe the same
  activating job, invocation, process and cgroup on both sides of a lease
  transfer. The approved peer sends `READY=1`. Its PID, start time,
  executable identity and lease must survive the transition to running.
  Only PID 1 should start `TestFleetNotifyDisposablePeer`. Leave it out of
  the test selector. The installer uses `FleetStartGate` and `HeldBy` to
  verify the peer's exclusive flock on the same inode before and after
  readiness. The peer runs no workloads.

The original `disposable-ubuntu-24.04-kvm-v1` opt-in still runs the first
three cases with the installer test alone. Omit the peer variable in that
mode. A v1 result cannot demonstrate fleet admission.

Confirm there are no `notifyprobe*.service` fragments, loaded probe units,
`/run/shapebox-fleet-identity.lock`, `/run/shapebox-fleet-start.sock`,
peers or sleepers afterward.
The test leaves an uncertain invocation for VM disposal. Record the kernel,
systemd version and result. Power down the VM and retire its disposable
storage on every outcome. Use a fresh launch identity and overlay for each
attempt. Leave the separate hosted-runner opt-in unset.
