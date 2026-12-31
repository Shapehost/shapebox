# Verify effective upgrade policies in a disposable guest

The [guest test](../../internal/serviceinstall/upgrade_activating_vm_linux_test.go)
uses the same [systemd probes](../../internal/serviceinstall/upgrade_activating_live_linux_test.go)
as the hosted activation fixture. It reads a temporary node unit while
inactive. A temporary helper runs `/usr/bin/sleep`. A separate helper runs
`/usr/bin/false` as an `ExecCondition` so its main process never starts.
This checks how a real manager reports policy, activation, skipped starts
and cleanup. An installed upgrade, a real helper handoff and
rollback each need independent evidence.

Use the [installed helper test](upgrade-installed-helper.md) in a separate
VM to compare the live helper with a signed release and an authenticated
control-plane generation.

## Prepare a fresh guest

1. On a trusted Linux amd64 builder, use the reviewed revision and the
   pinned Go toolchain. Build `CGO_ENABLED=0 go test -c -o serviceinstall.test ./internal/serviceinstall`.
   Record the revision and binary hash.
2. Independently verify the Ubuntu 24.04 amd64 image against its signed
   manifest. Start an unprivileged KVM guest on a new, disposable overlay.
   Use no NIC, shared directories, forwarded ports or credentials. Pass
   a fresh UUIDv4 as `-uuid "$VM_UUID"` and a separate random 16-byte
   lowercase hex value through `-smbios "type=1,serial=sb-activation-$VM_NONCE"`.
   Use read-only media for the test binary and launcher. Set a hard
   lifetime on the VM. The test can check its guest identity and visible
   environment. The launcher owns image verification and isolation.
3. In the fresh guest only, verify the binary digest. Require that both
   the name `shapebox` and numeric ID 61002 are unused for users and
   groups. Provision a locked, non-login account with UID and primary
   GID 61002, group name `shapebox`, no extra groups, home
   `/nonexistent` and shell `/usr/sbin/nologin`. Leave the home absent.
   Stop on existing service roots, units or drop-ins.

## Exercise both policies

Pass the launcher's expected UUID and nonce into the guest independently
of the DMI readback. Run the verified binary directly as root in the
guest's initial namespaces with a clean environment.

```sh
env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  SHAPEBOX_TEST_ACTIVATING_VM=disposable-ubuntu-24.04-kvm-v1 \
  SHAPEBOX_TEST_VM_UUID="$VM_UUID" SHAPEBOX_TEST_VM_NONCE="$VM_NONCE" \
  SHAPEBOX_TEST_VM_BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)" \
  ./serviceinstall.test -test.v -test.timeout=3m \
  -test.run '^Test(ActivationVMIdentity|UpgradeActivatingDisposableVM)$'
```

Require explicit passes for both top-level tests and the `node_policy`,
`helper_activation` and `skipped_helper` subtests. In the last case the
blocking start command must return zero, the waiting gate must abort
before its deadline and the service must remain inactive without a main
process, pending job or restart. The test uses a gate with no peer.
A skip is inconclusive. Confirm there
is no temporary `notifyprobe*.service` fragment or running sleeper after
the probe. Record the kernel, systemd version and result. Power down the
VM and retire its disposable storage even if the test fails. Leave the
separate hosted-runner opt-in unset.
