# Node revocation on a disposable systemd guest

See the [two starts on 29 December](../reports/upgrade-systemd-2026-12-29.md#revoked-node).

The [KVM probe](../../cmd/node-agent/revocation_vm_linux_test.go) uses the
[same service assertions](../../cmd/node-agent/revocation_systemd_linux_test.go)
as the hosted test. Both runs use a fresh loopback issuer, a temporary
directory and a transient service. Keep the two opt-ins separate.

1. Build the two Linux amd64 executables from the same reviewed revision
   and pinned Go toolchain. Record their hashes and put them side by side
   on read-only test media.

   ```sh
   CGO_ENABLED=0 go build -o node-agent ./cmd/node-agent
   CGO_ENABLED=0 go test -c -o node-agent.test ./cmd/node-agent
   sha256sum node-agent node-agent.test
   ```

2. Verify an Ubuntu 24.04 image against its signed manifest. Start a fresh
   disposable KVM overlay with a hard lifetime, no NIC, shared directories,
   host credentials or forwarded ports. Generate an independent random
   16-byte nonce as lowercase hex before launch. Set
   `-smbios "type=1,product=sb-revoke-$VM_NONCE"`. Supply the expected
   nonce to the launcher independently of the DMI readback.
3. Before running any probe, check that the guest has only loopback, no
   installed Shapebox roots, units or drop-ins, and no operator credentials.
   Verify the two binary hashes. Use a locked unprivileged user with a
   nonzero UID and primary GID. Check the image's existing noninteractive
   sudo policy with a transient service running only `/usr/bin/true` as
   that user. Stop if refused. Never grant privileges to run this test.
4. In the initial guest namespaces, invoke the test directly as that user.
   Use an executable private directory containing both verified binaries
   and a private writable temporary directory. Leave the hosted variables
   unset.

   ```sh
   env -i HOME="$HOME" TMPDIR="$private" LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin \
     SHAPEBOX_TEST_REVOCATION_VM=disposable-ubuntu-24.04-kvm-v1 \
     SHAPEBOX_TEST_VM_NONCE="$VM_NONCE" \
     SHAPEBOX_TEST_VM_BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)" \
     ./node-agent.test -test.v -test.timeout=4m \
     -test.run '^Test(RevocationVMIdentity|RevokedAgentDisposableVM)$'
   ```

Require both passes and two distinct successful service invocations
with exit 77. The same revocation marker must survive the second start
without another enrollment or heartbeat. Each 30-second wait ends with
an empty unit inventory for the transient name. Check that the services
and test processes are gone. Power down the guest and retire the
disposable overlay on success or failure.

This checks revocation behavior under a real service manager. The
[installed observation](../ci.md) still requires its own approved window.
