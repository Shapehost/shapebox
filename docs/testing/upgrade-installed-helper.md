# Read the installed helper generation in a disposable VM

This test checks the supervisor channel and the current helper using the
node account. It is separate from the [offline activation fixture](upgrade-systemd-guest.md).
It needs a real [split-service installation](../runbooks/service-install.md)
with automatic Linux qualification and restricted networking. Use a fresh
Linux amd64 systemd VM with nested KVM, cgroup v2, explicit resource
policy, installed runtime trust and no resource envelope. Keep the
configuration of existing installations unchanged.

## Pin the inputs

* Independently verify the signed source release (R1), including its
  publisher, format-4 manifest, archive and extracted programs. Use the
  [bootstrap verifier](../../scripts/release/verify-bootstrap-v4.py) before
  executing the companion. Set `R1_AGENT` to the SHA-256 for `bin/node-agent`
  from that verified manifest.
* Set `R1_PLAN` to the original protected service plan. Use its separately
  reviewed `plan_sha256` for `R1_INSTALL`. Preserve the original plan file.
* From an authenticated administrator session, run `shapebox user nodes`
  and select the enrolled node by the independent enrollment ID. Require
  fresh, advancing heartbeats, Ready, `artifact_policy_approved` and
  `linux_smoke_current`. Set `CP_GENERATION` to the node's
  `capabilities.host_generation_sha256`. Keep credentials and full
  inventory responses out of the test process.

## Verify the test executable

Build in a trusted, disposable Linux amd64 environment. Record the source
revision and executable digest. The extra build tags keep the test entry
points out of release builds.

```sh
CGO_ENABLED=0 go test -buildvcs=false -c -tags 'integration ins01vm' \
  -o ins01vm.test ./cmd/shapebox
chmod 0555 ins01vm.test
sha256sum ins01vm.test
```

As root in the VM, install the verified test executable at the path
below as a single-link root-owned file, mode 0555. Use a private parent
directory and run outside the service cgroups. Check the digest again.

```sh
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin SHAPEBOX_INS01_VM=1 \
  SHAPEBOX_INS01_R1_PLAN="$R1_PLAN" SHAPEBOX_INS01_R1_PLAN_SHA256="$R1_INSTALL" \
  SHAPEBOX_INS01_R1_AGENT_SHA256="$R1_AGENT" SHAPEBOX_INS01_CP_GENERATION_SHA256="$CP_GENERATION" \
  /root/ins01vm/ins01vm.test -test.v -test.count=1 -test.timeout=5m \
  -test.run='^TestINS01VM(DispatchRefusals|SupervisorTransport|InstalledHelper)$'
```

Require all three tests to pass without skips. Check the same node again
from the control plane. The [test binary](../../cmd/shapebox/upgrade_ins01vm_linux_test.go)
dispatches only the supervisor rehearsal and generation probe on the
inherited executable descriptor. It refuses the installed upgrade child.
The [reader](../../internal/serviceinstall/upgrade_ins01vm_linux.go)
checks the executable, invocation and cgroup of both services on the
same boot. It holds both process descriptors across a node-account
generation query and repeats the production observation. The altered
agent pin must fail the plan comparison. The altered generation pin
must fail the generation comparison with both services still stable.
Successful observations bracket both refusals. The channel tests can
run separately in a root-owned disposable
Linux test container.

These are point-in-time checks. The probe holds no owner or DATA lease.
It cannot issue a grant, launch an installer, prove rollback, acknowledge
a report or establish uninterrupted control of an installation.
