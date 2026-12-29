# SEC-82 policy journal on an isolated Linux guest

This test reaches the operations journal through `RunWithPolicy` after real
host generation and systemd delegation checks. The policy callback returns a
fixture digest. The test creates a durable fence for the requested operation
before its first admission call. It launches no workload.

## Reproduction

Use a fresh disposable amd64 Ubuntu 24.04 guest with systemd as PID 1,
unified cgroups v2, no network interface except loopback and no host shares.
Set the QEMU SMBIOS product to `shapebox-sec82-disposable`. Start with empty
Shapebox paths, no installed units and no delegated helper subtree. Never
replace a running or installed helper for this test.

Build the Linux test executable from the reviewed checkout with the pinned
toolchain and an offline dependency cache.

```sh
CGO_ENABLED=0 go test -mod=readonly -p 2 -c -o /out/hostruntime.test ./internal/hostruntime
```

Inside the guest place the binary in `/opt/sb-tests`, and the two
[release-pinned test inputs](sec82-route-suspend-2026-12-15.md#reproducing-the-selections)
in `/run/sec82/pins`. Use root-owned, mode `0700` directories, including
`/run/sec82`. Both release files must be non-executable, mode `0600`.
The test creates synthetic kernel and disk files. Run the test binary as
the main process of the transient unit.

```sh
systemd-run --quiet --wait --collect --pipe --unit=shapebox-helper.service \
  --property='Delegate=cpu memory pids' --property=RuntimeMaxSec=100s \
  --property=PrivateDevices=yes --property=NoNewPrivileges=yes \
  --property=TasksMax=256 --property=MemoryMax=768M --property=UMask=0077 \
  --setenv=SHAPEBOX_TEST_POLICY_ARTIFACTS=/run/sec82/pins \
  --setenv=SHAPEBOX_TEST_POLICY_DELEGATED=disposable-systemd \
  --setenv=TMPDIR=/run/sec82 --setenv=HOME=/root \
  /opt/sb-tests/hostruntime.test -test.v -test.count=1 -test.timeout=70s \
  -test.run '^TestSEC82RunWithPolicy(DelegatedJournal|WorkspaceBusy)$'
```

Require both top-level tests and the two workspace subtests to pass with no
skips. Confirm systemd removed the transient cgroup before any repeat. Destroy
only this disposable guest and its test media after verifying shutdown.

## Evidence and limits

The guest ran from a clean overlay on the Ubuntu Noble cloud image with SHA-256
`ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`,
checked against Ubuntu’s signed manifest. The test binary built with Go 1.27.3
had SHA-256 `80e0772bcc51bb1c71df04b7c1765c819c8f00c6221549f8c5d8941ee1c7ee91`.
The guest used 2 vCPUs and 2 GiB of RAM, Linux `6.8.0-155-generic` and
systemd `255.4-1ubuntu8.19`. The offline boot logged a network wait timeout
and a cloud-init schema warning before the test stage. Both transient units
ran to completion and the VM powered off with QEMU exit status zero.

The direct invocation with no transient unit failed the guard before cgroup
preparation. Two runs in fresh transient units each passed all four cases with
no skips. In both runs the generation contained a real cgroup identity. The
initial control returned `ErrFenced`. With a linked intent present, the same
public call returned `ErrRecoveryRequired`. Removing only that link restored
`ErrFenced`. Each call reached the policy observer exactly once, returned an
empty receipt and left the workspace and watched sentinel unchanged.

This checks the helper's admission path up to journal refusal. It provides
no evidence of an installed policy decision, a launched guest or the
[separate journal writers](../security/findings-register.md#sec-90). The
[source analysis limits](../security/host-path-inventory.md#limits-of-the-analysis)
still apply.
