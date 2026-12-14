# Linux platform file observations, 14 December 2026

At `e8ca620ee`, the [file reader](../../internal/checkpointpublication/platform_files.go)
covers the filesystem inputs of [M5-06 §3.1](../design/m5-06-durable-suspend-fenced-recovery.md#31-the-class-tuple).
It has no production caller. The tests used private x86 text fixtures.
They make no claim about the physical host or guest compatibility.

## Scope

The reader requires an explicit trusted filesystem supporting Lstat and
independently supplied KVM ioctl results. It enumerates the core and
exactly one vendor module, reads all parameters including the excluded
tunables, and records the clock source. It checks each processor's
address widths and bug list against a separate online CPU inventory.
A missing bug list differs from an observed empty list. A second sample
must match the first digest and parameter inventory. A change and
reversion between reads can escape detection.

The existing platform validator checks the device inventory and applies
the closed list of tunable exclusions. There is no CPU MHz fallback.
System KVM CPUID, MSR lists and feature values, scaling support and the
scratch-vCPU TSC frequency still need a real collector. Heartbeat,
suspend and export integration and independent host qualification
remain open. No device or lab access was used.

## Results

The [tests](../../internal/checkpointpublication/platform_files_test.go)
reproduced the existing AMD fixture digest
`4dbb107693df716e53b6d3468c95ee4cd814769c29bd112c7f3fd54766cab878`
through a private directory opened with `os.OpenRoot`. Changing
`ignore_msrs` or adding `tsc_tolerance_ppm` changed the digest.
Changing `halt_poll_ns` preserved it. An Intel fixture with a nested
clock also passed. Truncated files, symlinks, missing processors,
mismatched inventories, oversized ranges and evidence changes between
reads were refused.

In a temporary archive, skipping `kvm.ignore_msrs` during enumeration
failed the rooted inventory and symlink tests. Removing the required
nonzero TSC frequency check failed the MHz-without-TSC case.

Go 1.27.3 ran nine focused tests three times under the race detector
on Darwin arm64. The same 27 top-level executions passed on Linux arm64
in a fresh network-disabled container as UID and GID 61002, with all
capabilities dropped, a read-only root and a private writable tmpfs.
The package race suite passed with optional MinIO tests disabled.
Native and Linux amd64 vet passed.

```sh
pkg=./internal/checkpointpublication
pattern='^Test(ObserveLinuxKVM|LinuxPlatformCPU|KVMPlatform)'
go test -race -count=3 -run "$pattern" "$pkg"
go test -race -count=1 "$pkg"
go vet "$pkg"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet "$pkg"
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -trimpath -o "$d/bin/observe" "$pkg"
# Inside the disposable container with the binary directory mounted read-only
/fixtures/observe -test.count=3 -test.run '^Test(ObserveLinuxKVM|LinuxPlatformCPU|KVMPlatform)'
```
