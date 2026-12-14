# Cold launch marker interruption, 14 December 2026

**CKP-25 remains open.** A launch marker alone cannot prove whether the
guest ran. Keep the original checkpoint, target disks and both reservations.
No automatic retry, disposal or new cleanup authority follows from this test.

## Observation and change

On base `e519c19d7`, a valid launch marker followed by a missing persistent
ownership directory left both recovery paths blocked. They returned
`ENOENT` even though the cold attempt existed. The regression requiring
`ErrRecoveryRequired` failed at launch recovery after marker publication.

The [launch](../../internal/hostruntime/checkpoint_cold_launch_manager.go)
and [contained](../../internal/hostruntime/checkpoint_cold_contained_manager.go)
readers now share the same check. Once the prepared and launch records
validate, a missing persistent prepared owner returns `ErrRecoveryRequired`.
Other read errors propagate. Neither recovery path can infer ownership.

## Linux fixture

The [test](../../internal/hostruntime/checkpoint_cold_marker_linux_test.go)
uses the cold disk fixture and verifies both target disk seals. A separate
test process takes the workspace lock and calls the journal writer. It
exits without defers at each of four points in separate runs.

| Exit after | Marker observed by parent |
| --- | --- |
| Exclusive creation | Empty file |
| Write | Exact prepared record |
| File sync | Exact prepared record |
| Return from the writer after directory sync | Exact prepared record |

For each case, the parent tried cold replay, no-launch disposal, launched
owner recovery and contained recovery twice. All 32 calls returned
`ErrRecoveryRequired`. Source and target inventory, file identities,
timestamps checked by the fixture and content hashes stayed unchanged.
Fleet accounting retained two active and two retained owners, with
compute and disk reservations.

The following selection ran with Go 1.27.3 on Linux ARM64 in a disposable
container with external networking disabled. Use the
[hostruntime test environment](../testing/hostruntime-test-environment.md).

```sh
CGO_ENABLED=0 go test -count=1 -v -run '^Test(CheckpointCold(Marker|Launch|Disposal|Claim|Prepared|Contained)|ColdContained(Recovery|Removal|Executable)|ContainedStartup)' ./internal/hostruntime
```

26 top-level tests passed. The live cgroup startup test skipped because
there was no isolated cgroup parent. The tmpfs fixture used the test-only
byte-copy fallback for 102 disks. No VM or installed helper was launched.
This covers process exit on a running kernel. Power loss, production
reflinks and installed ownership recovery need separate verification.
