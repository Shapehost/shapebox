# Linux guest agent comparison, 16 December 2026

**M2-02 remains in progress.** Both [15 December Linux templates](desktop-rebuild-2026-12-15.md)
contain the previous guest agent. The [16 December rebuilds](desktop-rebuild-2026-12-16.md)
at `099cfea86` used the updated agent. Minimal and desktop each produced
matching disk pairs twice. Six desktop metadata files differed. Verify
the selected release against these candidates before installed acceptance.

| Agent source | Bytes | SHA-256 |
| --- | ---: | --- |
| Minimal and desktop inventories at `4b4fd2469` | 7,951,955 | `3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567` |
| Local build at `3814e4fca43e2b99a00538623b8d6368ff7de005` | 7,952,131 | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` |

The [minimal and desktop inventory commands](desktop-rebuild-2026-12-15.md#offline-software-inventories)
reproduced both SPDX documents byte for byte from the retained records.
This comparison did not read disk images. The new agent matches the
[public revision used for Android preparation](android-builder-2026-12-16.md#release-and-inputs).
The shared [Android mount parser](../../internal/guestprotocol/android_linux.go)
changed between revisions. The digest change alone says nothing about wire compatibility.

## Source checks

From the repository root at `3814e4fca`, run with Go 1.27.3 on macOS ARM64.

```sh
set -eu
out=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath \
  -buildvcs=false -ldflags=-buildid= -o "$out/agent" ./cmd/guest-agent
wc -c < "$out/agent"
shasum -a 256 "$out/agent"
rm "$out/agent"
rmdir "$out"
go test -p 1 -race -v -count=1 ./internal/runtimeprofile ./internal/guestprotocol ./internal/guestbootstrap ./internal/guestdesktop
```

All 26 top-level tests passed without skips. The race tests ran on macOS.
The Linux agent was cross-compiled only. Both [minimal](../../scripts/lab/build-linux-rootfs.sh)
and [desktop](../../scripts/lab/build-desktop-rootfs.sh) builders are unchanged since
`4b4fd2469`. Each writes an ext4 mount for `/dev/vdb` at `/data`.
Desktop uses `/data/home/desktop`. The [runtime profile](../../internal/hostruntime/profile.go)
requires distinct pinned artifact paths and verifies SHA-256 digests.

## Reservation and image review at `32c374797`

Repeating the source checks above produced the same 7,952,131-byte agent
and SHA-256 as the [four builds](desktop-rebuild-2026-12-16.md).
All 26 top-level race tests passed without skips. The [reservation changes](m2-capacity-admission-2026-12-14.md#reservation-checks-on-16-december-2026)
affect the control plane. Matching the guest executable establishes only
that component's identity.

With PostgreSQL 16.16 tools on PATH as a non-root user, run

```sh
python3 -IB -m unittest discover -s scripts/lab -p test_linux_candidate_reservations.py
python3 -IB -m unittest discover -s scripts/lab -p test_compare_desktop.py
python3 -IB -m unittest discover -s scripts/release -p 'test*inventory.py'
```

Both [candidate reservation tests](g2-sample-runtime-2026-12-15.md#lnx-15-follow-up),
17 desktop comparison tests and 44 inventory tests passed. The
[disk companion replay](desktop-rebuild-2026-12-16.md#inventory-replay)
matched byte for byte. These checks use fixture tables and retained records.
They leave the six recorded desktop metadata differences unresolved.

## Installed evidence still needed

The [earlier minimal peers](m2-qualified-linux-base-2026-11-13.md#two-peer-actual-acceptance)
shared a host. The [desktop cold restart](m3-lab02-step3-rerun9-2026-11-19.md)
used an earlier release. For each new pair, bind the release and embedded agent,
exercise the guest protocol, verify separate writable root and data disks,
check package and file persistence across cold restart, recheck immutable
sources and verify cleanup. Check desktop home placement in the running guest.
For each template record the live mount source and device identity for
`/` and `/data`. Write distinct markers on both, check a peer cannot
read them and verify each on its original disk after cold restart.
Match the machine's reservation to the selected profile, verify the disk
hold survives stop and reconcile final release with the delete receipt.
Independent two-host qualification remains open.
