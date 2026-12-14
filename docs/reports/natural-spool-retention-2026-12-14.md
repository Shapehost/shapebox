# File spool retention after reopening on 14 December 2026

**Both local runs passed after 16 minutes.** The
[opt-in test](../../internal/guestfilestream/natural_retention_linux_test.go)
used the guest file engine in an unprivileged Linux ARM64 container.
The test ran from local commit `d5bd0384d`. Its complete guestfilestream
source tree matches `685222fd3`, Git tree
`3533bede13f41b9afc6a4c758293dd44e00c281e`. Go 1.27.3 built the
test without cgo. External networking was disabled and the file root
was on private tmpfs.

The cases ran in parallel with separate roots. Each used a one-minute
command lifetime and the full 15-minute retention interval. Neither
clock nor command expiry was rewritten. Each case closed and reopened
the engine within one process, kept the same guest identity and supplied
the actual clock to each sweep.

| Case | Last observed hold before boundary | Release and capacity reuse observed after boundary |
| --- | ---: | ---: |
| 1 MiB staged upload | 9.994 s | 2.319 ms |
| 1 MiB prepared download | 9.996 s | 2.930 ms |

At the initial and final pre-expiry checks the bytes and file identity
matched, and another upload was refused for capacity. After the deadline
two sweeps each left the payload absent with a valid released receipt.
The upload never appeared in the workspace. The download preserved the
updated workspace file. Both cases staged and released a fresh upload.

The test calls the sweeper directly. These offsets describe when the
test finished its checks. They do not measure installed polling delay.
The [installed case](m3-file-stream-retention-2026-11-14.md#final-actual-retention-outcome)
remains separate. SNP-17 still needs wider installed retention and cleanup
evidence. The test covers neither a crash nor damaged storage.

On Linux with a private temporary directory and two parallel test slots,
run

```sh
go test -tags naturalretention -run '^TestNaturalSpoolRetentionAfterReopen$' \
  -count=1 -v -parallel=2 -timeout=20m ./internal/guestfilestream
```
