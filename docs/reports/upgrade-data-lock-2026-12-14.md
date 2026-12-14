# Linux upgrade review and DATA identity, 14 December 2026

Ten regression cases reproduced unsafe acceptance in the offline upgrade
review. The first-issuance lease could take an absent lock or upgrade a
shared lock. The report reader could accept the old directory after a
rename, or accept a journal whose signed installation described another
DATA directory. Both paths missed a lock released during a callback.

| Offline check | New refusals |
| --- | --- |
| [First-issuance lease](../../internal/serviceinstall/upgrade_genesis_data_linux_test.go) | Missing lock, shared lock, lock released during the issuer refresh |
| [Pending report marker](../../internal/serviceinstall/upgrade_report_marker_linux_test.go) | Missing lock, shared lock, detached DATA directory, lock released during review |
| [First completed report](../../internal/serviceinstall/upgrade_report_review_linux_test.go) | Different path, device or inode in an otherwise coherent installation history |

The [shared Linux check](../../internal/serviceinstall/upgrade_genesis_data_linux.go)
compares the open directory with the named path and reads the kernel's
exclusive flock record for that descriptor from `/proc/self/fdinfo`.
Missing evidence stops review. The genesis lease, next proposal review,
interruption diagnostic and terminal marker comparison now use the same
check. The terminal review also compares DATA to the original installation
plan before accepting the authenticated journal.

## Reproduction

Go 1.27.3 built the Linux ARM64 test binary on macOS ARM64. A disposable
Alpine 3 container ran it as root with external networking disabled. Root
was used only to set ownership on temporary fixture directories. All 55
top-level Linux upgrade tests passed three times with no skips. Linux
`go vet` and three native macOS race runs of the portable tests passed.

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/serviceinstall
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o review.test ./internal/serviceinstall
# Run the copied binary inside the disposable Linux ARM64 container.
./review.test -test.v -test.run '^TestUpgrade' -test.count 3 -test.timeout 3m
# On the build host
go test -p 1 -race -count=3 -run '^TestUpgrade' ./internal/serviceinstall
```

These observations cannot detect every transient unlock and reacquisition.
The caller still owns continuous protection and cancellation on loss of
authority. The tests used disposable signing keys and synthetic witnesses.
No live authority, grant issuance, installed upgrade or rollback was used.

The [interruption rehearsal](upgrade-interruption-phases-2026-12-14.md)
also checks the journal under this lock before and after each phase record.
