# Node client Linux test coverage review, 13 December 2026

**S12. Offline selection and compilation only.** At `6581e527c408bf5815bc89dc51cc67e03b534694`, the existing Linux command fixture selects every one of the 319 top-level node client failures recorded on macOS at `524c78e0e`. It leaves **42 Linux-only tests** outside the selection. No Linux execution, installed qualification or finding closure follows from this comparison.

## Reconciliation

The completed local macOS log has SHA-256 `713f22cdf5cea9087148d740c2b2dd92c3a1f4d5f917f5c7edb88f1d9a32e0ef`. Its first 66 lines match the earlier partial hash in the command fixture. That prefix ends before the node client results. I counted only unindented failures in the node client package of the completed log. Of 319 failures, 318 contain an `openat2` message somewhere in the test or its subtests. The other case, `TestQualificationArchiveClearFailureRetainsInMemoryProgress`, needs journal history that the non-Linux state opener cannot create. This diagnosis does not predict the Linux results.

The local `ede87cbc4` command fixture's selector JSON has SHA-256 `e5c9484e77ad5a0ffd985ff7cd2c02345312d534b80488eea416c0ea60ebd859`. Its 339 names include 17 node agent cases and one CLI case. The remaining 321 node client names are disjoint across groups. Each regular expression selects exactly its declared names. The root fixture has no node client group.

| Node client scope | Available | Selected | Outside selection |
|---|---:|---:|---:|
| Shared by Darwin arm64 and Linux amd64 | 403 | 320 | 83 |
| Linux only | 43 | 1 | 42 |
| Total on Linux | 446 | 321 | 125 |

The two additions to the 319 are `TestEnrollmentTicketRequiredOnlyBeforeIdentity` and the Linux-only [ticketless restart](../../internal/nodeclient/ticketless_restart_linux_test.go). The 83 shared omissions include `TestPublicationJournalRetentionChild`, a subprocess helper that must stay out of top-level selections.

I compared the default test files from `go list -json` for both targets with CGO disabled, excluding `TestMain`, integration tags, fuzz targets and subtests. All 446 names were present in the old Linux executable. A fresh static Linux amd64 test build from a clean archive at `6581e527c` with Go 1.27.3 also had 447 matching symbols including `TestMain`. The two revisions share the client source tree `48eecd29ce1b6cafc6450a978d1606ebe1dfa231`. Dependencies changed, including the [publisher CA reader](../design/managed-publisher-ca.md). Rebuild before claiming results for the newer revision. The separate `TestCredentialAllowlist` passed on macOS.

## Proposed supplemental selection

The 39 unprivileged candidates consist of the one SEC-82 test, all three SEC-86 tests, all 34 Linux-only SEC-90 tests other than the root-only case below, and [TestTempDirNote](../../internal/nodeclient/testenv_linux_test.go). To reproduce the list, subtract the Darwin top-level names and the existing 321 selected names from the Linux set, then remove the three rows below. The sorted JSON array with two-space indentation and a final newline has SHA-256 `e4b6be67de2d00df7ca1db460bf89a13fff49165764da4eac537091dfe24f749`.

Use an isolated, capability-free non-root process with only private loopback, synthetic identities, private procfs and a dedicated mode 0700 [tmpfs workspace](../testing/nodeclient-test-environment.md). Require descriptor access through `/proc/self/fd`, `openat2`, atomic directory exchange, links and directory sync. The [listing bound](../../internal/nodeclient/sec90_slice2_review_linux_test.go) alone creates 4,098 files. Budget spare inodes as well as bytes. Separate the seven ancestor exchange tests into individual selections for timing and attribution. Require each selected test exactly once with no skips. No live credentials, service mounts, hypervisor or external provider are needed.

| Hold out of the unprivileged fixture | Reason |
|---|---|
| [TestCredentialReaderRejectsWritableMountAndSymlink](../../internal/nodeclient/credentials_linux_test.go) | Requires a root-owned writable private replacement for `/run` and ownership changes. |
| [TestSEC90TrustStageKeepsOwnersAndMode](../../internal/nodeclient/sec90_slice4_review_linux_test.go) | Changes ownership of disposable state and CA files to separate numeric users and groups. |
| [TestSEC65HostileRecordsRefusedByNodeJournals](../../internal/nodeclient/sec65_journal_records_linux_test.go) | The [shared harness](../../internal/hostpath/hostpathtest/records_linux.go) skips three root-only cases per reader, 18 across six readers. Full coverage requires a separate reviewed environment for foreign ownership and device creation. Keep the unprivileged profile unchanged. |

Even a zero-skip unprivileged result omits the conditional foreign-owner branches in [TestSEC86JournalDirectoryChecksOnDescriptor](../../internal/nodeclient/sec86_journal_beneath_linux_test.go) and [TestSEC90JournalWritersCheckOnDescriptor](../../internal/nodeclient/sec90_journal_writers_linux_test.go). Record those separately in a root fixture. A successful synthetic run still leaves installed identity renewal, live trust and qualification evidence open.
