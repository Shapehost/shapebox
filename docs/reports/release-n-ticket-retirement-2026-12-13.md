# Release N ticket retirement review, 13 December 2026

The [offline model](../../internal/serviceinstall/ticket_retirement.go) has
no live caller. The current service loads its ticket on every start. Both
installer replay and teardown still depend on the installed ticket and the
original unit. Keep the installation and its original receipt intact.

## Evidence checked

1. The model checks the independently pinned bytes of the original
   `complete.json`, approved plan and source configuration against a
   [pending registration](../runbooks/release-n-ticket-channel.md#offline-service-installer-handoff).
   The reader re-derives the installed `node.json` and `preflight.json`
   digests from the original pinned inputs and checks them against the receipt.
   It requires a consumed, unrevoked [issuer observation](../../internal/enrollment/ticket_reconciliation.go)
   for the same attempt, reservation and expiry with a matching CSR.
   The caller must authenticate these inputs and supply the intended
   host's CSR to reconciliation. A local claim alone proves no consumption.
2. The projected unit omits only the ticket's `LoadCredential` directive.
   It retains `--ensure-enrolled`, both CA credentials and the original node
   configuration. The first restart observation must show a new invocation,
   an advancing heartbeat from the reserved node with the issued certificate,
   absence of the staging input and runtime ticket, and the original installed
   ticket inode. Only the exact replacement unit may have a new inode.
   Confirming that restart also requires an updated issuer observation
   matching the original consumption, including exact timestamps, certificate,
   CSR match and revocation status. The caller must establish freshness.
3. Subsequent observations must show the installed ticket absent and
   match another issuer observation. Replay checks the replacement unit,
   retained files, state and mount against both the original projection and
   the last accepted observation. A rejected observation leaves that comparison
   point unchanged. After a different invocation or boot is accepted, the
   reviewer refuses a return to the superseded identity even if the
   heartbeat sequence advances. This includes a known installation boot
   superseded by the first ticketless restart. Each observation requires an
   independent live boot ID, including on unstamped filesystems. All
   available filesystem stamps must agree with that boot. A boot change requires another invocation and a
   higher heartbeat sequence. Device renumbering requires a different boot,
   the same known filesystem UUID and the same inode. Unstamped records
   keep their original device numbers.

## Disposable issuer handoff

At `66ef0d3e0` and `af5519025` the [integration fixture](../../internal/serviceinstall/pending_registration_integration_test.go)
connected a private PostgreSQL issuer to Python staging and the Go installer
writer. The race-enabled rerun at `e0e8a273b` passed the handoff and five
retirement tests. The checks include withdrawal after staging, a foreign
CSR, an unconfirmed consumption and incompatible relay plans. The initial
consumption review used synthetic installation records. No host service
was changed.

At `c9fd47d8c` the fixture also verified certificate possession over
in-memory mutual TLS, fresh issuer heartbeats, refusal of a replayed
sequence and revocation. The installation, systemd invocation, removal and
boot observations remain synthetic. No network listener was involved.

With a disposable test database and the Python interpreter configured
through `SHAPEBOX_TEST_DATABASE_URL` and `SHAPEBOX_TEST_PYTHON`, run

```sh
go test -race -count=1 -tags integration -v -run '^TestPendingRegistrationIssuerHandoff$' ./internal/serviceinstall
```

Check for an explicit pass. Missing prerequisites skip this case.

## Recovering the offline review

The [history verifier](../../internal/serviceinstall/ticket_retirement_history.go)
can reconstruct a new reviewer from independently retained evidence.
The root binds the separately approved release review, original completion
including its plan digest, replacement unit digest, original invocation and
last heartbeat sequence before restart. Each canonical JSON observation
names the preceding digest. The first must establish restart with the
original ticket inode still present. At least one later observation must
establish removal. Every step rechecks its issuer receipt. The caller must
also provide a fresh issuer observation and an independently trusted latest
digest. Computing that digest from the supplied log would allow truncation.

The [fixture](../../internal/serviceinstall/ticket_retirement_history_test.go)
writes three synthetic records to temporary files, reads them back and
reconstructs the replay checks. It rejects missing and conflicting history,
a different approval or installation, and historical or current revocation.
The offline limit is 1,024 records of up to 16 KiB each. This fixture does
not simulate a host crash or establish durable storage.

The [offline directory reader](../../internal/serviceinstall/ticket_retirement_directory.go)
requires a trusted open parent directory and exclusive access throughout
the review. It scans the entire `ticket-retirement` child directory for
consecutive names from `0001.json` through at most `1024.json`. Both
directories must have mode 0700. Each record must be a single-link regular
file with mode 0600. The effective user must own all of them. Opens are
relative to the pinned descriptors and reject symlinks and other devices.
Linux also rejects mount crossings with `openat2`.

The reader rechecks each open file and its named entry after reading.
It obtains a current head digest and issuer observation from a separate
trusted source, replays the chain and repeats the entire scan. A change in
contents, identity or change time invalidates the review. The
[directory fixture](../../internal/serviceinstall/ticket_retirement_directory_test.go)
syncs synthetic files and directories and checks refusal of stale pins,
revocation, gaps, extra entries, unsafe permissions, links, special files
and replacements, including replacements with identical bytes. The two
scans cannot exclude concurrent writers. No production writer, locking
protocol or trusted latest-digest store is implemented here.

## Appending offline observations

The [offline append writer](../../internal/serviceinstall/ticket_retirement_append.go)
requires the same pinned parent, private precreated directory and exclusive
access. For an empty directory the independently supplied pin must match
the retirement root. For later appends it must match the last record.
The proposed observation must name that pin as its predecessor. The writer
checks the fresh issuer observation, verifies the proposed history and
rescans the directory before creating the next numbered file exclusively.
Only the writer accepts a restart-only prefix. The reader still requires
evidence of removal.

The writer syncs the file, history directory and parent, then checks the
entire history against the original records and the new open file. It
returns a candidate digest only after success. An independent authority
would have to advance the prior pin under the same exclusive ownership.
No pin store is updated here. An interruption may leave an empty, partial
or complete unacknowledged record. Preserve it for recovery. Never retry
by deleting the record or trusting the last digest on disk.

The [append fixture](../../internal/serviceinstall/ticket_retirement_append_test.go)
checks reopening, conflicts, record substitution, stale pins, revocation
and simulated failure at each sync. No host files, tickets or services
are involved.

## Reconciling an interrupted offline append

Under the same exclusive ownership, the caller can check a complete final
record after a lost reply or sync failure. It needs the exact intended
observation from a separate source, including its previous digest. The
independent authority must still report that predecessor and the current
issuer twice. The reviewer copies the proposed file list before the first
issuer lookup, replays the prefix with the intended observation,
compares the final bytes, syncs the record and both directories, then
rechecks file identities and contents. A successful check returns only the
candidate digest. An initial restart record still cannot authorize removal.

An absent, partial, substituted or unrecognized proposal stays unresolved.
Preserve all records. This operation never appends or repairs data and
cannot update the external pin. If the authority already advanced, verify
the published history separately. The offline tests simulate failed syncs
and lost replies without an actual power loss.

## Reproduction and limits

Run the [synthetic review tests](../../internal/serviceinstall/ticket_retirement_test.go)
on macOS or Linux. Run the [persisted client test](../../internal/nodeclient/ticketless_restart_linux_test.go)
on Linux.

```sh
go test -race -count=1 -run '^TestTicketRetirement' ./internal/serviceinstall
go test -race -count=1 -run '^TestTicketlessRestartRetainsEnrolledIdentity$' ./internal/nodeclient
```

The client fixture reopens a temporary enrolled identity twice without a
ticket and checks the identity bytes. It also checks refusal of a foreign
node and failure to enroll with both identity and ticket missing. Opening
empty state can create a new key and CSR. The test uses no systemd service
or control plane.

No test here establishes authentic live observations, journal durability,
safe removal, recovery after interruption or an actual ticketless reboot.
The model retains the last observation and retired invocation and boot
IDs in memory for one sequential reviewer. A new reviewer needs the complete verified history to restore that protection.
A live coordinator would need to bind the evidence to the installation
under lock, persist the transition and independent latest digest separately and support
teardown at each intermediate state. All lab holds remain in effect.
