# Reinstalling after completed lab teardowns

**L01 and L14 remain held.** The [profile review](../reports/release-n-profile-sequence-2026-12-13.md#why-a-single-handoff-still-needs-a-teardown-decision)
records 32 older markers and a separate lab archive. The count cannot tell us
whether even one marker belongs to a completed T3 receipt. Private lab
archives, legacy recovery anchors and unidentified entries cannot qualify
through the comparison below. No lab inspection took place for this review.

## The conflict

[Apply and Verify](../../internal/nodeteardown/apply_linux.go) require the
original paths and units to be gone. A successful reinstall reuses those
names. Preserve the successful original verification **before** reinstall.
Later review must compare retained destinations separately and attribute the
new installation independently. Running Verify again after reinstall will
rightly report the reused names. An empty service inventory alone says
nothing about retained archives.

The [planner](../../internal/nodeteardown/planner_linux.go) rejects earlier
anchors at all four roots. Its journal exception covers only creation of the
same plan. The applier separately refuses other journals. Changing just the
planner would leave a later installation with no usable teardown path.

## Offline comparison

[retainedChainMatches](../../internal/nodeteardown/retained_chain.go) is a
private comparison with no filesystem access and no production caller.
Supply the complete ordered list of plan and receipt file hashes retained
outside the installation at each original verification. Supply fresh host
identity and, separately, every observed journal, every anchor and each
archived destination identity. Order journals by the independent list and
reject duplicate names before constructing the target map.

The prototype accepts one to 32 completed, enrolled, four-root T3 lab
projections on one boot, with the original 8 MiB per-file limits, 64 MiB
total journal plan and receipt bytes, and at most 4,096 observed targets.
These limits bound this experiment only. It checks canonical records,
installation and decision bindings, ordered step outcomes, the exact target
derived from each archive action and distinct device/inode pairs across
archives. The final archive action must carry the install journal. Repeated
source names across generations are expected.

Independent review of `f5f7b45b8` reproduced acceptance of contradictory
records after recomputing the pins. The comparison now derives the expected
step sequence from the typed units and sorted objects. It checks the unit
and forwarding summaries, the helper cgroup check, archive identities and
the mandatory final systemd reload against the [planner](../../internal/nodeteardown/planner_linux.go)
and [receipt writer](../../internal/nodeteardown/apply_linux.go).

A match establishes agreement with supplied metadata only. The caller must
authenticate the complete ordered history and ensure freshness. The
comparison cannot detect jointly omitted observations and pins, independently
validate a decision, establish owner records, verify journal step files,
prove seal integrity inside a retained directory or attest a filesystem.
The original decision remains CP-unverified. The
[portable cases](../../internal/nodeteardown/retained_chain_test.go) use
synthetic projections. The [Linux case](../../internal/nodeteardown/retained_chain_linux_test.go)
checks compatibility with the actual fixture receipt encoder and derives
its test observations from that receipt.

## Read-only Linux evidence

The [journal comparison](../../internal/nodeteardown/retained_journal_linux.go)
checks the exact directory entries beneath a pinned DATA descriptor. It
compares canonical plan and receipt bytes plus each intent and result
derived from the actions, including archive destinations. The walk
requires the same mount, protected directories and single-link regular
files. It bounds all records to 128 MiB per pass and each plan to 4,096
actions. Ordered inode and change-time observations detect replacement
between walks, even if the new file has identical bytes.

The [archive reader](../../internal/nodeteardown/retained_archives_linux.go)
checks the four roots, every matching anchor name, the owner files and
the complete set of destination names. It compares destination metadata
without opening the payloads or following archived symlinks. The Linux
[fixture](../../internal/nodeteardown/retained_archives_linux_test.go)
monitors reads with inotify. These observations cannot prove the contents
of an opaque directory or restore missing off-host history.

The [locked review](../../internal/nodeteardown/retained_review_linux.go)
checks both sets of observations around a [fresh witness exchange](../../internal/nodeteardown/retained_witness.go).
An independent key and nonempty verified prefix are required. The signer
binds the full ordered history to a separate nonce on each read. A changed
tip, stale prefix, lost or downgraded lock, displaced archive inode, changed
mount or altered file identity refuses the review. The DATA lock ends on
return. The comparison never updates the retained prefix.

At `d597f74d8` a clean Linux arm64 fixture passed 42 top-level executions
of the retained and inventory checkpoint tests across three runs. One T3
fixture uses the actual teardown encoder and synthetic host facts. Its
mount seam translates the container mount ID to the plan's fixture ID.
No independent off-host service, original lab history or real reinstall
was exercised. The [post-L08D observation](../reports/release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
found no teardown journal. The new reader requires one for each pin and
therefore cannot admit that host on this evidence.

The [offline responder](../../internal/nodeteardown/retained_witness_responder.go)
requires separate signatures on the successful original verification,
installation, node, host and ordered prefix at each step. It verifies
committed evidence before and after signing. Both reads also require a
separate current history for this host. The two callbacks must agree on
every ordered plan and receipt digest, including additions beyond the
retained prefix. A missing, unavailable or changed head withholds the
reply. The tests supply the head independently in memory. An authenticated
publisher, append recovery and a way to detect two stale sources are still
needed. The head can change after the final check.

The [Linux fixture](../../internal/nodeteardown/retained_witness_original_linux_test.go)
at `fc0434b1f` verified 16 original objects and then reused the service
paths in a synthetic second installation. Fresh verification of the old
receipt refused the reused names. The retained review accepted the signed
original and rejected absent, failed, unsigned and mismatched evidence.
The second teardown remained blocked. The fixture used separate disposable
keys and simulated systemd. The CLI report alone lacks the signed bindings.

## Interrupted publication on disposable PostgreSQL

The [two-session test](../../internal/nodeteardown/retained_publication_integration_test.go)
models a separate head in a scratch table. It seeds a known first receipt
and reserves exactly one successor by comparing the previous bytes. The
reader asks for a shared row lock with `NOWAIT`. A plain snapshot read
can still see the previous head while another transaction is writing.
Here a busy row or committed pending intent blocks the witness.

Three race-enabled runs on PostgreSQL 16 exercised disconnect before and
after intent commit, rollback during publication, conflicting completion,
stale retry and a row lock acquired during signing. After a successful
commit the test discards the acknowledgement and reconnects. A repeated
update changes no rows. The witness reads the complete head and validates
both synthetic original proofs before returning a signed reply.

Run with a disposable `SHAPEBOX_TEST_DATABASE_URL` and
`go test -race -tags integration -count=3 -run '^TestRetainedPublicationInterruption$' ./internal/nodeteardown`.
The SQL exists only in the test. The two connections share one database
and account. This does not authenticate a publisher, protect against a
database rollback or establish the missing lab history.

Before `1f00fdad7`, a writer that reserved a third receipt during the final
observation could leave a durable pending row while the witness returned
the two earlier pins. The responder now reads the independent head again
after verifying each observation and compares it with a private copy of
the initial head. Three race-enabled runs of both
`TestRetainedPublicationInterruption` and `TestRetainedWitnessResponder`
passed with PostgreSQL 16.16 and Go 1.27.3 on darwin/arm64. The database
case now refuses the stale reply. In-memory cases also refuse a changed,
unavailable or expired final read, including a change in a reused buffer.
The check cannot detect two equally stale sources or prevent a change
after that last read. Installation admission remains unchanged.

## Authenticating the independent history

At `b33ee3728` the [offline responder](../../internal/nodeteardown/retained_witness_responder.go)
requires a separate Ed25519 public key for the history publisher. It
copies that key before the first callback and refuses key reuse across
the publisher, original verifier and witness. Each read sends the host
and a fresh 32-byte random challenge. The publisher signs the domain
`shapebox/teardown-published-head/v1`, one zero byte, the challenge and
the exact compact JSON of the host and complete ordered pins. The
[reader](../../internal/nodeteardown/retained_witness.go) checks the
signature, canonical encoding, host, deadline and pin bounds.

One witness reply requires four publisher challenges. The responder
checks the head before and after each historical observation, on both
sides of signing. A complete locked comparison therefore requires eight
publisher challenges. Replaying the first answer during the last read,
substituting a key during signing or returning a witness-domain signature
prevents a reply.

Three runs of `^TestRetained` passed without skips on both platforms.
Linux ARM64 ran 39 top-level tests including original verification under
the DATA lock. macOS ARM64 ran 21 with the race detector and integration
tag, including interrupted publication against disposable PostgreSQL
16.16. The native package race suite and native and Linux AMD64 integration
vet passed.

At that revision only the fixtures signed publisher replies. A fresh signature authenticates
what the publisher reports. It cannot detect a rollback shared with the
historical source. Independent key custody, durable append authorization,
the original lab evidence and installed verification remain open.

## Recovering an interrupted publisher append

The [offline publisher](../../internal/nodeteardown/retained_publisher.go)
at `e5c9cfc29` accepts one successor to a separately supplied nonempty
prefix. It checks every original verification signature and the complete
journal and archive projection with the same verifier the witness uses.
Each store must atomically append one pin only when the exact ordered
predecessor still matches. Neither store can initialize the trust anchor.

| Independent checkpoint | Published history | Outcome for the exact verified successor |
| --- | --- | --- |
| Prior | Prior | Append to the checkpoint first, confirm it and then append to history. |
| Successor | Prior | Resume the history append. A competing successor refuses. |
| Successor | Successor | Confirm agreement without another write. |
| Prior | Successor | Refuse. Copying history to the checkpoint would hide a rollback. |

Unavailable, divergent or shorter histories prevent a reply. The
publisher reads the checkpoint on both sides of the history read and
repeats the comparison after signing. No work here advances the
independently supplied prefix. If both stores roll back to the same
state at or above that prefix, their agreement alone cannot expose it.
A change after the last check also remains possible.

The [PostgreSQL rehearsal](../../internal/nodeteardown/retained_publication_integration_test.go)
lost the acknowledgement after each committed write and reconnected.
It tested a competing valid successor, rollback of either store,
restoration of both below a newer pin, and witness verification of the
published result. The two rows shared one PostgreSQL 16.16 database
and role. No database restart or independent storage failure was tested.
Three runs of `^TestRetained` passed without skips, with 30 top-level
executions on macOS ARM64 under race detection and the integration tag,
and 45 on Linux ARM64 without the integration tag. The native package
race suite and integration vet on native and Linux AMD64 targets passed.

The stores and signing key are injected by tests. Deployment still
requires separately administered durable stores, authenticated append
requests, key custody and an independently retained current prefix.
There is no installer entry point or change to teardown admission.

## Independent PostgreSQL restart rehearsal

The [two-cluster test](../../internal/nodeteardown/retained_publisher_clusters_integration_test.go)
at `3a3e17ce7` gives the publisher and checkpoint separate PostgreSQL
data directories, socket directories and server processes. It requires
distinct system identifiers, TCP disabled, fsync enabled and synchronous
commit enabled. It creates a database copy on each server before appending.

The fixture stops each server in turn after its write commits and
discards the acknowledgement. It checks that the stopped server is
unreachable and its peer retains its original start time. The publisher
and witness refuse to sign during each outage. Restart must preserve the
system identifier and change the start time. Retrying the exact successor
then completes both writes once. A competing valid successor refuses.

Switching history to its earlier database copy blocks replies until the
exact successor is restored. Switching the checkpoint to its earlier
copy also blocks replies, and the publisher cannot overwrite it. Two
different valid histories of equal length refuse in both directions.
Returning to the agreed checkpoint restores witness verification.

With Go 1.27.3 and PostgreSQL 16.16 on macOS ARM64, three race-enabled
runs of `^TestRetained` with the integration tag passed all 33 top-level
executions without skips. The two-cluster test took 3.20, 2.93 and 2.85
seconds. Cleanup stopped the servers and removed all six temporary cluster
directories. Integration vet passed for native and Linux AMD64 targets.

To run just this check on Linux or macOS, set
`SHAPEBOX_TEST_POSTGRES_BIN` to the absolute directory containing
`initdb`, `pg_ctl` and `postgres`. Run as a non-root user.

```sh
go test -race -v -tags integration -count=3 \
  -run '^TestRetainedPublisherAcrossClusters$' ./internal/nodeteardown
```

The test manages only its own clusters and needs no database URL.
Both clusters share one operating system and administrator. The stops
are orderly fast shutdowns. This leaves correlated rollback, power loss,
independent custody and installed recovery untested.

## Minimum work before any admission change

1. Retain the successful original verification and exact hashes off-host,
   bound to the installation and host. Publish an independently authenticated
   current history with append and interruption recovery. An unconfirmed
   append must block the next install.
2. Collect the complete archive inventory under the installation and DATA
   locks before admitting a fresh installation. Verify protected ancestors,
   mount identity, owner files, exact directory entries and complete step
   records through pinned descriptors. Never follow archived symlinks or
   read tenant secrets. Refuse an unavailable history, unclaimed name,
   incomplete journal, changed mount, alias or overlap with a new action.
3. Bind that history to the reviewed fresh install and subsequent teardown
   plan. Recheck it under lock during planning, check, apply and recovery.
   Distinguish the prior immutable journals from a single current attempt.
   Only the exact current plan may resume its own interrupted steps.
4. Exercise two full install, teardown and original verification sequences,
   including failures around each journal commit and history publication.
   Compare prior destinations, bystanders and held resources after every
   attempt. Preserve the original refusal for unfamiliar archive formats.
   If the host has unclassified markers, use an independently approved clean
   host or establish separate provenance and recovery procedures first.

No marker, journal or previous archive is moved, renamed or removed here.

## Original verification under the DATA lock

At `a369ecef4` the [receipt check](../../internal/nodeteardown/apply_linux.go)
checks anchors, owners, old paths and archive destinations again after the
service probes before returning success. Cancellation fails verification.
A retry exposes the original receipt and `already_applied` only after a
successful check. The object count still counts each object once.

The [Linux regression](../../internal/nodeteardown/verify_observation_linux_test.go)
failed five of six cases before this change. Moving an archived object back
or cancelling during the last service probe left both the direct check and
retry successful. A service still loaded already failed direct verification,
but the failed retry also returned the success status and receipt.

At `9fbaa368f` the [original observation](../../internal/nodeteardown/retained_original_linux.go)
constructs an unsigned statement for the final receipt of an independently
pinned chain. It checks every journal and archive before and after the
receipt verification while holding the DATA lock. Replacing the journal
receipt with identical bytes during a service observation prevents a
statement. The [fixture](../../internal/nodeteardown/retained_witness_original_linux_test.go)
also refuses to reconstruct an original after the next installation has
reused the paths. All 41 selected Linux ARM64 tests passed three times
and the full package passed 88 tests. These runs used temporary roots,
synthetic service observations and disposable test keys.

No process signs or publishes the candidate in an installation. The
original host and pins still require independent authentication. The
checks cannot establish what happened before observation or exclude later
changes. The 32 lab markers remain untouched and the L01 hold stands.

## Reading a retained prefix under lock

At `5e2db413f` the original observer requires an independently saved
canonical install plan and completed decision for every pinned receipt.
It checks each installation before probing units. At `43a7bb38c` the
[reader](../../internal/nodeteardown/retained_readback_linux.go) uses the
ordered plan and receipt digests to read up to 32 journals and 64 MiB of
plan and receipt bytes in total. The caller supplies the host identity,
archive anchors and destination identities separately. A directory listing
can disprove completeness but cannot select the history.

The complete step walk checks the journal root and each directory, plan
and receipt against the first read before descending into that journal's
steps. The same DATA lease covers the archive comparisons, two signed
challenges and a separate disclosure check per installation. The
[pair fixture](../../internal/nodeteardown/retained_pair_linux_test.go)
checks a shortened prefix, swapped pins, a wrong receipt digest and a
missing archive destination. It replaces the second receipt in disposable
test storage after the review and isolates the inode comparison from the
parent directory change. These checks do not authorize a second teardown,
recover legacy provenance or change any installed marker.

The locked review now repeats the journal and archive comparisons
after each disclosure before requesting the next one. The pair fixture
replaces the next receipt or the first archive owner with equal bytes
during the first disclosure and requires refusal before the second.
The reviewer checks cancellation again after validating the DATA lock.
Cancellation during that lookup must prevent the next disclosure or,
after both disclosures, prevent a successful return.
Each additional comparison costs a full walk under the same deadline.
A two-installation fixture cannot establish timing for a full prefix.
