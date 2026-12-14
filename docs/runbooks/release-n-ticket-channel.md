# Private enrollment channel rehearsal

S06 exercises the [protected handoff proposal](release-n-staging.md#protected-enrollment-handoff-proposal)
using disposable peers and synthetic inputs. Keep issued tickets out of this
rehearsal. It has no listener, command line, installer, issuance or redemption
path. The artifact uploader and precreated ticket workflow remain separate.

## Verify locally

From a trusted checkout with Python 3.12 and OpenSSL run the
[channel tests](../../scripts/lab/test_release_n_ticket_channel.py).

```sh
python3 -I -B -W error scripts/lab/test_release_n_ticket_channel.py -v
```

The tests generate disposable leaf certificates in a private directory,
connect two local TCP sockets and use a public synthetic test vector. On
macOS and unprivileged Linux runners, only the synthetic fixture substitutes
the effective user for the Linux root check. macOS exercises named temporary
files. Linux exercises unnamed temporary files and publication through
`/proc/self/fd`. Outside the fixture Linux staging still requires root.
Do not change staging permissions to make a failed rehearsal pass.

## Trust and framing

The [channel](../../scripts/lab/release_n_ticket_channel.py) consumes one
already connected socket per side. The caller retains the private pipe
descriptors and owns connection setup and its deadline. Each side needs
an independently approved peer certificate, its own protected certificate
and key, the reviewed offline installation plan and a matching pending
attempt. Trust provisioning must associate that receiver certificate with
the intended machine. The sender checks the connected IP and the receiver
certificate's IP identity. Both sides require TLS 1.3, the exact pinned
peer leaf and the dedicated `shapebox-enrollment-pending/2` protocol.
Never reuse the artifact transfer keys.

Provision the release review digest, pending attempt and `ChannelApproval`
together through an independent trusted source at each endpoint and at the
sealer. The approval contains the Go service plan's `Digest` and the SHA-256
fingerprints of the exact sender and receiver DER leaves, in that order.
Use lowercase hex. The two leaves must differ. Neither the network nor the
frame supplies local authority. A matching set of pins cannot prove who
approved them or whether the service plan implements the release review.
The coordinator must still check that correspondence before provisioning.

Use canonical absolute paths under owner-only mode 0700 directories for
the local identity. The loader requires a single canonical PEM certificate
(mode 0600 or 0644) and an unencrypted mode 0600 key. Each must be an
owner-held regular file with one link and at most 64 KiB. It loads the
open descriptors and verifies the local and peer certificate fingerprints.
Protect the files from concurrent writers for the entire handoff.

1. The receiver sends its expected review digest, reserved node ID, attempt
   ID and validity interval followed by the three approval digests. This
   176-byte binding uses raw digest and ID bytes and two big-endian
   unsigned 64-bit Unix timestamps. The sender checks exact agreement
   before reading either private input. Each side validates
   its own plan, expected node, credential layout and pending validity.
2. The sender reads a 43-byte canonical ticket representation and a 120-byte
   sealed frame from two private anonymous pipes. Each length requires EOF.
   The sender checks the public attempt header before transmitting a ticket.
   It has no MAC key and cannot detect a mismatched payload by itself.
   The receiver independently verifies the binding and HMAC using a separate
   local 32-byte key pipe. Provision that random key out of band for one
   attempt. The sealer and receiver derive the frame key with HMAC-SHA256
   over ASCII `shapebox-enrollment-pending/2`, one NUL byte and the three
   raw 32-byte approval digests. The existing frame MAC under that key
   covers the release review, attempt fields and ticket together. There
   is no fallback to an unscoped key. Keep ticket bytes,
   the sealed frame and the key out of arguments, environment, traces,
   exceptions, logs, build inputs and archives.
3. After the fixed frame and completion marker the receiver indicates that
   it expects the authenticated end of input. It rejects trailing bytes,
   premature closure, missing TLS close notification and expired attempts.
   Only then does it pass the two blocks through fresh private pipes to
   [pending staging](../../scripts/lab/release_n_ticket_pending.py).
4. The receiver enters and exits the protected staging context without
   invoking a consumer. It sends its TLS close notification only after
   verified cleanup, journal completion and another validity check. The
   sender requires this final response. A readiness marker or bare TCP EOF
   cannot establish success. Completion proves only the rehearsal finished.

The per-side deadline of 1–30 seconds covers handshake, frames and shutdown.
Blocking local filesystem work can exceed the deadline. The code clears
mutable frame buffers when finished. Python and TLS cannot guarantee erasure
of all intermediate copies. Use isolated trusted processes without tracing,
core dumps or key logging in any future deployment review.

## Failure and evidence

Keep the exclusive scratch directory and the durable private journal for the
same attempt. The [staging tests](../../scripts/lab/test_release_n_ticket_pending.py)
cover local publication and cleanup. An occupied journal prevents local replay.
A new journal would bypass this check. On any failure, including a lost final
response, stop and preserve the journal. Never infer consumption, replace a
ticket or remove an unfamiliar inode. Any future live workflow must reconcile
with the issuer and revoke unused authority before another attempt.

Twelve v2 tests passed on macOS with Python 3.12 and 3.13. They cover
service plan and certificate substitutions, identity file protections,
completion and replay, certificate and address mismatch, protocol separation,
review and attempt disagreement, malformed and unauthenticated input,
interruption, extra data, timeout, expiry and lost acknowledgment. The [isolated Linux rerun](../reports/release-n-linux-fixtures-2026-12-13.md)
covered the earlier eight channel tests and 14 pending staging tests with
synthetic material. That run predates v2.
These tests leave host trust provisioning, actual candidate staging, installed
credential delivery, issuer consumption, restart without credentials and
remote purge unverified. No lab hold changes.

## Offline service installer handoff

The [private v2 adapter](../../internal/serviceinstall/pending_registration_channel.go)
derives the same frame key from the independently approved plan and leaf
fingerprints. It passes that key, the 120-byte frame and 43-byte ticket to
the [installer verifier](../../internal/serviceinstall/pending_registration.go).
The verifier checks the release review digest, attempt ID, reserved node,
time window and actual service plan digest. It validates the plan and its
pinned node configuration, including the expected node, credential source
and CA paths. A different valid plan cannot use the same frame even if
the local plan approval changes.

Python and Go check the same public derivation vector. The Go tests also
exercise the private adapter with a synthetic writer. The separate Python
pipe fixture below still tests the original installer verifier directly.
No test here connects the TLS receiver to a live installer.

Keep a dedicated, durable, private directory for this installation, separate
from both the staging log and the service install receipt. Before the writer
sees any credential, the adapter exclusively creates and syncs
`registration.intent` and syncs its directory. It records only the attempt
ID and a claim. It checks that the journal path still names the pinned
directory and verifies the claim inode, contents and directory entries
before and after a successful credential write. These checks require a
trusted, exclusive directory throughout the handoff. A fresh directory
after a restart can still bypass the local fence.

Even a partial record, unexpected entry, cancellation or
failed writer blocks another attempt in that directory. Never replace or
reset this directory to retry. A claim cannot establish enrollment or
authorize cleanup. Reconcile any ambiguous outcome with the issuer.

Run the [installer tests](../../internal/serviceinstall/pending_registration_test.go)
from the repository root with a trusted Python 3.12 interpreter.

```sh
SHAPEBOX_TEST_PYTHON="$(command -v python3)" go test -race -count=1 -v \
  -run '^Test(PendingRegistration.*|EnrollmentTicket.*)$' ./internal/serviceinstall
```

Check that `TestPendingRegistrationPythonStaging` ran. Without the interpreter
setting it skips. The [private pipe fixture](../../internal/serviceinstall/testdata/pending_registration.py)
holds the Python staging context open while Go authenticates a fresh synthetic
input and uses the installer's exclusive credential writer in a temporary
directory. Linux requires isolated root and staging filesystem support as
above. This test opens no socket. It also checks source cleanup and refusal
after the claim directory is reopened. A separate subprocess exits during
a partial credential write. Its test checks that reopening the journal
blocks a second writer and leaves the partial file untouched. This exercises
process interruption only. Storage failure and power loss remain untested.
The staging context syncs its scratch directory after cleanup even when
the consumer raises an exception. The journal keeps the pending state on
consumer failure.

The adapter remains disconnected from both the channel receiver and live
`Apply`. The latter still reads its existing configured ticket path. Host
and journal provisioning, installed delivery, authenticated issuer receipts,
credential retirement and restart without the credential remain open.
