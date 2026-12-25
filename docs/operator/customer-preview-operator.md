# Customer preview approval on Linux

`shapebox preview-operator answer` answers one challenge for one approved
customer subdomain. The control plane checks the signed response between
two database checks. Each new check needs a fresh challenge. A successful
reply grants no continuing authority to route traffic.

The installation operator supplies the socket, accounts, current proof
receipt, review files and independent withdrawal history. The command
does not provision DNS, obtain certificates, verify a live DNS answer or
start a gateway. Keep public traffic disabled until the
[deployment checks](../runbooks/preview-domain.md#operator-and-human-decisions)
are complete.

## Separate the accounts and files

Use **distinct non-root Linux UIDs** for the operator and the control
plane. Run the operator with equal real and effective UIDs. Give the
control plane access to the socket only. Sharing the operator UID would
give the caller access to the signing seed. Pin the connecting process's
UID as seen by the operator through Linux `SO_PEERCRED`. The peer must
have a visible positive PID. Use a direct local Unix connection and avoid
relays that substitute their own credentials.

Keep the review, assignment record and seed in three distinct regular
files. The operator owns each file with mode `0600` and each immediate
parent directory with mode `0700`. Use clean absolute paths with no
symlink components, one link per file and protected ancestors. Use local
storage with reliable advisory locks. The operator checks all three paths
at load, before signing and before sending the reply. A symlink in an
ancestor at any check blocks approval even if the file and its immediate
parent are unchanged. Keep the socket in a separate
directory so socket creation and removal cannot change a pinned parent.

Give the control plane its **own copy** of the exact assignment bytes
under its own account and private directory. Follow the
[control-plane startup instructions](../design/customer-preview-domains.md#single-assignment-startup-on-22-december-2026)
for its separate review, socket path, operator public key, minimum
invalidated generation and TLS inputs. Never give it the seed. Protect
the operator's service definition, review digest and withdrawal history
independently of the customer, gateway and restored project database.

## Prepare the pinned review

Use the [private assignment handoff](../design/customer-preview-domains.md#private-assignment-record-handoff)
from the administrator who verified the project owner's reservation.
The verifier prepares the record from the locked assignment and proof
digest. Accept the exact bytes only after the verification audit commits.
Keep the SHA-256 pin and proof expiry separately under independent
custody. Check each copy against that pin before setting `AssignmentSHA256`.
Do not rebuild the record or derive a trusted pin from a received copy.

Both JSON files must match compact Go `json.Marshal` output byte for
byte, including field order, with no trailing newline. Each file is
limited to 16 KiB. Encode each `[32]byte` value as a JSON array of 32
integers from 0 through 255. The command-line review digest uses
lowercase hex. See the [synthetic fixture](../../internal/machines/preview_customer_operator_config_linux_test.go)
for the encoding.

The [operator review](../../internal/machines/preview_customer_operator_config_linux.go)
has these required fields in order.

| Field | Value |
| --- | --- |
| `Version` | Integer `1` |
| `Scope` | Object containing `Installation`, `Project`, `Binding`, `Origin`, `Generation` in that order. Use the nonzero 32-byte installation ID, two 32-character lowercase hex IDs, the canonical customer HTTPS base origin and the approved positive integer generation. |
| `Dashboard` | The existing product's canonical dashboard origin |
| `Shared` | The shared preview origin for exclusion checks, or an empty string if none exists |
| `AssignmentFile` | Absolute path to the operator's assignment record |
| `AssignmentSHA256` | 32-byte SHA-256 digest of those exact record bytes |
| `SeedFile` | Absolute path to a nonzero raw 32-byte Ed25519 seed, without text encoding or newline |
| `PublicKey` | The corresponding 32-byte Ed25519 public key |
| `PeerUID` | Numeric UID of the connecting control-plane account. The operator rejects its own UID, 0 and 4294967295. |
| `Expires` | Independently verified proof expiry in whole Unix seconds, no later than the assignment expiry |
| `InvalidThrough` | Highest generation invalidated for this installation and project, inclusive. Use zero only when no generation has been invalidated. |

The [assignment record](../../internal/machines/preview_customer_record.go)
contains `Version` set to 1, `Assignment`, `BindingID` matching
`Scope.Binding`, and `Receipt` holding the nonzero 32-byte digest of the
verified proof. The [assignment](../../internal/machines/preview_customer_reservation.go)
contains `Revision`, `Installation`, `Dashboard`, `Shared`, `Project`,
`Origin`, `Registration`, `Generation` and `Expires` in order. Use the
nonzero 32-byte reviewed revision and the same scope and origins as the
review. `Registration` must match the registration computed for the
customer subdomain and be separate from the dashboard and shared
registrations. The assignment's `Expires` uses Go `time.Time` JSON
encoding, an RFC 3339 string with optional fractional seconds.

Verify the proof deadline independently when preparing the review.
The opaque receipt digest alone cannot tell the signer when proof
expires. Keep clocks synchronized and stop approval if the deadline
or the retained generation history is uncertain.

## Run one process per accepted stream

Configure a protected Linux service manager to accept connections on a
dedicated Unix stream socket for this assignment. Restrict connection
and parent-directory traversal to the intended accounts. Pass the
accepted, connected stream on **standard input**. With systemd, use
`Accept=yes` on the socket and `StandardInput=socket` in the matching
service template. Direct standard output and standard error to the
journal or a separate protected destination. Keep diagnostics off the
protocol stream. A listening descriptor, pipe or terminal cannot carry
the exchange.

Use this argument pattern in the service definition. Replace both
uppercase values with independently retained literals before activation.

```text
shapebox preview-operator answer --review /var/lib/shapebox-operator/review.json --review-sha256 REVIEW_SHA256 --minimum-invalid-through FLOOR
```

Supply each flag once as a separate flag and value. `REVIEW_SHA256`
must be the nonzero 64-character lowercase hex SHA-256 of the approved
review bytes. Never compute the trusted value from the live file at
startup. `FLOOR` must be a canonical decimal integer with no sign or
leading zeroes. Require
`0 <= FLOOR <= InvalidThrough < Generation <= 9007199254740991`.

The client sends the [nonce query](../design/customer-preview-domains.md#operator-response-on-a-protected-unix-socket)
and closes its write half. The operator returns a fixed-size signed
decision on the same connection and closes it. A refusal, timeout,
missing EOF, malformed response or signature failure blocks approval.
The command has a two-second budget bounded further by proof expiry.
Process startup and the client's database checks also consume the
client's two-second budget. Bound service concurrency and queueing
accordingly. A slow or unavailable operator must leave previews closed.

## Example systemd units for one assignment

Review the [socket](examples/shapebox-preview-operator.socket) and
[service template](examples/shapebox-preview-operator@.service) together.
The example uses a dedicated group named `shapebox-cp`. Its only
member must be the non-root control-plane account. Pin that account's
numeric UID in `PeerUID`. Run the responder as the separate static
`shapebox-operator` account with its own group and private files under
`/var/lib/shapebox-operator`. Keep the caller's PID and UID visible
to the responder.

Have systemd-tmpfiles create the socket directory at each boot with
this entry in `/etc/tmpfiles.d/shapebox-preview-operator.conf`.

```text
d /run/shapebox-preview-operator 0710 root shapebox-cp -
```

Check its owner, group and mode before enabling the socket. Without
that setup the socket unit creates a root-only directory. The control
plane connects to `/run/shapebox-preview-operator/answer.sock`. The
responder receives the connected descriptor directly. The packaged
control-plane service leaves customer previews disabled. To opt in,
preserve its existing arguments and add both `--customer-preview-review`
and `--customer-preview-sha256` with the control plane's own review path
and approved digest.

Keep the unit files and `/opt/shapebox/bin/shapebox` under root control.
Replace both service placeholders with the independently approved values
above. Verify the installed pair with `systemd-analyze verify` and check
the effective units including overrides. Reload the manager after changes.
Activate only the socket when ready for a private rehearsal. Check the
peer UID, fresh approval, refusal after withdrawal and end-to-end latency
under expected concurrency before considering public use. The example
limits concurrent connections to 16 with a backlog of eight. Its three-second
process limit does not extend the client's deadline.

## Withdraw or replace an assignment

1. Fence customer traffic on every replica. Stop socket activation and
   drain outstanding handlers before replacing any input.
2. Acquire an exclusive `flock` on the current review file. The responder
   takes a nonblocking shared lock and holds it through the reply. All
   writers must cooperate. Renaming a file does not transfer its lock
   to the replacement inode.
3. Keep the exclusive lock while updating the protected files and
   independently retained withdrawal floor. Before restoring a database,
   account for every generation that must remain invalid, including
   reservations newer than the backup. Never lower the floor to make
   an old record load.
4. For a withdrawn assignment leave the service disabled. For a new
   binding, verify a fresh receipt, install the matching records and
   update the independent service and control-plane pins. Release the
   lock before reactivating the socket. Confirm fresh approvals and
   rejection of the old binding before reopening traffic.

A service restart cannot establish domain ownership or recover lost
withdrawal history. See the [restore rehearsal and limitations](../design/customer-preview-domains.md#fenced-logical-restore-on-24-december).
