# Authenticated user client

This client uses only the browser-facing HTTP API. It does not read installer
configuration, connect to PostgreSQL, or call the privileged runtime helper.

Example commands (run from a shell with the control-plane origin configured):

```sh
shapebox user login --origin https://cloud.example.test --email user@example.test --password-stdin < /path/to/private-password-input
shapebox user session --origin https://cloud.example.test
shapebox user projects --origin https://cloud.example.test
shapebox user templates --origin https://cloud.example.test --project PROJECT_ID
shapebox user machines --origin https://cloud.example.test --project PROJECT_ID
shapebox user create --origin https://cloud.example.test --project PROJECT_ID --template TEMPLATE_ID --request first-machine
shapebox user stop --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request stop-first-machine
shapebox user start --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request restart-first-machine
shapebox user delete --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request delete-first-machine
shapebox user operation --origin https://cloud.example.test --project PROJECT_ID --operation OPERATION_ID
shapebox user watch --origin https://cloud.example.test --project PROJECT_ID --operation OPERATION_ID --timeout 5m
shapebox user logout --origin https://cloud.example.test
```

Passwords are accepted only through redirected standard input, never arguments,
environment variables, or terminal input with visible echo. Login/session output
excludes cookies and CSRF tokens. Passwords are never saved. Supply `--ca-file`
for a private CA; this pins trust to that PEM bundle while preserving certificate
and hostname verification. Development HTTP requires both `--dev-loopback` and a
literal loopback origin, such as `http://127.0.0.1:8080`.

State defaults to `~/.shapebox` (0700), with 0600 session and request
files. Use a separate `--state-dir` for a different origin. Symlinks, unexpected
file types, public files, and concurrent writers are rejected. Do not copy this
directory into a repository: the session file contains a bearer credential.

Each mutation requires an explicit stable `--request` name. Retry the **same
command with the same name and inputs** after a timeout, lost reply, or lost
stdout. Request bytes and an unpredictable idempotency key are synced before the
first POST. Changed inputs under the same name fail. Successful responses are
synced before output and replayed only after fresh project permission checks.
For publication collector reassignment, the client also checks the current
session's user ID and platform administrator status before displaying a
cached assignment. The permission checks never resubmit the assignment.
A different request name means a different mutation; do not change names merely
because a reply was lost. At most 1024 requests are retained per state directory;
there is no automatic history deletion. Definitive business rejections are
retained, while transport, authentication, throttling, and server errors preserve
the unresolved request for retry.

For create, start and fork, watch `machine.current_operation_id`. On start,
`machine.operation_id` still names the original create. The client checks
the project, the requested template on create, and the machine ID on start.
Fork responses identify the new machine but omit the source ID. Keep the
original request name and source when retrying.

For stop and delete, the client checks the returned machine ID and requires
a lifecycle operation distinct from the original create operation. A mismatched
live reply leaves the request ready for a same-name retry. If a retained reply
fails validation, the client withholds it without reposting. Inspect inventory
and operation history before taking further action. Watch `stop.operation_id`
or `deletion.operation_id` from the accepted response. Confirm deletion in
`--view history` even if the machine has vanished from the active page.

All network requests have a 20-second deadline within a bounded command context
(default 2 minutes, maximum 30 minutes). Watch polls every 3 seconds by default,
returns an error on failed/canceled operations, and respects cancellation and
its deadline. Operation success is not a claim that a machine is currently
running: inspect the machines list's observed state and runtime freshness.
Use the list's `lifecycle_operation_id` when available to inspect the current
stop/delete operation instead of historical create success.

### Machine inventory

The dashboard opens **Active and pending** and keeps a machine there until the
control plane observes deletion. Select **Deleted** for history. Both views
have previous and next page controls.

`shapebox user machines` defaults to `--view all` for script compatibility.
Choose `--view active` or `--view history` to read just one group. By default
the client combines up to 2,000 pages of 100 rows. Set `--limit 100` to return
one page, then repeat with `--after MACHINE_ID` using the returned
`next_after` value until that field is absent.

`GET /v1/projects/{project}/machines` returns a JSON object with `machines` and
optional `next_after`. Requests accept `view=all|active|history`, `limit=1..1000`
(default 1,000), and an exclusive `after` machine ID. Keep the same view across
pages. Each page rechecks membership and reads current state in ID order.
Concurrent changes may appear on a subsequent refresh. For a single machine,
use `?id=MACHINE_ID` alone. This returns the same envelope with zero or one row.

Focused validation:

```sh
go test -race ./internal/userclient ./cmd/shapebox
go vet ./internal/userclient ./cmd/shapebox
```

## Local paired disk snapshots

Use `shapebox user snapshot-create --project PROJECT --machine MACHINE --request NAME`
to capture a cleanly stopped machine. `shapebox user snapshots --project PROJECT`
lists snapshots, and `shapebox user snapshot --project PROJECT --snapshot SNAPSHOT`
reads the current state and immutable manifest. These commands use the same
origin, CA, and private session flags as other user commands.

`shapebox user snapshot-restore --project PROJECT --snapshot SNAPSHOT --request NAME`
creates a new machine on the snapshot's node. It copies both root and data disks,
including application credentials saved there. The immutable bootstrap resets
platform instance metadata, OS machine ID, hostname, and the documented SSH host
keys before tenant init; it does not sanitize application accounts or credentials.
Restores remain within the same project. Existing machine and snapshot disks are
preserved. A later cold start of the restored machine retains its new identity.
`snapshot-restore` and `publication-restore` print the server's JSON answer on
standard output and one `Fork disclosure: …` line on standard error, taken from
the answer's `fork_disclosure` (or a fixed fallback when an older server sends
none). See [What a fork copies and what it resets](../../docs/fork-semantics.md).

Use `shapebox user snapshot-delete --project PROJECT --snapshot SNAPSHOT --request NAME`
to delete a snapshot after outstanding restore references have cleared. Snapshot
storage remains charged independently after the source machine is deleted. Reuse
the same request name and arguments after a lost reply; changing its target or
action is rejected locally.

Accepted mutations return pending operation metadata. Inspect the snapshot state
or operation before treating it as ready or deleted. `local_ready` means the pair
is available on its assigned node; it is not off-host durability. This mode does
not capture RAM or running sessions and does not promise application transaction
consistency. Interrupted incomplete copies retain their reservation and require
recovery rather than silently releasing capacity.


Operator onboarding commands (`nodes`, `artifact-policies`, `enrollment-ticket`,
`artifact-policy-register`, `node-capacity-set`, `project-quota-set`, and
`template-register`) use existing authenticated administrator endpoints.
`nodes` follows the `GET /v1/nodes?limit=&after=` cursor in pages of 100 and
prints the combined `{"nodes":[…]}`; `--limit`/`--after` read one page.
`node-revoke` and `enrollment-ticket-cancel` call the server-idempotent revoke
and cancel endpoints and keep no local request record. See
[the persistent Linux runbook](../../docs/runbooks/linux-user-workflow.md).
Their private request records retain exact normalized specifications and stable
registration keys; every retry reaches current server authorization rather than
returning cached success. Capacity/quota retries explicitly reapply desired
values. Enrollment tokens are written only to a new protected raw ticket file;
metadata-only issuance replay cannot reconstruct a lost token. These operator
semantics are separate from the project mutation response cache described above.

### Claimed resume retirement

`shapebox user checkpoint-resume-retire` is a dedicated administrator recovery
command. It requires current project write membership as well as platform
administrator authority. Supply `--origin`, `--project`, `--machine`, a stable
`--request`, and `--input-file /absolute/path/retirement-constraints.json`.
The input is a non-secret JSON object with exactly `expected_ownership`,
`historical_helper_sha256`, and `historical_provenance_sha256`. Obtain the exact
ownership and reviewed provenance through the recovery procedure; a user-created
assertion is not evidence that a resume never launched.

The file must be owned by the current user, regular, single-linked, no larger
than 64 KiB, and not writable by other users. Symlinks, directories, generic
request bodies, and stdin specifications are refused. No credentials belong in
this file. Existing session/CA/state-directory options apply.

The private client state records the canonical typed request and its generated
idempotency key before sending. Reuse the same request name and exact constraints
after an interrupted response. Changed inputs or target cannot reuse that name.
Every invocation contacts the server, including after success, so cached local
state cannot bypass administrator revocation. A response acknowledges retirement
admission or replay; it does not establish host completion, storage disposal, or
a successful warm retry. Preserve the private state and inspect the returned
checkpoint operation. The separate `resume` action remains explicit.

### Retired resume disposal

Use the dedicated commands after obtaining the completed retirement operation ID:

```sh
shapebox user checkpoint-resume-dispose --origin https://control.example \
  --project PROJECT_ID --machine MACHINE_ID --request dispose-attempt-one \
  --retirement-operation RETIREMENT_OPERATION_ID
shapebox user checkpoint-resume-disposal --origin https://control.example \
  --project PROJECT_ID --machine MACHINE_ID --operation DISPOSAL_OPERATION_ID
```

Both commands use the existing private authenticated profile (`--state-dir`),
TLS configuration (`--ca-file`) and explicit development-loopback option.
Submission sends only the persisted random `key` and `retirement_operation_id`.
The request name binds origin, authenticated user, project, machine, action and
retirement operation before the network request. After transport loss, repeat the
same command with the same request name; do not invent a replacement. Changed
inputs cannot reuse that name. Successful replay still contacts the server and
must pass current authorization; status lookup also requires current login.

The CLI accepts no raw helper proof, reservation amount or generic request body.
The server and privileged runtime determine eligible ownership and released
capacity. JSON output is the server response: an admitted or pending operation
is not evidence of completed disposal or capacity release. Poll the returned
disposal operation ID with the read command and preserve any unknown outcome.
