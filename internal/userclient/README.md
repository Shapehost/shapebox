# Authenticated user client

This client uses only the browser-facing HTTP API. It does not read installer
configuration, connect to PostgreSQL, or call the privileged runtime helper.

Example commands (run from a shell with the control-plane origin configured):

```sh
vmctl user login --origin https://cloud.example.test --email user@example.test --password-stdin < /path/to/private-password-input
vmctl user session --origin https://cloud.example.test
vmctl user projects --origin https://cloud.example.test
vmctl user templates --origin https://cloud.example.test --project PROJECT_ID
vmctl user machines --origin https://cloud.example.test --project PROJECT_ID
vmctl user create --origin https://cloud.example.test --project PROJECT_ID --template TEMPLATE_ID --request first-machine
vmctl user stop --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request stop-first-machine
vmctl user start --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request restart-first-machine
vmctl user delete --origin https://cloud.example.test --project PROJECT_ID --machine MACHINE_ID --request delete-first-machine
vmctl user operation --origin https://cloud.example.test --project PROJECT_ID --operation OPERATION_ID
vmctl user watch --origin https://cloud.example.test --project PROJECT_ID --operation OPERATION_ID --timeout 5m
vmctl user logout --origin https://cloud.example.test
```

Passwords are accepted only through redirected standard input, never arguments,
environment variables, or terminal input with visible echo. Login/session output
excludes cookies and CSRF tokens. Passwords are never saved. Supply `--ca-file`
for a private CA; this pins trust to that PEM bundle while preserving certificate
and hostname verification. Development HTTP requires both `--dev-loopback` and a
literal loopback origin, such as `http://127.0.0.1:8080`.

State defaults to `~/.agents-cloud-user` (0700), with 0600 session and request
files. Use a separate `--state-dir` for a different origin. Symlinks, unexpected
file types, public files, and concurrent writers are rejected. Do not copy this
directory into a repository: the session file contains a bearer credential.

Each mutation requires an explicit stable `--request` name. Retry the **same
command with the same name and inputs** after a timeout, lost reply, or lost
stdout. Request bytes and an unpredictable idempotency key are synced before the
first POST. Changed inputs under the same name fail. Successful responses are
synced before output and replayed only after fresh project permission checks.
A different request name means a different mutation; do not change names merely
because a reply was lost. At most 1024 requests are retained per state directory;
there is no automatic history deletion. Definitive business rejections are
retained, while transport, authentication, throttling, and server errors preserve
the unresolved request for retry.

All network requests have a 20-second deadline within a bounded command context
(default 2 minutes, maximum 30 minutes). Watch polls every 3 seconds by default,
returns an error on failed/canceled operations, and respects cancellation and
its deadline. Operation success is not a claim that a machine is currently
running: inspect the machines list's observed state and runtime freshness.
Use the list's `lifecycle_operation_id` when available to inspect the current
stop/delete operation instead of historical create success.

Focused validation:

```sh
go test -race ./internal/userclient ./cmd/vmctl
go vet ./internal/userclient ./cmd/vmctl
```

## Local paired disk snapshots

Use `vmctl user snapshot-create --project PROJECT --machine MACHINE --request NAME`
to capture a cleanly stopped machine. `vmctl user snapshots --project PROJECT`
lists snapshots, and `vmctl user snapshot --project PROJECT --snapshot SNAPSHOT`
reads the current state and immutable manifest. These commands use the same
origin, CA, and private session flags as other user commands.

`vmctl user snapshot-restore --project PROJECT --snapshot SNAPSHOT --request NAME`
creates a new machine on the snapshot's node. It copies both root and data disks,
including application credentials saved there. The immutable bootstrap resets
platform instance metadata, OS machine ID, hostname, and the documented SSH host
keys before tenant init; it does not sanitize application accounts or credentials.
Restores remain within the same project. Existing machine and snapshot disks are
preserved. A later cold start of the restored machine retains its new identity.

Use `vmctl user snapshot-delete --project PROJECT --snapshot SNAPSHOT --request NAME`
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
`template-register`) use existing authenticated administrator endpoints. See
[the persistent Linux runbook](../../docs/runbooks/linux-user-workflow.md).
Their private request records retain exact normalized specifications and stable
registration keys; every retry reaches current server authorization rather than
returning cached success. Capacity/quota retries explicitly reapply desired
values. Enrollment tokens are written only to a new protected raw ticket file;
metadata-only issuance replay cannot reconstruct a lost token. These operator
semantics are separate from the project mutation response cache described above.
