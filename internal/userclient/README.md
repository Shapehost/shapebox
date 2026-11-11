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
