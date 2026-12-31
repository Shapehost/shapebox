# Local users, projects and memberships

Platform administrators can provision ordinary local users and project membership
through authenticated API/CLI calls. This does not create or promote platform
administrators, send invitations or email, adopt an existing account by email,
reset an account password, or modify OIDC identity linking. Existing users change
their own passwords through the account flow. No database row seeding is needed
for separate users and projects.

Use the administrator's existing `shapebox user login` profile and the same origin,
CA and private state directory flags as [Linux onboarding](linux-user-workflow.md).
All examples below omit those shared connection flags. IDs come from receipts or
inventory; names are display metadata, not identifiers.

```sh
shapebox user admin-users
shapebox user admin-projects
shapebox user user-create --request ordinary-user-v1 --spec-stdin < /private/new-user.json
```

The redirected user input is a bounded JSON object with `email` and `password`.
Prepare it through a protected local editor/password tool in an owner-only file;
do not put a password on the command line or in shell history. The client accepts
no password flag, never persists the password in its request record, and emits
only a non-secret receipt. Remove the private input after resolving the outcome.
The administrator chooses an initial password and handles its delivery outside
this product. There is no forced-first-login password change in this slice.

**User creation is one-shot.** Every repeated request key returns HTTP 409, even
if the password is unchanged. A new key with an existing email also returns 409.
This prevents an altered password from being reported as a successful replay and
prevents account adoption/reset. After an ambiguous transport result, inspect
`admin-users` and test login through the intended user's private profile. Do not
assume 409 means the first call failed or manufacture another identity. Passwords
and password digests are absent from audit/request metadata; only the normal
salted account password hash is stored in `auth_users`.

Create a project owned by the ordinary user's returned ID:

```sh
shapebox user project-create --request ordinary-project-v1 --spec-stdin < /private/new-project.json
shapebox user project-members --project PROJECT_ID
shapebox user member-set --request project-viewer-v1 --project PROJECT_ID --user USER_ID --spec-stdin < /private/member-role.json
shapebox user member-remove --request remove-project-viewer-v1 --project PROJECT_ID --user USER_ID --spec-stdin < /private/empty-object.json
```

Project input: `{"name":"Research","owner_id":"32-lowercase-hex-user-id"}`.

To guard a change against concurrent edits, check the current membership with
`project-members` and include `expected_role` in the JSON supplied to
`--spec-stdin`.

| Intended change | Command | JSON input |
| --- | --- | --- |
| Add a new viewer | `member-set` | `{"role":"viewer","expected_role":"absent"}` |
| Promote a viewer | `member-set` | `{"role":"operator","expected_role":"viewer"}` |
| Remove an operator | `member-remove` | `{"expected_role":"operator"}` |

Use literal lowercase names and values. Include each field only once.
The expected role must be `absent` or a supported role.
A mismatch on a new write returns HTTP 409.
Refresh membership and review the change again. Use a new `--request` name
if you change, add or drop the condition. Omitting `expected_role` keeps the
unconditional inputs `{"role":"viewer"}` for assignment and `{}` for removal.

Supported roles remain `owner`, `admin`, `operator`, `viewer`; role assignment
never changes `platform_admin`. Creation requires an enabled existing owner.
An enabled project owner must remain after any demotion/removal. Add another
owner before removing the last owner. Existing memberships can be removed without
deleting machines or transferring their ownership to the caller. This API does
not delete accounts or projects.

Disable an ordinary account (input `{}`); every session of the account is revoked
in the same transaction, and platform administrators and last enabled owners are
refused. Details, audit receipt and limits: [authentication policy and account
disable](../operator/authentication-policy.md#account-disable). There is no
reactivation command.

```sh
shapebox user user-disable --request disable-user-v1 --user USER_ID --spec-stdin < /private/empty-object.json
```

Project/member mutations retain stable keys across client restart. Changed
non-secret input under a key returns a conflict. An exact replay returns the
historical receipt after checking current administrator and session authority;
it does **not** reapply access changed/removed by a later command. Inspect current
membership separately. A receipt proves the transaction, not continuing access.

## Check an uncertain membership change

Use the original administrator profile, request name, target IDs and JSON
specification, including any `expected_role`. For a conditional operator
removal named `remove-operator-v1`, use the shared connection flags and run

```sh
printf '%s\n' '{"expected_role":"operator"}' |
  shapebox user member-remove-receipt --request remove-operator-v1 \
    --project PROJECT_ID --user USER_ID --spec-stdin
```

Use `member-set-receipt` for a role assignment. Both commands require an
existing local request and check current administrator authority. They
never submit the change. Repeating the original mutation can apply it
for the first time if the original submission never arrived.

A successful lookup proves the original transaction committed. Check
current membership separately. Treat missing state, HTTP 404, timeout
or any other failure as unresolved. An earlier submission may still be
in flight. Keep the original request record. Never infer success from
absence or act on an unresolved lookup.

## Inventory and dashboard editing

Each inventory page contains at most 256 entries in ascending ID order. When
`truncated` is true, pass the **last returned ID** as `--after` to the same
command. Repeat until `truncated` is false. Use the same project throughout
a member listing. The API accepts a single `?after=ID` on these GET routes.
The cursor is exclusive and uses 32 lowercase hexadecimal characters.

```sh
shapebox user admin-users --after LAST_USER_ID
shapebox user admin-projects --after LAST_PROJECT_ID
shapebox user project-members --project PROJECT_ID --after LAST_MEMBER_ID
```

Every page checks current platform administrator authority. Concurrent updates
can change the view between pages. For example, a new ID below the cursor will
only appear after restarting the listing. Member entries include disabled status.

In the dashboard, sign in as a platform administrator and choose **Manage
memberships**. Select a project and an existing account. Check the current
role, then choose a role and **Review role**, or choose **Review removal**.
Verify the project and user IDs and the proposed change. **Cancel** sends
no change. **Confirm change** submits once and refreshes the member list.
The editor sends the reviewed role in `spec.expected_role` or `"absent"`
for an addition. A different role at confirmation returns HTTP 409. Refresh
and review the new state before acting. API callers can include the same
precondition. Omitting it preserves the original unconditional behavior.
If the outcome is uncertain, use **Refresh inventory** and check access before
trying again. The editor stops if any listing exceeds 200 pages or cannot
be loaded completely. Use the paginated CLI to inspect larger inventories.

Project ownership alone does not grant administrator access. Opening the editor
does not enroll the administrator in a project. Disabled members can be removed
but cannot receive a role. Keep at least one enabled owner.

## API and durable authorization

- GET/POST `/v1/admin/users` and `/v1/admin/projects`.
- GET `/v1/admin/projects/{project}/members`.
- POST `/v1/admin/projects/{project}/members/{user}` and the `/remove` suffix.
- POST `/v1/admin/projects/{project}/members/{user}/receipt` reads a single
  successful `member.set` or `member.remove` using `{key,action,spec}`.
  The request key stays in the body. The caller must be the same current
  platform administrator. The route retains the mutation's Origin, CSRF
  and step-up gates. Like replay, it reads the existing audited receipt
  without creating an operation or audit event. A missing or mismatched
  binding returns HTTP 404.
- POST `/v1/admin/users/{user}/disable` (spec `{}`; the user ID comes from the route).
- Mutation envelopes are `{key,spec,password?}`. Only user creation accepts a
  password. Membership requests require an explicit object for `spec` (use
  `{}` for unconditional removal). Send literal, unique, case-sensitive fields
  and unescaped values. The legacy empty `password` string is accepted.
  Project/user IDs for membership come from the route, not `spec`.
- Existing Origin/content-type/CSRF/session checks apply. Unknown fields are
  rejected. Mutations additionally lock and recheck the exact current admin and
  session inside the transaction. Replay and inventory recheck expiry after
  reading. For changes, the final audit chain update checks database time
  against the locked session window. Expiry rolls back the change, receipt
  and audit events together.
- Admin mutations serialize before user/session/project locks. This prevents
  concurrent last-owner removals; the whole service call is bounded to 15 seconds.
- Completed `admin.*` operation rows use reserved `admin:<actor-id>` scopes,
  bounded non-secret metadata and historical receipts. These scopes cannot be
  generated project IDs. There is no outbox dispatch or machine operation event.
  Existing project operation reads join actual projects/membership; workers use
  outbox/machine references rather than selecting these completed receipts.
- Existing migrations 1–46 allow opaque operation scopes and add no project FK to
  operations. This slice adds no migration and does not reuse recovery's reserved 47.

## Validation and acceptance boundary

Focused native race tests cover metadata validation, secret-free durable client
requests, same-key transport behavior and CLI flag rejection. Integration tests
use canonical migrations and normal bootstrap/provision/login APIs to cover
ordinary-user isolation, last-owner concurrency, historical replay after removal,
admin demotion/session revocation and a real PostgreSQL lock-wait revocation race.
A separate HTTP integration test covers CSRF/origin, unknown admin injection,
one-shot conflict and normal project discovery. Those tests use direct SQL to
simulate administrator authority changes and hold a session lock in adversarial
tests. The browser fixture also seeds synthetic rows to exercise pagination.

Actual PostgreSQL execution, installed API acceptance and browser/device behavior
must be recorded separately. No M1/M3 or whole-project completion is implied by
these local source tests. Follow the installed acceptance plan with two ordinary
accounts in distinct projects, then test current membership revocation on active
terminal/desktop/file/preview paths; those transport implementations retain their
existing authorization checks and have not been weakened by this slice.

### Revision-bound test evidence

Implementation `2d8a3e6ff349a0f00b0c9752063e2516743ec596`,
[PR181](https://github.com/Shapehost/shapebox/pull/181): focused native race tests
passed; full affected native package tests and `go vet` passed. The implementing
agent reviewed that exact source for strict metadata, current authorization,
secret handling, last-owner serialization and operation/outbox isolation with no
blocking findings. Root independently reviewed exact source `2d8a3e6ff349a0f00b0c9752063e2516743ec596` across authentication locks, replay, one-shot secret handling, HTTP/CLI and operation consumers; no blocking findings remained.

Root executed `go test -tags integration -count=1 ./internal/auth
./internal/httpapi -run '^TestProvisioning'` against actual isolated PostgreSQL:
all five top-level tests passed with no skips. Auth's four tests, including
concurrent owner demotion and revocation while waiting on a session lock, passed
in 2.475s; the HTTP lifecycle/guard test passed in 1.001s. The private execution
log is `$HOME/.local/share/agents-cloud-tools/provisioning-pg-2d8a3e6.log`.
No installed service, guest, browser, separate-user transport or full M1/M3
acceptance is credited by this database run.

### Local dashboard and CLI verification

On 15 December 2026 UTC, revision `d7b5739a6fce661a3800cee39c672c53c17f756f`
passed the following race-enabled selection on macOS ARM64 with Go 1.27.3,
disposable PostgreSQL 16.16 over a private Unix socket, and Chromium
151.0.7922.34. All ten top-level tests ran without skips. Set
`SHAPEBOX_TEST_DATABASE_URL` to a disposable PostgreSQL superuser URL and
`SHAPEBOX_PLAYWRIGHT_MODULE` to the installed Playwright module before running.

```sh
SHAPEBOX_STANDALONE_BROWSER=1 go test -tags integration -race -count=1 -v \
  -run '^Test(Standalone(Membership|Administrator)Browser|AdminInventoryPages|Provisioning.*)$' \
  ./internal/auth ./internal/httpapi ./cmd/shapebox
```

The membership test used a loopback HTTPS server with distinct administrator
sessions for Chromium and the CLI. The project, account and members spanned
multiple pages. The CLI observed no role after cancellation, then viewer,
operator and no role after three confirmed browser edits. A separate CLI grant during
an open addition review caused HTTP 409 on confirmation. The CLI then
verified that its operator grant was unchanged. Chromium checked
last-owner and disabled-account controls and signed back in as a project
owner without platform privileges. The editor was hidden and the inventory
request returned HTTP 401. The database tests separately exercised lock
contention and authority changes. Installed acceptance, real provider mapping
and active transport revocation remain separate checks.
