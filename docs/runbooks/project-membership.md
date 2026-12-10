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
Member-set input: `{"role":"viewer"}`. Removal input: `{}`.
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

Inventory returns at most 256 rows with `truncated:true` when more exist. This
initial bounded inventory has no pagination; do not treat a truncated response
as a complete account/project inventory. Member inventory includes disabled
status. All inventory and changes require current platform-admin authority.

## API and durable authorization

- GET/POST `/v1/admin/users` and `/v1/admin/projects`.
- GET `/v1/admin/projects/{project}/members`.
- POST `/v1/admin/projects/{project}/members/{user}` and the `/remove` suffix.
- POST `/v1/admin/users/{user}/disable` (spec `{}`; the user ID comes from the route).
- Mutation envelopes are `{key,spec,password?}`. Only user creation accepts a
  password. Project/user IDs for membership come from the route, not `spec`.
- Existing Origin/content-type/CSRF/session checks apply. Unknown fields are
  rejected. Mutations additionally lock and recheck the exact current admin and
  session inside the transaction, including replay and expiry after lock waits.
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
one-shot conflict and normal project discovery. Direct SQL appears only to
simulate administrator authority changes and hold a session lock in adversarial
tests; it is not the provisioning workflow.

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
log is `/Users/cristian/.local/share/agents-cloud-tools/provisioning-pg-2d8a3e6.log`.
No installed service, guest, browser, separate-user transport or full M1/M3
acceptance is credited by this database run.
