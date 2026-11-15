# Persistent Linux operator setup and user workflow

This is the supported API path assembled from existing installer, enrollment,
qualification and Linux user features. The operator CLI integration is new;
qualification of this complete fresh-install workflow is **pending**. A fresh
installation currently provisions only the initial administrator/project owner.
[Project/member provisioning](project-membership.md) now has normal APIs/CLI; independent
non-administrator and second-project installed acceptance remain pending.
Use that flow; SQL seeding is not an acceptable substitute. Earlier
bounded CLI, Ubuntu persistence, desktop, terminal and file acceptance remain
credited individually. This guide does not grant two-host scheduling, independent
storage durability, upgrade/rollback or production readiness.

Use a separately provisioned supported Ubuntu 24.04 amd64 node with KVM, cgroup v2
and explicitly selected XFS/reflink data storage. Preserve existing applications;
never reuse the disposable lab harness to install a persistent deployment. Keep
this installation's database, storage paths, service identities and trust distinct.
No steps below seed machine records or manipulate PostgreSQL directly.

## 1. Install the control plane and establish trust

Verify the intended signed release and expected version using
[release archive verification](../signed-release-archives.md). Retain its source,
archive and binary hashes. Install the verified control-plane and vmctl binaries
at explicit protected paths; source builds are development inputs, not published
signed releases. Follow [control-plane setup](../control-plane-local-setup.md) for
private PostgreSQL/TLS configuration and single-use browser administrator setup.
Use [node issuer setup](../node-enrollment-setup.md) to create a dedicated node CA.
Do not distribute its private key to nodes.

The persistent control-plane service must enable the product transports used here:

```sh
/opt/agents-cloud/bin/control-plane --config /etc/agents-cloud/control-plane.json \
  --terminal-relay --desktop-relay --file-stream-relay
```

Use that command in the installation's reviewed service definition, retaining the
owning account and secret-file permissions. A process that answers health requests
without these flags does not provide terminal/desktop/file transport. Separate
preview-domain configuration is optional and is not required for this workflow.
[Development Compose](../control-plane-compose.md) is an alternative development
installation; its bounded native ARM64 evidence does not qualify amd64 deployment.

Bootstrap in the browser to create the initial administrator and project. Log the
CLI in through the same HTTPS origin. The examples below use a Bash array for
non-secret connection arguments; use a separate private state directory per
origin/account. `PASSWORD_FILE` refers to protected input supplied by your secret
mechanism, never a password in an argument or environment variable.

```bash
connection=(--origin "$ORIGIN" --ca-file "$SERVER_CA_FILE" --state-dir "$ADMIN_STATE")
vmctl user login "${connection[@]}" --email "$ADMIN_EMAIL" --password-stdin < "$PASSWORD_FILE"
vmctl user projects "${connection[@]}"
```

Select `PROJECT_ID` from the returned accessible projects. Do not invent IDs.

## 2. Enroll and install the node

Issue a short-lived pool-scoped ticket to a new file in a separate private output
directory (not the CLI state directory):

```bash
vmctl user enrollment-ticket "${connection[@]}" --pool lab --request enroll-node-1 \
  --ttl-seconds 600 --output "$TICKET_DIRECTORY/node-1.ticket"
```

The token is written directly as mode-0600 raw text, which `node-agent` consumes.
Standard output contains only ticket metadata and the reserved node ID, if
present. Distribute the ticket through your protected secret-delivery channel,
not stdout, chat or source control. Existing output files and symlinks are refused.
If the first issuance reply was lost, replay can return metadata without a token;
the CLI fails explicitly. Inspect retained state and deliberately issue a fresh
request only if needed; the older ticket can remain live until its expiry.

Follow [split-service installation](service-install.md) to provision the explicit
unused service identity, protected node configuration, pinned TLS/node trust,
helper/preflight/profile inputs and explicit storage/network resources. The
installer currently does not create the service account or prepare physical
devices. These are documented prerequisites, not implicit formatting or adoption.
Plan and apply the reviewed configuration:

```sh
vmctl node service-plan --config /etc/agents-cloud-input/services.json \
  --output /etc/agents-cloud-input/service-plan.json
vmctl node service-apply --plan /etc/agents-cloud-input/service-plan.json
```

Retain the installed node identity and journals. Do not run a second enrollment
process against the service-owned state or delete an interrupted-install journal.

```bash
vmctl user nodes "${connection[@]}"
```

Select the actual enrolled `NODE_ID`. A live heartbeat is inventory evidence; it
is not qualified Ready. Resolve preflight/qualification diagnostics using the
owning installation procedures rather than forcing the state.

## 3. Bind the desktop profile and make it available

Prepare the desktop image through the reviewed
[desktop implementation and image contract](../desktop-implementation.md) and
[accepted desktop evidence](../reports/m3-desktop-integration-2026-11-14.md).
The installed helper's protected runtime profile must use those exact root/data,
kernel and executable hashes and the desktop resource shape. Source images stay
immutable; root/data runtime copies are distinct. Do not replace an active fleet's
base profile in place or treat a build manifest's existence as qualification.

Copy the JSON examples in `examples/linux-onboarding` to an operator working
directory. Replace artifact placeholders with independently verified installed
content hashes, including the helper binary; include `initrd` when required by
the selected profile. Keep the pool consistent with enrollment. The example
resource shape is the previously bounded desktop shape, not a host-capacity
promise: 2 vCPU, 2048 MiB guest RAM, 512 MiB overhead, 6144 MiB disk, 6144 MiB
snapshot budget and 256 VMM tasks. Qualification and host/system headroom are
separate resource reservations and must fit the observed host.

```bash
vmctl user artifact-policy-register "${connection[@]}" --request desktop-policy-v1 \
  --spec-stdin < artifact-policy.json
vmctl user artifact-policies "${connection[@]}"
vmctl user nodes "${connection[@]}"
```

Use the returned policy ID in `desktop-template.json`. Verify the node's accepted
qualification matches the exact artifacts and runtime profile before proceeding.
Approval alone never promotes a node. Configure the node budget and project quota
from observed available capacity; the examples permit one desktop machine:

```bash
vmctl user node-capacity-set "${connection[@]}" --node "$NODE_ID" \
  --request node-budget-v1 --spec-stdin < node-capacity.json
vmctl user project-quota-set "${connection[@]}" --project "$PROJECT_ID" \
  --request project-budget-v1 --spec-stdin < project-quota.json
vmctl user template-register "${connection[@]}" --request desktop-template-v1 \
  --spec-stdin < desktop-template.json
vmctl user templates "${connection[@]}" --project "$PROJECT_ID"
```

All configuration commands call the existing authenticated administrator API.
Input is typed JSON, limited to 64 KiB, with unknown fields/trailing values
rejected. Request names bind origin, authenticated user, action, target and exact
normalized specification before transmission. Changed inputs require a new
explicit request name. Registration retries preserve the same key; capacity and
quota retries reapply the same desired values. Every invocation reaches current
server authorization, including after a previous success. No offline response
cache grants permission. These commands do not override admission or reservation
checks. A denied or unavailable template must be resolved before user creation.

## 4. Run the initial project-owner workflow

For a fresh default installation, use the bootstrap project owner through the
normal browser/user APIs and a separate CLI state directory. This exercises the
owner workflow; it does not prove non-administrator authorization or independent
project isolation. Use the separate [project/member provisioning flow](project-membership.md) in this
slice. Use `USER_EMAIL` for that actual owner account below; do not manufacture
additional identities or memberships with SQL. Keep distinct session directories
for actual distinct accounts using the provisioning API. Discover the project/template, then create:

```bash
user_connection=(--origin "$ORIGIN" --ca-file "$SERVER_CA_FILE" --state-dir "$USER_STATE")
vmctl user login "${user_connection[@]}" --email "$USER_EMAIL" --password-stdin < "$USER_PASSWORD_FILE"
vmctl user templates "${user_connection[@]}" --project "$PROJECT_ID"
vmctl user create "${user_connection[@]}" --project "$PROJECT_ID" \
  --template "$TEMPLATE_ID" --request first-desktop
vmctl user watch "${user_connection[@]}" --project "$PROJECT_ID" \
  --operation "$CREATE_OPERATION_ID" --timeout 5m
vmctl user machines "${user_connection[@]}" --project "$PROJECT_ID"
```

Use IDs returned by the actual responses. A successful HTTP admission or completed
create operation is not sufficient by itself: verify observed Running and current
runtime before opening the machine's Terminal, Files and Desktop in the browser.
Install an initially absent package through the terminal; record its version and
write a unique file under `/data`. Upload and download a file through Files and
compare its hash. Open the desktop browser, disconnect, reconnect and verify the
expected session behavior. Product access goes through the authenticated gateway,
not a public guest VNC endpoint or direct host mount.

Stop and cold-start with distinct stable request names, watching the returned
operations. Recheck the installed package and `/data` file through terminal and
desktop. RAM/process persistence is not expected across this cold restart.

```bash
vmctl user stop "${user_connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request stop-first-desktop
# Watch the returned stop operation before requesting start.
vmctl user start "${user_connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request cold-start-first-desktop
# Watch and verify current observed Running; then check package/data persistence.
vmctl user delete "${user_connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request delete-first-desktop
```

Watch deletion to completion and verify terminal/desktop sessions close. Never
infer resource release solely from an accepted delete request or empty UI list.
Keep the installation running after workflow validation; its database and
identity are persistent product state, not disposable fixture residue.

## Acceptance record required before claiming this vertical

Record release/source/image pins, a fresh supported installation with every
prerequisite accounted for, exact node identity/qualification and normal user
API/browser operations. Include package absence/install/version, file hash,
initial/reconnected desktop, cold-generation persistence, session termination,
and typed final reservation/runtime/network cleanup. Separately verify
control-plane/node restart rediscovery. A different project's inability to attach
or reuse tickets uses real project/member provisioning and remains pending;
do not record that acceptance using fabricated database memberships. Preserve every failed operation and uncertain outcome;
repeat only with its documented stable request semantics.

Local CLI/client tests do not establish these outcomes. This fresh persistent
workflow, second-host scheduling, installer upgrades/rollback, independent
snapshot recovery and all remaining M0–M7 gates remain open until their actual
acceptance evidence is recorded.

Source validation for this integration: `go test -race ./internal/userclient
./cmd/vmctl` passed (9.628s / 1.435s); the final affected onboarding/example tests
passed under race detection in 1.323s. `go vet ./internal/userclient ./cmd/vmctl`,
Linux/amd64 static vmctl compilation and `git diff --check` passed. Tests cover
retained key/spec replay across client restart, changed-input refusal, fresh
server denial after prior success, exact normal endpoint/CSRF routing, protected
raw ticket output, no-overwrite/symlink refusal, metadata-only lost-ticket
handling, strict input bounds and desktop shape/hash consistency. These are local
HTTP-contract tests and compilation, not actual PostgreSQL enrollment, installed
node qualification or browser workflow acceptance.


The exact code revision `7e079a4c090d10ad044dddd2794287d6d564e7d3` was reviewed
for durable replay, current authorization, bounded input and secret-file handling
by root and the implementing agent without blocking code findings. The review
identified the independent-member provisioning gap above as an acceptance/scope
boundary, not permission to seed identities. The concrete root-owned next run is
specified in [the installed API acceptance plan](../reports/m1-linux-onboarding-acceptance-plan.md).
