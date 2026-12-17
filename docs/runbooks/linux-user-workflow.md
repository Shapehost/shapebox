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
archive and binary hashes. Install the verified control-plane and shapebox binaries
at explicit protected paths; source builds are development inputs, not published
signed releases. Follow [control-plane setup](../control-plane-local-setup.md) for
private PostgreSQL/TLS configuration and single-use browser administrator setup.
Use [node issuer setup](../node-enrollment-setup.md) to create a dedicated node CA.
Do not distribute its private key to nodes.

The persistent control-plane service must enable the product transports used here:

```sh
/opt/shapebox/bin/control-plane --config /etc/shapebox/control-plane.json \
  --terminal-relay --desktop-relay --file-stream-relay
```

Use that command in the installation's reviewed service definition, retaining the
owning account and secret-file permissions. The signed archive ships one such
definition, `share/systemd/shapebox-control-plane.service`
([install](../operator/install.md#control-plane-service-unit)). A process that answers health requests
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
shapebox user login "${connection[@]}" --email "$ADMIN_EMAIL" --password-stdin < "$PASSWORD_FILE"
shapebox user projects "${connection[@]}"
```

Select `PROJECT_ID` from the returned accessible projects. Do not invent IDs.

## 2. Enroll and install the node

Issue a short-lived pool-scoped ticket to a new file in a separate private output
directory (not the CLI state directory):

```bash
shapebox user enrollment-ticket "${connection[@]}" --pool lab --request enroll-node-1 \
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
shapebox node service-plan --config /etc/shapebox-input/services.json \
  --output /etc/shapebox-input/service-plan.json
shapebox node service-apply --plan /etc/shapebox-input/service-plan.json
```

Retain the installed node identity and journals. Do not run a second enrollment
process against the service-owned state or delete an interrupted-install journal.

```bash
shapebox user nodes "${connection[@]}"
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
separate resource reservations and must fit the observed host. See the [desktop sizing evidence](../reports/s16-desktop-sizing-2026-12-14.md).

```bash
shapebox user artifact-policy-register "${connection[@]}" --request desktop-policy-v1 \
  --spec-stdin < artifact-policy.json
shapebox user artifact-policies "${connection[@]}"
shapebox user nodes "${connection[@]}"
```

Use the returned policy ID in `desktop-template.json`. Verify the node's accepted
qualification matches the exact artifacts and runtime profile before proceeding.
Approval alone never promotes a node. Configure the node budget and project quota
from observed available capacity; the examples permit one desktop machine:

```bash
shapebox user node-capacity-set "${connection[@]}" --node "$NODE_ID" \
  --request node-budget-v1 --spec-stdin < node-capacity.json
shapebox user project-quota-set "${connection[@]}" --project "$PROJECT_ID" \
  --request project-budget-v1 --spec-stdin < project-quota.json
shapebox user template-register "${connection[@]}" --request desktop-template-v1 \
  --spec-stdin < desktop-template.json
shapebox user templates "${connection[@]}" --project "$PROJECT_ID"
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
shapebox user login "${user_connection[@]}" --email "$USER_EMAIL" --password-stdin < "$USER_PASSWORD_FILE"
shapebox user templates "${user_connection[@]}" --project "$PROJECT_ID"
shapebox user create "${user_connection[@]}" --project "$PROJECT_ID" \
  --template "$TEMPLATE_ID" --request first-desktop
shapebox user watch "${user_connection[@]}" --project "$PROJECT_ID" \
  --operation "$CREATE_OPERATION_ID" --timeout 5m
shapebox user machines "${user_connection[@]}" --project "$PROJECT_ID"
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
shapebox user stop "${user_connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request stop-first-desktop
# Watch the returned stop operation before requesting start.
shapebox user start "${user_connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request cold-start-first-desktop
# Watch and verify current observed Running; then check package/data persistence.
shapebox user delete "${user_connection[@]}" --project "$PROJECT_ID" \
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
./cmd/shapebox` passed (9.628s / 1.435s); the final affected onboarding/example tests
passed under race detection in 1.323s. `go vet ./internal/userclient ./cmd/shapebox`,
Linux/amd64 static shapebox compilation and `git diff --check` passed. Tests cover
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

## Executable persistent-user acceptance

`scripts/lab/persistent_user_workflow.py` now executes the combined normal-user
sequence against an **already installed and qualified** environment. This is a
source-delivered runner, not an installed acceptance result. It neither provisions
users nor installs/restarts/revokes services. First provision three distinct local
users through [normal project membership APIs](project-membership.md): a `operator`
and `viewer` in the selected project, and a non-administrator in another project
with no access to the selected project. Log in each through `shapebox user login`
using separate private state directories. Bootstrap administrators and project
owners are deliberately refused for this acceptance path; exact operator/viewer
roles and current session identities are checked through the server.

Supply an owner-only mode0600 JSON configuration, with all paths absolute and
without symlink components. The three state directories must be mode0700 and their
`session.json` files mode0600. The CA copy is also required to be mode0600. Pin the
reviewed `shapebox` and browser-executor contents by SHA256; both executables must be
root/operator owned and not writable by group/others. Replace every placeholder:

```json
{
  "version": 1,
  "origin": "https://agents.example.test",
  "ca_file": "/ABSOLUTE/PRIVATE/server-ca.pem",
  "vmctl": "/ABSOLUTE/VERIFIED/vmctl",
  "vmctl_sha256": "REVIEWED_SHA256",
  "browser_executor": "/ABSOLUTE/VERIFIED/browser-workflow-executor",
  "browser_executor_sha256": "REVIEWED_SHA256",
  "profiles": {
    "operator": {"state_dir": "/ABSOLUTE/PRIVATE/operator", "user_id": "ACTUAL_USER_ID"},
    "viewer": {"state_dir": "/ABSOLUTE/PRIVATE/viewer", "user_id": "ACTUAL_USER_ID"},
    "foreign": {"state_dir": "/ABSOLUTE/PRIVATE/foreign", "user_id": "ACTUAL_USER_ID"}
  },
  "project_id": "ACTUAL_PROJECT_ID",
  "foreign_project_id": "ACTUAL_OTHER_PROJECT_ID",
  "template_id": "ACTUAL_DESKTOP_TEMPLATE_ID",
  "package": "hello",
  "package_version": "EXACT_AVAILABLE_VERSION",
  "deadline_seconds": 3600
}
```

The desktop template must have working product terminal, file and desktop
transports, writable `/data`, Debian package tooling, and the requested exact
package version available through its configured trusted apt sources. The package
must initially be absent. The template must boot systemd as PID 1 and provide
`systemd-run`/`systemctl` (the desktop rootfs does). This runner does not update
apt sources, seed SQL, alter reservations, or claim arbitrary software-install
duration support.

**Package install as a detached guest job.** The product's guest-exec bound
stays 30 s (it is enforced in `guestexec` validation, the guest-agent protocol
and the host runtime). The supported product path for longer commands is
the versioned [long-running guest exec job](../operator/guest-exec-jobs.md)
(`shapebox user exec-job-*`). It needs a rootfs rebuilt with the job-capable guest
agent. The current desktop image refuses it (`unsupported_by_guest`), so this
runner keeps the workaround below until a rebuilt image is qualified. A single exec no longer has to cover the whole install,
which took 29.8 s in M3 step-3 run 3. The runner:

1. reads `dpkg-query` status/version for the exact package (`package-absent`
   exec). Only an unknown package (`dpkg-query` exit 1) or an `ok`-flagged
   `not-installed`/`config-files` state counts as absent. Anything else (for
   example `install ok installed` at any version, a half-installed or
   `reinstreq` state, or a `dpkg-query` fatal error) is refused before any
   start. The earlier check let the guest shell expand
   `${Status}` to an empty format, so it could never detect a present package;
   the new check passes the literal format and is covered by a test;
2. records the job identity `agents-cloud-workflow-install-<run_id>.service` and
   its private directory `/var/lib/agents-cloud-workflow/<run_id>` (root, mode
   0700) in `result.json` **before** dispatch;
3. starts the job once with one short exec (`package-install-start`):
   `systemd-run --unit=<job> --service-type=exec --remain-after-exit
   -p RuntimeMaxSec=660 -p StandardOutput=file:<dir>/apt.log` running
   `apt-get -y --no-install-recommends install <package>=<version>` with
   `DEBIAN_FRONTEND=noninteractive`. The transient unit belongs to the guest's
   PID 1, so the exec's process-group kill does not reach it. An existing job
   directory or unit name makes the start fail; there is no second start;
4. polls `systemctl show` with short execs (`package-install-poll-<n>`, 15 s
   exec timeout, every 5 s, at most 150 polls) until the unit leaves its running
   states. Each poll must start and return strictly before 600 s from job
   dispatch. A late success is recorded as a failed observation. The overall
   workflow deadline also applies. The guest-side `RuntimeMaxSec=660` ends a job the runner gave up on;
5. accepts only a definite normal exit: `ExecMainCode=1`, `ExecMainStatus=0`,
   `active/exited`, `Result=success`. A nonzero exit, a signal or
   `RuntimeMaxSec` kill, a stopped unit, a `not-found` unit (vanished), a changed
   `InvocationID`, unrecognized output, the poll limit or the bound all fail
   closed;
6. on any definite end, collects bounded evidence (`package-install-evidence`:
   the last 6 KiB of `apt.log` and the package's `/var/log/dpkg.log` lines,
   ASCII-filtered), then rereads `dpkg-query` (`package-installed`) and requires
   `install ok installed` at exactly the requested version.

`result.json` keeps every earlier field and adds `package_install`: `job_id`,
`job_dir`, `invocation_id`, `initial`/`final` dpkg status and version,
`start_requested_at` (UTC), `start_seconds`, `elapsed_seconds`, `polls`, the
per-state poll counts, `last_state`, `result`, `exit_code`,
`guest_job_seconds` (from the unit's monotonic start/exit timestamps), the
bounds and `evidence`. The offline reviewer requires the 600 s runner bound,
660 s guest limit, 5 s poll interval and `0 <= start_seconds <= elapsed_seconds < 600`.
Keep the runner's timing precision when retaining the receipt. A failure retains the machine, the unit and its log for
inspection; the runner never stops, resets or restarts the job and never
retries the install.

```sh
python3 scripts/lab/persistent_user_workflow.py \
  --config /ABSOLUTE/PRIVATE/workflow.json \
  --work-dir /ABSOLUTE/PRIVATE/new-workflow-run
```

The output directory must not exist. The runner creates a private, locked run,
checks current non-admin identities and project roles, discovers the available
template, and creates exactly one fresh machine. It records the stable create
request before dispatch so a lost response is an explicit uncertain outcome,
not an excuse to create another machine. It installs the initially absent exact
package through the detached job above, checks its version, writes a unique `/data` marker and round-trips a
64KiB file with released download state and independent SHA256. It then requires
browser proof of disconnect and reconnect. Before requesting stop, the CLI
checks the original boot ID, package, marker and a fresh download of the
original file. A mismatch retains the machine for inspection. The runner
then stops and cold-starts through ordinary APIs, verifies changed
incarnation/boot identity, rechecks package/data/file persistence, and requires
cold browser proof. Foreign project inventory denial must be a real authorization
response; network failure is not credited as isolation.

Only after these stages pass does it delete the exact newly admitted machine,
wait for the delete operation and observed Deleted state, require browser stream
closure/attach refusal, and revalidate the persistent operator session. The report
labels cleanup as normal API deletion; it does not independently inspect host
resources or prove the full M2 zero-leak gate. It never sweeps project inventory,
deletes existing machines, closes the supplied accounts, or tears down the
installation. Unrelated concurrent project activity is not mutated.

Inspect the private `result.json` for the following evidence.

- Each `lifecycle` entry for create, stop, start and delete records the successful
  operation, current launch operation, generation and observed state. The same
  inventory row must match the admitted template, original create operation,
  current launch, lifecycle operation and desired state. Stop refers to the first
  launch and delete to the second. Start must advance exactly one generation.
- `guest_boot_ids.initial` and `guest_boot_ids.cold` must be distinct Linux
  boot UUIDs from the guest. Empty or malformed output fails the run.
  `guest_boot_ids.reconnected` must match `guest_boot_ids.initial`.
- All three `persistence` entries (`initial`, `reconnected` and `cold`) must
  show `marker_verified: true`, the original `file_sha256`, `package_status` equal to
  `install ok installed` and the requested `package_version`. A package
  removed with configuration files left behind may still have the same version.

### Guest storage placement

Each persistence entry must also contain `guest_devices`. After the first
upload and before each download the runner uses one ordinary guest exec
of GNU `stat` without `-L`. It compares the block device numbers of
`/dev/vda` and `/dev/vdb` with the filesystem device numbers of the
following guest objects.

| Guest objects | Required backing |
| --- | --- |
| Root directory | `/dev/vda` |
| `/data`, `/data/workspace`, `/data/.agents-cloud-file-stream` | Distinct `/dev/vdb` |
| The run's marker and its uploaded workspace file | Regular files on the same `/dev/vdb` |

The numbers must remain stable on reconnect. After a cold boot they may
change, so compare them with that boot's block devices. The check rejects
a symlink at any sampled path. It observes the guest's own view and cannot
prove mount topology, quota enforcement or what a modified guest reports.
Never mount a tenant disk on the host for this check.

The [Linux templates](../operator/known-gaps.md#linux-guest-container-layers)
have no managed container layer store. A workspace measurement gives no
placement or usage evidence for tenant-installed engines. Qualify any
future development image separately against the storage guide.

For an installed drill, verify the [runner and fixture pins](m3-loopback-origin.md#current-runner-pins)
against the reviewed checkout before staging.
Historical receipts cannot establish the added checks.

A local contract test replays the CLI responses for all four operations through
the Python lifecycle checks, including the implicit stop during deletion.
It uses the loopback HTTP API, synthetic node reports and a disposable
PostgreSQL 16 database. It does not exercise a guest, browser or package install.
From the repository root, with Python 3 available and `SHAPEBOX_TEST_DATABASE_URL`
set to the disposable database, run the following in a subshell.

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  go build -o "$work/shapebox" ./cmd/shapebox
  SHAPEBOX_INVENTORY_CLI="$work/shapebox" go test -tags integration -count=1 -v \
    -run '^TestPersistentWorkflowLifecycleContract$' ./internal/httpapi
)
```

Require the named test to pass. A missing database or executable setting skips it.

Failures retain the private result and CLI request journals, with the failed
stage and exception category. There is **no automatic failure deletion or rerun**.
A lost create may have admitted a machine even without a returned machine ID;
inspect its saved create request and existing CLI journal before recovery. The
result distinguishes an observed deletion followed by missing browser proof from
a machine that may still remain. Source tests do not grant runtime acceptance.

### Required browser executor contract

Version 1 uses an explicitly supplied external browser executable. Version 2
can use the bundled real-browser adapter described below. Neither mode silently
stands in for observed browser acceptance. A reviewed executable is required. Missing executor,
changed executable hash, a nonzero exit, timeout, missing receipt, stale binding,
missing/extra check, or any value other than literal `true` fails acceptance.
The runner retains a preflight-failure result without starting remote actions
when the executor is unavailable.

For each `initial`, `cold_restart`, and `deleted` phase it calls:

```text
browser-workflow-executor --request /ABSOLUTE/PRIVATE/RUN/PHASE-browser-request.json
```

The protected request contains the actual origin/CA, three profile paths and
expected user IDs, project/foreign-project/machine/generation, phase, fresh receipt
nonce, exact package/version, unique marker/data path, uploaded file name/size/hash,
required check names and receipt output path. It contains no copied password,
cookie or CSRF token. Profiles themselves are credential-bearing; the explicitly
trusted executor must protect them and must not export their contents to logs.

The executor must drive the real authenticated product UI, validate the exact
profile identities, and observe each requested behavior. Initial/cold checks
reuse `desktop_fixture.browser_checks`: desktop/control rendering, gateway viewer
input refusal, renewal beyond40 seconds, Firefox launch, clean console,
disconnect/reconnect and desktop-session revocation closure (not revocation of
the supplied CLI login), with stale-generation closure for
cold restart. Additional required checks cover authenticated terminal access,
actual browser upload/download with hash verification, package-version and marker
visibility, foreign-project attach refusal and attempted reuse of a real session
ticket across projects. The file input binds the CLI-created persisted payload;
the executor must verify it in the browser as well as perform its own browser
upload/download round trip. It must preserve enough private browser state between
phases to exercise the actual prior connection/ticket, not replace it with a
synthetic denial. The final phase requires owned streams closed, deleted-machine
attach refused and executor-owned browser sessions closed. No existing user
browser/session may be adopted for destructive cleanup.

Write exactly the following owner-private receipt shape to the requested path:

```json
{
  "project_id": "EXACT_REQUEST_VALUE",
  "machine_id": "EXACT_REQUEST_VALUE",
  "generation": 1,
  "phase": "EXACT_REQUEST_VALUE",
  "receipt_id": "EXACT_REQUEST_VALUE",
  "checks": {"EVERY_EXACT_REQUIRED_CHECK_NAME": true}
}
```

The receipt uses the existing strict `file_stream_browser_fixture.validate_receipt`
validator. It is an attestation from the explicitly trusted executor, not
independent cryptographic proof of browser actions; review and retain the actual
executor's browser evidence separately. Executor child-process groups are bounded
by the runner's deadline and killed only by their newly created group identity on
failure/timeout. The executor remains responsible for external browser sessions
and must handle cancellation without touching unrelated sessions. No actual
browser executor or installed combined-flow acceptance is credited by this change.


### Bundled persistent browser adapter (version 2)

The source-delivered `scripts/lab/persistent_workflow_browser.mjs` implements the
browser stages above with Playwright and the shipping dashboard/noVNC assets.
It is usable code, but the complete installed desktop workflow has **not** been
qualified by its local tests. Use the same configuration with these changes:

```json
{
  "version": 2,
  "browser_protocol": "stdio-v1",
  "browser_executor": "/ABSOLUTE/REVIEWED/CHECKOUT/scripts/lab/persistent_workflow_browser.mjs",
  "browser_executor_sha256": "SHA256_OF_REVIEWED_ADAPTER"
}
```

These are overrides to the complete configuration, not a standalone config.
The script must be executable. Node.js, an installed reviewed Playwright module
and its Chromium browser must already be available; the adapter installs nothing.
Set the non-secret `AGENTS_CLOUD_PLAYWRIGHT_MODULE` to an absolute installed module
entry point when it is not resolvable normally. Review the checkout, imported
adapter modules and browser dependencies together; the configured executable
hash binds the adapter file, not the entire dependency installation.

Both Node's HTTPS session preflight and Chromium navigation retain certificate
validation. The supplied CA validates the preflight; Chromium must independently
trust the origin using its normal trust configuration. There are no browser
certificate-ignore flags or HTTP fallback. A local self-signed service without
browser trust fails acceptance. The operator configures browser trust separately;
the adapter does not change machine-wide trust stores.

The runner starts one owned `--serve` child and sends one bounded private request
path/nonce at a time over stdin. The adapter acknowledges only after durably
writing the exact successful phase receipt. Stdout acknowledgements and stderr
are bounded; wrong nonce, extra output, exit, timeout or unsupported protocol
fails. The child survives between the three phases. Live-stream barriers immediately
before stop and delete verify the original connection and current machine
generation; the next phase requires server closure after the barrier timestamp.
The child then closes before overall
success is published. The runner closes/kills only this owned process group on
failure and retains the VM for inspection. Version 1's one-process-per-phase
external interface remains available; the bundled adapter requires version 2.

The adapter verifies all three existing authenticated profiles through normal
HTTPS/session APIs and imports their cookies into newly owned browser contexts.
It does not log in through the password form, provision users, change memberships,
or claim login-form/M1 acceptance. It drives the dashboard's actual Terminal,
Workspace files and Desktop controls. Terminal commands verify package/version
and marker; browser downloads are hashed independently and a separate browser
upload/download round trip must succeed. Desktop keyboard input launches an Xfce
terminal and writes a marker that the web terminal independently checks. Firefox
is launched through the desktop, then a nonroot content process with seccomp is
verified through the user terminal.

Viewer refusal sends a real RFB key event on an already connected view-only
transport, bypassing only the client's view-only suppression to exercise the
server policy. It requires unsolicited closure of the viewer's stream. The control
plane allows one live desktop attachment per machine across every session and
mode (`internal/machines/desktop_ticket.go`; the desktop design's initial contract
limit), so the operator disconnects control before the viewer attaches and no
operator stream is open during the refusal. Renewal keeps a real desktop stream
active beyond 41 seconds. Disconnect/reconnect uses the same desktop session;
revocation reattaches control on that session, calls the ordinary session DELETE
API while connected and observes server closure.

The gateway releases an attachment up to a few seconds after the stream closes,
and refuses an attach while another is live by dropping the socket with no typed
reason. An attach that follows a release therefore waits 4 s first and may be
retried once, 5 s later, only when the gateway upgraded the socket and dropped it
before sending any byte. An upgrade rejection, a stream that carried data, a
refused ticket issuance, or a refusal of a phase's first attach fails at once.
Refused tickets stay unconsumed for 30 s and a session holds at most two, so a
retry that would need a third waits for the older one to expire. Evidence and
failure records list every attach (`desktop_attaches`). Foreign access
requires an actual HTTP403 upgrade rejection as well as a browser WebSocket
attempt carrying an issued ticket if the connection opens. In this product the
foreign membership check rejects before ticket consumption; evidence states that
boundary explicitly rather than claiming isolated ticket-parser coverage.

For cold-stop and deletion proof, a separate normal-API desktop session uses the
shipping noVNC RFB client in an owned browser page. It stays open across the outer
runner's lifecycle calls. The page does not subscribe to dashboard machine
inventory, so it cannot create a false pass by closing its own panel after a poll.
A native WebSocket observer distinguishes client-requested closure from unsolicited
server closure; it leaves the channel prototype compatible with noVNC. The next
phase requires the original connection to close without a client close, plus
refusal of tickets for its original desktop session. The adapter never substitutes
a new connection for this evidence.

Private phase screenshots and sanitized evidence JSON retain browser version,
checks, screenshot hash and the cross-project rejection boundary. The exact
receipt remains the existing strict shape. Credentials and ticket contents are
never put in screenshots, URLs, evidence JSON or process output. On failure only
stage/classification are retained, and owned browser contexts close; no machine
or installation cleanup is attempted by the adapter.

Validation commands:

```sh
python3 -m unittest discover -s scripts/lab -p test_persistent_user_workflow.py -v
node --test scripts/lab/persistent_workflow_browser_test.mjs
node --test scripts/lab/persistent_workflow_browser_integration_test.mjs
node --test scripts/lab/persistent_workflow_browser_files_test.mjs
node --test scripts/lab/persistent_workflow_browser_signals_test.mjs
```

The files test runs the adapter's `file_browser` stage against the shipped
dashboard file panel (`file_stream_ui.js` and `file_stream_controller.js`,
unmodified) behind a fake transfer API and stream. It covers the success path
and fast failure when the commit is lost or the download is refused. The signals
test checks each selector, button label and status text the adapter waits on
against the dashboard source. Neither runs a browser, guest or installed
workflow. The first installed step-3 run failed because the adapter waited for
`Upload committed.`, which only Check status shows. A fresh upload ends at
`Transfer verified.`. The adapter also binds each machine-row action to the
request generation, so a page kept across the cold restart cannot open a panel
for the earlier generation; the third Chromium test covers that locator.

The local checks passed14 Python boundary tests, six JavaScript contract tests and
two real Chromium151.0.7922.34 controlled-fixture tests (a third, generation-bound
row test, was added later). The browser tests prove
shipped noVNC transport establishment and unsolicited closure across phases, and
production adapter refusal of an untrusted browser certificate after successful
supplied-CA preflight. The transport-only synthetic fixture deliberately bypasses
its own test certificate in its test context; the production setup test and the
adapter do not. They do not run a Linux guest, desktop application, package install,
file persistence or complete installed workflow. Initial fixture runs exposed an
observer subclass incompatibility with noVNC's immediate-prototype checks; using
a Proxy that returns native WebSocket instances fixed the real transport test.
