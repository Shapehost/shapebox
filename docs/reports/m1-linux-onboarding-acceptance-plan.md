# Planned installed Linux onboarding acceptance

Status: **not executed**. Code review at
`7e079a4c090d10ad044dddd2794287d6d564e7d3` found no blockers; local contract tests,
race/vet and Linux compilation are recorded in the
[operator/user runbook](../runbooks/linux-user-workflow.md). Root owns all remote
changes and browser execution. This plan neither restarts the current network
run nor creates a parallel installer against its fixed service names.

## Admission and immutable inputs

1. Wait for root to confirm the current network/runtime work is terminal and its
   owned installation is cleaned or explicitly retained. Check exact lab VM UUID
   `7d884427-4524-4109-a73b-fc847229a72d` and current boot. Refuse an existing
   `agents-cloud-node.service`, helper/network installation, owned runtime,
   namespace or ambiguous journal; do not adopt or delete one to make this pass.
2. Capture parent containers/services/firewall and lab installation/account/path
   baselines. Preserve the failed Android disks and previous quarantines. No disk
   growth, formatting, parent service changes or unrelated cleanup is part of
   this procedure; maintain the existing parent reserve requirement.
3. Freeze the reviewed source, build/pin vmctl, control-plane, node-agent/helper
   and guest-agent, and retain an exact source inventory. Verify the candidate
   desktop image and guest-agent hashes independently. A minimal/network Linux
   candidate is not the desktop candidate; if its pinned guest differs, rebuild
   through the reviewed desktop builder before admission, not by relabeling it.
4. Re-read current resources. The existing desktop contract reserves **2 vCPU,
   2560 MiB and 12288 MiB disk for the runtime**, plus the same separate
   qualification reserve. Its source preflight requires **25344 MiB free data
   space** (both disk budgets plus 768 MiB). Thus the configured 4-vCPU lab can
   admit one desktop and qualification, not concurrent competing VM work. These
   values exclude already stored candidate inputs. Budget additional memory for
   control plane/PostgreSQL (512 MiB each), node/helper services and the OS; use
   8 GiB currently available as a conservative test admission guard, not a
   supported-capacity promise. If current resources do not fit, retain the plan
   and report the capacity block without changing quotas or reserves.

## A. Fresh installed API path (no tenant VM required yet)

1. Provision an explicitly owned persistent PostgreSQL database/schema and
   protected DSN through the existing deployment mechanism. Start the verified
   control-plane binary with its normal migration/bootstrap behavior, HTTPS,
   dedicated node issuer and terminal/desktop/file relay flags. Cap this isolated
   control-plane unit at 512 MiB, one CPU and bounded logs. Do not INSERT fixture
   users, projects, memberships, templates or machine rows.
2. Run normal `vmctl bootstrap` to a new private token file and complete the real
   browser setup form. Record only the resulting administrator/project IDs and
   safe browser outcomes; do not capture passwords, bootstrap tokens, cookies or
   CSRF values. Login with the actual vmctl binary into a new private state dir.
3. Run `projects`, `nodes` and `artifact-policies`; record safe results. Issue one
   `enrollment-ticket` with a stable request name to a separate private directory.
   Verify its file is owned by the invoking identity, regular, single-link,
   mode 0600 and raw token format, without printing the token. Verify stdout
   contains only metadata. Attempt the same output and a symlink output: both
   must fail before another issuance. Retain an untouched private token copy only
   if required by the existing enrollment delivery procedure.
4. Provision the explicitly unused service account and protected node/trust/
   helper inputs per the normal service-install runbook. Use `service-plan` then
   `service-apply`; capture the actual installed service UID/GID and enrolled node
   identity. Repeat the same completed plan and verify no new identity or PID
   replacement attributable to replay. Keep enablement policy explicit.
5. Through new CLI commands, approve the exact selected artifact tuple, configure
   capacity/quota and register the template. Inspect the accepted qualification
   and current node status before claiming Ready. Preserve every command result;
   configuration success is desired-state setup, not runtime qualification.
6. Restart the CLI process and replay the same registration request/spec. Require
   the same policy/template identity. Change the spec under that request name:
   it must fail locally without changing the product. Test oversized/unknown-field
   JSON and missing required flags; none may create an accepted configuration.
7. Logout and retry inventory/mutation: require authentication failure. Login
   again under the real owner and confirm supported access resumes. Non-admin
   denial after role removal requires the future membership-management API; do
   not alter PostgreSQL directly to claim it here.

A pass of A establishes actual installed onboarding/API behavior for the initial
owner only. It does not close the full user or cross-project workflow.

## B. One desktop owner workflow

Use only the user API/browser path in the linked runbook. Create one machine,
watch its operation and verify current observed Running. Record package absence,
install a chosen package through the terminal, record its version, and write a
unique `/data` file. Upload/download a file and compare bytes/hash; use desktop,
disconnect and reconnect. Stop and start with separate stable requests, watching
both operations; verify a new cold generation, package version and `/data` marker.
Do not assert RAM/process survival across cold start.

Restart control plane and node services in a planned, quiescent interval using the
same protected identity/configuration; verify enrollment/inventory rediscovery.
Delete the machine through the normal API, watch completion, and independently
check typed runtime/resource release plus closed terminal/desktop attachments.
Preserve the persistent installation for subsequent work; do not erase its
schema or journals to manufacture a cleanup result. Any separate teardown must
follow owned-state checks and is not an upgrade/uninstall acceptance claim.

## C. Ordinary accounts and independent projects (not executed)

Use [project/member provisioning](../runbooks/project-membership.md) through the
normal administrator APIs/CLI to create two ordinary local users and two separate
projects with explicit owners. Use separate private CLI profiles/browser contexts
for the administrator, user A and user B; never copy sessions between identities.
Check `platform_admin=false` at each ordinary login and exact project inventory.
Set quotas through the existing operator API, then repeat B as user A in project A.
User B must fail project A machine reads, mutations and ticket/attach attempts.
Neither ordinary user may call the platform provisioning APIs.

Give B viewer membership in A, verify only the existing viewer-permitted actions,
then change/remove that membership with a new request. Verify live terminal,
desktop, file and preview authorities follow the changed role/removal, including
previously minted tickets and active attachments under their documented recheck
bounds. Replaying the older member-set request must return only its historical
receipt and must not restore membership. Verify last-enabled-owner demotion/removal
fails and current admin demotion/logout prevents old provisioning request replay.

These are required installed acceptance observations, not claimed from unit or
integration tests. Initial account creation is one-shot, including retries: resolve
ambiguous replies using administrator inventory and intended-user login, not a new
password or account. No SQL-seeded provisioning path is permitted.

## Evidence and stopping conditions

Record exact source/release/binary/candidate pins, source comparison, each command
exit/outcome, real setup/browser observations, node identity before/after restart,
qualification, machine generations, persistence hashes, typed release and parent
baseline comparison. Bound captured output and omit bearer material. A timeout or
uncertain mutation retains its stable request and observed state; it never causes
a fresh create/enrollment retry automatically. Failure leaves its report intact.

M0 representative two-host/cycle gates, M1 complete installation/upgrade/rollback,
M2 two-host scheduling, independent-user M3 acceptance, M4 independent storage,
M5 reliable fenced recovery, Android M6 and M7 DR/soak remain separate obligations.
