# Rename to Shapebox (design, D-03)

Status: **Accepted** for Q1–Q8 (the owner's answers of 7 Dec 2026 are in §8). This is a plan
only: nothing is renamed by this document. **Q9** (name clearance) is done: the owner confirmed
the trademark and name clearance on 9 Dec 2026. The repository was transferred to
`github.com/Shapehost/shapebox` and made public on 10 Dec 2026, before R8–R10 (the owner's choice,
§6). Sections marked **HUMAN** name the question that decided them.

Base: integration branch `codex/network-retention-integration` at `47b6e082` (7 Dec 2026). All
counts below are `git grep` counts over tracked files at that commit. Since then #1001 (`a6dd094b`)
has landed; it adds 11 lines to `.github/` (24 in total) and changes nothing else in these counts.

## Summary

The owner decided on 7 Dec 2026 that the project is rebranded from `agents-cloud` to **Shapebox**,
a Shape.host project: product name "Shapebox", command-line tool `shapebox`, and the Go module and
repository `github.com/shapehost/shapebox`. The rename must land before the repository goes public
(Apache-2.0, already licensed). The same day the owner first chose "Shape Kiln" (CLI `kiln`,
`github.com/shapehost/shape-kiln`), then changed it before anything was renamed: "we are not going
to use Shape Klin  as domain, but if you did not changed already we can change to Shape Box"
(verbatim), with the follow-up answers "Shapebox / shapehost/shapebox" (name form) and
"shapebox (Recommended)" (CLI and on-host prefix). Only the name changed; every other G6 answer
stands (§8). This supersedes the name part of G4
(`bothy`) in the [decisions brief](../decisions-brief.md#process-and-governance); the licence
part (Apache-2.0, public GitHub source) stands.

The old name appears in about 18,500 lines of 3,660 tracked files. About 7,800 of those lines are
historical records that stay as they are (§5). The rest falls into five classes:

| Class | What | Proposal |
|---|---|---|
| 1 | Go module path (`go.mod`, 3,679 import lines in 1,841 Go files) | Rename now, one mechanical PR, first |
| 2 | Command names | `vmctl` → `shapebox`; the daemons keep their names (they are not on `PATH`) |
| 3 | User-facing strings and formats | Rename now. The 121 internal `agents-cloud/<name>/vN` signed-format domain separators and the 31 other hashed separators of §4.3.3 (152 in all) stay frozen as opaque protocol constants (**HUMAN** Q5, decided); the release manifest's product and domain change together in a new manifest format (**HUMAN** Q6, decided) |
| 4 | On-host install surface (units, paths, users, cgroups, metrics, env vars, DB defaults) | Rename in one "reinstall" release, no compatibility shims, because no install carries over (**HUMAN** Q3, Q4, decided) |
| 5 | External (GitHub org and repo, links, images, domains) | Owner actions; transfer the repository, then make it public last |

Total: 12 PRs after this one (§6), of which two are large but mechanical (module path, CLI name)
and one is large and risky (the on-host surface, R8). R8 needs a lab slot for a fresh install.

## 1. Facts

How the inventory was taken: `git grep -I -i -E 'agents[-_ ]?cloud|AGENTS_CLOUD|AgentsCloud|agentscloud|Agents[- ]Cloud'`,
split by area, then each distinct token family was traced to the code that owns it.

| Area | Files | Lines | Notes |
|---|---:|---:|---|
| Everything | 3,664 | 18,500 | |
| Dated reports and evidence (`docs/reports/**`) | 952 | 5,759 | Historical (§5) |
| M5 runbooks (`docs/runbooks/m5-*`) | 8 | 263 | Historical |
| Pinned lab scripts (`scripts/lab/teardown-*`, `purge-*`, `test_m5_*`, `scripts/release/verify-bootstrap.py`) | 19 | 341 | Historical |
| Lab teardown and purge Go packages (`internal/m5purge`, `m3purge`, `m3teardown`, `d03teardown`, `cmd/lab-m5-*`, `cmd/lab-m3-*`, `cmd/lab-d03-teardown`) | 117 | 1,427 | Historical: they name real lab installs |
| Other lab scripts (`scripts/lab/**`) and lab commands | 397 | 2,371 | Lab tooling, mostly `/opt/agents-cloud-lab` and lab host names |
| Product Go, non-test (outside the lab packages) | 839 | 2,031 | 577 lines once import lines are removed |
| Product Go tests | 1,081 | 3,011 | 931 lines once import lines are removed |
| `packaging/` | 15 | 721 | Units, sysusers, compose, Dockerfile, alerts, dashboards |
| Live Markdown (not reports, not M5 runbooks) | 197 | 2,428 | Includes 3,010 PR links repo-wide (`github.com/ccycv/agents-cloud/pull/…`) |
| `testdata/` and `fixtures/` | 88 | 1,043 | Golden files |
| `.github/` | 1 | 13 | Test DB name and `AGENTS_CLOUD_TEST_DATABASE_URL`. 24 lines once #1001 landed (`a6dd094b`) |

Two facts shape the whole plan:

- **Nothing deployed must carry over.** No production install exists. lab02 is torn down and
  lab01 is off; both were M5 lab installs whose records are historical. The
  [node service upgrade design](node-service-upgrade.md) already states that a rename release is a
  reinstall, not an upgrade (`docs/design/node-service-upgrade.md:1155`, INS-01 Q7). This plan
  asks the owner to confirm that for the control plane as well (Q3). If it holds, no class needs
  a compatibility shim, dual-accept code or a data migration.
- **The name is part of signed and hashed formats.** 122 distinct `agents-cloud/<name>/vN`
  domain separators (121 frozen, plus the release manifest) are hashed into signatures, digests and hash chains (§4.3.3). 31 more
  hashed separators are built at run time or have another shape (§4.3.3). Changing one is a
  format change, not a string edit.

## 2. Constraints

- The M5 runbooks, pinned lab scripts, the lab teardown and purge packages and dated reports are
  historical records and are not rewritten. They may keep naming `agents-cloud`.
- `.github/` was not modified until the owner's self-hosted CI PR #1001 landed (it has, at
  `a6dd094b`). The hosted job creates database `agents_cloud_test` and sets
  `AGENTS_CLOUD_TEST_DATABASE_URL`, so renaming the test variables is R10, the last slice, and it
  changes `.github/` only with the coordinator's agreement.
- docscheck enforces `file:line` citations in non-dated docs (TestDocCitations). Every slice that
  moves a cited file runs `python3 scripts/ci/doc_citations.py` and docscheck. The hostruntime
  `go/ast` guard tables name functions and files; a slice that renames a guarded file or package
  runs the CI guard pattern too.
- gofmt sorts imports inside a group, so a module path that sorts differently from
  `github.com/ccycv` can reorder import blocks. R2 runs gofmt in a labci container (no Go on the
  Mac).
- The release key (K1) signs the manifest domain and product (§4.3.2). The pinned
  `scripts/release/verify-bootstrap.py` accepts only format 1 with product `agents-cloud`; it is
  historical and stays as is.

## 3. Proposed names

| Thing | Today | New | Owner question |
|---|---|---|---|
| Product name (prose, UI) | Agents Cloud | Shapebox | decided |
| Repository and archive slug | `agents-cloud` | `shapebox` | Q1, decided |
| Go module | `github.com/ccycv/agents-cloud` | `github.com/shapehost/shapebox` | Q1, decided |
| User CLI | `vmctl` | `shapebox` | decided |
| Daemons | `control-plane`, `control-plane-recovery`, `node-agent`, `guest-agent` | unchanged | Q7, decided |
| On-host prefix (units, paths, users) | `agents-cloud-` | `shapebox-` | Q2, decided |
| Env var prefix | `AGENTS_CLOUD_`, `AGENTS_` | `SHAPEBOX_` | Q2, decided |
| Metric prefix, alert prefix | `agents_cloud_`, `AgentsCloud` | `shapebox_`, `Shapebox` | Q2, decided |
| New domain separators (formats added after the rename) | `agents-cloud/<name>/vN` | `shapebox/<name>/vN` | Q5, decided |

One name serves everywhere: the repository, the module, the CLI and every on-host prefix are
`shapebox`. Nothing renamed here is length-bound: the 15-byte interface names keep the `ac`
abbreviation (§4.4), and the link alias has no practical limit.

## 4. Inventory by class

### 4.1 Class 1: Go module path

- `go.mod` line 1, 3,679 import lines in 1,841 Go files, and about 450 more mentions in tests and
  docs (doc paths such as `github.com/ccycv/agents-cloud/internal/...`).
- 16 test files embed the module path as a string for import guards and `go/ast` checks, among
  them `internal/transitiontest/import_guard_test.go`, `internal/hostpath/hostpathtest_imports_test.go`,
  `internal/hostpath/inventory_analyzer_test.go` and `internal/machines/multi_generation_guards_test.go`.
- Nothing outside the repository imports the module: every package is under `internal/` or
  `cmd/`, and the repository is private, so the Go proxy holds no copy. No vanity redirect,
  `retract` or forwarding module is needed.

**Proposal: rename now, first, as one mechanical PR (R2)** to `github.com/shapehost/shapebox`
(Q1), once the Q9 checks are done. Mechanism:
`go mod edit -module`, a literal rewrite of the import path in `*.go` and the guard strings, gofmt
in a labci container, then the full unit run and all 18 hostruntime groups (the guard tests live
there). Historical packages are rewritten too: an import path is not a historical value, and the
pinned binaries are built from their pinned commits, which this does not change.

### 4.2 Class 2: command names

| Command | Shipped? | Proposal |
|---|---|---|
| `cmd/vmctl` | yes, user and operator CLI | **Rename to `cmd/shapebox`** (R3): usage strings (157 lines in 58 Go files), the default state directory `~/.agents-cloud-user` (`cmd/shapebox/user.go:101` and 19 others) → `~/.shapebox`, and 2,231 doc lines in 378 files that say `vmctl`. No `vmctl` alias: there are no users to keep. |
| `cmd/control-plane`, `cmd/control-plane-recovery`, `cmd/node-agent`, `cmd/guest-agent` | yes (`internal/releasebuild/build.go:32`) | **Keep.** They run from `/opt/<prefix>/…/bin` under named units and never sit on `PATH`. A `shapebox-` prefix costs churn in units, the Dockerfile and guard tables for little gain (Q7). |
| `cmd/release-build`, `cmd/dev-compose-init`, `cmd/reboot-inventory-inspect`, `cmd/soak-harness`, `cmd/android-acceptance`, `cmd/guest-bootstrap` | no (developer, lab or image build) | Keep. |
| `cmd/lab-*` | no (lab) | Keep. The M5 and M3 ones are historical. |

### 4.3 Class 3: user-facing strings and formats

#### 4.3.1 Prose and UI

- `README.md`, `SECURITY.md` (the private-reporting URL), `NOTICE` (the copyright line and the
  sentence that names `bothy`), the 197 live docs.
- The web UI setup title (`internal/httpapi/assets.go:50`, "Set up Agents Cloud").
- systemd `Description=` lines and the sysusers GECOS field in `packaging/`, the OCI labels in
  `packaging/control-plane/Dockerfile` (title and source URL). The `Description=` lines and the
  GECOS field moved to R8 (coordinator, 9 Dec 2026): the LW1 release-N install pins
  (`scripts/lab/test_release_n_install_pins.py`) hold the shipped control-plane unit and sysusers
  file at their M5/G3 digests, and R8 renames those files anyway. The source URL moved with R11.
- `LICENSE` has no project name. Nothing to do.

**Proposal: rename now** (R4). No format impact.

#### 4.3.2 Release archive, manifest and SBOM

| Item | Where | Signed? |
|---|---|---|
| Archive name `agents-cloud-<v>-linux-amd64.tar.gz` and the manifest and signature file names | `internal/releasebuild/build.go:303-304` | names only |
| Manifest `product: "agents-cloud"` | `internal/releasebuild/build.go:319`, checked at `internal/release/manifest.go:152` | **yes**, a signed field |
| Manifest domain `agents-cloud/release-manifest/v1` | `internal/release/manifest.go:41` | **yes**, the signature domain separator |
| `share/agents-cloud/compat.json` | `internal/release/compat.go:20` | a signed manifest entry path |
| `share/systemd/agents-cloud-*.service`, `share/sysusers.d/agents-cloud-control-plane.conf` | `internal/releasebuild/build.go:41` | signed manifest entry paths |
| SBOM document name, namespace and creator | `internal/releasebuild/sbom.go:195` | covered by the manifest |
| THIRD_PARTY_NOTICES header | `internal/releasebuild/notices.go:16` | covered by the manifest |

The product check means any renamed release fails every existing verifier, so the verifier
changes anyway. **Decided (R5, HUMAN Q6): change the product and the domain together** in a new
manifest format (format 4: product `shapebox`, domain `shapebox/release-manifest/v1`) with a new
`scripts/release/verify-bootstrap-v4.py`; the old formats stay verifiable by their old verifiers
at their old commits. One format break instead of two. The alternative is to rename only the
product and keep the old domain string forever in the public verifier.

#### 4.3.3 Signed and hashed domain separators (FORMAT)

121 more `agents-cloud/<name>/vN` constants (122 with the release manifest): the 119 counted at `47b6e082` and the two checkpoint damage fence separators #995 added. They prefix the
bytes that are hashed or signed for execution grants, terminal, desktop and file-stream tickets,
CSRF tokens, enrollment, node certificate recovery, node teardown plans and receipts, the audit
hash chain (`internal/audit/audit.go:29`; the chain is described in `migrations/0078_audit_events.sql:5`),
every checkpoint transition, disposal, retirement and recovery command, result and fence, and
qualification provenance. Most live in `internal/hostruntime` and `internal/checkpoint`; others
are in `internal/auth/auth.go:95`, `internal/enrollment`, `internal/executiongrant`,
`internal/machines` and `internal/nodeteardown`.

They are invisible to users and operators: they never appear in a UI, a log or a file name.
Changing one changes every digest and signature of that format, the golden vectors in at least 8
test files, and the reproducibility of digests quoted in historical reports. Some are also
compiled into the guest image (guest-agent verifies execution grants), so renaming them would
couple the rename to an image rebuild.

The literal count misses hashed separators that are built at run time or have another shape. The
same reasoning applies to them, and the R1 guard lists them too:

| Separator | Where | Members |
|---|---|---|
| `agents-cloud/<kind>/v1` (session and bootstrap token hashes) | `internal/auth/auth.go:95` | `bootstrap`, `session`, `oidc-browser`, `oidc-state` |
| `agents-cloud/preview-<purpose>/v1` (preview token hashes) | `internal/machines/preview_session.go:69` | `bootstrap`, `session` |
| `agents-cloud/reboot/<domain>/v1` (reboot contract hashes) | `internal/hostruntime/reboot_retirement.go:37` | 14 domains (`command`, `graph`, `root`, `collection-intent`, …) |
| `agents-cloud-reboot-fence-v1`, `-v2` | `internal/machines/reboot_v3.go:63` | |
| `agents-cloud-reboot-root-v1` | `internal/hostruntime/reboot_retirement_authority.go:157` | |
| `agents-cloud-reboot-collection-result-v1` | `internal/machines/reboot_collection.go:31` | |
| `agents-cloud-host-stack-v1` | `internal/hoststack/hoststack.go:109` | |
| `agents-cloud-wrapping-key-id` | `internal/cprecovery/keys.go:96` | |
| `agents-cloud-preview-origin-v1` (hashed into every preview hostname) | `internal/previeworigin/policy.go:141` | |
| `agents-cloud-lab-network-*-v1` (lab only) | `internal/labnetwork/protocol.go:65` | payload, request, response, journal |

**Decided (HUMAN Q5): keep them frozen** as opaque protocol identifiers. R1 adds a guard that
lists them (the 121 literal constants and the table above: 121 + 31 = 152 frozen separators, plus the 8 backup format tags of §4.4; `internal/docscheck/frozen_format_ids_test.go`), so a later sweep cannot change one by
accident, and documents that formats added after the rename use `shapebox/<name>/vN`. The rejected
alternative was one format epoch that renames all of them before the first public release:
possible because no deployed data exists, but a large diff in the most safety-critical code for
no user-visible gain.

#### 4.3.4 Public wire identifiers (not hashed)

| Identifier | Where | Seen by |
|---|---|---|
| WebSocket subprotocols `agents-cloud-terminal-v1`, `agents-cloud-desktop-v1`, `agents-cloud-file-stream-v2` | `internal/httpapi/terminal.go:24`, `internal/desktoprelay/protocol.go:22`, `internal/filestreamrelay/protocol.go:20`, the browser JS, `internal/userclient/streams.go:21` | browsers, API clients |
| Response header `X-Agents-Cloud-Request` (request correlation ID, on every CP response) | `internal/telemetry/correlation.go:25`; `docs/operator/diagnostics.md` and `docs/operator/audit.md` tell users to quote it | browsers, API clients, operators |
| Header `X-Agents-Cloud-Operation` (operation ID, CP → node → helper) | `internal/telemetry/correlation.go:22` | CP ↔ node, node-local |
| Node relay subprotocols `agents-cloud-node-terminal-v1`, `agents-cloud-node-desktop-v1`, `agents-cloud-node-desktop-data-v1`, `agents-cloud-node-file-stream-v2`, `agents-cloud-node-file-data-v2`, `agents-cloud-node-preview-v1`, `agents-cloud-node-preview-data-v1` | `internal/nodeclient/terminal_relay.go:160`, `internal/desktoprelay/protocol.go:20`, `internal/filestreamrelay/protocol.go:18`, `internal/previewrelay/protocol.go:21` | nodes |
| Helper upgrade token `agents-cloud-preview-v1` | `internal/localhelper/preview.go:23` | node-local |
| Session cookie `__Host-agents-cloud` and dev cookie `agents-cloud-dev` | `internal/userclient/client.go:131`, `internal/httpapi/server.go:105`, `internal/httpapi/server.go:115-116` | browsers, API clients |
| OIDC cookie `__Host-agents-cloud-oidc` | `internal/httpapi/oidc.go:20` | browsers |
| Preview cookie `__Host-agents-cloud-preview` | `internal/previewgateway/gateway.go:28` | browsers (on preview hosts) |
| Headers `X-Agents-Cloud-VMM-Exit`, `X-Agents-Cloud-Failure-Cause`, `Agents-Cloud-Relay-Refusals` | `internal/localhelper/vmm_exit.go:17`, `internal/localhelper/checkpoint_resume_diagnostic.go:16`, `internal/noderelay/noderelay.go:141` | node-local and CP ↔ node |
| Node certificate SAN `spiffe://agents-cloud/nodes/<id>` | `internal/enrollment/store.go:298`, `internal/enrollment/rotation.go:110`, `internal/httpapi/request_limits.go:305`, `internal/nodeclient/client.go:807` | operators inspecting certificates; persisted in every issued node certificate |
| Node CA subject `CN=Agents Cloud node CA` | `internal/nodepki/pki.go:129` | operators inspecting certificates; persisted in the CA |
| Postgres custom setting `agents_cloud.audit_head` | `internal/audit/record.go:124` | nobody (transaction-local) |

None of the frozen separators of §4.3.3 crosses the network as a string: they are hashed or
signed on both ends, and only the digest or signature travels.

**Proposal: rename now (R6)**, before any external client exists: `shapebox-terminal-v1`,
`__Host-shapebox`, `__Host-shapebox-preview`, `X-Shapebox-…`, `spiffe://shapebox/nodes/<id>`, `CN=Shapebox node CA`. The browser JS, the user client and the
control plane ship in one release, and the reinstall (Q3) re-enrolls every node, so no
dual-accept is needed. The SPIFFE check is a security check: R6 changes it exactly, with no
"either name" fallback.

**Plain document kinds (post-R8 slice, 10 Dec 2026).** Five more identifiers are read and written
by operators as plain JSON and are not hashed or signed: the node teardown kinds
`agents-cloud-node-teardown-plan`, `-receipt`, `-decision` and `-anchor`, and the diagnostics
bundle format `agents-cloud-diagnostics/v1`. They are now `shapebox-node-teardown-plan`,
`-receipt`, `-decision`, `-anchor` and `shapebox-diagnostics/v1`, with no dual accept (Q3): a
teardown plan, receipt, decision or anchor of the old kind is refused. The hashed separators
`agents-cloud/node-teardown-plan/v1` and `agents-cloud/node-teardown-receipt/v1` stay frozen
(§4.3.3). The wire-identifier guard (`internal/docscheck/wire_identifiers_test.go`) refuses the
old kinds.

### 4.4 Class 4: on-host install surface

Every row below is a reinstall question. Under Q3 (no install carries over) and Q4 (rename the
on-host names), all of them change in one release, R8, with no shims.

| Surface | Today (examples) | Proposed | Where | Notes |
|---|---|---|---|---|
| Node units | `agents-cloud-node.service`, `agents-cloud-helper.service`, `agents-cloud-network.service` | `shapebox-node.service`, `shapebox-helper.service`, `shapebox-network.service` | `internal/serviceinstall/plan.go:28`, `internal/serviceinstall` | The helper unit name is also the delegated cgroup root (`internal/hostruntime/cgroup.go:3`) and appears in `scripts/ci/privileged-transition-guard.sh` |
| CP units | `agents-cloud-control-plane.service`, `-backup.service`, `-backup.timer` | `shapebox-control-plane…` | `packaging/systemd/` | Shipped in the archive (§4.3.2) |
| Node paths | `/opt/agents-cloud-node`, `/etc/agents-cloud-node`, `/var/lib/agents-cloud-node`, `/var/lib/agents-cloud-helper`, `/run/agents-cloud-helper` | `/opt/shapebox-node`, … | `internal/installer`, `internal/serviceinstall`, `internal/hostruntime` | Listed in `docs/security/host-path-inventory.md`; the hostpath guards check them |
| Service paths | `/etc/agents-cloud-services`, `/opt/agents-cloud-services` | `/etc/shapebox-services`, `/opt/shapebox-services` | `internal/serviceinstall`, `internal/installer` | |
| CP paths | `/opt/agents-cloud`, `/etc/agents-cloud`, `/var/lib/agents-cloud-backup`, `/run/agents-cloud` | `/opt/shapebox`, `/etc/shapebox`, … | `packaging/`, compose | |
| Lock and marker files | `/run/agents-cloud-helper-network.lock`, `/run/agents-cloud-fleet-identity.lock`, `.agents-cloud-owner` | `shapebox-…` | the removed inventory-agent installer (INS-44), `internal/hostruntime` | |
| Credentials directory | `/run/credentials/agents-cloud-node.service` | follows the unit name | `internal/nodeclient/credentials.go:9` | Derived by systemd |
| Accounts | `agents-cloud-cp` (61003); helper and runtime accounts are numeric (61001, 61002) | `shapebox-cp` | `packaging/sysusers.d/` | The numeric IDs stay |
| Metrics | about 150 `agents_cloud_*` metric names | `shapebox_*` | `cmd/control-plane/metrics.go:106`, `cmd/node-agent`, `internal/cprecovery` | Plus 3 alert files, their promtool tests, 3 Grafana dashboards, 68 distinct `AgentsCloud*` names (alerts and their anchors) and their runbook anchors (`docs/runbooks/alerts.md`). Done as R7, before R8 |
| Operator env vars | `AGENTS_CLOUD_LOG_FORMAT` (`internal/telemetry/logging.go:15`), `AGENTS_CLOUD_BACKUP_*` passed to the off-site hook (`internal/cprecovery/schedule.go:553`), `AGENTS_CONTROL_PLANE_IMAGE`, `AGENTS_POSTGRES_IMAGE`, `AGENTS_HTTPS_PORT`, `AGENTS_PLATFORM` (compose) | `SHAPEBOX_…` | | The backup hook variables are a contract with operator scripts: rename them now, before anyone writes one |
| DB defaults | compose `POSTGRES_USER`/`POSTGRES_DB` `agents_cloud` | `shapebox` | `packaging/compose.yaml` | The DSN is configuration, so only the defaults change; an existing volume keeps its names |
| Restore scratch DB prefix | `ac_backup_verify_` | keep | `internal/cprecovery/restorecheck.go:113` | Already neutral |
| Network namespaces and links | `ac-persistent-<id>`, `ac-qualification-<id>`, `ac-smoke-*`, veth `acpo…` | **keep** | `internal/hostruntime/network_pool.go:41` | `ac` is an opaque abbreviation, short for the 15-byte interface name limit, and the reboot inventory and fences match on it |
| Host link alias | `agents-cloud:<claim id>` on each pool veth | `shapebox:<claim id>` | `internal/hostruntime/network_pool_linux.go:812` | Seen in `ip link`; the claim checks match on it, so it changes with the rest of R8 |
| CP backup and recovery file formats | `agents-cloud-control-plane-backup-v1`, `-keys-v1`, `-backup-sealed-v1`, `-restore-receipt-v1`/`-v2`, `-custody-identity-v1`, `-backup-verification-v1`, `-backup-status-v1` | **keep** | `internal/cprecovery/backup.go:20`, `internal/cprecovery/keys.go:58` | Version tags inside JSON files, checked on restore; like the §4.3.3 separators they are format identifiers, not names users read. Freeze them with the R1 guard |
| nft tables | the smoke deny probe's table `agents_cloud_probe`; no other product table carries the name (`acpn_…` and the forwarding tables are neutral) | `shapebox_probe` | `internal/hostruntime/network_deny_probe_linux.go` (`denyProbeTable`) | Created and deleted by the helper during the deny probe; renamed in R8. This row first said that no table carried the name |

What a rename release means for an install that does exist (a lab host, or a future operator who
installed a pre-rename build): uninstall with the old release's teardown (`vmctl node teardown`
plan and apply, at that release), then install the new release fresh and re-enroll. R8 does not
teach the new code to find or adopt `agents-cloud-*` units, which keeps the teardown planner's
"exact unit set" checks simple.

**The historical teardown and purge packages.** `internal/m3teardown` and `internal/d03teardown`
call `serviceinstall` functions (`TeardownLayoutOf`, the forwarding drain checks) whose layout
embeds today's names. If R8 renamed those names in place, the in-tree historical tools would
change meaning and their golden tests would fail. R1 therefore gives `serviceinstall` an explicit
frozen legacy layout (`agents-cloud`) that those packages use, before anything is renamed. The
alternative, removing the historical packages from the branch (they stay buildable at their
pinned commits), is cleaner but deletes code the runbooks cite.

### 4.5 Guest-side surface

| Item | Where | Notes |
|---|---|---|
| PTY slice and scope `agents-cloud-pty.slice`, `agents.slice/agents-cloud.slice` | `internal/guestprotocol/pty_cgroup_linux.go:40` | Created by guest-agent at runtime |
| Workspace journal directory `.agents-cloud-file` and temp names `.agents-cloud-<id>.tmp` | `internal/guestprotocol/file_linux.go:156` | **Persisted in user workspaces** and checkpoints |
| `/etc/agents-cloud` in the guest | `internal/guestbootstrap/reset_linux.go:125` | Image layout |
| Guest hostname `ac-<machine id>` | `internal/guestbootstrap/reset_linux.go:152` | Seen by guest users; neutral, keep |
| Banner, network rebind config and image names in the rootfs builders | `scripts/lab/build-linux-rootfs.sh`, `build-desktop-rootfs.sh`, `build-android-rootfs.sh` (62 lines) | Changing them changes the image digests |
| Android test packages `com.agentscloud.*` | lab APK fixtures | Test fixtures only; keep |

Guest users see these names (`ls -a` in the workspace, `systemctl status` in the guest). The
guest-agent names can change in a release; the image builders change the pinned image digests and
need a new image build and a lab boot qualification. **Proposal (HUMAN Q8): rename them at the
next planned image rebuild (R9)**, not in the rename release, unless the owner wants the public
images branded from day one.

### 4.6 Development, test and lab surface

- About 85 test-only env vars (`AGENTS_CLOUD_TEST_DATABASE_URL`, `AGENTS_CLOUD_TEST_S3_*`,
  `AGENTS_CLOUD_KNOWN_DEFECTS`, `AGENTS_CLOUD_UPDATE_GOLDEN`, …) and the guarded test DB name
  `agents_cloud_test` (the recovery tests refuse any other name). The hosted CI workflow and the
  labci runner set them. **Proposal: rename last (R10), after #1001**, in one PR with the
  workflow; contributors see them once the repository is public. **Done in R10:** both prefixes
  (`AGENTS_CLOUD_` and `AGENTS_`) of the test, fixture and child-process variables became
  `SHAPEBOX_` (`SHAPEBOX_TEST_DATABASE_URL`, `SHAPEBOX_KNOWN_DEFECTS`, …), the test database is
  `shapebox_test` and the S3 contract bucket marker `shapebox-test-`, with no dual names (Q3).
  The pinned lab tools and the lab hosts' own database `agents_cloud_test` keep their names
  (`internal/docscheck/test_env_names_test.go` lists them); the operator variables are R8's.
- Lab host names (`agents-cloud-m0-01`, `-m0-02`), the lab root `/opt/agents-cloud-lab`, lab
  container and image names: lab infrastructure, not product. Keep; rename only if the lab is
  rebuilt.

### 4.7 Class 5: external

| Item | Today | Action |
|---|---|---|
| Repository | `github.com/ccycv/agents-cloud`, private | Owner creates the Shape.host org and transfers the repository with its name set to the slug from Q1. GitHub keeps issues, PRs and history and redirects the old URL while no new repository takes the old path. **Done 10 Dec 2026:** `github.com/Shapehost/shapebox`, public |
| PR and blob links | 3,010 `…/agents-cloud/pull/N` links, most in historical reports | Keep in historical docs (the redirect serves them). Rewrite in live docs after the transfer (R11), mechanical. **Done in R11**; the findings register keeps its rows' `/pull/N` links (they redirect), and the product-name guard refuses the old URL everywhere else outside §5 |
| Go module | see §4.1 | No redirect needed |
| Container images | built locally; compose takes the image from `AGENTS_CONTROL_PLANE_IMAGE` | When images are published: `ghcr.io/<org>/shapebox-control-plane`. The Dockerfile source label changes with the repository URL in R11 |
| Domains | none owned for the product; the preview domain (N4) is still open | Owner checks the domains in §9; N4 may now take a Shape.host name |
| `SECURITY.md` reporting URL | names the repository | R11, after the transfer. **Done in R11** |

## 5. What stays (historical)

These keep `agents-cloud` and are never swept: `docs/reports/**` (dated reports and their
evidence), `docs/runbooks/m5-*`, the pinned scripts (`scripts/lab/teardown-*`, `purge-*`,
`test_m5_*`, `scripts/release/verify-bootstrap.py`), the lab teardown and purge packages and
their `testdata` (`internal/m5purge`, `internal/m3purge`, `internal/m3teardown`,
`internal/d03teardown`, `cmd/lab-m5-*`, `cmd/lab-m3-*`, `cmd/lab-d03-teardown`), lab host names,
and the frozen domain separators (§4.3.3). Exception: the Go import path in those packages
changes with the module (§4.1).

R1 adds a residue guard (a docscheck test) that fails on any `agents[-_ ]?cloud` token outside an
allowlist. The allowlist starts as "everything" per class and shrinks with each slice, so a slice
cannot leave stragglers in its own class and the historical set is pinned.

## 6. PR order

Small, reviewable slices on the integration base. Each slice shrinks the residue allowlist for
its class, and each lists the labci runs it needs. Sizes are lines changed.

| # | Slice | Depends on | Size | Tests |
|---|---|---|---|---|
| R0 | This design and the brief entry | — | doc | docscheck |
| R1 | Residue guard with the full allowlist; frozen-domain-separator list; `serviceinstall` legacy layout used by the historical packages | — | ~400 | unit, the m3teardown and d03teardown suites, docscheck |
| R2 | Module path | Q1, Q9 | ~3,700 import lines in ~1,850 files (mechanical) + ~20 guard strings | gofmt/vet, full unit run, all 18 hostruntime groups, PG suites, docscheck, citation re-map |
| R3 | `vmctl` → `shapebox` (directory, usage strings, state directory, docs) | R2 | ~2,400 (mostly docs) | unit, cmd/shapebox integration tests, docscheck |
| R4 | Prose and UI: README, SECURITY, NOTICE (drop the `bothy` sentence), UI title, Dockerfile title label, live docs prose; product-name residue guard | R2 | ~300 | httpapi JS tests, docscheck |
| R5 | Release format 4: product `shapebox`, archive and SBOM names, `share/shapebox/`, domain (Q6), `verify-bootstrap-v4.py` | Q6, R4 | ~250 | release and releasebuild tests, a test-key build and verify dry run |
| R6 | Wire identifiers: subprotocols, cookies, headers, SPIFFE URI, the audit setting | Q3 | ~300 incl. tests and JS | httpapi, userclient, nodeclient, enrollment, localhelper, noderelay suites, PG suites |
| R7 | Metrics, alerts, dashboards, alert runbook anchors | Q2 | ~900 (packaging heavy) | promtool tests, unit |
| R8 | On-host surface: units and their `Description=` lines, paths, accounts and the sysusers GECOS, cgroup root, locks, operator env vars, compose defaults, host-path inventory, guard tables | Q2, Q3, Q4, R1, R7 | ~2,000 incl. tests | full unit, all 18 hostruntime groups, privileged guard, PG suites, serviceinstall root tests, nodeteardown; **a fresh install drill on a lab host** (owner slot). The drill ran on 10 and 11 December 2026 at `1ca5ee0e8` ([report](../reports/r8-fresh-install-drill-2026-12-10.md)): **no old on-host name found** in any sweep (clean host, failed install, after teardown, machine running, after reboot, Compose), only the expected document kinds, frozen tags and guest-side console text. The drill's verdict is still FAIL, for a reason outside the rename: the node agent cannot start under its installed unit (`openat2` under `RestrictSUIDSGID=yes`), so the machine steps ran only with an operator drop-in. The [15 December repeat](../reports/r8-fresh-install-drill-2026-12-15-sixth.md) passed the installed steps on a later candidate. See the R8 notes below. |
| R9 | Guest-side names and image builders, new image pins | Q8, an image rebuild | ~150 + new pins | guestprotocol suites, image build and boot qualification on the lab host |
| R10 | Test env vars and `agents_cloud_test` | #1001 (landed, `a6dd094b`); the coordinator agrees the `.github/` change | ~400 | full CI on the new names; labci runner update. **Done** (R10) |
| R11 | Live-doc links and `SECURITY.md` URL to the new repository, the Dockerfile source label; the product-name guard refuses the old URL. **Done** (10 Dec 2026) | transfer done | ~500 | docscheck |

**R8 notes (10 Dec 2026).**

- **Historical real-host mode.** R8 gave the `serviceinstall` verifiers no legacy variant. It
  retired the in-tree real-host mode of the historical teardown tools: `legacylayout.Check` now
  fails, so the `m3teardown` and `d03teardown` host adapters refuse right after argument parsing,
  before any host action. Their pinned binaries stay buildable at their pinned commits.
- **Pre-service cgroup roots (post-R8 slice).** R8 left three M0-era roots beside the delegated
  one. Two of them, the helper's pre-service smoke and persistent roots, are gone from live code:
  `hostruntime` no longer refuses when they exist and the forwarding drain verifier no longer
  walks them. Nothing that can be installed creates them: a profile must name the delegated root
  to execute, and the one lab script that made the smoke root writes a profile the helper
  refuses. The third, the cgroup parent of the M0 lab tools, **stays** in the drain verifier
  (`labM0CgroupRoot` in `internal/serviceinstall/forwarding_teardown.go`). It is a lab-tool
  name, not a product name: `scripts/lab/boot_timing.py`, `boot_smoke.py`, `checkpoint_smoke.py`
  and `checkpoint_cycles.py` run jailed VMs in its children, and the boot-timing tool is planned
  for LW7 and LW18 on hosts that carry a product install
  ([M0 baseline tools](../runbooks/m0-baseline-measurement-tools.md)). While such a VM runs, the
  verifier refuses forwarding recovery, and that refusal is kept. The on-host guard allows the
  name in exactly three files (the constant, the test that pins the roots, the lab runbook).
  **Follow-up:** rename the root together with those lab scripts in a later lab-tooling slice.
  The frozen layout (`internal/legacylayout`) keeps all three constants.
- **Fresh install drill.** The checklist is
  [R8 fresh install drill](../runbooks/r8-fresh-install-drill.md). On 15 December
  the [sixth Paris run](../reports/r8-fresh-install-drill-2026-12-15-sixth.md)
  at `9545c0926` passed through step 11, including workload renewal,
  stop, deletion, automatic reboot recovery, teardown and reinstall.
  The four sweeps had no residual matches. One journal line matched the
  frozen backup family, but the exact subtype was lost. Native AMD64
  Compose passed separately at the same revision. The run did not
  test migration from an earlier installation layout.
- **Pinned lab tests that now fail by design.** Two pinned lab tests read the working tree and
  cannot be edited without moving pinned rows. No CI job and no docscheck test runs either.
  - `scripts/lab/test_m5_lab02_install.py` (G3) fails one test on the renamed service release
    root. `G3_SOURCE_DRIFT` in `scripts/lab/test_release_n_install_pins.py` allow-lists exactly
    that test ([release-N install tooling](../runbooks/release-n-lab02-install-tooling.md)).
  - `scripts/lab/test_m3_lab02_install.py` (the pinned M3 record) has no allow-list. Its
    `NodeTests.test_pins_are_the_fresh_cycle_inputs` errors with `FileNotFoundError`, because it
    opens `packaging/systemd/agents-cloud-control-plane.service` by name. The other 49 tests
    pass. Run it at its pinned commit to reproduce the recorded result.

R2 goes first, as asked. Q1 has fixed the path (`github.com/shapehost/shapebox`); R2 waits only
for the owner's Q9 checks, because a clearance problem found after R2 would change the module path
twice, the one cost this plan can avoid. R1 can land before Q1. R5–R7 are independent of each other. R8 is
the only slice that needs a lab slot (and the lab host is dual-boot: the owner agrees the window
first).

The plan was to make the repository public only after R2–R8 and R11 had landed, the transfer was
done, and the G2 secrets scan had been re-run on the final history. **Order changed (owner, 10 Dec
2026):** the owner chose to go public before R8–R10. R1–R7 had landed (#1005, #1011, #1016,
#1019, #1020, #1021, #1018); the G2 scan was re-run over all refs before publishing (no secret
found); the repository was transferred and made public on 10 Dec 2026; R11 followed. R8–R10
land on the public repository, so the on-host names, guest-side names and test variables keep
`agents-cloud` in the published tree until then.

## 7. Risks

- **A missed on-host name splits the install.** A unit renamed in `serviceinstall` but not in
  the cgroup root, a guard table or the teardown planner fails at install or, worse, at teardown.
  Mitigation: R8 is one PR, guarded by the residue test, the host-path inventory guard and a real
  fresh install and teardown on a lab host.
- **Historical tools change meaning.** Without R1's legacy layout, R8 would silently retarget the
  historical teardown tools to `shapebox-*` names.
- **Signed format drift.** A blind `sed` over the tree would change the 152 frozen domain
  separators and break every golden digest. R1's guard stops that; sweeps must use the allowlist,
  not a global replace.
- **Citation and guard drift.** Large moves (R2, R3) shift cited lines and guarded file names.
  Each runs `doc_citations.py` and the hostruntime guard pattern.
- **Name collisions.** A `shapebox` command already on `PATH`, a distribution package of that
  name, or a trademark conflict with "Shapebox" or "ShapeBox" would force a second rename. §9 asks
  the owner to check before R2 (Q9).
- **Old links.** The GitHub redirect breaks if anyone later creates a repository at
  `ccycv/agents-cloud`. Historical reports rely on it. Accepted: they are records, and the PR
  numbers stay valid in the new repository.

## 8. Owner questions (HUMAN)

Also listed in the [decisions brief](../decisions-brief.md#shapebox-rename-7-dec). The owner
answered Q1–Q8 on 7 Dec 2026; each answer is quoted verbatim, with what it decides. The first
answers to Q1, Q2 and Q4 named Shape Kiln; the owner's name change the same day (quoted in the
Summary) replaced them, and the answers below are the current ones.

1. **Q1. Organisation, repository and module path.** First answer: "github.com/shapehost/shape-kiln".
   Changed to: "Shapebox / shapehost/shapebox". Organisation `shapehost`, repository `shapebox`,
   module path `github.com/shapehost/shapebox` = the GitHub path (no vanity domain).
2. **Q2. On-host prefix.** First answer (with Q4): "Rename to kiln (Recommended)". Changed to:
   "shapebox (Recommended)", for the CLI and the prefix. `shapebox`:
   `shapebox-node.service`, `/opt/shapebox-node`, `SHAPEBOX_*`, `shapebox_*` metrics, account `shapebox-cp`.
3. **Q3. No install carries over.** Answer: "Yes, reinstall (Recommended)". The rename release
   is a fresh reinstall for nodes and the control plane (INS-01 Q7): no compatibility shims, no
   dual names, no migration.
4. **Q4. Rename the on-host names, or keep them as invisible internal names.** Answer (with Q2):
   rename, first as "Rename to kiln (Recommended)", now with the `shapebox` prefix.
5. **Q5. Signed-format domain separators.** Answer (Q5–Q8 together): "Accept all (Recommended)".
   Freeze the 119 internal `agents-cloud/<name>/vN` identifiers (121 once #995's two landed) with a guard; new formats use
   `shapebox/<name>/vN`. The guard also lists the other hashed separators of §4.3.3, which the same
   reasoning covers.
6. **Q6. Release manifest.** "Accept all (Recommended)": manifest format 4 changes the product
   (`shapebox`) and the signature domain (`shapebox/release-manifest/v1`) together, with a new
   bootstrap verifier.
7. **Q7. Daemon binary names.** "Accept all (Recommended)": the daemons keep their names; only
   `vmctl` becomes `shapebox`.
8. **Q8. Guest-visible names.** "Accept all (Recommended)": rename them at the next planned image
   rebuild (R9).
9. **Q9. Name clearance before R2.** **Done.** The owner confirmed the trademark and name
   clearance on 9 Dec 2026. The repository was transferred to `Shapehost/shapebox` and made public
   on 10 Dec 2026.

## 9. Owner actions

- Create (or confirm) the GitHub organisation `shapehost`; reserve the repository name `shapebox` (Q1).
- Trademark search for "Shapebox" (and the `shapebox` CLI) in the software classes; check existing
  projects and packages called shapebox.
- Domains: the owner will not use a Shape Kiln domain. Decide whether the product gets a
  Shape.host subdomain (for docs, a vanity module path,
  or the N4 preview domain) and register it.
- Transfer `ccycv/agents-cloud` into the organisation after R2 (any time before going public);
  re-enable branch protection and private vulnerability reporting on the new repository (G1, G5),
  and re-point the self-hosted runners from #1001. **Done 10 Dec 2026** (transfer, public,
  private vulnerability reporting on, fork pull request approval for all external contributors;
  CI on GitHub-hosted runners, [docs/ci.md](../ci.md#public-repository)). Branch protection is
  still off.
- Q1–Q8 are answered (7 Dec 2026) and recorded in the brief (G6). Q9 is done (9 Dec 2026).
