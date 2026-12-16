# Inventory-agent unit runs as root (design, INS-44)

<!-- citations pinned at 8c11f992 -->

Status: **Accepted and implemented.** The owner chose Option B on 2026-12-11: remove
`--plan-for-apply` and `--apply-plan` in the next release, with no deprecation period.
§6 records what the implementation did, including where it differs from §3.

Base: `codex/network-retention-integration` at `8c11f992`. Every `path:line` citation is
against that commit, so it names code as it was before the removal.

Finding: [INS-44](../security/findings-register.md#ins-44) (high, pre-existing; fixed by this change). The
unit that `shapebox node install --apply-plan` installs runs `node-agent run` as `User=root`
(`internal/installer/service.go:52`), with `NoNewPrivileges=yes`
(`internal/installer/service.go:61`) and an empty `CapabilityBoundingSet=`
(`internal/installer/service.go:77`). systemd authorises callers by UID, not by capability,
so a compromised agent can start a unit with UID 0 and every capability. The split-service
agent (`shapebox node service-apply`) runs as UID/GID 61002
(`internal/serviceinstall/units.go:21`) and is not affected. The register's next action is
"run the inventory agent as a dedicated non-root account, or retire the `--apply-plan`
inventory path in favour of the split-service installation".

## 1. Who uses the `--apply-plan` path today

The path has two `shapebox node install` modes: `--plan-for-apply` writes a version-2 apply
plan, and `--apply-plan` applies it (`cmd/shapebox/install.go:20`,
`cmd/shapebox/install.go:42`). `--preflight` and the informational `--plan` (version 1) are
shared with the split-service installation and are not part of this question.

| Place | Uses `--plan-for-apply` / `--apply-plan`? |
| --- | --- |
| Operator docs | Listed as "Inventory agent only (earlier)" next to "Split services (current)" (`docs/operator/install.md:195`). `docs/node-installer-apply.md` describes it as "this increment" and says production deployment needs its own authorised scope. `docs/operator/upgrade.md` and `docs/operator/uninstall.md` mention it only to say it has no upgrade or uninstall. `docs/design/node-service-upgrade.md` puts it out of scope. |
| Runbooks | None. The supported fresh install is [`service-install.md`](../runbooks/service-install.md) (split services). |
| Supported versions, README, release notes | Not mentioned as a supported install flow. |
| Lab scripts | Only `scripts/lab/installer_apply_smoke.py` (`scripts/lab/installer_apply_smoke.py:173`, `scripts/lab/installer_apply_smoke.py:176`), the M1 isolated smoke. Its one recorded run is `installer-apply-715655bcc353` on 2026-11-06 ([report](../reports/m1-installer-apply-2026-11-06.md)). Several fixtures read a file called `apply-plan.json` (for example `scripts/lab/cold_recovery_fixture.py:37`), but that is the **split-service** plan: `service_split_smoke.py` writes `service-plan` output under that name (`scripts/lab/service_split_smoke.py:970`). |
| M3 / M5 lab installs | Split services only: the lab02 tools run `service-plan` and `service-apply` (`scripts/lab/m3_lab02_install.py:646`, `scripts/lab/m5_lab02_install.py:1221`). The M1 memory-policy run called "inventory-only" was a `service-split` run. |
| R8 fresh-install drill (2026-12-10) | `service-apply` only. The [report](../reports/r8-fresh-install-drill-2026-12-10.md) cites the inventory unit only because it shared the INS-42 `RestrictSUIDSGID=` line. |
| Hosted CI | Only the Go unit tests in `internal/installer` and `cmd/shapebox`, plus the INS-42 static and real-systemd unit tests in `internal/serviceinstall`, which render the inventory unit next to the split units. No CI job installs with it. |
| Evidence | The M1-04 row of the [M1 exit-gate audit](../reports/m1-exit-gate-audit-2026-11-30.md) cites the 2026-11-06 report together with the split-service report. M3/M4/M5 source manifests list `installer_apply_smoke.py` by hash because they hash the whole tree, not because those runs used it. |

Before removal, both front ends used `installer.BuildApplyPlan`. The current
`serviceinstall.BuildPlan` uses `installer.PinNodeInputs` to validate the pinned
agent, node configuration and CAs without rendering an inventory unit
(`internal/serviceinstall/plan.go:155`). Both front ends targeted `shapebox-node.service` at the same path, so they cannot coexist.
`service-apply` refuses a host that has inventory-agent paths
(`internal/serviceinstall/apply.go:183`). The typed node teardown also refuses them as
`legacy_installation_path` (`internal/nodeteardown/planner_linux.go:595`). No teardown
supports an inventory-agent install.

**Conclusion.** No supported install flow, runbook, lab track or CI job depends on
`--apply-plan`. It is documented as the earlier front end and never as production-supported.
Its only users are the M1 smoke and its own tests.

## 2. Prototype: what UID 0 without capabilities can do (systemd 255 and 257)

Method: on the lab host, three disposable `--privileged --cgroupns=private` containers ran
systemd as PID 1: Ubuntu 24.04 (systemd 255.4-1ubuntu8.19), twice (once with Docker's
`/run` tmpfs, once with systemd mounting `/run` itself), and Debian trixie
(systemd 257.13). They were removed afterwards. A probe ran as a transient service with the
inventory unit's `[Service]` sandbox (`User=root`, `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `ProtectHome=`, `PrivateTmp=`, `PrivateDevices=`, the four
`ProtectKernel*`/`ProtectControlGroups=` lines, `LockPersonality=`,
`MemoryDenyWriteExecute=`, `CapabilityBoundingSet=`, `AmbientCapabilities=`,
`ReadWritePaths=`, and `NoExecPaths=/` and the per-mount list, with `ExecPaths=/usr`
standing in for the agent binary so the probe interpreter could run). The probe opened each
socket directly and sent a raw D-Bus `StartUnit` of a marker unit that records its own
`CapEff`. That is the call compromised agent code would make, with no `exec`. The probe
also tried file and process operations. Inside the probe: UID 0, `CapEff` and `CapBnd` 0,
`NoNewPrivs` 1. Results were the same on 255 and 257:

| Unit variant (base = inventory sandbox) | `/run/systemd/private` | `/run/dbus/system_bus_socket` | `/proc/1/root/...` sockets |
| --- | --- | --- | --- |
| base (`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`) | **escape**: started unit has `CapEff 000001ffffffffff` | **escape**: same | refused (`EACCES`) |
| + `InaccessiblePaths=/run/systemd/private` | refused | **escape** | refused |
| + `InaccessiblePaths=` both sockets | refused | refused | refused |
| + both, `ProtectProc=invisible`, `ProcSubset=pid` | refused | refused | refused |
| `RestrictAddressFamilies=AF_INET AF_INET6` (no `AF_UNIX`) | refused (`EAFNOSUPPORT`) | refused | refused |

Other results for every variant:

- **`/run` is writable** despite `ProtectSystem=strict`. `MountAPIVFS=yes`, which
  `ProtectKernelTunables=yes` and `ProtectControlGroups=yes` imply (both units set them:
  `internal/installer/service.go:66`, `internal/installer/service.go:69`,
  `internal/serviceinstall/units.go:41`), keeps `/run` and `/run/lock` read-write in the
  unit's namespace. `strict` alone, or `strict` with any other line of the unit, leaves
  them read-only. A tmpfs the test mounted elsewhere stayed read-only. `MountAPIVFS=no`
  does not override it, and `ReadOnlyPaths=/run` closes it. Even with both sockets hidden
  and no `AF_UNIX`, the root agent wrote `/run/systemd/system/<x>.service`. After the next
  `systemctl daemon-reload`, which any package install triggers, that unit ran with full
  capabilities. Other root-read `/run` drop-in directories (for example udev rules) are the
  same kind of path. This was seen only in containers, but the cause is a systemd
  mount-table rule, not the container: the test was repeated with a systemd-mounted `/run`
  with the same result. A connect to a Unix socket on a read-only `/run` still works, so
  `ReadOnlyPaths=/run` would not break the split agent's helper socket.
- Read `/etc/shadow` (root 0640): **allowed**. Root owns it, so the owner bits apply and no
  capability is needed. The same holds for every root-owned 0600 file, such as SSH host
  keys, `/etc/shapebox-services/*` credentials on a host that has both front ends' inputs,
  or control-plane keys on a shared host.
- `kill` and writing `oom_score_adj` of another root service: **allowed** (same UID).
- `/proc/<pid>/environ` and `/proc/1/root` of other root processes: refused.

The reviewer's original reproduction (`systemd-run` from the unit sandbox, see the register
row) is the first row. The new facts are that hiding the private socket alone is not
enough, and that `/run` gives a socket-free way to root.

## 3. Options

### Option A: run the inventory agent as a non-root account

What the agent needs on this path, and what would change:

- **Inputs.** Today apply copies the node configuration, both CAs and the enrollment token
  to `/etc/shapebox-node/` as root 0600 (`internal/installer/apply.go:374`), and the agent
  reads them as root. As UID 61002 it cannot. They would move to `LoadCredential=`, as in
  the split unit (`internal/serviceinstall/units.go:24`), with the installed `node.json`
  rewritten to `/run/credentials/shapebox-node.service/...`.
- **State.** `DATA` must stay root 0700 (INS-42 boundary), so UID 61002 cannot traverse to
  `DATA/node-agent`. That needs the split design: a 61002-owned state directory
  bind-mounted to a reserved empty `/var/lib/shapebox-node` (`BindPaths=`,
  `internal/serviceinstall/units.go:28`), with apply reserving that target and refusing an
  existing one.
- **Account.** UID/GID 61002 provisioned by the operator, and verified at plan and apply
  time (`internal/serviceinstall/account.go:64`).
- **Capabilities.** None, as today. The agent's `run` command needs no privilege on this
  path: it has no helper socket, runtime or publication.
- **Configuration fields.** As root, the agent can read any path the operator's node
  configuration names, such as `publication_backend_file`, `metrics_filesystems` or a
  `helper_socket`. As 61002 those fail at run time. Plan time would have to refuse the
  fields this path does not install.

**Difference from the split-service agent.** Nothing material. The result is the split
`shapebox-node.service` without `Requires=shapebox-helper.service`
(`internal/serviceinstall/units.go:16`) and without the helper socket
(`internal/serviceinstall/apply.go:342`). Option A therefore builds a second copy of the
split node unit and its apply steps (credentials, bind target, account, chown), in a
different package with its own journal and plan format. Each later hardening change would
need making twice, as INS-37 and INS-42 already did.

**Migration.** A new unit template invalidates every earlier apply plan (unit digest), as
INS-37 and INS-42 did. Existing inventory installs keep root-owned state under
`DATA/node-agent`. The rename (D-03) is already a fresh reinstall with no shims or install
migrations, and nothing tears down an inventory install (§1). So an operator would remove
the old install by hand and reinstall either way, which is the same cost as switching to
`service-apply`.

**Effort.** About 2–3 days, plus a real-systemd run on 255 and 257, plus a lab smoke,
plus the ongoing cost of two node units.

### Option B: retire the inventory apply path

**Remove** (one PR, mostly deletions, roughly 1,000–1,500 lines):

- CLI: the `--plan-for-apply` and `--apply-plan` modes of `shapebox node install`. Keep
  `--preflight` and `--plan`, which the split path and its docs use. A removed flag
  returns a fixed error that names the replacement, `shapebox node service-plan` /
  `service-apply`, and links `docs/runbooks/service-install.md`. It is not an "unknown
  flag" error. `cmd/shapebox/install_test.go` asserts that error.
- `internal/installer`: `Apply` and its engine and journal (`apply.go`, `apply_linux.go`,
  `apply_other.go`), `ReadApplyPlan`/`WriteApplyPlan`, `NodeUnit`, `SystemdRunner`, and the
  `NodeUnitPath`/`NodeReleaseRoot`/`NodeConfigPath` constants, with their tests
  (`apply_test.go`, `revocation_unit_test.go`, and the apply parts of
  `data_boundary_linux_test.go`; the preflight `storage.data_boundary` check stays,
  because `service-plan` uses it).
- Shared code: split `installer.BuildApplyPlan` into the input pinning that `serviceinstall`
  uses (agent, node configuration, CAs) and drop the unit render. The split plan reads only
  those fields, so **split plans and their digests do not change**. Test this with an
  earlier split plan fixture.
- `internal/serviceinstall` INS-42 tests: drop the inventory-unit cases from the static
  unit test and the real-systemd tests. The static test's explicit unit list must still
  fail on an unlisted unit.
- `internal/docscheck`: the on-host-names and test-env-names entries for the deleted files
  (`internal/docscheck/test_env_names_test.go:84`).
- Lab: delete `scripts/lab/installer_apply_smoke.py`.

**Keep.** `service-apply` and the typed teardown keep refusing inventory-agent paths. They
protect a host that still has an old inventory install. Rename that reason in the messages
to "retired inventory-agent installation".

**Docs.** Replace `docs/node-installer-apply.md` with a short retirement note: what it was,
the release that removes it, how to recognise an old install, and to reinstall with
`service-apply` after removing it by hand. Update the front-end table in
`docs/operator/install.md` and the mentions in `upgrade.md`, `uninstall.md` and
`node-service-upgrade.md`. In the register, close INS-44 as "fixed (path removed)" and
re-map the INS-42 row's `internal/installer/service.go` citations. INS-42's inventory
wording becomes history.

**Historical and frozen artefacts.** Dated reports and their evidence keep their text and
citations. docscheck exempts dated docs from citation checks. The M3/M4/M5 source manifests
record the trees those runs used. A deleted `installer_apply_smoke.py` does not change
them, and reproducing such a run already requires its pinned commit. No frozen M5 file
(`docs/runbooks/m5-*`, `scripts/lab/teardown-*`, `purge-*`, `test_m5_*`,
`verify-bootstrap.py`) references the inventory path, so none changes. The M1-04 audit row
stays as written: it also rests on the split-service report.

**User-facing deprecation.** There is no supported production use and the rename already
forces a reinstall, so remove the path outright, with no warning-only release. The release
notes and `known-gaps.md` say: "`shapebox node install --plan-for-apply/--apply-plan` is
removed. Use `service-plan`/`service-apply`. An existing inventory-agent install is not
migrated. Remove it by hand and reinstall." Because both front ends share
`shapebox-node.service`, an operator removes the old unit before running `service-apply`,
which already refuses otherwise.

**Effort.** About 1 day plus one review round. It also removes the second node unit that
every later hardening change would need.

### Option C: keep root, block the systemd and D-Bus sockets (defence in depth only)

Measured on 255 and 257 (§2):

- `InaccessiblePaths=/run/systemd/private` alone **does not help**. As root the agent asks
  the D-Bus system bus instead. systemd accepts a caller there whose UID equals its own, so
  the call works without any capability. polkit was not installed in the test containers
  and is not consulted for that case.
- Hiding both `/run/systemd/private` and `/run/dbus/system_bus_socket`, or
  `RestrictAddressFamilies=AF_INET AF_INET6` without `AF_UNIX`, blocks both sockets. The
  `/proc/1/root` route was refused in every variant. Dropping `AF_UNIX` is the broader
  block: it also covers other root daemons' sockets (path or abstract, such as container
  runtimes or snapd) that an inventory of `InaccessiblePaths=` would miss. It still has to
  be checked against the real agent (journald stdout is an inherited descriptor, and the
  static Go resolver uses UDP/TCP).
- `IPAddressDeny=` and BPF socket filters (`SocketBind*`) act on IP traffic and binding.
  They cannot stop a Unix `connect()`.
- **Still root after all of that:** `/run` is writable through `MountAPIVFS=` (closed only
  by also adding `ReadOnlyPaths=/run`). Every root-owned 0600 file is readable, such as
  `/etc/shadow`, SSH host keys and other services' credentials. The agent can kill any
  root service or raise its OOM score. Any root daemon on loopback IP is reachable. Each of
  these needs its own rule, and nothing proves the list is complete. A non-root UID closes
  all of them at once.

Option C is therefore not a fix for INS-44. It is defence in depth for an install that
stays root.

## 4. Related observation outside INS-44

The `/run` result also applies to the split-service node unit, which sets
`ProtectKernelTunables=yes` and `ProtectSystem=strict` (`internal/serviceinstall/units.go:41`).
As UID 61002 the agent can only write where 61002 may write, such as a world-writable
`/run/lock`, so it cannot reach root that way. But docs and unit comments say `ProtectSystem=strict`
makes "most of the file system" read-only, and `/run` is not an API file system.
`ReadOnlyPaths=/run` (plus an explicit `ReadWritePaths=` if anything needs it) would make
that true. A Unix-socket connect on a read-only mount still works, as §2 measured. This
needs its own register row and a real-systemd test. It is not part of this decision.

## 5. Recommendation and the owner decision

**Recommend Option B: retire `--plan-for-apply` and `--apply-plan`.** Nothing supported
depends on them (§1). Option A would rebuild the split node unit a second time and gains
nothing over `service-apply`. Option C leaves the agent root (§3). The INS-44 docs already
say "prefer the split-service installation" (`docs/node-installer-apply.md:25`).

Effort: about 1 day of implementation plus one review round, one PR, net deletion. Add no
interim Option C hardening: it would mean a unit-template change (invalidating every
inventory plan) on a path about to be removed.

**Owner decision needed (one question):** Can `shapebox node install --plan-for-apply` and
`--apply-plan` be removed outright in the next release, with no deprecation period? An
existing inventory-agent install would be removed by hand and reinstalled with
`service-plan`/`service-apply`, as the rename already requires. If the answer is no (an
operator still needs an inventory-only node without the helper), choose Option A, and say
whether that node may still require the helper unit (which would reduce A to
"`service-apply` with the helper optional").

## 6. Implementation (Option B)

Owner decision, 2026-12-11: Option B, removed outright in the next release with no
deprecation period. An existing inventory-agent installation is removed by hand and
reinstalled with `service-plan`/`service-apply`. The implementation is in the same PR
as this design.

- **CLI.** `shapebox node install --plan-for-apply` and `--apply-plan`, in every spelling
  the flag package accepts, return one fixed error before any configuration is read. It
  names `shapebox node service-plan` / `service-apply` and the split-service runbook.
  `--preflight` and `--plan` are unchanged.
- **Removed code.** The inventory-agent apply engine and journal, the version-2 apply
  plan, the root `shapebox-node.service` template (`NodeUnit`), `SystemdRunner`, their
  constants and tests, and the apply-time DATA boundary re-check. The preflight
  `storage.data_boundary` finding stays.
- **Split of `BuildApplyPlan`.** `installer.PinNodeInputs` returns exactly the fields
  `serviceinstall.BuildPlan` read (normalized configuration, node-agent pin, node
  configuration and CA pins), with the same checks and the same error text, and renders
  no unit. A transitional test, run on the commit before the removal, compared the two
  field by field on real files and their refusals. The split-service golden tests (plan
  bytes and digests of the retirement-policy, OOM-policy, INS-42 and M5 delivery
  fixtures) pass unchanged on the removal commit.
- **INS-42 tests.** The static and real-systemd tests lose the inventory unit. The static
  test still fails on a unit whose binary is not in its explicit list.
- **Kept refusals.** `service-apply` and the typed teardown keep refusing the old
  inventory-agent paths, so a host that still has an old installation is protected. The
  messages were not renamed: the refusal text is part of recorded evidence and operator
  docs, and the removed-workflow doc explains it.
- **Differs from §3: the M1 smoke stays.** `scripts/lab/installer_apply_smoke.py` is kept
  unchanged as the M1 record's script, not deleted: it is a pinned historical lab script.
  It needs a `shapebox` from before the removal, like any historical run.
- **Docs.** `docs/node-installer-apply.md` is now the removal note (how to recognise and
  remove an old installation). Install, upgrade, uninstall, preflight and known-gaps say
  the path is removed.
- **§4, `/run`.** Fixed in the same PR as its own register row, INS-45: the split-service
  node unit sets `ReadOnlyPaths=/run`. A real-systemd test (255 with Docker's and with
  systemd's own `/run`, and 257) shows every `/run` mount read-only for the agent, the
  helper socket connect and the credentials still working, and the unit without the
  line leaving `/run` writable. That fixture needs a shared root mount
  (`mount --make-rshared /`, as on a host), or systemd sets up no credentials directory
  at all. On 257 the binfmt_misc automount point shows read-write without `noexec` in
  every unit namespace, with or without the new line; the INS-42 writable-mount probe
  now skips autofs trigger points, which hold no files.

