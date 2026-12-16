# Shapebox

Shapebox is a self-hosted, open-source orchestrator for
[Firecracker](https://github.com/firecracker-microvm/firecracker) microVMs. An
operator runs a control plane (HTTP API, PostgreSQL metadata and a web dashboard)
and enrolls dedicated Linux KVM servers as compute nodes. Users of a project then
create Linux machines on those nodes and use them through the dashboard (browser
terminal, file transfer and desktop) or the `shapebox` command-line tool. The
source also covers disk snapshots and forks, publication of disk snapshots to
S3-compatible object storage, suspend and resume through local RAM checkpoints, and
Android guests. These parts are at different stages; see [Status](#status).

What it does not do: it does not install an operating system on a server (the
node installer turns an existing Ubuntu host that passes preflight into a node), it
does not depend on Kubernetes or a paid cloud service, and it does not offer live
migration, GPU passthrough or Windows guests. Firecracker itself is upstream and
unmodified. The architectural baseline is the
[implementation plan](firecracker-orchestrator-implementation-plan.md); design
notes for each subsystem are in [docs/architecture](docs/architecture/) and
[docs/design](docs/design/).

## Status

**Pre-release. Not production-ready.**

- The work is organised in eight milestones, M0 (risky Firecracker primitives) to
  M7 (multi-tenant beta hardening). **None of the eight milestone exit gates is
  closed.** The [implementation tracker](docs/implementation-tracker.md) has the
  milestone dashboard, a rough per-milestone implementation estimate (which is not
  gate progress) and the evidence for each task. The
  [milestone execution order](docs/runbooks/milestone-execution-order.md) lists the
  [remaining full-scope gates](docs/runbooks/milestone-execution-order.md#remaining-full-scope-gates).
- Firecracker runtime evidence so far comes from lab VMs on a single parent
  machine. There is
  no independent second host yet, and the two-host compatibility matrix is open
  ([supported versions](docs/supported-versions.md)).
- The M5 (suspend/resume) lab track, execution-order step 5, is complete; the M5
  milestone's other gates remain open. Android support (M6) is prepared in source
  and locally tested, without managed end-to-end acceptance.
- There is no production release. Only disposable test keys have signed builds
  so far ([SECURITY.md](SECURITY.md)). Every install is a fresh
  install: there is no upgrade, rollback or uninstall procedure.
- The security review is the maintainer's own review, not an independent one.
  The control plane has no high availability.
- Local snapshots, published disks and local RAM checkpoints are unencrypted
  at rest. **Remote suspend is disabled.** Before any real guest memory can
  be uploaded, the deployment must verify encryption on the source node and
  [key management independent of storage](docs/operator/snapshot-storage-trust-statement.md#planned-before-ga).

[Known operator gaps](docs/operator/known-gaps.md) lists every operator capability
that is missing in source, and the accepted beta limitations.

## Components

The binaries under [`cmd/`](cmd/). The first five ship in a signed release archive
(linux/amd64).

| Binary | Ships | What it is |
| --- | --- | --- |
| `control-plane` | yes | The control plane: authenticated HTTP API and embedded web dashboard, projects, machines, scheduling, node enrollment and the node certificate issuer, terminal/desktop/file relays. Stores its state in PostgreSQL. |
| `control-plane-recovery` | yes | Backup, verification and restore of a whole control-plane installation ([backup and restore](docs/operator/backup-restore.md)). |
| `node-agent` | yes | Runs on each compute node as an unprivileged service: enrollment, heartbeats, inventory and relays to guests. `node-agent helper` runs the same binary as the **root helper**, a separate root service that launches Firecracker through the jailer and owns host resources. |
| `guest-agent` | yes | Runs inside a guest; the host reaches it over vsock for exec, files, terminals, desktop and preview services. |
| `shapebox` | yes | The operator and user CLI: release verification, node installation, control-plane bootstrap and key setup, database migration, audit verification, diagnostics, and `shapebox user …`, the client for the control-plane API. |
| `release-build` | no | Builds and signs a release archive from a clean checkout ([signed release archives](docs/signed-release-archives.md)). |
| `guest-bootstrap` | no | The guest image's initramfs PID 1. |
| `dev-compose-init` | no | One-shot initializer for the development Compose bundle ([Compose](docs/control-plane-compose.md)). |
| `soak-harness` | no | Load and leak test driver for a control-plane API ([soak](docs/runbooks/soak.md)). |
| `android-acceptance` | no | Managed Android acceptance runner ([runbook](docs/runbooks/android-managed-acceptance.md)). |
| `reboot-inventory-inspect` | no | Read-only diagnostic of a node's reboot inventory. |

The `lab-*` commands are one-off lab tools, several of them pinned to specific
lab hosts. They are not product procedures and are not in the release archive.

## Requirements

The [beta policy](docs/supported-versions.md#beta-release-policy) covers one Linux
distribution and kernel pair, still awaiting selection and qualification.
The node installer's preflight refuses a host that misses the
OS, KVM, cgroup v2 or XFS requirements
([preflight statuses](docs/operator/install.md#preflight-statuses)).

| Component | Pin |
| --- | --- |
| Host OS | Ubuntu Server 24.04 LTS, amd64 (x86_64), with systemd and a synchronized clock |
| Virtualization | Intel VT-x or AMD-V with a working `/dev/kvm` |
| cgroups | cgroup v2 |
| Data storage | An existing XFS filesystem with reflink, explicitly selected; the installer never formats, mounts or partitions storage |
| Firecracker and jailer | v1.16.0, x86_64 |
| Release target | linux/amd64 only |

For the control plane: PostgreSQL 16 (16.15 is the qualified version). For
building: Go 1.27.3 (`go.mod`).

The pins describe what was qualified in lab VMs for bounded capabilities. Other
host OS releases, kernels and Firecracker versions are unsupported until a
qualification report adds them. See [prerequisites](docs/prerequisites.md) for the
full readiness checklist.

## Quick start for development

```sh
git clone https://github.com/Shapehost/shapebox.git
cd shapebox
git checkout codex/network-retention-integration   # the integration branch
export GOTOOLCHAIN=local   # use the installed Go 1.27.3; never download another
go version                 # go1.27.3
go build ./...
go vet ./...
go test ./internal/docscheck   # documentation consistency checks
```

Unit tests, with the package set of the CI `unit` job:

```sh
go test -count=1 $(go list ./... | grep -vE '/internal/(hostruntime|checkpoint|nodeclient)$')
go test ./internal/checkpoint   # slow; CI gives it a job of its own
```

`internal/nodeclient` is fsync-bound and needs a tmpfs `TMPDIR`
([nodeclient test environment](docs/testing/nodeclient-test-environment.md)).
`internal/hostruntime` needs root, a protected tmpfs `TMPDIR` and
`/etc/machine-id`; CI runs only its source guards
([hostruntime test environment](docs/testing/hostruntime-test-environment.md)).
Tests that miss a precondition (root, a tool, a database) skip themselves, and a
skipped test is not evidence.

**PostgreSQL-backed tests** use the `integration` build tag and a disposable
PostgreSQL 16 database. Start a throwaway server, point the test-database
environment variable named in the [development guide](docs/development.md) at it,
then run, for example:

```sh
go test -tags integration -count=1 ./migrations ./internal/operations
```

The tests create and drop their own random schemas. Never point them at a shared
or production database. Without the variable they skip. [CI](docs/ci.md) lists
every PostgreSQL job and the packages it covers.

**macOS.** A Mac checkout is for editing and source checks. `go build ./...` and
`go vet ./...` pass with `GOOS=darwin`, but CI does not check that, and many
packages are Linux-only at run time. KVM, Firecracker, guests, the root helper and
installed-host tests need a Linux KVM host. CI runs every test on Linux.

## Installing

> Pre-release: there is no production release, and every path below is a fresh
> install. Read [known gaps](docs/operator/known-gaps.md) before planning a
> deployment. The [operator documentation](docs/operator/README.md) is the full
> guide; this section shows the shape of it.

1. **Verify the signed release** ([install §1](docs/operator/install.md#1-verify-the-signed-release)).
   Get the publisher key through an independent authenticated channel. Replace
   the example version and paths below. Use canonical absolute paths under a
   [protected directory](docs/signed-release-archives.md#independent-verifier-bootstrap-helper).
   Run the helper from a trusted checkout before executing the companion.

   ```sh
   version=v1.2.3
   base="/PROTECTED/shapebox-$version-linux-amd64"
   key=/PROTECTED/publisher.pem
   python3 /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap-v4.py --openssl /usr/bin/openssl \
     --trusted-key "$key" --manifest "$base.manifest.json" --signature "$base.manifest.sig" \
     --companion "$base.shapebox" --version "$version" &&
   chmod u+x "$base.shapebox" &&
   "$base.shapebox" release extract --manifest "$base.manifest.json" --signature "$base.manifest.sig" \
     --archive "$base.tar.gz" --trusted-key "$key" --version "$version" \
     --os linux --arch amd64 --destination /PROTECTED/new-release
   ```

2. **Set up the control plane** ([install §2](docs/operator/install.md#2-control-plane),
   [control-plane setup](docs/control-plane-local-setup.md)). Write a strict JSON
   configuration with the database URL in a separate owner-only file, then:

   ```sh
   shapebox node-ca-init --directory /ABSOLUTE/PRIVATE/node-ca          # node certificate issuer
   shapebox execution-key-init --key-file /ABSOLUTE/PRIVATE/execution.key
   shapebox db migrate --config FILE                          # with the recommended database role split
   shapebox bootstrap --config FILE --token-file /ABSOLUTE/PRIVATE/bootstrap.token     # single-use administrator setup token
   control-plane --config FILE --terminal-relay --desktop-relay --file-stream-relay
   ```

   The release archive ships a reviewed systemd unit for the control plane
   ([service unit](docs/operator/install.md#control-plane-service-unit)). Finish
   the administrator setup in the browser.

   Each deployment chooses its own dashboard address and can use local
   administrator accounts. App previews are optional and disabled by default.
   To serve tenant apps, use a separate registered domain for previews.
   For example, a dashboard at `console.example.com` can use previews under
   `apps.example.net`. Two subdomains of `example.com` share a browser site.
   [Check the proposed addresses offline](docs/runbooks/preview-domain.md#check-two-proposed-origins-offline)
   before configuring DNS or certificates.

3. **Enroll a node** ([install §3](docs/operator/install.md#3-node-preflight-plan-apply),
   [nodes](docs/operator/nodes.md)). Provision the node service account and the XFS
   data directory yourself, issue a ticket, then plan and apply as root:

   ```sh
   shapebox user enrollment-ticket --origin ORIGIN --ca-file CA --state-dir PROFILE \
     --pool POOL --request NAME --ttl-seconds 600 --output /ABSOLUTE/PRIVATE/node.ticket
   shapebox node service-plan --config FILE --output NEW_PLAN_FILE
   shapebox node service-apply --plan PLAN_FILE
   ```

   Apply installs the node agent and the root helper as two systemd services. A
   heartbeat is inventory, not readiness: qualification and an approved artifact
   policy are separate gates.

Then:

- [Upgrade](docs/operator/upgrade.md): no upgrade procedure is accepted for any
  component; fixes are delivered by fresh installation.
- [Uninstall and teardown](docs/operator/uninstall.md): the product has no
  uninstall command; the page lists what exists.
- [Backup and restore](docs/operator/backup-restore.md): `control-plane-recovery`
  and the [disaster-recovery runbook](docs/runbooks/disaster-recovery.md).
- [Diagnostics](docs/operator/diagnostics.md): logs, metrics, health and redacted
  diagnostics bundles (`shapebox diagnostics`).

The [persistent Linux workflow](docs/runbooks/linux-user-workflow.md) runs the
whole path end to end. Its qualification on a fresh installation is pending.

## Using the CLI

`shapebox user …` talks to the control-plane API over HTTPS. Every command takes
`--origin` (the HTTPS origin), `--ca-file` for a private CA and `--state-dir` for
the private session directory (default `~/.shapebox`); use one state directory per
origin and account. Results are printed as JSON, except that `login` and `logout`
print one line of text and `snapshot-recovery` prints a text view unless `--json`
is given. `--request` names a mutation so that an exact retry is safe.

```bash
connection=(--origin "$ORIGIN" --ca-file "$SERVER_CA_FILE" --state-dir "$STATE_DIR")
shapebox user login "${connection[@]}" --email "$EMAIL" --password-stdin < "$PASSWORD_FILE"
shapebox user projects "${connection[@]}"
shapebox user templates "${connection[@]}" --project "$PROJECT_ID"
shapebox user create "${connection[@]}" --project "$PROJECT_ID" \
  --template "$TEMPLATE_ID" --request first-machine
shapebox user watch "${connection[@]}" --project "$PROJECT_ID" \
  --operation "$OPERATION_ID" --timeout 5m
shapebox user machines "${connection[@]}" --project "$PROJECT_ID"
shapebox user stop "${connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request stop-first-machine
shapebox user start "${connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request start-first-machine
shapebox user delete "${connection[@]}" --project "$PROJECT_ID" \
  --machine "$MACHINE_ID" --request delete-first-machine
```

The password is read from redirected standard input, never from an argument.
`shapebox user exec` runs a command in a guest; it reads a JSON request
(`argv`, `env`, `cwd`, `timeout_ms`, `max_output_bytes`) from redirected standard
input:

```bash
echo '{"argv":["uname","-a"],"env":[],"cwd":"/","timeout_ms":30000,"max_output_bytes":16384}' > exec.json
shapebox user exec "${connection[@]}" --project "$PROJECT_ID" --machine "$MACHINE_ID" \
  --request uname-1 --command-stdin < exec.json
```

Run `shapebox user` with no arguments to print the usage line, which names most
subcommands (a few checkpoint and reboot recovery commands are not in it). Snapshots,
publications, suspend and resume, idle policy, file transfer and the administrator
commands (users, projects, nodes, quotas, templates) are subcommands of the same
client; the [operator documentation](docs/operator/README.md) and the
[Linux user workflow](docs/runbooks/linux-user-workflow.md) describe them.

## Release verification

A release is a `shapebox-<version>-linux-amd64.tar.gz` archive with a signed
manifest (`.manifest.json`), a raw Ed25519 signature (`.manifest.sig`) and a
standalone copy of the CLI (`.shapebox`). The manifest uses **format 4** (product
`shapebox`, signature domain `shapebox/release-manifest/v1`) and lists every file
with its size and SHA-256: five binaries, one SPDX SBOM per binary, `LICENSE`,
`NOTICE`, `THIRD_PARTY_NOTICES`, and four reviewed text files for the control
plane: its service unit, the scheduled-backup service and timer units, and the
account file. A release can also carry a compatibility record.

Verification has two steps (shown under [Installing](#installing)):

1. `scripts/release/verify-bootstrap-v4.py`, run from an independently trusted
   checkout, checks the signature with a trusted OpenSSL and authenticates the
   `.shapebox` companion against the manifest. It never runs the companion.
2. The authenticated companion runs `shapebox release verify` (and
   `shapebox release extract` into a new directory), which checks every file,
   SBOM and licence file. Add `--min-security-epoch N` to refuse a release older
   than a security floor you know of.

Get the publisher's public key through a separate authenticated channel; a key
downloaded next to the archive proves nothing. There is no freshness or automatic
anti-rollback check. Releases built before the rename (formats 1 to 3) are
verified with `scripts/release/verify-bootstrap-v3.py` and their own companion.
Details: [signed release archives](docs/signed-release-archives.md).

## Documentation map

| Area | Where |
| --- | --- |
| Operator guides (install, nodes, upgrade, uninstall, backup, diagnostics, limits) | [docs/operator](docs/operator/README.md), [known gaps](docs/operator/known-gaps.md) |
| Versions and prerequisites | [supported versions](docs/supported-versions.md), [prerequisites](docs/prerequisites.md) |
| Architecture and design | [implementation plan](firecracker-orchestrator-implementation-plan.md), [docs/architecture](docs/architecture/), [docs/design](docs/design/) |
| Status and evidence | [implementation tracker](docs/implementation-tracker.md), [milestone execution order](docs/runbooks/milestone-execution-order.md), [dated reports](docs/reports/) |
| Security | [SECURITY.md](SECURITY.md), [threat model](docs/security/threat-model.md), [findings register](docs/security/findings-register.md), [reviewer packet](docs/security/reviewer-packet.md), [tenant limitations](docs/tenant-limitations.md) |
| Releases | [signed release archives](docs/signed-release-archives.md) |
| Development and CI | [development](docs/development.md), [CI](docs/ci.md), [test environments](docs/testing/) |
| Runbooks | [docs/runbooks](docs/runbooks/), including [alerts](docs/runbooks/alerts.md) and [disaster recovery](docs/runbooks/disaster-recovery.md) |
| Observability | [observability](docs/observability.md) |

## Contributing

- Branch from `codex/network-retention-integration`, the integration branch, and
  open pull requests against it. (GitHub's default branch is `main`.)
- [CI](docs/ci.md) runs on GitHub-hosted runners for every pull request into
  `main` or the integration branch: gofmt, vet, unit tests, the PostgreSQL 16
  integration suites, the hostruntime source guards, the documentation checks and
  the Prometheus rule tests. A run from a fork waits for a maintainer's approval.
  CI is source evidence only; KVM, Firecracker and installed-host behaviour are
  tested on lab hosts.
- Keep each change focused, add or update tests, and update the documentation in
  the same pull request. Documents cite source as `path:line`; after moving code,
  run `python3 scripts/ci/doc_citations.py` and `go test ./internal/docscheck`.
- A pull request is merged after review of its final revision with all CI checks
  green.
- Never commit credentials, enrollment tickets, private keys, access-bearing URLs,
  tenant disks or memory checkpoints. Run logs are public too: tests must never
  print a secret.

## Security

Report vulnerabilities privately through GitHub private vulnerability reporting
(the **Report a vulnerability** button on the repository's Security tab), not in
public issues. [SECURITY.md](SECURITY.md) has the policy: acknowledgement within 5
business days and a 90-day disclosure window.

## License

Apache License 2.0 ([LICENSE](LICENSE)). The embedded browser libraries keep their
own licences, listed in [NOTICE](NOTICE): xterm.js is MIT, and noVNC is MPL-2.0,
including the locally patched `core/rfb.js`, whose source is this repository.
