# Hosted source checks (CI)

`.github/workflows/ci.yml` runs the repository's source checks on GitHub-hosted
runners. It is the source part of [GOV-01](security/findings-register.md#gov-01).
The [active branch ruleset](#enabling-required-checks-and-branch-protection-human-step)
requires five jobs on both base branches.
CI is source evidence only. It does not replace KVM, installed-host or lab
acceptance, and a green run is not a review of the integration branch.

## When it runs

- `pull_request` into `main` or `codex/network-retention-integration`
- `push` to `main` or `codex/network-retention-integration`
- `workflow_dispatch` (manual)

A newer push to the same pull request cancels the older run. Pushes and
manual runs each get a concurrency group of their own (`github.run_id`), so they
are never cancelled or replaced: GitHub replaces a *pending* run in a shared
group even without `cancel-in-progress`, so one group per branch would drop the
run of a commit pushed while an earlier run was still going.

## Where it runs

Regular jobs currently run on GitHub-hosted `ubuntu-24.04` runners.
The repository has been public since 10 December 2026. Job start times
depend on runner availability and queue depth.

The repository variable `AGENTS_CLOUD_CI_PILOT_ENABLED` is `false`, so no
regular job is routed to the self-hosted [lab-first pilot](ci-lab-hetzner.md).
Only the dispatch-only `CI infrastructure acceptance` job (`pilot-acceptance`)
still names self-hosted labels; it runs only for a manual dispatch by the owner
with `pilot_check` other than `normal`. The self-hosted runners are not
detached, though: the overflow controller still watches this repository, and a
pull request that changes the workflow's `runs-on` can name their labels
([status](ci-lab-hetzner.md#status-github-hosted-routing-2026-12-10)). For a
fork, that run waits for a maintainer's approval
([public repository](#public-repository)).

## Linux AMD64 archive test

The lint job runs a format-4 round trip in the pinned Go container.
It builds the five binaries from the clean checkout with a disposable
test key and cached dependencies. The job requires explicit passes from
both [real-build bootstrap tests](../scripts/release/test_verify_bootstrap_v4.py).
The format-4 verifier must report the companion digest without executing
it and reject a wrong version. Both pre-rename verifiers must refuse the
same signed build. The README installation example must authenticate a
fresh copy of the companion before enabling it for extraction.

The companion must verify the archive,
refuse extraction with the wrong version without leaving a tree and
extract the correct version. The test compares the extracted companion,
licence and notice byte for byte. Using the manifest bytes from both
receipts, it streams the same archive and checks each program’s embedded
Go dependencies against its SPDX document, the notices and the checkout’s
`go.sum`. It also compares licence text with the pinned Go toolchain and
the cached module ZIPs offline. Missing inputs fail the job.

On a normal manual dispatch to a GitHub-hosted runner, the lint
step verifies the module cache before disabling Go lookups. This can
fetch transitive module metadata. Any change to go.mod or go.sum fails
the step. It then builds twice with separate empty Go build caches.
Both builds use the same source, toolchain, module cache and disposable key. Before executing the companion, the
step compares the companion, archive, manifest and signature byte for
byte. The build reports contain different output paths and are excluded.
This checks repeatability on one runner. The lint job keeps a single
build on pull requests and pushes.

The [Linux lab release workflow](../.github/workflows/release-lab-linux.yml)
checks the exact PR head on a hosted VM when its build or planning inputs
change. The [script](../scripts/ci/release-lab-linux.sh) uses Go from
the pinned image to build a separate host CLI. It checks B.1 twice-built
outputs and copies the 19 required files to a fresh private directory.
It checks that copy against the original stdout digest and compares
the records byte for byte. From the copy it verifies extraction and
compares the Android builder plan receipt with its replay. It checks the
exported guest agent against the signed inventory and plan. GNU cpio
lists the restore initrd and streams its init program for a byte comparison
with the release bootstrap. The workflow also places the release agent
in an unmounted 4 GiB ext4 fixture, checks the embedded bytes and
requires refusal of a wrong agent digest. This exercises the readback
tool without building an Android candidate. Only disposable signing is allowed. No guest runs and
the workflow uploads no artifacts. Two builds of the stamped Android
driver on this VM must match byte for byte with separate build caches.
The driver then reads synthetic receipts. Only the development invocation reaches the empty credential
input. With matching offline receipts the release invocation must reject
the substitute launcher. The private reviewed APK remains outside CI.

The [release reproduction workflow](../.github/workflows/release-reproduction.yml)
runs separately on manual dispatch and on same-repository pull requests
that change the listed build or verification inputs. Two GitHub-hosted
VMs check out the same workflow SHA. For a pull request this is the test
merge. Each starts with empty build and module caches, downloads and
verifies the modules, then disables Go lookups. Each generates its own
disposable key and runs the full archive and companion checks below.

Only the commit, public key ID and two payload digests pass to the
[comparison job](../scripts/ci/release_reproduction.py). Both records
must name the workflow SHA, use different key IDs and match on both
SHA-256 digests. The signed manifests identify different publishers,
so their bytes and signatures are excluded from this comparison. Both
jobs use the same pinned toolchain and CI compatibility declaration.
This test cannot establish production signing custody.

The [test declaration](../scripts/ci/testdata/compat.json) applies only
to `v0.0.0-ci`. The builder inserts the checkout commit into the signed
version 2 record. The [extraction check](../scripts/ci/check_release_extract.py)
requires all 18 files, reconstructs the expected record independently
and checks its exact bytes and digest against the verify and extract
receipts. The companion also verifies the nine metadata files in a
separate directory. That receipt must identify the same manifest,
signature and key, retain manifest order and say `archive_verified=false`.
All three commands must reject epoch zero when the minimum is one.
A changed NOTICE of the same size must fail metadata authentication
with or without the minimum. Refusals must leave stdout empty and
produce the exact diagnostic. Failed extraction must leave no tree.
The conservative write flag allows helper startup changes. This test
does not measure them. The separate lab rehearsal still requires the
original 17 files.

The test removes its temporary directory on
exit and publishes no artifacts. A pass applies to that checkout only.
Independent reproducibility, production signing and installation remain
separate requirements.

## Ground rules

- `permissions: contents: read` for the whole workflow. No job gets a token
  with write scope, and checkout does not keep its credentials
  (`persist-credentials: false`).
- No secrets, no deploy, publish or release steps. Regular jobs run on
  GitHub-hosted runners; only the dispatch-only acceptance job names the
  [self-hosted labels](ci-lab-hetzner.md) ([where it runs](#where-it-runs)).
  The PostgreSQL password in the workflow is a fixed value for a throwaway
  service container that exists only for one job; it is not a secret.
- Every action is pinned by commit SHA (the tag is in a comment), and every
  container image by digest: `golang:1.27.3`, `postgres:16.16-trixie`,
  `prom/prometheus:v2.55.1` and `prom/prometheus:v3.7.3`. Docker rebuilds
  official tags in place (the pinned `postgres:16.16-trixie` digest is the
  2026-11-12 build; the tag has moved since), so a digest bump is a reviewed
  change, never a silent one.
  Regular jobs pull these exact digests from Google's Docker Hub mirror
  at `mirror.gcr.io`. The manual pilot acceptance job still uses Docker
  Hub directly. The mirror can evict images. If a pull fails, verify the
  pinned index and Linux AMD64 manifest at the proposed registry before
  changing the source. Keep all digests fixed during a registry change.
  The Prometheus job retries a failed image pull once after 65 seconds
  to allow a per-minute quota to reset. It runs each rule suite once
  with network access and implicit pulls disabled.
- `GOTOOLCHAIN=local`, so the pinned Go 1.27.3 in the image is the compiler
  (see [development](development.md)), and `GOFLAGS=-mod=readonly`.
- Go modules and the build cache are cached per job with `actions/cache`, keyed
  on `go.sum`. A cache entry is written once per `go.sum` and job; later runs
  restore it and rebuild what changed.

### Same environment as the lab-host runner

Every Go job runs inside `golang:1.27.3` as root, without `--privileged`, with
`--tmpfs /tmp:exec,size=4g`. That is the container the lab-host runner
(`labci-run.sh`) starts, so running a job's commands there reproduces the job.
The PostgreSQL jobs use a `postgres:16.16-trixie` service container on a
tmpfs data directory, as the runner's `LABCI_PG=1` does.

Three differences between a GitHub container job and the lab runner had to be
closed in the workflow. Each one failed the first hosted runs while the same
commands passed on the lab host:

| Difference | What failed | What the workflow does |
| --- | --- | --- |
| GitHub sets `HOME=/github/home`, a bind mount owned by the runner's uid 1001 | Every checkpoint store fixture under `$HOME` (`checkpoint store requires exact protected artifacts`, `smoke recovery required`); hostruntime's `TestMain` names `HOME` as the unmet precondition | `HOME=/root` in every Go job, which is root's own `0700` directory, as on the lab host |
| The checkout belongs to uid 1001, not the container's root, so `git` calls it "dubious ownership" (the lab runner copies a tarball without `.git`, so nothing is stamped there) | `TestHostPathInventoryGuard`: its analyzer runs `go list -export` with `GOFLAGS` cleared, and VCS stamping fails (`error obtaining VCS status: exit status 128`) | `git config --global --add safe.directory "$GITHUB_WORKSPACE"` after checkout |
| The integration matrix needs a WAL cap and synchronous writes | The default 1 GB of WAL filled the 900 MiB tmpfs. Even with the WAL target, [the machines job](https://github.com/Shapehost/shapebox/actions/runs/50034949626/job/154242028508) ran out of space during migration 88 (SQLSTATE 53100). Disabling fsync made the two-administrator inventory export and successor tests refuse the audit commit. | The machines job allows 1536 MiB for PostgreSQL data. Other matrix jobs retain 900 MiB. The matrix sets `POSTGRES_INITDB_ARGS: -c max_wal_size=96MB -c fsync=on`. The TCP health check excludes the socket-only init server. The checks exercise PostgreSQL settings on tmpfs and cannot establish persistence after power loss. |

## Jobs

All jobs run in parallel on GitHub-hosted runners ([where it runs](#where-it-runs)).
The lab times below are from the lab-host runner
with `GOMAXPROCS=2` and `-p 2`, close to a 2-vCPU hosted runner, with a warm
build cache. The hosted times are wall times of the whole job on
`ubuntu-24.04`, including container start, checkout, cache restore and the build.

| Job | Commands | Lab (test time) | Hosted (job) |
| --- | --- | --- | --- |
| `lint` | `gofmt -l .` (must print nothing), `go vet ./...`, `go vet -tags integration ./...`, `go vet -tags artifactscale` of packages with a tracked `artifactscale` Go build constraint (currently `internal/cprecovery`, empty selection fails), `go test ./internal/docscheck`, [Linux AMD64 archive test](../scripts/ci/release-roundtrip.sh) | 17 s | 2 min 52 s |
| `unit` | `go test` of every package except `internal/hostruntime`, `internal/checkpoint` and `internal/nodeclient`, with one skip (below) | 178 s | 10 min 44 s |
| `android-durable-models` | [JVM tests](../scripts/ci/android-durable-models.sh) for Kotlin and JNI record models plus compilation of both activities against API 34. Uses the runner Kotlin compiler and JDK 17. The Linux JNI test writes and reopens a record in separate JVMs. No APK signing or device execution. | Hosted only | Pending |
| `stage-transport` | [Isolated launcher and child](../scripts/ci/stage-transport.sh) with a read-only root, disposable installed directories, private process namespace and networking disabled. Both a matching and a mismatched source must withhold rollback evidence on interruption. An overlapping request must invalidate the outstanding acknowledgement. The six parent lifecycle cases include lease downgrade and unlock during a blocked child wait. | Hosted only | Pending |
| `checkpoint` | `go test ./internal/checkpoint`; its own job because it is the slowest package after hostruntime (`TestCheckpointIOErrorInjectionAtEveryDurableBoundary` alone took 557 s) | 767 s | 24 min 27 s |
| `nodeclient` | `go test ./internal/nodeclient`, `-timeout 110m`; its own job because the package takes about 29 minutes on the 4-CPU lab-host runner ([TST-137](security/findings-register.md#tst-137)) | 1,714 s (4 CPUs) | 4 min 50 s (test 174 s) |
| `postgres` (machines) | `go test -tags integration ./internal/machines` | 770 s | 24 min 21 s |
| `postgres` (httpapi) | Build `cmd/shapebox` and set `SHAPEBOX_INVENTORY_CLI` for `go test -tags integration ./internal/httpapi`. This includes the [persistent workflow lifecycle contract](runbooks/linux-user-workflow.md) and inventory pagination. | 139 s | 5 min 59 s |
| `postgres` (migrations) | `go test -tags integration ./migrations` | 19 s | 2 min 25 s |
| `postgres` (enrollment) | `go test -tags integration ./internal/enrollment` | 120 s | 4 min 45 s |
| `postgres` (other) | `go test -tags integration` of packages found at run time by scanning `*_test.go` for the integration build tag or the literal `SHAPEBOX_TEST_DATABASE_URL`. Excludes the four named suites, `cmd/shapebox` and `internal/nodeclient`. The job prints the package list and fails on an empty selection. Even a test fixture mentioning the variable, such as `internal/docscheck`, can select a package. | 46 s | 5 min 4 s |
| `postgres-vmctl` | `go test -tags integration ./cmd/shapebox` against a service container published on the runner's `127.0.0.1:5432`, in the same `golang:1.27.3` image started with `docker run --network host` (below); the step requires explicit passes for the [loopback and retention checks](#why-cmdshapebox-has-its-own-job) | — | 2 min 15 s |
| `hostruntime-guards` | `go test -run "$GUARD_PATTERN" ./internal/hostruntime`, then the signed qualification reader and deleted capture comparisons, [four Go and Python interoperability tests](#the-hostruntime-guard-selection), then `TestHostPathInventoryGuard` in `internal/hostpath` | 3 s + 11 s before the interoperability step | 3 min 54 s before that step |
| `python-tests` | `bash scripts/ci/python-tests.sh`: every tracked `test_*.py` and `*_test.py` under `scripts/lab`, `scripts/release` and `scripts/ci`, each started with `python3 -I -B` on Python 3.12 ([below](#python-tests)) | — | 6 min 7 s (run [48766890915](https://github.com/Shapehost/shapebox/actions/runs/48766890915)) |
| `node-tests` | `bash scripts/ci/node-tests.sh`: every tracked `*_test.mjs`, `*.test.mjs` and `test_*.mjs` under `internal/httpapi` and `scripts/lab`, each run with `node:test` on Node 22.22.3 ([below](#node-tests)) | 3 s (Mac) | 22 s (run [48946513766](https://github.com/Shapehost/shapebox/actions/runs/48946513766)) |
| `promtool` | `promtool check rules packaging/prometheus/*.yml` and `promtool test rules packaging/prometheus/tests/*.test.yml`, once with Prometheus v2.55.1 and once with v3.7.3 ([observability](observability.md)), each in its pinned image with no network | under 1 s | 36 s |

The hosted column is run [47680906258](https://github.com/Shapehost/shapebox/actions/runs/47680906258)
on `6cca0d4d` (after the base merge of 2026-12-06), with cold caches: about 25
minutes of wall time, set by `checkpoint` and `postgres` (machines). Later runs
restore the module and build caches. The lab column is older (lab-host runner,
`GOMAXPROCS=2`); `nodeclient`'s is the 4-CPU labci time from TST-137, where
runs share the host, so it is far slower than the hosted job.

Each `postgres` job gets its own PostgreSQL 16 service container
(`SHAPEBOX_TEST_DATABASE_URL`); the tests create and drop their own random
schemas.

### Python tests

`python-tests` ("Python tests (lab and release tooling)") runs the Python tests
of the lab and release tooling, which no Go job starts. It is the only job
without a routing expression: `runs-on: ubuntu-24.04`, so it can never go to a
self-hosted runner. It uses no container, no secret, no `pip install` and no
network after checkout and `actions/setup-python` (pinned by commit SHA; Python
3.12 comes from the runner image). The tests use the standard library, `git`
with the full history (`fetch-depth: 0`), `bash` and `openssl`. The job checks
that both browser packages reference a two-parent merge in the checkout
history and compares the source blobs at that merge to the published
hashes. The separate publication test stages the checkout without a live
configuration and works even in a shallow clone.

[`scripts/ci/python-tests.sh`](../scripts/ci/README.md#python-testssh) starts
each file and prints one line per file. Known failures are listed per test, not
per file: in a listed file the set of failing or erroring tests must be exactly
the listed test ids. The script fails when any other test fails, when a file
does not load, crashes, times out or runs no test, when a listed test passes
and when a listed file no longer exists, so its lists cannot go stale and a
listed file hides nothing. A new test file needs no entry: it runs. On `4c8ad0ff`, of 193
tracked files, 185 ran and passed: 2,523 tests, of which 79 were skipped by
their own preconditions and 34 failed as listed, in 24 files.

| Listed | Tests | Why |
| --- | --- | --- |
| `scripts/lab/test_m3_lab02_install.py`, `scripts/lab/test_m5_lab02_install.py` | 1 each | Pinned M3 and M5 install records. Each has one test that asserts a name R8 renamed, so it fails by design |
| 7 tests of the operator Mac's tooling (`test_m3_lab02_fresh.py`, six `test_m5_*` files) | 9 | They assert that `/bin/bash` is 3.2 or run a script that reads modes with BSD `stat -f`. On macOS every test of these files must pass; on Linux exactly the listed tests must fail |
| `scripts/lab/test_local_snapshot_apt.py` | — | A root-only fixture script, not a unittest file; never started |
| 7 files under `internal/m3teardown/testdata/` | — | Frozen copies of old installers that the Go tests read as data; never started |

The two pinned installer exceptions apply only to the historical tests.
For current paths, the [format 4 tests](../scripts/lab/test_release_n_lab02_install_v4.py)
reject the old control-plane unit name and the old helper release root
even when the file digests match. The [packaging tests](../internal/releasebuild/packaging_test.go)
check all three relay flags in the shipped unit. The
[retirement policy tests](../internal/serviceinstall/retirement_policy_test.go)
check the installed helper path and contract through plan validation
and readback.

The 15 lab fixture files that exercise the host guard now run without
exceptions. The harness wraps both a failed SMBIOS read and an identity
mismatch in the expected error. The 23 formerly listed assertions passed
on 13 December 2026. Historical evidence manifests remain unchanged.

One test is retried. `Qualification.test_captures_acceptances_and_newest` in
`scripts/lab/test_m5_lab02_observe.py` fails about once in 8 to 10 runs on a
fast machine: its fixture truncates timestamps to whole seconds, so the
`age_s` it prints can be 94 where the test expects 95 to 99. The file is
digest-pinned by the M5 installed-transition runbook, so it is not edited.
The script's `FLAKY` list names that test: when a file fails and every
unlisted failure is a `FLAKY` test of that file, the file runs once more and
the second run decides. The output says `RETRIED once` with the test ids, and
the totals count the retries. Any other failure is never retried.

Four files pass with every test skipped on a hosted runner, so the job says
nothing about them: `test_checkpoint_transition_handoff_systemd.py`,
`test_lw5_dm_fsync_kernel.py`, `test_m5_delivery_systemd.py` and
`test_ordinary_recovery_delivery_systemd.py` (all `scripts/lab/`). They are
opt-in: each needs an environment variable that names an isolated systemd or
a privileged container, and root; the job sets none. The `skip` column of the script's table shows them.

The script sets `umask 022` (the tests assert the modes of files they create)
and unsets every `PYTHON*` variable except its own `PYTHON`: `-I` makes the
interpreter that runs a test file ignore them, but tests start other
interpreters without it.

The job sets `TMPDIR` to the runner's own temporary directory: some tools under
test refuse a directory with a world-writable ancestor, which `/tmp` is. One
file (`scripts/release/test_verify_bootstrap.py`) asserts that refusal, so the
script gives it `/tmp`.

### Node tests

The hosted Ubuntu job runs the dashboard and lab tests under Node 22.22.3.
It installs Playwright from the lockfile under `scripts/lab`, installs
Chromium and sets `SHAPEBOX_PLAYWRIGHT_MODULE` for the end-to-end
fixtures. The desktop workflows and transport contract run on every normal
build. The [runner](../scripts/ci/README.md#node-testssh) gives each file
600 seconds, reports skipped tests and fails on unexpected failures.
No failures are currently expected.

The job also runs the [customer preview fixture](../scripts/ci/customer-preview-browser.sh)
outside the Node file discovery step. The pinned Go image compiles the
integration binary with CGO disabled. The hosted runner executes it with
a separate PostgreSQL 16 service published only on loopback. Both fresh
admission and replay must pass in Chromium. The dashboard and gateway
use loopback TLS and simulated operator approval. This does not qualify
public DNS, a customer certificate or a deployed gateway.

The same [runner](../scripts/ci/customer-preview-browser.sh) runs both
[operation replay tests](../internal/httpapi/operation_events_integration_test.go)
in Chromium. Native EventSource and the dashboard must each reconnect
after revision zero using the same session and resume on a new handler.
Both tests must report a pass. Installed failover remains unverified.

The [gateway fixture](../internal/httpapi/gateway_browser_integration_test.go)
uses a separate TLS handler and a non-administrator with another project.
It checks known and absent IDs in PostgreSQL before and after the
[Chromium run](../scripts/ci/a1-gateway-browser.mjs). A separate operator
profile reads seven known records. The foreign profile must receive
28 exact denials across 14 route pairs. Each terminal, desktop and file
upgrade must fail before opening. A one-use fixture reader returns the
actual 403 JSON denial hidden by the WebSocket API. Installed A1 evidence
and live membership revocation remain separate acceptance steps.

The Node file runner sets `umask 022` and unsets every `NODE*` variable except its own
`NODE` (`NODE_OPTIONS` would load code into every node process the tests
start). Each file gets a private `TMPDIR` under the runner's temporary
directory.

### Why `cmd/shapebox` has its own job

Four `cmd/shapebox` database tests (`TestOIDCMappingCLIActualPostgreSQL`,
`TestLocalRecoveryCommandPostgreSQL`, `TestDiagnosticsPostgreSQLExcludesTenantData`,
`TestAuditVerifyCommandPostgreSQL`)
refuse any `SHAPEBOX_TEST_DATABASE_URL` that does not name
`shapebox_test` on a literal loopback address (`guardedRecoveryTestDSN`),
so a mistyped URL can never point a recovery command at a real database. In a
container job the service is reached as `postgres:5432`, and the container's
own `127.0.0.1` has no server. `postgres-vmctl` therefore runs on the runner:
the service is published on the runner's loopback only (`127.0.0.1:5432:5432`),
and the tests run in the pinned `golang:1.27.3` image with `--network host`, as
root without `--privileged` and with the same tmpfs `/tmp`. The guard is
unchanged. The job requires a recorded pass for each of those four tests
and for `TestDBMigrateCommand`, the checksum and future-version cases of
`TestInstallPreflightRefusesIncompatibleBootstrap`, and
`TestAuditCheckRetentionPostgreSQL`. The latter creates disposable
roles and a database on the test server. It can skip without a superuser,
so a successful package exit alone cannot establish that it ran.

The job also runs `TestLocalRecoveryDatabaseGuardRejectsOverrides`,
which is integration-tagged and needs no database.

The same job builds the control plane and sets
`SHAPEBOX_TEST_CREATE_CONTROL_PLANE` for the
[creation crash fixture](../internal/httpapi/machine_create_crash_linux_integration_test.go).
It requires named passes for `TestOIDCRestartDatabaseGuard` and
`TestMachineCreateControlPlaneCrash` and the acknowledgement replay
message. The ordinary HTTP package job has a service hostname and skips
the process fixture. The extra loopback invocation uses four control-plane
processes and one PostgreSQL schema. A synthetic node certificate exercises
the mTLS routes without launching a node agent or a VM.

The Linux unit job requires the two ownership handoff cases of
`TestInitializationCanceledWithRealOwnership`. They transfer temporary
volume ownership, cancel initialization and check cleanup and retry.

The unit job runs the full `internal/serviceinstall` and
`internal/nodeteardown` packages once in a [separate step](../scripts/ci/service-lock-tests.sh).
The [launcher test](../internal/serviceinstall/upgrade_launcher_linux_test.go)
uses the compiled CLI in the existing disposable Linux probe step.
It requires one live self-exec exchange and ten refusal cases. The
revoked descriptor fixture also uses a different parent executable.
The separate supervisor EOF and cancellation tests isolate channel loss.

The [supervisor cases](../internal/serviceinstall/upgrade_supervisor_linux_test.go)
use a direct child and an inherited descriptor. The step requires passes
for the live peer, failed handoffs, deadline checks, cancellation and
thaw after cancellation. Two cases change the expected executable
identity during forward work and cleanup and require permanent refusal.
A third holds a real child past the forward deadline and checks that
cleanup can still run. The fleet dispatch tests also require refusal
on authority loss between releasing the lock and starting the helper.

The [rollback observer tests](../internal/serviceinstall/upgrade_restore_fleet_linux_test.go)
require seven source capture cases and sixteen restart comparisons.
Nine additional listener cases cover missing ownership checks and loss
of the holder before or during readiness and each of three reads.

The step requires explicit passes for all 13 service root cases, 18 directory
identity cases, 16 rollback lock cases and the installer and teardown
unit directory tests. The teardown configuration test must also pass.
It checks contention before fresh writes and on resume, forwarding with
the original lock and synchronization of the receipt after the directory
moves. Seven installation cases check absence, empty
and populated upgrade directories, files, links and lookup failure.
The retained witness test and all 24 subtests must pass. After a
fixture reinstall, the reader must recover the original journal under
the DATA lock and refuse a protected inode without opening it. Seven
substitutions of the original installation evidence must fail before
witness contact. The review must detect a byte-identical receipt
replacement during either signature and keep the second teardown blocked.

The interrupted upgrade fixture holds the same DATA lock through all
13 forward stages. CI requires a completed diagnostic for each torn and
complete stage, the plan alone, the pending marker and both receipt
checks. Each stage also needs explicit passes for exact issuance and
rollback with and without a retained rollback intent. These tests read
fixture journals. Installed interruption and rollback remain open.

The runner also checks all 31 freezer pin cases, 31 control
cases and 20 binding cases. Grant expiry during the freeze wait must
prevent inventory. Expiry during either transition must allow cleanup
with verified ownership and block the subsequent workspace scan.
Five additional cases require fresh authority before inventory, the helper
probe, the host observation and repeated workspace scans. A parent test
can pass with skipped subtests.
The runner checks six [deadline boundaries](../internal/serviceinstall/upgrade_review_clock_test.go),
four delayed issuer replies and the historical certificate margin under
the installation lock. A fixed proposal clock cannot extend a fresh
grant or reduce the required certificate margin.
The [journal tests](../internal/serviceinstall/upgrade_plan_journal_linux_test.go)
delay either the second witness reply or the final clock sample at
four deadline boundaries. They also check pin isolation, lock loss,
clock rollback and a pending marker written during the last sample.

For managed forwarding, the runner requires eleven [forward cases](../internal/serviceinstall/upgrade_forward_observe_linux_test.go)
and five [stopped cases](../internal/serviceinstall/upgrade_continuity_linux_test.go)
at each of stages 5 and 10. These check agreement with systemd and
refusal of changed cgroup identity using simulated files.

The runner requires both locked proposal suites and 14 selected subtests.
The [issuer review](../internal/serviceinstall/upgrade_issuer_next_linux_test.go)
checks the installed agent before any witness request and rejects an
identical replacement during the second response. The
[catalog review](../internal/serviceinstall/upgrade_catalog_review_linux_test.go)
checks late changes to the agent after a rollback and leaves changed
bytes untouched.

The runner also requires five rollback suites and 106 individual passes.
These include 11 service state cases, 22 cgroup cases and all 73
backup comparisons. The forwarding oneshot can remain active after its
empty group disappears. The reported path and directory must agree.
A populated, frozen or subdivided forwarding group blocks rollback
review when the installation manages forwarding. The fourth sample
must also reject a change in the fifth cgroup identity slot. A skipped case cannot satisfy a required pass.
Six cases check local and target rollback floors at swap intent and
after swap, including equal versions with different build metadata.
Replacing a backup with identical content or rewriting a live unit
or preflight file during the last cgroup read must withhold all file
results.
The forward review compares the node, helper and any forwarding unit
again after hashing the helper executable. A pending job or changed
transition timestamp invalidates the observation.
Both forwarding configurations must pass. A changed cgroup ID or a failed
read with matching IDs must block rollback both before and after file
confirmation. The fourth observation also checks service transitions,
lock loss and cancellation. A unit read error must stop the review before
another cgroup read even when the returned unit values match.
These freezer tests use disposable files and simulated state transitions.
They do not establish exclusive control of a live kernel freezer.
These fixtures cover [cooperating service writers](design/upgrade-interruption-review.md#shared-service-directories).
Installed interruption recovery still needs independent verification.

`internal/docscheck` and `internal/metrics/rulecheck` are ordinary unit tests,
so they also run in `unit`; `lint` runs docscheck on its own so that a citation
drift is reported by name.

docscheck does not fail on the findings register's counters (the Summary
table, each group's "N findings." line, the found-by-review counts): they are
generated by `python3 scripts/ci/register_counts.py --fix`, which the
coordinator runs in its own PRs, so a PR that adds a register row edits no
shared line. Row errors still fail: a table row under "## Register" that is
not a finding row (a lost anchor, a malformed ID), cell count, severity,
status, category, anchor, ID width, duplicate ID and group. `register_counts.py --check`, or docscheck
with `SHAPEBOX_REGISTER_COUNTS_STRICT=1`, also fails on stale counters
([scripts/ci/README.md](../scripts/ci/README.md#register_countspy)).

### Customer preview operator

The hosted Python job checks the [unit examples](operator/customer-preview-operator.md#example-systemd-units-for-one-assignment)
with `systemd-analyze verify` on Ubuntu. It substitutes `/usr/bin/true`
for the uninstalled executable in a temporary copy. The [contract tests](../scripts/ci/test_preview_operator_units.py)
check the original command, accounts, socket mode and stream handling.
Neither check activates units or validates the installed accounts.

The Linux unit job runs [preview operator checks](../scripts/ci/preview-operator.sh)
in its disposable container. It requires 35 configuration passes under
an unprivileged UID and the service test with all ten cases. The
fixture passes a connected Unix stream to the compiled CLI and checks
the signature, stale floor, peer identity, changed assignment and key,
and exclusive custody. It rejects a shared UID. The socket group case
uses the example's directory and socket modes with numeric test accounts.
An unrelated account must receive a permission error. A second account
in the allowed group can connect but must receive no reply. Only the
pinned caller gets a signed approval. A complete challenge without
a write half-close must receive no reply before the operator closes
the stream. The fixture then acquires the exclusive review lock and
checks a fresh signed reply under the same review. The withdrawal case
advances the independent floor, replaces the binding and restores
the original files and pin. The old review must stay silent. The
fixture uses synthetic files and requires no live preview domain.

### The hostruntime guard selection

`GUARD_PATTERN` in the workflow selects tests whose names contain `Guard`, the
`go/ast` source scans whose names end in a fixed list of suffixes
(`Classified`, `ArePinned`, `OnlyThroughTheSeam`, …), and four source or pin
checks by exact name (`TestFirecrackerAPISerializationPin`,
`TestPersistentBootEntersEveryLaunchStage`,
`TestRebootInventoryFamilyAuditCoversWriters`,
`TestUpgradeFactEnvelopeRefusesForeignNodeExecutable`). To see what it selects:

```sh
go test -list "$GUARD_PATTERN" ./internal/hostruntime
```

The job prepares the environment from
[the hostruntime test environment](testing/hostruntime-test-environment.md#lab-host-runner-root-not-privileged---tmpfs-tmp)
(a `/etc/machine-id`, `GOTMPDIR` unset, `chmod 755 /tmp` and
`TMPDIR=/tmp/w` with mode `0700`), so `TestMain` prints no precondition
warning. A new source guard is picked up when its name matches the pattern;
otherwise add its name to `GUARD_PATTERN`.

The job also runs
[TestDelegatedFleetStartup](../internal/hostruntime/fleet_startup_linux_test.go)
in its disposable Linux container. A second process tries to acquire
the real fleet identity lock while the first is in a simulated preparation
callback. The step requires explicit passes for contention, a second
link to the lock file and cancellation before and during preparation.
It performs no cgroup writes. Use only a fresh container with its own
`/run` and no existing fleet identity lock.
The same step then runs
[TestFleetHandoff](../internal/hostruntime/fleet_handoff_linux_test.go)
against the unlocked file left by startup. It requires explicit passes
for forward and rollback contention, an occupied lock, an alias, lock
loss and a missing file. The job uses a dedicated tmpfs for `/run`.
[TestFleetHolder](../internal/hostruntime/fleet_holder_linux_test.go)
then checks a child process holding the lock, a different process with
the same file open, release, shared access, cancellation and a competing
installer claim. The parser and each child case must pass explicitly.
The [startup gate](../internal/hostruntime/fleet_start_gate_linux_test.go)
then checks a two-step handoff, refusal, a legacy start, an abandoned
socket and a second process trying to take the lease. A sixth case forces
a competing lock between release and acquisition. The selected helper
must report contention and receive no grant.

A separate [hosted job](../.github/workflows/helper-activation.yml)
starts a temporary notify service running only a sleeper. It checks the
activating unit (Type=notify) and pending start job (JobType=start) twice, stops the service and removes
the temporary file. It uses no installed Shapebox service.

The same job runs the compiled node agent as the unprivileged runner
in a transient service. A loopback mTLS server enrolls the agent and
refuses its heartbeat with a typed revocation for that identity. The
stop hook reports the systemd result, exit code, status and invocation
ID. Require a single success with exit 77 and the revocation message.
After 30 seconds the manager must have collected the unit. Recreate it
once under the same name and check the same outcome with a different
invocation ID. After another 30 seconds require collection again.
The marker must retain its identity and contents. The combined request
counts must remain one enrollment and one heartbeat.

The [probe](../cmd/node-agent/revocation_systemd_linux_test.go) uses
the node restart settings with a shorter runtime and a two-start cap.
It does not run as the installed node account, reproduce the complete
sandbox or continuously sample a retained unit. The installed R4 watch
and 120-second control-plane observation remain separate.

The [interruption checks](../scripts/ci/interruption-tests.sh) run in
the existing Linux jobs. Before starting Go, the script checks that the
package selector matches the parent of every required test or subtest.
It still requires an explicit pass for each full name in the test log.
The unit job runs the checkpoint inspection transport under the race
detector and requires the parent and all 16 cases to pass. They cover empty and
oversized chunked replies, cancellation during a partial response,
a truncated HTTP body containing valid JSON and both 303 and 307 redirects.
The Linux host runtime job requires a separate pass for process loss
after saving the inspection report and before delivery. A fresh fleet
must recover bytes matching the digest from the killed helper. The job
also checks a truncated report and invalid predecessor chains.
The unit job requires the six newest-backup
retention cases, including sparse files up to 5 GiB, and checks both
replacement refusals and successful cleanup of an incomplete entry.
The host runtime job requires a parent pass
and eight cases that cancel a partial artifact copy before the second
read or write. Two additional passes check the running helper digest and
partial read failures. The installer lock fixture requires an existing
exclusive lock for both teardown inventory paths. The unit job requires the descriptor lock
parent and all eight cases to pass, including a lock on a different open
file description and a released lock. The node client job
requires 70 individual passes. One checks that a gap in collection pages
stops further requests before deletion.
Ten cover rotation and certificate recovery across file and directory
sync failures, both on retry and after reopening. Seventeen cover
publication recovery, including lost manifest replies with a missing
or damaged data object in each format and a damaged compressed root.
The worker must refuse completion until the original bytes are restored.
The other 42 cover
capture progress, deletion progress, restart with two failed captures
and restart after a lost helper or completion reply. The full node
client package still runs. These fixtures use synthetic inputs.

The unit job requires the guest file process test and all three exit
points to pass. The child exits before publication, after publication
before writing a receipt, or after receipt rename before directory sync.
The parent reopens the transfer and checks payload identity, journal
contents, replay and capacity on the same running kernel.

After the source guards, the [workflow](../.github/workflows/ci.yml)
requires an explicit pass for [the signed qualification reader](../internal/hostruntime/accepted_generation_linux_test.go).
It uses a disposable root-owned workspace under the container's writable
home. This checks historical records and leaves current eligibility and
installed teardown authorization open.

The [deleted capture comparison](../internal/hostruntime/deleted_snapshot_evidence_linux_test.go)
checks each deleted pair alone before combining the histories. Two
captures of the same stopped start must agree on root and data sizes
and digests. The reader must return no history or owners on disagreement
and leave the workspace unchanged. A later start can have new contents.
CI requires the matching pair, both digest refusals and all four portable
[owner comparisons](../internal/hostruntime/deleted_snapshot_owners_test.go).
The [reboot inventory cases](../internal/hostruntime/reboot_inventory_repeated_linux_test.go)
check two ready pairs and a ready pair alongside a deleted one. Each
pair must pass separately. The combined inventory must reject root,
data or assignment drift for the same start and allow changed disks
for a later start. The runner requires the parent and all ten cases.

The interoperability step sets
`SHAPEBOX_TEST_PYTHON=/usr/bin/python3` in the pinned Go image. It builds
`./scripts/lab/release-plan-review` at `$TMPDIR/release-plan-review`,
sets mode `0700` and exports that path as `SHAPEBOX_TEST_PLAN_REVIEW`.

This step selects four offline tests by exact name, independently of
`GUARD_PATTERN`. It runs `TestReleaseNSmokeProfile` in `internal/hostruntime`
and `TestReleaseNServices`, `TestReleaseNPlanReview` and
`TestPendingRegistrationPythonStaging` in `internal/serviceinstall`.
The job checks `$TMPDIR/profiles.log` for a top-level pass from each test.
A skip or missing test fails the step even when `go test` exits successfully.
The separate [Python job](#python-tests) runs the tooling tests on Python 3.12.

The unit job requires explicit Linux passes for the inherited upgrade
observer socket pair and refusal of named, abstract, unconnected and
sequenced-packet sockets.

The PostgreSQL `httpapi` job runs the upgrade review routing tests
under the race detector. It requires explicit passes for concurrent
offers, cancellation, mixed capacity and stale review cleanup, alongside
the constructor, HTTP and handle tests.

The same job checks the private stream handshake, malformed frames,
unexpected data and cancellation before and after the offer receipt.

The PostgreSQL `machines` job requires both packet directions and
eleven explicit passes from
[the upgrade operator flow](../internal/machines/upgrade_operator_flow_integration_test.go).
The test process runs under the race detector. The compiled CLI and
control plane run without it. Login, registration and polling use one
HTTPS handler. Each success runs the CLI with the existing test profile
and a pinned review directory. The two readiness refusals check the
installer and custodian sockets, the heartbeat slot and audit events.

The three observer cases start a
[control-plane child](../internal/machines/upgrade_operator_process_integration_test.go)
with the inherited socket. Before migration, the fixture verifies that
the child URL resolves the same disposable schema, database user and
upgrade table as the parent. The child reads its database URL from a
private file. Neither child inherits database environment variables.
CI requires three verified mutual TLS heartbeats and three clean exits.
The full package run also covers the in-process handler without either
executable override. Restart measurements remain simulated.

The PostgreSQL `other` job also runs `TestPendingRegistrationIssuerHandoff`
with the race detector and the pinned image's Python interpreter. It
requires explicit passes for `inspect`, `inspect/persisted_history` and
`withdraw_unused`. The history case reads fresh issuer receipts when it
reopens the saved observations. A restart alone cannot prove removal,
and revocation must prevent reuse of the completed history. The fixture
keeps the independent history digest in memory. The
issuer uses a disposable schema. The Python producer hands the ticket
to the Go writer through private pipes. One case redeems the ticket and
checks heartbeat continuity and revocation. In the other, withdrawal
after staging prevents redemption and retirement. Restart and reboot
state are simulated. No installed ticket is read or removed.

Run the selector on Linux for release evidence. At `6f46ae269`, macOS selected
24 of the 63 Linux tests. A read-only container also needs a private writable
`/run` for the network transaction lock. The [Linux guard report](reports/s39-linux-guards-2026-12-14.md)
records the isolated setup, compiler memory limits and privileged test skip.

## Separate PostgreSQL restore checks

The [restore workflow](../.github/workflows/restore.yml) runs on demand
and on same-repository pull requests to main that touch its paths.
Changes to snapshot creation, publication, persistent snapshot types,
export or artifact verification also trigger the workflow. The disaster
recovery test creates a snapshot, publishes it to an in-memory backend
and checks the restored artifact list. Live object storage requires
separate evidence.
The [runner](../scripts/ci/restore-tests.sh) starts two disposable
PostgreSQL 16 clusters on private Unix sockets. It clears inherited
test settings, verifies distinct cluster identifiers and runs with
the race detector. A skipped case, a missing required pass, a leftover
temporary database, a leftover test role or a failed server shutdown fails
the job. The source keeps its original empty test database until shutdown.

The managed-role tests compare public and named schema restores with a
superuser baseline, check refusal before writes and retry after a grant.
Client preflight uses PostgreSQL 16 binaries and simulated version
mismatches. The scheduled copy test restores from another local directory
after retention removes the original. It cannot establish off-site durability.

The unit job requires the Android Python observer to process simulated
command replies and the Go driver to judge its output. It checks a complete
observation, a host ADB listener, a wildcard guest binding, automatic
publication, two incomplete tables and a guest warning. Only the expected
Python refusal for each malformed capture satisfies the test. The two
guest inspection paths also require separate passes for ambiguous Docker
publication data. These tests run without an Android installation.

Three Android qualification replays use separate synthetic records
and real psql reads. Each must reject stale and future heartbeats.
The retained publisher test checks recovery after a lost acknowledgement
and refuses divergent history across independent clusters. The scheduled
backup tests check interrupted retention, scratch database identity,
custody key identity, table counts, sequence values and artifact reads.
These tests use the non-root restore job because the standard integration
container lacks the required server setup.

The upgrade issuer tests start their own disposable clusters and require
24 named passes. Thirteen comparisons use the same retained review to
distinguish a pending reservation from a committed one across restarts
and recovery. Outage, stale or divergent checkpoints and lock contention
must leave the outcome unknown. The reader cannot sign or write.

The split-role round trip uses the source cluster. It requires refusal
for the runtime role and a successful restore check with a non-superuser
that can create databases. It also checks operation replay and retained
outbox rows after pruning one of two synthetic runtime observations.

Scheduled takeover and fenced startup use the second cluster after
removing the source database. Both start the control plane with TLS and
metrics listeners on loopback. After signer rotation, takeover must refuse
a missing receipt, a changed receipt under its original pin, a contradictory
receipt under a matching pin and a different valid signer. The matching
configuration must reach TLS readiness with the restored project marker
and release floor intact.

Fenced startup restores the newer point, the older point and the newer point again,
checking enrollment, heartbeat and the release floor at each startup.
Before each startup the binary must refuse a missing receipt. It must
also refuse a valid list of four retired execution keys when the receipt
requires a fifth key from the source. The test verifies that the database
and active keys match the receipt and that three configured keys leave
room for the source key. CI requires all three conflict cases. On both
later attempts it must also refuse the previous valid receipt under
the new digest. Each refusal requires the specific receipt error.
On each of those two attempts the test separately substitutes the
previous target's node CA pair and execution signing key. The current
receipt and database must still match. The binary must report the
owner-role warning, any expected release floor warning and the exact
authority refusal, exit with status one and emit no serving message.
Separate sealed restores compare 20,000 project memberships after
source removal and exercise recovery after a partial key installation.
The larger operation history fixture stays opt-in.

On GitHub-hosted Linux the runner also requires the
[scheduled disk recovery test](../internal/machines/recovery_scheduled_artifacts_integration_test.go)
and its schedule step to pass. The `--hosted-disks` option starts
SeaweedFS 4.53 on loopback with a temporary bucket and credentials.
The runner verifies both the archive and executable hashes, checks
that anonymous access fails and verifies authenticated bucket access.
It stops the store and removes its files on exit.

After removal of the source database and configuration, a missing chunk
or a one-bit change in a chunk read must prevent recovery before target
writes. A successful retry
must reconstruct and rehash both 128 MiB scratch disks. The test uses
one machine and synthetic lifecycle records. Independent storage and
guest boot still need installed verification.

The [restore worker fixture](../internal/nodeclient/publication_restore_store_integration_test.go)
uses separate prefixes in the same disposable bucket. It closes the writer
and clears the in-memory objects before opening a fresh reader. For each
manifest version, missing and damaged data chunks must produce distinct
failure reports, leave the pair unsealed and persist the abort after the
fifth counted failure. The simulated controller refuses the drain, so
this checks the pending abort only. The intact control must seal the
pair once and match both disk hashes. The helper is simulated.

The tests cover audit timestamps before and after actor removal,
customer approval after a [fenced logical restore](design/customer-preview-domains.md#fenced-logical-restore-on-24-december),
[upgrade history](reports/upgrade-fenced-history-2026-12-14.md#verification)
before and after reporting, interrupted restore, fencing and takeover.
For both seeded and archive restores the runner requires individual
passes for reload refusal after a stale withdrawal floor, replay,
unavailable authority, cancellation or a signed response with an error.
The runner also requires `TestCustomerRouteFencedRestore` to pass.
It checks that a pending route survives both snapshots unchanged
and that neither an old nor a fresh session can replay a withdrawn
assignment after restore. A separate required pass for
`TestCustomerAccessFencedRestore` checks management reads, revocation,
ticket issuance, redemption and browser attachment while an unused
ticket is still live.
Before backup the disaster recovery test prunes the earlier of two
runtime notifications. The runner requires a replay check in both
restores. Takeover must return both original receipts and reject altered
reports. Fencing must reject the old certificate. Neither may change the
stopped revision, report history or surviving events.
The takeover must also preserve the original heartbeat timestamp and
sequence when the backup clock is ahead. CI requires the stopped
observation to remain current while the node stays ineligible for new
work. Replaying the saved sequence must fail. A fresh heartbeat with
the next sequence must restore readiness under the original identity.

The separate [runtime replay test](../internal/machines/runtime_replay_restore_integration_test.go)
uses a database-only backup. It verifies that the source schema is gone
before either restore on a second cluster. CI requires the source,
fenced and takeover cases to pass. The fixture invokes the store directly
and does not test a client reconnecting over mutual TLS.

The customer authority and artifact backend are fixtures. Installed
recovery still needs separate evidence.

## What does not run, and why

| Not run | Why | Where it runs instead |
| --- | --- | --- |
| The rest of `internal/hostruntime` | The whole package runs for more than 100 minutes, its power-loss and I/O fault matrices alone for more than 30, and its root fixtures need `--privileged` (protected namespaces owned by uid 0, `/run` locks) | Lab host or Colima, by `-run` pattern, as in [the hostruntime test environment](testing/hostruntime-test-environment.md) |
| `internal/m3purge` `TestInventoryRefuses/nested_mount` | It mounts a tmpfs with `mount(2)`, which needs `CAP_SYS_ADMIN`; an unprivileged container gets `EPERM` (`operation not permitted`). The other four refusal cases of the same test run | A privileged container |
| `TestControlPlaneDisasterRecoveryDrillSeed` | Requires a private drill directory and built command binaries | [Local disaster recovery drill](../scripts/lab/control_plane_dr_drill.sh) |
| `internal/qualificationtest` with `-tags integration` | It has no test files | — |
| `internal/nodeclient` `TestPublicationWorkerStorageFullOnRealS3` (integration-tagged) | It fills an S3-compatible store and needs `SHAPEBOX_TEST_S3_STORAGE_FULL=1` and a loopback store; unset, it skips | Lab host with the S3 sidecar ([S3 contract suite](testing/s3-contract-suite.md)) |
| The `artifactscale` tests (`internal/cprecovery`, OPS-18) | An opt-in measurement harness, not a pass/fail contract: it needs a loopback S3 store and a tier plan. `lint` compiles and vets it | Lab host, as in the OPS-18 report |
| `scripts/ci/privileged-transition-guard.sh` (CKP-108 D3, `TestTransitionSpawnGuardRefusalSettlesOnRealBoot`) | It needs `--privileged` (cgroup v2 delegation, a loop XFS mount) | A disposable privileged container (Colima or the lab privileged runner) |
| `internal/hostruntime` `checkpoint_transition_validation_race_test.go` (`//go:build race`) | Only built with `-race` | Lab host |
| `-race` | Not measured for this workflow; the race detector slows the already longest jobs (`checkpoint`, machines) several times over on a 2-vCPU runner. A later scheduled job could add it | Lab host, as in [development](development.md) |
| The Python tests that `python-tests` lists as known failures, and the files it never starts ([Python tests](#python-tests)) | Pinned records, macOS-only operator tooling and one root-only fixture script | The operator Mac or the lab host |
| The `tools/terminal-assets` check (`node vendor.mjs --check`) | It reads the vendored packages from `node_modules`, which needs `npm install`; the job installs nothing | Lab host |
| KVM, Firecracker, guest images, installed hosts, Android | Not available on hosted runners | Lab |

Tests that need root but no extra capability run, because the container user is
root. Tests that skip themselves without a precondition (a missing database URL,
`root required`, a missing tool) skip in CI exactly as they do locally; a
skipped test is not evidence.

## Joint teardown fixtures

The [joint workflow](../.github/workflows/teardown-joint.yml) runs on
same-repository pull requests to `main` that change the workflow, its
runners or the listed teardown, service installation, enrollment,
qualification, launch cancellation and stop verification paths. It also supports manual
dispatch. The Linux job requires the node client to retain its qualified
identity across restart.
It runs separately from the five required checks. A skipped job provides
no evidence.

The [rollback runner](../scripts/lab/rollback-entry-test.sh) covers changes
to `internal/serviceinstall`. It requires an explicit pass for
`TestRollbackEntryUnavailable` in a separate container. The test checks
forwarding lock contention at both issuer challenges, refusal without
systemd and lock release. It also checks the stopped review and forward
freeze entry points with busy unit and configuration directories and
with both available. A blocked forwarding transaction must leave its
separate data directory empty. Two additional required cases check
a directory replaced between open and lock acquisition and a lost lock
after the last simulated forwarding write. The latter must preserve the
intent without publishing completion. The test stops before any freezer
operation and cannot verify installed recovery.

The joint runner requires explicit PostgreSQL passes for inventory
revalidation, its `assignment_plan` case and the handoff issuer snapshot.
The issuer fixtures check changes to custody and administrator status.
The portable PostgreSQL tests require both ordinary and mixed histories
to accept a bound response on every walk. Both must refuse a changed
custody digest on the twelfth read and a valid plain response to the
third challenge. These tests use simulated workspace and plan digests.

For both a single assignment and a restart, the Linux fixture must
confirm the retained plan under a second DATA lock with three fresh
signed challenges. This leaves installed lock verification open.

The joint runner requires four restart tests and their 28 subcases
under the race detector. The process test starts its own children.
The final lookup cases check the last nanosecond of the export window
and expiry while the caller still has time left. Separate directories
let the test replace either custody file without changing the other
file's parent.

The PostgreSQL parent must also pass four account disablement cases.
For each reviewer, disabling the account before signing or before the
reply must prevent release and prevent recovery of the issuer state.
Re-enabling the account requires a fresh challenge for a signed reply.

Before starting the isolated worker, the joint runner checks all six
frame boundaries and fourteen completion cases. An initial completion
must encode the entire zero-valued request. A resumed completion must
identify the pinned certificate, operation and command digest. The SQL
parent compares the operation and digest against its expected values.

For detached paired inventory the test supervisor and custodian share
the same absolute exchange deadline. The supervisor caps the exchange
at 20 seconds and enforces cancellation independently. Each challenge
must fit inside the remaining time, including both enrollment reads.
The custodian rejects an expired deadline or one beyond the cap.
A failed exchange reports its stage and the number of completed scope
reads without printing the observation, keys or signature.

The [fixture runner](../scripts/lab/teardown-joint-test.sh) needs a
non-root user for `initdb` and a local Docker socket. This job runs on
GitHub-hosted Ubuntu 24.04 directly. It verifies the Go 1.27.3 archive,
uses PostgreSQL 16 over a private Unix socket and pulls the pinned
Alpine image before starting the tests. The Linux children have no
network or host mounts. The [approval container](design/teardown-freshness.md#linux-approval-accounts-on-26-december)
uses two separate unprivileged accounts. Both swapped roles and an
extra environment variable must fail before key generation. The SQL
parent must verify a pair from the expected accounts. Two additional
containers exercise ordinary
inventory review with a standalone configuration mount and with the
installation planner's shared configuration filesystem. For both initial
and restarted workspaces, the stable review must pass and the reviewer
must refuse changes to a terminal receipt or paired history during the
last checkpoint read. The parent runs with race detection and checks
for explicit passes from all six joint tests, the ordinary `single`
and `restart` subcases and the SQL qualification comparison. It requires
evidence that the resumed client bound the original provenance and that
a heartbeat change during signing withheld the response until a fresh
review. The paired run must also reject the previous selector, verify
a fresh service identity plan and refuse both plans after administrator
demotion. It must confirm two service issuers, twelve fresh custody
processes and successful service plan verification after the fixture
restores the administrator role. The original planner must refuse a
different DATA identity before the plan challenge. The reopened reviewer
must repeat three history checks and refuse an authority outage.
The fixture releases DATA after publishing the record. A separate
descriptor must be able to lock DATA between attempts. While that
descriptor holds DATA, the reviewer must refuse before contacting the
authority and leave the competing lock intact. After release the
reviewer must acquire its own lock and hold it through
the authority callbacks. Changed decision bytes must fail before locking.
Reusing DATA must still fail before authority lookup when either the
installation intent or completion digest changes. The runner requires
all fourteen issuer input cases, including refusal of a signed reply
returned with a timeout and a signature from the preceding challenge.
Before launching the fixture the runner also requires
the valid control and refusals for a changed administrator, approval,
audit tip or role. A timeout on the third observation must fail, as
must a timeout returned with a valid signature on the final challenge.
The regular PostgreSQL job skips the six joint tests without the
isolated child.

Before starting PostgreSQL, the runner checks the signed review window
and seventeen qualified plan responses. Nine cases keep the signer and
fresh nonce fixed and change one plan field at a time. The others cover a fresh response, replay, the old wire
version, a different certificate, sequence or challenge, a refresh
without a plan and a signed reply returned with a timeout. The last
case must return no authority even when the caller's context is live.

The race-enabled run also requires explicit passes for
one-shot selector publication, file custody, selector decoding and
anchor matching. The runner requires 20 named administrator review
cases covering installation separation, owner scope, terminal state,
unique ownership and evidence fields. Changing only enrollment must
invalidate both the retained record and the signed plan response.
Five issuer record cases check a stale digest, a different request,
replacement at the fourth and eighth witness calls and a valid response.
Eleven restart cases cover approval order, enrollment, witness identity,
successor and plan changes, a stale anchor digest, replacement of either
the export or anchor at two witness calls and a valid response.
The runner requires the anchor codec test and the file recovery marker.
It checks exclusive publication and requires the restart fixture to
refuse collisions and reuse. Cancellation after creating the plan must
preserve the export and empty plan without publishing an anchor.
The runner also requires both issuer record tests and nine fresh issuer
processes. Each receives a different challenge against the same export.
Two baseline replies and one reply after restoration must verify. Five
other issuers must withhold their responses after signing when either
administrator loses access, a released reservation becomes active or
the original or restart command changes.
The supervisor checks replay refusal and counts one committed export.
A separate custodian must answer 45 distinct challenges across nine
issuers. On the eighth issuer's final lookup the same custodian signs
a different anchor digest. The issuer must refuse before requesting
scope again. The ninth issuer must accept the original record.
The runner requires the single-record bootstrap check and all
13 custody authority cases, including stale replies, mismatched selectors,
key separation, unavailable custody and deadline expiry.
The separate restart check requires twelve [reader cases](../internal/machines/teardown_inventory_assignment_reopen_test.go)
and three [child processes](../internal/machines/teardown_inventory_assignment_reopen_process_test.go).
Each child receives a fresh nonce. Only the middle run receives an
obsolete digest after signing and must return no proof or signature.
Ten [socket cases](../internal/machines/teardown_inventory_assignment_socket_test.go)
cover path validation, reply framing, signature checks, cancellation,
the parent deadline, the two-second transport limit and a successful
fresh exchange after refusal.
The final custody lookup tests demotion of either administrator and
a restored reservation. The runner checks that approvals cannot transfer
between installations and that the SQL comparison refuses overlapping
anchors and an older selection after a newer acceptance.

The [stop runner](../scripts/lab/stop-verification-joint-test.sh) builds
the race-enabled parent before the container's 300-second timer starts.
Before database startup, a separate invocation of the same isolated
binary checks launch cancellation, guest drain, handoff and torn
snapshot routes. It requires the named cases in the runner, including
four cgroup cancellation boundaries, and rejects skips. The [restart fixture](reports/launch-cancellation-2026-12-16.md#manager-retry-after-disconnect)
stops at profile validation.

The stop runner rejects skips in disk sync, publication and joint approval.
At each publication readback it tests a replaced shutdown request, a
replaced launch record and a disk mode change. Each must preserve the
unfinished shutdown and prevent another cleanup attempt.

The [approval fixture](design/authorized-stop-retry.md#one-approval-across-processes)
requires ten outcomes. Only `completed` delivers the terminal and releases
compute. The other cases keep the stop pending and reservations held.
A fresh helper must read the journal after process exit following intent
or terminal publication. Both `rollback_before_ack` and `lost_commit_ack`
require an empty approval on error and a successful retry on the same live challenge.
The fixture cancels one attempt after syncing the work directory and fails another at the
final fleet directory sync. Each must refuse replay under a live context. LNX-24 still needs
installed recovery and a durable terminal result after interruption.

To reproduce all three runs, check out the tested revision on an approved
disposable Linux host. Use a non-root account with Go 1.27.3, GCC, Git,
tar, Bash and PostgreSQL 16 binaries on PATH. The default Docker context
must use a local Unix socket. From the repository root, run

```sh
docker --context default pull alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
bash scripts/lab/rollback-entry-test.sh default
bash scripts/lab/teardown-joint-test.sh default
bash scripts/lab/stop-verification-joint-test.sh default
```

The fixtures use synthetic history. Installed authority, retained archive
review and teardown approval remain separate requirements.

## Reproducing a job on the lab host

Run the job's `run:` lines in the same image, from a worktree root:

```sh
labci-run.sh ci-unit 'export GOTOOLCHAIN=local GOFLAGS=-mod=readonly; go test -count=1 -skip "^TestInventoryRefuses$/^nested_mount$" $(go list ./... | grep -vE "/internal/(hostruntime|checkpoint|nodeclient)$")'
LABCI_PG=1 labci-run.sh ci-pg 'export GOTOOLCHAIN=local; go test -tags integration -count=1 ./internal/machines'
```

`actionlint` checks the workflow file:

```sh
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.12 -color .github/workflows/ci.yml
```

## Public repository

The repository moved to `Shapehost/shapebox` and became public on 2026-12-10.
These repository settings are on since then:

| Setting | Value | Effect |
| --- | --- | --- |
| Private vulnerability reporting | enabled | The channel [SECURITY.md](../SECURITY.md) names: the **Report a vulnerability** button on the Security tab |
| Actions: approval for fork pull request workflows | `all_external_contributors` | A workflow run for a pull request from any outside contributor waits for a maintainer's approval, not only a first-time contributor's |

A fork pull request's run gets a read-only token and no secrets; this workflow
uses none in any case. Approving a fork's run runs its code, including any
change it makes to the workflow and its `runs-on` labels: read the workflow
diff before approving. Run logs and artifacts are public too: a test must
never print a secret, a credential path's contents or private evidence.

## Enabling required checks and branch protection (human step)

**G1 is active on both base branches.** On 14 December 2026 at 20:41:12 UTC,
`ccycv` enabled [repository ruleset 29519131](https://github.com/Shapehost/shapebox/rules/29519131)
with the owner's authorization after the current merge queue cleared.
The two targets were `main` at `f3b7566ea` and
`codex/network-retention-integration` at `338161069`. No bypass was used.

The GitHub API returned active enforcement and both branches reported
`protected: true`. The effective rules for each branch matched the four
stored rules and their source ID. This was a configuration check.
It did not exercise a rejected push or an administrator bypass.

### Enforcement through PR 1192

On 16 December 2026 at 10:29 UTC, a read-only check confirmed both
targets, the administrator bypass restricted to pull requests, all five
required Actions contexts and their app ID, and the four effective rules
on each branch. The integration branch remained at `338161069` with
no rule suites returned for the preceding week.

For `main`, the GitHub rule suites covered all 58 first-parent merges
from activation at `f3b7566eab54aadcbd34164bf73a818ec25c153e`
through [#1192](https://github.com/Shapehost/shapebox/pull/1192) at
`87927b25b3314ba656ee3e322da7ee727ef4afc5`. Each suite's before and
after commits matched the first parent and merge respectively. All 232
individual evaluations reported `pass` under ruleset `29519131`, with no
recorded bypass. Each merge had exactly two parents and the same tree
as its second parent.

To repeat within GitHub's retention window, query the repository's
`rulesets/rule-suites` endpoint with `ref=refs/heads/main` and `time_period=week`. Paginate
the results, then fetch `rulesets/rule-suites/{id}` for each matching
update. Compare the four rule types, source IDs and results with the
stored rules. Match each pair of commits against the following Git
history and compare the tree IDs with `git rev-parse` using the
`^{tree}` suffix on the merge and second parent.

```sh
git log --first-parent --format='%H %P' f3b7566ea..87927b25b
```

These observations cover the recorded updates only. They do not test
a rejected push or resolve the [earlier integration review](#integration-review-still-open).

### Enforcement through PR 1292

On 26 December 2026 at 22:33 UTC both branches reported protection.
The effective rules and parameters matched active ruleset
[29519131](https://github.com/Shapehost/shapebox/rules/29519131).
The five required checks still used Actions app 15368 with strict
updates. Administrator bypass was limited to pull requests.
The integration branch remained at `338161069` with no suites in the
preceding week.

Using the month filter on the same rule suites endpoint, the review
matched all 82 subsequent first-parent merges from `87927b25b`
exclusive through [#1292](https://github.com/Shapehost/shapebox/pull/1292)
at `5840dc0618a33cb554c3b9dcf515222c0e845f3e`. Each suite matched
the first parent and the resulting merge. All 328 evaluations reported
`pass` under the same ruleset. Each merge had exactly two parents and
the same tree as the second parent. The first and last suite IDs were
`5865826340` and `6092394315`.

This review covers recorded main updates only. It leaves the earlier
integration review open. Repeat the check at release.

### Earlier observations

A read-only API check on 13 December 2026 at 22:28 UTC found that
`main` at `eb20ab604` and `codex/network-retention-integration` at
`338161069` remained unprotected. Neither branch required status checks.
The repository ruleset list, including inherited rules, was empty. Private
vulnerability reporting was enabled and the approval policy for fork
workflows was `all_external_contributors`. The [S39 review](plans/completion/delegation.md#s39)
changed no repository settings.

A second read-only check on 14 December at 17:29 UTC found `main`
at `0df30501e` and the integration branch at `338161069`. Both still
reported no protection or required checks. The ruleset list including
inherited rules was empty. These observations predate activation.

### Required and optional checks

| Check (job name, as GitHub shows it) | Required |
| --- | --- |
| `gofmt, vet, docscheck` | yes |
| `unit tests` | yes |
| `hostruntime source guards` | yes |
| `promtool check/test rules` | yes |
| `PostgreSQL 16 integration (migrations)` | yes |
| `unit tests (internal/checkpoint)` | no (long: 24 min hosted, about 37 min on the lab host) |
| `PostgreSQL 16 integration (machines)` | no (long: 24 min hosted, about 15 min on the lab host) |
| `unit tests (internal/nodeclient)` | no (about 29 min on the shared 4-CPU lab host, TST-137; 5 min hosted) |
| `PostgreSQL 16 integration (httpapi)`, `(enrollment)`, `(other)`, `PostgreSQL 16 integration (cmd/shapebox, loopback)` | no: not in the G1 list. They take a few minutes each, so the owner may add them |
| `Python tests (lab and release tooling)` | no: added on 2026-12-11, after the G1 decision, so it is not in the G1 list. It takes about 6 minutes, so the owner may add it |
| `Node tests (dashboard and lab tooling)` | no: added on 2026-12-12, after the G1 decision, so it is not in the G1 list. It takes about a minute, so the owner may add it |

An optional check still runs on every pull request and shows red when it
fails; a reviewer should not merge over a red optional check without saying why.

### Settings

The owner chose the five fast jobs on 5 December. The ruleset applies
to the two exact branch names above with no exclusions.

- GitHub blocks branch deletion and force pushes.
- Every change requires a pull request, resolved conversations and a
  merge commit. Zero approvals are required because GitHub prevents
  authors from approving their own changes. GitHub returned
  `require_extra_approval_for_unattributed_changes: true`. This extra
  Copilot review applies only with a nonzero approval count.
- The five required checks above must come from GitHub Actions
  (app ID `15368`). The branch must be up to date before merging.
- Only the repository administrator role can bypass the rules, and only
  through a pull request. Record the reason on each bypassed pull request.

To verify the settings again, use an account with ruleset write access
so GitHub includes the bypass list. These requests only read settings.
Check the stored targets, enforcement, bypass list and rules. Compare
each branch's effective rules and source ID with the stored ruleset.

```sh
repo=repos/Shapehost/shapebox
gh api "$repo/rulesets/29519131"
for branch in main codex%2Fnetwork-retention-integration; do
  gh api "$repo/branches/$branch" --jq '{name,protected}'
  gh api --paginate "$repo/rules/branches/$branch"
done
```

### Integration review still open

[PR #1067](https://github.com/Shapehost/shapebox/pull/1067) merged the
integration branch into `main` on 12 December, before enforcement began.
Merge commit `eb20ab604` has second parent `338161069`. Both have tree
`7692ddad0a3eff3c8832c653d0f02a6fe96f2cb6`. This establishes which
content entered main. The [G2 plan](reports/g2-main-merge-plan-2026-12-06.md)
and [secrets scan](reports/g2-secrets-scan-2026-12-06.md) leave the
eight-area review against the register and the owner's sign-off to
be evidenced. Keep [GOV-01](security/findings-register.md#gov-01)
open until that evidence is recorded, including any review performed
after the merge and changes since the reviewed tree. The
[15 December inventory](reports/g2-integration-delta-2026-12-15.md)
maps register changes and unresolved checks across all eight areas.

The [LNX-24](reports/g2-lnx24-2026-12-15.md) and
[LNX-25](reports/g2-lnx25-2026-12-15.md) supplements bring the inventory
to 702 findings. The [16 December comparison](reports/g2-integration-delta-2026-12-16.md)
checks 31 changed register entries and records further regression runs.
It leaves the owner decision open.
The [27 December comparison](reports/g2-integration-delta-2026-12-27.md)
separates citation updates from eight changed descriptions and reconciles
the A3 sample change.
