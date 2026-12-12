# Hosted source checks (CI)

`.github/workflows/ci.yml` runs the repository's source checks on GitHub-hosted
runners. It is the source part of [GOV-01](security/findings-register.md#gov-01).
It does not make any check required and does not protect any branch. Those are
owner settings (see [Enabling required checks and branch protection](#enabling-required-checks-and-branch-protection-human-step)).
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

Every regular job runs on a GitHub-hosted `ubuntu-24.04` runner. The repository
is public (since 2026-12-10), so these runners cost no Actions minutes, and
the fourteen jobs of a run start in parallel; a run takes about 25 minutes,
set by its two longest jobs.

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
| Service containers take no command line, so the runner's `-c max_wal_size=96MB -c fsync=off` cannot be passed | The enrollment suite: the default 1 GB of WAL filled the 900 MB tmpfs, PostgreSQL PANICked (`could not write to file "pg_wal/…": No space left on device`) and every later test got `the database system is in recovery mode` | `POSTGRES_INITDB_ARGS: -c max_wal_size=96MB -c fsync=off` (`initdb -c`, PostgreSQL 16 and later, writes them to `postgresql.conf`); the health check uses TCP (`pg_isready -h 127.0.0.1`) so the entrypoint's socket-only init server does not count as ready |

## Jobs

All jobs run in parallel on GitHub-hosted runners ([where it runs](#where-it-runs)).
The lab times below are from the lab-host runner
with `GOMAXPROCS=2` and `-p 2`, close to a 2-vCPU hosted runner, with a warm
build cache. The hosted times are wall times of the whole job on
`ubuntu-24.04`, including container start, checkout, cache restore and the build.

| Job | Commands | Lab (test time) | Hosted (job) |
| --- | --- | --- | --- |
| `lint` | `gofmt -l .` (must print nothing), `go vet ./...`, `go vet -tags integration ./...`, `go vet -tags artifactscale` of the packages with an `artifactscale` file (today `internal/cprecovery`), `go test ./internal/docscheck` | 17 s | 2 min 52 s |
| `unit` | `go test` of every package except `internal/hostruntime`, `internal/checkpoint` and `internal/nodeclient`, with one skip (below) | 178 s | 10 min 44 s |
| `checkpoint` | `go test ./internal/checkpoint`; its own job because it is the slowest package after hostruntime (`TestCheckpointIOErrorInjectionAtEveryDurableBoundary` alone took 557 s) | 767 s | 24 min 27 s |
| `nodeclient` | `go test ./internal/nodeclient`, `-timeout 110m`; its own job because the package takes about 29 minutes on the 4-CPU lab-host runner ([TST-137](security/findings-register.md#tst-137)) | 1,714 s (4 CPUs) | 4 min 50 s (test 174 s) |
| `postgres` (machines) | `go test -tags integration ./internal/machines` | 770 s | 24 min 21 s |
| `postgres` (httpapi) | `go test -tags integration ./internal/httpapi` | 139 s | 5 min 59 s |
| `postgres` (migrations) | `go test -tags integration ./migrations` | 19 s | 2 min 25 s |
| `postgres` (enrollment) | `go test -tags integration ./internal/enrollment` | 120 s | 4 min 45 s |
| `postgres` (other) | `go test -tags integration` of every other package that has an integration-tagged test file or a test that reads `SHAPEBOX_TEST_DATABASE_URL`, found at run time (the job prints the list and fails if it is empty). Today: `./cmd/control-plane`, `./internal/audit`, `./internal/auth`, `./internal/cprecovery`, `./internal/m3teardown`, `./internal/operations`, `./internal/sharedlimit`, `./internal/snapshotstore` and `./scripts/lab/d03-cp-observe` | 46 s | 5 min 4 s |
| `postgres-vmctl` | `go test -tags integration ./cmd/shapebox` against a service container published on the runner's `127.0.0.1:5432`, in the same `golang:1.27.3` image started with `docker run --network host` (below); the step also fails if any of its four database tests did not pass | — | 2 min 15 s |
| `hostruntime-guards` | `go test -run "$GUARD_PATTERN" ./internal/hostruntime` (the source-guard, pin and refusal tests, below), then `TestHostPathInventoryGuard` in `internal/hostpath` | 3 s + 11 s | 3 min 54 s |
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
with the full history (`fetch-depth: 0`), `bash` and `openssl`.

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
| 15 lab fixture tests (`test_checkpoint_ack_fixture.py` and the tests that reuse its `ArgumentTests`) | 23 | They assert the old host guard text (`Wrong host or user`; `Wrong host` in the two `test_publication_memory*` files) and do not stub the SMBIOS UUID that `lab_identity.require_lab` reads first. That read fails for a non-root user on Linux and on macOS; as root the guard raises its new text. The files are recorded by digest in evidence source manifests under `docs/reports/evidence/`, so they are not edited |
| 7 tests of the operator Mac's tooling (`test_m3_lab02_fresh.py`, six `test_m5_*` files) | 9 | They assert that `/bin/bash` is 3.2 or run a script that reads modes with BSD `stat -f`. On macOS every test of these files must pass; on Linux exactly the listed tests must fail |
| `scripts/lab/test_local_snapshot_apt.py` | — | A root-only fixture script, not a unittest file; never started |
| 7 files under `internal/m3teardown/testdata/` | — | Frozen copies of old installers that the Go tests read as data; never started |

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

`node-tests` ("Node tests (dashboard and lab tooling)") runs the Node tests of
the dashboard (`internal/httpapi`) and of the lab tooling (`scripts/lab`),
which no other job starts. Like `python-tests` it has no routing expression
(`runs-on: ubuntu-24.04`). It uses no container, no secret, no `npm install`
and no network after checkout and `actions/setup-node` (pinned by commit SHA,
`package-manager-cache: false`). Node is pinned to 22.22.3, the version the M3
and M5 reports cite. The tests use only Node's built-in modules.

[`scripts/ci/node-tests.sh`](../scripts/ci/README.md#node-testssh) runs each
file through `node:test` and prints one line per file. Known failures are
listed per test, with the same rules as `python-tests`: in a listed file the
set of failing tests must be exactly the listed test names. The script fails
when any other test fails, when a file does not load, crashes, times out
(120 s per file) or runs no test, when a listed test passes and when a listed
file no longer exists. A new test file needs no entry: it runs. Nothing is
retried: no Node test has been seen to fail intermittently. On the base of
2026-12-12, of 20 tracked files, 18 ran and passed: 251 tests, of which 2
were skipped by their own preconditions and 1 failed as listed.

| Listed | Tests | Why |
| --- | --- | --- |
| `scripts/lab/persistent_workflow_browser_signals_test.mjs` | 1 (`desktop transport paths and protocol match the dashboard and gateway`) | It asserts that `desktop_ui.js` and the pinned M3 adapter (`persistent_workflow_browser.mjs`, digest-pinned by `stage.py`) use the same desktop subprotocol name. R6 renamed the dashboard's; the adapter keeps the old one and cannot change ([#1056](https://github.com/Shapehost/shapebox/pull/1056)) |
| `scripts/lab/persistent_workflow_browser_desktop_test.mjs` | — | Never started. It launches Chromium through `loadBrowser()` of the pinned `snapshot_recovery_browser.mjs`, which looks only for the `playwright` package and one operator-machine path, neither of which a hosted runner has. Where a browser exists its 13 Chromium tests fail anyway: the M3 executor fake `memory_probe_fake.mjs` (recorded by digest) upgrades with the subprotocol names from before R6 (#1056) |
| `scripts/lab/persistent_workflow_browser_integration_test.mjs` | — | Never started: it launches Chromium the same way |

`scripts/lab/m3_fm_t2_browser_test.mjs` skips its two end-to-end tests, which
need a Playwright module named by an environment variable and `openssl`; the
job sets none. The `skip` column of the script's table shows them.

The script sets `umask 022` and unsets every `NODE*` variable except its own
`NODE` (`NODE_OPTIONS` would load code into every node process the tests
start). Each file gets a private `TMPDIR` under the runner's temporary
directory.

### Why `cmd/shapebox` has its own job

`cmd/shapebox`'s database tests (`TestOIDCMappingCLIActualPostgreSQL`,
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
unchanged. The job also runs `TestLocalRecoveryDatabaseGuardRejectsOverrides`,
which is integration-tagged and needs no database.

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

## What does not run, and why

| Not run | Why | Where it runs instead |
| --- | --- | --- |
| The rest of `internal/hostruntime` | The whole package runs for more than 100 minutes, its power-loss and I/O fault matrices alone for more than 30, and its root fixtures need `--privileged` (protected namespaces owned by uid 0, `/run` locks) | Lab host or Colima, by `-run` pattern, as in [the hostruntime test environment](testing/hostruntime-test-environment.md) |
| `internal/m3purge` `TestInventoryRefuses/nested_mount` | It mounts a tmpfs with `mount(2)`, which needs `CAP_SYS_ADMIN`; an unprivileged container gets `EPERM` (`operation not permitted`). The other four refusal cases of the same test run | A privileged container |
| `TestControlPlaneDisasterRecovery` and `TestControlPlaneDisasterRecoveryDrillSeed` (`internal/machines`) | They need `SHAPEBOX_TEST_POSTGRES_BIN` (PostgreSQL client tools, which the Go image does not have) and a second server in `SHAPEBOX_TEST_RESTORE_DATABASE_URL`; unset, they skip | The local DR drill (`scripts/lab/control_plane_dr_drill.sh`) |
| `internal/qualificationtest` with `-tags integration` | It has no test files | — |
| `internal/nodeclient` `TestPublicationWorkerStorageFullOnRealS3` (integration-tagged) | It fills an S3-compatible store and needs `SHAPEBOX_TEST_S3_STORAGE_FULL=1` and a loopback store; unset, it skips | Lab host with the S3 sidecar ([S3 contract suite](testing/s3-contract-suite.md)) |
| The `artifactscale` tests (`internal/cprecovery`, OPS-18) | An opt-in measurement harness, not a pass/fail contract: it needs a loopback S3 store and a tier plan. `lint` compiles and vets it | Lab host, as in the OPS-18 report |
| `scripts/ci/privileged-transition-guard.sh` (CKP-108 D3, `TestTransitionSpawnGuardRefusalSettlesOnRealBoot`) | It needs `--privileged` (cgroup v2 delegation, a loop XFS mount) | A disposable privileged container (Colima or the lab privileged runner) |
| `internal/hostruntime` `checkpoint_transition_validation_race_test.go` (`//go:build race`) | Only built with `-race` | Lab host |
| `-race` | Not measured for this workflow; the race detector slows the already longest jobs (`checkpoint`, machines) several times over on a 2-vCPU runner. A later scheduled job could add it | Lab host, as in [development](development.md) |
| The Python tests that `python-tests` lists as known failures, and the files it never starts ([Python tests](#python-tests)) | Pinned records, guard tests that do not stub the host identity, macOS-only operator tooling and one root-only fixture script | The operator Mac or the lab host |
| The Node tests that `node-tests` lists as known failures, and the browser tests it never starts ([Node tests](#node-tests)) | A pinned M3 adapter and executor fake that keep the subprotocol names from before R6; no Playwright or Chromium on hosted runners | The operator Mac or the lab host |
| The `tools/terminal-assets` check (`node vendor.mjs --check`) | It reads the vendored packages from `node_modules`, which needs `npm install`; the job installs nothing | Lab host |
| KVM, Firecracker, guest images, installed hosts, Android | Not available on hosted runners | Lab |

Tests that need root but no extra capability run, because the container user is
root. Tests that skip themselves without a precondition (a missing database URL,
`root required`, a missing tool) skip in CI exactly as they do locally; a
skipped test is not evidence.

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

The workflow runs as soon as it is on a base branch, but nothing requires it,
and both base branches are unprotected. These are repository settings that only
an owner or admin can change. The repository is public, so hosted runs use no
Actions minutes; one run is fourteen jobs.

The owner decided on 2026-12-05 (decisions brief G1, GOV-01): the fast jobs are
required, the long jobs stay optional, and `main` and the integration branch
are protected with pull requests required and a recorded owner bypass.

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

All pull requests come from the owner's account, and GitHub never lets an
author approve their own pull request. A rule that requires one approval would
therefore turn every merge into an owner bypass, and a bypass that happens on
every merge records nothing. The recommended ruleset requires the pull request
and the checks, not an approval; the bypass stays for the exceptional merge.

1. Merge this workflow into `codex/network-retention-integration` (and later
   `main`), then let one run finish so that the check names exist.
2. Settings → Rules → Rulesets → New branch ruleset, targeting `main` and
   `codex/network-retention-integration`, enforcement Active:
   - Restrict deletions; block force pushes.
   - Require a pull request before merging, with **0 required approvals**
     and conversation resolution required. Allowed merge method: merge
     commit only (the project never squashes or rebases).
   - Require status checks to pass, with the five required checks above.
     Require branches to be up to date before merging.
   - Bypass list: the owner (Repository admin role), mode "For pull requests
     only", so a bypass is still a pull request and GitHub records it. With 0
     required approvals a bypass is needed only to merge over a red or missing
     required check (a hosted outage, a known flaky test).
3. Record each bypass merge (pull request, reason) in the pull request itself,
   and who enabled the ruleset and when in the GOV-01 row.
4. Optionally require that actions are pinned by SHA
   (Settings → Actions → General); this workflow already complies.

**Alternative: 1 required approval.** The same ruleset with 1 approval
(dismiss stale approvals on new commits) is the stricter setting once a second
maintainer or a review account can approve. With the owner as the only
maintainer every merge then goes through the bypass, so the bypass log stops
telling exceptional merges apart from ordinary ones. Switch to it when someone
other than the author can approve.

With the CLI (an admin token is needed; classic protection, example for the
integration branch; a ruleset is the better fit because of the bypass list):

```sh
gh api -X PUT repos/Shapehost/shapebox/branches/codex%2Fnetwork-retention-integration/protection \
  --input protection.json   # required_status_checks.contexts = the five required checks
```

Turning this on does not by itself review the roughly one thousand commits
already on the integration branch ([#138](https://github.com/Shapehost/shapebox/pull/138));
that review is the other half of GOV-01.
