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

A newer push to the same pull request cancels the older run. Runs on the two
base branches are never cancelled.

## Ground rules

- `permissions: contents: read` for the whole workflow. No job gets a token
  with write scope, and checkout does not keep its credentials
  (`persist-credentials: false`).
- No secrets, no deploy, publish or release steps, and no self-hosted runners.
  The PostgreSQL password in the workflow is a fixed value for a throwaway
  service container that exists only for one job; it is not a secret.
- Every action is pinned by commit SHA (the tag is in a comment), and every
  container image by digest: `golang:1.27.3`, `postgres:16.16-trixie` and
  `prom/prometheus:v2.55.1`.
- `GOTOOLCHAIN=local`, so the pinned Go 1.27.3 in the image is the compiler
  (see [development](development.md)), and `GOFLAGS=-mod=readonly`.
  `-buildvcs=false` is set because the checkout belongs to the runner user, not
  the container's root, so `git` would refuse VCS stamping ("dubious
  ownership"); no test needs the stamp.
- Go modules and the build cache are cached per job with `actions/cache`, keyed
  on `go.sum`. A cache entry is written once per `go.sum` and job; later runs
  restore it and rebuild what changed.

### Same environment as the lab-host runner

Every Go job runs inside `golang:1.27.3` as root, without `--privileged`, with
`--tmpfs /tmp:exec,size=4g`. That is the container the lab-host runner
(`labci-run.sh`) starts, so running a job's commands there reproduces the job.
The PostgreSQL jobs use a `postgres:16.16-trixie` service container on a
tmpfs data directory, as the runner's `LABCI_PG=1` does.

## Jobs

The jobs run in parallel. Times are from the lab host (8 CPUs per container);
expect roughly two to three times as long on a 2-vCPU hosted runner.

| Job | Commands | Lab time |
| --- | --- | --- |
| `lint` | `gofmt -l .` (must print nothing), `go vet ./...`, `go vet -tags integration ./...`, `go test ./internal/docscheck` | TODO |
| `unit` | `go test` of every package except `internal/hostruntime` and `internal/checkpoint`, with one skip (below) | TODO |
| `checkpoint` | `go test ./internal/checkpoint` (its own job because it is the slowest package after hostruntime) | TODO |
| `postgres` (4 jobs) | `go test -tags integration` of `./internal/machines`, `./internal/httpapi`, `./migrations` and `./internal/enrollment`, each against its own PostgreSQL 16 service (`AGENTS_CLOUD_TEST_DATABASE_URL`) | TODO |
| `hostruntime-guards` | `go test -run "$GUARD_PATTERN" ./internal/hostruntime` (26 source-guard and refusal tests), then `TestHostPathInventoryGuard` in `internal/hostpath` | TODO |
| `promtool` | `promtool check rules packaging/prometheus/*.yml` and `promtool test rules packaging/prometheus/tests/*.test.yml` with Prometheus v2.55.1, in the pinned image with no network | TODO |

`internal/docscheck` and `internal/metrics/rulecheck` are ordinary unit tests,
so they also run in `unit`; `lint` runs docscheck on its own so that a citation
drift is reported by name.

### The hostruntime guard selection

`GUARD_PATTERN` in the workflow selects tests whose names contain `Guard` plus
the `go/ast` source scans whose names end in a fixed list of suffixes
(`Classified`, `ArePinned`, `OnlyThroughTheSeam`, …). To see what it selects:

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
| `TestControlPlaneDisasterRecovery` and `TestControlPlaneDisasterRecoveryDrillSeed` (`internal/machines`) | They need `AGENTS_CLOUD_TEST_POSTGRES_BIN` (PostgreSQL client tools, which the Go image does not have) and a second server in `AGENTS_CLOUD_TEST_RESTORE_DATABASE_URL`; unset, they skip | The local DR drill (`scripts/lab/control_plane_dr_drill.sh`) |
| Integration-tagged packages other than the four above (`internal/auth`, `internal/operations`, `internal/m3teardown`, `internal/sharedlimit`, `internal/snapshotstore`, `internal/cprecovery`, `internal/qualificationtest`, `cmd/control-plane`, `cmd/vmctl`, `scripts/lab/d03-cp-observe`) | TODO | TODO |
| `-race` | Doubles or triples the PostgreSQL suites' time on a 2-vCPU runner | Lab host, as in [development](development.md) |
| Python and Node tests under `scripts/` and `tools/` | Out of scope for this first workflow (Go and Prometheus rules only) | Lab host |
| KVM, Firecracker, guest images, installed hosts, Android | Not available on hosted runners | Lab |

Tests that need root but no extra capability run, because the container user is
root. Tests that skip themselves without a precondition (a missing database URL,
`root required`, a missing tool) skip in CI exactly as they do locally; a
skipped test is not evidence.

## Reproducing a job on the lab host

Run the job's `run:` lines in the same image, from a worktree root:

```sh
labci-run.sh ci-unit 'export GOTOOLCHAIN=local GOFLAGS="-mod=readonly -buildvcs=false"; go test -count=1 -skip "^TestInventoryRefuses$/^nested_mount$" $(go list ./... | grep -vE "/internal/(hostruntime|checkpoint)$")'
LABCI_PG=1 labci-run.sh ci-pg 'export GOTOOLCHAIN=local; go test -tags integration -count=1 ./internal/machines'
```

`actionlint` checks the workflow file:

```sh
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.7 -color
```

## Enabling required checks and branch protection (human step)

The workflow runs as soon as it is on a base branch, but nothing requires it,
and both base branches are unprotected. These are repository settings that only
an owner or admin can change, and whether to change them is the owner's call
(GOV-01). The repository is private, so hosted runs use the account's Actions
minutes: one run is ten jobs.

1. Merge this workflow into `codex/network-retention-integration` (and later
   `main`), then let one run finish on each branch so that the check names
   exist.
2. Settings → Rules → Rulesets → New branch ruleset (or Settings → Branches →
   Add classic protection rule), targeting `main` and
   `codex/network-retention-integration`:
   - Require a pull request before merging, with at least one approval, and
     dismiss stale approvals on new commits.
   - Require status checks to pass, and require branches to be up to date. Add
     the checks by their job names: `gofmt, vet, docscheck`, `unit tests`,
     `unit tests (internal/checkpoint)`, the four
     `PostgreSQL 16 integration (…)` checks, `hostruntime source guards` and
     `promtool check/test rules`.
   - Block force pushes and deletions.
   - Decide who may bypass (none, or named admins), and whether the rule also
     applies to admins.
3. Optionally require that actions are pinned by SHA
   (Settings → Actions → General); this workflow already complies.
4. Record who enabled what and when in the GOV-01 row.

With the CLI (an admin token is needed; example for the integration branch):

```sh
gh api -X PUT repos/ccycv/agents-cloud/branches/codex%2Fnetwork-retention-integration/protection \
  --input protection.json   # required_status_checks.contexts = the job names above
```

Turning this on does not by itself review the roughly one thousand commits
already on the integration branch ([#138](https://github.com/ccycv/agents-cloud/pull/138));
that review is the other half of GOV-01.
