# L08d private teardown observation

This fixture reproduces the unsigned Linux amd64 executable for
`service-split-369368dfb1a4`. Its report identifies the pinned planner revision.
Use the build script to keep that revision accurate. Building this directory
directly would link the current checkout while reporting the pinned revision.

From the repository root, with Git, Python 3, shasum, Go 1.27.3 on PATH,
and the pinned modules already cached, choose a new output directory.

```sh
scripts/lab/testdata/l08d-plan/build.sh ./l08d-private
```

The script uses a temporary detached worktree at
`ee32dee60912ed2422a58d27bf6ab55bca4196c1` and overlays the original entrypoint
at `cmd/private-teardown-plan/main.go`. The clean VCS stamp covers the underlying
tree. The script separately checks the entrypoint hash, runs native refusal tests
and Linux vet, compares two builds, checks linked symbols and requires the
observed executable SHA-256
`fe2060f4ae4a79c1cf7966642ce35ff3dcb6dcf9a3b64a7da8cf2b875b7f4370`.
Use `plan-a` only after a successful build. The script never runs that binary.

On the designated installation the invocation is `./plan-a` as root with a
trusted system PATH and no arguments. It reads the protected install plan at
`/opt/agents-cloud-lab/service-split-369368dfb1a4/apply-plan.json` and requires
`/var/lib/agents-cloud` as the data directory. It supplies no inventory or
decision and disables both mutation hooks. Planning has a five-minute timeout.

Keep the JSON stdout private. Exit 0 covers both `planned` and
`planned_not_applicable`. Inspect `applicable` and `unattributed` before
interpreting the result. Exit 2 indicates refusal or output failure.
The summary grants no authority to apply teardown or accept data loss.
