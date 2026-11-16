# Current integration: native ARM64 development Compose acceptance

Exact source `0b36d2a9a249236648ac29d365eeed0a82ae3263` built successfully through
the repository's control-plane Dockerfile and passed the reusable acceptance
driver on the native ARM64 Colima daemon. This is a fresh current-source execution,
distinct from the earlier e98d9b6 reference-image driver test.

The [build log](evidence/current-compose-0b36d2a/build.log),
[build result](evidence/current-compose-0b36d2a/build-result.json), and
[acceptance receipt](evidence/current-compose-0b36d2a/acceptance.json) are bound by
the [evidence index](evidence/current-compose-0b36d2a/index.json).
The build used the Dockerfile's pinned Go builder and target `linux/arm64`.
Runtime image ID is `sha256:21abc755cba49a3b5dfa0f4c19712009ee681988988129fc19a27287b0e6cd13`.
All three extracted ELF executables matched the actual ARM64 host. Their hashes
are recorded separately from the operator-supplied revision label; this is not
registry publication or independent image-signature verification.

The isolated `ac-accept-829014ad6e3e202c` project passed:

- Fresh private volume initialization and expected refusal of initializer replay.
- CA-verified HTTPS bootstrap, login and discovery of the newly created project.
- Configured 512 MiB/one-CPU service limits, nonprivileged control plane with
  readonly root and dropped capabilities, loopback-only HTTPS and unpublished DB.
- Retained volumes across down/up, new service container IDs, and continued
  validity of the original session and project state.
- Explicit disposable-project cleanup, including absence of its three volumes,
  containers and networks.
- Preservation of pre-existing running container ID/name pairs. No concurrent
  additions were observed; this does not prove application health or firewall state.

The local private directory retains HTTP bodies, cookies and bootstrap input;
only allowlisted receipts and reviewed non-secret build output are committed.
No lab or parent-server operation was performed for this acceptance.

Browser interaction and node/KVM execution were not exercised. Native amd64,
installed host transition execution, fresh reliability cycles, production trust,
upgrade/rollback and full M0–M7 remain separate gates. New policy/preparation API
semantics were validated by their source/HTTP/PostgreSQL tests, not invoked by
this bootstrap-and-restart run.

## Separate probe test evidence

The source integrated by PR233 was reviewed at
`f4b32bb7f85c1f9c8ee801445a6afb0c988ae655`. Its Linux ARM64 test binary SHA256 was
`2f8ea6c7166ee7c95d4c81ad6f743b2fd7ff399167d9762c8c7cf4f5434ebeed`.
[All eleven selected top-level tests passed without skips](evidence/current-compose-0b36d2a/probe-linux-passed.log),
including the blocking-inspector expiry regression. Test Docker used the existing
reviewed diagnostic image, no network, readonly root, explicit UID0, `--init`,
and private HOME/TMPDIR storage beneath `/run`.

The [original fixture failure](evidence/current-compose-0b36d2a/probe-linux-original-fixture-failure.log)
and [public-temp fixture refusal](evidence/current-compose-0b36d2a/probe-linux-temp-fixture-failure.log)
remain preserved. The original fixture incorrectly derived hashes with UID/GID0;
it was corrected to bind valid service identities before derivation. The container
test process also needed `--init` to avoid being PID1, and the protected path
fixture needed private TMPDIR. Production ownership/path checks were not relaxed.

Positive manager tests inject the backing/resource inspector. The actual process
test rejects live and reused numeric PIDs. These results prove the tested binding,
cancellation and refusal paths; they do not establish a positive installed
cgroup/backing-file death observation, terminal authority, or restore readiness.
