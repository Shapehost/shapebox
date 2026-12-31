# INS-01 signed helper candidates on 31 December 2026

**Both test candidates preserved the initialized workspace.** The healthy
candidate returned HTTP 200 on all three starts. The failure candidate
returned the expected HTTP 503 twice while the helper stayed live.
These measurements cover the default Linux profile on a drained guest.

## Signed inputs

The [earlier measurements](upgrade-helper-start-2026-12-30.md) showed
why a fresh start can change the workspace. The test release
`v0.0.0-ci.4` still declares startup writes. The next two test releases
require existing fleet and qualification directories. They refuse to
create a missing binding for an explicit profile. They retain the
existing path, permission, binding and lock checks.

| Test version | Signed rollback floor | Declares startup writes | Source commit |
| --- | --- | --- | --- |
| `v0.0.0-ci.4` | `v0.0.0-ci.3` | Yes | `40f7d005940b4f5af11bda1d2874cc4837237303` |
| `v0.0.0-ci.5` | `v0.0.0-ci.4` | No | `77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7` |
| `v0.0.0-ci.6` | `v0.0.0-ci.5` | No | `a7a317deaa4f16678542f3f1f9b9594decbfbb0c` |

In a disposable clone with the complete `ci.4` history, run
`python3 -B scripts/lab/ins01_rollback_sources.py`. The
[source generator](../../scripts/lab/ins01_rollback_sources.py)
checks the pinned Git blobs, uses a temporary index, writes Git objects
and checks both commit IDs. The optional `--create` flag creates two
local test branches in one transaction. It refuses to overwrite an
existing branch. Never merge or publish the generated branches or ship
these binaries. Only `ci.6` makes the helper's generation operation
return a recovery error. The verifier and service manager stay unchanged.

Build each candidate twice for Linux amd64. Verify the archive and
extracted executables against the signed format-4 manifest and the
trusted test publisher. Check both the accepted epoch and rejection at
a higher security floor. Use independently reviewed release pairs,
schema 118 and epoch 0. Keep signing material outside the guests.

## Repeat the measurements

Follow the [drained helper procedure](../testing/upgrade-installed-helper.md#measure-helper-startup)
with the following changes. The observer at
`b0116c11460fadedf685b910cc9e8785f1792bef` requires the exact pair
selected by `SHAPEBOX_INS01_DRAINED_VM`. The observer and its selectors
are available only with the Linux integration and `ins01vm` build tags.

1. For guest A use `disposable-helper-ci5-v1` with `ci.4` and `ci.5`.
   Start `ci.4` on an empty workspace, stop it, then start and stop
   `ci.5` twice on that workspace.
2. For guest B use `disposable-helper-ci6-v1` with `ci.5` and `ci.6`.
   Reproduce the exact directory layout measured after the first stop
   on A. Check its digest before the first start. Start and stop `ci.5`
   once, then start and stop `ci.6` twice.
3. For each guest, use a fresh Ubuntu 24.04 systemd VM, XFS, restricted
   networking and the default profile with a qualification reserve.
   Use separate PostgreSQL 16 migration and runtime roles. Disable
   migration login after setup. Stop the private control plane before
   projecting helper files. Keep the node service absent. Put the
   plan-pinned node configuration at the installed preflight path with
   root ownership and mode 0600. Recheck preflight for each executable.
4. While serving, query `GET /v1/linux-smoke/generation` over the
   helper socket as the node UID. Verify the peer process and bracket
   the sample with two successful process metrics calls. Require a
   generation observation with restricted networking for `ci.4` and
   `ci.5`. Require exactly HTTP 503 and `generation unavailable` for
   `ci.6`. Reject any process replacement, restart or missing sample.

## Observations

| Guest | Start | Helper | Before | Serving | Stopped | Generation |
| --- | --- | --- | --- | --- | --- | --- |
| A | 1 | `ci.4` | Empty | Initialized | Initialized | 200 |
| A | 2 | `ci.5` | Initialized | Initialized | Initialized | 200 |
| A | 3 | `ci.5` | Initialized | Initialized | Initialized | 200 |
| B | 1 | `ci.5` | Initialized | Initialized | Initialized | 200 |
| B | 2 | `ci.6` | Initialized | Initialized | Initialized | 503 |
| B | 3 | `ci.6` | Initialized | Initialized | Initialized | 503 |

The empty workspace had one root directory owned by UID and GID 0.
Initialization added `fleet/` and `qualification/`, each owned by UID 0
and GID 61002. All three directories had mode 0700. There were no
files. The independent directory walk and tagged Go observer agreed
at all 18 boundaries. Each helper had a distinct systemd invocation,
zero restarts and a normal exit with status zero. The sockets and helper
cgroup were absent after each stop. The VMs and temporary media were
retired after receipt verification.

Two earlier attempts were excluded. The first tried migration with the
restricted account. The second omitted the owner-only node configuration
required by the installed preflight. Both guests were retired before
repeating the measurements.

| Evidence | SHA-256 |
| --- | --- |
| Empty workspace | `6dc190efa801f2d279145735a347c92cea2b30d14b55266d33f6bd6ee276f72b` |
| Initialized workspace | `3af50421fcca79bc1e1919256bbb8d0fb847f60f511f65d732fc5a8fce84fbcf` |
| `ci.4` archive | `fdc6bda9ea7dde068213c1e3c661a2f4cd5681ffd38e4aee474b2a4c3523210e` |
| `ci.4` agent | `d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad` |
| `ci.4` helper unit | `325e67b1fdd13fa269e8e9d4fdf01115c87cef78971f2bae595da83c71cac284` |
| `ci.5` archive | `e1612ab4deca0d3b206bced178d3cd92d9ffa55341189f665969ca38d7d3c567` |
| `ci.5` agent | `1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9` |
| `ci.5` helper unit | `fe0e67a1c9098808fedcef1e57f7a547af537b0a7fc83f9e7a823b6af2d5e87a` |
| `ci.6` archive | `7d9b91b11cb1f4d91da19a5bd06e01af1333030cc9d39a2264fb25a2065c89e0` |
| `ci.6` agent | `39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583` |
| `ci.6` helper unit | `56f0bf15211b01cb478ceedc1b1e0b6ceee0d7c9091d3de93a7bb4bd98e522cd` |
| Observer executable | `9ffd482f4362d69ebdb0eafcc39eca121aa8f94fdf0e5e1b4803d2850c03d954` |
| Guest A pair review | `099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7` |
| Guest A result | `03d03fe0e0fa42f4ec954c797187ef998711954fa06adcc47a8d7c85657bbae3` |
| Guest B pair review | `6b18249c26608e0a581bc165d6572fa20679ca903d49209ff11abcd5d8c250e0` |
| Guest B result | `13e9f20524deace5e8c75d7d26bcc95c700497a4ecc9d290f59481c017fa9bb3` |

This comparison covers relative paths, modes, ownership and file bytes
at the sampled boundaries. It cannot exclude a transient write between
samples. The [installed forward trial](upgrade-installed-forward-2026-12-31.md)
subsequently completed one upgrade. A separate
[installed rollback](upgrade-installed-rollback-2026-12-31.md) restored
the source on a fresh installation. Live tenant recovery and production
signing require separate evidence.
