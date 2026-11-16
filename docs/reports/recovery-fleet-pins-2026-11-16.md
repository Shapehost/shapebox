# Retained fleet identity and transition preparation checks

A read-only lab observation verified the original helper configuration and smoke
profile still point to the retained 13345 runtime. The root workspace has device
64784/inode 117314686; its fleet directory has device 64784/inode 268656714. Both
are root-owned mode 0700. The fleet directory's group is 61002; it is not a new
root-group directory. The existing `runtime-base-profile.json` binds profile
`f96b276432ac2d2e806a413b073dee440842f6d131d67de65be1b90d2dd13809`.
[Exact sanitized observation](evidence/recovery-fleet-pins/observation.txt).

These observations supply expected identities for the proposed recovery-only
helper. They do not establish that its startup or mutation path works. The helper
must refuse absent or changed retained directories/bindings without bootstrapping
a replacement fleet or changing the recorded generation. No helper was started
and no runtime files were changed during this observation.

## Transition preparation source verification

[PR #225](https://github.com/ccycv/agents-cloud/pull/225) merged as `76423a7` after
root review of final source `fb308b49b71c41d288fa1550d7be4cc833003a34`. Final actual
isolated PostgreSQL tests passed: machines 5.587 seconds, migrations 1.048 seconds.
The checks cover authority/replay without machine admission, seven authority or
freshness refusals, and schema 49-to-50 history preservation. The
[final log](evidence/recovery-fleet-pins/transition-preparation-pg.txt) is source-bound.
Earlier fixture failures remain in the protected local test logs and are described
in the transition admission design. Production checks were not relaxed to fix them.

Migration 50 and these methods are merged source only; the retained lab database
remains at its last observed version 49. No transition execution routes, launch
grants, assignment changes or resource releases were enabled by this slice.
V3 ownership lifecycle support and the recovery-only helper remain in progress.
