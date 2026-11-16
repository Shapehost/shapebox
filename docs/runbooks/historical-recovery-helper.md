# Dedicated retained-checkpoint helper

`node-agent helper-recovery --config NEW_PROTECTED_CONFIG` opens an existing
retained fleet for signed never-launched retirement and quarantine disposal only.
It does not start ordinary helper delegation, observe a new generation, enable a
qualification lane, launch guests or create background guest managers. The
ordinary `helper` command rejects recovery configuration before delegated cgroup
setup, and recovery mode requires its explicit binding and provenance policy.

## Why a separate entry point

Ordinary helper startup calls `PrepareDelegatedCgroups`, which requires the exact
`agents-cloud-helper.service` cgroup and MainPID. A differently named transient
unit cannot satisfy that check. General helper startup also exposes normal
runtime routes and operator recovery. This entry point does not relax those
ordinary checks or impersonate the old service/cgroup.

Create a new root-owned private helper configuration preserving the original
runtime trust, smoke-profile and preflight paths, fleet limits, socket peer UID/GID
and existing policies. Add the reviewed `resume_retirement_policy` attestation
and the following `historical_recovery` object using independently verified
original metadata, not values synthesized to bypass refusal:

```json
{
  "version": 1,
  "node_generation_sha256": "ORIGINAL_REPORTED_GENERATION_SHA256",
  "profile_sha256": "ORIGINAL_ROOT_PROFILE_SHA256",
  "workspace_device": 0,
  "workspace_inode": 0,
  "fleet_device": 0,
  "fleet_inode": 0
}
```

The placeholders and zero inode/device values above are invalid. Require exact
original workspace and fleet directory identities, both root-owned mode0700;
their group may remain the installed helper group. The existing
`runtime-base-profile.json` must match the profile hash. Missing directories,
missing/mismatched binding, foreign fleet entries and concurrent helper locks
refuse startup without bootstrapping or rewriting the workspace. The ordinary
ephemeral global UID lease is retained to exclude competing fleet helpers.
Pinned artifacts are validated unchanged. The preflight file is parsed but no
installer observation, apply or generation observation is performed.

Run under a separately named bounded root service with the original socket group
and access to the exact existing workspace/artifacts. Do not add dependencies
that start the ordinary node/helper services, enable restart, rewrite the old
installed release, initialize delegated cgroups or edit historical profile paths.
The protected socket parent must already exist or be supplied by the scoped
service runtime-directory policy with the expected owner/group/mode. Verify the
original helper is stopped and no stale socket exists; do not blindly unlink it.

Only six canonical POST endpoints are exposed beneath
`/v1/linux-runtime/checkpoint/`: `resume-retirement-lookup`,
`resume-retirement-prepare`, `resume-retirement`, `resume-disposal-lookup`,
`resume-disposal-prepare`, and `resume-disposal`. All other paths/methods, encoded
aliases and queries are denied before handler dispatch. No probe, smoke,
generation, metrics, ordinary lifecycle or operator-recovery socket is exposed.
Existing Unix peer credentials and signed grant checks remain; every selected
command must also match the configured historical node generation. Lookup can
return exact historical receipts but creates no mutation authority.

Retirement still independently checks original helper provenance, actual runtime
and network absence, compatibility, immutable ownership and pinned staged files.
Disposal still requires the exact terminal retirement, durable intent and pinned
quarantine inventory. This mode does not bypass any of those checks, qualify a
new helper generation, authorize warm resume or release accounting by absence.
Keep the ordinary node stopped and use exact one-shot node delivery. Close the
scoped helper after bounded recovery; retain all failure journals and receipts.

Tests cover exact route/method boundaries and historical-generation mismatch on
lookup, signed preparation and mutation. Native Linux fixtures additionally
exercise an actual Unix server without observation/qualification callbacks or
operator socket, plus retained directory/binding refusal, exclusive locks and
unchanged workspace contents. The retained-open fixture isolates constructor
effects with an injected artifact validator; it is not installed artifact or
retained-run acceptance. Installed retirement/disposal remains a separate gate.

## Frozen validation evidence

Root executed the Linux/arm64 binaries built from
`3ee5b30f0ce032e24dc0234fbd0a7e9f66c67fde` in the isolated diagnostic image
`sha256:8efafb5922b98d5effdccb914f7848c556bdfe45d954a6e2b06b850a6ce52db8`.
The container used a read-only root filesystem, no network, private `/tmp` and
`/run` tmpfs, and a mode0700 `/proof` fixture root. The
[binary receipt](../reports/evidence/helper-recovery-3ee5b30/receipt.json) pins
both test executables.

All five selected localhelper tests passed, including the actual Unix server,
exact route restrictions, generation-bound lookup replay and both signed
retirement/disposal preparation/mutation authority matrices.
[Linux helper log](../reports/evidence/helper-recovery-3ee5b30/localhelper-linux.log).
The host constructor's eight subcases all passed after supplying minimal
root-only fixture passwd/group files read-only to the unchanged test binary.
[Successful host log](../reports/evidence/helper-recovery-3ee5b30/hostruntime-linux-account-fixture.log).

The initial host run failed its valid case because the scratch diagnostic image
lacked `/etc/passwd`; its seven negative cases passed. That
[original failure log](../reports/evidence/helper-recovery-3ee5b30/hostruntime-linux.log)
is retained separately. No product code or test binary changed for the successful
rerun. Account fixtures supplied the constructor's required environmental input;
the UID exclusivity check was not bypassed. Native macOS full localhelper and
node-agent package checks also passed (0.539s and 0.133s respectively), but are
distinct from these Linux boundary tests. Actual retained installation startup,
signed retirement, disposal and reservation release remain unverified here.

## Installed retirement observation

The retained `service-split-13345ca8d8d1` installation subsequently passed dedicated
helper startup, signed exact-attempt retirement and original-node one-shot delivery.
Control-plane retirement completion independently confirmed compute-only release
while disk holds remained. Subsequent exact-copy disposal completed through the
same scoped helper and one-shot node identity, releasing only the selected copy
budget while preserving source disks and checkpoint files and remaining reservations. See the [installed evidence](../reports/retained-13345-retirement-2026-11-16.md).
This later observation supersedes the pending-retirement boundary of the frozen
constructor tests above; it does not credit cross-generation warm restore or full source cleanup.
