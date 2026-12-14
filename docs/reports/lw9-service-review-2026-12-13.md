# LW9 service and publisher binding review · 13 December 2026

**S23, S24 and L09 · offline only.** The [Go adapter](../../scripts/lab/lw9review/review.go)
checks synthetic inputs for the A7 interrupted upload and A8b storage partition
drills. It opens no guest files and has no command or mutation interface.
The separate [LW9 driver](../../scripts/lab/lw9_lab02/README.md) checks restore and deletion operations at `2061eb1ae`. L09 remains held.

## Contract

Call `Review` with an independently retained format number, plan digest and
node ID, the typed installation plan and an observation. See the
[fixture and refusal cases](../../scripts/lab/lw9review/review_test.go).
Format 4 refers to the lab release. The service plan retains its own version.
The fixture uses the installer's real `SealPlan` and `ValidatePlan` paths.

- Require a managed publication plan with boot enablement and automatic
  qualification selected. Match machine, boot, filesystem, mount and data
  directory identity. Match the node binary and unit digests.
- Require the active `shapebox-node.service` with UID/GID 61002, no drop-ins,
  at least 70 seconds active and a single main process. Compare the systemd
  control group, unified process membership and `cgroup.procs` against
  `/system.slice/shapebox-node.service`. Require both the freeze request
  and the frozen event to read zero. This narrow profile refuses any
  additional process with the same UID.
- Resolve the host publication state under `DATA/service-agent` by matching
  its device and inode to `/var/lib/shapebox-node` in the main process mount
  namespace. The plan selects `/var/lib/agents-cloud` or `/var/lib/shapebox`.
- Check the node configuration, backend and publisher credential file
  metadata under `/run/credentials/shapebox-node.service` in that namespace.
  Match the full HTTPS destination and explicit publisher role against the
  planned source after the installer's credential path rewrite. The provider
  VM requires `independent_unqualified` scope. A matching local HTTPS store
  fails this check. Even with that scope and matching CA pins, the reviewer
  refuses loopback and unspecified IP addresses, `localhost` and names
  under it. A LAN address remains eligible. Scope alone proves neither
  location nor durability.
  The separate A7 observer credential stays outside this interface. Supply no tickets,
  credential contents or credential hashes.

## Verification and limits

Both commands passed with Go 1.27.3. The adapter reached 100% statement
coverage on the local fixtures.

```sh
go test -count=1 -cover ./scripts/lab/lw9review
go vet ./scripts/lab/lw9review
```

Independent review reproduced a false acceptance at `ae1126ac3` with
a valid, freshly sealed local HTTPS plan and matching observation.
`TestRefuseLocalPublisher` now requires refusal for that case.

The [provider runbook](../runbooks/object-store-provider-acceptance.md#why-the-node-and-the-contract-suite-need-different-setups)
calls for a pinned lab CA in `ca_file`. The [managed installer](../../internal/serviceinstall/publication_config.go)
now supports an optional CA pin. For that plan, require a protected
`publication-ca.pem` in the same service credential directory, a digest
measured from the mounted bytes, and the same digest in the generated
backend. Both must match the reviewed pin. The operator source path is
invalid in the service namespace. A plan without a CA pin refuses an
observed CA file or digest. Only the pinned case can support the lab CA
procedure. The synthetic review does not prove systemd staging or a live TLS
connection. The older M3, M5 and D03 lab cleanup allowlists do not cover the
new credential. Do not use them to clean up this installation.

The [release reviewer](../../scripts/lab/release-plan-review/main.go) still
excludes publication plans. This adapter cannot approve a release or attest
the observations. Installed work needs an independently reviewed publication
install path, a fresh race-checked observation collector, separate observer
custody and a reviewed replacement for the historical fault scripts.
Recheck endpoint resolution and control-plane separation at execution time.
Preserve the [L09 prerequisites](../plans/completion/delegation.md#l09)
and [provider acceptance procedure](../runbooks/object-store-provider-acceptance.md).
No provider, interruption, recovery, collection or quota result is claimed.
