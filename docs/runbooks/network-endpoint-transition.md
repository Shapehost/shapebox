# Fresh bounded network witness transition

The driver prepares a fresh 200,000-exchange witness while preserving the old
100,000-exchange run, binary and credential. It does not execute an exchange or
qualify a microVM. Local preparation never connects to a server. The operator
executes the reviewed driver only on the verified dedicated witness host.

Prepare an exclusive package under a protected local directory:

```sh
python3 scripts/lab/prepare_network_endpoint_transition.py \
  --build-directory /absolute/protected/verified-build \
  --prior-state-pointer /tmp/agents-cloud-hetzner-endpoint-state \
  --output-directory /absolute/protected/NEW_PACKAGE \
  --driver-source-commit REVIEWED_DRIVER_COMMIT
```

Preparation verifies the seven binaries against the selected build receipt and
binds the driver to its Git revision. The package contains a new private key;
never print, commit or publish it. Preserve the prior pointer and key. Transfer
only this selected package to a fresh protected root directory on the verified
`agents-cloud-network-test` host using existing strict SSH configuration. Verify
its plan and driver hashes independently before executing it. Do not use `/tmp`
as a package ancestor: every ancestor must have protected ownership and modes.

Before mutation, verify the provider server identity, SSH fingerprint, current
service and absence of an active witness client. The driver requires an explicit
operator assertion of that last condition; it cannot infer it from sequence zero.
Capture a fresh baseline on the endpoint:

```sh
python3 /root/NEW_PACKAGE/network_endpoint_transition.py inspect \
  --package /root/NEW_PACKAGE --baseline /root/NEW_BASELINE.json
python3 /root/NEW_PACKAGE/network_endpoint_transition.py apply \
  --package /root/NEW_PACKAGE --baseline /root/NEW_BASELINE.json \
  --expected-machine-id VERIFIED_MACHINE_ID --confirm-no-active-client
```

The driver verifies the exact old unit, binary, credential, process identity and
zero-sequence journal. It reconstructs the new unit from the pinned old unit,
preserving its hardening. Destination ancestry is checked before stopping the
service. The new credential lives under root-owned
`/etc/agents-cloud-network-witness/runs/RUN_ID/credential`; the existing
service-owned `/etc/ac-net-fixture` tree is never changed. The immutable binary
is installed under `/usr/local/lib/ac-net-fixture/releases/BINARY_SHA256/`.

The durable transition directory is
`/var/lib/agents-cloud-endpoint-transitions/RUN_ID`. It retains baseline, plan,
old unit, phase record and the original state directory with its inode and lock.
The canonical journal remains `/var/lib/ac-net-fixture/state` for the sampler.
Readiness checks actual PID/start ticks, UID/GID, executable inode/hash, unit/key
pins and the fresh journal's run, sequence zero and 200,000 limit. Preserve a
separate independent verification receipt before staging matching lab config.

There is no automatic rollback after a command timeout or uncertain service
start. Inspect the retained phase, actual service and journal first. Explicit
rollback is allowed only while the new journal is unconsumed (sequence zero):

```sh
python3 /root/NEW_PACKAGE/network_endpoint_transition.py rollback \
  --package /root/NEW_PACKAGE --baseline /root/NEW_BASELINE.json \
  --expected-machine-id VERIFIED_MACHINE_ID --confirm-no-active-client
```

Rollback restores the original directory inode, unit, binary and key; its summary
reports the old run's 100,000 bound. A consumed run refuses before service stop.
A partial `.pending` file or uncertain transition remains evidence for reviewed
recovery; never delete it or replay `apply` blindly. Failed packages and run IDs
remain retired evidence; prepare a fresh package/key/run for another attempt.

## Recorded validation and selected attempt

Driver `0e146015793bb46cce2234d9fafc34d101d1b4a3` received a separate source
review with no blockers. Native Python tests passed five cases with six Linux
root cases skipped. All eleven passed in an isolated Linux root container in
0.023 seconds with `TMPDIR=/run`, no network and fake service operations. The
original containers were preserved and the owned test container removed.

The earlier `73e6d89` attempt, run `68a7787ae9a77155f9b1de5a9e41810f`,
failed after archiving state because the old credential parent was service-owned.
Explicit rollback and independent inspection proved exact original state recovery.
That failure remains separate from the later successful attempt; no guard was
weakened. The revised driver uses the separate root-owned credential tree and
checks destination compatibility before stopping the service.

The selected fresh run `5ad656aafa6c8b5a0960ae1d41f24a7a` was independently
verified at 2026-11-15 17:06:08 UTC: PID 5166 ran endpoint binary
`a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade`,
with sequence zero and limit 200,000. Old run `94cf35256bf5e87090b838980685c281`,
state inode 129820, lock inode 129827, journal, key, binary and unit were preserved.
This is endpoint readiness at that observation time, not network checkpoint proof.

The independently staged `a0c6b500a5eac350545a9ffa82179af7d36b6567` bundle
contains 3,736 verified source files and seven pinned binaries. Candidate
`/var/lib/agents-cloud/linux-images/candidate-P1WgXzSO` built successfully with
all SHA256SUMS verified and the network-rebind profile; it remains unqualified.
The active disk-only run uses its separate frozen `0e1160c` source. Neither this
endpoint transition nor the candidate build supplies its acceptance evidence.

[Sanitized receipts, failed-attempt recovery and test log](../reports/evidence/network-endpoint-transition/index.json)
retain distinct source, staging, image and endpoint proof boundaries. The private
package, baseline and credentials remain outside Git.

At 17:06:49 UTC the matching private lab configuration was staged under the
selected bundle at `private/network-config.json`. Its loader verified the five
product binary pins and closed-gate resolver pin, fresh run and source identity.
This was configuration admission only: no helper attachment or guest launch.
