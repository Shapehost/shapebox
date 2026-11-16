# Native development Compose acceptance driver

`scripts/lab/compose_acceptance.py` consolidates the development deployment API
and restart checks into an explicit reusable command. It creates a random fresh
Compose project and refuses existing labelled resources and conflicting unlabelled
volume/network names. It never adopts a deployment or runs Docker prune.

Supply an explicit Docker context, an already-local reviewed control-plane image,
an already-local digest-pinned PostgreSQL16 image, the expected image revision
label, an available nonprivileged loopback port, and a new state directory beneath
an existing private directory owned by the operator. Images are pinned to their
inspected immutable IDs before Compose runs; no image pull or build is performed.

```sh
python3 scripts/lab/compose_acceptance.py \
  --docker-context YOUR_LOCAL_CONTEXT \
  --image YOUR_REVIEWED_LOCAL_IMAGE \
  --postgres-image postgres@sha256:YOUR_REVIEWED_DIGEST \
  --revision EXPECTED_40_CHARACTER_REVISION_LABEL \
  --state-dir /ABSOLUTE/PRIVATE/PARENT/new-compose-run \
  --port 18443
```

The state directory contains credentials, cookies and private HTTP bodies. Do not
publish it, print its files or commit it. Only the allowlisted `result.json` is
intended for review after inspection. Curl ignores ambient `.curlrc` and proxies,
uses the exported development CA, and sends secrets through protected files rather
than command arguments. The initializer and bootstrap generate new credentials;
no existing account is used. No private TLS key is exported.

The driver checks the native Docker host architecture and extracts all three
executables to verify actual ELF64 architecture and hashes. An image revision
label remains a declared value, not signed source provenance. The image ID and
executable hashes are recorded independently. Cross-compiled/emulated binaries
cannot receive a native result just because the image architecture label matches.

The executable sequence initializes new volumes, requires initializer replay to
refuse existing state, starts PostgreSQL/control plane, performs HTTPS bootstrap
and login, verifies the initial project, and checks configured service limits,
unprivileged control-plane identity, readonly root, dropped capabilities, loopback
port publication and absence of a published PostgreSQL port. It recreates both
service containers while retaining volumes, then requires the original authenticated
session and project to survive. Owned volume metadata and container identities are
checked before final shutdown. The Compose file hash must remain unchanged.

On success it stops this project and retains its three volumes. Add
`--destroy-on-success` only for an explicitly disposable qualification: after all
preceding checks it removes those owned volumes and verifies their absence.
Failures perform no automatic cleanup. Inspect the recorded stage and actual
Docker state; a timeout does not prove a Docker operation stopped, and a failure
after successful removal does not mean volumes remain. Preserve the evidence and
use the runbook's exact-project procedure, never rerun against partially initialized
state or apply bulk cleanup.

The baseline comparison checks only preservation of running container ID/name
pairs. Concurrent additions are reported; this is not an application health,
configuration, firewall or data-integrity audit. The driver performs no browser
interaction, node enrollment, KVM execution, installer/upgrade/rollback qualification,
registry publication, image-signature validation or production HA acceptance.
Those remain separate M1 and product gates. Native amd64 needs its own actual
execution on an amd64 Docker host.

Focused checks:

```sh
cd scripts/lab
python3 -m unittest -v test_compose_acceptance.py
```

The tests cover mismatched executable architecture, foreign/duplicate cleanup
resources, existing/private-state refusal before Docker, stopped-container
inventory, secret-free curl arguments and changed Compose-file refusal. They do
not replace a real Docker execution.
