# Reusable Compose driver: native ARM64 reference-image execution

Driver source `58734bbd075ae6b1eec5f61e5e0ac19b84648169` completed a real isolated
local Colima run using the previously qualified native ARM64 image
`sha256:e4bbbbb6784dfcbfe836ea2446cd784b87ed599fd54f735e496186c103136e02`.
The image declares source `e98d9b621144a6275750c8fa28740f9aae999039`. This is a
reference-image test of the new driver, not qualification of the latest integration
source or a new image release. The final source changes only failure-message
wording and documentation after that run; no runtime logic changed.

The [sanitized result](evidence/compose-acceptance-driver/native-arm64-reference-image.json)
and [index](evidence/compose-acceptance-driver/index.json) retain the exact image,
Compose and extracted-executable hashes. All three ELF executables matched the
ARM64 Docker host independently of their image architecture label.

The fresh `ac-accept-d2687a4435cf49ca` project passed:

- New-volume initialization and expected refusal of initializer replay.
- CA-verified HTTPS bootstrap, login and initial project discovery.
- Configured memory/CPU bounds, unprivileged readonly control plane, capability
  restrictions, loopback-only HTTPS and no published PostgreSQL port.
- Down/up with retained volumes, different service container IDs, and continued
  validity of the original authenticated session and project.
- Explicit successful-run destruction of only that project's containers, networks
  and three volumes, followed by observed absence.
- Preservation of the initial running container ID/name pairs, with no concurrent
  additions observed. This is not an application health or firewall audit.

Six focused Python tests passed, covering native/ELF mismatch, foreign/ambiguous
cleanup resources, private state, stopped-container inventory, curl argument
secrecy/config isolation and Compose mutation refusal. Source review found no
blocking safety/lifecycle issues; the failure-output wording was clarified because
a failure after destruction must not claim resources are retained.

Private HTTP bodies, cookies, token and account input remain outside Git in the
owner-private run directory. No private TLS key was exported. The receipt's
`browser_verified` and `runtime_node_verified` are both false. Browser UI,
native amd64, latest-image execution, node/KVM enrollment, production trust,
upgrade/rollback and full M1/M3 remain separate gates.

See [usage and lifecycle boundaries](../compose-acceptance-driver.md).
