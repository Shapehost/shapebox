# Project machine UI verification — 11 November 2026

Final [run 9cf7909a5d43](evidence/m2-project-machine-ui/service-split-9cf7909a5d43.json) passed with verified cleanup and all 254 [source hashes](evidence/m2-project-machine-ui/tested-source-sha256.json) matching. This verifies project template discovery and the bounded browser lifecycle; full M2 and M0–M7 remain incomplete.

## Actual browser acceptance

[Browser observations](evidence/m2-project-machine-ui/browser-observations.json) and [runtime evidence](evidence/m2-project-machine-ui/browser-runtime.json) record two networked guests running after UI creation. A lost HTTP 202 response retried the exact body/key and returned the same machine with `replayed=true`. Cold start advanced the first machine to generation 2 and preserved `/data/browser-marker`; the peer retained its marker and generation. The preceding harness separately checks root/data persistence; the browser-specific marker is data-only.

Viewer create and outsider machines/templates access returned HTTP 403. Revoking viewer membership caused automatic polling to clear project/machine data with an access-denied notice. Operation inspection survived reload through `lifecycle_operation_id`. [Desktop](evidence/m2-project-machine-ui/final-desktop.png) and [390px mobile](evidence/m2-project-machine-ui/final-mobile.png) visual checks passed; mobile card scrollWidth/clientWidth were both 281px.

## Renewal and cleanup boundary

[Renewal evidence](evidence/m2-project-machine-ui/browser-renewal.json) shows deferred renewal at 11:37:27. UI deletion still progressed: the first guest was deleted at 11:37:58 and the peer at 11:38:28. After the fleet was empty, explicit recovery fenced the pending challenge and fresh qualification was accepted until 11:53:48; the node unit was restored. Both machines were deleted and cleanup passed.

This fixes cleanup progress during deferred renewal, not automatic renewal at full fleet capacity. Qualification smoke still cannot acquire its workspace while the fleet owns it; an expired challenge needs explicit recovery/drain. Fresh fixture qualification and later manual recovery are bounded test procedures, not a production renewal solution. Safe renewal alongside active reservations remains an open gate.

## Tests, review and retained failed attempt

Twenty JavaScript behavior tests passed. Separate agent code review found and verified clean-stopped/desired-running recovery through Stop→Start. Initial backend races passed: machines 37.605 s and HTTP 5.143 s. The first fixture used a non-hex request key and was corrected. The [captured final node race output](evidence/m2-project-machine-ui/node-tests.log) passed: nodeclient 7.119 s and cmd/node-agent 1.013 s. This rerun recovered output lost in the lab transport incident; it did not change the 254 verified source hashes. Source vet and four Linux builds passed before the final harness. The prior backend timings cover unchanged backend logic; current JavaScript tests cover the CSS/UI revision.

[Attempt 67a8d467975f](evidence/m2-project-machine-ui/failed-67a8d467975f-result.json) failed overall with verified cleanup. It exposed a Stop deadlock: renewal begins about one minute before 15-minute qualification expiry; smoke could not proceed with active fleet ownership, and heartbeat error handling skipped lifecycle cleanup. Typed acknowledged/deferred handling plus regressions corrected that path without extending trust. The failed mobile artifact also exposed clipped identifiers, corrected by CSS before final visual acceptance. These earlier observations are not final-revision proof.

## Lab transport and parent preservation

At11:31:35, an oversized macOS CLI export hit libvirt's 10 MiB guest-agent response ceiling. This was lab tooling, not a product failure. A QMP channel change scoped to the test VM temporarily enabled bounded direct commands through a recovery socket. The VM/node/browser/two guests remained running; no parent daemon restart occurred. After harness completion, the original channel path was restored and normal guest-ping passed.

The browser and tunnel were closed and the local password file removed. The [parent comparison](evidence/m2-project-machine-ui/parent-preservation.json), 10:51:30→11:40:15, preserved the same seven containers, 54 services and firewall. This does not claim restoration of older historical-baseline drift.

Next work includes authenticated user CLI, durable SSE/events, active-fleet qualification renewal and guest access/terminal/files/desktop. General resource profiles, two-host scheduling, remaining installation/authentication/retention work and original M0/M4–M7 gates remain open. See [architecture](../architecture/project-machine-ui.md).
