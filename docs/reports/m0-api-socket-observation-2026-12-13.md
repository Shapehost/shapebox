# M0-04 Firecracker API socket observation, 13 December 2026

**Synthetic checks only.** The [evidence map](m0-evidence-map-2026-11-30.md)
requires socket ownership, mode and a refused connection from another
runtime UID. The [observer](../../scripts/lab/firecracker_socket_observer.py)
covers the metadata part for a future approved two-guest run. No installed
socket was inspected. The helper service socket is a separate endpoint.

## Future observation

In a separately reviewed LW6 or LW7 fixture, pin the observer and
[ownership verifier](../../scripts/lab/runtime_ownership_fixture.py) in
the bundle. Keep both machines stable and the workspace under exclusive
custody. Use the trusted workspace from the selected profile, the two
machine records from the same run and the ordered results of fresh
ownership verification against their respective started receipts.
For the [Linux fixture](../../scripts/lab/linux_product_fixture.py)
the intended call after both launch checks is

```python
from firecracker_socket_observer import observe
metadata = observe(fixture.profile['workspace'], first, peer_first,
                   progress['runtime_ownership'])
```

This call is not wired into an active campaign. The verifier establishes
command, profile, launch, namespace and cgroup provenance. Never use stored
or third-party JSON as a substitute for its in-memory results. The observer
rechecks the host boot, PID and start ticks, executable, chroot and all four
UID and GID fields. It walks the
[persistent jail](../../internal/hostruntime/persistent_linux.go) through
directory descriptors with symlink following disabled. It uses a relative
metadata lookup on `api.socket` and never opens or connects to that entry.

Require a single-link, zero-size Unix socket on the jail device, owned by
the prepared runtime UID and GID, with mode `0700` as in the
[reboot inventory](../../internal/hostruntime/reboot_nonregular.go).
Reject reused identities, missing evidence and inconsistent observations.
Retain the two matching samples as one private result with the run identity.
Publish only the observed modes, owner IDs, distinctness and evidence digest
after review. A failed check provides no positive evidence.

## Reproduction and limits

```sh
python3 -I -B scripts/lab/test_firecracker_socket_observer.py
```

Eight [synthetic tests](../../scripts/lab/test_firecracker_socket_observer.py)
passed on macOS with Python 3.9 and 3.12. They used temporary directory
trees, simulated socket metadata and synthetic process observations. They
exercised symlink and identity mismatches, replacement, credential drift,
permission bits and link counts. Truncated process records and zero start
ticks both produce `Unverified` before any socket lookup. No socket traffic
or UID change occurred.

Mode bits and repeated samples cannot establish a listening server,
continuous stability or the outcome of another runtime's access attempt.
The result always reports `connection_attempted=false`. M0-04 still needs
installed observations, a separately reviewed peer connection refusal
and the outstanding network cases.
