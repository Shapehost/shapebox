# M0-04 Firecracker API socket observation, 13 December 2026

**The 13 December checks used synthetic metadata.** The [15 December Linux test](#disposable-linux-sockets-on-15-december-2026) used real scratch listeners. The [evidence map](m0-evidence-map-2026-11-30.md)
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

## Disposable Linux sockets on 15 December 2026

The [opt-in Linux test](../../scripts/lab/test_firecracker_socket_linux.py)
at `2c3548ea2` passed five runs on Linux ARM64 with Python 3.12. The
eight original synthetic tests also passed. Two Python listeners ran
in separate temporary chroots with matching UID and GID pairs 200001
and 200002. Each socket was bound by the test child before changing its
credentials. The child assigned the intended owner and dropped its groups
and all real, effective and saved IDs before listening.

The unmodified observer sampled the two real Unix sockets, their
mode `0700`, process start times, executable, chroot and credentials.
Both listener queues were empty after observation. A separate client
in each chroot connected as the socket owner. The listener verified the
client UID and GID with `SO_PEERCRED`. The client using the other runtime
identity could stat the same socket and received `EACCES` from connect.
Neither client sent application data. The observer returned the same
metadata after these checks. It rejected both a swap of the two socket
names and a missing socket.

Use a disposable local container with a private PID namespace. The
following command needs only the already cached image. It passes four
reviewed files on stdin with no host mounts. The observed image ID was
`sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`.

```sh
git archive 2c3548ea2:scripts/lab firecracker_socket_observer.py \
  runtime_ownership_fixture.py test_firecracker_socket_linux.py \
  test_firecracker_socket_observer.py |
docker run --rm --pull=never -i --network=none --read-only \
  --memory=128m --pids-limit=16 --cpus=1 --cap-drop=ALL \
  --cap-add=SYS_CHROOT --cap-add=SETUID --cap-add=SETGID \
  --cap-add=CHOWN --cap-add=SYS_PTRACE --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=0700 \
  -e SHAPEBOX_TEST_ISOLATED_SOCKET=1 python:3.12-slim sh -ec '
cd /tmp
tar --no-same-owner -xf -
python3 -IB test_firecracker_socket_observer.py
for i in 1 2 3 4 5; do python3 -IB test_firecracker_socket_linux.py -v; done
test -z "$(find /tmp -type s -print)"'
```

The observer needs access to process metadata across UIDs in this
container. Repeating without `SYS_PTRACE` produced `Unverified` as
expected. The child listeners and temporary directories were gone after
this refusal. An earlier setup attempt failed when tar tried to preserve
source ownership. The final command extracts under the container UID.

These are scratch sockets and synthetic ownership records. The test did
not run Firecracker, create a guest, verify launch journals or exercise
a live API. M0-04 still needs the two installed runtime identities,
verified ownership and a separately reviewed access check.
