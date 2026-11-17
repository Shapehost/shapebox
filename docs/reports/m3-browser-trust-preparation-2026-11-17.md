# Local M3 browser dependency and trust preparation

Local container preparation passed on 2026-11-17. This establishes matching
browser dependencies and isolated private-CA trust plumbing, not the actual lab
origin, user sessions, desktop workflow or M3 acceptance. The network lab and Mac
keychains were untouched. [Sanitized hash-bound receipt](evidence/m3-browser-trust-preparation/result.json).

## Observed dependencies and scope

The cached ARM64 Playwright base image is
`mcr.microsoft.com/playwright@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`.
It contains Node24.15.0 and Chromium148.0.7778.0 (revision1223), but initially lacked
the Playwright module and `certutil`. Matching Playwright1.60.0 was installed from
existing npm cache with `--offline --ignore-scripts --no-audit --no-fund`; its
package-lock hash is recorded. A no-network matching-module launch, `about:blank`
navigation and browser close passed.

The derived image adds Ubuntu noble-updates/main ARM64 `libnss3-tools` and
`libnss3`, both pinned to `2:3.98-1ubuntu0.3`. Acquisition used normal authenticated
APT metadata; package provenance is retained privately and hash-bound in the
receipt. Base digest, module lock and package versions are explicit; future
repository removal of those versions may prevent a rebuild rather than permit a
silent substitution.

The final UID10001 image is
`sha256:dda4faedf56ab0d381e7fdc87f9bf5f0d7994dd23427537a86c9140976ba0281`.
A separate matching-UID501 variant is
`sha256:75e9e26c80354094356df1fb7495b87f50e2d5c62faeb9604b0d4e5174906fbf`.
The latter was built without network from the former's observed digest; its
recipe's local base tag must resolve to that exact digest before reuse.

## Actual trust checks

Both variants passed the same normal Chromium TLS checks:

| Condition | Observed result |
| --- | --- |
| Ephemeral local CA not trusted | `ERR_CERT_AUTHORITY_INVALID` |
| Public CA imported into dedicated user's NSS database | HTTPS title `Scoped TLS proof` |
| Trusted certificate, wrong IP hostname | `ERR_CERT_COMMON_NAME_INVALID` |

Each probe ran with no network, read-only root filesystem, dropped capabilities,
no-new-privileges, 768MiB memory, 128 PIDs, two CPUs, bounded tmpfs and a 60-second
timeout. The HTTPS server used container loopback. CA/server keys existed only in
container tmpfs and disappeared on container removal. No certificate-ignore flag
or `ignoreHTTPSErrors:true` was used. Playwright's default container browser launch
is not evidence of Chromium's own sandbox.

Initial direct full-Chrome probing failed without writable XDG configuration and
then timed out. The matching Playwright headless-shell probe passed. An initial
NSS setup attempted initialization after Chromium had already created its database
and failed; the corrected recipe initializes NSS before starting the first browser.
Final exact-version image replays passed all three checks.

## Concrete handoff and remaining gates

Private recipes, executable probe wrappers and provenance remain under
`~/.local/share/agents-cloud-m3-browser-deps-20261117/`; the receipt hashes their
exact bytes. No adapter change was necessary. The existing executable interface
can forward `--serve` over `docker run -i` without a TTY to
`persistent_workflow_browser.mjs`, with its imported companion module present and
`AGENTS_CLOUD_PLAYWRIGHT_MODULE=/opt/browser-deps/node_modules/playwright/index.mjs`.

The UID501 variant resolves the observed Mac owner mismatch without changing
original session permissions: a synthetic non-secret UID501 mode0600 bind-mounted
file was readable as container UID501, and its owner/mode checks passed. This does
not claim actual sessions were mounted or authenticated. Keep final input paths
absolute, mount only selected protected inputs, provide owned writable receipt
paths, and never mount the user's home or Docker socket.

Root still owns actual lab origin/SAN, route and public CA provisioning. Initialize
only the isolated browser user's NSS database with that public CA; never deliver
its private key. The actual workflow needs explicitly scoped network access and
separate Node `ca_file` plus Chromium TLS checks against that origin before user
sessions. The no-network local probe wrapper is not a ready-to-run M3 wrapper.
Installation qualification, full ordinary-user workflow, typed cleanup and
restart/rediscovery remain separate gates.


## Loopback route proof for the same origin

A subsequent local synthetic test passed native Node and UID501 Chromium against
the same exact HTTPS loopback origin. Native Node used an explicit public CA. A
container-only loopback TCP bridge forwarded to `host.docker.internal`, which
reached the Mac's loopback-only TLS listener in the existing Colima environment.
Chromium first rejected the untrusted certificate, then passed with normal TLS
after importing only the public CA into its temporary NSS database. No wildcard
Mac listener, public DNS or host trust change was needed.

The [route receipt](evidence/m3-loopback-route/result.json) binds probe SHA256
`a465a94fc9f7f5a237acda86bbddc2fa9d7d65b51195663e72d6e96caf74ff8b`.
Cleanup was checked after the temporary context exited: key directory absent,
Mac listener closed and named container absent. The first attempt could not bind
a macOS `/var/folders` file into Colima; the successful probe used a private
operator-tools temporary directory. Containers retained the existing UID501
image, dropped capabilities, no-new-privileges, read-only root and bounded
resources. Networking was enabled for this scoped host-loopback route; the
earlier `--network none` probe remains a separate result.

The [concrete origin/account plan](../runbooks/m3-loopback-origin.md) proposes
`https://127.0.0.1:18443`, subject to port checks, with an end-to-end guest SSH
forward and a container loopback bridge using the same port. Guest SSH is not
currently established: inventory records QGA-only access and no installed guest
key. Guest sshd availability, exact IP/host key and restricted forwarding account
remain prerequisites after network cleanup. The plan includes strict key/forward
restrictions, dedicated CP configuration and the normal API account/role flow.
No actual guest tunnel, CP database, account/session, desktop qualification or
M3 acceptance is credited by this synthetic route test.

## Frozen local runtime package prepared

A local development package is prepared from exact source
`c6c46dd74bcda147dfb7bf3f66421db4ad0c6db6`, with 4,254 immutable source files.
Source manifest SHA256 is
`f436f398c8c2919d9e6da8d8198db9a83e732b4afd0d63d3f948260bb08b788b`;
the retained build report SHA256 is
`5056499dda8bef353b6acffa1ad4874e7d535ac6dfbdc20d23aa3eb6ca378dd9`.
The [sanitized runtime receipt](evidence/m3-runtime-preparation/result.json)
records the source and each binary hash. Later integration movement does not
change this package's source identity.

Go 1.27.3 built seven static Linux amd64 binaries with disabled CGO, `-trimpath`
and disabled VCS stamping: control-plane, node-agent, vmctl, guest-bootstrap,
lab-network-io, lab-network-gate-symbol and qualification-provenance-observer.
The existing guest agent remains byte-for-byte SHA256
`57bd68541f8f0b57b4e8ace6fb6cca518cf973bd9812cc314b74e1a2978a0686`, preserving
its original c6 source provenance and non-trimpath command so the desktop recipe's
pin remains valid. It was not silently rebuilt under different flags.

A native Darwin arm64 vmctl also compiled; its no-argument usage probe returned
the expected exit1. This is startup/usage evidence, not a functional API test.
The deterministic newc initrd has SHA256
`b64eb80cb521b20b4b32deb68c7a644a78a25be2a0ebc0867d89e2ae311613a4`, matching
the older artifact because the bootstrap input remained unchanged. Source hashes
were verified after building. Documentation checks independently matched the
seven new binaries, preserved guest agent, native vmctl, initrd and source-manifest
hashes to the retained build report.

Private package path is `m3-runtime-c6c46dd7-20261117` under the operator tools
directory. It has not been delivered or runtime-qualified, and no functional
tests are credited by this preparation. It is a development build, not a signed
published release. Actual operator/CP configuration, guest forwarding prerequisites,
new desktop image qualification and ordinary-user workflow remain open.

The staged delivery layout contains `bundle/bin`, `bundle/artifacts`, the source
and two provenance files: 4,265 files totaling 163,142,128 bytes. Its inventory
SHA256 is `0a995e2a077355e8ab4a0ad60f2ff939e0035bd6632fd929637d6ce47191caf2`;
the 80,472,597-byte archive SHA256 is
`b964c816805ba25d8f9d31772602c9c3e6c9c5a1f972895167205290b91a0e83`.
Future guest runtime paths must use the extracted `bundle/bin` layout. Native
operator vmctl remains separate in `operator-bin`. This is staged packaging
evidence only; the original build-report hash is unchanged and delivery remains
pending.
