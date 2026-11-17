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
