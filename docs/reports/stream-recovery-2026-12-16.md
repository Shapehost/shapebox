# Interrupted streams and desktop disconnects, 16 December 2026

## Operation events

The [HTTP handler](../../internal/httpapi/operation_events.go) now stops
when a writer reports fewer bytes than the frame length even if the
writer omits the required error. Before `59412c664` the test writer
observed four writes and four flushes despite truncating revision zero.
Later frames could follow an incomplete event.

The [replay tests](../../internal/httpapi/operation_events_integration_test.go)
interrupt the first revision after the preamble. A short write permits
only the preamble flush. A separate failure on the second flush also
stops delivery. Both clear the write deadline and release the stream
slot. Reconnection without a cursor delivers revisions zero through
two, then closes. The first replayed frame matches the original frame.

Eleven operation tests passed under the race detector. The native
browser test ran separately with PostgreSQL on authenticated loopback
and Chromium 151.0.7922.34. It reached the final operation read.
This does not qualify an installed proxy or service restart.

At `efc3c6dee` the [CLI parser](../../internal/userclient/events.go)
ignored a final unterminated field fragment. The byte-cut test stopped
revision one at every byte after a complete revision zero. With both
EOF and unexpected EOF, revision zero remained the cursor and replay
applied revision one once. Complete malformed fields and oversized
fragments still failed.

## File transfers

The [CLI](../../cmd/shapebox/user_file_stream.go) checks the original
input on every action and preserves the command and descriptor once
each is known. A release reply must match the verified download even
when publishing the local file failed. A mismatched reply cannot
establish that guest staging was released.

Six cases failed before `09c911244`. The [loopback tests](../../cmd/shapebox/user_file_stream_test.go)
then passed ten times with the race detector, including a lost upload
commit reply and prepared downloads. These checks cover one invocation.

At `195aa53bf` the [private stream request](../../internal/userclient/file_stream.go)
retained the original transfer ID and available digests across invocations.
A changed committed replay passed incorrectly before this fix. The
focused race tests passed ten times after the fix and the full user
client race suite passed. A legacy record retained its request key
even after a refused state write. Older strict readers cannot reuse
the upgraded record. The original command and descriptor cannot be
reconstructed from a legacy record alone. These CLI results do not
cover independent lab clients that perform their own Prepare calls.
Guest storage faults and installed transfer recovery remain open.

## Desktop close evidence

The [browser adapter](../../scripts/lab/persistent_workflow_browser.mjs)
checks for an open socket immediately before viewer input and again
before sending the operator's revocation request after CSRF lookup.
It requires an unsolicited 4003 with `relay_ended` for the viewer
probe and 4403 with `revoked` for revocation. An idle timeout,
network loss or prior closure cannot stand in for either outcome.
The first code is generic. Keep the independent
[gateway check](../../internal/httpapi/desktop_integration_test.go)
that viewer input never reaches the guest.

At `2f42adb6c` the loopback Chromium workflow passed in 52.45 seconds.
The regression refused early and incorrect closes. Thirteen adapter
and signal checks and seven offline staging tests passed. The two
offline builders use the updated source digest. Installed pins remain
unchanged. After merge, restage and review the
[executor](../runbooks/m3-loopback-origin.md) and
[cold navigation package](../runbooks/m3-cold-navigation.md)
before updating the installed pins separately. No installed drill ran.

The cold-navigation fixture initially treated all disconnects alike.
At `55baff0dc` all 13 cold-navigation tests passed, including separate
refusals for the two swapped outcomes. The synthetic packages matched
across Python 3.9 and 3.12. This is offline staging evidence only.

### Synthetic desktop lifecycle

At `55baff0dc5020673809b4341a63ccff0fa561236` the full
[Node suite](../../scripts/ci/node-tests.sh) passed **426 tests**.
The [opt-in lifecycle](../../scripts/lab/persistent_workflow_browser_desktop_test.mjs)
ran separately with Playwright 1.62.1. Each row represents one complete
workflow. The columns count the required checks in the phase receipts.

| Host and Node version | Dashboard browser | Initial | Cold restart | Deleted | Duration |
| --- | --- | ---: | ---: | ---: | ---: |
| macOS ARM64, 22.22.3 | Chromium 151.0.7922.34 | 18 | 19 | 3 | 109.24 s |
| Linux ARM64, 24.18.1 | Firefox 153.0 | 18 | 19 | 3 | 114.91 s |
| Linux ARM64, 24.18.1 | Chromium 151.0.7922.34 | 18 | 19 | 3 | 112.80 s |

The browser exercised the shipped dashboard against the
[loopback fixture](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs).
It checked viewer refusal and control revocation across both running
generations. After deletion the lifecycle stream closed, attachment
was denied and executor sessions closed. The fixture simulated the
control plane, guest, framebuffer, guest Firefox process and gateway.
These runs cannot establish installed guest behavior, real gateway
enforcement or successful navigation in the guest.

### Reproducing the lifecycle checks

Run from the repository root with the locked npm packages cached, the
matching host Chromium available and the local ARM64 Playwright image.
The macOS run used the adapter's cached Playwright fallback. The host
lacked Firefox revision 1538, so Firefox ran only on Linux. The cached
`mcr.microsoft.com/playwright:v1.62.1-noble` image ID was
`sha256:dcc5531e97840b9b5e794f2814476b21571c5124a3fca2267d73041f56e7580e`.

```bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive 55baff0dc5020673809b4341a63ccff0fa561236 | tar -xf - -C "$work"
cd "$work"
SHAPEBOX_DESKTOP_LIFECYCLE=1 node --test \
  --test-name-pattern='chromium synthetic desktop lifecycle' \
  scripts/lab/persistent_workflow_browser_desktop_test.mjs
(cd scripts/lab && npm ci --offline --ignore-scripts --no-audit --no-fund)
COPYFILE_DISABLE=1 tar -cf - scripts/lab internal/httpapi | docker run \
  --rm --pull=never -i --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges --user pwuser --memory=1536m \
  --cpus=2 --shm-size=512m --env SHAPEBOX_DESKTOP_LIFECYCLE=1 \
  mcr.microsoft.com/playwright:v1.62.1-noble sh -eu -c '
    mkdir -m 700 /tmp/sb
    cd /tmp/sb
    tar --no-same-owner -xf -
    node --test --test-name-pattern="synthetic desktop lifecycle" \
      scripts/lab/persistent_workflow_browser_desktop_test.mjs'
```

The two environments used temporary source archives. Linux ran without
external networking or host mounts as the unprivileged `pwuser`.
The tests closed their browsers and fixtures, Docker removed the
container and the temporary source trees were removed. The installed
bundles and their pins stayed unchanged.

## Combined HTTP checks

Twenty top-level desktop, file and operation tests passed under the
race detector in an isolated PostgreSQL cluster. The sole skipped
subtest ran separately with `SHAPEBOX_DESKTOP_LEASE_EXPIRY=1`.
The original desktop lease refused a second attachment with 4409
and allowed one fresh attachment after expiry. This took 30.78 seconds.
Both clusters were stopped and removed.
