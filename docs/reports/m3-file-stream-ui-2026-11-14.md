# M3 browser file-transfer integration — 14 November 2026

Bounded browser acceptance passed run `service-split-1936fa4b0bbc` in
849.660475 seconds at product source `7a7c245`: `passed:true` and
`cleanup_verified:true`. Initial and cold browser receipts, independent guest
hashes, relay/credential cleanup and final parent/network preservation passed.
The first failed attempt and its separate maintenance recovery remain retained.
Full M3-02 and M0–M7 gates remain open.

## Implemented behavior

The dashboard exposes file controls only when the authenticated server capability,
project write role and current running machine permit them. A single workspace
basename is uploaded or downloaded with an explicit 64 MiB limit. The browser
uses bounded binary frames, checks the complete descriptor and content hash, and
offers an explicit save only after verification. Download buffering is bounded by
the documented file limit; this is not an unlimited streaming-to-disk interface.

Progress, explicit cancellation, status recovery and retry of the same transfer
preserve uncertain operation identity. Upload staging does not itself publish a
file: Commit remains separately authorized. Project, machine incarnation and
session changes tear down local transfer state. Legacy file-v1 behavior stays
unchanged. Source tests do not establish browser behavior or guest persistence.

## Source validation and delivery

- Initial delivered source inventory: 852 files; original delivery manifest SHA-256
  `72d0f495b7e32d2b4dd3aaa8f19ac1552d4036009e0e434d204e74637898db8c`.
  The [archived normalized JSON](evidence/m3-file-stream-ui/source-manifest.json)
  retains those initial entries; its serialized SHA-256 is
  `0f4f5229de7cae96665064dca146bedddebc9e7850c95483a52e0088a429ec99`.
  This is not a manifest for the later recovery source.
- Delivered control-plane SHA-256:
  `9c50ff1f3dd323c326163e535dc6573377479a26ca2c8bf83ff61d0df0de49dd`.
- JavaScript checks: 94 tests passed, including controller, wrapper and existing
  dashboard compatibility coverage.
- Actual PostgreSQL enabled/disabled capability and authority/gateway tests
  passed in 4.975 seconds. Root retains `/tmp/file-stream-ui-pg-validation.txt`;
  [safe validation evidence is archived](evidence/m3-file-stream-ui/pg-validation.txt).
- Harness receipt and existing file-fixture checks: six tests passed; affected
  Python sources compiled and `git diff --check` passed.

These results describe source validation, not a successful live browser run.

## Runtime attempt ledger

[Attempt 1 result](evidence/m3-file-stream-ui/runtime-attempt1-result.json),
`service-split-01e5cbe444d7`, records `passed:false`, `cleanup_verified:false`,
`File browser hold timed out` and a failed scoped `vmctl` cleanup command. It used
source `92ff0a9` and the existing stream-enabled Linux candidate. No browser pass
receipt was accepted.

The browser stream closed with code 1006 after approximately 29857 ms. Source
review found that the relay's 64 MiB aggregate wire cap also counted framing and
metadata, rejecting a full 64 MiB payload. A diagnostic retry also failed; it is
not acceptance evidence. Correction `2dc7963` explicitly raises the bounded wire
allowance to 128 MiB without increasing the 64 MiB file limit. Five affected tests
passed; at that checkpoint the corrected source had no successful browser runtime qualification. Attempt 2 below subsequently passed.

Cleanup encountered legitimate expired guest-exec journals that the network
recovery validator rejected. Correction `7a7c245` was reviewed and passed the actual Linux serviceinstall
checks in 1.046 seconds ([validation](evidence/m3-file-stream-ui/recovery-validation.txt)).
Separate [maintenance cleanup](evidence/m3-file-stream-ui/maintenance-cleanup.txt)
then passed with recovery binary SHA-256
`c723e80d07809fa7a19497c2fbfd099126653b81e4f8efb36701ff8cce5db4b2`: forwarding
restored to 0, owned runtime/work/schema removed and current network preserved
apart from the owned forwarding rollback. The [post-cleanup parent snapshot](evidence/m3-file-stream-ui/parent-after-cleanup.json)
matched baseline containers, services and firewall. The original failure remains
retained even if later recovery succeeds.

The [parent snapshot after failure](evidence/m3-file-stream-ui/parent-after-attempt1.json)
matched baseline containers, services and firewall. This parent comparison does
not establish successful cleanup of the owned VM fixture. Root remains the sole
remote/browser executor.

The opt-in invocation is:

```sh
python3 scripts/lab/service_split_smoke.py \
  --runtime-install-policy \
  --linux-product-candidate <stream-enabled-candidate> \
  --browser-file-stream
```

Two real guests run under the existing lifecycle fixture. Initial and cold-restart
browser holds use owner-only handoff files and bounded relay lifetimes. Each
receipt binds project, machine, generation, phase and a fresh nonce. A receipt
must contain every required check with literal `true`; missing, stale, additional
or truthy-but-not-boolean values fail acceptance. Credentials and relay cleanup
remain mandatory even when a browser check fails.

Required initial observations cover actual 64 MiB upload and verified download,
zero-length files, partial and prepared cancellation, viewer and foreign-project
denials, progress, explicit verified save, desktop/mobile layout, project/machine
teardown and a clean application console. Cold observations cover persisted
content, download hash, old-generation refusal and mobile/console behavior.
Independent guest execution verifies the uploaded hash at both phases. The normal
lifecycle then deletes both guests and checks resource release and cleanup.
No check is considered passed merely because its receipt field exists in source.

## Attempt 2 — bounded browser and normal cleanup acceptance passed

Run `service-split-1936fa4b0bbc` has an accepted
[initial receipt](evidence/m3-file-stream-ui/runtime-attempt2-initial-receipt.json)
with all 14 required checks observed. Actual upload and explicit saved download
covered 67108864 bytes with SHA-256
`281e519df3077b557c6b03f5da83c4e8d397219259615dd7c3308f89cae8f2a6`
([saved-download proof](evidence/m3-file-stream-ui/runtime-attempt2-download-proof.json)).
Zero-length transfers, partial and prepared cancellation with absent guest targets,
viewer API 403 and hidden controls, foreign-project 403, project/machine teardown,
progress, desktop and mobile presentation passed. Browser console observations
contained only expected pre-authentication 401, deliberately aborted ticket
requests and foreign-project 403; no JavaScript errors were observed.

Safe screenshots are retained at
`output/playwright/file-stream-ui-2026-11-14/attempt2-desktop-transfer.png` and
`output/playwright/file-stream-ui-2026-11-14/attempt2-mobile-transfer.png`.
No credentials, private handoff or downloaded payload were archived.

The [cold receipt](evidence/m3-file-stream-ui/runtime-attempt2-cold-receipt.json)
records observed generation 2 and mobile download with the same verified
67108864-byte saved content ([cold download proof](evidence/m3-file-stream-ui/runtime-attempt2-cold-download-proof.json)).
The same issuer could read the old transfer metadata (GET 200), but preparing its
old-generation command was refused with 409. Commandless cancellation returned
`canceled`; a fresh download then succeeded. The cold mobile screenshot is
`output/playwright/file-stream-ui-2026-11-14/attempt2-cold-mobile.png`.

Console cleanliness means no unexpected JavaScript errors, not zero network
errors: expected pre-authentication 401, intentionally aborted ticket requests,
foreign-project 403 and stale-generation 409 were observed. Machine-template
polling also saw a connection reset while the harness intentionally closed the
relay between holds. These expected boundary observations are retained rather
than suppressed or represented as a zero-error network run. The final runtime result below independently confirms deletion and normal cleanup.

## Final runtime result and preservation

[Attempt 2 result](evidence/m3-file-stream-ui/runtime-attempt2-result.json) records
`passed:true`, `cleanup_verified:true`, browser `completed:true`, initial and cold
independent guest hashes verified, relays closed and private credentials removed.
The run lasted 849.660475 seconds at product `7a7c245`. All 852 delivered source
entries were reverified afterward. The [archived final inventory](evidence/m3-file-stream-ui/attempt2-source-manifest.json)
is normalized JSON with serialized SHA-256
`cd10bd0c16de49f6819d42fd446cbe89f56a08ef5c566077a7c305a24465802b`;
[final binary digests](evidence/m3-file-stream-ui/attempt2-binary-build.txt) are
retained separately from the initial attempt's inventory/build.

The [final parent snapshot](evidence/m3-file-stream-ui/parent-final.json) matched
baseline containers, services and firewall. VM forwarding was restored to 0 and
no owned network namespaces remained. These observations qualify this bounded
run; they do not convert the earlier failed normal cleanup into a pass.

## Remaining gates

This bounded dashboard acceptance does not close full M3-02. Broader
fault/revocation cases, physical retention enforcement, private file previews,
independent-host/storage evidence and complete M0–M7 exit gates remain open.
No byte-offset resume, atomic filesystem snapshot, unlimited browser memory or
independent durability is claimed.
