# M3 browser file-transfer integration — 14 November 2026

The dashboard file-transfer source and isolated acceptance harness are implemented.
Runtime attempt 1 at source `92ff0a9` failed its browser hold and normal cleanup.
Browser acceptance remains open. Separate maintenance recovery subsequently passed;
the original normal-cleanup failure remains unchanged. The earlier bounded CLI pass in PR #93 is separate
[evidence](m3-file-stream-transport-2026-11-14.md), not proof of this browser UI.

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
passed; the corrected source has no successful browser runtime qualification yet.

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

## Remaining gates

Actual browser receipts, final runtime success and normal combined cleanup remain
pending. Maintenance recovery of the failed attempt passed separately. The failed-attempt parent comparison passed as recorded above. M3-02 remains in progress. Broader fault/revocation cases, physical
retention enforcement, private file previews, independent-host/storage evidence
and the complete M0–M7 exit gates remain open. No byte-offset resume, atomic
filesystem snapshot, unlimited browser memory or independent durability is claimed.
