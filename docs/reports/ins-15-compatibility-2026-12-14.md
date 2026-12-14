# Lab compatibility evidence, 14 December 2026

[INS-15](../security/findings-register.md#ins-15) remains open. This review
of retained receipts supplements the [November matrix](m0-baseline-and-compatibility-2026-11-17.md)
and [December hardware inventory](hardware-admission-2026-12-13.md).
L1 means lab01 and L2 means lab02. Both VMs shared one parent.

## Recovered pins

- **L2 object store.** The [19 November teardown, B.2r retry 2](m3-lab02-fresh-teardown-2026-11-19.md#rerun-b2r-retry-2)
  matched the running SeaweedFS 4.53 executable, PID 1011, to SHA-256
  `fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b`.
  This matches the [L1 binary](m4-snapshot-publication-engine-2026-11-13.md).
  The process started on 17 November. The [16 November bucket check](fresh-m0-lab-02-2026-11-16.md)
  established authenticated HEAD only. Independent storage qualification remains open.
- **Desktop r5.** The [build log](evidence/m3-desktop-integration/image-r5-build.log)
  for `candidate-PLvTL2ch` records installation of `tigervnc-standalone-server`
  `1.13.1+dfsg-2build2`, `xfce4-panel` `4.18.4-1ubuntu0.1` and
  `xfce4-session` `4.18.3-1build2`. These versions apply to the historical
  candidate identified in the matrix.
- **L1 cloud image.** [Provisioning](m0-lab-provisioned-2026-11-06.md)
  recorded HTTPS checksum verification before resize. The retained 6 November
  manifest contains exactly one entry for `noble-server-cloudimg-amd64.img`.
  Its SHA-256 is `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
  This matches the [separate signed L2 download](fresh-m0-lab-02-2026-11-16.md)
  and the [13 December R8 drill](r8-fresh-install-drill-2026-12-13.md).
  The L1 result identifies the original download. It establishes neither
  a signature check during L1 provisioning nor a hash of the resized disk.
- **Installed browser.** The [19 November lab02 run](m3-lab02-step3-rerun9-2026-11-19.md)
  recorded Chromium 148.0.7778.0 for the initial desktop phase, with
  16 of 16 checks passing. This is a separate browser from the M1 receipt.

## Parent observation

On 14 December at 07:28 UTC, a read-only check matched the lab01 UUID
and its vda source to the provisioning directory. Its root-owned regular
`SHA256SUMS` was 7,381 bytes, created and last modified on 6 November.
The manifest SHA-256 was
`9b23b24fb44b7b6549ec732211614e6066faefd59cc28143e6692f51a1bb4187`.
The file was opened without following symlinks or updating access time.
Both parent observations matched the baseline. Both lab VMs remained
off with autostart disabled and the CI guest kept its running domain ID.
No disk was attached, resized or booted.

## Browser executable verification

On 14 December the [standalone administrator test](../../cmd/shapebox/standalone_admin_integration_test.go)
passed under the race detector in 3.93 seconds from a clean export of
`a41b68b39c6911d176b09492915f7f48bbedfae6`. The [driver](../../cmd/shapebox/testdata/standalone_admin.mjs)
exercised HTTPS setup, project ownership, password change, invalidation of
a second session, replacement login and logout on loopback. The disposable
PostgreSQL 16.16 cluster had zero test schemas left and shut down. No
installed service, guest or independent store participated.

The macOS ARM64 run used Go 1.27.3, Node 22.22.3 and Playwright 1.62.1.
Playwright reported Chromium **151.0.7922.34**. An independent observer
followed the test process to Node and its Chrome Headless Shell child
with `proc_listchildpids` and `proc_pidpath`. It matched one Node and
browser pair to revision 1234. The executable's device, inode, modification
time, size (163,329,264 bytes) and digest agreed before and after the test.
Two earlier observer attempts could not confirm the browser path and
were excluded. A newer cached shell at revision 1255 was not the selected
executable.

| Local evidence | SHA-256 |
| --- | --- |
| Chrome Headless Shell | `7687bff7cb2db075f250e6d5848bbc8838cac3802ac3952a899c574f8eccab45` |
| Administrator test binary | `d8db3ba5de73ef05b0788acc12a90910d8463812f19198455966756fb82dee81` |
| Browser driver | `72d310767178949f6e331017d7a3ca8ef979b94828698e84fd0f3588fe8c6539` |
| Process observer | `11b86564154766c5629825372d16cf0ea0f5563ec943c95ef66455e0c4a4db68` |
| Run log | `7383d0510380d2f11266cbfc7bb17203f19289bcd2c381995f172ad3d14eccf3` |

The [Compose receipt](evidence/s10-browser-compose-2026-12-14.json)
records the same version string in a separate run. Its control plane
and PostgreSQL image IDs are pinned in that receipt. The browser digest
above applies only to the observed standalone run.

## Remaining evidence

The [6 November M1 receipt](evidence/m1-auth/browser-verification.json)
matches its original revision `1a9882925` at SHA-256
`8f1e1c9099b5b0f2dd330ae34a47d4eb862cf42545751a868e971e285cd6d840`.
All three PNGs matched their recorded hashes and contain only IHDR, IDAT
and IEND chunks. The retained console log, four page records and empty
Playwright daemon error log supply no version. Keep the original Chrome
version unknown unless contemporary evidence surfaces. Capture the
browser product, version and executable digest again during the next
installed acceptance run.
