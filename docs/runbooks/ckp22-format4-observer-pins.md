# CKP-22 format 4 observer comparison

**HOLD — offline comparison only.** Neither row authorizes dispatch.

[PR #1180](https://github.com/Shapehost/shapebox/pull/1180) merged the original
[generator](../../scripts/lab/ckp22_format4.py) at
`607396f94759f2888108d60556ce245e75c7058a`. The table below supersedes that
revision for offline review. It includes the additional baseline and
control-plane checks. Hash the bytes before prepending parameters. Each state path starts at
the named [installer constant](../../scripts/lab/release_n_lab02_install_v4.py).
Use the root in the reviewed installation plan. Never try both roots,
infer a layout from host contents or use the M5 runtime directory.

| Layout | State path | Generated SHA-256 |
| --- | --- | --- |
| default | `DATA/service-agent` | `205b735b3cb1844233fe1bfd7ce6bbc4208841b1aa418e7329fdb953bc14c407` |
| lab-xfs | `LAB_DATA/service-agent` | `7f37e9a9b4ff40636a3ee86bdca5c56ed79423b2c85f430f09db0118632b1ba1` |

## Offline verification

Use a clean checkout containing the source merge and the revised generator. Run the following
with each supported Python interpreter. Stop on any difference.

```sh
git merge-base --is-ancestor 607396f94759f2888108d60556ce245e75c7058a HEAD
git merge-base --is-ancestor 9b970b5a4d7beb58fd93fbf3dbd65d67e7a204ab HEAD
python3 -IB scripts/lab/test_ckp22_lab02_pins.py
python3 -IB scripts/lab/test_ckp22_format4.py
python3 -IB scripts/lab/test_ckp22_format4_pins.py
python3 -IB scripts/lab/ckp22_format4.py
```

Keep the [original pins](ckp22-host-stack-drill.md#pins-of-the-ckp-22-payloads)
unchanged. The [compatibility review](../reports/format4-lab-payloads-2026-12-15.md#l01h-report-presence-and-baseline-reads)
distinguishes these two candidates from older versions. Installed use
requires independently reviewed dispatch pins for the selected observer
and the [G2 sanction candidate](ckp22-sanction-review.md). The G3
stack-change and restore payloads are still missing. The drill also
requires a matching approved installation with the conditional CLI
and an authorized window.
