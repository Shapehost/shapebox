# M1 follow-on publication and layout, 14 December 2026

**Historical verification of the five files published in #1077.** The source merge
for #1073 (`505382c84`) precedes the separate publication merge for #1077
(`d3639ae8a`), which precedes the reviewed checkout `8a367e98c`.
Both ancestry checks passed. SHA-256 over each Git blob at all three
revisions matched the [publication table](https://github.com/Shapehost/shapebox/blob/d3639ae8a476e9598978b2a531826567899ef444/docs/runbooks/m1-follow-on-release-n.md#pins-of-the-m1-follow-on-files).
The older unpublished candidate table has no role in this comparison.
No payload or published digest changed.

## Reproduction

Use a clean checkout of `b628b271b` for the
[publication checks](https://github.com/Shapehost/shapebox/blob/b628b271b00187bbd0771d0f7a485b150e76eb2a/docs/runbooks/m1-follow-on-release-n.md#pins-of-the-m1-follow-on-files)
and the follow-on rerun. This checkout includes the additional verification
coverage and preserves all five payloads from `8a367e98c`. Use `8a367e98c`
for the original installer count. These historical checks grant no
permission to dispatch the current payloads.

```bash
python3 -B -m unittest discover -s scripts/lab -p 'test_m1_followon*.py'
python3 -B -m unittest discover -s scripts/lab -p 'test_release_n_lab02_install_v4.py'
go test -count=1 -run '^TestM1FollowOnPlanDigestMatchesPlanHash$' ./internal/serviceinstall
```

- Python 3.12.13 passed all 71 fake-tree cases and four pin checks
  in 278.332 seconds. The final pin checks also passed independently
  after the publication-mode tests were updated.
- The [pin check](../../scripts/lab/test_m1_followon_pins.py) in publication
  mode requires the flag to be false, the exact directory inventory and
  matching bytes. An isolated copy with all five placeholders and
  `AWAITING = True` passed the four development tests and correctly
  returned nonzero with `--require-published`. The published checkout
  passed on macOS ARM64 with Python 3.9.6 and 3.12.13.
- Python 3.12.13 passed 38 installer tests on `8a367e98c` and 41 in a
  separate rehearsal with the pending installer changes. The
  [layout comparison](../../scripts/lab/test_release_n_lab02_install_v4.py)
  checks the reviewed service plan, units, helper cgroup, server CA,
  CLI, preflight configuration, forwarding unit and bind target against
  the relevant shell payloads. Python 3.9.6 lacks the installer suite's
  `TestCase.enterContext` and failed setup before these checks.
- Go 1.27.3 passed the R3 comparison of the installed and changed plan
  digests against the service installer's calculation.

## Installed limits

This verifies the tool inputs for the recorded source. Recheck P-PINS
in the actual clean checkout. R2 through R5 remain unverified on an
installed release. No machine, service, archive marker or lab host was
changed. The [other prerequisites](../runbooks/m1-follow-on-release-n.md#prerequisites)
still apply.

## Publication on 16 December

The source merge for #1201 at `6568dfae1960eb329c61ad8696fcd1143a3013be`
precedes the pin publication in #1202 at
`fef3e840963b9704bd65f6cee138a184d96b526d`. The publication precedes
the clean checkout `8e0ef9b448dfb5f277c66d8d52e3b55bf514b9cb`.
Both ancestry tests and the strict publication check passed. The five
Git blob digests matched the [active table](../runbooks/m1-follow-on-release-n.md#pins-of-the-m1-follow-on-files)
at all three revisions. This verifies P-PINS for that checkout only.
No installed drill ran. Recheck in the actual dispatch checkout.
