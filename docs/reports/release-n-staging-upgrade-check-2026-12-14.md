# Release N staging upgrade check, 14 December 2026

The standalone lab02 check accepted incomplete fresh database reports. The
new regression cases produced 50 failures before the fix. The build host
and staging tool now require the same ordered slow migration inventory.
Source lists ending at 0080 or 0100 require 0080 alone. At 0101 both
0080 and 0101 must appear with their reviewed names, documentation,
advice, thresholds, zero row estimates and absent indexes. After the first
start both lists must be empty and the applied version must equal the pin.

Local verification on Python 3.12 used temporary paths and simulated
commands. Running each script with `python3 -I -B` produced these results.

| Script under `scripts/lab/` | Passed | Skipped |
| --- | ---: | ---: |
| `test_release_n_lab02_install.py` | 36 | 0 |
| `test_release_n_install_pins.py` | 11 | 0 |
| `test_release_n_migrations.py` | 20 | 0 |
| `test_release_n_build.py` | 16 | 1 |

The skipped test requires an opt-in two-build reproducibility run.
The outbox script guard and documentation citations passed on a clean
source export with the changes overlaid. The guard pins four exact
metadata references across the two validators and their test fixtures.
Release pins remain unfilled. No installed database or VM was touched.
