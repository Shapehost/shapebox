# M5 W2″ installation inputs (r4, gap G10): the tools that ran

The W2″ installation (REV_S3 step 8) ran on lab02 in runbook part D on
2026-11-27, re-run r3 (`docs/reports/m5-lab02-w2pp-2026-11-27.md`). It is a
fresh install from release A3 (`REV_S3` `3cadf7d1`). This directory freezes
the exact bytes that r4 binds as `InstallM520261127` in `../../m5.go`. That
installation was `CurrentM5` from REV_S3 step 9 until REV_S4 step 9 bound the
W2‴ install (`../install-m5-20261130/`); M-C tore it down, and it is now a
record:

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `7a26d05bacf4198ae56478d473865c87dde89ebe4bf5f5221bd5bc3c800a5562` | `ToolSHA256`: `TOOL_SHA` of the step-6b pins PR (#776, the G3 row at #623's merge `e18e4755`), sealed by W2″'s `install-seal.sh` (78,996 B). Also the journal sequence (`m5ExpectedJournal`) and the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `96092f6e35b80659520559084065582f6901e08552626695b8adedfde9af6ea2` | `ToolTestSHA256`, at its pin (`e18e4755`). W2″ did not upload it, and r4's rule for it is `Optional` |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256` (`HT`, sealed at W4″ H.1; unchanged since the first install). Also the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` (`DT`, sealed again at W3″ F.0; unchanged) |

`TestM5InstallInputsAreFrozen` required each live file under `scripts/lab/`
to equal its copy here **byte for byte**, with no exception, from REV_S3
step 9 (which ended the REV_S3 step-6b allowances: the release-pin regions
and the two test rewrites, `m5REVS3Rewrites`) until REV_S4 step 6b re-pinned
the G3 tool for release A4. Since REV_S4 step 9 it compares the live files
with `../install-m5-20261130/`, and this copy may differ from that one only
inside the G3 tool's release-pin regions. The earlier copies are history:
- `../install-m5-20261122/` stays bound to `InstallM520261122` (W2′, torn
  down by M-B). It may differ from this directory only inside the G3 tool's
  release-pin regions and by exactly the two `m5REVS3Rewrites` of the test.
- `../install-m5-20261121/` stays bound to `InstallM520261120` (the first
  install, torn down by M-A). It may differ from `../install-m5-20261122/`
  only inside the release-pin regions.

W2″ (D) filled the run values in `InstallM520261127`, and W1″ filled the
release A3/B3 directories and helpers. Values that only later windows give are
listed in `M5Spec.Pending` and hold stand-ins:
- the proof's G4 record and the re-sealed delivery stage (W3″);
- the handoff stage, run name and hashes (W4″);
- the transition row counts (W5″), held at `m5RerunSuccessTransition`.

`plan` and `apply` refuse while `Pending` is not empty. The r4 pin PR after
W5″ fills these values (runbook M.0, "r4 pin PR checklist") and empties
`Pending`. M.1 then builds the binary twice from that PR's merge.
`TestM5PendingValuesAreTheOnlyStandIns` binds the spec to `Pending`.
`TestM5W2ppRecordedValues` binds it to the W2″ and W1″ reports.
