# M5 W2⁗ installation inputs (r4, gap G10): the tools that ran

The W2⁗ installation (REV_S5 step 8) ran on lab02 in runbook part D on
2026-12-04 (`docs/reports/m5-lab02-w2pppp-2026-12-04.md`). It is a fresh
install from release A5 (`REV_S5` `209328d6`). This directory freezes the
exact bytes that r4 binds as `InstallM520261204` in `../../m5.go`; that
installation is `CurrentM5` (REV_S5 step 9, the success-path binding):

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e` | `ToolSHA256`: `TOOL_SHA` of the REV_S5 step-6b pins PR (#912, the G3 row at #909's merge `160d0404`), sealed by W2⁗'s `install-seal.sh` (79,330 B). Also the journal sequence (`m5ExpectedJournal`) and the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `c93e8daf29af6dbb8c65fb9f9b37f1fb2a1d89dc8667b363aacc638c6b59c184` | `ToolTestSHA256`, at its pin (`160d0404`). W2⁗ did not upload it, and r4's rule for it is `Optional` |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256` (`HT`, sealed at W4⁗ H.1; unchanged since the first install). Also the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` (`DT`, sealed again at W3⁗ F.0; unchanged) |

`TestM5InstallInputsAreFrozen` requires each live file under `scripts/lab/`
to equal its copy here **byte for byte**, with no exception: step 9 ends the
REV_S5 step-6b allowance (the release-pin regions). A change to any of them
needs its own re-pin and a new frozen copy. The earlier copies are history:
- `../install-m5-20261130/` stays bound to `InstallM520261130` (W2‴, torn
  down by M-D). It may differ from this directory only inside the G3 tool's
  release-pin regions (REV_S5 step 6b made no other change).
- `../install-m5-20261127/` stays bound to `InstallM520261127` (W2″, torn
  down by M-C). It may differ from `../install-m5-20261130/` only inside the
  release-pin regions.
- `../install-m5-20261122/` stays bound to `InstallM520261122` (W2′, torn
  down by M-B). It may differ from `../install-m5-20261127/` only inside the
  release-pin regions and by exactly the two `m5REVS3Rewrites` of the test.
- `../install-m5-20261121/` stays bound to `InstallM520261120` (the first
  install, torn down by M-A). It may differ from `../install-m5-20261122/`
  only inside the release-pin regions.

W2⁗ (D) filled the run values in `InstallM520261204`, and W1⁗ filled the
release A5/B5 directories and helpers. The W6 r4 pin PR after W5⁗ (REV_S5
step 13, runbook M.0, "r4 pin PR checklist") filled every value the later
windows gave, from their raw evidence:
- the proof's G4 record and the re-sealed delivery stage (W3⁗);
- the handoff stage, run name and hashes (W4⁗);
- the transition row counts (W5⁗), observed equal to `m5RerunSuccessTransition`.

Nothing is pending, so `plan` and `apply` go on to their own checks. M.1
builds the binary twice from that PR's merge.
`TestM5PendingValuesAreTheOnlyStandIns` binds the spec to its empty pending
list. `TestM5W2ppppRecordedValues` binds it to the W2⁗ and W1⁗ reports, and
`TestM5W3ppppW5ppppRecordedValues` to the W3⁗, W4⁗ and W5⁗ reports.

The install's helper (A5, then B5) keeps the CKP-12 guest console tail under
`/var/lib/agents-cloud-helper/console`; r4 archives and removes it
(`M5Spec.ConsoleTail`, runbook N1, `../../m5_console.go`). It is no tool
input, so nothing of it is frozen here.
