# M5 W2′ installation inputs (r4, gap G10): the tools that ran

The W2′ installation (REV_S2 re-freeze step 8) ran on lab02 in runbook part D
on 2026-11-22 (`docs/reports/m5-lab02-w2p-2026-11-22.md`). It is a fresh
install from release A2 (`REV_S2` `49a1a075`). This directory freezes the
exact bytes that r4 binds as `InstallM520261122` in `../../m5.go`. That
installation was `CurrentM5` until REV_S3 step 9 bound the W2″ install
(`../install-m5-20261127/`); it is now a record:

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `a2f00b25fd185b6e453cea99f34e240d7a7698f68fd4b15cf8ce6599b5f88966` | `ToolSHA256`: `TOOL_SHA` of the step-7 pins PR #570, sealed by W2′'s `install-seal.sh`. Also the journal sequence (`m5ExpectedJournal`) and the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `43dc5494360289b6c09868657efac59128118ab08d7494292d733893a621c239` | `ToolTestSHA256`, at its pin. W2′ did not upload it, and r4's rule for it is `Optional` |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256` (`HT`, sealed at W4 H.1; unchanged by the re-freeze, G12 D6). Also the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` (`DT`, sealed again at W3′ F.0; unchanged, G12 D6) |

`TestM5InstallInputsAreFrozen` required each live file under `scripts/lab/`
to equal its copy here **byte for byte** until REV_S3 step 6b re-pinned the
G3 tool for release A3. Since step 9 it compares the live files with
`../install-m5-20261127/`, and this copy may differ from that one only inside
the G3 tool's release-pin regions and by the two test rewrites
(`m5REVS3Rewrites`). The first install's copies in
`../install-m5-20261121/` are history: they stay bound to `InstallM520261120`
and are compared with this directory only to check that they differ only in
the G3 tool's release-pin regions.

W2′ (D) filled the run values in `InstallM520261122`, and W1′ filled the
release A2/B2 directories and helpers. The first part of the W6 r4 pin PR
filled the proof's G4 record and the re-sealed delivery stage (W3′) and the
handoff stage, run name and hashes (W4). Only the transition row counts (W5)
are still listed in `M5Spec.Pending`; they hold the runbook's expected success
path, `m5RerunSuccessTransition`.

`plan` and `apply` refuse while `Pending` is not empty. W5 stopped at I.2
(23 November), so the counts are never filled for this installation: it is
torn down by the r4 abandon mode instead (runbook M-B, `InstallM5W5Abandon`,
`--abandon w5-i2`), which binds W5's exact end state over these values.
`TestM5PendingValuesAreTheOnlyStandIns` binds the spec to `Pending`.
`TestM5W2pRecordedValues` binds it to the W2′ and W1′ reports, and
`TestM5W3pW4RecordedValues` to the W3′ and W4 reports.
