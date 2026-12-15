# G2 runtime sample, 15 December 2026

This source review covers all 14 A1 and A6 rows selected as `sampled fix`
at `d11f934e688c4ebd7ac2db595e93398d75bc7a4d`. Links identify the
implementation and regression sources. The initial review was source-only. The AND-07 follow-up below
ran offline after the reviewed revision. No installed drills ran. This is a self-review. It leaves the
[findings register](../security/findings-register.md) unchanged and confers
no independent approval or release qualification.

## A1 Linux runtime

| Finding | Implementation reviewed | Regression and limits |
| --- | --- | --- |
| [LNX-09](../security/findings-register.md#lnx-09) | [ensureJournalBelow](../../internal/nodeclient/journal_write.go) accepts an existing journal and syncs the pinned parent after opening the child on every call. | [TestSEC90NodeWriterBarriers](../../internal/nodeclient/sec90_slice2_linux_test.go) checks the state directory barrier before publication. [TestExistingCommandInboxStillRequiresDurableParent](../../internal/nodeclient/commands_test.go) alone cannot prove this because its missing parent fails the [test adapter](../../internal/nodeclient/journal_paths_test.go) path check before sync. No crash replay performed. |
| [LNX-12](../security/findings-register.md#lnx-12) | The opt-in [Firecracker shutdown path](../../internal/guestprotocol/shutdown_linux.go) invokes systemctl with a fixed nonblocking reboot after guest preparation. | [TestFirecrackerShutdownUsesFixedGracefulReboot](../../internal/guestprotocol/shutdown_linux_test.go) checks the command. An acknowledgment alone cannot establish VMM exit or clean disk provenance. |
| [LNX-15](../security/findings-register.md#lnx-15) | The [receipt producer](../../internal/hostruntime/journal.go) evaluates observed cgroup limits against the effective generation profile and requires verified cleanup before persistence. [Fleet equality](../../internal/hostruntime/fleet_resources.go) compares profile values while preserving absence. | [TestCandidateRunProducesQualifiedDurableReceipt](../../internal/hostruntime/qualified_base_test.go) covers production and replay. [TestRuntimeProfileLegacyEncodingAndExactBinding](../../internal/hostruntime/fleet_resources_test.go) distinguishes nil from explicit legacy values. The [fixture](../../scripts/lab/linux_product_fixture.py) checks reservation SQL and rejects an already installed hello package on both guests. See the subsequent package and SQL checks below. |

## A6 Android, browser and relay paths

| Finding | Implementation reviewed | Regression and limits |
| --- | --- | --- |
| [AND-07](../security/findings-register.md#and-07) | [Guest protocol](../../internal/guestprotocol/network.go) aliases NetworkConfig from networkprofile. [Checkpoint](../../internal/checkpoint/network.go) imports that shared package directly, removing the dependency back through guestprotocol. | [TestNetworkConfigBindsOnePoolSlot](../../internal/networkprofile/config_test.go) checks config semantics. The [follow-up regression](../../internal/networkprofile/imports_test.go) checks the Linux dependency boundary described below. |
| [BRW-11](../security/findings-register.md#brw-11) | [Helper startup](../../cmd/node-agent/helper.go) takes the notification socket out of the environment. The [systemctl probe](../../internal/hostruntime/cgroup_linux.go) sets its own environment. | [TestHelperModesDetachNotifySocket](../../cmd/node-agent/helper_test.go) and [TestHelperChildrenDoNotInheritNotifySocket](../../internal/localhelper/notify_linux_test.go) cover both modes and child inheritance. Installed journal silence remains unverified here. |
| [BRW-15](../security/findings-register.md#brw-15) | [Private preview entry](../../internal/httpapi/preview.go) checks wake status before proceeding and reports a pending resume separately. | [TestIdlePreviewEntryPreservesExplicitSuspension](../../internal/httpapi/idle_preview_integration_test.go) guards explicit suspension. The [positive installed observation](m5-private-preview-idle-wake-2026-11-15.md) covers private warm wake at `21481528e` only. Repeat on the selected release. Public preview remains separate. |
| [BRW-45](../security/findings-register.md#brw-45) | [File transfer reconciliation](../../internal/machines/file_stream.go) replaces the expected PUT descriptor with the released descriptor even when absent. | [TestFileTransferReleaseReplacesExpectedDescriptor](../../internal/machines/file_stream_integration_test.go) covers release without a staged descriptor. |
| [BRW-52](../security/findings-register.md#brw-52) | The [wire reader](../../internal/guestfilestream/wire.go) maps EOF before the terminal frame to unexpected EOF so pipe forwarding preserves failure. | [TestWireMissingTerminalIsNotCleanEOF](../../internal/guestfilestream/wire_test.go) covers a complete body with missing termination. |
| [BRW-53](../security/findings-register.md#brw-53) | The [terminal gateway](../../internal/httpapi/terminal.go) waits for an ended read with empty data before closing metadata on natural exit. | [TestTerminalGatewayNaturalEndDrainsOutputBeforeClosingMetadata](../../internal/httpapi/terminal_relay_integration_test.go) checks output delivery and closure. |
| [BRW-56](../security/findings-register.md#brw-56) | [Workspace drain](../../internal/serviceinstall/forwarding_runtime_linux.go) dispatches persistent-shutdown histories to the [completion verifier](../../internal/hostruntime/persistent_shutdown_drain.go). | [TestCompletedShutdownDrainBindsBothBoots](../../internal/hostruntime/persistent_shutdown_drain_linux_test.go) checks boot identity. [TestForwardingDrainDoesNotSkipUnfinishedShutdown](../../internal/serviceinstall/forwarding_exec_linux_test.go) guards against skipping unfinished intent. |
| [BRW-62](../security/findings-register.md#brw-62) | [RecordTerminalPhase](../../internal/machines/terminal_session.go) checks expected revision and phase, then increments the revision on transition. | [TestTerminalEpochAndPhaseProofRemainBoundToOriginalOpen](../../internal/machines/terminal_session_integration_test.go) rejects delayed writes after the phase cycles back to open. |
| [BRW-75](../security/findings-register.md#brw-75) | [RFB relay](../../internal/desktoprfb/relay.go) closes each supplied connection on incomplete arguments and defers both closes before mode validation. | [TestRelayInvalidArgumentsCloseOwnedTransport](../../internal/desktoprfb/relay_test.go) checks transport ownership on refusal. |
| [BRW-81](../security/findings-register.md#brw-81) | The [terminal broker](../../internal/terminalrelay/broker.go) counts retired calls against project share and rotates waiting projects after admission. | [TestBRW81StalledProjectHoldsOnlyItsShare](../../internal/terminalrelay/fairshare_test.go), [TestBRW81DeepQueueDoesNotStarveAnotherProject](../../internal/terminalrelay/fairshare_test.go) and [TestTerminalGatewayBusyProjectDoesNotCloseAnotherProjectsTerminal](../../internal/httpapi/terminal_fairshare_integration_test.go) cover contention. Installed S1 observer evidence remains separate. Saturated nodes can still time out. |
| [SEC-60](../security/findings-register.md#sec-60) | The [store](../../internal/machines/preview_session.go) checks the reboot fence and admits before insert, signing the grant in the same transaction. The [gateway](../../internal/previewgateway/attachment.go) reserves [broker capacity](../../internal/previewrelay/broker.go) during admission and discards provably unsent opens. A failed discard can still retain a revoked row. | [TestPreviewAttachRebootFenceRefusedBeforeRow](../../internal/machines/preview_sec60_integration_test.go), [TestReserveNodeProjectShare](../../internal/previewrelay/sec60_test.go), [TestGatewayOpenUsesAttachGrantAndDiscardsOnlyUnsent](../../internal/previewgateway/sec60_test.go) and [TestPreviewPendingOpensDoNotStarveOtherTenant](../../internal/httpapi/preview_sec60_integration_test.go) cover refusal timing and tenant shares. Fairness is scoped to the process and node connection. |

## AND-07 follow-up

After the pinned review, `TestCheckpointNetworkProfileImportBoundary` walked
the Linux amd64 production imports from checkpoint, confirmed that the shared
network profile was reachable and found no path back to guestprotocol,
androidops or guestfilestream. A temporary copy of the network sources passed
the check before adding a Linux amd64 file importing guestprotocol from
checkpoint. The check then failed on that edge as expected on macOS.
The full offline Go tests passed with `-count=1` for networkprofile,
checkpoint, androidops and guestprotocol on macOS arm64.

## LNX-15 follow-up

At `6ec0b3898` the [package tests](../../scripts/lab/test_guest_package_fetch.py)
require an absent package on both guests. A missing query tool, failed
query, installed package or partial output stops the stage. Before
`566b9ec11`, shell substitution hid newline-only output in both test cases.
Appending the exit status inside the substitution preserved the output.
All 19 tests passed after the change. Regenerate the fixture digest for
new bundles and preserve historical pins.

Both [reservation tests](../../scripts/lab/test_linux_candidate_reservations.py)
passed, including all five assertions using the smoke callback against
temporary PostgreSQL 16.16 over a private Unix socket. The test uses
minimal tables to distinguish held, compute-released and fully released
reservations. A conflicting public table cannot substitute for a missing
fixture table. These checks do not install a guest or run the allocator.
