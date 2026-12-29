// Package migrations applies the embedded M1 PostgreSQL schema atomically.
// The caller owns database provisioning, credentials and a trusted search_path.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"
)

//go:embed 0001_operations.sql
var operationsSQL string

//go:embed 0002_operation_transitions.sql
var transitionsSQL string

//go:embed 0003_auth.sql
var authSQL string

//go:embed 0004_node_enrollment.sql
var enrollmentSQL string

//go:embed 0005_node_rotation.sql
var rotationSQL string

//go:embed 0006_node_qualification.sql
var qualificationSQL string

//go:embed 0007_node_artifact_policy.sql
var artifactPolicySQL string

//go:embed 0008_qualification_retirement.sql
var retirementSQL string

//go:embed 0009_machine_admission.sql
var machineAdmissionSQL string

//go:embed 0010_command_receipts.sql
var commandReceiptsSQL string

//go:embed 0011_runtime_observations.sql
var runtimeObservationsSQL string

//go:embed 0012_machine_deletion.sql
var machineDeletionSQL string

//go:embed 0013_machine_stop.sql
var machineStopSQL string

//go:embed 0014_machine_incarnations.sql
var machineIncarnationsSQL string

//go:embed 0015_machine_network_mode.sql
var machineNetworkModeSQL string

//go:embed 0016_guest_exec.sql
var guestExecSQL string

//go:embed 0017_runtime_profiles.sql
var runtimeProfilesSQL string

//go:embed 0018_guest_files.sql
var guestFilesSQL string

//go:embed 0019_terminal_sessions.sql
var terminalSessionsSQL string

//go:embed 0020_disk_snapshots.sql
var diskSnapshotsSQL string

//go:embed 0021_snapshot_publications.sql
var snapshotPublicationsSQL string

//go:embed 0022_publication_dispatch.sql
var publicationDispatchSQL string

//go:embed 0023_publication_cancellation.sql
var publicationCancellationSQL string

//go:embed 0024_publication_restore.sql
var publicationRestoreSQL string

//go:embed 0025_publication_restore_abort.sql
var publicationRestoreAbortSQL string

//go:embed 0026_publication_format.sql
var publicationFormatSQL string

//go:embed 0027_reserved_node_identity.sql
var reservedNodeIdentitySQL string

//go:embed 0028_resource_capacity_policy.sql
var resourceCapacityPolicySQL string

//go:embed 0029_desktop_authority.sql
var desktopAuthoritySQL string

//go:embed 0030_file_stream.sql
var fileStreamSQL string

//go:embed 0031_preview_authority.sql
var previewAuthoritySQL string

//go:embed 0032_auth_password_changes.sql
var passwordChangesSQL string

//go:embed 0033_oidc_authentication.sql
var oidcAuthenticationSQL string

//go:embed 0034_managed_checkpoints.sql
var managedCheckpointsSQL string

//go:embed 0035_idle_wake.sql
var idleWakeSQL string

//go:embed 0036_checkpoint_recovery.sql
var checkpointRecoverySQL string

//go:embed 0037_checkpoint_prelaunch.sql
var checkpointPrelaunchSQL string

//go:embed 0038_checkpoint_cold_recovery.sql
var checkpointColdRecoverySQL string

//go:embed 0039_checkpoint_cold_disposal.sql
var checkpointColdDisposalSQL string

//go:embed 0040_checkpoint_cold_launch_recovery.sql
var checkpointColdLaunchRecoverySQL string

//go:embed 0041_node_certificate_recovery.sql
var nodeCertificateRecoverySQL string

//go:embed 0042_checkpoint_cold_contained_recovery.sql
var checkpointColdContainedRecoverySQL string

//go:embed 0043_checkpoint_collection.sql
var checkpointCollectionSQL string

//go:embed 0044_exec_request_retention.sql
var execRequestRetentionSQL string

//go:embed 0045_exec_helper_retirement.sql
var execHelperRetirementSQL string

//go:embed 0046_exec_retirement_admission.sql
var execRetirementAdmissionSQL string

//go:embed 0047_reboot_retirement.sql
var rebootRetirementSQL string

//go:embed 0048_checkpoint_resume_attempts.sql
var checkpointResumeAttemptsSQL string

//go:embed 0049_checkpoint_resume_disposal.sql
var checkpointResumeDisposalSQL string

//go:embed 0050_checkpoint_transition_preparation.sql
var checkpointTransitionPreparationSQL string

//go:embed 0051_checkpoint_transition_execution.sql
var checkpointTransitionExecutionSQL string

//go:embed 0052_checkpoint_ordinary_resume_recovery.sql
var checkpointOrdinaryResumeRecoverySQL string

//go:embed 0053_checkpoint_ordinary_recovery_delivery.sql
var checkpointOrdinaryRecoveryDeliverySQL string

//go:embed 0054_checkpoint_ordinary_resume_disposal.sql
var checkpointOrdinaryResumeDisposalSQL string

//go:embed 0055_checkpoint_ordinary_recovery_repair.sql
var checkpointOrdinaryRecoveryRepairSQL string

//go:embed 0056_checkpoint_ordinary_disposal_repair.sql
var checkpointOrdinaryDisposalRepairSQL string

//go:embed 0057_checkpoint_ordinary_source_cleanup.sql
var checkpointOrdinarySourceCleanupSQL string

//go:embed 0058_publication_retention.sql
var publicationRetentionSQL string

//go:embed 0059_publication_collection_followups.sql
var publicationCollectionFollowupsSQL string

//go:embed 0060_enrollment_ticket_cancellation.sql
var enrollmentTicketCancellationSQL string

//go:embed 0061_node_drain_mode.sql
var nodeDrainModeSQL string

//go:embed 0062_reboot_fence_completeness.sql
var rebootFenceCompletenessSQL string

//go:embed 0063_reboot_storage_collection.sql
var rebootStorageCollectionSQL string

//go:embed 0064_publication_collection_scale.sql
var publicationCollectionScaleSQL string

//go:embed 0065_shared_request_limits.sql
var sharedRequestLimitsSQL string

//go:embed 0066_guest_exec_jobs.sql
var guestExecJobsSQL string

//go:embed 0067_reboot_cleaned_owner_collection.sql
var rebootCleanedOwnerCollectionSQL string

//go:embed 0068_checkpoint_transition_cancellation.sql
var checkpointTransitionCancellationSQL string

//go:embed 0069_qualification_row_retention.sql
var qualificationRowRetentionSQL string

//go:embed 0070_publication_journal_retention.sql
var publicationJournalRetentionSQL string

//go:embed 0071_qualification_anchor_retention.sql
var qualificationAnchorRetentionSQL string

//go:embed 0072_qualification_update_guard.sql
var qualificationUpdateGuardSQL string

//go:embed 0073_node_certificate_recovery_cancellation.sql
var nodeCertificateRecoveryCancellationSQL string

//go:embed 0074_checkpoint_resume_failure_cause.sql
var checkpointResumeFailureCauseSQL string

//go:embed 0075_checkpoint_resume_retirement_refusal.sql
var checkpointResumeRetirementRefusalSQL string

//go:embed 0076_node_certificate_issuer.sql
var nodeCertificateIssuerSQL string

//go:embed 0077_machine_vmm_exit.sql
var machineVMMExitSQL string

//go:embed 0078_audit_events.sql
var auditEventsSQL string

//go:embed 0079_node_ca_rotation.sql
var nodeCARotationSQL string

//go:embed 0080_operation_scan_indexes.sql
var operationScanIndexesSQL string

//go:embed 0081_publication_credential_holders.sql
var publicationCredentialHoldersSQL string

//go:embed 0082_retained_history_truncate_guard.sql
var retainedHistoryTruncateGuardSQL string

//go:embed 0083_release_security_floor.sql
var releaseSecurityFloorSQL string

//go:embed 0084_reboot_fence_snapshot_holds.sql
var rebootFenceSnapshotHoldsSQL string

//go:embed 0085_reboot_node_held_snapshot_fence.sql
var rebootNodeHeldSnapshotFenceSQL string

//go:embed 0086_reboot_deleted_owner_collection.sql
var rebootDeletedOwnerCollectionSQL string

//go:embed 0087_checkpoint_suspend_failure.sql
var checkpointSuspendFailureSQL string

//go:embed 0088_session_record_retention.sql
var sessionRecordRetentionSQL string

//go:embed 0089_publication_restore_failure.sql
var publicationRestoreFailureSQL string

//go:embed 0090_node_revoke_checkpoint_holds.sql
var nodeRevokeCheckpointHoldsSQL string

//go:embed 0091_checkpoint_suspend_recovery_probe.sql
var checkpointSuspendRecoveryProbeSQL string

//go:embed 0092_audit_role_split.sql
var auditRoleSplitSQL string

//go:embed 0093_checkpoint_damage_diagnosis.sql
var checkpointDamageDiagnosisSQL string

//go:embed 0094_checkpoint_suspend_residue_disposal.sql
var checkpointSuspendResidueDisposalSQL string

//go:embed 0095_checkpoint_suspend_abort.sql
var checkpointSuspendAbortSQL string

//go:embed 0096_checkpoint_damage_fence.sql
var checkpointDamageFenceSQL string

//go:embed 0097_node_ca_cutover.sql
var nodeCACutoverSQL string

//go:embed 0098_reboot_checkpoint_deleted_owner.sql
var rebootCheckpointDeletedOwnerSQL string

//go:embed 0099_node_service_upgrades.sql
var nodeServiceUpgradesSQL string

//go:embed 0100_node_upgrade_unresolved.sql
var nodeUpgradeUnresolvedSQL string

//go:embed 0101_outbox_runtime_age.sql
var outboxRuntimeAgeSQL string

//go:embed 0102_machine_node_write_once.sql
var machineNodeWriteOnceSQL string

//go:embed 0103_publication_access_key_id.sql
var publicationAccessKeyIDSQL string

//go:embed 0104_preview_customer_reservations.sql
var previewCustomerReservationsSQL string

//go:embed 0105_preview_customer_proofs.sql
var previewCustomerProofsSQL string

//go:embed 0106_preview_customer_assignment.sql
var previewCustomerAssignmentSQL string

//go:embed 0107_preview_customer_withdrawals.sql
var previewCustomerWithdrawalsSQL string

//go:embed 0108_preview_customer_route.sql
var previewCustomerRouteSQL string

//go:embed 0109_inventory_freshness.sql
var inventoryFreshnessSQL string

//go:embed 0110_upgrade_heartbeat.sql
var upgradeHeartbeatSQL string

//go:embed 0111_publication_restore_history.sql
var publicationRestoreHistorySQL string

//go:embed 0112_publication_restore_attempts.sql
var publicationRestoreAttemptsSQL string

//go:embed 0113_checkpoint_incident_cordon.sql
var checkpointIncidentCordonSQL string

//go:embed 0114_checkpoint_damage_recovery.sql
var checkpointDamageRecoverySQL string

//go:embed 0115_checkpoint_damage_authorization.sql
var checkpointDamageAuthorizationSQL string

//go:embed 0116_checkpoint_damage_result.sql
var checkpointDamageResultSQL string

//go:embed 0117_checkpoint_cleanup_inspections.sql
var checkpointCleanupInspectionsSQL string

//go:embed 0118_checkpoint_cleanup_samples.sql
var checkpointCleanupSamplesSQL string

const Version int64 = 118
const Version117SHA256 = "4ce5a4613c7007b593fda4688c6d30878c8748bc348caae770498c137441d2b4"
const Version116SHA256 = "a26ad2092745756347220ba066b94857b3e39104e4ba8bfc5e3ab3abcd839962"
const Version115SHA256 = "ac11bd27ba04bb03a2aa301f995a856283e0e000a31356714993a68f307d0e66"
const Version114SHA256 = "0ff93a261549d1330f4759e004788384df9b88258e16372dd2f3b32f1d89bea6"
const Version113SHA256 = "ee317a18bbd031c8191bfa164e9906ab17d8bc7bb1cb603e63267854cb70457a"
const Version112SHA256 = "07600ba218202a0fddfd33dd40e8ea4434ae69600cc0230c401765cb7732beed"
const Version111SHA256 = "e41a0a18393b1cd4836959b9fd17ddf1ad185163db2bef8b9c50b42903a9f8f5"
const Version110SHA256 = "e6a38a0c5b6c18736ade0c6ca2582c0e08d20e15aeaa37b0ff487937b8610c0a"
const Version109SHA256 = "b0946a70a97735fccd86d453814ef32de933f5e2543c42def19e047e1b5cf675"
const Version108SHA256 = "132f7af13e87036dcf723afd24afd2aa5e477ac7e567bc3a13154035bddd2fbc"
const Version107SHA256 = "b263e93af4647c4f98e3263018f0e51738700cda8a5f3a7754bda6f9babbaca5"
const Version106SHA256 = "546ba44582a220edc8abd82ab99f954c0baeaa198e2ee86bdf46251c4b94e520"
const Version105SHA256 = "a58000e580a9c4ffb2f2f1b7d0f733ca3fc4a3ffeb9c4c6646f88a438e53edfc"
const Version104SHA256 = "b6a7e34f0283c7859cc08c9e7f74fc41a58a94b5e495cef6d8e7196b2cd2d7c0"
const Version103SHA256 = "53c9ef5b4bbd3362aaeb8776a53249ff2c0d572714f2a10d8ca623ed543b40b0"
const Version102SHA256 = "e2f495ba5084494076e73e36a2a34ce62ec9ba59e6fddf7613cae5716911e953"
const Version101SHA256 = "60c149010f8333834f018ba402657d00a2f13f287c1159b11d39ef1492098a83"
const Version100SHA256 = "5b66f8446076ba472ec0c8d6d69178fdc61c2898cc78aeea261968dd8f80751b"
const Version99SHA256 = "d099b7fc3d08874c893edaf94d6a51ca3d0efd9dd15b100b5b8c0555b0edb9da"
const Version98SHA256 = "672eea8b6b5250e3b54960cb522f5afd026ad8bef685682c22ef4098e949b712"
const Version97SHA256 = "d5d9d110a566c3998368624d446f2ffa3b206cc6186ffab283f1afd158ae332a"
const Version96SHA256 = "46f984b9e0333194b7e7dc2b067e97cef3e8bb3b3d37ae02ce22e02ee2e0a15b"
const Version95SHA256 = "c2fb7efa47cac47a53089b34811ef147a3e8ec9d4f8ecabf0e209c1b2fb31482"
const Version94SHA256 = "3d38ef777a52f7bfd904cd0d91b1066e60591db104e7723c501283a0c036cb6e"
const Version93SHA256 = "9c4f887a9bf31a858bf960257e60e32cad20f9a35d703ab3e8cbb4f061c1a233"
const Version92SHA256 = "9b7a7d011224f7c7109fba7b1f4b504745902c3af585b58bd8633bb8aab182df"
const Version91SHA256 = "635a42883b6e097086ba69b6a9e4ae7c2255b8d34f9b7c1d3187cf6f420a1633"
const Version90SHA256 = "f50b5f572f0582880a69ef94b17d4d27d72f7c14b48e07cb0fb09f67e7dc9350"
const Version89SHA256 = "772b605585b601117a8ca42e3e4d57f59afcc0d896dc80c1d32ddfd6dc222a3c"
const Version88SHA256 = "60b7401b3986c8a123847d76e3c12df171c7ca924288d287e4f44a9e5d39578b"
const Version87SHA256 = "4f8b0c62154c6bb1ab9060b06ee962939c3702ca01e5094cf04814397005ddda"
const Version86SHA256 = "cc9f996788fd2c7f52f244724cd92000f8ca35d47aab40041cdc406f1972b7c6"
const Version85SHA256 = "ff19dfcc1021fc1dc7796366f2fb080d400c1059df5c2373a3d9621419da4415"
const Version84SHA256 = "8a0115fcf6f450d4ace1f62b1d3126eff1d7859fddfa885c52bdb502dcbf952e"
const Version83SHA256 = "f7bd00966dcff2abe74fc44cf8094b97af38c6237fa9d82b18d9d98d87521d63"
const Version82SHA256 = "ddf15363f9bd8f9e08b706adabd890e3d853fae1cba495a4dcff66aaf9fc31b9"
const Version81SHA256 = "d826f72e0a95ce777f2fc482114a03f51dbd896043a9068d6353071ced8e7d7f"
const Version80SHA256 = "bc0a31136c2fd2a0fe0d227c5b92ae377b20c61d18b74a330f3a6816c1d6c45e"
const Version79SHA256 = "bc970e71a3979b2631f77ad121b5bde61e46c4743c4b6366082683154baf65a0"
const Version78SHA256 = "b81922fc2cc61024d566b0f8e8d3e98ba54390cb7e8725ad1a2ef4c04e0f24a3"
const Version77SHA256 = "a5d7f51717f7aba2c3e2a586b0f573f63ec9b0d9ab84ac16c378175322ff8db8"
const Version76SHA256 = "7ec33ac582724c9b7db653b4d0c1778b675b9719e6120c5dbe917ed3f996d900"
const Version75SHA256 = "d5461a194cead9d4069f923dae08939c034ce7fc960ec13f9b727456294d7a3e"
const Version74SHA256 = "14a2adf00bfeb08dd76c182a5bd262e0c785a1ee5ef7b717b65f48c7f5ad20ce"
const Version73SHA256 = "d233ba5967f4d0a4f03ec20d7d8d8c4b95f268d479725853a24140b98cf6e008"
const Version72SHA256 = "7d898923ed632e8d2595f85b1f2a1844612d6928689eb212fa69936ff7d1d759"
const Version71SHA256 = "96b1cc6e174e3241bad0c8f081dc07596e750f06f9dcd85f8f43f0956c20b99f"
const Version70SHA256 = "573d94326b77f5fb3307c2e39b4d597c416bbff19caa6a7ffa42b1ba07eb4510"
const Version69SHA256 = "901fd5efee3cc43becd5145a224a17de32f37c544cc7ab172e3f23975d495cd5"
const Version68SHA256 = "826ace762a824578e18ea2c559455376cd741db7a3f88e216bc49c0f8451e986"
const Version67SHA256 = "e9347d5dfb14240eaae8ae7a7af8ebb384cf3784821bca90a4029fd047655a54"
const Version66SHA256 = "84256d36267da13d562e4d2de67da82764bdedaf0bf8782150ab1669255aa0a9"
const Version65SHA256 = "0805455d7bae5f0098f228dfda4c86d668a2a4d247829958d9e0c1541a5c2f50"
const Version64SHA256 = "b633500a37ebc16498eda687dec8ecd8285ada8552a361cf9a7d88f1ed10068a"
const Version63SHA256 = "9f4c4b4070cb90241d1d25154c600027154b18c1c4b62d44f6bafa591b5f2bed"
const Version62SHA256 = "19c0b0c762d3f84c4e8653f2e0ffbf48fc805d206b6e56e5a653902a00a95dab"
const Version61SHA256 = "ad60b509f4afd358828b710bc9e042459d193093cf62bed494e2275bba354d36"
const Version60SHA256 = "0dc249d03975a0eaf5fbe59269787a56abc3a319a8df4f27b7f068f2b06fecda"
const Version59SHA256 = "938e3a58ed9bda4395af111343c61b2eb391f7cc332e44968e925dbaf1fa22e3"
const Version58SHA256 = "110bd6bd40a18e7e454c2fb1730bcdd3c4fba01be2428e890c56927fd90fd0f9"
const Version57SHA256 = "be2de5651589be02d37d63feec32e90864ca38ecf7d46f89c106168fb62b4c99"
const Version56SHA256 = "d988bcc3cf2a1867bfeea2e43a8188f349e6a6314e70cbd5e3890b41dfa980fb"
const Version55SHA256 = "a85279675fd0249d873097f0899267b594a48a145c009c4e1a269078aadcbdde"
const Version54SHA256 = "93b81e020f772db0468b0b203d09ca9de5d0add260cb2690268ea7de8f33f4c0"
const Version53SHA256 = "f2c03f198376a6d349866e18d38261803e00cd35d0255e85615b60473e9c491a"
const Version52SHA256 = "17005dbf5bc3311c90d071bdada0ac2987f2e9bb7244db0fa80e6ee5f23110ac"
const Version51SHA256 = "f1583d5befd5ac1f7b2f010ff5df503b3dc22b7302a7bd95884e79c1b2e9f7e4"
const Version50SHA256 = "201a5d24285f189b01d3903ae41d973d5d3c46b8c3315568f6cc7596d872514c"
const Version49SHA256 = "d9ee6df0aae153fbe347000de66accca4dca01c30523e09206ecd0e9a3c15668"
const Version48SHA256 = "9c662c67cc51276ce2ade93256dc722b9aef7ba1a8286f105d2dd174f4d3cb39"
const Version47SHA256 = "89de3131b526161bf1534aa91101881038eade5e0f0aa917ade177ba6f50d060"
const Version46SHA256 = "9e6a2c26e741d3129d55a5b9daf650f28d23303d958f2978c4643a8665ceea91"
const Version45SHA256 = "dd65287aed83ae8d3820ef7c0290bf2372ef5390c50854bac5ff3b8cac229f35"
const Version44SHA256 = "411dc12d52decddc33cff7e478893bf5b41cd056e76d3588de3f48cf984213dd"
const Version43SHA256 = "0b469d9c96cdc49db367e7cac5e896892c0850ed5ab5df4b5aa98c2d17104e74"
const Version42SHA256 = "865f6a072a28f5cfed0b6b1b2b2eebd786a8c844d47bcd79c4a3e6599d5043eb"
const Version41SHA256 = "b1851dac7f74d35cd2a22040241fb212e31f253c21caf4fb5066694db0e7267c"
const Version40SHA256 = "959cb72e03e83877f42157e6fe43d7e2d039c1e16b8892431029b1abf416f603"
const Version39SHA256 = "42ae60a87c2237e416a163a8a9ccd8c5d83b142dad1d46194e0ae32e5451271e"
const Version38SHA256 = "4d6183c1175700b1902e2666fae2d43f550cb0694eac5ca01456720fd0f1d591"
const Version37SHA256 = "05605e010ba4d7400d9933fa44ed3682be3c8abf98e97f6fafea9512cd58f537"
const Version36SHA256 = "d6aa98535a8e7069ff50e49cf779b8586d0d70d51903c3010c5cb9557c4d3e21"
const Version35SHA256 = "81b3165fbfcd8086759b6ecf24b0fff955e2d7a30a47f7e7e92d099f42d0fc60"
const Version29SHA256 = "b0a6c7d4c303a3546501927576c9b48700962468e57c4106b4c036ab3eb02aa3"
const Version22SHA256 = "ebe4c04b5cf8e747d0d3c3e6beafa7a5ad8c577221bd7de9f538c6437334003c"
const Version23SHA256 = "ec14245a9eb7cd0b32d51347ae33a40d0c766ddee0f2e39efe2e12f13fbeb6a3"
const Version24SHA256 = "babd8e96751d312b54dc3b01f27fb043462b4fbffaad1d56218d12231632adb4"
const Version25SHA256 = "ed7e6422eac0fa7e575b10bc5320cec0cec433cf4d7db565409abbb47911edf8"
const Version26SHA256 = "67626e72ddb69b05ad1f4e2a43787c33e837a3cd49bfd5c96d4514a33e931417"
const Version27SHA256 = "8697cadb9524639e0116651f3dc4d37c0eab3fc42aed546d175d5fca70f22a55"
const Version28SHA256 = "5da11872ce6ecd3833db65aa8fa64b5dae638cc28b5cc33358b37f7747fa8f34"
const Version31SHA256 = "9ebc21670838a779c7e4235b81a1fb83dea463bba78911fb5dec13425d648197"
const Version32SHA256 = "395480af8b7311664269fb128b19990e01c703bf0d4310f9d2937e9fbd2d4412"
const Version33SHA256 = "3463840f17940af8b3a6678122dc721a1814e1b885373fd74366e28ac46aa58b"
const Version34SHA256 = "20bf985dce8f450dbf1dca3d8f1fc7437c4852b5bd28d16870735cd06b04dcc7"
const Version30SHA256 = "858ac5ca4f99e06a776d2530eb7ee7273c6e3495ae21f246a3fa91714fd62d5e"
const Version21SHA256 = "aa069a10f1e56f5de4de0113692cd9b5f92adb6bd9648dad6e54343385d866cf"
const Version20SHA256 = "c36f929530f9dacf79eb3a1cbbeeef661143ec271b48306b4e5ba1ddbb536c09"
const Version19SHA256 = "88cce3a2861b7e84f74f079ae4944dd02e68c364a058a3b6210476d202820b47"
const Version18SHA256 = "72aecb09d815db166095520810dbd78e8f9332a17a1e27eeabb11f256f50b066"
const Version16SHA256 = "eef601f08a731dddc7f6fc807f8564bdf2518bcabf3cf119a19af35ae37dc8f1"
const Version17SHA256 = "d9ea1b20cc5588b9d1aa1ba0ad05e67f059d6945d770ce1cf0209636353e87a1"
const Version15SHA256 = "385f811f9e26b5eb4af9676f7bf77cbae98d1582f5a9cc8390a33fd6621b827c"
const Version14SHA256 = "5fa965195a3dcc09405c12693d1c4c1f843a715ac3aecff8f82eb31cedde4531"
const Version13SHA256 = "1a79d5b9f114f7eb43b0d8114749bb66cf506154c998d2b9df5206993e4e3fb5"
const Version12SHA256 = "37cd2a89eadd4121cb8653742ee374d89353b060603ff42acff5456d931bff97"
const Version11SHA256 = "5d130c3fe0417fa5a4b04b881aef482a4e24ef6510922d319b54a4a381f70e72"
const Version10SHA256 = "a0ed867923c75a6e085a83d1ceba63c0c00d84ef9626cdbf03c300047b1b268e"
const Version9SHA256 = "fd3141c0d6849c5c7b4f624bd05cee4f0e78fec22a62ab55ed6e2b534da22991"
const Version8SHA256 = "03b8e4fc2b525585fc9ac712fbda58a9d1cc7cb762df8016251e2d1230d14d84"
const Version7SHA256 = "6980773b409a5dc83339597336e41b47ad09c24e94f4f5cfb7aff90db3d5ab40"
const Version6SHA256 = "efe2c9f0a823cf1ac14b8508b7ac1c42804ca4e94c9ee36eefe94c59bfdf1f5f"
const Version5SHA256 = "f5f96a461569dcb78713cd122418d61bf3354c7268e94cc32791d4c810cba445"
const Version4SHA256 = "58fb4cc6ffef834c2ed916bb8162a2a8323188c685b62ce481dcf98778a72347"
const Version3SHA256 = "496cfbe14516524c5da51a6b80fcd3f56c743d6b73c4901b2a9891e860ad8830"
const Version2SHA256 = "2d14128cdd449323319d035d612086bf49131bb78596b48d41008ac94627eece"
const Version1SHA256 = "7aaa1513278740939d01b72d152eaacb5d74d9e152498529126cd7d8a38f9ec1"
const advisoryKey int64 = 4703805602101185876
const maxApplyDuration = 30 * time.Second

var ErrDrift = errors.New("migration checksum or identity drift")
var ErrUnknownVersion = errors.New("database contains unsupported migration version")

type migration struct {
	version             int64
	name, checksum, sql string
}

// Apply uses one transaction and a transaction-scoped advisory lock. Concurrent
// calls serialize, and a successful replay verifies all stored identities.
// The caller's earlier deadline wins; all operations have a 30-second ceiling.
func Apply(ctx context.Context, db *sql.DB) error {
	return apply(ctx, db, migrationPlan())
}

func migrationPlan() []migration {
	return []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}, {8, "qualification_retirement", Version8SHA256, retirementSQL}, {9, "machine_admission", Version9SHA256, machineAdmissionSQL}, {10, "command_receipts", Version10SHA256, commandReceiptsSQL}, {11, "runtime_observations", Version11SHA256, runtimeObservationsSQL}, {12, "machine_deletion", Version12SHA256, machineDeletionSQL}, {13, "machine_stop", Version13SHA256, machineStopSQL}, {14, "machine_incarnations", Version14SHA256, machineIncarnationsSQL}, {15, "machine_network_mode", Version15SHA256, machineNetworkModeSQL}, {16, "guest_exec", Version16SHA256, guestExecSQL}, {17, "runtime_profiles", Version17SHA256, runtimeProfilesSQL}, {18, "guest_files", Version18SHA256, guestFilesSQL}, {19, "terminal_sessions", Version19SHA256, terminalSessionsSQL}, {20, "disk_snapshots", Version20SHA256, diskSnapshotsSQL}, {21, "snapshot_publications", Version21SHA256, snapshotPublicationsSQL}, {22, "publication_dispatch", Version22SHA256, publicationDispatchSQL}, {23, "publication_cancellation", Version23SHA256, publicationCancellationSQL}, {24, "publication_restore", Version24SHA256, publicationRestoreSQL}, {25, "publication_restore_abort", Version25SHA256, publicationRestoreAbortSQL}, {26, "publication_format", Version26SHA256, publicationFormatSQL}, {27, "reserved_node_identity", Version27SHA256, reservedNodeIdentitySQL}, {28, "resource_capacity_policy", Version28SHA256, resourceCapacityPolicySQL}, {29, "desktop_authority", Version29SHA256, desktopAuthoritySQL}, {30, "file_stream", Version30SHA256, fileStreamSQL}, {31, "preview_authority", Version31SHA256, previewAuthoritySQL}, {32, "auth_password_changes", Version32SHA256, passwordChangesSQL}, {33, "oidc_authentication", Version33SHA256, oidcAuthenticationSQL}, {34, "managed_checkpoints", Version34SHA256, managedCheckpointsSQL}, {35, "idle_wake", Version35SHA256, idleWakeSQL}, {36, "checkpoint_recovery", Version36SHA256, checkpointRecoverySQL}, {37, "checkpoint_prelaunch", Version37SHA256, checkpointPrelaunchSQL}, {38, "checkpoint_cold_recovery", Version38SHA256, checkpointColdRecoverySQL}, {39, "checkpoint_cold_disposal", Version39SHA256, checkpointColdDisposalSQL}, {40, "checkpoint_cold_launch_recovery", Version40SHA256, checkpointColdLaunchRecoverySQL}, {41, "node_certificate_recovery", Version41SHA256, nodeCertificateRecoverySQL}, {42, "checkpoint_cold_contained_recovery", Version42SHA256, checkpointColdContainedRecoverySQL}, {43, "checkpoint_collection", Version43SHA256, checkpointCollectionSQL}, {44, "exec_request_retention", Version44SHA256, execRequestRetentionSQL}, {45, "exec_helper_retirement", Version45SHA256, execHelperRetirementSQL}, {46, "exec_retirement_admission", Version46SHA256, execRetirementAdmissionSQL}, {47, "reboot_retirement", Version47SHA256, rebootRetirementSQL}, {48, "checkpoint_resume_attempts", Version48SHA256, checkpointResumeAttemptsSQL}, {49, "checkpoint_resume_disposal", Version49SHA256, checkpointResumeDisposalSQL}, {50, "checkpoint_transition_preparation", Version50SHA256, checkpointTransitionPreparationSQL}, {51, "checkpoint_transition_execution", Version51SHA256, checkpointTransitionExecutionSQL}, {52, "checkpoint_ordinary_resume_recovery", Version52SHA256, checkpointOrdinaryResumeRecoverySQL}, {53, "checkpoint_ordinary_recovery_delivery", Version53SHA256, checkpointOrdinaryRecoveryDeliverySQL}, {54, "checkpoint_ordinary_resume_disposal", Version54SHA256, checkpointOrdinaryResumeDisposalSQL}, {55, "checkpoint_ordinary_recovery_repair", Version55SHA256, checkpointOrdinaryRecoveryRepairSQL}, {56, "checkpoint_ordinary_disposal_repair", Version56SHA256, checkpointOrdinaryDisposalRepairSQL}, {57, "checkpoint_ordinary_source_cleanup", Version57SHA256, checkpointOrdinarySourceCleanupSQL}, {58, "publication_retention", Version58SHA256, publicationRetentionSQL}, {59, "publication_collection_followups", Version59SHA256, publicationCollectionFollowupsSQL}, {60, "enrollment_ticket_cancellation", Version60SHA256, enrollmentTicketCancellationSQL}, {61, "node_drain_mode", Version61SHA256, nodeDrainModeSQL}, {62, "reboot_fence_completeness", Version62SHA256, rebootFenceCompletenessSQL}, {63, "reboot_storage_collection", Version63SHA256, rebootStorageCollectionSQL}, {64, "publication_collection_scale", Version64SHA256, publicationCollectionScaleSQL}, {65, "shared_request_limits", Version65SHA256, sharedRequestLimitsSQL}, {66, "guest_exec_jobs", Version66SHA256, guestExecJobsSQL}, {67, "reboot_cleaned_owner_collection", Version67SHA256, rebootCleanedOwnerCollectionSQL}, {68, "checkpoint_transition_cancellation", Version68SHA256, checkpointTransitionCancellationSQL}, {69, "qualification_row_retention", Version69SHA256, qualificationRowRetentionSQL}, {70, "publication_journal_retention", Version70SHA256, publicationJournalRetentionSQL}, {71, "qualification_anchor_retention", Version71SHA256, qualificationAnchorRetentionSQL}, {72, "qualification_update_guard", Version72SHA256, qualificationUpdateGuardSQL}, {73, "node_certificate_recovery_cancellation", Version73SHA256, nodeCertificateRecoveryCancellationSQL}, {74, "checkpoint_resume_failure_cause", Version74SHA256, checkpointResumeFailureCauseSQL}, {75, "checkpoint_resume_retirement_refusal", Version75SHA256, checkpointResumeRetirementRefusalSQL}, {76, "node_certificate_issuer", Version76SHA256, nodeCertificateIssuerSQL}, {77, "machine_vmm_exit", Version77SHA256, machineVMMExitSQL}, {78, "audit_events", Version78SHA256, auditEventsSQL}, {79, "node_ca_rotation", Version79SHA256, nodeCARotationSQL}, {80, "operation_scan_indexes", Version80SHA256, operationScanIndexesSQL}, {81, "publication_credential_holders", Version81SHA256, publicationCredentialHoldersSQL}, {82, "retained_history_truncate_guard", Version82SHA256, retainedHistoryTruncateGuardSQL}, {83, "release_security_floor", Version83SHA256, releaseSecurityFloorSQL}, {84, "reboot_fence_snapshot_holds", Version84SHA256, rebootFenceSnapshotHoldsSQL}, {85, "reboot_node_held_snapshot_fence", Version85SHA256, rebootNodeHeldSnapshotFenceSQL}, {86, "reboot_deleted_owner_collection", Version86SHA256, rebootDeletedOwnerCollectionSQL}, {87, "checkpoint_suspend_failure", Version87SHA256, checkpointSuspendFailureSQL}, {88, "session_record_retention", Version88SHA256, sessionRecordRetentionSQL}, {89, "publication_restore_failure", Version89SHA256, publicationRestoreFailureSQL}, {90, "node_revoke_checkpoint_holds", Version90SHA256, nodeRevokeCheckpointHoldsSQL}, {91, "checkpoint_suspend_recovery_probe", Version91SHA256, checkpointSuspendRecoveryProbeSQL}, {92, "audit_role_split", Version92SHA256, auditRoleSplitSQL}, {93, "checkpoint_damage_diagnosis", Version93SHA256, checkpointDamageDiagnosisSQL}, {94, "checkpoint_suspend_residue_disposal", Version94SHA256, checkpointSuspendResidueDisposalSQL}, {95, "checkpoint_suspend_abort", Version95SHA256, checkpointSuspendAbortSQL}, {96, "checkpoint_damage_fence", Version96SHA256, checkpointDamageFenceSQL}, {97, "node_ca_cutover", Version97SHA256, nodeCACutoverSQL}, {98, "reboot_checkpoint_deleted_owner", Version98SHA256, rebootCheckpointDeletedOwnerSQL}, {99, "node_service_upgrades", Version99SHA256, nodeServiceUpgradesSQL}, {100, "node_upgrade_unresolved", Version100SHA256, nodeUpgradeUnresolvedSQL}, {101, "outbox_runtime_age", Version101SHA256, outboxRuntimeAgeSQL}, {102, "machine_node_write_once", Version102SHA256, machineNodeWriteOnceSQL}, {103, "publication_access_key_id", Version103SHA256, publicationAccessKeyIDSQL}, {104, "preview_customer_reservations", Version104SHA256, previewCustomerReservationsSQL}, {105, "preview_customer_proofs", Version105SHA256, previewCustomerProofsSQL}, {106, "preview_customer_assignment", Version106SHA256, previewCustomerAssignmentSQL}, {107, "preview_customer_withdrawals", Version107SHA256, previewCustomerWithdrawalsSQL}, {108, "preview_customer_route", Version108SHA256, previewCustomerRouteSQL}, {109, "inventory_freshness", Version109SHA256, inventoryFreshnessSQL}, {110, "upgrade_heartbeat", Version110SHA256, upgradeHeartbeatSQL}, {111, "publication_restore_history", Version111SHA256, publicationRestoreHistorySQL}, {112, "publication_restore_attempts", Version112SHA256, publicationRestoreAttemptsSQL}, {113, "checkpoint_incident_cordon", Version113SHA256, checkpointIncidentCordonSQL}, {114, "checkpoint_damage_recovery", Version114SHA256, checkpointDamageRecoverySQL}, {115, "checkpoint_damage_authorization", Version115SHA256, checkpointDamageAuthorizationSQL}, {116, "checkpoint_damage_result", Version116SHA256, checkpointDamageResultSQL}, {117, "checkpoint_cleanup_inspections", Version117SHA256, checkpointCleanupInspectionsSQL}, {118, "checkpoint_cleanup_samples", SHA256, checkpointCleanupSamplesSQL}}
}

func apply(ctx context.Context, db *sql.DB, plan []migration) error {
	return applyWith(ctx, db, plan, nil)
}

// applyWith runs the plan. after, if set, runs in the same transaction and under the
// same advisory lock once the schema is current, before the commit; its error rolls
// the whole transaction back.
func applyWith(ctx context.Context, db *sql.DB, plan []migration, after func(context.Context, *sql.Tx) error) error {
	if db == nil {
		return errors.New("nil migration database")
	}
	known := make(map[int64]migration, len(plan))
	for i, m := range plan {
		if m.version != int64(i+1) || m.name == "" || m.checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(m.sql))) {
			return fmt.Errorf("invalid embedded migration %d: %w", m.version, ErrDrift)
		}
		known[m.version] = m
	}
	ctx, cancel := context.WithTimeout(ctx, maxApplyDuration)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", advisoryKey); err != nil {
		return err
	}
	// Pin all unqualified objects to the selected schema, excluding fallback
	// schemas. Put pg_temp last so it cannot shadow the selected schema.
	// Identifiers are quoted by PostgreSQL, never interpolated by Go.
	var schema string
	if err = tx.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		return err
	}
	if strings.HasPrefix(schema, "pg_") {
		return errors.New("migration schema must be a durable user schema")
	}
	if _, err = tx.ExecContext(ctx, "SELECT set_config('search_path', quote_ident($1) || ', pg_temp', true)", schema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
 version bigint PRIMARY KEY CHECK (version > 0), name text NOT NULL,
 sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT version, name, sha256 FROM schema_migrations ORDER BY version")
	if err != nil {
		return err
	}
	applied := int64(0)
	for rows.Next() {
		var version int64
		var name, checksum string
		if err = rows.Scan(&version, &name, &checksum); err != nil {
			rows.Close()
			return err
		}
		m, exists := known[version]
		if !exists {
			rows.Close()
			return fmt.Errorf("version %d: %w", version, ErrUnknownVersion)
		}
		if version != applied+1 || m.name != name || m.checksum != checksum {
			rows.Close()
			return fmt.Errorf("version %d: %w", version, ErrDrift)
		}
		applied = version
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, m := range plan {
		if m.version <= applied {
			continue
		}
		if _, err = tx.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("apply migration %d: %w", m.version, err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,name,sha256) VALUES($1,$2,$3)", m.version, m.name, m.checksum); err != nil {
			return err
		}
	}
	if after != nil {
		if err = after(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const SHA256 = "26c184506852f59108138f83d99f404ac665186adf91435a6b77e86c82bc4734"

// Identity is the public, checksum-bound identity of one embedded migration.
// Recovery tooling compares restored schema_migrations rows against it.
type Identity struct {
	Version int64  `json:"version"`
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
}

// Embedded returns the embedded migration identities in version order.
func Embedded() []Identity {
	plan := migrationPlan()
	out := make([]Identity, len(plan))
	for i, m := range plan {
		out[i] = Identity{Version: m.version, Name: m.name, SHA256: m.checksum}
	}
	return out
}
