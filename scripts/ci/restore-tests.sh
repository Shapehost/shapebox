#!/usr/bin/env bash
# All database URLs and tools come from the disposable fixture.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
for name in $(compgen -e); do
  case "$name" in PG*|SHAPEBOX_TEST_*) unset "$name";; esac
done
[[ $EUID != 0 && $(initdb --version) == *" 16."* ]]
export SHAPEBOX_TEST_POSTGRES_BIN
# A distribution's pg_config shim may select a different installed major.
initdb_path=$(realpath "$(command -v initdb)")
SHAPEBOX_TEST_POSTGRES_BIN=$(dirname "$initdb_path")
export PATH="$SHAPEBOX_TEST_POSTGRES_BIN:$PATH"
for tool in initdb pg_ctl pg_dump pg_restore psql createdb; do
  [[ $("$SHAPEBOX_TEST_POSTGRES_BIN/$tool" --version) == *" 16."* ]]
done
base=${SHAPEBOX_SCRATCH:-/tmp}
[[ $base =~ ^/[a-zA-Z0-9_./-]+$ ]]
tmp=$(mktemp -d "$base/sb-dr.XXXXXXXX")
cleanup() {
  local rc=$? cluster
  for cluster in target source; do
    if [[ -f $tmp/$cluster/postmaster.pid ]]; then
      pg_ctl -D "$tmp/$cluster" -m fast -w stop || rc=1
    fi
  done
  if [[ ! -e $tmp/source/postmaster.pid && ! -e $tmp/target/postmaster.pid ]]; then
    rm -rf "$tmp" || rc=1
  else
    rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
locale_name=en_US.utf8
if [[ $(uname -s) == Darwin ]]; then locale_name=C; fi
for cluster in source target; do
  mkdir "$tmp/$cluster-sock"
  initdb -U postgres --locale="$locale_name" -E UTF8 --auth-local=trust --auth-host=reject \
    -D "$tmp/$cluster" > "$tmp/$cluster.init"
  pg_ctl -D "$tmp/$cluster" -l "$tmp/$cluster.log" \
    -o "-h '' -p 5432 -k '$tmp/$cluster-sock'" -w start
done
createdb -h "$tmp/source-sock" -p 5432 -U postgres shapebox_test
export SHAPEBOX_TEST_DATABASE_URL="postgres://postgres@/shapebox_test?host=$tmp/source-sock&sslmode=disable"
export SHAPEBOX_TEST_RESTORE_DATABASE_URL="postgres://postgres@/postgres?host=$tmp/target-sock&sslmode=disable"
sql() { psql -X -v ON_ERROR_STOP=1 -At -d "$1" -c "$2"; }
id_query='SELECT system_identifier FROM pg_control_system()'
source_id=$(sql "$SHAPEBOX_TEST_DATABASE_URL" "$id_query")
target_id=$(sql "$SHAPEBOX_TEST_RESTORE_DATABASE_URL" "$id_query")
[[ -n $source_id && -n $target_id && $source_id != "$target_id" ]]
echo 'Independent PostgreSQL clusters verified'
run_cases() {
  local package=$1 pattern=$2 name
  shift 2
  go test -tags integration -race -v -count=1 -timeout 8m -run "^Test($pattern)$" "$package" |
    tee "$tmp/results"
  if grep -q -- '--- SKIP:' "$tmp/results"; then exit 1; fi
  for name in "$@"; do
    grep -Eq "^[[:space:]]*--- PASS: Test$name [(]" "$tmp/results" || {
      echo "Missing pass for Test$name" >&2
      exit 1
    }
  done
}
run_cases ./internal/cprecovery 'ClientMajorPreflight|ManagedRoleRestore|ManagedRolePublicSchemaVariants|ScheduledCopyAfterLocalRetention' \
  ClientMajorPreflight ManagedRoleRestore \
  ManagedRoleRestore/restore_equals_the_superuser_restore/{public,named} \
  ManagedRoleRestore/missing_privileges_are_refused_before_any_write \
  ManagedRoleRestore/restore_check_as_a_CREATEDB_non-superuser \
  ManagedRolePublicSchemaVariants{,/grant_then_retry} ScheduledCopyAfterLocalRetention
# Each capture uses a new private PostgreSQL server and the real psql client.
for attempt in 1 2 3; do
  echo "Android qualification capture replay $attempt"
  run_cases ./scripts/lab/android-qualification-review CaptureThroughPostgres CaptureThroughPostgres
done
run_cases ./internal/nodeteardown RetainedPublisherAcrossClusters RetainedPublisherAcrossClusters
run_cases ./internal/cprecovery 'ScheduledBackupCycle|ScheduledInterruptedRetention|DropScratchRequiresNameAndOID|ScheduledBackupKeyIdentityCheck|BackupFailsWhenArtifactsDoNotReadBack|BackupRefusesOversizedArtifactsBeforeDump' \
  ScheduledBackupCycle{,/changed_table_count,/sequence_maximum_off_by_one} \
  ScheduledInterruptedRetention DropScratchRequiresNameAndOID \
  ScheduledBackupKeyIdentityCheck{,/own_bundle,/custody_identity_missing,/not_configured} \
  "ScheduledBackupKeyIdentityCheck/another_installation's_bundle" \
  BackupFailsWhenArtifactsDoNotReadBack BackupRefusesOversizedArtifactsBeforeDump
run_cases ./internal/serviceinstall 'UpgradeIssuer(CheckpointRestoreDrift|PublicationAcrossClusters)' \
  UpgradeIssuerCheckpointRestoreDrift{,/asynchronous_role,/filtered_table,/rewritten_update,/update_rule,/inherited_checkpoint} \
  UpgradeIssuerPublicationAcrossClusters{,/role,/schema,/prefix,/ahead} \
  UpgradeIssuerPublicationAcrossClusters/reservation_{reserved,uncommitted,committed}_{outage,restart} \
  UpgradeIssuerPublicationAcrossClusters/reservation_{restored_genesis,restored_history,reconciled_history} \
  UpgradeIssuerPublicationAcrossClusters/reservation_{stale,divergent,locked,unlocked}_checkpoint
run_cases ./internal/cprecovery RoleSplitBackupRestoreRoundTrip \
  RoleSplitBackupRestoreRoundTrip{,/pruned_outbox_replay,/runtime_role_cannot_restore,/restore_check_as_a_CREATEDB_non-superuser}
# Build the control plane only for the loopback startup drill. Both
# schedules remove the source before restoring to the second cluster.
SHAPEBOX_TEST_RECOVERY_STARTUP=1 run_cases ./internal/cprecovery 'ScheduledTakeoverAcrossClusters|ScheduledFencedStartup' \
  Scheduled{TakeoverAcrossClusters,FencedStartup}{,/schedule} \
  ScheduledTakeoverAcrossClusters/{missing_receipt,changed_receipt,contradictory_receipt,wrong_signer,ready} \
  ScheduledFencedStartup/{missing_receipt,retired_conflict}_{0,1,2} ScheduledFencedStartup/stale_{receipt,ca,execution}_{1,2}
run_cases ./internal/cprecovery 'SealedMetadataAcrossClusters|SealedRecoveryAfterKeyCollision' \
  Sealed{MetadataAcrossClusters,RecoveryAfterKeyCollision}{,/source} \
  SealedRecoveryAfterKeyCollision/partial_key_installation
run_cases ./internal/cprecovery 'RestoreAuditEventAges|RestoreBeforeActorRemoval' \
  Restore{AuditEventAges,BeforeActorRemoval}{,/source}
run_cases ./internal/machines 'CustomerApproval(Archive)?Restore|Customer(Route|Access)FencedRestore|UpgradeReconcileFencedBackups' \
  CustomerApproval{,Archive}Restore{,/signature,/nonce_replay,/unknown_signer,/denied,/unavailable,/signed_error,/installation,/project,/binding,/generation,/assignment,/receipt,/cancelled} \
  CustomerApproval{,Archive}Restore/reload_{stale_floor,replay,unavailable,cancelled,signed_error} \
  CustomerRouteFencedRestore CustomerAccessFencedRestore UpgradeReconcileFencedBackups{,/before-report,/after-report}
run_cases ./internal/machines RuntimeReplayAfterSourceRemoval \
  RuntimeReplayAfterSourceRemoval{,/source,/fenced,/takeover}
run_cases ./internal/machines ControlPlaneDisasterRecovery \
  ControlPlaneDisasterRecovery{,/fenced_restore,/takeover_keeps_node_identities} \
  ControlPlaneDisasterRecovery/takeover_keeps_node_identities/future_heartbeat \
  ControlPlaneDisasterRecovery/{fenced_restore,takeover_keeps_node_identities}/pruned_runtime_replay \
  ControlPlaneDisasterRecovery/{refusals_leave_the_target_untouched,interrupted_restore_requires_a_fresh_target} \
  ControlPlaneDisasterRecovery/restore_reconciles_artifact_list_with_restored_publications \
  ControlPlaneDisasterRecovery/{post-restore_mismatch_fences_and_blocks_startup,fenced_restore_after_a_key_compromise} \
  ControlPlaneDisasterRecovery/interrupted_restore_requires_a_fresh_target/{pg_restore,receipt}
remaining=$(sql "$SHAPEBOX_TEST_RESTORE_DATABASE_URL" "SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres'")
[[ $remaining == 0 ]]
echo 'No restore target database left'
remaining=$(sql "$SHAPEBOX_TEST_DATABASE_URL" "SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname NOT IN ('postgres','shapebox_test')")
[[ $remaining == 0 ]]
for cluster_url in "$SHAPEBOX_TEST_DATABASE_URL" "$SHAPEBOX_TEST_RESTORE_DATABASE_URL"; do
  remaining=$(sql "$cluster_url" "SELECT count(*) FROM pg_roles WHERE rolname <> 'postgres' AND NOT starts_with(rolname,'pg_')")
  [[ $remaining == 0 ]]
done
echo 'No temporary source database or test roles left'
