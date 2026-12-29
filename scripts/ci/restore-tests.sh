#!/usr/bin/env bash
# All database URLs and tools come from the disposable fixture.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
if (( $# )); then
  [[ $# == 1 && $1 == --hosted-disks && ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
fi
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
run_cases ./internal/cprecovery 'ClientMajorPreflight|ManagedRoleRestore|ManagedRolePublicSchemaVariants|ScheduledCopyAfterLocalRetention|ScheduledHookPayloadChange|ScheduledHookProcessExit' \
  ClientMajorPreflight ManagedRoleRestore \
  ManagedRoleRestore/restore_equals_the_superuser_restore/{public,named} \
  ManagedRoleRestore/missing_privileges_are_refused_before_any_write \
  ManagedRoleRestore/scratch_cleanup_waits_for_privileged_disconnect \
  ManagedRoleRestore/restore_check_as_a_CREATEDB_non-superuser \
  ManagedRolePublicSchemaVariants{,/grant_then_retry} ScheduledCopyAfterLocalRetention ScheduledHookPayloadChange ScheduledHookProcessExit
# Each capture uses a new private PostgreSQL server and the real psql client.
for attempt in 1 2 3; do
  echo "Android qualification capture replay $attempt"
  run_cases ./scripts/lab/android-qualification-review CaptureThroughPostgres CaptureThroughPostgres
done
run_cases ./internal/nodeteardown RetainedPublisherAcrossClusters RetainedPublisherAcrossClusters
run_cases ./internal/cprecovery 'ScheduledBackupCycle|ScheduledInterruptedRetention|DropScratchRequiresNameAndOID|ScheduledBackupKeyIdentityCheck|BackupFailsWhenArtifactsDoNotReadBack|BackupRefusesOversizedArtifactsBeforeDump' \
  ScheduledBackupCycle{,/changed_table_count,/sequence_maximum_off_by_one,/different_manifest} \
  ScheduledBackupCycle/{changed_dump,changed_sealed_payload,canceled_publication} \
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
run_cases ./internal/cprecovery 'BackupReceiptSnapshot|InheritedSignerAcrossClusters' \
  InheritedSignerAcrossClusters BackupReceiptSnapshot{,/wrong_pin,/wrong_schema,/wrong_prefix,/unpinned_receipt_drift,/active_signer_drift,/unpinned,/pinned}
run_cases ./internal/cprecovery RoleSplitBackupRestoreRoundTrip \
  RoleSplitBackupRestoreRoundTrip{,/pruned_outbox_replay,/runtime_role_cannot_restore,/restore_check_as_a_CREATEDB_non-superuser}
# Build the control plane only for the loopback startup drill. Both
# schedules remove the source before restoring to the second cluster.
SHAPEBOX_TEST_RECOVERY_STARTUP=1 run_cases ./internal/cprecovery 'ScheduledTakeoverAcrossClusters|ScheduledFencedStartup' \
  Scheduled{TakeoverAcrossClusters,FencedStartup}{,/schedule} \
  ScheduledTakeoverAcrossClusters/{missing_receipt,changed_receipt,contradictory_receipt,missing_history,wrong_signer,ready} \
  ScheduledFencedStartup/compromised_preflight ScheduledFencedStartup/source_compromise ScheduledFencedStartup/ca_switch_{0,1,2,3}{,/source_verify,/displaced_receipt,/first,/second,/retirement,/restart} \
  ScheduledFencedStartup/{copied_verify,missing_receipt,wrong_plan,retired_conflict}_{0,1,2,3} ScheduledFencedStartup/stale_{receipt,pinned_receipt,ca,execution}_{1,2,3}
for attempt in 0 1 2 3; do
  [[ $(grep -c "verified CLI custody and refused alternate recovery point attempt=$attempt" "$tmp/results") == 1 ]] || {
    echo "Missing or duplicate custody check for attempt $attempt" >&2
    exit 1
  }
  [[ $(grep -c "fenced rehearsal attempt=$attempt " "$tmp/results") == 1 ]] || {
    echo "Missing or duplicate fenced timing for attempt $attempt" >&2
    exit 1
  }
done

run_cases ./internal/cprecovery 'SealedMetadataAcrossClusters|SealedRecoveryAfterKeyCollision' \
  Sealed{MetadataAcrossClusters,RecoveryAfterKeyCollision}{,/source} \
  SealedRecoveryAfterKeyCollision/partial_key_installation
run_cases ./internal/cprecovery 'RestoreAuditEventAges|RestoreBeforeActorRemoval' \
  Restore{AuditEventAges,BeforeActorRemoval}{,/source}
run_cases ./internal/machines 'CustomerApproval(Archive)?Restore|Customer(Route|Access)FencedRestore|UpgradeReconcileFencedBackups' \
  CustomerApproval{,Archive}Restore{,/signature,/nonce_replay,/unknown_signer,/denied,/unavailable,/signed_error,/installation,/project,/binding,/generation,/assignment,/receipt,/cancelled} \
  CustomerApproval{,Archive}Restore/reload_{stale_floor,replay,unavailable,cancelled,signed_error} \
  CustomerRouteFencedRestore CustomerAccessFencedRestore UpgradeReconcileFencedBackups{,/before-report,/after-report,/compromised-before-report,/compromised-after-report}
if [[ $(uname -s) == Linux ]]; then
  run_cases ./internal/machines 'CustomerDNS(Config|ConfigRefusals|ReviewHandoff)' \
    CustomerDNSConfig{,/stable,/identical_replacement} CustomerDNSReviewHandoff \
    CustomerDNSConfigRefusals{,/withdrawn,/stale_floor,/private_server,/duplicate_field,/wrong_pin}
fi
run_cases ./internal/machines 'PublicationRestoreTerminalFailureReleasesThroughAbort|PublicationRestoreSourceLostBeforeRelease' \
  PublicationRestoreSourceLostBeforeRelease{,/control,/store_missing,/integrity_mismatch} \
  PublicationRestoreTerminalFailureReleasesThroughAbort{,/store_missing,/integrity_mismatch}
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
# Keep the server, its credentials and the disposable bucket within this
# hosted test group. The outer cleanup removes its files after the server exits.
if [[ ${1-} == --hosted-disks ]]; then
  (
    store=$tmp/seaweed
    mkdir -p "$store/data"
    curl --fail --silent --show-error --location --retry 3 \
      https://github.com/seaweedfs/seaweedfs/releases/download/4.53/linux_amd64.tar.gz -o "$store/weed.tar.gz"
    echo "d1a7dec9f48d8b33895a0ea8951971defc2dc5312906dcc76fa5a5f74a6ee90d  $store/weed.tar.gz" | sha256sum --check
    tar -xzf "$store/weed.tar.gz" -C "$store" weed
    echo "fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b  $store/weed" | sha256sum --check
    bucket=sb-dr-$(openssl rand -hex 8)
    access=$(openssl rand -hex 16)
    secret=$(openssl rand -hex 32)
    endpoint=http://127.0.0.1:8333
    (
      cd "$store"
      # Start with a private environment and keep credentials out of argv.
      for name in $(compgen -e); do export -n "$name"; done
      export HOME="$store" TMPDIR="$store" PATH=/usr/bin:/bin
      export AWS_ACCESS_KEY_ID="$access" AWS_SECRET_ACCESS_KEY="$secret" S3_BUCKET="$bucket"
      exec ./weed mini -dir="$store/data" -bucket="$bucket" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
        -webdav=false -admin.ui=false -admin.port=12535 -admin.port.grpc=22535 -admin.port.legacy=0 \
        -metricsPort=0 -master.port=9333 -master.port.grpc=19333 -volume.port=9340 -volume.port.grpc=19340 \
        -volume.port.public=0 -filer.port=8888 -filer.port.grpc=18888 -filer.port.public=0 \
        -s3.port=8333 -s3.port.grpc=18333 -s3.port.https=0 -s3.port.iceberg=0 -s3.port.lance=0 -debug=false
    ) >"$store/server.log" 2>&1 &
    server=$!
    stop_store() {
      local rc=$?
      kill "$server" || rc=1
      wait "$server" || [[ $? == 143 ]] || rc=1
      echo 'Disposable object store stopped'
      exit "$rc"
    }
    trap stop_store EXIT
    trap 'exit 1' INT TERM HUP
    # Only send credentials once our own loopback listener rejects anonymous reads.
    ready=false
    anonymous=none
    signed=none
    for attempt in {1..45}; do
      kill -0 "$server"
      listener=$(ss -Hltnp | awk -v pid="pid=$server," '
        index($0, pid) && $4 !~ /^(127[.]0[.]0[.]1|\[::1\]):/ { bad=1 }
        index($0, pid) && $4 == "127.0.0.1:8333" { found=1 }
        END { print bad ? "unexpected" : found ? "ready" : "pending" }')
      [[ $listener != unexpected ]] || { echo 'Unexpected object store listener' >&2; exit 1; }
      if [[ $listener == ready ]]; then
        anonymous=$(curl -q --noproxy '*' -s --max-time 2 -o /dev/null -w '%{http_code}' "$endpoint/") || anonymous=error
        if [[ $anonymous == 403 ]]; then
          signed=$(curl -q --noproxy '*' -s --max-time 2 -o /dev/null -w '%{http_code}' --head \
            --aws-sigv4 aws:amz:us-east-1:s3 --config - "$endpoint/$bucket" <<<"user = \"$access:$secret\"") || signed=error
          if [[ $signed == 200 ]]; then
            ready=true
            break
          fi
        fi
      fi
      sleep 1
    done
    [[ $ready == true ]] || { echo "Bucket readiness failed ($listener, GET $anonymous, HEAD $signed)" >&2; exit 1; }
    export SHAPEBOX_TEST_RECOVERY_DISKS=1 SHAPEBOX_TEST_S3_ENDPOINT="$endpoint" SHAPEBOX_TEST_S3_BUCKET="$bucket"
    export SHAPEBOX_TEST_S3_ACCESS_KEY="$access" SHAPEBOX_TEST_S3_SECRET_KEY="$secret"
    run_cases ./internal/machines ScheduledFencedDiskRecovery \
      ScheduledFencedDiskRecovery{,/schedule,/truncated_copy,/corrupt_chunk,/wrong_manifest,/restore_admission,/restore_admission/worker,/takeover}
    for marker in 'scheduled disk inventory' 'scheduled disk rehearsal' 'scheduled disk worker'; do
      [[ $(grep -c "$marker " "$tmp/results") == 1 ]] || {
        echo "Missing or duplicate $marker" >&2
        exit 1
      }
    done
    run_cases ./internal/nodeclient 'PublicationRestore(OnDisposableS3|LateDataFailureAndRetry|TerminalAtFifthCountedFailure)' \
      PublicationRestoreLateDataFailureAndRetry/{v1,v2}/{missing,corrupt} \
      PublicationRestoreTerminalAtFifthCountedFailure/{store_missing,integrity_mismatch} \
      PublicationRestoreOnDisposableS3 PublicationRestoreOnDisposableS3/{v1,v2}/{store_missing,integrity_mismatch,control}
  )
fi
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
