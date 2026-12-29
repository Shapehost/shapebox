#!/usr/bin/env bash
# Run only disposable test binaries. Never connect to a configured application DB.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
context=${1:?pass the name of a local Docker context}
[[ $# == 1 && $context =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]
# Resolve once, then use an empty client configuration on that local socket.
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix:///* && -S ${endpoint#unix://} ]]
for name in $(compgen -e); do
  case "$name" in PG*|DOCKER_*|SHAPEBOX_TEST_*) unset "$name";; esac
done
image=alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
[[ $(initdb --version) == *" 16."* ]]
tmp=$(mktemp -d "${SHAPEBOX_SCRATCH:-/tmp}/sb-stop.XXXXXXXX")
engine() { docker --config "$tmp/docker" --host "$endpoint" "$@"; }
cleanup() {
  local failed=0
  if [[ -s $tmp/cid ]]; then
    cid=$(cat "$tmp/cid")
    if [[ $cid =~ ^[0-9a-f]{64}$ ]]; then
      engine rm -f "$cid" >/dev/null || failed=1
    else
      failed=1
    fi
  fi
  if [[ -f $tmp/db/postmaster.pid ]]; then
    pg_ctl -D "$tmp/db" -m fast -w stop || return 1
  fi
  rm -rf "$tmp" || failed=1
  return "$failed"
}
trap 'status=$?; cleanup || status=1; exit "$status"' EXIT
mkdir "$tmp/docker"
arch=$(engine image inspect "$image" --format '{{.Architecture}}')
[[ $arch == amd64 || $arch == arm64 ]]
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -tags stopverificationjoint -c -o "$tmp/hostruntime.test" ./internal/hostruntime
# Keep cold race builds outside the container's 300-second lifetime.
go test -tags integration -race -c -o "$tmp/machines.test" ./internal/machines
# Only a fixture executable enters the container. No host paths, database
# connection details or private signing material are shared with the helper.
cid=$(engine run -d --cidfile "$tmp/cid" --rm --init --pull=never --network none --read-only \
  --memory 1g --cpus 2 --security-opt no-new-privileges \
  --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --tmpfs /root:exec,mode=0700,size=512m --tmpfs /tmp:exec,mode=1777,size=256m \
  --tmpfs /etc:mode=0700,size=16m --tmpfs /run:mode=0755,size=16m -e HOME=/root -e TMPDIR=/root \
  -e SHAPEBOX_CHECKPOINT_TEST_PARENT=/root -e SHAPEBOX_TEST_ISOLATED_STOP=1 "$image" sleep 300)
engine exec "$cid" sh -ec 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " " > /etc/machine-id'
COPYFILE_DISABLE=1 tar -C "$tmp" -cf - hostruntime.test | engine exec -i -w /tmp "$cid" tar xf -
engine exec -w /tmp "$cid" ./hostruntime.test -test.run='^TestStopVerificationDiskSync$' -test.v -test.timeout=30s |
  tee "$tmp/disk-result"
if grep -q -- '--- SKIP:' "$tmp/disk-result"; then exit 1; fi
grep -q '^--- PASS: TestStopVerificationDiskSync (' "$tmp/disk-result"
for outcome in exact queued_{command,process,late_command,jail,launch,prepared,network} \
  queued_{owner_unlock,runtime_downgrade,fleet_unlock,identity_downgrade} \
  {owner_downgrade,runtime_unlock,fleet_downgrade,identity_unlock}_after_root \
  pending_{data_write,request_replaced,started_replaced,launch_replaced} \
  pending_{route,identity_lock} checkpoint successor replace_route_after_{root,workspace} \
  change_{disk,cgroup}_final_scan_after_workspace {cancel,expire}_route_after_workspace \
  wrong_challenge issued_before_challenge expired retired canceled_before missing_data \
  root_error data_error cancel_after_root expire_after_root replace_data change_launch \
  change_root_after_data cancel_after_data root_digest data_digest work_error workspace_error \
  expire_after_workspace cancel_after_work expire_after_work change_data_after_work; do
  grep -Eq "^[[:space:]]+--- PASS: TestStopVerificationDiskSync/$outcome [(]" "$tmp/disk-result" || {
    echo "Missing pass for TestStopVerificationDiskSync/$outcome" >&2
    exit 1
  }
done
engine exec -w /tmp "$cid" ./hostruntime.test -test.run='^TestStopVerificationPublish$' -test.v -test.timeout=30s |
  tee "$tmp/publication-result"
if grep -q -- '--- SKIP:' "$tmp/publication-result"; then exit 1; fi
grep -q '^--- PASS: TestStopVerificationPublish (' "$tmp/publication-result"
for outcome in exact missing_key other_{grant,approval}_key wrong_{stop,generation} early_{grant,approval} \
  key_drift closed canceled expired cancel_intent {rewrite,displaced}_{intent,terminal} \
  late_{intent,terminal}_{shutdown,launch,disk} \
  stale_session lost_lock replace_{intent,prior_intent,terminal} {intent,terminal}_{create,write,fsync,dirfsync,readback}; do
  grep -Eq "^[[:space:]]+--- PASS: TestStopVerificationPublish/$outcome [(]" "$tmp/publication-result" || exit 1
done
# Run cancellation tests in a separate process before starting PostgreSQL.
launch_tests=(
  LaunchWorkspaceCancellation RuntimeCgroupLimitCancellation
  FleetCanceledCreateReservations FleetCanceledRestartRoute FleetCanceledSnapshotRestoreRoute
  AuthorizedStopCancellationDuringGuestDrain PersistentLaunchContexts PersistentLaunchBudgetNotRenewed
  PersistentLaunchFinalInspection FailedLiveLaunchCleanupRetry
  RestartDisconnectDuringHandoff RestartDeadlineDuringHandoff RestartHandoffPreservesBothRetainedImages
  RestartPartialPairRebuildAndCommittedRetirementRecovery SnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords
)
pattern=$(IFS='|'; echo "${launch_tests[*]}")
engine exec -w /tmp "$cid" ./hostruntime.test -test.run="^Test($pattern)$" -test.v -test.timeout=30s |
  tee "$tmp/launch-result"
if grep -q -- '--- SKIP:' "$tmp/launch-result"; then exit 1; fi
for name in "${launch_tests[@]}" \
  RuntimeCgroupLimitCancellation/{before,memory.max,cpu.max,pids.max} \
  FleetCanceledCreateReservations/{before_admission,during_admission,retry_existing_route} \
  FleetCanceledSnapshotRestoreRoute/{none,routed} AuthorizedStopCancellationDuringGuestDrain/{file,job,exec} \
  PersistentLaunchBudgetNotRenewed/{grant,service,local} RestartDisconnectDuringHandoff/{retry,changed_command,other_successor} \
  PersistentLaunchFinalInspection/{grant_deadline,service_shutdown,caller_disconnect} \
  RestartDeadlineDuringHandoff/{grant_root,grant_data,service_root,service_data} \
  RestartPartialPairRebuildAndCommittedRetirementRecovery/{partial-pair,partial-retirement} \
  SnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords/{canceled,torn,owner-workspace-exists,reference-exists} \
  SnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords/{mode-0644,mode-0700,foreign-owner,content,directory,fifo,references-symlink}; do
  grep -Eq "^[[:space:]]*--- PASS: Test$name [(]" "$tmp/launch-result" || {
    echo "Missing pass for Test$name" >&2
    exit 1
  }
done
printf '#!/bin/bash\nendpoint=%q\ncid=%q\n' "$endpoint" "$cid" > "$tmp/child"
cat >> "$tmp/child" <<'CHILD'
set -euo pipefail
exec docker --config "$(dirname "$0")/docker" --host "$endpoint" exec -i -w /tmp "$cid" \
  ./hostruntime.test -test.run='^TestStopVerificationJointFixture$' -test.v -test.timeout=30s
CHILD
chmod 700 "$tmp/child"
initdb -U postgres --no-locale -E UTF8 --auth-local=trust --auth-host=reject -D "$tmp/db" > "$tmp/init.log"
pg_ctl -D "$tmp/db" -l "$tmp/pg.log" -o "-h '' -p 5432 -k '$tmp'" -w start
createdb -h "$tmp" -p 5432 -U postgres shapebox_test
export SHAPEBOX_TEST_DATABASE_URL="postgres://postgres@/shapebox_test?host=$tmp&sslmode=disable"
export SHAPEBOX_TEST_STOP_CHILD="$tmp/child"
# Match the working directory used by go test for migration discovery.
(cd internal/machines && "$tmp/machines.test" -test.v -test.timeout=3m -test.run='^TestStopVerificationJointApproval$') |
  tee "$tmp/result"
if grep -q -- '--- SKIP:' "$tmp/result"; then exit 1; fi
grep -q '^--- PASS: TestStopVerificationJointApproval (' "$tmp/result"
for boundary in intent terminal; do
  grep -Fq "fresh helper verified journal after exit_after_$boundary" "$tmp/result"
done
for outcome in verified published completed interrupted_work exit_after_work exit_after_intent exit_after_terminal failed_route_sync rollback_before_ack lost_commit_ack; do
  grep -Eq "^[[:space:]]+--- PASS: TestStopVerificationJointApproval/$outcome [(]" "$tmp/result"
done
