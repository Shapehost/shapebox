# lab02 QGA payload (read-only): one machine's capacity holds and checkpoint,
# resume-retirement, disposal and transition rows for the M5 installed transition
# (docs/runbooks/m5-lab02-installed-transition.md, E.4, F.5, G, I.4, J.3, K.2, K.3,
# the admitted_not_launched settlement and the report's hold table). Prepend:
#   MACHINE=<32 hex>   the machine ID from E.1
# Optional:
#   DB=ac_m3_<12 hex> | ac_m5_<12 hex>   the product database (the cp-prepare
#        receipt's database.name). Without DB the host must hold exactly one
#        ac_m3_/ac_m5_ database; with DB that database must exist.
#
# Rows are read in one REPEATABLE READ READ ONLY transaction as the postgres OS user
# (peer authentication; no password or connection URL is used or printed). Holds
# follow the product's admission accounting (internal/machines/store.go
# usageWhere): machine compute/disk, checkpoint reservations, cold-recovery sources
# and resume/transition attempt copies not released by a completed disposal, a
# copy release or a reboot-collection release. OPEN-HOLDS sums them for the
# machine (K.3 expects zero), NODE-HOLDS for its node beside node_capacities.
# Only IDs, digests, states, phases, kinds, MiB figures and times are selected;
# receipts, commands, requests, results, executions, evidence, grants and request
# keys appear only as presence booleans or as named scalar fields (the retry
# ownership's version, revision, phase and attempt count; the transition policy's
# helper hashes, contract, audit digest and window; a transition attempt's launch
# preparation expiry and whether its admission was recorded; a G18 cancellation's
# outcome, preparation_issued, canceled_at, restored state, released copy MiB and
# its incarnation's transition_canceled_at, in TRANSITION-CANCELLATIONS and the
# attempts' canceled column, migration 0068); TRANSITION-POLICIES lists the
# policies the machine's preparations name and every policy created in the last
# two days, so I.1 can be checked before a preparation exists. The machine ID
# reaches SQL only as a psql variable.
# Output is bounded (400 lines of 400 characters). It writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${MACHINE-} =~ ^[0-9a-f]{32}$ ]] || refuse 'MACHINE must be prepended as 32 lowercase hex'
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_m[35]_[0-9a-f]{12}$ ]] || refuse 'DB must be prepended as ac_m3_ or ac_m5_ and 12 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
dbs=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_m3\_%' OR datname LIKE 'ac\_m5\_%'") || refuse 'database list unreadable'
if [ -n "${DB+set}" ]; then
  [ "$(printf '%s\n' "$dbs" | grep -cxF "$DB")" -eq 1 ] || refuse "database $DB not found"
  db=$DB
else
  [ "$(printf '%s\n' "$dbs" | grep -c .)" -eq 1 ] && printf '%s\n' "$dbs" | grep -Eqx 'ac_m[35]_[0-9a-f]{12}' || refuse 'expected exactly one ac_m3_/ac_m5_ database (prepend DB=<cp-prepare database.name> to select one)'
  db=$dbs
fi
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "machine=$MACHINE database=$db"
echo ===ROWS
runuser -u postgres -- psql -XAq -F ' ' -v ON_ERROR_STOP=1 -v machine="$MACHINE" -d "$db" <<'SQL' 2>&1 | cut -c1-400 | awk 'NR<=400{print} END{if(NR>400)print "rows_truncated="NR-400}'
\pset footer off
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
\echo ===MACHINE
SELECT m.id AS machine, m.project_id AS project, m.node_id AS node, m.generation, m.assignment_id AS assignment, m.assignment_epoch, m.desired_state, m.observed_state, m.current_operation_id AS current_op, m.operation_id AS op, m.node_generation_sha256 AS node_generation, m.desired_revision, m.observed_revision, m.observed_at FROM machines m WHERE m.id = :'machine';
\echo ===MACHINE-RESERVATION
SELECT r.vcpus, r.memory_mib, r.disk_mib, r.released_at, r.compute_released_at, r.disk_released_at, (r.reboot_compute_release_receipt IS NOT NULL) AS reboot_compute_released, (r.reboot_storage_release_receipt IS NOT NULL) AS reboot_storage_released FROM machine_reservations r WHERE r.machine_id = :'machine';
\echo ===CHECKPOINTS
SELECT c.id AS checkpoint, c.state, c.source_operation_id AS source_op, c.suspend_operation_id AS suspend_op, c.resume_operation_id AS resume_op, c.abort_operation_id AS abort_op, c.cleanup_operation_id AS cleanup_op, c.collect_operation_id AS collect_op, c.created_at, c.discovery_expires_at, (c.suspend_receipt IS NOT NULL) AS suspended, (c.resume_receipt IS NOT NULL) AS resume_recorded, (c.cleanup_receipt IS NOT NULL) AS cleaned, (c.collect_receipt IS NOT NULL) AS collected FROM machine_checkpoints c WHERE c.machine_id = :'machine' ORDER BY c.created_at LIMIT 20;
\echo ===CHECKPOINT-RESERVATIONS
SELECT r.checkpoint_id AS checkpoint, r.disk_mib, r.released_at, (r.release_receipt IS NOT NULL) AS release_recorded FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id = r.checkpoint_id WHERE c.machine_id = :'machine' ORDER BY c.created_at LIMIT 20;
\echo ===COLD-SOURCES
SELECT k.operation_id AS op, k.checkpoint_id AS checkpoint, k.source_disk_mib, k.source_disk_released_at, k.created_at FROM machine_checkpoint_cold_recoveries k WHERE k.machine_id = :'machine' ORDER BY k.created_at LIMIT 20;
\echo ===ATTEMPTS
SELECT a.operation_id AS resume_op, a.checkpoint_id AS checkpoint, a.node_id AS node, a.additional_disk_mib, a.created_at, (a.resume_receipt IS NOT NULL) AS resume_recorded, EXISTS (SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id AND d.result IS NOT NULL) AS disposed, EXISTS (SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id) AS copy_released, EXISTS (SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id) AS reboot_released FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine' ORDER BY a.created_at LIMIT 40;
\echo ===COPY-RELEASES
SELECT x.resume_operation_id AS resume_op, x.checkpoint_id AS checkpoint, x.release_operation_id AS release_op, x.copy_disk_mib, x.completed_at FROM checkpoint_resume_copy_releases x JOIN checkpoint_resume_attempts a ON a.operation_id = x.resume_operation_id WHERE a.machine_id = :'machine' ORDER BY x.completed_at LIMIT 40;
\echo ===RETIREMENTS
SELECT t.operation_id AS retirement_op, t.resume_operation_id AS resume_op, t.checkpoint_id AS checkpoint, t.completed_at, (t.result IS NOT NULL) AS completed, t.retry_ownership->>'version' AS retry_version, t.retry_ownership->>'revision' AS retry_revision, t.retry_ownership->>'phase' AS retry_phase, CASE jsonb_typeof(t.retry_ownership->'retired_attempts') WHEN 'array' THEN jsonb_array_length(t.retry_ownership->'retired_attempts') END AS retry_attempts FROM checkpoint_resume_retirements t JOIN machine_checkpoints c ON c.id = t.checkpoint_id WHERE c.machine_id = :'machine' ORDER BY t.operation_id LIMIT 40;
\echo ===RETIREMENT-EXECUTIONS
SELECT e.retirement_operation_id AS retirement_op, e.sequence, e.execution_sha256 FROM checkpoint_resume_retirement_executions e JOIN checkpoint_resume_retirements t ON t.operation_id = e.retirement_operation_id JOIN machine_checkpoints c ON c.id = t.checkpoint_id WHERE c.machine_id = :'machine' ORDER BY e.retirement_operation_id, e.sequence LIMIT 40;
\echo ===DISPOSALS
SELECT d.operation_id AS disposal_op, d.retirement_operation_id AS retirement_op, d.resume_operation_id AS resume_op, d.checkpoint_id AS checkpoint, d.reservation_kind, d.copy_disk_mib, d.completed_at, (d.result IS NOT NULL) AS completed FROM checkpoint_resume_disposals d JOIN machine_checkpoints c ON c.id = d.checkpoint_id WHERE c.machine_id = :'machine' ORDER BY d.operation_id LIMIT 40;
\echo ===DISPOSAL-EXECUTIONS
SELECT e.disposal_operation_id AS disposal_op, e.sequence, e.execution_sha256 FROM checkpoint_resume_disposal_executions e JOIN checkpoint_resume_disposals d ON d.operation_id = e.disposal_operation_id JOIN machine_checkpoints c ON c.id = d.checkpoint_id WHERE c.machine_id = :'machine' ORDER BY e.disposal_operation_id, e.sequence LIMIT 40;
\echo ===TRANSITION-PREPARATIONS
SELECT p.id AS preparation, p.checkpoint_id AS checkpoint, p.node_id AS node, p.policy_id AS policy, p.artifact_policy_id AS artifact_policy, p.evidence_sha256, p.created_at, p.expires_at, (SELECT x.accepted_at FROM checkpoint_transition_preparation_acceptances x WHERE x.preparation_id = p.id) AS node_accepted_at FROM checkpoint_transition_preparations p WHERE p.machine_id = :'machine' ORDER BY p.created_at LIMIT 20;
\echo ===TRANSITION-POLICIES
SELECT o.id AS policy, o.pool, o.policy_sha256, o.created_at, o.policy->>'source_helper_sha256' AS source_helper, o.policy->>'target_helper_sha256' AS target_helper, o.policy->>'not_before' AS not_before, o.policy->>'expires_at' AS expires_at, o.policy->>'allow_cgroup_recreation' AS cgroup_recreation, o.policy->>'contract' AS contract, o.policy->>'audit_evidence_sha256' AS audit_evidence, (SELECT r.revoked_at FROM checkpoint_transition_policy_revocations r WHERE r.policy_id = o.id) AS revoked_at FROM checkpoint_transition_policies o WHERE o.id IN (SELECT p.policy_id FROM checkpoint_transition_preparations p WHERE p.machine_id = :'machine') OR o.created_at > now() - interval '2 days' ORDER BY o.created_at LIMIT 20;
\echo ===TRANSITION-ATTEMPTS
SELECT t.operation_id AS transition_op, t.preparation_id AS preparation, t.policy_id AS policy, t.transition_id, t.completed_at, (t.result IS NOT NULL) AS completed, (t.preparation_request IS NOT NULL) AS launch_preparation_issued, t.preparation_request->>'expires_at' AS launch_preparation_expires_at, (t.admitted_from IS NOT NULL) AS admission_recorded, EXISTS (SELECT 1 FROM checkpoint_transition_cancellations x WHERE x.resume_operation_id = t.operation_id) AS canceled FROM checkpoint_transition_attempts t JOIN checkpoint_transition_preparations p ON p.id = t.preparation_id WHERE p.machine_id = :'machine' ORDER BY t.operation_id LIMIT 20;
\echo ===TRANSITION-CANCELLATIONS
SELECT x.operation_id AS cancel_op, x.resume_operation_id AS transition_op, x.checkpoint_id AS checkpoint, x.command_sha256, x.acknowledgement, x.created_at, x.record->>'outcome' AS outcome, x.record->>'preparation_issued' AS preparation_issued, x.record->>'canceled_at' AS canceled_at, x.record->>'restored_state' AS restored_state, x.record->>'released_copy_disk_mib' AS released_copy_disk_mib, (SELECT i.transition_canceled_at FROM machine_incarnations i WHERE i.operation_id = x.resume_operation_id) AS incarnation_canceled_at FROM checkpoint_transition_cancellations x JOIN checkpoint_resume_attempts a ON a.operation_id = x.resume_operation_id WHERE a.machine_id = :'machine' ORDER BY x.created_at LIMIT 20;
\echo ===TRANSITION-GRANTS
SELECT x.operation_id AS transition_op, x.execution_sha256, x.authorized_at, x.expires_at FROM checkpoint_transition_execution_grants x WHERE x.operation_id IN (SELECT a.operation_id FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine') ORDER BY x.authorized_at LIMIT 20;
\echo ===TRANSITION-LIFECYCLE
SELECT l.operation_id AS lifecycle_op, l.kind, l.resume_operation_id AS resume_op, l.retired_resume_operation_id AS retired_resume_op, l.completed_at, (l.result IS NOT NULL) AS completed FROM checkpoint_transition_lifecycle l WHERE l.resume_operation_id IN (SELECT a.operation_id FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine') ORDER BY l.operation_id LIMIT 40;
\echo ===TRANSITION-OWNER-OBSERVATIONS
SELECT w.challenge_id AS challenge, w.resume_operation_id AS resume_op, w.completed_at, (w.result IS NOT NULL) AS completed FROM checkpoint_transition_owner_observations w WHERE w.resume_operation_id IN (SELECT a.operation_id FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine') ORDER BY w.completed_at LIMIT 20;
\echo ===OPEN-HOLDS
SELECT (SELECT count(*) FROM machine_reservations r WHERE r.machine_id = :'machine' AND r.released_at IS NULL AND r.compute_released_at IS NULL) AS compute_holds, (SELECT COALESCE(sum(r.disk_mib), 0) FROM machine_reservations r WHERE r.machine_id = :'machine' AND r.released_at IS NULL AND r.disk_released_at IS NULL) AS machine_disk_mib, (SELECT COALESCE(sum(r.disk_mib), 0) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id = r.checkpoint_id WHERE c.machine_id = :'machine' AND r.released_at IS NULL) AS checkpoint_mib, (SELECT COALESCE(sum(k.source_disk_mib), 0) FROM machine_checkpoint_cold_recoveries k WHERE k.machine_id = :'machine' AND k.source_disk_released_at IS NULL) AS cold_source_mib, (SELECT COALESCE(sum(a.additional_disk_mib), 0) FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine' AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id) AND NOT EXISTS (SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id)) AS resume_copy_mib, (SELECT count(*) FROM checkpoint_resume_attempts a WHERE a.machine_id = :'machine' AND a.additional_disk_mib > 0 AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id) AND NOT EXISTS (SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id)) AS resume_copy_holds;
\echo ===NODE-HOLDS
SELECT n.node_id AS node, n.vcpus AS capacity_vcpus, n.memory_mib AS capacity_memory_mib, n.disk_mib AS capacity_disk_mib, n.maintenance, n.drain_only, (SELECT COALESCE(sum(r.vcpus) FILTER (WHERE r.compute_released_at IS NULL), 0) FROM machine_reservations r WHERE r.node_id = n.node_id AND r.released_at IS NULL) AS held_vcpus, (SELECT COALESCE(sum(r.memory_mib) FILTER (WHERE r.compute_released_at IS NULL), 0) FROM machine_reservations r WHERE r.node_id = n.node_id AND r.released_at IS NULL) AS held_memory_mib, (SELECT COALESCE(sum(r.disk_mib) FILTER (WHERE r.disk_released_at IS NULL), 0) FROM machine_reservations r WHERE r.node_id = n.node_id AND r.released_at IS NULL) AS machine_disk_mib, (SELECT COALESCE(sum(s.disk_mib), 0) FROM snapshot_reservations s WHERE s.node_id = n.node_id AND s.released_at IS NULL) AS snapshot_mib, (SELECT COALESCE(sum(r.disk_mib), 0) FROM machine_checkpoint_reservations r WHERE r.node_id = n.node_id AND r.released_at IS NULL) AS checkpoint_mib, (SELECT COALESCE(sum(k.source_disk_mib), 0) FROM machine_checkpoint_cold_recoveries k WHERE k.node_id = n.node_id AND k.source_disk_released_at IS NULL) AS cold_source_mib, (SELECT COALESCE(sum(a.additional_disk_mib), 0) FROM checkpoint_resume_attempts a WHERE a.node_id = n.node_id AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id) AND NOT EXISTS (SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id)) AS resume_copy_mib, (SELECT COALESCE(sum(u.staging_mib), 0) FROM snapshot_publication_reservations u WHERE u.node_id = n.node_id AND u.staging_released_at IS NULL) AS publication_staging_mib, (SELECT COALESCE(sum(f.staging_mib), 0) FROM publication_restore_references f WHERE f.node_id = n.node_id AND f.released_at IS NULL) AS restore_staging_mib FROM node_capacities n WHERE n.node_id = (SELECT m.node_id FROM machines m WHERE m.id = :'machine');
COMMIT;
SQL
echo "rows_rc=${PIPESTATUS[0]}"
date -u +%FT%TZ
