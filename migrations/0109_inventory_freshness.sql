-- Heartbeats use database time. A restored or clock-shifted future
-- heartbeat must not qualify a node. Sample after relation locks are acquired.
CREATE OR REPLACE VIEW node_inventory AS
WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS checked_at),
observed AS (
 SELECT n.*,
 q.receipt->'host_generation'->'artifacts' AS qualified_artifacts,
 COALESCE(n.state='Validating' AND n.revoked_at IS NULL
  AND n.cert_not_after>sampled.checked_at
  AND n.last_heartbeat_at<=sampled.checked_at
  AND n.last_heartbeat_at>sampled.checked_at-interval '2 minutes'
  AND n.qualification_valid_until>sampled.checked_at
  AND q.retired_at IS NULL AND q.node_id=n.id AND q.epoch=n.qualification_epoch
  AND q.generation_sha256=n.reported_generation
  AND q.receipt->'host_generation'->>'preflight_policy_sha256' ~ '^[0-9a-f]{64}$'
  AND q.receipt->'evidence'->'storage' @> jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true),false) AS linux_smoke_current
 FROM nodes n LEFT JOIN node_qualifications q ON q.id=n.qualification_id CROSS JOIN sampled
), approved AS (
 SELECT o.*, EXISTS(SELECT 1 FROM node_artifact_policies p WHERE p.pool=o.pool AND p.revoked_at IS NULL AND p.manifest=o.qualified_artifacts) AS artifact_policy_approved FROM observed o
)
SELECT id,pool,
 CASE WHEN state='Revoked' THEN 'Revoked' WHEN linux_smoke_current AND artifact_policy_approved THEN 'Ready' ELSE 'Validating' END AS state,
 last_sequence,capabilities,last_heartbeat_at,cert_not_after,linux_smoke_current,artifact_policy_approved,
 CASE WHEN linux_smoke_current AND artifact_policy_approved THEN 'linux_microvm' ELSE '' END AS readiness_scope
FROM approved;

-- Host observations have the same five seconds of skew allowed on receipt.
-- Terminal observations remain authoritative without a live heartbeat.
CREATE OR REPLACE VIEW machine_runtime_inventory AS
WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
SELECT m.*,
 CASE WHEN m.observed_state IN ('stopped','deleted') THEN true
      WHEN m.observed_state='running' THEN COALESCE(
       m.observed_at>sampled.checked_at-interval '2 minutes'
       AND m.observed_at<=sampled.checked_at+interval '5 seconds'
       AND n.last_heartbeat_at>sampled.checked_at-interval '2 minutes'
       AND n.last_heartbeat_at<=sampled.checked_at
       AND n.reported_generation=m.node_generation_sha256
       AND n.revoked_at IS NULL AND n.state<>'Revoked'
       AND n.cert_not_after>sampled.checked_at,false)
      ELSE false END AS runtime_current
FROM machines m JOIN nodes n ON n.id=m.node_id CROSS JOIN sampled;
