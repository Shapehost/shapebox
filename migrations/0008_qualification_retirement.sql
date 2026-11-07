ALTER TABLE node_qualifications ADD COLUMN retired_at timestamptz;
ALTER TABLE node_qualifications ADD COLUMN retirement_key text CHECK (retirement_key ~ '^[0-9a-f]{32}$');
ALTER TABLE node_qualifications ADD CONSTRAINT qualification_retirement_pair CHECK ((retired_at IS NULL) = (retirement_key IS NULL));
CREATE OR REPLACE VIEW node_inventory AS
WITH observed AS (
 SELECT n.*,
 q.receipt->'host_generation'->'artifacts' AS qualified_artifacts,
 COALESCE(n.state='Validating' AND n.revoked_at IS NULL
  AND n.cert_not_after>clock_timestamp()
  AND n.last_heartbeat_at>clock_timestamp()-interval '2 minutes'
  AND n.qualification_valid_until>clock_timestamp()
  AND q.retired_at IS NULL AND q.node_id=n.id AND q.epoch=n.qualification_epoch
  AND q.generation_sha256=n.reported_generation
  AND q.receipt->'host_generation'->>'preflight_policy_sha256' ~ '^[0-9a-f]{64}$'
  AND q.receipt->'evidence'->'storage' @> jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true),false) AS linux_smoke_current
 FROM nodes n LEFT JOIN node_qualifications q ON q.id=n.qualification_id
), approved AS (
 SELECT o.*, EXISTS(SELECT 1 FROM node_artifact_policies p WHERE p.pool=o.pool AND p.revoked_at IS NULL AND p.manifest=o.qualified_artifacts) AS artifact_policy_approved FROM observed o
)
SELECT id,pool,
 CASE WHEN state='Revoked' THEN 'Revoked' WHEN linux_smoke_current AND artifact_policy_approved THEN 'Ready' ELSE 'Validating' END AS state,
 last_sequence,capabilities,last_heartbeat_at,cert_not_after,linux_smoke_current,artifact_policy_approved,
 CASE WHEN linux_smoke_current AND artifact_policy_approved THEN 'linux_microvm' ELSE '' END AS readiness_scope
FROM approved;
