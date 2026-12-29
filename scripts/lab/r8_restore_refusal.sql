-- One private observation per fresh psql -X -qAt -f session on the primary.
-- Use baseline=new once, then baseline=<first digest> after each refusal.
-- No HTTP calls. Equality covers committed observations, not intervening events.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '10s';

WITH observation AS (
    SELECT encode(sha256(convert_to(jsonb_build_array(
        'r8-restore-refusal/v1', current_database(), :'request_key'::text,
        d.project_id, d.id, d.node_id, d.template_id, d.manifest_sha256,
        d.manifest, o.command_sha256, r.disk_mib, p.manifest
    )::text, 'UTF8')), 'hex') AS fingerprint
    FROM public.disk_snapshots d
    JOIN public.snapshot_reservations r
      ON r.snapshot_id = d.id AND r.node_id = d.node_id AND r.project_id = d.project_id
    JOIN public.snapshot_operations o
      ON o.operation_id = d.create_operation_id AND o.snapshot_id = d.id AND o.node_id = d.node_id
    JOIN public.machine_templates t ON t.id = d.template_id
    JOIN public.project_quotas q ON q.project_id = d.project_id AND q.pool = t.pool
    JOIN public.node_artifact_policies p ON p.id = t.artifact_policy_id AND p.pool = t.pool
    WHERE NOT pg_is_in_recovery()
      AND :'request_key' COLLATE "C" ~ '^[0-9a-f]{32}$'
      AND d.project_id = :'project_id' AND d.id = :'snapshot_id'
      AND d.node_id = :'node_id' AND d.manifest_sha256 = :'manifest_sha256'
      AND d.state = 'ready' AND d.manifest->>'durability' = 'local_ready'
      AND d.manifest->'command' = d.command
      AND d.command->>'snapshot_id' = d.id AND d.command->>'project_id' = d.project_id
      AND d.command->>'source_node_id' = d.node_id AND d.command->>'operation_id' = o.operation_id
      AND d.command->>'action' = 'create' AND d.command->>'artifact_policy_id' = p.id
      AND NOT (d.command ? 'initrd_sha256') AND NOT (p.manifest ? 'initrd')
      AND p.revoked_at IS NULL
      AND p.manifest->>'kernel' = d.command->>'kernel_sha256'
      AND p.manifest->>'rootfs' = d.command->>'rootfs_sha256'
      AND p.manifest->>'data_disk' = d.command->>'data_disk_sha256'
      -- Mirror snapshotCaptureMatch and the held charge in snapshot_backing.go.
      AND o.action = 'create' AND o.completed_at = d.ready_at AND o.command = d.command
      AND o.result->'manifest' = d.manifest AND o.result->>'manifest_sha256' = d.manifest_sha256
      AND o.completion->>'manifest_sha256' = d.manifest_sha256
      AND o.completion->>'state' = 'ready' AND o.completion->'disk_reservation_held' = 'true'::jsonb
      AND r.released_at IS NULL
      AND (d.manifest #>> '{root,bytes}')::bigint BETWEEN 1 AND 1099511627776
      AND (d.manifest #>> '{data,bytes}')::bigint BETWEEN 1 AND 1099511627776
      AND r.disk_mib = ((d.manifest #>> '{root,bytes}')::bigint
                      + (d.manifest #>> '{data,bytes}')::bigint + 1048575) / 1048576
      -- Fresh project. Include other keys and already released references.
      AND NOT EXISTS (SELECT 1 FROM public.snapshot_restore_references WHERE snapshot_id = d.id)
      AND NOT EXISTS (SELECT 1 FROM public.operations
                      WHERE project_id = d.project_id AND action = 'machine.restore')
)
SELECT fingerprint FROM observation WHERE :'baseline' = 'new' OR fingerprint = :'baseline'
-- Zero or multiple matches stop psql before any digest is emitted.
\gset refusal_
COMMIT;
\echo :refusal_fingerprint
