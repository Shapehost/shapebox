-- Run only against the authorized disposable CP, in a read-only session.
-- Keep all rows private. The offline reviewer requires exactly one row.
SELECT json_build_object(
    'node', n.id, 'pool', n.pool, 'current', v.linux_smoke_current,
    'active', q.retired_at IS NULL AND n.revoked_at IS NULL AND n.state = 'Validating',
    'qualification', n.qualification_id, 'epoch', n.qualification_epoch,
    'generation', n.reported_generation,
    'observed', (extract(epoch FROM statement_timestamp()) * 1000000)::bigint,
    'heartbeat', (extract(epoch FROM n.last_heartbeat_at) * 1000000)::bigint,
    'deadline', (extract(epoch FROM n.qualification_valid_until) * 1000000)::bigint,
    'challenge', q.id, 'owner', q.node_id, 'challenge_epoch', q.epoch,
    'challenge_generation', q.generation_sha256,
    'issued', (extract(epoch FROM q.issued_at) * 1000000)::bigint,
    'expires', (extract(epoch FROM q.expires_at) * 1000000)::bigint,
    'accepted', (extract(epoch FROM q.accepted_at) * 1000000)::bigint,
    'valid_until', (extract(epoch FROM q.valid_until) * 1000000)::bigint,
    'receipt_sha256', q.receipt_sha256, 'receipt', q.receipt)
FROM nodes AS n
JOIN node_inventory AS v ON v.id = n.id
JOIN node_qualifications AS q ON q.id = n.qualification_id
WHERE n.id = :'node';
