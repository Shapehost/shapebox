-- OPS-14/OPS-17: indexes for the background observability reads. These do not
-- bound table growth; operation-history retention is a separate decision (D-06).
-- The runner applies this inside its single migration transaction, so these are
-- plain CREATE INDEX statements: each holds a SHARE lock on its table (writes
-- block, reads continue) for the build. See docs/operator/upgrade.md.

-- ObservabilitySnapshot: SELECT action,status,count(*) FROM operations GROUP BY
-- action,status. Narrow enough for an index-only scan of the whole table.
CREATE INDEX operations_action_status ON operations(action, status);

-- RecentOperations: ORDER BY created_at DESC,id DESC LIMIT n.
CREATE INDEX operations_created ON operations(created_at, id);

-- OperationStepSamples: keyset cursor (created_at,operation_id,transition_key)
-- with ORDER BY on the same columns and a LIMIT.
CREATE INDEX operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key);
