-- OPS-14/OPS-17: indexes for the background observability reads. These do not
-- bound table growth; operation-history retention is a separate decision (D-06).
-- The runner applies this inside its single migration transaction (30 s
-- ceiling), so these are plain CREATE INDEX statements: each holds a SHARE lock
-- on its table (writes block, reads continue) while it builds. An operator with
-- large tables may build the same indexes CONCURRENTLY before upgrading; the
-- check below then accepts them only if each is valid and exactly as defined
-- here. See docs/operator/upgrade.md.

-- ObservabilitySnapshot: SELECT action,status,count(*) FROM operations GROUP BY
-- action,status. Narrow enough for an index-only scan of the whole table.
CREATE INDEX IF NOT EXISTS operations_action_status ON operations(action, status);

-- RecentOperations: ORDER BY created_at DESC,id DESC LIMIT n.
CREATE INDEX IF NOT EXISTS operations_created ON operations(created_at, id);

-- OperationStepSamples: keyset cursor (created_at,operation_id,transition_key)
-- with ORDER BY on the same columns and a LIMIT.
CREATE INDEX IF NOT EXISTS operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key);

DO $$
DECLARE r record;
BEGIN
 FOR r IN SELECT * FROM (VALUES
  ('operations_action_status', 'operations', 'action, status'),
  ('operations_created', 'operations', 'created_at, id'),
  ('operation_transitions_created', 'operation_transitions', 'created_at, operation_id, transition_key')) v(name, tab, cols)
 LOOP
  IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
    WHERE c.relname = r.name AND c.relnamespace = (SELECT n.oid FROM pg_namespace n WHERE n.nspname = current_schema())
      AND i.indisvalid AND i.indisready AND i.indislive
      AND pg_get_indexdef(i.indexrelid) = format('CREATE INDEX %I ON %I.%I USING btree (%s)', r.name, current_schema(), r.tab, r.cols)) THEN
   RAISE EXCEPTION 'index % is invalid or differs from migration 0080', r.name USING ERRCODE = '42P07';
  END IF;
 END LOOP;
END$$;
