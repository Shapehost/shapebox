-- OPS-12 O3: support runtime observation age scans without indexing unrelated
-- outbox events. Large deployments can build this index CONCURRENTLY before
-- the upgrade (docs/operator/upgrade.md). As in 0080, a same-name index must
-- be usable and match the whole definition, including the partial predicate.
CREATE INDEX IF NOT EXISTS outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'machine.runtime_observed';

DO $$
BEGIN
 IF NOT EXISTS (
   SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
   WHERE c.relname = 'outbox_runtime_age'
     AND c.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
     AND i.indisvalid AND i.indisready AND i.indislive
     AND pg_get_indexdef(i.indexrelid) = format(
       'CREATE INDEX outbox_runtime_age ON %I.outbox_events USING btree (created_at) WHERE (event_type = ''machine.runtime_observed''::text)', current_schema())
 ) THEN
   RAISE EXCEPTION 'index outbox_runtime_age is invalid or differs from migration 0101' USING ERRCODE = '42P07';
 END IF;
END$$;
