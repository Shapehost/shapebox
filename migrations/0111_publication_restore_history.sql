-- Released imports remain visible in the project recovery history.
-- Operators can prebuild this index concurrently before applying 0111.
CREATE INDEX IF NOT EXISTS publication_restore_history ON publication_restore_references(project_id, created_at, operation_id);

DO $$
DECLARE r record;
BEGIN
 SELECT * INTO r FROM (VALUES
  ('publication_restore_history', 'publication_restore_references', 'project_id, created_at, operation_id')
 ) v(name, tab, cols);
 IF NOT EXISTS (
   SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
   WHERE c.relname = r.name AND c.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
     AND i.indisvalid AND i.indisready AND i.indislive
     AND pg_get_indexdef(i.indexrelid) = format('CREATE INDEX %I ON %I.%I USING btree (%s)', r.name, current_schema(), r.tab, r.cols)
 ) THEN
   RAISE EXCEPTION 'index % is invalid or differs from migration 0111', r.name USING ERRCODE = '42P07';
 END IF;
END$$;
