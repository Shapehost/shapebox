-- Typed terminal failure of a publication restore (register SNP-56 (a),
-- owner decision 2026-12-05, LW9 Q4). A node reports each failed import of
-- an unstarted publication restore with the closed, secret-free class of
-- SNP-56 (b) and a fresh attempt ID. The control plane counts consecutive
-- failures of the terminal classes integrity_mismatch and store_missing; a
-- failure of any other class neither counts nor resets the count, and a
-- repeated attempt ID is a replay. At the fifth counted failure the same
-- transaction records the terminal class and requests the ordinary
-- publication restore abort (publication_restore_aborts, 0025), whose
-- drain, helper receipt and completion release the holds as before; this
-- table grants nothing and releases nothing.
--
-- terminal_failures stays at most 5, the bound in internal/machines
-- (PublicationRestoreTerminalAttempts). Once terminal, a row never changes
-- (trigger below). No existing table, column, constraint or trigger
-- changes.
CREATE TABLE publication_restore_failures (
 operation_id text PRIMARY KEY REFERENCES publication_restore_references(operation_id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 last_class text NOT NULL CHECK(last_class IN ('integrity_mismatch','store_missing','store_unreadable','backend_unavailable','authority','helper','control_plane','abort','journal','timeout','canceled','internal')),
 last_attempt_id text NOT NULL CHECK(last_attempt_id ~ '^[0-9a-f]{32}$'),
 reports bigint NOT NULL CHECK(reports>=1),
 terminal_failures integer NOT NULL CHECK(terminal_failures BETWEEN 0 AND 5),
 first_reported_at timestamptz NOT NULL,
 last_reported_at timestamptz NOT NULL,
 terminal_class text CHECK(terminal_class IN ('integrity_mismatch','store_missing')),
 terminal_at timestamptz,
 abort_operation_id text UNIQUE REFERENCES operations(id),
 CHECK(last_reported_at>=first_reported_at),
 CHECK((terminal_class IS NULL)=(terminal_at IS NULL)),
 CHECK((terminal_at IS NULL)=(abort_operation_id IS NULL)),
 CHECK(terminal_at IS NULL OR (terminal_failures=5 AND terminal_class=last_class AND terminal_at=last_reported_at)),
 CHECK(terminal_at IS NOT NULL OR terminal_failures<5)
);
CREATE INDEX publication_restore_failures_terminal ON publication_restore_failures(terminal_at) WHERE terminal_at IS NOT NULL;

CREATE FUNCTION preserve_publication_restore_terminal_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.terminal_at IS NOT NULL AND ROW(NEW.*) IS DISTINCT FROM ROW(OLD.*) THEN
  RAISE EXCEPTION 'publication restore terminal failure is recorded once' USING ERRCODE='23514';
 END IF;
 IF NEW.operation_id IS DISTINCT FROM OLD.operation_id OR NEW.machine_id IS DISTINCT FROM OLD.machine_id OR NEW.first_reported_at IS DISTINCT FROM OLD.first_reported_at OR NEW.reports<OLD.reports THEN
  RAISE EXCEPTION 'publication restore failure identity is fixed' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER publication_restore_terminal_failure_once BEFORE UPDATE ON publication_restore_failures FOR EACH ROW EXECUTE FUNCTION preserve_publication_restore_terminal_failure();
