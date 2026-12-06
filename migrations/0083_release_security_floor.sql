-- Release security floor of the control plane (REL-05 slice A3,
-- docs/design/release-anti-rollback.md §3.2). One row holds the highest release
-- security epoch whose control plane has started on this database. The control
-- plane raises it at start, in the migration transaction under the migration
-- advisory lock, and reports (A3 does not refuse) a start below it.
--
-- The floor only rises. No row can be inserted or deleted, the table cannot be
-- truncated, and an update may not lower the value. Lowering is the override of
-- design §3.3, which is a human decision (Q2) and has no function here. The
-- trigger binds the control plane's queries only: the role that owns the table,
-- and a database superuser, can drop it (§3.5).
--
-- A pg_dump archive loads table data before it creates triggers, so a restore
-- brings back the floor as of the backup (§3.4).
--
-- This migration adds one row at floor 0, which changes nothing for any release
-- (every release before the mechanism has epoch 0), and changes no existing row.

CREATE TABLE release_security_floor (
 id smallint PRIMARY KEY CONSTRAINT release_security_floor_singleton CHECK (id=1),
 security_floor integer NOT NULL CONSTRAINT release_security_floor_range CHECK (security_floor BETWEEN 0 AND 65535),
 raised_at timestamptz NOT NULL
);
INSERT INTO release_security_floor(id,security_floor,raised_at) VALUES(1,0,clock_timestamp());

CREATE FUNCTION guard_release_security_floor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW.id=OLD.id AND NEW.security_floor>=OLD.security_floor THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'release security floor only rises' USING ERRCODE='23514',CONSTRAINT='release_security_floor_monotonic';
END $$;
CREATE TRIGGER release_security_floor_monotonic BEFORE INSERT OR UPDATE OR DELETE ON release_security_floor FOR EACH ROW EXECUTE FUNCTION guard_release_security_floor();
CREATE TRIGGER release_security_floor_no_truncate BEFORE TRUNCATE ON release_security_floor FOR EACH STATEMENT EXECUTE FUNCTION guard_release_security_floor();
