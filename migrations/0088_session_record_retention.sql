-- Session record retention (register BRW-05, docs/session-record-retention.md).
-- Terminal sessions, desktop sessions, file transfers and preview routes count
-- against their project's 1,024 admission bound only while live. A record
-- that ended at least the retention window ago is pruned in its project's
-- admission lock, together with its tickets and attachments, and leaves a
-- body-less tombstone (the 0069 rule). The tombstone keeps the record's ID,
-- owner, machine, request digests and times for audit and support, and refuses
-- the record's ID and request key forever, so a replay never recreates a pruned
-- record. Audit events name these IDs in their details only, with no foreign
-- key, and the hash chain covers audit_events alone, so pruning changes no
-- audited byte. This migration changes no existing row.

-- A file transfer ends when it reaches released, committed or canceled, or
-- when its machine is deleted while the transfer is still open. Rows that
-- ended before this migration keep a NULL and age from their expiry.
ALTER TABLE file_transfers ADD COLUMN ended_at timestamptz;

-- machine_id has no foreign key on purpose: an insert would take a key-share
-- lock on the machine row inside the project admission lock, and terminal
-- close takes the machine row before the session row. Machine rows are never
-- deleted. user_id has none either, so a tombstone never blocks user removal.
CREATE TABLE session_record_tombstones (
 surface text NOT NULL CHECK(surface IN('terminal','desktop','file_transfer','preview')),
 id text NOT NULL CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL CHECK(length(machine_id) BETWEEN 1 AND 128),
 user_id text NOT NULL CHECK(length(user_id) BETWEEN 1 AND 128),
 request_key_sha256 bytea NOT NULL CHECK(octet_length(request_key_sha256)=32),
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 ended_at timestamptz,
 -- A preview route's host stays bound to its route forever (SEC-08): the
 -- tombstone keeps it, unique, so a pruned host is never issued again.
 preview_host text UNIQUE CHECK(length(preview_host) BETWEEN 3 AND 253),
 pruned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((surface='preview')=(preview_host IS NOT NULL)),
 PRIMARY KEY(surface,id),
 UNIQUE(surface,project_id,request_key_sha256)
);

-- Live counts per project, and the prune walk oldest first.
CREATE INDEX terminal_sessions_project_live ON terminal_sessions(project_id,expires_at) WHERE phase<>'closed';
CREATE INDEX terminal_sessions_expiry ON terminal_sessions(expires_at,id);
CREATE INDEX desktop_sessions_project_live ON desktop_sessions(project_id,expires_at) WHERE revoked_at IS NULL;
CREATE INDEX desktop_sessions_expiry ON desktop_sessions(expires_at,id);
CREATE INDEX preview_routes_project_live ON preview_routes(project_id,expires_at) WHERE revoked_at IS NULL;
CREATE INDEX preview_routes_expiry ON preview_routes(expires_at,id);
CREATE INDEX file_transfers_project_live ON file_transfers(project_id,machine_id) WHERE ended_at IS NULL AND body->>'phase' NOT IN('released','committed','canceled');
CREATE INDEX file_transfers_ended ON file_transfers(ended_at,id) WHERE ended_at IS NOT NULL;
CREATE INDEX file_transfers_unstamped_ended ON file_transfers(id) WHERE ended_at IS NULL AND body->>'phase' IN('released','committed','canceled');

CREATE FUNCTION session_record_surface(t text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE t WHEN 'terminal_sessions' THEN 'terminal' WHEN 'desktop_sessions' THEN 'desktop' WHEN 'file_transfers' THEN 'file_transfer' WHEN 'preview_routes' THEN 'preview' END
$$;

-- One request key, one record, forever: a tombstoned ID or request key (or
-- preview host) is never inserted again, and no live row is renamed to one.
-- A preview host is locked (preview-host:<host>, the key CreatePreview uses)
-- by whoever binds it and by whoever deletes its route (below). The tombstone
-- check therefore runs after any prune of that host has committed: without
-- the lock, a create in another project could pass the check before the
-- prune's tombstone commits and then take the host once the route's unique
-- index entry dies with the prune's delete.
CREATE FUNCTION reject_tombstoned_session_record() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE host text;
BEGIN
 IF TG_TABLE_NAME='preview_routes' THEN host:=NEW.expected_host; PERFORM pg_advisory_xact_lock(hashtextextended('preview-host:'||host,0)); END IF;
 IF EXISTS(SELECT 1 FROM session_record_tombstones WHERE surface=session_record_surface(TG_TABLE_NAME) AND (id=NEW.id OR (project_id=NEW.project_id AND request_key_sha256=sha256(convert_to(NEW.request_key,'UTF8'))) OR preview_host=host)) THEN
  RAISE EXCEPTION '% request key, ID or host was pruned', TG_TABLE_NAME USING ERRCODE='23505',CONSTRAINT='session_record_tombstoned';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER terminal_session_tombstoned BEFORE INSERT OR UPDATE OF id,project_id,request_key ON terminal_sessions FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_session_record();
CREATE TRIGGER desktop_session_tombstoned BEFORE INSERT OR UPDATE OF id,project_id,request_key ON desktop_sessions FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_session_record();
CREATE TRIGGER file_transfer_tombstoned BEFORE INSERT OR UPDATE OF id,project_id,request_key ON file_transfers FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_session_record();
CREATE TRIGGER preview_route_tombstoned BEFORE INSERT OR UPDATE OF id,project_id,request_key,expected_host ON preview_routes FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_session_record();

-- SEC-08: a route row leaves only while its host is locked, so a concurrent
-- bind of that host either finishes first (and meets the route's UNIQUE
-- host) or waits and then sees the tombstone.
CREATE FUNCTION lock_released_preview_host() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('preview-host:'||OLD.expected_host,0));
 RETURN OLD;
END $$;
CREATE TRIGGER preview_route_host_release BEFORE DELETE ON preview_routes FOR EACH ROW EXECUTE FUNCTION lock_released_preview_host();

-- A row leaves its table only with its exact tombstone, checked at commit,
-- and only once it has been ended for at least 24 hours (the smallest
-- configurable retention). A live record is never removed: a terminal,
-- desktop or preview record ends by its expiry (a close or revocation comes
-- earlier), and a file transfer by its ended_at or, for a row that ended
-- before this migration, a terminal phase aged from its expiry. A preview
-- route's tombstone must hold its host.
CREATE FUNCTION require_session_record_tombstone() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ended timestamptz; host text;
BEGIN
 IF TG_TABLE_NAME='preview_routes' THEN host:=OLD.expected_host; END IF;
 IF TG_TABLE_NAME='file_transfers' THEN
  IF OLD.ended_at IS NOT NULL THEN ended:=OLD.ended_at;
  ELSIF OLD.body->>'phase' IN('released','committed','canceled') THEN ended:=GREATEST((OLD.body->>'expires_at')::timestamptz,OLD.cleanup_attempt_at);
  END IF;
 ELSE
  ended:=OLD.expires_at;
 END IF;
 IF ended IS NULL OR ended>clock_timestamp()-interval '24 hours'
  OR NOT EXISTS(SELECT 1 FROM session_record_tombstones t WHERE t.surface=session_record_surface(TG_TABLE_NAME) AND t.id=OLD.id AND t.project_id=OLD.project_id AND t.machine_id=OLD.machine_id AND t.user_id=OLD.user_id AND t.request_key_sha256=sha256(convert_to(OLD.request_key,'UTF8')) AND t.request_sha256=OLD.request_sha256 AND t.preview_host IS NOT DISTINCT FROM host) THEN
  RAISE EXCEPTION '% row removed while live or without its tombstone', TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='session_record_tombstone_required';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER terminal_session_tombstone_required AFTER DELETE ON terminal_sessions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_session_record_tombstone();
CREATE CONSTRAINT TRIGGER desktop_session_tombstone_required AFTER DELETE ON desktop_sessions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_session_record_tombstone();
CREATE CONSTRAINT TRIGGER file_transfer_tombstone_required AFTER DELETE ON file_transfers DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_session_record_tombstone();
CREATE CONSTRAINT TRIGGER preview_route_tombstone_required AFTER DELETE ON preview_routes DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_session_record_tombstone();

-- Tombstones are immutable, TRUNCATE included.
CREATE FUNCTION reject_session_record_tombstone_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'session record tombstones are immutable' USING ERRCODE='23514',CONSTRAINT='session_record_tombstone_immutable';
END $$;
CREATE TRIGGER session_record_tombstone_immutable BEFORE UPDATE OR DELETE ON session_record_tombstones FOR EACH ROW EXECUTE FUNCTION reject_session_record_tombstone_change();
CREATE TRIGGER session_record_tombstone_truncate BEFORE TRUNCATE ON session_record_tombstones FOR EACH STATEMENT EXECUTE FUNCTION reject_session_record_tombstone_change();
