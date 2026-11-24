-- Node publication journal retention (SNP-33 progress). A node frees a
-- terminal journal record only after the control plane has confirmed, here,
-- that the publication's outcome is settled: the publication is released (or
-- canceled after dispatch) and its stored helper release receipt has the
-- digest the node holds. The retirement row is immutable, and once it exists
-- the publication's state and node receipts never change again, so no node
-- work can ever need the freed record.
--
-- The same migration records two node-reported facts that were invisible:
-- a cancellation the node refused because its journal was full, and the
-- destination identity each collector last reported when it asked for
-- collection work. Neither is node authority; both are operator evidence.
--
-- This migration adds no row and changes no existing row. Coordination: the
-- parallel anchor-ledger PR also targets 0070; whichever merges second
-- renumbers (file name, embed, plan entry and checksum constants only).

CREATE TABLE snapshot_publication_journal_retirements (
 publication_id text PRIMARY KEY REFERENCES snapshot_publications(id),
 node_id text NOT NULL REFERENCES nodes(id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 outcome text NOT NULL CHECK(outcome IN ('released','canceled')),
 receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
 retired_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- A retirement is accepted only for a settled outcome with the exact stored
-- receipt; it is never changed or removed.
CREATE FUNCTION guard_publication_journal_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 st text;
 nd text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'publication journal retirement is immutable' USING ERRCODE='check_violation';
 END IF;
 SELECT state,node_id INTO st,nd FROM snapshot_publications WHERE id=NEW.publication_id;
 IF nd IS DISTINCT FROM NEW.node_id THEN
  RAISE EXCEPTION 'publication journal retirement node mismatch' USING ERRCODE='check_violation';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_publication_dispatch WHERE publication_id=NEW.publication_id AND command_sha256=NEW.command_sha256) THEN
  RAISE EXCEPTION 'publication journal retirement command mismatch' USING ERRCODE='check_violation';
 END IF;
 IF NEW.outcome='released' THEN
  IF st<>'released' OR NOT EXISTS(SELECT 1 FROM snapshot_publication_dispatch WHERE publication_id=NEW.publication_id AND release_sha256=NEW.receipt_sha256 AND released_completion IS NOT NULL) THEN
   RAISE EXCEPTION 'publication outcome is not settled' USING ERRCODE='check_violation';
  END IF;
 ELSIF st<>'canceled_dispatched' OR NOT EXISTS(SELECT 1 FROM snapshot_publication_cancellations WHERE publication_id=NEW.publication_id AND release_sha256=NEW.receipt_sha256 AND released_completion IS NOT NULL) THEN
  RAISE EXCEPTION 'publication outcome is not settled' USING ERRCODE='check_violation';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER publication_journal_retirement_guard BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_journal_retirements FOR EACH ROW EXECUTE FUNCTION guard_publication_journal_retirement();
CREATE FUNCTION reject_publication_journal_retirement_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'publication journal retirement is immutable' USING ERRCODE='check_violation';
END $$;
CREATE TRIGGER publication_journal_retirement_truncate BEFORE TRUNCATE ON snapshot_publication_journal_retirements FOR EACH STATEMENT EXECUTE FUNCTION reject_publication_journal_retirement_truncate();

-- The fence: after retirement the publication's state, dispatch receipts and
-- cancellation receipts are frozen. Application code also refuses every node
-- export request for a retired publication (publicationLock).
CREATE FUNCTION reject_retired_publication_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_publication_journal_retirements WHERE publication_id=OLD.publication_id) THEN
  RAISE EXCEPTION 'publication journal record is retired' USING ERRCODE='check_violation';
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION reject_retired_publication_state_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.state IS DISTINCT FROM NEW.state OR OLD.canceled_at IS DISTINCT FROM NEW.canceled_at OR OLD.cancel_operation_id IS DISTINCT FROM NEW.cancel_operation_id OR OLD.dispatch_started_at IS DISTINCT FROM NEW.dispatch_started_at OR OLD.node_id IS DISTINCT FROM NEW.node_id OR OLD.id IS DISTINCT FROM NEW.id)
  AND EXISTS(SELECT 1 FROM snapshot_publication_journal_retirements WHERE publication_id=OLD.id) THEN
  RAISE EXCEPTION 'publication journal record is retired' USING ERRCODE='check_violation';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER retired_publication_state_fence BEFORE UPDATE ON snapshot_publications FOR EACH ROW EXECUTE FUNCTION reject_retired_publication_state_change();
CREATE TRIGGER retired_publication_dispatch_fence BEFORE UPDATE OR DELETE ON snapshot_publication_dispatch FOR EACH ROW EXECUTE FUNCTION reject_retired_publication_change();
CREATE TRIGGER retired_publication_cancellation_fence BEFORE UPDATE OR DELETE ON snapshot_publication_cancellations FOR EACH ROW EXECUTE FUNCTION reject_retired_publication_change();

-- A cancellation the node could not journal because its journal was full.
-- It stays canceling; the hand-out serves unrefused cancellations first.
-- The row is current state for operators: drain (drained_completion) ends it.
CREATE TABLE snapshot_publication_cancellation_refusals (
 publication_id text PRIMARY KEY REFERENCES snapshot_publications(id),
 node_id text NOT NULL REFERENCES nodes(id),
 cancel_operation_id text NOT NULL REFERENCES operations(id),
 reason text NOT NULL CHECK(reason IN ('node_journal_full')),
 journal_records integer NOT NULL CHECK(journal_records BETWEEN 0 AND 1024),
 refusals bigint NOT NULL DEFAULT 1 CHECK(refusals>=1),
 first_refused_at timestamptz NOT NULL,
 last_refused_at timestamptz NOT NULL,
 CHECK(last_refused_at>=first_refused_at)
);
CREATE INDEX snapshot_publication_cancellation_refusals_node ON snapshot_publication_cancellation_refusals(node_id);

-- The destination identity a collector last reported with a collection
-- request (NULL columns: it reported none). Written at most once a minute
-- unless the identity changed. publication-retention derives why a due
-- tombstone is not handed out from it.
CREATE TABLE snapshot_publication_collector_reports (
 node_id text PRIMARY KEY REFERENCES nodes(id),
 backend_id text CHECK(backend_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 backend_config_sha256 text CHECK(backend_config_sha256 ~ '^[0-9a-f]{64}$'),
 backend_scope text CHECK(backend_scope IN ('local','independent_unqualified')),
 reported_at timestamptz NOT NULL,
 CHECK((backend_id IS NULL)=(backend_config_sha256 IS NULL) AND (backend_id IS NULL)=(backend_scope IS NULL))
);
