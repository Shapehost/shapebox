-- Qualification update guard (docs/qualification-anchor-retention.md §2.5,
-- register OPS-35). Since 0006 an UPDATE of node_qualifications was not
-- guarded, so 0069's and 0071's delete rules could be walked round: an
-- anchor whose acceptance is cleared leaves as an expired unaccepted row with
-- no ledger row, an anchor whose receipt or generation is rewritten moves to
-- another pair, and a row whose timestamps are moved back passes the 24-h and
-- 7-day keep rules early. The product changes a row in exactly two ways
-- (internal/enrollment/qualification.go and qualification_recovery.go):
--
--   accept: a pending, unretired row gets receipt, receipt_sha256,
--           accepted_at = clock_timestamp() and valid_until
--           (AcceptQualification);
--   retire: an unretired row, accepted or pending, gets
--           retired_at = clock_timestamp() and retirement_key
--           (RetireQualification).
--
-- This trigger allows only those two transitions, one per statement, and an
-- UPDATE that changes no column. Every other column (id, node_id,
-- request_key, epoch, generation_sha256, issued_at, expires_at, and any
-- column a later migration adds) never changes; an accepted row's receipt,
-- receipt_sha256, accepted_at and valid_until never change; a retirement is
-- never changed or cleared. The new acceptance or retirement time lies
-- between the current statement's start (or the transaction's, if later) and
-- the trigger's clock read, as the product's clock_timestamp() does, so
-- neither can be back-dated past a keep rule, even by a long transaction.
-- 0069's node_qualification_key_tombstoned (BEFORE INSERT OR UPDATE OF
-- id,node_id,request_key) still fires first on a rename (triggers fire in
-- name order) and keeps its own refusal. This migration adds no row and
-- changes no existing row.

CREATE FUNCTION guard_qualification_update() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 transition_columns text[] := ARRAY['receipt','receipt_sha256','accepted_at','valid_until','retired_at','retirement_key'];
 accepting boolean := (OLD.receipt,OLD.receipt_sha256,OLD.accepted_at,OLD.valid_until) IS DISTINCT FROM (NEW.receipt,NEW.receipt_sha256,NEW.accepted_at,NEW.valid_until);
 retiring boolean := (OLD.retired_at,OLD.retirement_key) IS DISTINCT FROM (NEW.retired_at,NEW.retirement_key);
BEGIN
 -- Identity, generation and challenge window. A whole-row comparison, so a
 -- column added later is immutable until a migration says otherwise.
 IF (to_jsonb(NEW)-transition_columns) IS DISTINCT FROM (to_jsonb(OLD)-transition_columns) THEN
  RAISE EXCEPTION 'qualification identity, generation and challenge window are immutable' USING ERRCODE='23514',CONSTRAINT='node_qualification_update_guard';
 END IF;
 IF accepting AND retiring THEN
  RAISE EXCEPTION 'qualification acceptance and retirement are separate updates' USING ERRCODE='23514',CONSTRAINT='node_qualification_update_guard';
 END IF;
 -- accept: only a pending, unretired row, only once, at the current time.
 IF accepting AND (OLD.receipt IS NOT NULL OR OLD.receipt_sha256 IS NOT NULL OR OLD.accepted_at IS NOT NULL OR OLD.valid_until IS NOT NULL
     OR OLD.retired_at IS NOT NULL
     OR NEW.accepted_at IS NULL OR NEW.accepted_at<GREATEST(now(),statement_timestamp()) OR NEW.accepted_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'qualification acceptance is set once, on a pending unretired row, at the current time' USING ERRCODE='23514',CONSTRAINT='node_qualification_update_guard';
 END IF;
 -- retire: only an unretired row, only once, at the current time.
 IF retiring AND (OLD.retired_at IS NOT NULL OR OLD.retirement_key IS NOT NULL
     OR NEW.retired_at IS NULL OR NEW.retired_at<GREATEST(now(),statement_timestamp()) OR NEW.retired_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'qualification retirement is set once, at the current time' USING ERRCODE='23514',CONSTRAINT='node_qualification_update_guard';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER node_qualification_update_guard BEFORE UPDATE ON node_qualifications FOR EACH ROW EXECUTE FUNCTION guard_qualification_update();
