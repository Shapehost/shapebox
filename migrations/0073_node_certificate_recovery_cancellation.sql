-- Typed administrator cancellation of outstanding expired-certificate recovery
-- tickets (register INS-08). A cancelled ticket can never be redeemed: the
-- CHECK keeps cancellation and consumption exclusive, so a cancelled row can
-- never receive a replacement certificate, and a consumed row can never be
-- cancelled. Once set, cancelled_at is never cleared or changed.
--
-- The cancellation row is the durable, non-secret audit record. It never holds
-- the token or its hash. ticket_state is the ticket's typed state when it was
-- cancelled: 'pending' (unexpired and unconsumed) or 'expired' (past
-- expires_at, never consumed; cancelled for the record).
ALTER TABLE node_certificate_recoveries
 ADD COLUMN cancelled_at timestamptz,
 ADD CONSTRAINT node_certificate_recovery_cancel_unconsumed CHECK (cancelled_at IS NULL OR consumed_at IS NULL);

CREATE FUNCTION node_certificate_recovery_cancel_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.cancelled_at IS NOT NULL AND NEW.cancelled_at IS DISTINCT FROM OLD.cancelled_at THEN
  RAISE EXCEPTION 'certificate recovery cancellation is final' USING ERRCODE='23514', CONSTRAINT='node_certificate_recovery_cancel_final';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER node_certificate_recovery_cancel_final BEFORE UPDATE OF cancelled_at ON node_certificate_recoveries
 FOR EACH ROW EXECUTE FUNCTION node_certificate_recovery_cancel_final();

CREATE TABLE node_certificate_recovery_cancellations (
 recovery_id text PRIMARY KEY REFERENCES node_certificate_recoveries(id),
 actor_user_id text NOT NULL REFERENCES auth_users(id),
 reason text NOT NULL CHECK (reason IN ('issuance_reply_lost','withdrawn','compromised')),
 ticket_state text NOT NULL CHECK (ticket_state IN ('pending','expired')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX node_certificate_recovery_cancellations_actor_time ON node_certificate_recovery_cancellations(actor_user_id,created_at,recovery_id);
