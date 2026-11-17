-- Typed administrator cancellation of unredeemed enrollment tickets. A cancelled
-- ticket can never be redeemed (the CHECK keeps cancellation and consumption
-- exclusive), and its reserved node identity can never be issued. The
-- cancellation row is the durable, non-secret audit record; it never holds the
-- token or its hash.
ALTER TABLE enrollment_tickets
 ADD COLUMN cancelled_at timestamptz,
 ADD CONSTRAINT enrollment_ticket_cancel_unconsumed CHECK (cancelled_at IS NULL OR consumed_at IS NULL);
CREATE TABLE enrollment_ticket_cancellations (
 ticket_id text PRIMARY KEY REFERENCES enrollment_tickets(id),
 actor_user_id text NOT NULL REFERENCES auth_users(id),
 reason text NOT NULL CHECK (reason IN ('issuance_reply_lost','withdrawn','compromised')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX enrollment_ticket_cancellations_actor_time ON enrollment_ticket_cancellations(actor_user_id,created_at,ticket_id);
