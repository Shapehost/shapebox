-- Retire proof authority without releasing the registration or erasing
-- prior challenges and receipts. Re-enrollment needs a fresh generation.
CREATE TABLE preview_customer_withdrawals (
 binding_id text PRIMARY KEY REFERENCES preview_customer_reservations(binding_id),
 actor_id text NOT NULL REFERENCES auth_users(id),
 reason text NOT NULL CHECK (reason IN ('revoked','proof_expired','delegation_changed','ownership_lost','invalid_tls')),
 withdrawn_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(withdrawn_at))
);

CREATE TRIGGER preview_customer_withdrawals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON preview_customer_withdrawals
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_preview_customer_history_change();
