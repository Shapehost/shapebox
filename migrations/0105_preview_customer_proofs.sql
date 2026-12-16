-- Each reservation can receive one challenge and one verification receipt.
-- Retain only their digests and audit metadata. Times are Unix seconds.
-- Neither record activates a route or authorizes a gateway.
CREATE TABLE preview_customer_challenges (
 binding_id text PRIMARY KEY REFERENCES preview_customer_reservations(binding_id),
 actor_id text NOT NULL REFERENCES auth_users(id),
 issued_at bigint NOT NULL CHECK (issued_at>0),
 expires_at bigint NOT NULL CHECK (expires_at>issued_at AND expires_at<=9007199254740991),
 UNIQUE(binding_id,issued_at,expires_at),
 challenge_hash bytea NOT NULL UNIQUE CHECK (octet_length(challenge_hash)=32 AND challenge_hash<>decode(repeat('00',32),'hex'))
);

CREATE TABLE preview_customer_proofs (
 binding_id text PRIMARY KEY,
 issued_at bigint NOT NULL,
 expires_at bigint NOT NULL,
 FOREIGN KEY(binding_id,issued_at,expires_at)
  REFERENCES preview_customer_challenges(binding_id,issued_at,expires_at),
 actor_id text NOT NULL REFERENCES auth_users(id),
 observed_at bigint NOT NULL CHECK (observed_at>=issued_at),
 verified_at bigint NOT NULL CHECK (verified_at>=observed_at AND verified_at<expires_at),
 receipt_digest bytea NOT NULL UNIQUE CHECK (octet_length(receipt_digest)=32 AND receipt_digest<>decode(repeat('00',32),'hex'))
);

CREATE TRIGGER preview_customer_challenges_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON preview_customer_challenges
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_preview_customer_history_change();
CREATE TRIGGER preview_customer_proofs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON preview_customer_proofs
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_preview_customer_history_change();
