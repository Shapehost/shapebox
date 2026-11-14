-- Explicit operator-managed subject mappings; no JIT users or email-claim links.
CREATE TABLE auth_oidc_identities (
 issuer text NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
 subject text NOT NULL CHECK(octet_length(subject) BETWEEN 1 AND 255),
 user_id text NOT NULL REFERENCES auth_users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,subject)
);
CREATE INDEX auth_oidc_identities_user ON auth_oidc_identities(user_id);
CREATE TABLE auth_oidc_changes (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 user_id text NOT NULL REFERENCES auth_users(id),
 action text NOT NULL CHECK(action IN ('bind','unbind')),
 issuer text NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
 subject text NOT NULL CHECK(octet_length(subject) BETWEEN 1 AND 255),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- State/browser bearer values are hashed. Short-lived nonce/PKCE verifier remain
-- protected by database access and disappear on consumption or expiry pruning.
CREATE TABLE auth_oidc_flows (
 provider_key text NOT NULL CHECK(provider_key ~ '^[0-9a-f]{64}$'),
 state_hash bytea PRIMARY KEY CHECK(octet_length(state_hash)=32),
 browser_hash bytea NOT NULL CHECK(octet_length(browser_hash)=32),
 nonce text NOT NULL CHECK(length(nonce)=43),
 verifier text NOT NULL CHECK(length(verifier) BETWEEN 43 AND 128),
 expires_at timestamptz NOT NULL
);
CREATE INDEX auth_oidc_flows_expiry ON auth_oidc_flows(expires_at);
