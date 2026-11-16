-- Approval and evidence only: no resume admission, execution grants or holds.
CREATE TABLE checkpoint_transition_policies (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 request_key text NOT NULL,
 pool text NOT NULL,
 policy jsonb NOT NULL CHECK(jsonb_typeof(policy)='object' AND octet_length(policy::text)<=16384),
 policy_sha256 text NOT NULL CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(issuer_id,request_key)
);
CREATE TRIGGER checkpoint_transition_policy_immutable BEFORE UPDATE OR DELETE ON checkpoint_transition_policies FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
CREATE TABLE checkpoint_transition_policy_revocations (
 policy_id text PRIMARY KEY REFERENCES checkpoint_transition_policies(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER checkpoint_transition_revocation_immutable BEFORE UPDATE OR DELETE ON checkpoint_transition_policy_revocations FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
CREATE TABLE checkpoint_transition_preparations (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 request_key text NOT NULL,
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL REFERENCES machines(id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 node_id text NOT NULL REFERENCES nodes(id),
 policy_id text NOT NULL REFERENCES checkpoint_transition_policies(id),
 artifact_policy_id text NOT NULL REFERENCES node_artifact_policies(id),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=1048576),
 evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '10 minutes'),
 UNIQUE(issuer_id,request_key)
);
CREATE TRIGGER checkpoint_transition_preparation_immutable BEFORE UPDATE OR DELETE ON checkpoint_transition_preparations FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
CREATE TABLE checkpoint_transition_preparation_acceptances (
 preparation_id text PRIMARY KEY REFERENCES checkpoint_transition_preparations(id),
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER checkpoint_transition_acceptance_immutable BEFORE UPDATE OR DELETE ON checkpoint_transition_preparation_acceptances FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
