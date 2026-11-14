-- Administrator-owned optional policy pin; NULL retains legacy configuration.
ALTER TABLE node_capacities ADD COLUMN resource_policy_sha256 text
 CHECK (resource_policy_sha256 IS NULL OR resource_policy_sha256 ~ '^[0-9a-f]{64}$');
