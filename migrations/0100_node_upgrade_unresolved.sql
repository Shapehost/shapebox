-- Limit the expiry worker's candidate set to unresolved authorizations.
-- Settled outcomes remain available for independent history verification.
CREATE INDEX node_upgrade_unresolved
 ON node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 WHERE expired_at IS NULL AND voided_at IS NULL AND reported_at IS NULL;
