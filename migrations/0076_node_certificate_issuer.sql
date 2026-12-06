-- Node certificate issuer (OPS-05 K2, docs/design/authority-key-rotation.md
-- §2.3). issuer_sha256 is the SHA-256 of the DER of the node CA certificate
-- that signed the row's leaf. The control plane sets it at every insert
-- (enrollment, rotation, expired-certificate recovery) from the CA it signed
-- with (internal/enrollment). It lets a node CA rotation count the usable
-- certificates of each CA from the column, without parsing PEM history.
--
-- No backfill. A row holds only the leaf, and the leaf's issuer name and
-- authority key identifier are not the CA certificate's hash, so SQL cannot
-- derive the column. A NULL means "issued before K2, by the CA active at the
-- time". Every online node re-issues within an hour of the upgrade, so the
-- usable rows gain the column by themselves.
--
-- The column is set only at insert. An UPDATE that changes it, including
-- one that fills a NULL, is refused, so a later backfill or a rewrite of a
-- certificate's issuer needs a migration that says so. This migration adds
-- no row and changes no existing row.

ALTER TABLE node_certificates ADD COLUMN issuer_sha256 bytea CONSTRAINT node_certificates_issuer_sha256_length CHECK (issuer_sha256 IS NULL OR octet_length(issuer_sha256)=32);

CREATE FUNCTION guard_node_certificate_issuer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.issuer_sha256 IS DISTINCT FROM OLD.issuer_sha256 THEN
  RAISE EXCEPTION 'node certificate issuer is set only at insert' USING ERRCODE='23514',CONSTRAINT='node_certificate_issuer_immutable';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER node_certificate_issuer_immutable BEFORE UPDATE ON node_certificates FOR EACH ROW EXECUTE FUNCTION guard_node_certificate_issuer();
