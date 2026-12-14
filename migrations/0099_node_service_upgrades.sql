-- Class (ii) control-plane history. One installation, one execution key.
-- Digest columns hold raw SHA-256. Canonical signed bytes are never JSONB.
-- The issuer authenticates the release, projections and independently
-- witnessed history before appending. These tables grant no node authority.
CREATE TABLE node_upgrade_heads (
 node_id text NOT NULL REFERENCES nodes(id) CHECK (node_id ~ '^[0-9a-f]{32}$'),
 install_receipt_sha256 bytea NOT NULL CHECK (octet_length(install_receipt_sha256)=32),
 key_id bytea NOT NULL CHECK (octet_length(key_id)=32),
 sequence integer NOT NULL DEFAULT 0 CHECK (sequence BETWEEN 0 AND 1024),
 head_sha256 bytea NOT NULL CHECK (octet_length(head_sha256)=32),
 canonical_bytes integer NOT NULL DEFAULT 0 CHECK (canonical_bytes BETWEEN 0 AND 16777216),
 last_issued_at timestamptz CHECK (isfinite(last_issued_at)),
 PRIMARY KEY (node_id,install_receipt_sha256),
 CHECK ((sequence=0)=(last_issued_at IS NULL)),
 CHECK ((sequence=0)=(canonical_bytes=0)),
 CHECK (sequence<>0 OR head_sha256=sha256(
   convert_to('linux_node_service_upgrade_issuer/v1','UTF8') || decode('00','hex') ||
   convert_to(node_id || encode(install_receipt_sha256,'hex'),'UTF8')))
);

CREATE TABLE node_service_upgrades (
 node_id text NOT NULL,
 install_receipt_sha256 bytea NOT NULL,
 sequence integer NOT NULL CHECK (sequence BETWEEN 1 AND 1024),
 grant_id text NOT NULL UNIQUE CHECK (grant_id ~ '^[0-9a-f]{32}$'),
 admin_id text NOT NULL REFERENCES auth_users(id) CHECK (admin_id ~ '^[0-9a-f]{32}$'),
 request_key_sha256 bytea NOT NULL CHECK (octet_length(request_key_sha256)=32 AND request_key_sha256<>sha256(''::bytea)),
 request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256)=32),
 parent_sha256 bytea NOT NULL CHECK (octet_length(parent_sha256)=32),
 canonical_entry bytea NOT NULL CHECK (octet_length(canonical_entry) BETWEEN 1 AND 16384),
 envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 16384),
 envelope_sha256 bytea NOT NULL UNIQUE CHECK (envelope_sha256=sha256(envelope)),
 generation_sha256 bytea NOT NULL CHECK (octet_length(generation_sha256)=32),
 manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256)=32),
 policy_id text NOT NULL REFERENCES node_artifact_policies(id),
 issued_at timestamptz NOT NULL CHECK (isfinite(issued_at)),
 expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
 PRIMARY KEY (node_id,install_receipt_sha256,sequence),
 FOREIGN KEY (node_id,install_receipt_sha256) REFERENCES node_upgrade_heads,
 CONSTRAINT issuer_request_key UNIQUE (admin_id,request_key_sha256),
 CHECK (issued_at<expires_at AND expires_at<=issued_at+interval '30 minutes')
);
CREATE INDEX node_service_upgrades_generation ON node_service_upgrades(node_id,generation_sha256);
CREATE INDEX node_service_upgrades_manifest ON node_service_upgrades(manifest_sha256);
CREATE INDEX node_service_upgrades_expiry ON node_service_upgrades(expires_at);

-- A report can arrive after either voiding or an expiry observation. Retain
-- that earlier observation and record the report exactly once.
CREATE TABLE node_upgrade_outcomes (
 node_id text NOT NULL,
 install_receipt_sha256 bytea NOT NULL,
 sequence integer NOT NULL,
 voided_at timestamptz CHECK (isfinite(voided_at)),
 void_reason text CHECK (void_reason ~ '^[a-z][a-z0-9_]{0,63}$'),
 expired_at timestamptz CHECK (isfinite(expired_at)),
 reported_at timestamptz CHECK (isfinite(reported_at)),
 report_sha256 bytea,
 receipt bytea CHECK (octet_length(receipt) BETWEEN 1 AND 16384),
 authorization_state text,
 PRIMARY KEY (node_id,install_receipt_sha256,sequence),
 FOREIGN KEY (node_id,install_receipt_sha256,sequence) REFERENCES node_service_upgrades,
 CHECK ((voided_at IS NULL)=(void_reason IS NULL)),
 CHECK (voided_at IS NULL OR expired_at IS NULL),
 CHECK ((reported_at IS NULL)=(receipt IS NULL)),
 CHECK ((reported_at IS NULL)=(report_sha256 IS NULL)),
 CHECK ((reported_at IS NULL)=(authorization_state IS NULL)),
 CHECK (report_sha256=sha256(receipt)),
 CHECK (authorization_state=CASE WHEN voided_at IS NULL THEN 'open' ELSE 'voided' END),
 CHECK (reported_at>=voided_at AND reported_at>=expired_at)
);

CREATE FUNCTION refuse_node_upgrade_history_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'node upgrade history must be retained'
  USING ERRCODE='23514',CONSTRAINT='node_upgrade_history_retained';
END $$;
CREATE TRIGGER node_service_upgrades_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON node_service_upgrades
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_node_upgrade_history_change();
CREATE TRIGGER node_upgrade_heads_retained BEFORE DELETE OR TRUNCATE ON node_upgrade_heads
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_node_upgrade_history_change();
CREATE TRIGGER node_upgrade_outcomes_retained BEFORE DELETE OR TRUNCATE ON node_upgrade_outcomes
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_node_upgrade_history_change();

-- Every head update consumes exactly one immutable entry. Validate the
-- previous digest and byte count under the head row lock.
CREATE FUNCTION check_node_upgrade_head() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.sequence=0 THEN RETURN NEW; END IF;
 ELSIF NEW.node_id=OLD.node_id AND NEW.install_receipt_sha256=OLD.install_receipt_sha256
   AND NEW.key_id=OLD.key_id AND NEW.sequence=OLD.sequence+1
   AND (OLD.last_issued_at IS NULL OR NEW.last_issued_at>=OLD.last_issued_at)
   AND EXISTS (SELECT 1 FROM node_service_upgrades u
    WHERE u.node_id=NEW.node_id AND u.install_receipt_sha256=NEW.install_receipt_sha256
      AND u.sequence=NEW.sequence AND u.parent_sha256=OLD.head_sha256
      AND u.issued_at=NEW.last_issued_at AND sha256(u.canonical_entry)=NEW.head_sha256
      AND NEW.canonical_bytes=OLD.canonical_bytes+octet_length(u.canonical_entry)) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'invalid node upgrade head advancement'
  USING ERRCODE='23514',CONSTRAINT='node_upgrade_head_advance';
END $$;
CREATE TRIGGER node_upgrade_head_advance BEFORE INSERT OR UPDATE ON node_upgrade_heads
 FOR EACH ROW EXECUTE FUNCTION check_node_upgrade_head();

-- The writer inserts an issuance and an empty outcome, then advances the
-- head. Refuse a partial append at commit, including a skipped sequence.
CREATE FUNCTION check_node_upgrade_append() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM node_upgrade_heads h
    JOIN node_upgrade_outcomes o USING (node_id,install_receipt_sha256)
    WHERE h.node_id=NEW.node_id AND h.install_receipt_sha256=NEW.install_receipt_sha256
      AND h.sequence>=NEW.sequence AND o.sequence=NEW.sequence) THEN
  RAISE EXCEPTION 'incomplete node upgrade issuance'
   USING ERRCODE='23514',CONSTRAINT='node_upgrade_complete_append';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER node_upgrade_complete_append AFTER INSERT ON node_service_upgrades
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_node_upgrade_append();

CREATE FUNCTION check_node_upgrade_outcome() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.voided_at IS NULL AND NEW.expired_at IS NULL AND NEW.reported_at IS NULL THEN RETURN NEW; END IF;
 ELSIF NEW.node_id=OLD.node_id AND NEW.install_receipt_sha256=OLD.install_receipt_sha256
   AND NEW.sequence=OLD.sequence AND OLD.reported_at IS NULL
   AND (OLD.voided_at IS NULL OR (NEW.voided_at=OLD.voided_at AND NEW.void_reason=OLD.void_reason))
   AND (OLD.expired_at IS NULL OR NEW.expired_at=OLD.expired_at)
   AND EXISTS (SELECT 1 FROM node_service_upgrades u
    WHERE u.node_id=NEW.node_id AND u.install_receipt_sha256=NEW.install_receipt_sha256 AND u.sequence=NEW.sequence
      AND (NEW.voided_at IS NULL OR (NEW.voided_at>=u.issued_at AND NEW.voided_at<u.expires_at))
      AND (NEW.expired_at IS NULL OR NEW.expired_at>=u.expires_at)
      AND (NEW.reported_at IS NULL OR NEW.reported_at>=u.issued_at)) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'invalid node upgrade outcome transition'
  USING ERRCODE='23514',CONSTRAINT='node_upgrade_outcome_transition';
END $$;
CREATE TRIGGER node_upgrade_outcome_transition BEFORE INSERT OR UPDATE ON node_upgrade_outcomes
 FOR EACH ROW EXECUTE FUNCTION check_node_upgrade_outcome();

REVOKE ALL ON TABLE node_upgrade_heads,node_service_upgrades,node_upgrade_outcomes FROM PUBLIC;
