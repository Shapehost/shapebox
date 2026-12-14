//go:build integration && (darwin || linux)

package serviceinstall

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// Bootstrap on a private socket. Subsequent application connections log
// in directly with independent SCRAM credentials, never via SET ROLE.
func publisherRoles(t *testing.T, ctx context.Context, cluster *pgtestcluster.Cluster, writer string) (owner, runtime, reviewer *pgx.ConnConfig) {
	t.Helper()
	c, err := cluster.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	create := func(user, attrs string) *pgx.ConnConfig {
		cfg := c.Config()
		cfg.User, cfg.Password, cfg.Database = user, rand.Text(), "publication"
		cfg.RuntimeParams["search_path"] = "publisher"
		if _, err := c.Exec(ctx, "CREATE ROLE "+user+" "+attrs+" PASSWORD '"+cfg.Password+"'"); err != nil {
			t.Fatal("create disposable role", user)
		}
		return cfg
	}
	owner = create("publisher_owner", rolesplittest.OwnerAttributes)
	runtime = create(writer, rolesplittest.RuntimeAttributes)
	if writer == "issuer_runtime" {
		reviewer = create("audit_reader", rolesplittest.RuntimeAttributes)
	}
	cluster.Exec(t, ctx, "CREATE DATABASE publication TEMPLATE template0 OWNER publisher_owner")
	db := stdlib.OpenDB(*owner)
	defer db.Close()
	if _, err = db.ExecContext(ctx, "CREATE SCHEMA publisher AUTHORIZATION publisher_owner"); err != nil {
		t.Fatal(err)
	}
	return owner, runtime, reviewer
}

func (s *issuerPG) provision(ctx context.Context) {
	t := s.t
	t.Helper()
	owner, runtime, reviewer := publisherRoles(t, ctx, s.history, "issuer_runtime")
	s.owner, s.writer, s.reviewer = owner, runtime, reviewer
	cp, reserver, _ := publisherRoles(t, ctx, s.checkpoint, "checkpoint_runtime")
	s.reserver = reserver
	db := stdlib.OpenDB(*owner)
	defer db.Close()
	if _, err := migrations.ApplyForRuntime(ctx, db, runtime.User, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `GRANT USAGE ON SCHEMA publisher TO audit_reader;
 GRANT SELECT ON audit_events,audit_chain_head TO audit_reader`); err != nil {
		t.Fatal(err)
	}
	history := stdlib.OpenDB(*runtime)
	defer history.Close()
	checkpoint := stdlib.OpenDB(*cp)
	defer checkpoint.Close()
	if _, err := checkpoint.ExecContext(ctx, `CREATE TABLE reserved (id boolean PRIMARY KEY CHECK(id), head bytea NOT NULL);
 REVOKE TEMPORARY ON DATABASE publication FROM PUBLIC;
 GRANT USAGE ON SCHEMA publisher TO checkpoint_runtime;
 GRANT SELECT,UPDATE(head) ON reserved TO checkpoint_runtime`); err != nil {
		t.Fatal(err)
	}
	p := s.f.Prior
	if _, err := checkpoint.ExecContext(ctx, "INSERT INTO reserved VALUES(true,$1)", upgradeJSON(t, p)); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := history.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,'issuer@example.test','unused',true)`, s.row.AdminID)
	exec(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES($1,'lab','serial',sha256('node'),now(),now()+interval '1 hour')`, p.NodeID)
	artifacts := upgradeJSON(t, s.payload.Artifacts)
	exec(`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES($1,$2,repeat('d',32),'lab',$3,$4)`, s.payload.PolicyID, s.row.AdminID, string(artifacts), hash(artifacts))
	exec(`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES ($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex'))`, p.NodeID, p.Installation, s.payload.KeyID, p.Head)
}

// Match the v1 request projection in machines/upgrade_request.go.
func (s *issuerPG) requestDigest() string {
	if s.stop == "wrong request" {
		return hash([]byte("other request"))
	}
	a := s.payload
	return hash(upgradeJSON(s.t, struct {
		Version    int    `json:"version"`
		Class      string `json:"class"`
		Node       string `json:"node_id"`
		Install    string `json:"install_receipt_sha256"`
		Generation string `json:"generation_sha256"`
		Manifest   string `json:"manifest_sha256"`
		Policy     string `json:"policy_id"`
		Validity   int    `json:"validity_seconds"`
	}{1, "ii", a.NodeID, s.f.Prior.Installation, a.GenerationSHA256, a.ManifestSHA256, a.PolicyID, int(a.ExpiresAt.Sub(a.IssuedAt) / time.Second)}))
}

func (s *issuerPG) verifyRoles(ctx context.Context, events int64) {
	t := s.t
	t.Helper()
	db := stdlib.OpenDB(*publisherLogin(s.writer, s.history))
	defer db.Close()
	if err := migrations.Verify(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := migrations.CheckRuntimeRole(ctx, db, s.writer.User); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		cfg    *pgx.ConnConfig
		denied string
	}{
		{publisherLogin(s.writer, s.history), "UPDATE node_service_upgrades SET sequence=sequence WHERE false"},
		{publisherLogin(s.reserver, s.checkpoint), "DELETE FROM reserved WHERE false"},
		{publisherLogin(s.reviewer, s.history), "UPDATE audit_chain_head SET seq=seq WHERE false"},
	} {
		conn, err := pgx.ConnectConfig(ctx, item.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		var ok bool
		err = conn.QueryRow(ctx, `SELECT session_user=$1::name AND current_user=session_user AND NOT pg_has_role(session_user,'publisher_owner','MEMBER') AND NOT rolsuper AND NOT has_database_privilege(session_user,current_database(),'TEMPORARY') FROM pg_roles WHERE rolname=session_user`, item.cfg.User).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("unexpected session authority", err)
		}
		var e *pgconn.PgError
		if _, err = conn.Exec(ctx, item.denied); !errors.As(err, &e) || e.Code != "42501" {
			t.Fatal("expected permission denied", err)
		}
	}
	reader := stdlib.OpenDB(*publisherLogin(s.reviewer, s.history))
	defer reader.Close()
	receipt, err := audit.VerifyDatabase(ctx, reader, 1, false)
	if err != nil || receipt.Failure != nil || receipt.WriterRole || receipt.Events != events || receipt.HeadSeq != events {
		t.Fatal("audit verification failed", err, receipt)
	}
	var count int64
	if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize' AND target_id=$1 AND actor_id=$2 AND details->>'authorization_sha256'=$3`, s.payload.NodeID, s.row.AdminID, hash(s.row.Authorization)).Scan(&count); err != nil || count != min(1, events) {
		t.Fatal("audit event mismatch", err, count)
	}
}

// CREATE DATABASE ... TEMPLATE copies table ACLs but grants TEMPORARY to
// PUBLIC on the new database. Reconcile as owner before replay, then
// independently verify the restored runtime privileges and empty audit.
func (s *issuerPG) reconcileCopy(ctx context.Context) {
	t := s.t
	t.Helper()
	runtime := stdlib.OpenDB(*publisherLogin(s.writer, s.history))
	defer runtime.Close()
	if err := migrations.CheckRuntimeRole(ctx, runtime, s.writer.User); !errors.Is(err, migrations.ErrRuntimeRole) {
		t.Fatal("unreconciled role accepted", err)
	}
	owner := stdlib.OpenDB(*publisherLogin(s.owner, s.history))
	defer owner.Close()
	if _, err := migrations.ApplyForRuntime(ctx, owner, s.writer.User, 2); err != nil {
		t.Fatal(err)
	}
	s.verifyRoles(ctx, 0)
}
