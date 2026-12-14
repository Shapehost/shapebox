//go:build integration && (darwin || linux)

package serviceinstall

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/migrations"
)

// One disposable installation. All publisher callbacks log in as runtime
// roles, including after a cluster restart or a database restore.
type issuerPG struct {
	t                                 *testing.T
	checkpoint, history               *pgtestcluster.Cluster
	owner, writer, reserver, reviewer *pgx.ConnConfig
	f                                 issuerPublicationFixture
	row                               upgradeIssuerEntry
	payload                           upgradeAuthorizationPayload
	stop                              string
	writes                            int
}

func (s *issuerPG) setup(ctx context.Context) {
	t := s.t
	t.Helper()
	var env upgradeAuthorization
	if json.Unmarshal([]byte(s.f.Row), &s.row) != nil || json.Unmarshal(s.row.Authorization, &env) != nil {
		t.Fatal("invalid fixture")
	}
	s.payload = env.Payload
	s.provision(ctx)
	for _, db := range []*pgtestcluster.Cluster{s.history, s.checkpoint} {
		db.Exec(t, ctx, "CREATE DATABASE earlier TEMPLATE publication OWNER publisher_owner")
		if db == s.checkpoint {
			db.Exec(t, ctx, "REVOKE TEMPORARY ON DATABASE earlier FROM PUBLIC")
		}
		db.Database = "publication"
	}
}

func publisherLogin(cfg *pgx.ConnConfig, db *pgtestcluster.Cluster) *pgx.ConnConfig {
	c := cfg.Copy()
	c.Database = db.Database
	return c
}

func (s *issuerPG) adapter(cfg *pgx.ConnConfig, cluster *pgtestcluster.Cluster) upgradeIssuerPostgres {
	return upgradeIssuerPostgres{db: stdlib.OpenDB(*publisherLogin(cfg, cluster)), role: cfg.User, schema: "publisher", prior: s.f.Prior}
}

func (s *issuerPG) retained(ctx context.Context) (upgradeIssuerStatement, error) {
	store := s.adapter(s.reserver, s.checkpoint)
	defer store.db.Close()
	return store.retained(ctx)
}

func (s *issuerPG) committed(ctx context.Context) (upgradeIssuerStatement, []string, error) {
	store := s.adapter(s.writer, s.history)
	defer store.db.Close()
	return store.history(ctx, s.f.Trust)
}

func (s *issuerPG) interrupt(db *pgtestcluster.Cluster) error {
	if err := db.Interrupt(); err != nil {
		s.t.Fatal("immediate shutdown failed", err)
	}
	return ErrRecoveryRequired
}

func (s *issuerPG) reserve(ctx context.Context, prior, next upgradeIssuerStatement) error {
	store := s.adapter(s.reserver, s.checkpoint)
	defer store.db.Close()
	if err := store.reserve(ctx, prior, next); err != nil {
		return err
	}
	s.writes++
	if s.stop == "reserved" {
		return s.interrupt(s.checkpoint)
	}
	return nil
}

func (s *issuerPG) commit(ctx context.Context, prior upgradeIssuerStatement, row string) error {
	if row != s.f.Row || prior != s.f.Prior {
		return ErrRecoveryRequired
	}
	db := stdlib.OpenDB(*publisherLogin(s.writer, s.history))
	defer db.Close()
	if err := migrations.CheckRuntimeRole(ctx, db, s.writer.User); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return err
	}
	a := s.payload
	tag, err := tx.ExecContext(ctx, `INSERT INTO node_service_upgrades
 (node_id,install_receipt_sha256,sequence,grant_id,admin_id,request_key_sha256,request_sha256,
 parent_sha256,canonical_entry,envelope,envelope_sha256,generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,sequence+1,$4,$5,decode($6,'hex'),decode($15,'hex'),
 head_sha256,$7,$8,sha256($8),decode($9,'hex'),decode($10,'hex'),$11,$12,$13 FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND sequence=$16 AND head_sha256=decode($3,'hex')
 AND key_id=decode($14,'hex')`, prior.NodeID, prior.Installation, prior.Head, a.ID, s.row.AdminID, s.row.RequestKeySHA256,
		[]byte(row), []byte(s.row.Authorization), a.GenerationSHA256, a.ManifestSHA256, a.PolicyID, a.IssuedAt, a.ExpiresAt, a.KeyID, s.requestDigest(), prior.Count)
	if err != nil {
		return err
	}
	if n, err := tag.RowsAffected(); err != nil || n != 1 {
		return ErrRecoveryRequired
	}
	if s.stop != "partial" {
		if _, err = tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence) VALUES ($1,decode($2,'hex'),$3)`, prior.NodeID, prior.Installation, prior.Count+1); err != nil {
			return err
		}
	}
	tag, err = tx.ExecContext(ctx, `UPDATE node_upgrade_heads SET sequence=sequence+1,canonical_bytes=canonical_bytes+octet_length($4::bytea),
 head_sha256=sha256($4),last_issued_at=$5 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex')
 AND sequence=$6 AND head_sha256=decode($3,'hex')`, prior.NodeID, prior.Installation, prior.Head, []byte(row), a.IssuedAt, prior.Count)
	if err != nil {
		return err
	}
	if n, err := tag.RowsAffected(); err != nil || n != 1 {
		return ErrRecoveryRequired
	}
	if s.stop == "uncommitted" {
		return s.interrupt(s.history)
	}
	until := a.ExpiresAt
	if s.stop == "expired" {
		until = a.IssuedAt.Add(time.Microsecond)
	}
	event := audit.Admin(s.row.AdminID, "node.upgrade.authorize", audit.OutcomeSucceeded).Target("", a.NodeID).With(
		"authorization_sha256", hash(s.row.Authorization), "class", a.Class, "generation_sha256", a.GenerationSHA256,
		"target_artifacts_sha256", hash(upgradeJSON(s.t, a.Artifacts)), "expires_at", a.ExpiresAt.Format(time.RFC3339Nano))
	if err = audit.RecordAndCommit(ctx, tx, event.WithCommitWindow(a.IssuedAt, until)); err != nil {
		return err
	}
	s.writes++
	if s.stop == "committed" {
		return s.interrupt(s.history)
	}
	return nil
}
