//go:build integration

package machines

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

func upgradeAppendFixture(t *testing.T) (*sql.DB, context.Context, string, upgradeAppendHead, *executiongrant.Signer, upgradegrant.Payload) {
	t.Helper()
	return upgradeInstallationFixture(t, true)
}

func upgradeInstallationFixture(t *testing.T, registered bool) (*sql.DB, context.Context, string, upgradeAppendHead, *executiongrant.Signer, upgradegrant.Payload) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	node, actor := strings.Repeat("b", 32), strings.Repeat("a", 32)
	var manifest []byte
	if err := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	addQualifiedNode(t, db, ctx, node, strings.Repeat("b", 32), "bb", string(manifest))
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,'issuer@example.test','unused',true)`, actor); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureCapacity(ctx, actor, node, Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536, Maintenance: true}); err != nil {
		t.Fatal(err)
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	prior := upgradeAppendHead{InstallSHA256: upgradeHistoryHash([]byte("install")), KeyID: signer.KeyID(), PublicKey: signer.PublicKey()}
	prior.HeadSHA256 = upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + node + prior.InstallSHA256))
	var now time.Time
	if !registered {
		if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
	} else if err := db.QueryRowContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex')) RETURNING clock_timestamp()`, node, prior.InstallSHA256, prior.KeyID, prior.HeadSHA256).Scan(&now); err != nil {
		t.Fatal(err)
	}
	p := upgradegrant.Payload{Version: 1, ID: strings.Repeat("e", 32), KeyID: signer.KeyID(), Class: "ii", NodeID: node,
		GenerationSHA256: strings.Repeat("d", 64), ManifestSHA256: upgradeHistoryHash([]byte("manifest")),
		MaintenanceMode: NodeModeCordoned, UpgradeAllowed: true, CPSchemaVersion: int(migrations.Version), CPRelease: "v1.1.0", PreviousRelease: "v1.0.0",
		IssuedAt: now.UTC(), ExpiresAt: now.UTC().Add(20 * time.Minute)}
	if err := json.Unmarshal(manifest, &p.Artifacts); err != nil {
		t.Fatal(err)
	}
	p.Artifacts.Helper = upgradeHistoryHash([]byte("new helper"))
	target, err := enrollment.NewStore(db, nil).ApproveArtifacts(ctx, actor, "lab", strings.Repeat("d", 32), p.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	p.PolicyID = target.ID
	return db, ctx, actor, prior, signer, p
}

func TestUpgradeAppendAtomic(t *testing.T) {
	db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
	sign := func(payload upgradegrant.Payload) upgradegrant.Envelope {
		t.Helper()
		v, err := signer.SignUpgrade(payload)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	signed := sign(p)
	request, digestErr := upgradeEnvelopeRequestDigest(p, prior.InstallSHA256)
	if digestErr != nil {
		t.Fatal(digestErr)
	}
	issue := func(head upgradeAppendHead, key string, v upgradegrant.Envelope) ([]byte, error) {
		t.Helper()
		tx := upgradeMaintenanceTx(t, db, ctx)
		lock, err := lockUpgradeMaintenance(ctx, tx, actor, p.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		if err := lock.lockTargetPolicy(ctx, p.PolicyID, p.Artifacts); err != nil {
			t.Fatal(err)
		}
		if _, err := lock.assessNew(ctx, p.GenerationSHA256); err != nil {
			t.Fatal(err)
		}
		return lock.appendUpgrade(ctx, head, key, request, v, v.Payload.ExpiresAt)
	}
	check := func(want int) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT sequence=$1 AND
 (SELECT count(*) FROM node_service_upgrades)=$1 AND
 (SELECT count(*) FROM node_upgrade_outcomes)=$1 AND
 (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=$1
 FROM node_upgrade_heads`, want).Scan(&ok); err != nil || !ok {
			t.Fatal("append atomicity", want, err)
		}
	}
	for name, change := range map[string]func(*upgradeAppendHead){
		"missing key":        func(h *upgradeAppendHead) { h.PublicKey = "" },
		"wrong key":          func(h *upgradeAppendHead) { h.KeyID = request },
		"wrong installation": func(h *upgradeAppendHead) { h.InstallSHA256 = request },
		"wrong parent":       func(h *upgradeAppendHead) { h.HeadSHA256 = request },
		"wrong count":        func(h *upgradeAppendHead) { h.Sequence++ },
		"wrong bytes":        func(h *upgradeAppendHead) { h.CanonicalBytes++ },
		"sequence limit":     func(h *upgradeAppendHead) { h.Sequence = 1024 },
		"byte limit":         func(h *upgradeAppendHead) { h.CanonicalBytes = (16 << 20) - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			h := prior
			change(&h)
			if got, err := issue(h, "request", signed); got != nil || (!errors.Is(err, ErrInvalid) && !errors.Is(err, ErrConflict)) {
				t.Fatal("head refusal", err)
			}
		})
	}
	bad := signed
	bad.Payload.ManifestSHA256 = request
	if got, err := issue(prior, "request", bad); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("tampered", err)
	}
	if got, err := issue(prior, "", signed); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("empty request key", err)
	}
	mismatch := p
	mismatch.ExpiresAt = mismatch.ExpiresAt.Add(time.Second)
	if got, err := issue(prior, "request", sign(mismatch)); got != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("request binding", err)
	}
	expired := p
	expired.IssuedAt = p.IssuedAt.Add(-time.Hour)
	expired.ExpiresAt = p.ExpiresAt.Add(-time.Hour)
	if got, err := issue(prior, "request", sign(expired)); got != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("expired", err)
	}
	check(0)
	err := withHeldHead(t, ctx, db, func() error {
		got, err := issue(prior, "request", signed)
		if got != nil {
			t.Fatal("uncommitted envelope released")
		}
		return err
	})
	if !errors.Is(err, audit.ErrHeadBusy) {
		t.Fatal("held audit head", err)
	}
	check(0)
	raw, err := issue(prior, "request", signed)
	want, _ := json.Marshal(signed)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatal("committed response", err)
	}
	check(1)
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT a.actor_id=u.admin_id AND a.target_id=u.node_id AND
 a.details->>'authorization_sha256'=encode(u.envelope_sha256,'hex') AND
 a.details->>'target_artifacts_sha256'=p.manifest_sha256 AND u.request_sha256=decode($1,'hex')
 FROM node_service_upgrades u JOIN node_artifact_policies p ON p.id=u.policy_id
 CROSS JOIN audit_events a WHERE a.action='node.upgrade.authorize'`, request).Scan(&ok); err != nil || !ok {
		t.Fatal("audit identity", err)
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	rows, err := readUpgradeHistory(ctx, tx, p.NodeID, prior.InstallSHA256, prior.KeyID)
	expected, _ := json.Marshal(upgradeHistoryEntry{Sequence: 1, Parent: prior.HeadSHA256, AdminID: actor, RequestKeySHA256: upgradeHistoryHash([]byte("request")), Authorization: raw})
	if err != nil || len(rows) != 1 || rows[0] != string(expected) {
		t.Fatal("canonical row", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	next := p
	next.ID = strings.Repeat("f", 32)
	second := sign(next)
	if got, err := issue(prior, "another", second); got != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("stale head", err)
	}
	prior.Sequence = 1
	prior.CanonicalBytes = len(expected)
	prior.HeadSHA256 = upgradeHistoryHash(expected)
	var pg *pgconn.PgError
	if got, err := issue(prior, "request", second); got != nil || !errors.As(err, &pg) || pg.ConstraintName != "issuer_request_key" {
		t.Fatal("duplicate key", err)
	}
	check(1)
	if got, err := issue(prior, "another", second); err != nil || got == nil {
		t.Fatal("next entry", err)
	}
	check(2)
}
