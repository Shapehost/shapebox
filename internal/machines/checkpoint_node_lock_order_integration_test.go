//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// crossNodeCert enrolls node-sec05, a qualified Ready node in the fixture's
// pool with no work, and returns its valid certificate: another node naming
// the fixture node's records (SEC-05).
func crossNodeCert(t *testing.T, db *sql.DB, ctx context.Context) *x509.Certificate {
	t.Helper()
	var manifest []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-sec05", strings.Repeat("7", 32), "77", string(manifest))
	return deliveryCert(t, db, ctx, "node-sec05")
}

// TestCheckpointNodeRefusesForeignCertificateBeforeQuotaLock pins the lock
// order of checkpointNode (SEC-05 review): a certificate that is not the
// checkpoint's node, whether another enrolled node's valid certificate or a
// CA-verified certificate that was never enrolled, is refused without waiting
// for the project quota row lock. A third connection holds that lock. The
// checkpoint's own node still waits for it (the control), so the lock is
// really held and the refusals did not merely race it.
func TestCheckpointNodeRefusesForeignCertificateBeforeQuotaLock(t *testing.T) {
	f := newRebootCollectionCP(t, true, false)
	ctx := f.ctx
	other := crossNodeCert(t, f.db, ctx)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	stranger, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}

	var project string
	if e = f.db.QueryRowContext(ctx, `SELECT project_id FROM machine_checkpoints WHERE id=$1`, f.cpID).Scan(&project); e != nil {
		t.Fatal(e)
	}
	hold, e := f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project); e != nil {
		t.Fatal(e)
	}

	try := func(cert *x509.Certificate, wait time.Duration) error {
		t.Helper()
		c, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		tx, e := f.db.BeginTx(c, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		_, e = checkpointNode(c, tx, cert, f.cpID)
		return e
	}
	for _, c := range []struct {
		name string
		cert *x509.Certificate
	}{{"another node's valid certificate", other}, {"never-enrolled certificate", stranger}} {
		started := time.Now()
		if e := try(c.cert, 5*time.Second); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s while the quota row is locked: %v after %s, want ErrUnauthorized without waiting", c.name, e, time.Since(started))
		}
	}
	if e := try(f.cert, 500*time.Millisecond); e == nil || errors.Is(e, ErrUnauthorized) {
		t.Fatalf("the checkpoint's own node did not wait for the held quota row lock: %v", e)
	}
}
