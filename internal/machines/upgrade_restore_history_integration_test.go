//go:build integration

package machines

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// A completion changes the outcome but leaves the signed issuer history
// unchanged. Retain the expected head and journal outside both backup trees.
// Recomputing either from restored rows would miss a consistent rollback.
func TestUpgradeReconcileFencedBackups(t *testing.T) {
	bin, restoreURL := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL")
	if bin == "" || restoreURL == "" {
		t.Skip("requires PostgreSQL tools and a separate disposable restore server")
	}
	db, ctx, actor, genesis, _, p := upgradeInstallationFixture(t, false)
	// Different URLs or databases can still point to the same cluster.
	// Refuse before signing a grant, taking a backup or creating a target.
	admin := openTarget(t, restoreURL)
	clusterID := func(conn *sql.DB) string {
		t.Helper()
		var id string
		if err := conn.QueryRowContext(ctx, "SELECT system_identifier::text FROM pg_catalog.pg_control_system()").Scan(&id); err != nil {
			t.Fatal("cannot verify PostgreSQL cluster identity", err)
		}
		return id
	}
	if clusterID(db) == clusterID(admin) {
		t.Fatal("source and restore must use independent PostgreSQL clusters")
	}
	var schema string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	dir := recoveryDir(t)
	cfg := config.Config{
		Listen: "127.0.0.1:8443", ExternalOrigin: "https://source.example",
		DatabaseURLFile: filepath.Join(dir, "db"),
		TLSCertFile:     filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(dir, "ca.crt"), NodeCAKeyFile: filepath.Join(dir, "ca.key"),
		ExecutionSigningKeyFile: filepath.Join(dir, "signing.key"),
	}
	ca, caKey, err := nodepki.GenerateCA()
	if err != nil {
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
	writePrivate(t, cfg.DatabaseURLFile, []byte(withSearchPath(t, os.Getenv("SHAPEBOX_TEST_DATABASE_URL"), "", schema)))
	writePrivate(t, cfg.NodeCACertFile, ca)
	writePrivate(t, cfg.NodeCAKeyFile, caKey)
	writePrivate(t, cfg.ExecutionSigningKeyFile, key)
	p.KeyID = signer.KeyID()
	genesis.KeyID, genesis.PublicKey = p.KeyID, signer.PublicKey()
	if _, err := db.ExecContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex'))`, p.NodeID, genesis.InstallSHA256, p.KeyID, genesis.HeadSHA256); err != nil {
		t.Fatal(err)
	}

	issue := func(head upgradeAppendHead, request string) (upgradeAppendHead, string) {
		t.Helper()
		grant, err := signer.SignUpgrade(p)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := upgradeEnvelopeRequestDigest(p, head.InstallSHA256)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		if err := lock.lockTargetPolicy(ctx, p.PolicyID, p.Artifacts); err != nil {
			t.Fatal(err)
		}
		wire, err := lock.appendUpgrade(ctx, head, request, digest, grant, p.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		head.Sequence++
		entry, err := json.Marshal(upgradeHistoryEntry{head.Sequence, head.HeadSHA256, actor, upgradeHistoryHash([]byte(request)), wire})
		if err != nil {
			t.Fatal(err)
		}
		head.CanonicalBytes += len(entry)
		head.HeadSHA256 = upgradeHistoryHash(entry)
		return head, upgradeHistoryHash(wire)
	}
	pin, envelope := issue(genesis, "first")
	receipt := upgradeHistoryHash([]byte("terminal"))
	journal := upgradeRestoreJournal{p.NodeID, pin.InstallSHA256, receipt, true, []upgradeRestoreAttempt{{p.ID, envelope, pin.InstallSHA256, receipt}}}
	backup := func() (string, string) {
		t.Helper()
		path := filepath.Join(recoveryDir(t), "backup")
		if _, err := cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: cfg, Output: path, PostgresBin: bin}); err != nil {
			t.Fatal(err)
		}
		v, err := cprecovery.VerifyBackup(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, v.ManifestSHA256
	}
	pending, pendingDigest := backup()
	// Synthetic completion observation. Delivery authentication is separate.
	if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET reported_at=clock_timestamp(),receipt='terminal',report_sha256=sha256('terminal'),authorization_state='open' WHERE sequence=1`); err != nil {
		t.Fatal(err)
	}
	complete, completeDigest := backup()
	if completeDigest == pendingDigest {
		t.Fatal("different outcomes shared a manifest digest")
	}
	p.ID = strings.Repeat("f", 32)
	newer, _ := issue(pin, "second")
	for _, tc := range []struct {
		name, path, digest, other string
		want                      upgradeRestoreCounts
	}{
		{"before-report", pending, pendingDigest, completeDigest, upgradeRestoreCounts{Unreported: 1, ConsumedUnreported: 1}},
		{"after-report", complete, completeDigest, pendingDigest, upgradeRestoreCounts{Reported: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newTarget(t, admin, restoreURL, schema, "https://target.example")
			r, err := cprecovery.Restore(ctx, cprecovery.RestoreOptions{
				Backup: tc.path, TargetConfigPath: target.configPath, PostgresBin: bin,
				Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained,
			})
			if err != nil || !r.Completed || r.Fencing == nil || r.Fencing.RevokedNodes == 0 {
				t.Fatal("fenced restore", err)
			}
			active, err := executiongrant.LoadSigner(target.cfg.ExecutionSigningKeyFile)
			if err != nil || active.KeyID() == pin.KeyID {
				t.Fatal("fresh target signer", err)
			}
			cert, err := os.ReadFile(target.cfg.NodeCACertFile)
			if err != nil {
				t.Fatal(err)
			}
			retired, err := r.ExecutionRetiredKeys(nil)
			if err != nil {
				t.Fatal(err)
			}
			dst := openTarget(t, target.dsn)
			var revoked bool
			if err := dst.QueryRowContext(ctx, `SELECT state='Revoked' AND revoked_at IS NOT NULL FROM nodes WHERE id=$1`, p.NodeID).Scan(&revoked); err != nil || !revoked {
				t.Fatal("issuer history node was not fenced", err)
			}
			store, err := NewStoreWithExecutionKeys(dst, active, retired)
			if err != nil {
				t.Fatal(err)
			}
			before := auditCount(t, ctx, dst)
			check := func(digest string, h upgradeAppendHead, j upgradeRestoreJournal, want upgradeRestoreCounts, wantErr error) {
				t.Helper()
				inv := upgradeRestoreInventory{upgradeRestoreSource{digest, schema, pin.KeyID}, []upgradeRestoreInstallation{{p.NodeID, h, j}}}
				got, err := store.reconcileUpgradeReceipt(ctx, target.cfg, cert, nil, inv)
				if !errors.Is(err, wantErr) || got != want {
					t.Fatalf("got %+v %v, want %+v %v", got, err, want, wantErr)
				}
			}
			check(tc.digest, pin, journal, tc.want, nil)
			check(tc.other, pin, journal, upgradeRestoreCounts{}, ErrConflict)
			check(tc.digest, newer, journal, upgradeRestoreCounts{}, ErrConflict)
			if tc.want.Reported == 1 {
				// A structurally consistent terminal chain must match the restored report.
				swapped := journal
				swapped.HeadSHA256 = upgradeHistoryHash([]byte("other"))
				a := journal.Attempts[0]
				a.ReceiptSHA256 = swapped.HeadSHA256
				swapped.Attempts = []upgradeRestoreAttempt{a}
				check(tc.digest, pin, swapped, upgradeRestoreCounts{}, ErrConflict)
			}
			unresolved := journal
			unresolved.PendingResolved = false
			check(tc.digest, pin, unresolved, upgradeRestoreCounts{}, ErrConflict)
			check(tc.digest, pin, journal, tc.want, nil)
			unchanged(t, ctx, dst, before, "fenced backup reconciliation")
		})
	}
}
