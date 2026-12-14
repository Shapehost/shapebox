//go:build integration

package machines

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func upgradeRetryDigest(t *testing.T, install string, p upgradegrant.Payload) string {
	t.Helper()
	digest, err := (upgradeIssueRequest{NodeID: p.NodeID, InstallSHA256: install, GenerationSHA256: p.GenerationSHA256, ManifestSHA256: p.ManifestSHA256, PolicyID: p.PolicyID, ValiditySeconds: int(p.ExpiresAt.Sub(p.IssuedAt) / time.Second)}).digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestUpgradeRetryOriginalBytes(t *testing.T) {
	db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
	const key = "original"
	digest := upgradeRetryDigest(t, prior.InstallSHA256, p)
	lock := func(t *testing.T) upgradeMaintenanceLock {
		t.Helper()
		l, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := lock(t)
	if raw, hit, err := first.replayUpgrade(ctx, key, digest, prior.InstallSHA256, prior.PublicKey); err != nil || hit || raw != nil {
		t.Fatal("expected miss", hit, err)
	}
	signed, err := signer.SignUpgrade(p)
	if err != nil {
		t.Fatal(err)
	}
	original, err := first.appendUpgrade(ctx, prior, key, digest, signed, signed.Payload.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	// Invalidate and remove the current placement evidence. The response
	// still identifies the original authorization and confers no fresh grant.
	if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET voided_at=clock_timestamp(), void_reason='uncordoned'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM node_capacities WHERE node_id=$1`, p.NodeID); err != nil {
		t.Fatal(err)
	}
	before := auditCount(t, ctx, db)
	replay := lock(t)
	raw, hit, err := replay.replayUpgrade(ctx, key, digest, prior.InstallSHA256, prior.PublicKey)
	if err != nil || !hit || !bytes.Equal(raw, original) || !errors.Is(replay.tx.Rollback(), sql.ErrTxDone) {
		t.Fatal("uncommitted or changed replay", hit, err)
	}
	otherKey, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := executiongrant.NewSigner(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key, digest, install, pub string
		want                            error
	}{
		{"changed request", key, upgradeHistoryHash([]byte("other")), prior.InstallSHA256, prior.PublicKey, ErrConflict},
		{"different installation", key, digest, upgradeHistoryHash([]byte("other")), prior.PublicKey, ErrConflict},
		{"wrong public key", key, digest, prior.InstallSHA256, other.PublicKey(), ErrConflict},
		{"empty key", "", digest, prior.InstallSHA256, prior.PublicKey, ErrInvalid},
		{"invalid digest", key, "bad", prior.InstallSHA256, prior.PublicKey, ErrInvalid},
		{"invalid public key", key, digest, prior.InstallSHA256, "bad", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, hit, err := lock(t).replayUpgrade(ctx, tc.key, tc.digest, tc.install, tc.pub)
			if !errors.Is(err, tc.want) || hit || raw != nil {
				t.Fatal(hit, err)
			}
		})
	}
	t.Run("failed commit", func(t *testing.T) {
		l := lock(t)
		if _, err := l.tx.ExecContext(ctx, `CREATE TEMP TABLE retry_commit(id int PRIMARY KEY,parent int REFERENCES retry_commit(id) DEFERRABLE INITIALLY DEFERRED) ON COMMIT DROP`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.tx.ExecContext(ctx, "INSERT INTO retry_commit VALUES(1,2)"); err != nil {
			t.Fatal(err)
		}
		raw, hit, err := l.replayUpgrade(ctx, key, digest, prior.InstallSHA256, prior.PublicKey)
		if err == nil || hit || raw != nil || !errors.Is(l.tx.Rollback(), sql.ErrTxDone) {
			t.Fatal("failed commit released bytes", hit, err)
		}
	})
	unchanged(t, ctx, db, before, "upgrade retry")
}

// Seed a historical envelope directly. The ordinary append path correctly
// refuses expired signatures. The projection and hash chain are internally
// consistent even in the corrupted-signature case.
func TestUpgradeRetryHistoricalEnvelope(t *testing.T) {
	for _, kind := range []string{"expired", "signature", "request projection"} {
		t.Run(kind, func(t *testing.T) {
			db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
			p.IssuedAt = p.IssuedAt.Add(-time.Hour)
			p.ExpiresAt = p.ExpiresAt.Add(-time.Hour)
			digest := upgradeRetryDigest(t, prior.InstallSHA256, p)
			signed, err := signer.SignUpgrade(p)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "signature" {
				signed.Signature = strings.Repeat("A", len(signed.Signature))
			}
			if kind == "request projection" {
				digest = upgradeHistoryHash([]byte("wrong request"))
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := json.Marshal(upgradeHistoryEntry{Sequence: 1, Parent: prior.HeadSHA256, AdminID: actor, RequestKeySHA256: upgradeHistoryHash([]byte("old")), Authorization: raw})
			if err != nil {
				t.Fatal(err)
			}
			tx := upgradeMaintenanceTx(t, db, ctx)
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,$1,$2,sha256('old'),decode($3,'hex'),head_sha256,$4,$5,sha256($5),decode($6,'hex'),decode($7,'hex'),$8,$9,$10 FROM node_upgrade_heads`,
				p.ID, actor, digest, entry, raw, p.GenerationSHA256, p.ManifestSHA256, p.PolicyID, p.IssuedAt, p.ExpiresAt); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence) SELECT node_id,install_receipt_sha256,sequence FROM node_service_upgrades`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=octet_length($1::bytea),head_sha256=sha256($1),last_issued_at=$2`, entry, p.IssuedAt); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			l, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
			if err != nil {
				t.Fatal(err)
			}
			got, hit, err := l.replayUpgrade(ctx, "old", digest, prior.InstallSHA256, prior.PublicKey)
			if kind == "expired" {
				if err != nil || !hit || !bytes.Equal(got, raw) {
					t.Fatal("expired replay", hit, err)
				}
			} else if !errors.Is(err, ErrConflict) || hit || got != nil {
				t.Fatal("invalid replay", hit, err)
			}
		})
	}
}
