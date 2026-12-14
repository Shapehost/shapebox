//go:build integration

package machines

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the projection reader with both a complete signed v1 payload and
// omitted optional fields. Pin the outer wire format independently of the
// database writer's struct so a tag or field-order change cannot pass by
// round-tripping through the same encoder. The history witness remains separate.
func TestUpgradeHistoryWireFullEnvelope(t *testing.T) {
	db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
	p.IssuedAt = p.IssuedAt.Add(-time.Minute).Truncate(time.Second).Add(123456 * time.Microsecond)
	p.ExpiresAt = p.IssuedAt.Add(30 * time.Minute)
	var want []string
	for i, key := range []string{"minimal", "complete"} {
		if i == 1 {
			p.ID = strings.Repeat("f", 32)
			p.Artifacts.Initrd = upgradeHistoryHash([]byte("initrd"))
			p.StoppedMachines = MaxMaintenancePlanMachines
			p.IssuedAt = p.IssuedAt.Add(time.Microsecond)
			p.ExpiresAt = p.IssuedAt.Add(30 * time.Minute)
			target, err := enrollment.NewStore(db, nil).ApproveArtifacts(ctx, actor, "lab", strings.Repeat("f", 32), p.Artifacts)
			if err != nil {
				t.Fatal(err)
			}
			p.PolicyID = target.ID
		}
		signed, err := signer.SignUpgrade(p)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := upgradeEnvelopeRequestDigest(p, prior.InstallSHA256)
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
		got, err := lock.appendUpgrade(ctx, prior, key, digest, signed, signed.Payload.ExpiresAt)
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatal("signed response changed", err)
		}
		entry := fmt.Sprintf(`{"sequence":%d,"parent_sha256":%q,"admin_id":%q,"request_key_sha256":%q,"authorization":%s}`,
			i+1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte(key)), wire)
		want = append(want, entry)
		prior.Sequence++
		prior.CanonicalBytes += len(entry)
		prior.HeadSHA256 = upgradeHistoryHash([]byte(entry))
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := readUpgradeHistory(ctx, tx, p.NodeID, prior.InstallSHA256, prior.KeyID)
	if err != nil || len(rows) != len(want) {
		t.Fatal("signed history", len(rows), err)
	}
	for i, raw := range rows {
		var row struct {
			Authorization upgradegrant.Envelope `json:"authorization"`
		}
		if raw != want[i] || json.Unmarshal([]byte(raw), &row) != nil || !verifyAppendEnvelope(row.Authorization, prior.PublicKey) {
			t.Fatal("canonical row or signature mismatch", i+1)
		}
	}
}
