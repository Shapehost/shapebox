//go:build integration

package enrollment

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestUpgradeHeartbeatInvalidation(t *testing.T) {
	for name, next := range map[string][]byte{"changed": qualificationCaps(strings.Repeat("e", 64)), "omitted": []byte(`{}`)} {
		t.Run(name, func(t *testing.T) {
			s, db, ctx, _, _, identity := enrolled(t)
			cert := leaf(t, identity)
			generation := qualificationDigest()
			if _, err := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); err != nil {
				t.Fatal(err)
			}
			policy, err := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("c", 32), *qualificationGeneration().Artifacts)
			if err != nil {
				t.Fatal(err)
			}
			// The fixture uses opaque bytes, never a valid signed upgrade.
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'issuer@example.test','unused',true)`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,sha256('install'),sha256('key'),sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to($1::text||encode(sha256('install'),'hex'),'UTF8')))`, identity.NodeID); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,repeat('e',32),repeat('a',32),sha256('request'),sha256('inputs'),
 head_sha256,'entry','grant',sha256('grant'),decode($1,'hex'),sha256('manifest'),$2,
 now()-interval '10 minutes',now()+interval '10 minutes' FROM node_upgrade_heads`, generation, policy.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,1 FROM node_upgrade_heads`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=5,head_sha256=sha256('entry'),last_issued_at=now()-interval '10 minutes'`); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}

			holder, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			if _, err := holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
			defer audit.Configure(audit.Recorder{})
			if _, err := s.Heartbeat(ctx, cert, 2, qualificationCaps(generation)); err != nil {
				t.Fatal("unchanged generation took audit lock", err)
			}
			if _, err := s.Heartbeat(ctx, cert, 2, next); !errors.Is(err, ErrStaleSequence) {
				t.Fatal("stale generation report", err)
			}
			if _, err := s.Heartbeat(ctx, cert, 3, next); !errors.Is(err, audit.ErrHeadBusy) {
				t.Fatal("expected atomic refusal", err)
			}
			if err := holder.Rollback(); err != nil {
				t.Fatal(err)
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT n.last_sequence=2 AND n.reported_generation=$1 AND o.voided_at IS NULL
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id WHERE n.id=$2`, generation, identity.NodeID).Scan(&intact); err != nil || !intact {
				t.Fatal("heartbeat changed on audit failure", err)
			}
			for _, seq := range []int64{3, 4} {
				if _, err := s.Heartbeat(ctx, cert, seq, next); err != nil {
					t.Fatal(err)
				}
			}
			events := enrollmentAudit(t, ctx, db, "node.upgrade.voided", identity.NodeID)
			digest := sha256.Sum256([]byte("grant"))
			if len(events) != 1 || events[0].ActorKind != "system" || events[0].Reason != "generation_changed" || events[0].Details["authorization_sha256"] != hex.EncodeToString(digest[:]) {
				t.Fatal("invalidation audit", events)
			}
			var voided bool
			if err := db.QueryRowContext(ctx, `SELECT n.last_sequence=4 AND n.reported_generation IS DISTINCT FROM $1::text AND o.voided_at IS NOT NULL AND o.void_reason='generation_changed'
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id WHERE n.id=$2`, generation, identity.NodeID).Scan(&voided); err != nil || !voided {
				t.Fatal("generation change did not invalidate grant", err)
			}
		})
	}
}
