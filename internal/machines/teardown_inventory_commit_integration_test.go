//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Only a confirmed disclosure commit may return the reviewed inventory.
// A durable event consumes both approvals even when the issuer lost the reply.
func TestTeardownExportCommit(t *testing.T) {
	for _, name := range []string{"rollback", "lost_commit_ack"} {
		t.Run(name, func(t *testing.T) {
			checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
				_, head := fixtureAssignment(scope, ordinary)
				var hash []byte
				if err := s.db.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&head.Anchor.Seq, &hash); err != nil {
					t.Fatal(err)
				}
				head.Anchor.Hash = [32]byte(hash)
				pins, approve := testExportApprovals(t, s.db, scope, head.Anchor)
				source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
				sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
				candidate, err := s.reviewTeardownInventory(ctx, source, sign, time.Now, &head)
				if err != nil {
					t.Fatal(err)
				}
				review := teardownAssignmentReview{*candidate, head}
				statement, err := pins.statement(review)
				if err != nil {
					t.Fatal(err)
				}
				pair, err := approve(ctx, statement)
				if err != nil {
					t.Fatal(err)
				}
				session := strings.Repeat("a", 32)
				ctx = audit.WithRequest(ctx, audit.Request{UserID: scope.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: session})
				inventory, approval := sha256.Sum256(candidate.Body), sha256.Sum256(statement)
				checkEvent := func(committed bool) {
					t.Helper()
					var ok bool
					if !committed {
						err := s.db.QueryRowContext(ctx, `SELECT seq=$1 AND row_hash=$2 AND NOT EXISTS
 (SELECT 1 FROM audit_events WHERE action='node.inventory.export') FROM audit_chain_head`, head.Anchor.Seq, hash).Scan(&ok)
						if err != nil || !ok {
							t.Fatal("rolled back disclosure changed the audit chain", err)
						}
						return
					}
					err := s.db.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE
 e.seq=$1 AND e.prev_hash=$2 AND e.platform_admin AND e.actor_id=$3 AND e.authn_method='session'
 AND e.auth_session_id=$4 AND e.target_id=$5 AND e.operation_id=$6 AND e.outcome='succeeded'
 AND e.details->>'second_admin_id'=$7 AND e.details->>'install_plan_sha256'=$8
 AND e.details->>'inventory_sha256'=$9 AND e.details->>'approval_sha256'=$10
 AND e.seq=h.seq AND e.row_hash=h.row_hash)=1
 FROM audit_events e CROSS JOIN audit_chain_head h WHERE e.action='node.inventory.export'`,
						head.Anchor.Seq+1, hash, scope.Actor, session, scope.NodeID, scope.Challenge,
						pins.SecondAdmin, scope.InstallPlanSHA256, hex.EncodeToString(inventory[:]), hex.EncodeToString(approval[:])).Scan(&ok)
					if err != nil || !ok {
						t.Fatal("expected one disclosure bound to the exact approval pair and inventory", err)
					}
				}

				// Allow the read-only inventory reconstruction to finish first.
				committed := name == "lost_commit_ack"
				fault := unconfirmedAfter(t, ctx, s, committed, 1)
				if out, err := fault.releaseTeardownExport(ctx, pins, review, pair); out != nil || !errors.Is(err, errReleaseCommit) {
					t.Fatal("unconfirmed disclosure must withhold the export", err)
				}
				checkEvent(committed)
				if !committed {
					out, err := s.releaseTeardownExport(ctx, pins, review, pair)
					if err != nil || out == nil || !bytes.Equal(out.Body, candidate.Body) || !bytes.Equal(out.Signature, candidate.Signature) {
						t.Fatal("retry after rollback did not return the exact signed inventory", err)
					}
					checkEvent(true)
				}
				if out, err := s.releaseTeardownExport(ctx, pins, review, pair); out != nil || !errors.Is(err, audit.ErrHeadChanged) {
					t.Fatal("reused a consumed approval pair", err)
				}
				checkEvent(true)
			})
		})
	}
}
