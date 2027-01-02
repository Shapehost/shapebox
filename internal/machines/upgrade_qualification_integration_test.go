//go:build integration

package machines

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestUpgradeQualification(t *testing.T) {
	for _, role := range []string{"owner", "runtime"} {
		t.Run(role, func(t *testing.T) {
			openDB := machinesDatabase
			if role == "runtime" {
				openDB = runtimeMachinesDatabase
			}
			db, ctx := openDB(t)
			n := newEnrolledTeardownNode(t, ctx, db, "")
			node := n.pin.NodeID
			invocation := strings.Repeat("3", 32)
			read := func(expect bool) NodeMaintenancePlan {
				t.Helper()
				p, err := n.store.NodeMaintenancePlan(ctx, "admin", node)
				if err != nil {
					t.Fatal(err)
				}
				doc, err := json.Marshal(p)
				if err != nil || (p.UpgradeQualification != nil) != expect || bytes.Contains(doc, []byte(`"upgrade_qualification"`)) != expect {
					t.Fatalf("unexpected evidence for %s / %s / %v / %v: present=%v err=%v", p.InventoryState, p.MaintenanceMode, p.RuntimeDrained, p.Upgrade.Allowed, p.UpgradeQualification != nil, err)
				}
				return p
			}
			if _, err := n.store.NodeMaintenancePlan(ctx, "operator", node); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("non-admin read", err)
			}
			read(false)
			if _, err := n.store.SetNodeMaintenanceMode(ctx, "admin", node, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
				t.Fatal(err)
			}
			if q := read(true).UpgradeQualification; q.Invocation != "" || q.Sequence != 1 {
				t.Fatal("invented startup observation")
			}
			post := func(seq int64, generation string) {
				t.Helper()
				caps := map[string]string{"host_generation_sha256": generation}
				if seq == 2 {
					caps["service_invocation_id"] = invocation
				}
				raw, err := json.Marshal(caps)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = n.nodes.Heartbeat(ctx, n.cert, seq, raw); err != nil {
					t.Fatal(err)
				}
			}
			post(2, n.pin.GenerationSHA256)
			p := read(true)
			q := *p.UpgradeQualification
			if q.Epoch != 1 || q.Sequence != 2 || q.Invocation != invocation || q.GenerationSHA256 != n.pin.GenerationSHA256 ||
				q.ReceiptSHA256 != n.pin.ReceiptSHA256 || q.AcceptedAt.IsZero() || q.AcceptedAt.After(p.GeneratedAt) || !q.ValidUntil.After(p.GeneratedAt) {
				t.Fatal("mismatched qualification")
			}
			post(3, n.pin.GenerationSHA256)
			q.Sequence++
			q.Invocation = ""
			later := read(true).UpgradeQualification
			doc, err := json.Marshal(later)
			if *later != q || err != nil || bytes.Contains(doc, []byte("service_invocation_id")) {
				t.Fatal("later heartbeat changed the acceptance or retained an old invocation")
			}
			if role == "owner" {
				testQualificationRefusals(t, db, n)
				// Returning to the original generation cannot restore the old epoch.
				post(4, strings.Repeat("f", 64))
				read(false)
				post(5, n.pin.GenerationSHA256)
				read(false)
			} else {
				// Rotation keeps the historical receipt but its acceptance
				// no longer matches the active certificate.
				_, csr, err := nodepki.GenerateAgentCSR()
				if err != nil {
					t.Fatal(err)
				}
				if _, err = n.nodes.Rotate(ctx, n.cert, "rotate-for-review", csr); err != nil {
					t.Fatal(err)
				}
				read(false)
				if err = n.nodes.Revoke(ctx, "admin", node); err != nil {
					t.Fatal(err)
				}
				read(false)
			}
		})
	}
}

func testQualificationRefusals(t *testing.T, db *sql.DB, n enrolledTeardownNode) {
	for name, query := range map[string]string{
		"missing capacity":         "DELETE FROM node_capacities",
		"draining":                 "UPDATE node_capacities SET drain_only=true",
		"active":                   "UPDATE node_capacities SET maintenance=false",
		"revoked":                  "UPDATE nodes SET revoked_at=clock_timestamp(), state='Revoked'",
		"certificate mismatch":     "UPDATE nodes SET cert_serial='other'",
		"certificate retired":      "UPDATE node_certificates SET status='retired'",
		"stale heartbeat":          "UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '2 minutes'",
		"future heartbeat":         "UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 minute'",
		"new epoch":                "UPDATE nodes SET qualification_epoch=qualification_epoch+1",
		"wrong generation":         "UPDATE nodes SET reported_generation=repeat('8',64)",
		"wrong capabilities":       "UPDATE nodes SET capabilities=jsonb_set(capabilities,'{host_generation_sha256}',to_jsonb(repeat('5',64)))",
		"null invocation":          `UPDATE nodes SET capabilities=capabilities||'{"service_invocation_id":null}'::jsonb`,
		"conflicting invocation":   `UPDATE nodes SET capabilities=capabilities||'{"ServiceInvocationID":null}'::jsonb`,
		"pending marker":           `UPDATE nodes SET capabilities=capabilities||'{"service_upgrade":null}'::jsonb`,
		"coordination in progress": "UPDATE nodes SET upgrade_heartbeat=decode(repeat('ab',49),'hex')",
		"retired qualification":    "UPDATE node_qualifications SET retired_at=clock_timestamp(),retirement_key=repeat('5',32)",
		"expiry mismatch":          "UPDATE nodes SET qualification_valid_until=qualification_valid_until+interval '1 second'",
		"expired":                  "UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 minute'",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err = admin(ctx, tx, "admin"); err != nil {
				t.Fatal(err)
			}
			result, err := tx.ExecContext(ctx, query)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				t.Fatal("expected one changed fixture", count, err)
			}
			p, err := readNodeMaintenancePlan(ctx, tx, n.pin.NodeID)
			if err != nil || p.UpgradeQualification != nil {
				t.Fatal("unexpected issuance input", err)
			}
			if q, err := readUpgradeQualification(ctx, tx, p); err != nil || q != nil {
				t.Fatal("unexpected qualification", err)
			}
		})
	}
	t.Run("missing acceptance event", func(t *testing.T) {
		// Accepted rows are immutable. Select a second internally consistent
		// receipt with no audit event, leaving the original history intact.
		ctx := t.Context()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = admin(ctx, tx, "admin"); err != nil {
			t.Fatal(err)
		}
		r := n.receipt
		r.OperationID = strings.Repeat("b", 32)
		raw, digest := sealRestartReceipt(t, &r)
		if _, err := restartQualificationGeneration(raw, digest, n.pin.GenerationSHA256, r.OperationID); err != nil {
			t.Fatal(err)
		}
		result, err := tx.ExecContext(ctx, `
 WITH fresh AS (
  INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
  SELECT $1,node_id,$1,epoch,generation_sha256,issued_at,expires_at,$2,$3::jsonb,accepted_at,valid_until
  FROM node_qualifications WHERE id=$4 RETURNING node_id,id
 )
 UPDATE nodes n SET qualification_id=f.id FROM fresh f WHERE n.id=f.node_id`,
			r.OperationID, digest, string(raw), n.pin.ChallengeID)
		if err != nil {
			t.Fatal(err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			t.Fatal("missing second receipt", count, err)
		}
		p, err := readNodeMaintenancePlan(ctx, tx, n.pin.NodeID)
		if err != nil || !p.Upgrade.Allowed || p.InventoryState != "Ready" {
			t.Fatal("changed readiness", err)
		}
		if q, err := readUpgradeQualification(ctx, tx, p); err != nil || q != nil {
			t.Fatal("accepted unaudited receipt", err)
		}
	})
}
