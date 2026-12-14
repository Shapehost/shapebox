//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestUpgradeInvalidationOnCordonExit(t *testing.T) {
	for _, mode := range []string{NodeModeDraining, NodeModeActive} {
		t.Run(mode, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			node := strings.Repeat("b", 32)
			var manifest string
			if err := db.QueryRowContext(ctx, "SELECT manifest::text FROM node_artifact_policies WHERE id=$1", policy).Scan(&manifest); err != nil {
				t.Fatal(err)
			}
			addQualifiedNode(t, db, ctx, node, strings.Repeat("b", 32), "bb", manifest)
			capacity := Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536, Maintenance: true}
			if err := s.ConfigureCapacity(ctx, "admin", node, capacity); err != nil {
				t.Fatal(err)
			}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for _, q := range []string{
				`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'issuer@example.test','unused',true)`,
				`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES(repeat('b',32),sha256('install'),sha256('key'),
 sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to(repeat('b',32)||encode(sha256('install'),'hex'),'UTF8')))`,
				`INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,repeat('e',32),repeat('a',32),sha256('request'),sha256('inputs'),
 head_sha256,'entry','grant',sha256('grant'),sha256('generation'),sha256('manifest'),repeat('c',32),
 now()-interval '10 minutes',now()+interval '10 minutes' FROM node_upgrade_heads`,
				`INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,1 FROM node_upgrade_heads`,
				`UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=5,head_sha256=sha256('entry'),last_issued_at=now()-interval '10 minutes'`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			change := func() error {
				if mode == NodeModeActive {
					capacity.Maintenance = false
					return s.ConfigureCapacity(ctx, "admin", node, capacity)
				}
				_, err := s.SetNodeMaintenanceMode(ctx, "admin", node, NodeMaintenanceTransition{From: NodeModeCordoned, To: mode})
				return err
			}
			check := func(want int) {
				t.Helper()
				var outcomes, events int
				if err := db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM node_upgrade_outcomes WHERE voided_at IS NOT NULL AND void_reason='uncordoned'),
 (SELECT count(*) FROM audit_events WHERE action='node.upgrade.voided' AND target_id=$1 AND reason_code='uncordoned'
 AND details->>'authorization_sha256'=encode(sha256('grant'),'hex'))`, node).Scan(&outcomes, &events); err != nil || outcomes != want || events != want {
					t.Fatal(outcomes, events, err)
				}
			}
			if err := s.ConfigureCapacity(ctx, "admin", node, capacity); err != nil {
				t.Fatal(err)
			}
			check(0)
			if err := withHeldHead(t, ctx, db, change); !errors.Is(err, audit.ErrHeadBusy) {
				t.Fatal("audit rollback", err)
			}
			check(0)
			for i := 0; i < 2; i++ {
				if err := change(); err != nil {
					t.Fatal(err)
				}
				check(1)
			}
		})
	}
}

func TestUpgradeInvalidationMixedHistory(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	seedExpiryHistory(t, db, ctx)
	node := strings.Repeat("b", 32)
	// This node has no capacity. Exercise the same lock order with the raw
	// transition event so the mixed history does not require opening placement.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := lockUpgradeMaintenance(ctx, tx, "admin", node); err != nil {
		t.Fatal(err)
	}
	events, err := maintenanceUpgradeEvents(ctx, tx, node, NodeModeCordoned, NodeModeDraining, audit.Event{})
	if err != nil || len(events) != 2 {
		t.Fatal("only grant 68 is open", len(events), err)
	}
	if events[1].Details["authorization_sha256"] != upgradeHistoryHash([]byte("grant:68")) {
		t.Fatal("wrong envelope")
	}
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE void_reason='uncordoned')=2
 AND count(*) FILTER (WHERE expired_at IS NOT NULL)=1 AND count(*) FILTER (WHERE reported_at IS NOT NULL)=1
 AND count(*) FILTER (WHERE voided_at IS NULL AND reported_at IS NULL AND expired_at IS NULL)=65 FROM node_upgrade_outcomes`).Scan(&ok); err != nil || !ok {
		t.Fatal("invalidated settled history", err)
	}
}
