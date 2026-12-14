//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// Seed an outstanding grant on an already placeable node to test placement's
// independent backstop. Ordinary cordon exit should already have voided it.
func TestUpgradePlacementVoidsOutstanding(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	node := strings.Repeat("b", 32)
	var manifest string
	// Only the new node qualifies with this initrd. The older node-a fixture
	// is not a valid installation ID for a service upgrade.
	if err := db.QueryRowContext(ctx, `UPDATE node_artifact_policies SET manifest=manifest||jsonb_build_object('initrd',repeat('9',64)) WHERE id=$1 RETURNING manifest::text`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	addQualifiedNode(t, db, ctx, node, strings.Repeat("b", 32), "bb", manifest)
	requalify(t, ctx, db, node, qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('7',64)))`})
	if err := s.ConfigureCapacity(ctx, "admin", node, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}); err != nil {
		t.Fatal(err)
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if s.signer, err = executiongrant.NewSigner(key); err != nil {
		t.Fatal(err)
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, node)
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'issuer@example.test','unused',true)`); err != nil {
		t.Fatal(err)
	}

	seed := func(label string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for _, q := range []string{
			`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 SELECT repeat('b',32),d,sha256('key'),sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||
 decode('00','hex')||convert_to(repeat('b',32)||encode(d,'hex'),'UTF8'))
 FROM (SELECT sha256(convert_to($1,'UTF8')) d) x`,
			`INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,left(encode(install_receipt_sha256,'hex'),32),repeat('a',32),
 install_receipt_sha256,sha256('inputs'),head_sha256,'entry',convert_to('envelope:'||$1,'UTF8'),sha256(convert_to('envelope:'||$1,'UTF8')),
 decode(repeat('d',64),'hex'),sha256('manifest'),repeat('c',32),now()-interval '10 minutes',now()+interval '10 minutes'
 FROM node_upgrade_heads WHERE install_receipt_sha256=sha256(convert_to($1,'UTF8'))`,
			`INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,1 FROM node_upgrade_heads WHERE install_receipt_sha256=sha256(convert_to($1,'UTF8'))`,
			`UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=5,head_sha256=sha256('entry'),last_issued_at=now()-interval '10 minutes'
 WHERE install_receipt_sha256=sha256(convert_to($1,'UTF8'))`,
		} {
			if _, err := tx.ExecContext(ctx, q, label); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(action string, place func() (Machine, bool, error)) {
		t.Helper()
		seed(action)
		before := auditCount(t, ctx, db)
		err := withHeldHead(t, ctx, db, func() error { _, _, err := place(); return err })
		if !errors.Is(err, audit.ErrHeadBusy) {
			t.Fatal(action, "audit lock", err)
		}
		unchanged(t, ctx, db, before, action)
		m, replay, err := place()
		if err != nil || replay || m.NodeID != node {
			t.Fatal(action, "placement", m.NodeID, replay, err)
		}
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM audit_events a JOIN audit_events v ON v.seq=a.seq+1
 JOIN node_upgrade_outcomes o ON o.node_id=v.target_id AND o.void_reason=v.reason_code
 WHERE a.action=$1 AND a.operation_id=$2 AND v.action='node.upgrade.voided' AND v.reason_code='placement'
 AND v.target_id=$3 AND o.voided_at IS NOT NULL AND o.install_receipt_sha256=sha256(convert_to($1,'UTF8'))
 AND v.details->>'authorization_sha256'=encode(sha256(convert_to('envelope:'||$1,'UTF8')),'hex'))`, action, m.OperationID, node).Scan(&ok); err != nil || !ok || auditCount(t, ctx, db) != before+2 {
			t.Fatal(action, "missing placement/void pair", err)
		}
		// A later authorization must not be invalidated by an idempotent retry.
		seed(action + "-after")
		if retry, replay, err := place(); err != nil || !replay || retry.ID != m.ID {
			t.Fatal(action, "retry", err)
		}
		unchanged(t, ctx, db, before+2, action+" replay")
		if err := db.QueryRowContext(ctx, `SELECT voided_at IS NULL FROM node_upgrade_outcomes WHERE install_receipt_sha256=sha256(convert_to($1,'UTF8'))`, action+"-after").Scan(&ok); err != nil || !ok {
			t.Fatal("voided later grant", err)
		}
		// Settle this control before exercising the next placement.
		if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET voided_at=now(),void_reason='uncordoned' WHERE install_receipt_sha256=sha256(convert_to($1,'UTF8'))`, action+"-after"); err != nil {
			t.Fatal(err)
		}
	}
	check("machine.create", func() (Machine, bool, error) { return s.Create(ctx, "operator", "project", "source", template.ID) })
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil {
		t.Fatal("source command", err)
	}
	if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, c, "operator", "project", true)
	snap := snapshotReady(t, s, ctx, cert, *c, "capture")
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	p := releasedPublication(t, s, ctx, cert, snap, backend, "publish")
	check("snapshot.restore", func() (Machine, bool, error) { return s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "fork") })
	check("publication.restore", func() (Machine, bool, error) {
		return s.RestorePublication(ctx, "operator", "project", p.ID, "remote", backend)
	})
	auditChainVerifies(t, ctx, db)
}
