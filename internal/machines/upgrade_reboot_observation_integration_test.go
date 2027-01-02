//go:build integration

package machines

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// Use ordinary enrollment, maintenance, grant append and qualification
// transactions. Only the installed release and host observations are fixtures.
func rebootObservationFixture(t *testing.T, ctx context.Context, db *sql.DB, validity time.Duration) (enrolledTeardownNode, RebootObservationScope) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	n := newEnrolledTeardownNode(t, ctx, db, "")
	s := RebootObservationScope{Node: n.pin.NodeID, Certificate: n.pin.Certificate, CertificateExpires: n.cert.NotAfter.UTC(),
		SourceGeneration: n.pin.GenerationSHA256, InstallSHA256: upgradeHistoryHash([]byte("original installation"))}
	must(db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&s.Schema))
	actor := strings.Repeat("a", 32)
	_, err := db.ExecContext(ctx, "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,'issuer@example.test','unused',true)", actor)
	must(err)
	_, err = n.store.SetNodeMaintenanceMode(ctx, actor, s.Node, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned})
	must(err)
	target := *n.receipt.HostGeneration.Artifacts
	target.Helper = upgradeHistoryHash([]byte("candidate"))
	policy, err := n.nodes.ApproveArtifacts(ctx, actor, "lab", strings.Repeat("4", 32), target)
	must(err)
	signer := n.store.signer
	prior := upgradeAppendHead{InstallSHA256: s.InstallSHA256, PublicKey: signer.PublicKey(), KeyID: signer.KeyID(),
		HeadSHA256: upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + s.Node + s.InstallSHA256))}
	_, err = db.ExecContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex'))`, s.Node, s.InstallSHA256, prior.KeyID, prior.HeadSHA256)
	must(err)
	l, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, s.Node)
	must(err)
	must(l.lockTargetPolicy(ctx, policy.ID, target))
	_, err = l.assessNew(ctx, s.SourceGeneration)
	must(err)
	at, err := l.issueTime(ctx)
	must(err)
	p := upgradegrant.Payload{Version: 1, ID: strings.Repeat("e", 32), Class: "ii", NodeID: s.Node, KeyID: signer.KeyID(),
		GenerationSHA256: s.SourceGeneration, ManifestSHA256: upgradeHistoryHash([]byte("manifest")), Artifacts: target, PolicyID: policy.ID,
		CPSchemaVersion: int(migrations.Version), CPRelease: "v1.1.0", PreviousRelease: "v1.0.0", MaintenanceMode: NodeModeCordoned,
		UpgradeAllowed: true, IssuedAt: at, ExpiresAt: at.Add(validity)}
	signed, err := signer.SignUpgrade(p)
	must(err)
	const request = "reboot-test"
	raw, err := l.appendUpgrade(ctx, prior, request, upgradeRetryDigest(t, prior.InstallSHA256, p), signed, p.ExpiresAt)
	must(err)
	entry, err := json.Marshal(upgradeHistoryEntry{1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte(request)), raw})
	must(err)
	s.AuthorizationSHA256, s.IssuerHeadSHA256 = upgradeHistoryHash(raw), upgradeHistoryHash(entry)
	return n, s
}

func TestReadRebootObservation(t *testing.T) {
	db, ctx := runtimeMachinesDatabase(t)
	n, s := rebootObservationFixture(t, ctx, db, 10*time.Minute)
	read := func(p RebootObservationScope, want bool) RebootObservation {
		t.Helper()
		got, err := ReadRebootObservation(ctx, db, p)
		if want && err != nil || !want && (!errors.Is(err, ErrConflict) || !reflect.DeepEqual(got, RebootObservation{})) {
			t.Fatalf("unexpected recovery observation (wanted success=%t): %v", want, err)
		}
		return got
	}
	before := auditCount(t, ctx, db)
	base := read(s, true)
	if base.Sequence != 1 || base.Epoch != 1 || base.Generation != s.SourceGeneration || base.Digest != n.pin.ReceiptSHA256 ||
		base.Invocation != "" || !base.Accepted.Valid || auditCount(t, ctx, db) != before {
		t.Fatal("baseline differs or observation wrote an event")
	}
	for _, change := range []func(*RebootObservationScope){
		func(p *RebootObservationScope) { p.Schema = "wrong_schema" },
		func(p *RebootObservationScope) { p.Certificate[0] ^= 1 },
		func(p *RebootObservationScope) { p.CertificateExpires = p.CertificateExpires.Add(time.Second) },
		func(p *RebootObservationScope) { p.IssuerHeadSHA256 = p.InstallSHA256 },
		func(p *RebootObservationScope) { p.InstallSHA256 = p.IssuerHeadSHA256 },
		func(p *RebootObservationScope) { p.AuthorizationSHA256 = p.InstallSHA256 },
		func(p *RebootObservationScope) { p.SourceGeneration = p.InstallSHA256 },
	} {
		bad := s
		change(&bad)
		read(bad, false)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE nodes SET capabilities=capabilities || '{"service_upgrade":null}'::jsonb`)
	read(s, false)
	exec(`UPDATE nodes SET capabilities=capabilities-'service_upgrade',upgrade_heartbeat=decode(repeat('00',49),'hex')`)
	read(s, false)
	exec("UPDATE nodes SET upgrade_heartbeat=NULL")
	read(s, true)

	receipt := n.receipt
	receipt.HostGeneration.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	receipt.HostGeneration.CgroupInode++
	sealRestartReceipt(t, &receipt)
	invocation := strings.Repeat("6", 32)
	caps := []byte(`{"host_generation_sha256":"` + receipt.GenerationSHA256 + `","service_invocation_id":"` + invocation + `"}`)
	if _, err := n.nodes.Heartbeat(ctx, n.cert, base.Sequence+1, caps); err != nil {
		t.Fatal(err)
	}
	fresh := read(s, true)
	if fresh.Epoch != base.Epoch+1 || fresh.Sequence != base.Sequence+1 || fresh.Invocation != invocation ||
		fresh.Generation != receipt.GenerationSHA256 || fresh.Challenge != "" || fresh.Accepted.Valid {
		t.Fatal("invalid first heartbeat observation")
	}
	q, err := n.nodes.Challenge(ctx, n.cert, strings.Repeat("5", 32), fresh.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if pending := read(s, true); pending.Challenge != q.ID || pending.Accepted.Valid || pending.Digest != "" {
		t.Fatal("invalid pending observation")
	}
	receipt.OperationID = q.ID
	receipt.StartedAt = q.IssuedAt.UTC().Add(time.Millisecond)
	receipt.CompletedAt = receipt.StartedAt.Add(time.Millisecond)
	result, err := n.nodes.AcceptQualification(ctx, n.cert, receipt)
	if err != nil {
		t.Fatal(err)
	}
	accepted := read(s, true)
	var capText, receiptText []byte
	if err := db.QueryRowContext(ctx, `SELECT n.capabilities::text,q.receipt::text FROM nodes n
 JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, s.Node).Scan(&capText, &receiptText); err != nil {
		t.Fatal(err)
	}
	if !accepted.Accepted.Valid || accepted.Digest != result.ReceiptSHA256 || !bytes.Equal(accepted.Capabilities, capText) ||
		!bytes.Equal(accepted.Receipt, receiptText) || !bytes.Equal(accepted.Capabilities, fresh.Capabilities) {
		t.Fatal("accepted observation differs from the original PostgreSQL documents")
	}
	// Accepted records are immutable. Select a different, internally valid
	// receipt without a corresponding acceptance event for this certificate.
	receipt.OperationID = strings.Repeat("b", 32)
	raw, digest := sealRestartReceipt(t, &receipt)
	exec(`WITH other AS (
 INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT $1,node_id,$1,epoch,generation_sha256,issued_at,expires_at,$2,$3::jsonb,accepted_at,valid_until
 FROM node_qualifications WHERE id=$4 RETURNING node_id,id
 ) UPDATE nodes n SET qualification_id=o.id FROM other o WHERE n.id=o.node_id`, receipt.OperationID, digest, string(raw), q.ID)
	read(s, false)
	exec("UPDATE nodes SET qualification_id=$1 WHERE id=$2", q.ID, s.Node)
	read(s, true)
	for _, tr := range []NodeMaintenanceTransition{{From: NodeModeCordoned, To: NodeModeDraining}, {From: NodeModeDraining, To: NodeModeCordoned}} {
		if _, err := n.store.SetNodeMaintenanceMode(ctx, "admin", s.Node, tr); err != nil {
			t.Fatal(err)
		}
		read(s, false)
	}
}

func TestReadRebootObservationExpired(t *testing.T) {
	db, ctx := machinesDatabase(t)
	_, s := rebootObservationFixture(t, ctx, db, time.Second)
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM expires_at-clock_timestamp())))
 FROM node_service_upgrades WHERE node_id=$1`, s.Node); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRebootObservation(ctx, db, s); !errors.Is(err, ErrConflict) || !reflect.DeepEqual(got, RebootObservation{}) {
		t.Fatal("expired grant supplied reboot evidence", err)
	}
}
