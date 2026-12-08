//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func deliveryCert(t *testing.T, db *sql.DB, ctx context.Context, node string) *x509.Certificate {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(der)
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$2,cert_serial=$3 WHERE id=$1`, node, hash[:], cert.SerialNumber.String()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES($1,$2,$3,$4,$5,$6,'active')`, hash[:], node, cert.SerialNumber.String(), der, cert.NotBefore, cert.NotAfter); e != nil {
		t.Fatal(e)
	}
	return cert
}
func TestDeliveryAckIsImmutableReceivedOnly(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || !c.Valid() || c.OperationID != m.OperationID {
		t.Fatal(c, e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, strings.Repeat("0", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan CommandReceipt, 4)
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := s.AckCommand(ctx, cert, c.OperationID, c.SHA256())
			results <- r
			errs <- e
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var first CommandReceipt
	for r := range results {
		if first.OperationID != "" && !reflect.DeepEqual(first, r) {
			t.Fatal("ack replay changed")
		}
		first = r
		if r.Executed || r.Scope != "assignment_received" {
			t.Fatal(r)
		}
	}
	if next, e := s.NextCommand(ctx, cert); e != nil || next != nil {
		t.Fatal(next, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, policy); e != nil {
		t.Fatal(e)
	}
	again, e := s.AckCommand(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || !reflect.DeepEqual(first, again) {
		t.Fatal("historical ack denied", e)
	}
	var pending bool
	if e = db.QueryRowContext(ctx, `SELECT m.observed_state='pending' AND o.status='pending' AND r.released_at IS NULL FROM machines m JOIN operations o ON o.id=m.operation_id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, m.ID).Scan(&pending); e != nil || !pending {
		t.Fatal("ack executed/released", e)
	}
}
func TestDeliveryRejectsChangedAuthorityAndCrossNode(t *testing.T) {
	for _, reason := range []string{"generation", "policy", "maintenance", "revoked", "crossnode"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			cert := deliveryCert(t, db, ctx, "node-a")
			_, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
			if e != nil {
				t.Fatal(e)
			}
			c, e := s.NextCommand(ctx, cert)
			if e != nil || c == nil {
				t.Fatal(c, e)
			}
			switch reason {
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('f',64)`)
			case "policy":
				_, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`)
			case "maintenance":
				_, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true`)
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp(),state='Revoked'`)
			case "crossnode":
				_, e = db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-other','lab','other',decode(repeat('bb',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`)
				if e == nil {
					cert = deliveryCert(t, db, ctx, "node-other")
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			next, e := s.NextCommand(ctx, cert)
			if next != nil {
				t.Fatal("ineligible delivered")
			}
			if reason == "revoked" && !errors.Is(e, ErrUnauthorized) {
				t.Fatal(e)
			}
			if reason != "revoked" && e != nil {
				t.Fatal(e)
			}
			if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e == nil {
				t.Fatal("ineligible ack accepted")
			}
			var count int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_command_receipts`).Scan(&count); e != nil || count != 0 {
				t.Fatal(count, e)
			}
		})
	}
}
func TestCommandReceiptTupleCannotMixAssignments(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	a, _, e := s.Create(ctx, "operator", "project", strings.Repeat("1", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	b, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,repeat('a',64))`, a.OperationID, a.ID, b.AssignmentID, a.NodeID); e == nil {
		t.Fatal("mixed receipt tuple accepted")
	}
}
func TestRevokedCertificateCannotProbeAckHashes(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("1", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{m.OperationID, strings.Repeat("f", 32)} {
		if _, e = s.AckCommand(ctx, cert, op, strings.Repeat("0", 64)); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("revoked certificate revealed acknowledgement details", e)
		}
	}
}

func TestExplicitProfileDeliveryAndStartUseValueIdentity(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	spec := TemplateSpec{Name: "explicit-delivery", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	template, _, e := s.RegisterTemplate(ctx, "admin", "explicit-delivery", spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	cert := deliveryCert(t, db, ctx, "node-a")
	m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("9", 32), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal(c, e)
	}
	raw, _ := json.Marshal(c)
	var decoded Command
	if e = json.Unmarshal(raw, &decoded); e != nil {
		t.Fatal(e)
	}
	if decoded.Template.RuntimeProfile == c.Template.RuntimeProfile || !decoded.Template.Equal(c.Template) {
		t.Fatal("decoded value identity lost")
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	s = NewStoreWithSigner(db, signer)
	if _, e = s.AckCommand(ctx, cert, decoded.OperationID, decoded.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, decoded.OperationID, decoded.SHA256()); e != nil {
		t.Fatal(e)
	}
	changed := decoded
	changedShape := *decoded.Template.RuntimeProfile
	changedShape.PidsMax++
	changed.Template.RuntimeProfile = &changedShape
	changed.Template.RuntimeProfileSHA256 = changedShape.SHA256()
	if changed.Template.Equal(decoded.Template) {
		t.Fatal("changed shape equal")
	}
	if _, e = s.AuthorizeStart(ctx, cert, changed.OperationID, changed.SHA256()); e == nil {
		t.Fatal("changed profile authorized")
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = deliveryAuthority(ctx, tx, cert, changed); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("changed profile authority accepted", e)
	}
}
