//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestTeardownEnrollmentDigest(t *testing.T) {
	db, ctx := machinesDatabase(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.ExecContext(ctx, "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)")
	must(err)
	ca, key, err := nodepki.GenerateCA()
	must(err)
	issuer, err := nodepki.NewIssuer(ca, key)
	must(err)
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(ctx, "admin", "pool", "fixture", time.Minute)
	must(err)
	_, request, err := nodepki.GenerateAgentCSR()
	must(err)
	want := enrollment.TicketExpectation{TicketID: ticket.ID, ReservedNodeID: ticket.ReservedNodeID, Pool: ticket.Pool, RequestKey: "fixture", TTL: time.Minute, ExpiresAt: ticket.ExpiresAt, CSRPEM: request}
	csr, err := nodepki.ParseCSR(request)
	must(err)
	hash := sha256.Sum256(csr.Raw)
	q := restartReceiptFixture(t)
	_, receipt := sealRestartReceipt(t, &q)
	evidence := teardownInventoryEvidence{Generation: *q.HostGeneration, QualificationReceiptSHA256: receipt, qualificationNode: ticket.ReservedNodeID, qualificationChallenge: q.OperationID}
	scope := teardownReviewScope{Schema: teardownFixtureSchema(ctx, NewStore(db)), Actor: "admin", NodeID: ticket.ReservedNodeID, GenerationSHA256: q.GenerationSHA256, InstallPlanSHA256: strings.Repeat("b", 64), QualificationChallengeID: q.OperationID, Challenge: strings.Repeat("c", 64), Snapshot: 1, Key: [32]byte{1}}
	pin := teardownEnrollmentPin{Issuer: "admin", TicketID: ticket.ID, NodeID: ticket.ReservedNodeID, TTLSeconds: 60, CSRSHA256: hex.EncodeToString(hash[:]), Certificate: [32]byte{2}, ChallengeID: q.OperationID, ReceiptSHA256: receipt, GenerationSHA256: q.GenerationSHA256, InstallPlanSHA256: scope.InstallPlanSHA256}
	refuse := func(p teardownEnrollmentPin, w enrollment.TicketExpectation, s teardownReviewScope, e teardownInventoryEvidence) {
		t.Helper()
		if got, err := p.enrollmentDigest(ctx, nodes, w, s, &e); err == nil || got != [32]byte{} {
			t.Fatal("unexpected enrollment digest")
		}
	}
	refuse(pin, want, scope, evidence)
	identity, err := nodes.Redeem(ctx, ticket.Token, request)
	must(err)
	block, _ := pem.Decode(identity.CertificatePEM)
	if block == nil {
		t.Fatal("certificate")
	}
	pin.Certificate = sha256.Sum256(block.Bytes)
	initial, err := pin.enrollmentDigest(ctx, nodes, want, scope, &evidence)
	must(err)
	if initial == [32]byte{} {
		t.Fatal("empty digest")
	}
	scope.Installation.Enrollment = initial
	for _, name := range []string{"issuer", "ticket", "pool", "request", "expiry", "ttl", "no CSR", "different signed CSR", "certificate", "node", "plan", "challenge", "relabelled challenge", "foreign lookup", "receipt", "generation"} {
		t.Run(name, func(t *testing.T) {
			p, w, s, e := pin, want, scope, evidence
			switch name {
			case "issuer":
				p.Issuer = "other"
			case "ticket":
				p.TicketID = strings.Repeat("e", 32)
			case "pool":
				w.Pool = "other"
			case "request":
				w.RequestKey = "other"
			case "expiry":
				w.ExpiresAt = w.ExpiresAt.Add(time.Nanosecond)
			case "ttl":
				w.TTL += time.Second
				p.TTLSeconds++
			case "no CSR":
				w.CSRPEM = nil
			case "different signed CSR":
				_, other, err := nodepki.GenerateAgentCSR()
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := nodepki.ParseCSR(other)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(parsed.Raw)
				w.CSRPEM = other
				p.CSRSHA256 = hex.EncodeToString(digest[:])
			case "certificate":
				p.Certificate[0] ^= 1
			case "node":
				s.NodeID = "other"
			case "plan":
				s.InstallPlanSHA256 = strings.Repeat("d", 64)
			case "foreign lookup":
				e.qualificationNode = "other"
			case "relabelled challenge":
				s.QualificationChallengeID = strings.Repeat("d", 32)
				p.ChallengeID = s.QualificationChallengeID
			case "challenge":
				s.QualificationChallengeID = strings.Repeat("d", 32)
			case "receipt":
				e.QualificationReceiptSHA256 = strings.Repeat("d", 64)
			case "generation":
				e.Generation.WorkspaceInode++
			}
			refuse(p, w, s, e)
		})
	}
	want.ExpiresAt = want.ExpiresAt.In(time.FixedZone("elsewhere", 3600))
	again, err := pin.enrollmentDigest(ctx, nodes, want, scope, &evidence)
	must(err)
	if again != initial {
		t.Fatal("same issuance changed")
	}
	must(nodes.Revoke(ctx, "admin", pin.NodeID))
	revoked, err := pin.enrollmentDigest(ctx, nodes, want, scope, &evidence)
	must(err)
	if revoked == initial || revoked == [32]byte{} {
		t.Fatal("revocation not bound")
	}
	_, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'")
	must(err)
	refuse(pin, want, scope, evidence)
}
