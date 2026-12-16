//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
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
	scope.Installation = fixtureInstallationPins()
	scope.Installation.Enrollment = initial
	pins := scope.Installation
	local := teardownproof.Installation{NodeID: scope.NodeID, PlanDigest: scope.InstallPlanSHA256,
		PlanFile: hex.EncodeToString(pins.PlanFile[:]), Intent: hex.EncodeToString(pins.Intent[:]),
		Complete: hex.EncodeToString(pins.Complete[:]), DataIdentity: pins.DataIdentity}
	revision := func(context.Context) (teardownReviewScope, error) { return scope, nil }
	observe := func(context.Context, teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		return local, &evidence, nil
	}
	source := pin.installationSource(nodes, want, scope, revision, observe)
	for _, change := range []string{"node", "plan digest", "plan file", "intent", "complete", "DATA", "qualification", "revision", "observer error", "cancelled"} {
		t.Run("second observation "+change, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			calls := 0
			current := scope
			read := func(context.Context) (teardownReviewScope, error) { return current, nil }
			refresh := pin.installationSource(nodes, want, scope, read, func(context.Context, teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
				calls++
				l, e := local, evidence
				if calls == 2 {
					switch change {
					case "node":
						l.NodeID = "other"
					case "plan digest":
						l.PlanDigest = strings.Repeat("a", 64)
					case "plan file":
						l.PlanFile = l.Intent
					case "intent":
						l.Intent = l.Complete
					case "complete":
						l.Complete = l.PlanFile
					case "DATA":
						l.DataIdentity[0] ^= 1
					case "qualification":
						e.QualificationReceiptSHA256 = strings.Repeat("e", 64)
					case "revision":
						current.Snapshot++
					case "observer error":
						return l, &e, ErrConflict
					case "cancelled":
						cancel()
					}
				}
				return l, &e, nil
			})
			if got, err := refresh(c); err != nil || got != scope {
				t.Fatal("initial comparison", err)
			}
			if got, err := refresh(c); err == nil || got != (teardownReviewScope{}) || calls != 2 {
				t.Fatal("stale comparison", calls, err)
			}
		})
	}
	if got, err := source(ctx); err != nil || got != scope {
		t.Fatal("before revocation", err)
	}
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
	if got, err := source(ctx); err == nil || got != (teardownReviewScope{}) {
		t.Fatal("reused comparison after revocation")
	}
	revoked, err := pin.enrollmentDigest(ctx, nodes, want, scope, &evidence)
	must(err)
	if revoked == initial || revoked == [32]byte{} {
		t.Fatal("revocation not bound")
	}
	_, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'")
	must(err)
	refuse(pin, want, scope, evidence)
}
