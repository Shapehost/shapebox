//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

type enrolledTeardownNode struct {
	installation teardownInstallationPins
	directory    *enrolledDirectory
	store        *Store
	nodes        *enrollment.Store
	cert         *x509.Certificate
	template     Template
	receipt      hostruntime.Receipt
	want         enrollment.TicketExpectation
	pin          teardownEnrollmentPin
}

// Use the certificate returned by redemption for every node call. The guest
// and qualification observations are synthetic, but the audit prefix and
// lifecycle rows are all written by the ordinary stores.
func newEnrolledTeardownNode(t *testing.T, ctx context.Context, db *sql.DB, child string) enrolledTeardownNode {
	t.Helper()
	return newEnrolledTeardownNodeWithPins(t, ctx, db, func(nodeID string) (*enrolledDirectory, teardownInstallationPins, string) {
		if child != "" {
			return openEnrolledDirectory(t, child, nodeID)
		}
		return nil, fixtureInstallationPins(), strings.Repeat("a", 64)
	})
}

func newEnrolledTeardownNodeWithPins(t *testing.T, ctx context.Context, db *sql.DB, bind func(string) (*enrolledDirectory, teardownInstallationPins, string)) enrolledTeardownNode {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true),('operator','operator@example.test','unused',false)`)
	must(err)
	_, err = db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Teardown')`, execProject)
	must(err)
	_, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, execProject)
	must(err)
	ca, key, err := nodepki.GenerateCA()
	must(err)
	issuer, err := nodepki.NewIssuer(ca, key)
	must(err)
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(ctx, "admin", "lab", "teardown-fixture", time.Minute)
	must(err)
	// Bind the original installation while the ticket is still outstanding.
	// No later observation can supply or replace these pins.
	directory, installation, plan := bind(ticket.ReservedNodeID)
	_, request, err := nodepki.GenerateAgentCSR()
	must(err)
	want := enrollment.TicketExpectation{TicketID: ticket.ID, ReservedNodeID: ticket.ReservedNodeID, Pool: ticket.Pool, RequestKey: "teardown-fixture", TTL: time.Minute, ExpiresAt: ticket.ExpiresAt, CSRPEM: request}
	csr, err := nodepki.ParseCSR(request)
	must(err)
	hash := sha256.Sum256(csr.Raw)
	identity, err := nodes.Redeem(ctx, ticket.Token, request)
	must(err)
	block, _ := pem.Decode(identity.CertificatePEM)
	if block == nil {
		t.Fatal("missing certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	must(err)
	if directory != nil {
		directory.enrolled()
		// Wait for the first locked comparison before qualification.
		directory.observe()
	}
	r := restartReceiptFixture(t)
	r.HostGeneration.Artifacts.Initrd = strings.Repeat("9", 64)
	sealRestartReceipt(t, &r)
	policy, err := nodes.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("2", 32), *r.HostGeneration.Artifacts)
	must(err)
	_, err = nodes.Heartbeat(ctx, cert, 1, []byte(`{"host_generation_sha256":"`+r.GenerationSHA256+`"}`))
	must(err)
	q, err := nodes.Challenge(ctx, cert, strings.Repeat("3", 32), r.GenerationSHA256)
	must(err)
	r.OperationID = q.ID
	r.StartedAt = q.IssuedAt.UTC().Add(time.Millisecond)
	r.CompletedAt = r.StartedAt.Add(time.Millisecond)
	accepted, err := nodes.AcceptQualification(ctx, cert, r)
	must(err)
	_, digest := sealRestartReceipt(t, &r)
	if accepted.ReceiptSHA256 != digest {
		t.Fatal("qualification receipt digest")
	}
	s := NewStore(db)
	auditSigner(t, s)
	must(s.ConfigureCapacity(ctx, "admin", ticket.ReservedNodeID, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}))
	must(s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 4, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}))
	pin := teardownEnrollmentPin{Issuer: "admin", TicketID: ticket.ID, NodeID: ticket.ReservedNodeID, TTLSeconds: 60, CSRSHA256: hex.EncodeToString(hash[:]), Certificate: sha256.Sum256(cert.Raw), ChallengeID: q.ID, ReceiptSHA256: digest, GenerationSHA256: r.GenerationSHA256, InstallPlanSHA256: plan}
	return enrolledTeardownNode{installation: installation, directory: directory, store: s, nodes: nodes, cert: cert, template: admissionTemplate(t, s, ctx, policy.ID), receipt: r, want: want, pin: pin}
}

// Exercise the private source both before and after the authorization append.
// Only the test supplies local installation observations and witness custody.
func checkEnrolledHandoff(t *testing.T, n enrolledTeardownNode, pool *sql.DB, scope teardownReviewScope, key ed25519.PrivateKey, paired, retain bool) {
	directory := n.directory
	t.Helper()
	ctx := t.Context()
	s, reader := n.store, NewStore(pool)
	authority, tip, _ := testAssignmentAuthority(t, s.db, pool, ctx, scope)
	p, approve := testExportApprovals(t, s.db, scope, tip)
	pins := scope.Installation
	local := teardownproof.Installation{NodeID: n.pin.NodeID, PlanDigest: n.pin.InstallPlanSHA256, PlanFile: hex.EncodeToString(pins.PlanFile[:]), Intent: hex.EncodeToString(pins.Intent[:]), Complete: hex.EncodeToString(pins.Complete[:]), DataIdentity: pins.DataIdentity}
	var candidate teardownAssignmentReview
	var approved *approvedTeardownExport
	var retainedApprovals [2][]byte
	var retainedHead teardownAssignmentAnchor
	var retainedRows []audit.Row
	var retainedEnrollment [32]byte
	matched, refused := 0, 0
	before, after := 0, 0
	revision := func(context.Context) (teardownReviewScope, error) { return scope, nil }
	observe := func(ctx context.Context, expected teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		t.Helper()
		head, err := authority.current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := pool.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, tip.Seq, tip.Hash)
		if err != nil {
			t.Fatal(err)
		}
		var records teardownAssignmentRecords
		if !paired {
			records, err = readAssignmentPreimages(ctx, tx, scope.NodeID, rows)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var successor *approvedTeardownExport
		if head == tip {
			if after > 0 {
				t.Fatal("predecessor after successor")
			}
			before++
		} else {
			if approved == nil || !approved.matches(rows) {
				t.Fatal("unapproved successor")
			}
			successor = approved
			after++
		}
		e, err := s.teardownEvidenceAt(ctx, expected, head, successor)
		if err != nil {
			t.Fatal(err)
		}
		if paired {
			if !n.pin.matchesColdPairs(head, rows, e) {
				t.Fatal("cold history mismatch")
			}
		} else {
			verified, err := authority.verify(ctx, rows, records)
			if err != nil || verified.Anchor != head || e.Paired != nil || !n.pin.matchesAssignments(verified, rows, records) || !e.matchesAssignments(expected, verified) {
				t.Fatal("ordinary history mismatch", err)
			}
			if head == tip {
				candidate.head = verified
			}
		}
		again, err := authority.current(ctx)
		if err != nil || again != head {
			t.Fatal("unstable history", err)
		}
		observed := local
		if directory != nil {
			observed = directory.observe()
		}
		// Verify the exact historic disclosure independently of the live
		// refresh. Even a valid audit successor cannot replace a fresh
		// observation under the Linux child's original DATA lock.
		if successor != nil {
			enrollment, err := n.pin.enrollmentDigest(ctx, n.nodes, n.want, expected, e)
			if err != nil {
				t.Fatal(err)
			}
			if p.matchesRetainedExport(ctx, observed, enrollment, head, candidate, retainedApprovals, rows) {
				matched++
				if retain {
					retainedHead, retainedRows, retainedEnrollment = head, rows, enrollment
				}
			} else {
				refused++
			}
		}
		return observed, e, nil
	}
	source := n.pin.installationSource(n.nodes, n.want, scope, revision, observe)
	sign := func(_ context.Context, b []byte) ([]byte, error) {
		candidate.inventory = teardownSignedReview{Body: bytes.Clone(b), Signature: ed25519.Sign(key, b)}
		return bytes.Clone(candidate.inventory.Signature), nil
	}
	authorize := func(ctx context.Context, statement []byte) ([2][]byte, error) {
		signatures, err := approve(ctx, statement)
		if err != nil || approved != nil {
			t.Fatal("approval", err)
		}
		retainedApprovals = [2][]byte{bytes.Clone(signatures[0]), bytes.Clone(signatures[1])}
		approved, err = p.verify(candidate, signatures)
		if err != nil {
			t.Fatal("review statement", err)
		}
		return signatures, nil
	}
	var released teardownSignedReview
	var refresh func(teardownReviewSigner, [32]byte) ([]byte, error)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	if paired {
		inv, err := s.reviewTeardownJournal(ctx, source, sign, time.Now)
		if err != nil || inv == nil {
			t.Fatal("paired review", err)
		}
		result, state, err := s.releaseTeardownPairsWithRefresh(ctx, reader, authority, p, source, *inv, authorize)
		if err != nil || result == nil {
			t.Fatal("paired handoff", err)
		}
		released = *result
		if state == nil {
			t.Fatal("missing paired revalidation")
		}
		refresh = func(sign teardownReviewSigner, nonce [32]byte) ([]byte, error) {
			got, sig, err := state.answer(ctx, s, reader, authority, source, [32]byte(public), sign, nonce)
			if err == nil && got != state.expected || err != nil && got != (teardownproof.PairedRevalidation{}) {
				t.Fatal("unexpected paired observation")
			}
			return sig, err
		}
	} else {
		result, err := s.reviewAndReleaseTeardownAssignments(ctx, reader, authority, p, source, sign, authorize)
		if err != nil || result == nil {
			t.Fatal("ordinary handoff", err)
		}
		released = result.inventory
		refresh = func(sign teardownReviewSigner, nonce [32]byte) ([]byte, error) {
			got, sig, err := result.revalidation.answer(ctx, s, reader, authority, source, [32]byte(public), sign, nonce)
			if err == nil && got != result.revalidation.expected || err != nil && got != (teardownproof.Revalidation{}) {
				t.Fatal("unexpected ordinary observation")
			}
			return sig, err
		}
	}
	if approved == nil || before < 2 || after < 1 || !bytes.Equal(released.Body, candidate.inventory.Body) || !bytes.Equal(released.Signature, candidate.inventory.Signature) {
		t.Fatal("incomplete handoff", before, after)
	}
	authority.Retained = tip
	calls := 0
	signRefresh := func(_ context.Context, b []byte) ([]byte, error) {
		calls++
		sig := ed25519.Sign(private, b)
		if calls == 2 {
			if directory != nil {
				directory.drift()
			} else {
				local.DataIdentity[0] ^= 1
			}
		}
		return sig, nil
	}
	if sig, err := refresh(signRefresh, [32]byte{1}); err != nil || len(sig) != ed25519.SignatureSize || calls != 1 {
		t.Fatal("stable refresh", err)
	}
	if refused != 0 || matched != after || matched == 0 {
		t.Fatal("stable historical disclosure rejected", matched, refused, after)
	}
	if retain {
		// The isolated child supplies its original verified journal pins
		// before opening a second locked comparison. The control-plane
		// evidence came from the preceding enrolled handoff, never the child.
		reads := 0
		directory.retain(func(original teardownproof.RetainedRequest) teardownproof.RetainedDisclosureCheck {
			pins := []retainedDisclosurePin{{plan: original.PlanSHA256, receipt: original.ReceiptSHA256, export: p, successor: retainedHead}}
			return fixtureDisclosureReviewer(t, pins, func(ctx context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
				if index != 0 || ctx.Err() != nil {
					t.Fatal("wrong retained record")
				}
				reads++
				return candidate, retainedApprovals, retainedEnrollment, retainedRows, nil
			})
		})
		if reads != 1 || calls != 1 {
			t.Fatal("unexpected disclosure read or new signature", reads, calls)
		}
		t.Logf("locked fixture receipt matched enrolled disclosure (paired=%t)", paired)
	} else {
		if sig, err := refresh(signRefresh, [32]byte{2}); err == nil || sig != nil || calls != 2 {
			t.Fatal("signed across DATA change")
		}
		if refused == 0 {
			t.Fatal("missing historical refusal during DATA change")
		}
		prior := refused
		if sig, err := refresh(signRefresh, [32]byte{3}); err == nil || sig != nil || calls != 2 {
			t.Fatal("reused old directory after handoff")
		}
		if matched == 0 || refused <= prior || matched+refused != after {
			t.Fatal("missing historical disclosure comparison", matched, refused, after)
		}
		t.Logf("historical disclosure verified before directory drift and rejected after drift (paired=%t)", paired)
	}
	var exports int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&exports); err != nil || exports != 1 {
		t.Fatal("unexpected export count", exports, err)
	}
}
