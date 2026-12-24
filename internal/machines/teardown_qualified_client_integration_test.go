//go:build integration

package machines

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A historical comparison binds one selected qualification. Even an
// authentic earlier receipt for this same node and epoch cannot replace it.
func TestTeardownQualifiedClient(t *testing.T) {
	db, ctx := machinesDatabase(t)
	n := newEnrolledTeardownNode(t, ctx, db, "")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	csr, err := nodepki.ParseCSR(n.want.CSRPEM)
	must(err)
	status, err := n.nodes.QualificationStatus(ctx, n.cert, strings.Repeat("3", 32))
	must(err)
	if !status.Found || status.Challenge == nil || status.Accepted == nil {
		t.Fatal("missing accepted qualification")
	}
	q, a := status.Challenge, status.Accepted
	want := teardownproof.QualifiedClient{
		NodeID: q.NodeID, ChallengeID: q.ID, GenerationSHA256: q.GenerationSHA256, ReceiptSHA256: a.ReceiptSHA256,
		Certificate: sha256.Sum256(n.cert.Raw), CSR: sha256.Sum256(csr.Raw), RequestKeySHA256: sha256.Sum256([]byte(strings.Repeat("3", 32))), Sequence: 1, Epoch: q.Epoch,
		IssuedMicros: q.IssuedAt.UnixMicro(), ExpiresMicros: q.ExpiresAt.UnixMicro(),
		AcceptedMicros: a.AcceptedAt.UnixMicro(), ValidUntilMicros: a.ValidUntil.UnixMicro(),
	}
	// Reconcile the consumed ticket against the selected SQL receipt outside
	// the read transaction used for each independent client comparison.
	digestFor := func(pin teardownEnrollmentPin) [32]byte {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		must(err)
		defer tx.Rollback()
		generation, receipt, err := teardownQualification(ctx, tx, pin.NodeID, pin.GenerationSHA256, pin.ChallengeID)
		must(err)
		must(tx.Commit())
		evidence := teardownInventoryEvidence{
			qualificationNode: pin.NodeID, qualificationChallenge: pin.ChallengeID,
			Generation: generation, QualificationReceiptSHA256: receipt,
		}
		scope := teardownReviewScope{
			Schema: teardownFixtureSchema(ctx, n.store), Actor: pin.Issuer, NodeID: pin.NodeID,
			GenerationSHA256: pin.GenerationSHA256, QualificationChallengeID: pin.ChallengeID,
			InstallPlanSHA256: pin.InstallPlanSHA256, Challenge: strings.Repeat("c", 64),
			Snapshot: 1, Key: [32]byte{1}, Installation: n.installation,
		}
		digest, err := pin.enrollmentDigest(ctx, n.nodes, n.want, scope, &evidence)
		must(err)
		if digest == [32]byte{} {
			t.Fatal("empty enrollment digest")
		}
		return digest
	}
	original := digestFor(n.pin)
	check := func(t *testing.T, pin teardownEnrollmentPin, client teardownproof.QualifiedClient, enrollment [32]byte, accept bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		err = checkTeardownQualifiedClient(ctx, tx, pin, client, enrollment)
		if accept && err != nil || !accept && !errors.Is(err, ErrConflict) {
			t.Fatalf("expected match %t, got %v", accept, err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	check(t, n.pin, want, original, true)
	for _, name := range []string{"node", "challenge", "generation", "receipt", "certificate", "CSR", "request key", "sequence", "epoch", "issued", "expires", "accepted", "valid until", "ticket", "issuer", "TTL", "relabelled certificate", "relabelled CSR", "missing enrollment", "changed enrollment", "changed install plan"} {
		t.Run(name, func(t *testing.T) {
			c, p, digest := want, n.pin, original
			switch name {
			case "missing enrollment":
				digest = [32]byte{}
			case "changed enrollment":
				digest[0] ^= 1
			case "changed install plan":
				p.InstallPlanSHA256 = strings.Repeat("b", 64)
			case "node":
				c.NodeID = strings.Repeat("1", 32)
			case "challenge":
				c.ChallengeID = strings.Repeat("2", 32)
			case "generation":
				c.GenerationSHA256 = strings.Repeat("3", 64)
			case "receipt":
				c.ReceiptSHA256 = strings.Repeat("4", 64)
			case "certificate":
				c.Certificate[0] ^= 1
			case "CSR":
				c.CSR[0] ^= 1
			case "request key":
				c.RequestKeySHA256 = sha256.Sum256([]byte(strings.Repeat("4", 32)))
			case "sequence":
				c.Sequence++
			case "epoch":
				c.Epoch++
			case "issued":
				c.IssuedMicros--
			case "expires":
				c.ExpiresMicros++
			case "accepted":
				c.AcceptedMicros++
			case "valid until":
				c.ValidUntilMicros++
			case "ticket":
				p.TicketID = strings.Repeat("5", 32)
			case "issuer":
				p.Issuer = "other"
			case "TTL":
				p.TTLSeconds++
			case "relabelled certificate":
				c.Certificate[0] ^= 1
				p.Certificate = c.Certificate
			case "relabelled CSR":
				c.CSR[0] ^= 1
				p.CSRSHA256 = hex.EncodeToString(c.CSR[:])
			}
			check(t, p, c, digest, false)
		})
	}
	// Advance the actual sequence without changing the generation or epoch.
	current, err := n.nodes.Heartbeat(ctx, n.cert, 2, []byte(`{"host_generation_sha256":"`+want.GenerationSHA256+`"}`))
	must(err)
	check(t, n.pin, want, original, false)
	want.Sequence = current.Sequence
	check(t, n.pin, want, original, true)

	// Exercise inconsistent history without committing it. Each statement
	// must change one row so a missing fixture cannot explain a refusal.
	refuseHistory := func(t *testing.T, statement string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		result, err := tx.ExecContext(ctx, statement, q.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rows, err := result.RowsAffected(); err != nil || rows != 1 {
			t.Fatalf("changed %d rows, expected one: %v", rows, err)
		}
		if err := checkTeardownQualifiedClient(ctx, tx, n.pin, want, original); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected conflicting qualification history, got %v", err)
		}
	}
	t.Run("overlapping anchor", func(t *testing.T) {
		refuseHistory(t, `INSERT INTO node_qualification_anchors
 (node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at)
 SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at
 FROM node_qualifications WHERE id=$1`)
	})
	check(t, n.pin, want, original, true)

	// Replace the selected challenge using normal acceptance. No mutation
	// of the old receipt or its historical enrollment is required.
	next, err := n.nodes.Challenge(ctx, n.cert, strings.Repeat("4", 32), want.GenerationSHA256)
	must(err)
	if next.Epoch != want.Epoch || next.ID == want.ChallengeID {
		t.Fatal("expected another challenge in the same epoch")
	}
	// Issuing a renewal does not replace the selected acceptance. Only
	// the subsequent acceptance should displace the historical match.
	check(t, n.pin, want, original, true)
	receipt := n.receipt
	receipt.OperationID = next.ID
	receipt.StartedAt = next.IssuedAt.UTC().Add(time.Millisecond)
	receipt.CompletedAt = receipt.StartedAt.Add(time.Millisecond)
	accepted, err := n.nodes.AcceptQualification(ctx, n.cert, receipt)
	must(err)
	check(t, n.pin, want, original, false)
	t.Run("older selection with newer acceptance", func(t *testing.T) {
		refuseHistory(t, `UPDATE nodes n SET qualification_id=q.id,qualification_valid_until=q.valid_until
 FROM node_qualifications q WHERE q.id=$1 AND n.id=q.node_id AND n.qualification_id<>q.id`)
	})
	pin := n.pin
	pin.ChallengeID, pin.ReceiptSHA256 = next.ID, accepted.ReceiptSHA256
	want.RequestKeySHA256 = sha256.Sum256([]byte(strings.Repeat("4", 32)))
	want.ChallengeID, want.ReceiptSHA256 = pin.ChallengeID, pin.ReceiptSHA256
	want.IssuedMicros, want.ExpiresMicros = next.IssuedAt.UnixMicro(), next.ExpiresAt.UnixMicro()
	want.AcceptedMicros, want.ValidUntilMicros = accepted.AcceptedAt.UnixMicro(), accepted.ValidUntil.UnixMicro()
	check(t, pin, want, original, false)
	renewed := digestFor(pin)
	check(t, pin, want, renewed, true)
	must(n.nodes.Revoke(ctx, "admin", want.NodeID))
	check(t, pin, want, renewed, false)
}
