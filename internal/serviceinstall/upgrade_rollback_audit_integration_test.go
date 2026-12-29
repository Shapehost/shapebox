//go:build integration && (linux || darwin)

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

func TestRollbackConfirmationAuditReview(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0)
	must(err)
	public, key, err := ed25519.GenerateKey(nil)
	must(err)
	p := audit.RollbackAuditPins{
		Installation: sha256.Sum256([]byte("independent installation")), FirstKey: [32]byte(public),
		Actor: strings.Repeat("a", 32), Session: strings.Repeat("b", 32),
	}
	// Independently frame the fixture's detached, non-rotating checkpoint.
	checkpoint := func() audit.SignedCheckpoint {
		t.Helper()
		h := audit.SignedCheckpoint{KeyID: sha256.Sum256(public), MACKeyID: sha256.Sum256([]byte("test mac id"))}
		var row []byte
		must(f.Owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&h.Seq, &row))
		h.RowHash, h.CreatedMicros = [32]byte(row), time.Now().UnixMicro()
		body := []byte("shapebox/audit-checkpoint/v1\x00")
		for _, field := range [][]byte{p.Installation[:], binary.BigEndian.AppendUint64(nil, uint64(h.Seq)), row,
			binary.BigEndian.AppendUint64(nil, uint64(h.CreatedMicros)), h.KeyID[:], h.MACKeyID[:], nil, nil, nil} {
			body = binary.BigEndian.AppendUint32(body, uint32(len(field)))
			body = append(body, field...)
		}
		h.Signature = [64]byte(ed25519.Sign(key, body))
		return h
	}
	var now time.Time
	must(f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now))
	now = now.UTC().Truncate(time.Second)
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("c", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 2,
		Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
		Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("previous")),
			PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("grant"))},
		IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("rollback")),
		Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
	}
	event := func(action, digest string) string {
		t.Helper()
		e := audit.Admin(p.Actor, "node.upgrade.heartbeat."+action, audit.OutcomeSucceeded).Target("", r.Node).Authn(audit.AuthnSession, p.Session).
			With("direction", "rollback", "authorization_sha256", r.Binding.AuthorizationSHA256, "plan_sha256", r.Binding.PlanSHA256, "generation_sha256", r.Generation)
		if digest != "" {
			e = e.With("confirmation_sha256", digest)
		}
		tx, err := f.Runtime.BeginTx(ctx, nil)
		must(err)
		must(audit.Recorder{Schema: f.Schema}.RecordAndCommit(ctx, tx, e))
		var id string
		must(f.Owner.QueryRowContext(ctx, "SELECT event_id FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&id))
		return id
	}
	// A preceding registration can have identical public details. Its
	// event ID cannot be substituted for the one that armed this slot.
	previous := event("register", "")
	p.Registration = event("register", "")
	first := checkpoint()
	c := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: strings.Repeat("d", 32)}
	must(f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&c.AcceptedAt))
	c.AcceptedAt = c.AcceptedAt.UTC()
	raw, ok := c.OperatorArchive()
	if !ok {
		t.Fatal("invalid confirmation fixture")
	}
	p.Confirmation = event("confirm", hash(raw))
	second := checkpoint()
	p.Checkpoints = []audit.SignedCheckpoint{first, second}
	// An unrelated unsigned tail may follow the covered event. Its chain
	// still has to verify through the live head.
	event("register", "")
	if err := p.CheckRollbackConfirmation(ctx, f.Runtime, c); !errors.Is(err, audit.ErrWriterRole) {
		t.Fatal("audit writer admitted", err)
	}
	exec := func(statement string) {
		t.Helper()
		_, err := f.Owner.ExecContext(ctx, statement)
		must(err)
	}
	exec("REVOKE INSERT ON audit_events FROM " + f.RuntimeRole)
	exec("REVOKE UPDATE ON audit_chain_head FROM " + f.RuntimeRole)

	root := t.TempDir()
	must(os.Chmod(root, 0700))
	dir, err := os.Open(root)
	must(err)
	defer dir.Close()
	var pin string
	archive := OperatorConfirmationArchive{Directory: dir, Node: r.Node, Plan: r.Binding.PlanSHA256,
		Publish: func(_ context.Context, d string) error { pin = d; return nil },
		Current: func(context.Context) (string, error) { return pin, nil }}
	must(archive.Retain(ctx, c))
	s := rollbackSnapshotSigner{operator: archive.Load}
	s.prior.catalog.NodeID = r.Node
	ready, err := s.withRollbackAudit(ctx, f.Runtime, p, c)
	if err != nil || ready.audited != c || s.audited != (upgradegrant.RollbackHeartbeatConfirmation{}) {
		t.Fatal("failed to bind independently retained confirmation", err)
	}
	evidence := rollbackWitnessEvidence{confirmation: c}
	evidence.window.invocation = c.Invocation
	head := upgradeIssuerHead{SHA256: r.IssuerHeadSHA256}
	if !ready.confirmsHistory(ctx, false, head, evidence) || s.confirmsHistory(ctx, false, head, evidence) ||
		!s.confirms(ctx, false, head, evidence) {
		t.Fatal("history review must require audit coverage outside the live exchange")
	}
	retainedPin := pin
	pin = hash([]byte("changed archive"))
	if ready.confirmsHistory(ctx, false, head, evidence) {
		t.Fatal("a prior audit review substituted for a fresh archive read")
	}
	pin = retainedPin
	refuse := func(step context.Context, db *sql.DB, candidate rollbackSnapshotSigner, pins audit.RollbackAuditPins, got upgradegrant.RollbackHeartbeatConfirmation) {
		t.Helper()
		if result, err := candidate.withRollbackAudit(step, db, pins, got); err != ErrRecoveryRequired ||
			result.audited != (upgradegrant.RollbackHeartbeatConfirmation{}) || result.operator != nil {
			t.Fatal("released a signer without matching evidence")
		}
	}
	for _, name := range []string{"writer", "actor", "session", "missing", "swapped", "superseded", "unsigned", "wrong_install", "bad_signature", "time", "invocation", "sequence", "archive", "cancel", "reuse"} {
		t.Run(name, func(t *testing.T) {
			step, cancel := context.WithCancel(ctx)
			defer cancel()
			q, changed, signer, db := p, c, s, f.Runtime
			q.Checkpoints = []audit.SignedCheckpoint{first, second}
			switch name {
			case "writer":
				db = f.Owner
			case "actor":
				q.Actor = p.Session
			case "session":
				q.Session = p.Actor
			case "missing":
				q.Confirmation = strings.Repeat("e", 32)
			case "swapped":
				q.Registration, q.Confirmation = p.Confirmation, p.Registration
			case "superseded":
				q.Registration = previous
			case "unsigned":
				q.Checkpoints = q.Checkpoints[:1]
			case "wrong_install":
				q.Installation[0]++
			case "bad_signature":
				q.Checkpoints[0].Signature[0]++
			case "time":
				changed.AcceptedAt = changed.AcceptedAt.Add(time.Microsecond)
			case "invocation":
				changed.Invocation = strings.Repeat("e", 32)
			case "sequence":
				changed.Registration.Sequence++
			case "archive":
				signer.operator = func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					other := c
					other.Registration.Sequence++
					return other, nil
				}
			case "cancel":
				cancel()
			case "reuse":
				signer = ready
			}
			if name != "archive" && name != "reuse" && q.CheckRollbackConfirmation(step, db, changed) == nil {
				t.Fatal("audit comparison accepted mismatched evidence")
			}
			refuse(step, db, signer, q, changed)
		})
	}
	// Simulate damaged history in this fixture's disposable database.
	exec("ALTER TABLE audit_events DISABLE TRIGGER USER")
	exec("UPDATE audit_events SET request_id='changed' WHERE seq=(SELECT max(seq) FROM audit_events)")
	if err := p.CheckRollbackConfirmation(ctx, f.Runtime, c); !errors.Is(err, audit.ErrBrokenChain) {
		t.Fatal("ignored damage after the covered confirmation", err)
	}
	refuse(ctx, f.Runtime, s, p, c)
}
