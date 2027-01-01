//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"os"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Dedicated disposable installation. This process keeps two detached checkpoints
// in memory. Neither the issuer nor the DB may choose the first key or installation.
type ins01AuditSigner struct {
	key                         ed25519.PrivateKey
	installation, public, macID [32]byte
}

func newINS01AuditSigner(completion string) (*ins01AuditSigner, error) {
	if !ins01ExpectedPin(completion) {
		return nil, errINS01Peer
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errINS01Peer
	}
	// This is an independent, non-secret MAC key identifier for the fixture.
	// The product has no per-row MAC writer. Never claim MAC verification.
	s := &ins01AuditSigner{installation: sha256.Sum256(append([]byte("shapebox/ins01-rollback-audit/v1\x00"+completion), nonce[:]...))}
	if _, err := rand.Read(s.macID[:]); err != nil {
		return nil, errINS01Peer
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errINS01Peer
	}
	s.public = [32]byte(pub)
	s.key = key
	return s, nil
}

func (s *ins01AuditSigner) destroy() {
	if s != nil {
		clear(s.key)
		s.key = nil
	}
}

// Use the non-rotating v1 fixture framing. Verify the resulting signature
// with the product verifier before releasing any checkpoint.
func (s *ins01AuditSigner) checkpoint(h ins01AuditSnapshot) (audit.SignedCheckpoint, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize || h.seq < 1 || h.hash == ([32]byte{}) || s.macID == ([32]byte{}) || s.installation == ([32]byte{}) {
		return audit.SignedCheckpoint{}, errINS01Peer
	}
	c := audit.SignedCheckpoint{Seq: h.seq, RowHash: h.hash, CreatedMicros: time.Now().UnixMicro(), KeyID: sha256.Sum256(s.public[:]), MACKeyID: s.macID}
	body := []byte("shapebox/audit-checkpoint/v1\x00")
	for _, field := range [][]byte{s.installation[:], binary.BigEndian.AppendUint64(nil, uint64(c.Seq)), c.RowHash[:],
		binary.BigEndian.AppendUint64(nil, uint64(c.CreatedMicros)), c.KeyID[:], c.MACKeyID[:], nil, nil, nil} {
		body = binary.BigEndian.AppendUint32(body, uint32(len(field)))
		body = append(body, field...)
	}
	c.Signature = [64]byte(ed25519.Sign(s.key, body))
	return c, nil
}

type ins01RollbackAudit struct {
	db           *sql.DB
	guard        *ins01GuestGuard
	scope        ins01AuditScope
	signer       *ins01AuditSigner
	baseline     ins01AuditSnapshot
	initial      audit.SignedCheckpoint
	mu           sync.Mutex
	used, closed bool
}

const ins01ReaderURL = "postgresql:///sbins?host=%2Fvar%2Frun%2Fpostgresql&port=5432&user=sbins_audit&sslmode=disable&connect_timeout=3&application_name=ins01vm_audit"

// The existing coordinator checks p.operatorActive on its runtime login.
// This connection cannot read auth_sessions or any issuer credentials.
func newINS01RollbackAudit(ctx context.Context, p ins01ParentApproval, g *ins01GuestGuard) (*ins01RollbackAudit, error) {
	if !ins01HealthActive(ctx) || g == nil || os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != "peer-rollback-v1" || g.proof(ctx) != nil {
		return nil, errINS01Peer
	}
	e, err := p.checked(p.Actor)
	if err != nil {
		return nil, errINS01Peer
	}
	signer, err := newINS01AuditSigner(p.Completion)
	if err != nil {
		return nil, errINS01Peer
	}
	db, err := sql.Open("pgx", ins01ReaderURL)
	if err != nil {
		signer.destroy()
		return nil, errINS01Peer
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	a := &ins01RollbackAudit{db: db, guard: g, signer: signer, scope: ins01AuditScope{p.Actor, p.Login, e.Node, e.Generation, e.Fingerprint}}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	a.baseline, err = a.snapshot(step, nil)
	if err == nil {
		a.initial, err = signer.checkpoint(a.baseline)
	}
	if err != nil || !a.covered(step, []audit.SignedCheckpoint{a.initial}) {
		a.close()
		return nil, errINS01Peer
	}
	return a, nil
}

func (a *ins01RollbackAudit) covered(ctx context.Context, cs []audit.SignedCheckpoint) bool {
	review, err := audit.VerifyCheckpoints(ctx, a.db, a.signer.installation, a.signer.public, cs)
	return err == nil && review.LastSignedSeq == cs[len(cs)-1].Seq && review.UnsignedEvents >= 0 && ins01HealthActive(ctx) && a.guard.proof(ctx) == nil
}

// Called once after the child has exited. This selects the two events, never
// the operator archive. Settlement must use CheckRollbackConfirmation with
// the independently reopened, authenticated operator response.
func (a *ins01RollbackAudit) pins(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration) (audit.RollbackAuditPins, error) {
	var zero audit.RollbackAuditPins
	if a == nil {
		return zero, errINS01Peer
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.used {
		return zero, errINS01Peer
	}
	a.used = true
	defer a.signer.destroy()
	if !ins01HealthActive(ctx) || !a.scope.matches(r) || a.guard == nil || a.guard.proof(ctx) != nil {
		return zero, errINS01Peer
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := a.snapshot(step, &r)
	if err != nil || !h.extends(a.baseline) {
		return zero, errINS01Peer
	}
	last, err := a.signer.checkpoint(h)
	if err != nil || last.CreatedMicros < a.initial.CreatedMicros {
		return zero, errINS01Peer
	}
	cs := []audit.SignedCheckpoint{a.initial, last}
	if !a.covered(step, cs) {
		return zero, errINS01Peer
	}
	return audit.RollbackAuditPins{Installation: a.signer.installation, FirstKey: a.signer.public, Checkpoints: cs,
		Actor: a.scope.actor, Session: h.session, Registration: h.register, Confirmation: h.confirm}, nil
}

func (a *ins01RollbackAudit) close() error {
	if a == nil {
		return errINS01Peer
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errINS01Peer
	}
	a.closed = true
	a.signer.destroy()
	if a.db == nil || a.db.Close() != nil {
		return errINS01Peer
	}
	return nil
}
