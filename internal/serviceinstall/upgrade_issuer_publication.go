package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// Private offline projection. Provision both stores independently, with
// linearizable committed reads and atomic, durable compare-and-append.
// Only the history store receives the canonical row. Its commit must also
// enforce all issuer transaction requirements. No initialization or reset.
type upgradeIssuerPublication struct {
	prior      upgradeIssuerStatement
	trust      string
	checkpoint func(context.Context) (upgradeIssuerStatement, error)
	history    func(context.Context) (upgradeIssuerStatement, []string, error)
	reserve    func(context.Context, upgradeIssuerStatement, upgradeIssuerStatement) error
	commit     func(context.Context, upgradeIssuerStatement, string) error
	key        [ed25519.PublicKeySize]byte
	sign       func(context.Context, []byte) ([]byte, error)
}

func (p upgradeIssuerPublication) scoped(s upgradeIssuerStatement) bool {
	return s.NodeID == p.prior.NodeID && s.Installation == p.prior.Installation && s.Trust == p.prior.Trust
}

func (p upgradeIssuerPublication) verify(ctx context.Context, s upgradeIssuerStatement, rows []string) bool {
	prior := p.prior
	// The publisher checks issuance only. Journal use is checked independently
	// by the responder and is never inferred from the absence of a grant.
	return !upgradeReviewExpired(ctx) && p.scoped(s) && len(p.trust) <= maxJSON && hash([]byte(p.trust)) == prior.Trust &&
		verifyUpgradeIssuerHistory(prior.NodeID, prior.Installation, []byte(p.trust), upgradeIssuerHead{prior.Count, prior.Head}, upgradeIssuerHead{s.Count, s.Head}, rows, upgradeConsumption{}) == nil && !upgradeReviewExpired(ctx)
}

func (p upgradeIssuerPublication) retained(ctx context.Context) upgradeIssuerStatement {
	if !upgradeReviewExpired(ctx) && p.checkpoint != nil {
		if s, err := p.checkpoint(ctx); err == nil && p.scoped(s) && !upgradeReviewExpired(ctx) {
			return s
		}
	}
	return upgradeIssuerStatement{}
}

func (p upgradeIssuerPublication) committed(ctx context.Context) upgradeIssuerStatement {
	if !upgradeReviewExpired(ctx) && p.history != nil {
		if s, rows, err := p.history(ctx); err == nil && p.verify(ctx, s, rows) {
			return s
		}
	}
	return upgradeIssuerStatement{}
}

func (p upgradeIssuerPublication) agreed(ctx context.Context) upgradeIssuerStatement {
	first := p.retained(ctx)
	if first != (upgradeIssuerStatement{}) && p.committed(ctx) == first && p.retained(ctx) == first {
		return first
	}
	return upgradeIssuerStatement{}
}

// next must be an independently reviewed candidate, never a head derived
// from a store by the publisher. An unresolved reservation blocks all other
// successors. Recovery requires the original row, including request metadata.
func (p upgradeIssuerPublication) publish(ctx context.Context, next upgradeIssuerStatement, rows []string) error {
	if upgradeReviewExpired(ctx) || p.reserve == nil || p.commit == nil || len(rows) == 0 || next.Count != p.prior.Count+1 {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !p.verify(ctx, next, rows) {
		return ErrRecoveryRequired
	}
	row := rows[len(rows)-1]
	current := p.committed(ctx)
	retained := p.retained(ctx)
	if current == p.prior {
		if retained == p.prior {
			if upgradeReviewExpired(ctx) || p.reserve(ctx, p.prior, next) != nil {
				return ErrRecoveryRequired
			}
			retained = p.retained(ctx)
		}
		if retained != next || upgradeReviewExpired(ctx) || p.commit(ctx, p.prior, row) != nil {
			return ErrRecoveryRequired
		}
	} else if current != next || retained != next {
		return ErrRecoveryRequired
	}
	if p.agreed(ctx) != next {
		return ErrRecoveryRequired
	}
	return nil
}

// The responder independently enforces checkpoint key separation. Neither
// the request nor the signer can select the head returned by this callback.
func (p upgradeIssuerPublication) reply(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
	var zero upgradeIssuerHead
	if upgradeReviewExpired(ctx) || p.sign == nil || p.key == [32]byte{} || p.key == [32]byte{1} || node != p.prior.NodeID || install != p.prior.Installation || nonce == [32]byte{} {
		return zero, nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	first := p.agreed(ctx)
	if first == (upgradeIssuerStatement{}) {
		return zero, nil, ErrRecoveryRequired
	}
	body, err := json.Marshal(first)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	msg := append([]byte(upgradeIssuerCheckpointDomain), nonce[:]...)
	msg = append(msg, body...)
	sig, err := p.sign(ctx, bytes.Clone(msg))
	if err != nil || len(sig) != ed25519.SignatureSize || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(p.key[:], msg, sig) || p.agreed(ctx) != first || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	return upgradeIssuerHead{first.Count, first.Head}, sig, nil
}
