//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"reflect"
	"sync"
)

// The original observer has just verified both executables and observed
// the append. Pin a separate read before the writer releases any lock.
// There is no constructor from the interrupted installation on reentry.
func (t *ins01StagedTarget) rememberStaged(ctx context.Context, b ins01StageBoundary, key ed25519.PrivateKey) bool {
	return t.rememberPrefix(ctx, b, key, "staged")
}

func (t *ins01StagedTarget) rememberPrefix(ctx context.Context, b ins01StageBoundary, key ed25519.PrivateKey, stage string) bool {
	if ctx == nil || t == nil || t.gate.writer == nil || b.claim == nil || b.source.data == nil || b.originals == nil {
		return false
	}
	g, c := &t.gate, b.claim
	w, m := g.writer, g.mirror.Load()
	check, _ := ctx.Value(ins01StagedNonceKey{}).(ins01StagedNonce)
	if check == nil || !g.active(c) || g.reviewed.Load() || g.reader.Load() != nil ||
		w.target != t || w.result.Load() != nil || m.files != b.files || m.after.Load() == nil {
		return false
	}
	s, data, o := c.transport.scope, b.source.data, w.observer
	prefix := t.readbackPrefix(m)
	if prefix.stage != stage || !prefix.held(ctx, t, m) || !m.decision.verifies(s, b.proof, t.permit) ||
		!g.observedFiles(ctx, data, m, s, c.transport.review.proposal.Plan, t.releases, prefix) ||
		len(o.historical) == 0 || len(o.historical) > 128<<10 || !b.originals(ctx) {
		return false
	}
	// The owner uses its pinned forms and recovery directory. The new
	// snapshot also opens the exact backup parent, absent from the mirror.
	d := writerPrefixReadback{stage: prefix.stage, owner: s.intent.key}
	view, err := d.snapshot(ctx, data, w.roots, s, w.reader.dir, false)
	expected := *prefix.journal
	expected.stamps = maps.Clone(expected.stamps)
	expected.stamps[data.Name()+"/"+upgradeBackupRootName] = m.files.parent
	if err != nil || !reflect.DeepEqual(view.journal, &expected) || !reflect.DeepEqual(view.forms, m.files.forms) ||
		view.releases != o.files.releases || view.archive != w.retained || !b.originals(ctx) ||
		!g.active(c) || !c.held() || g.guard(data) != nil || !prefix.held(ctx, t, m) || upgradeReviewExpired(ctx) {
		return false
	}
	digest := view.digest(d.stage, c.slot, w.record.Admission, o.historical, m.base.root)
	d.fetch = ins01StagedReply(d.owner, key, digest, func(step context.Context, role byte, nonce [32]byte) bool {
		return g.reviewed.Load() && g.reader.Load() == nil && !w.failed.Load() && !w.confirmed &&
			g.mirror.Load() == m && w.result.Load() == m.files && prefix.held(step, t, m) &&
			check(step, role, nonce) && prefix.held(step, t, m)
	})
	return d.fetch != nil && g.reader.CompareAndSwap(nil, &d)
}

// Borrow only the guest owner's existing ephemeral key. The owner clears
// it when compareOwner returns. Neither request can choose a digest.
// A failed request spends the pair, including a rejected second nonce.
func ins01StagedReply(owner [32]byte, key ed25519.PrivateKey, digest string, check ins01StagedNonce) func(context.Context, writerPrefixChallenge) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || owner == ([32]byte{}) || owner == ([32]byte{1}) ||
		[32]byte(key.Public().(ed25519.PublicKey)) != owner || !validHash(digest) || digest == hash(nil) || check == nil {
		return nil
	}
	var mu sync.Mutex
	var previous [32]byte
	spent := false
	return func(ctx context.Context, q writerPrefixChallenge) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if spent {
			return nil, ErrRecoveryRequired
		}
		spent = true
		role := byte('p')
		if previous != ([32]byte{}) {
			role = 'q'
		}
		if upgradeReviewExpired(ctx) || q.previous != previous || q.nonce == ([32]byte{}) || q.nonce == previous ||
			!check(ctx, role, q.nonce) || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		sig := ed25519.Sign(key, q.message(digest))
		if upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		if role == 'p' {
			previous, spent = q.nonce, false
		}
		return sig, nil
	}
}
