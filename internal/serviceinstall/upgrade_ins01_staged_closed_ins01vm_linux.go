//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// Borrow the adopted descriptors only. The binding is their sole closer.
// In particular, do not retain the publisher's freezePrefix.data for use
// under the independently reacquired owner and DATA locks.
type ins01ClosedPin struct {
	binding        *ins01StopBinding
	watch          *ins01StopWatch
	claim          *writerJournalClaim
	agent          stoppedAgent
	files          [3]*os.File
	stopped        stoppedUpgradeUnits
	staged, closed *upgradeJournalSnapshot
	identity       observerIdentity
	at             time.Time
	digest         string
	message        []byte
	permit         []byte
}

func (p *ins01ClosedPin) decision(key [ed25519.PublicKeySize]byte) bool {
	return p != nil && p.watch != nil && p.watch.dispatchDigest == hash(p.message) &&
		p.watch.signed(key, p.message, p.permit)
}

// Keep the original poll descriptors, lock and identity pinned across
// each boundary. The receipt's existing protected callbacks independently
// observe the stopped services, cgroups, mount, worker and fleet.
func (p *ins01ClosedPin) held(ctx context.Context, t *ins01StagedTarget, m *ins01StageMirror) bool {
	if p == nil || p.binding == nil || p.watch == nil || p.watch.window == nil || p.claim == nil || p.staged == nil || p.closed == nil ||
		t == nil || t.gate.writer == nil || m == nil || m.claim != p.claim || m.after.Load() != p.staged ||
		m.closed.Load() != p.closed || ctx == nil || upgradeReviewExpired(ctx) {
		return false
	}
	x, w, v, o := p.binding, p.watch, p.claim.transport, t.gate.writer.observer
	end, ok := ctx.Deadline()
	limit, bounded := w.window.Deadline()
	if !ok || !bounded || end.After(limit) || reviewedINS01Stop(ctx) != x || ctx.Value(ins01StopWatchKey{}) != w ||
		x.self != x || x.request == nil || x.receipt.OwnerReview == nil || x.watch != w || x.writer != t.gate.writer ||
		x.claim != p.claim || !x.handed || !x.adopted() || w.self != w || w.closing.Load() ||
		x.agent != p.agent || x.confirmed != p.stopped || w.window.Done() != v.lost ||
		upgradeReviewExpired(x.request) || upgradeReviewExpired(x.receipt.OwnerReview) ||
		o == nil || !o.admissionClosed.Load() || o.identity != p.identity || o.previous != p.digest ||
		len(o.times) != 3 || o.times[0] != t.proof.IntentTime || o.times[1] != t.at || o.times[2] != p.at ||
		o.last != p.at || p.at.Before(t.at) || !p.at.Before(v.scope.forward) || !time.Now().Before(v.scope.forward) ||
		v.key != v.scope.intent.key || !p.decision(v.key) || !w.confirmedStop(t.proof.Installed, p.stopped) {
		return false
	}
	id := p.agent.identity
	var st unix.Stat_t
	return id.state != nil && id.file != nil && p.agent.lock.held != nil &&
		p.files == ([3]*os.File{id.state, id.file, p.agent.lock.held}) &&
		unix.Fstat(int(id.file.Fd()), &st) == nil && st.Nlink == 1 && interruptedStamp(st) == id.fileStamp &&
		p.identity == (observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}) &&
		id.fileStamp == x.identity && id.stateStamp == w.parent && w.check(ins01StopWatching) &&
		x.processes(true) && x.agent.intact() && w.check(ins01StopWatching)
}

// Called synchronously after the admission_closed clock and before
// result.Store. Failure consumes the stop and cannot fall back to staged.
func (t *ins01StagedTarget) rememberClosed(ctx context.Context, b ins01StageBoundary, key ed25519.PrivateKey, closed *ins01ClosedAdmission) (ok bool) {
	if t == nil || t.gate.writer == nil {
		return false
	}
	g := &t.gate
	defer func() {
		if !ok {
			g.writer.failed.Store(true)
		}
	}()
	if ctx == nil || upgradeReviewExpired(ctx) || t.closedReadback != nil || g.reviewed.Load() || g.reader.Load() != nil ||
		closed == nil || closed.prefix == nil || closed.prefix.journal == nil || b.claim == nil || b.source.data == nil ||
		b.roots == nil || b.roots.data != b.source.data || b.stage == nil || b.stage.data != b.source.data ||
		b.originals == nil || b.files == nil || b.backups == nil || !g.active(b.claim) {
		return false
	}
	x, _ := reviewedINS01Stop(ctx).(*ins01StopBinding)
	m, v, data := g.mirror.Load(), b.claim.transport, b.source.data
	if x == nil || x.self != x || x.writer != g.writer || x.claim != b.claim || x.watch == nil || !x.adopted() ||
		!x.handed || x.confirmed != closed.stopped || m == nil || m.base == nil || m.files != b.files ||
		m.closed.Load() != closed.prefix.journal || closed.prefix.root != m.base.root || closed.prefix.data != data ||
		len(key) != ed25519.PrivateKeySize || !bytes.Equal(key.Public().(ed25519.PublicKey), v.key[:]) ||
		!reflect.DeepEqual(b.proof, t.proof) || !reflect.DeepEqual(x.proof, t.proof) ||
		!b.roots.intact() || !b.stage.intact() || !b.originals(ctx) || closed.prefix.verify(data) != nil ||
		!m.exactClosed(data, closed.prefix.journal, v.review.proposal.Plan) {
		return false
	}
	id := x.agent.identity
	p := &ins01ClosedPin{
		binding: x, watch: x.watch, claim: b.claim, agent: x.agent, stopped: closed.stopped,
		files:    [3]*os.File{id.state, id.file, x.agent.lock.held},
		staged:   m.after.Load(),
		closed:   closed.prefix.journal,
		identity: observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)},
		at:       closed.at,
		digest:   closed.prefix.closedDigest,
		message:  bytes.Clone(closed.message),
		permit:   bytes.Clone(closed.permit),
	}
	if !p.held(ctx, t, m) || x.protected(ctx) != nil || !p.held(ctx, t, m) {
		return false
	}
	t.closedReadback = p
	return t.rememberPrefix(ctx, b, key, "admission_closed") && b.roots.intact() && b.stage.intact() &&
		closed.prefix.verify(data) == nil && p.held(ctx, t, m)
}
