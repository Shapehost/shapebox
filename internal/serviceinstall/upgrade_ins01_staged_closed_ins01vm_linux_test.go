//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"testing"
	"time"
)

func TestINS01ClosedReadbackDecision(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	key := [32]byte(pub)
	w := &ins01StopWatch{nonce: [32]byte{1}}
	msg := w.stopMessage([]byte("one"))
	w.dispatchDigest = hash(msg)
	p := &ins01ClosedPin{watch: w, message: msg, permit: ed25519.Sign(signer, msg)}
	if !p.decision(key) {
		t.Fatal("missing dispatched decision")
	}
	other := *p
	other.message = w.stopMessage([]byte("two"))
	other.permit = ed25519.Sign(signer, other.message)
	if !w.signed(key, other.message, other.permit) || other.decision(key) {
		t.Fatal("accepted a different valid decision on the same watch")
	}
	other.message = []byte("staged")
	other.permit = ed25519.Sign(signer, other.message)
	w.dispatchDigest = hash(other.message)
	if other.decision(key) || p.decision(key) {
		t.Fatal("accepted a staged decision or stale dispatch")
	}
}

func TestINS01ClosedReadbackEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	x := new(ins01StopBinding)
	target, m, data := ins01ReadbackTestTarget(t, context.WithValue(ctx, ins01StopBindingKey{}, x))
	o := target.gate.writer.observer
	if p := target.readbackPrefix(m); p.stage != "admission_closed" || p.held(target.ctx, target, m) {
		t.Fatal("a selected stop must never fall back to staged")
	}
	// Isolate the byte and clock comparison. It must not satisfy the
	// independent descriptor, service and owner requirements.
	pin := new(ins01ClosedPin)
	target.closedReadback = pin
	full := *m.after.Load()
	name := full.attempts[0]
	files := maps.Clone(full.records[name])
	files["admission_closed.json"] = "closed"
	full.records = map[string]map[string]string{name: files}
	m.closed.Store(&full)
	o.journal.records = full.records
	o.admissionClosed.Store(true)
	o.times = append(o.times, o.last)
	o.previous = hash([]byte("closed"))
	o.identity = observerIdentity{upgradeJournalStamp{Ino: 7}, upgradeJournalStamp{Ino: 9}, hash([]byte("agent"))}
	p := target.readbackPrefix(m)
	if !p.observed(data, m, o) || p.held(target.ctx, target, m) {
		t.Fatal("a journal alone cannot replace the original watch")
	}
	o.times[2] = o.last.Add(time.Second)
	if p.observed(data, m, o) {
		t.Fatal("accepted a changed clock")
	}
	o.times[2] = o.last
	o.journal.stamps[data.Name()+"/entry"] = upgradeJournalStamp{Ino: 6}
	if p.observed(data, m, o) {
		t.Fatal("accepted a replaced file")
	}
	o.journal.stamps[data.Name()+"/entry"] = upgradeJournalStamp{Ino: 5}
	o.identity = observerIdentity{}
	if p.observed(data, m, o) {
		t.Fatal("accepted a missing identity")
	}
	for range 2 {
		if target.rememberClosed(target.ctx, ins01StageBoundary{}, nil, nil) ||
			!target.gate.writer.failed.Load() || target.gate.reader.Load() != nil {
			t.Fatal("missing adoption permitted readback or retry")
		}
	}
}
