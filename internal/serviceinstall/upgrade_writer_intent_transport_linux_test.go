package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

// Real test signatures and a modeled service observation. No process launch,
// writer, live owner, inventory fetch or credential is needed for these checks.
func TestWriterIntentTransport(t *testing.T) {
	a, review, _ := writerIntentFixture(t)
	public, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	pin := upgradeOwnerPin{
		dir:   upgradeJournalStamp{Dev: 1, Ino: 2},
		file:  upgradeJournalStamp{Dev: 1, Ino: 3},
		empty: upgradeJournalStamp{Dev: 1, Ino: 4},
	}
	p := writerIntentPermit{approval: a, key: [32]byte(public), slot: intentSlotDigest(pin.dir, pin.file, pin.empty)}
	p.signature = [64]byte(ed25519.Sign(signer, p.message()))
	next := review.proposal
	s, err := deriveInstalledScope(a.journal, next.Plan, next.Observation, a.forward, p)
	journalOK(t, err)
	var e upgradePlanEvidence
	journalOK(t, decode([]byte(next.Observation), &e))
	source := testStageSource()
	source.installation, source.reviewed, source.generation, source.boot = s.installation, s.reviewed, s.generation, s.boot
	source.capacity, source.process.digest = e.Installed.Config.Runtime.Capacity, a.sourceAgent
	owner, stop := context.WithDeadline(t.Context(), s.until)
	defer stop()
	step, cancel := context.WithDeadline(owner, a.forward)
	defer cancel()
	v := writerIntentTransport{
		scope: s, pin: pin, key: p.key, expected: a.commitment(), review: review,
		owner: owner, lost: make(chan struct{}), source: source,
	}
	t.Run("journal permission", func(t *testing.T) { checkWriterJournalPermission(t, step, v, signer) })
	binding, ticket := v.binding(step), s.admissionTicket(a.trust)
	if !validHash(binding) || binding == a.journal || !v.matches(step, binding, ticket) {
		t.Fatal("refused exact observation")
	}
	later := v
	later.source.captured++
	if later.binding(step) != binding {
		t.Fatal("different local capture time changed the source identity")
	}
	ordinary := s
	ordinary.intent = writerIntentPermit{}
	if v.matches(step, binding, ordinary.admissionTicket(a.trust)) || v.matches(step, binding, append(ticket, 0)) ||
		v.matches(step, a.journal, ticket) || v.matches(owner, binding, ticket) || v.matches(t.Context(), binding, ticket) {
		t.Fatal("accepted wrong ticket, channel or lifetime")
	}
	for _, name := range []string{
		"normal", "signature", "owner", "slot", "expired", "short cleanup", "lost", "canceled", "source",
		"changed process", "changed services", "trust", "head", "observation", "sealed", "history", "stages",
		"missing protection", "unbound cleanup", "missing loss signal", "unexpected timeout",
	} {
		t.Run(name, func(t *testing.T) {
			bad, ctx := v, step
			bad.review.input = review.input.cloneTrust()
			switch name {
			case "normal":
				bad.scope = ordinary
			case "signature":
				bad.scope.intent.signature[0]++
			case "owner":
				bad.key[0]++
			case "slot":
				bad.pin.empty.Ino++
			case "expired":
				expired := p
				expired.approval.forward = time.Now().UTC().Add(-time.Second)
				expired.signature = [64]byte(ed25519.Sign(signer, expired.message()))
				if _, err := deriveInstalledScope(a.journal, next.Plan, next.Observation, expired.approval.forward, expired); err != ErrRecoveryRequired {
					t.Fatal("accepted expired signed scope")
				}
				bad.scope.forward = expired.approval.forward
				bad.scope.intent, bad.expected = expired, expired.approval.commitment()
				bad.review.forward = bad.scope.forward
			case "short cleanup":
				short, closeOwner := context.WithDeadline(owner, s.until.Add(-time.Nanosecond))
				defer closeOwner()
				bad.owner = short
			case "lost":
				lost := make(chan struct{})
				close(lost)
				bad.lost = lost
			case "canceled":
				canceled, stop := context.WithCancel(step)
				stop()
				ctx = canceled
			case "source":
				bad.source.process.digest = a.targetAgent
			case "changed process":
				bad.source.process.start++
			case "changed services":
				bad.source.units = hash([]byte("other"))
			case "trust":
				bad.review.input.enrolled[0]++
			case "head":
				bad.review.head.Count++
			case "observation":
				bad.review.proposal.Observation += " "
			case "sealed":
				bad.review.proposal.Review += " "
			case "history":
				bad.review.proposal.history = &upgradeHistoryPins{}
			case "missing protection":
				bad.review.input.protected = nil
			case "unbound cleanup":
				bad.owner = nil
			case "missing loss signal":
				bad.lost = nil
			case "unexpected timeout":
				ctx = owner
			case "stages":
				bad.review.input.stages = &stageObserver{}
			}
			if bad.matches(ctx, binding, ticket) {
				t.Fatal("replayed observation across changed inputs")
			}
		})
	}
	child := writerIntentChild{local: v}
	if child.runInherited(step, []string{installedUpgradeChildCommand}) != ErrRecoveryRequired || !child.used.Load() ||
		child.runInherited(step, []string{writerIntentChildCommand}) != ErrRecoveryRequired {
		t.Fatal("child accepted ordinary command or replay")
	}
	// The only allowed packet is a single probe. Even a matching plan
	// cannot move from this channel to the installed stage protocol.
	for _, op := range []string{"begin", "plan", "intent", "staged", "rollback_intent", "release", "forward", "probe"} {
		req := stagePacket{Version: 1, Plan: binding, Boot: s.boot, Attempt: a.journal[:32], Sequence: 1, Operation: op, Until: a.forward.Format(time.RFC3339Nano)}
		raw := upgradeJSON(t, req)
		_, _, err := decodeStageRequest(raw, binding, s.boot, "", 1, a.forward, true)
		if (err == nil) != (op == "probe") {
			t.Fatalf("unexpected probe decision for %q", op)
		}
		if _, _, err := decodeStageRequest(raw, binding, s.boot, req.Attempt, 2, a.forward, true); err != ErrRecoveryRequired {
			t.Fatal("replayed first packet")
		}
	}
}
