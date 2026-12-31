package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"testing"
	"time"
)

// Measure just the synchronous owner lifetime checks made by one binding.
// The forward deadline is a separate context and is never substituted.
type journalOwnerReads struct {
	context.Context
	reads int
}

func (o *journalOwnerReads) Deadline() (time.Time, bool) {
	o.reads++
	return o.Context.Deadline()
}

// Reuse the two signed writer releases and the independent reservation
// fixture. The second decision belongs only to this subtest.
func checkWriterJournalPermission(t *testing.T, step context.Context, v writerIntentTransport, signer ed25519.PrivateKey) {
	t.Helper()
	s, pin := v.scope, v.pin
	trust := s.intent.approval.trust
	occupied := pin.empty
	occupied.Changed.Sec = 1
	occupied.Size = int64(len(s.ownerRecord(trust, pin.dir, pin.file, pin.empty)))
	pins := writerJournalPins{
		occupied: occupied, archive: upgradeJournalStamp{Dev: 1, Ino: 5},
		client: [32]byte{2}, custodian: [32]byte{3}, reader: [32]byte{4}, readCustodian: [32]byte{5},
	}
	pins.archive.Changed.Sec = 1
	msg := pins.message(step, v)
	if len(msg) == 0 {
		t.Fatal("missing journal decision")
	}
	p := writerJournalPermit{pins, [64]byte(ed25519.Sign(signer, msg))}
	ticket := p.ticket(step, v)
	binding := v.binding(step)
	original := s.admissionTicket(trust)
	ordinary := s
	ordinary.intent = writerIntentPermit{}
	if !p.matches(step, v, ticket) || p.matches(step, v, nil) || p.matches(step, v, append(ticket, 0)) ||
		p.matches(step, v, original) || p.matches(step, v, ordinary.admissionTicket(trust)) ||
		p.matches(v.owner, v, ticket) || v.matches(step, binding, ticket) {
		t.Fatal("journal and installed comparisons were interchangeable")
	}
	t.Run("one binding per comparison", func(t *testing.T) {
		owner := &journalOwnerReads{Context: v.owner}
		fresh := v
		fresh.owner = owner
		if fresh.binding(step) != binding || owner.reads == 0 {
			t.Fatal("missing approval check")
		}
		cost := owner.reads
		for range 2 {
			owner.reads = 0
			if p.matchedBinding(step, fresh, ticket) != binding || owner.reads != cost {
				t.Fatal("reused or repeated a transport binding")
			}
		}
		fresh.source.process.start++
		if p.matchedBinding(step, fresh, ticket) != "" || p.matchedBinding(step, v, original) != "" ||
			p.matchedBinding(step, v, append(bytes.Clone(ticket), 0)) != "" {
			t.Fatal("returned a binding after drift or a ticket mismatch")
		}
	})
	bad := s
	bad.intent.signature = p.signature
	if bad.admissionTicket(trust) != nil {
		t.Fatal("journal permission reserved the slot")
	}
	_, other, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(other)
	for _, name := range []string{
		"missing", "reservation", "challenge", "another owner", "altered", "vacant", "rewritten", "archive", "owner archive",
		"custodian", "client", "reader", "read custodian", "swapped roles", "empty reader", "empty read custodian",
		"shared client", "shared server", "crossed roles", "enrolled reader", "old decision", "same peer", "enrolled", "process", "sealed", "issuer", "legacy", "stages", "expired", "lost",
		"changed owner key", "changed source", "rollback list", "prior rows", "reservation changed",
	} {
		t.Run(name, func(t *testing.T) {
			q, changed, ctx := p, v, step
			switch name {
			case "missing":
				q.signature = [64]byte{}
			case "reservation":
				q.signature = s.intent.signature
			case "challenge":
				challenge := writerIntentChallenge{nonce: [32]byte{1}}
				q.signature = [64]byte(ed25519.Sign(signer, challenge.message(v.expected)))
			case "another owner":
				q.signature = [64]byte(ed25519.Sign(other, msg))
			case "altered":
				q.signature[0]++
			case "vacant":
				q.pins.occupied = pin.empty
			case "rewritten":
				q.pins.occupied.Changed.Nsec++
			case "archive":
				q.pins.archive.Ino++
			case "owner archive":
				q.pins.archive.Ino = pin.dir.Ino
			case "custodian":
				q.pins.custodian[1]++
			case "client":
				q.pins.client[1]++
			case "reader":
				q.pins.reader[1]++
			case "read custodian":
				q.pins.readCustodian[1]++
			case "swapped roles":
				q.pins.client, q.pins.reader = q.pins.reader, q.pins.client
				q.pins.custodian, q.pins.readCustodian = q.pins.readCustodian, q.pins.custodian
			case "empty reader":
				q.pins.reader = [32]byte{}
			case "empty read custodian":
				q.pins.readCustodian = [32]byte{}
			case "shared client":
				q.pins.reader = q.pins.client
			case "shared server":
				q.pins.readCustodian = q.pins.custodian
			case "crossed roles":
				q.pins.reader = q.pins.custodian
			case "enrolled reader":
				q.pins.reader = v.review.input.enrolled
			case "old decision":
				previous := bytes.Replace(msg, []byte("journal-only/v2"), []byte("journal-only/v1"), 1)
				q.signature = [64]byte(ed25519.Sign(signer, previous))
			case "same peer":
				q.pins.custodian = q.pins.client
			case "enrolled":
				q.pins.client = v.review.input.enrolled
			case "process":
				changed.source.process.start++
			case "sealed":
				changed.review.proposal.Review += " "
			case "issuer":
				changed.review.head.Count++
			case "legacy":
				changed.review.pins.sourceWithoutCompat = true
			case "stages":
				changed.review.input.stages = &stageObserver{}
			case "changed owner key":
				changed.key[0]++
			case "changed source":
				changed.review.pins.sourceHelperStartWritesState = false
			case "rollback list":
				a := s.intent.approval
				changed.review.input.catalog.modernSources = map[string]string{a.source.ManifestSHA256: a.sourceAgent}
			case "prior rows":
				changed.review.input.rows = nil
			case "reservation changed":
				changed.scope.intent.signature[0]++
			case "expired":
				expired, cancel := context.WithDeadline(step, time.Now().Add(-time.Second))
				cancel()
				ctx = expired
			case "lost":
				lost := make(chan struct{})
				close(lost)
				changed.lost = lost
			}
			switch name {
			case "vacant", "owner archive", "same peer", "enrolled", "rollback list", "empty reader", "empty read custodian",
				"shared client", "shared server", "crossed roles", "enrolled reader":
				if q.pins.message(ctx, changed) != nil {
					t.Fatal("invalid pins were signable")
				}
			}
			if q.ticket(ctx, changed) != nil || q.matches(ctx, changed, ticket) || q.matchedBinding(ctx, changed, ticket) != "" {
				t.Fatal("accepted invalid journal permission")
			}
		})
	}
}

func testJournalEndpoint(t *testing.T) UpgradeEndpoint {
	t.Helper()
	client, server := custodyTLSFixture(t)
	return UpgradeEndpoint{Address: "custodian.test:443", ServerName: client.ServerName, Roots: client.RootCAs,
		Identity: client.Certificates[0], Peer: sha256.Sum256(server.Certificates[0].Certificate[0])}
}

// Exercise the parent-only file and endpoint checks under the real fixture
// lease before and after the existing one-shot refusal. Never dial the peer.
func checkWriterJournalPending(t *testing.T, owner context.Context, r writerIntentInspection, res writerIntentReservation) func() {
	t.Helper()
	l := res.life
	v := writerIntentTransport{scope: l.scope, pin: r.pin, owner: owner, lost: r.lost, review: writerIntentReview{input: r.input}}
	raw := l.scope.ownerRecord(r.approved.trust, r.pin.dir, r.pin.file, r.pin.empty)
	stamp, ok := readOwnerAttempt(r.root, string(raw))
	if !ok {
		t.Fatal("missing occupied slot")
	}
	root := rootFixture(t)
	journalOK(t, os.Chmod(root, 0700))
	dir, err := os.Open(root)
	journalOK(t, err)
	t.Cleanup(func() { dir.Close() })
	archive, ok := ownerDirectoryStamp(dir)
	if !ok {
		t.Fatal("unprotected fixture archive")
	}
	initial := writerJournalChannels{testJournalEndpoint(t), testJournalEndpoint(t)}
	channels, p, ok := initial.prepare(r.input.enrolled, stamp, archive)
	if !ok {
		t.Fatal("invalid custody roles")
	}
	initial.recovery.Identity.Certificate[0][0] ^= 1
	other := channels
	other.recovery.Peer[0]++
	swapped := writerJournalChannels{channels.recovery, channels.publisher}
	repeated := writerJournalChannels{channels.publisher, channels.publisher}
	rewritten := p
	rewritten.occupied.Changed.Nsec++
	wrong := v
	wrong.lost = make(chan struct{})
	if !p.matchesPendingFiles(res, v, dir, channels) || rewritten.matchesPendingFiles(res, v, dir, channels) ||
		p.matchesPendingFiles(res, wrong, dir, channels) || p.matchesPendingFiles(res, v, r.root, channels) ||
		p.matchesPendingFiles(res, v, dir, other) || p.matchesPendingFiles(res, v, dir, swapped) ||
		p.matchesPendingFiles(res, v, dir, repeated) || p.matchesPendingFiles(res, v, dir, initial) || l.started || !r.pin.occupied.Load() {
		t.Fatal("journal custody preflight failed")
	}
	return func() {
		if p.matchesPendingFiles(res, v, dir, channels) || !r.pin.occupied.Load() || !l.lease.intact() {
			t.Fatal("reused a spent lifetime or lost the pending slot")
		}
	}
}
