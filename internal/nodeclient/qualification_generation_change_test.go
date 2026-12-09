package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// generationChangeFixture drives one node through a host generation change in
// the middle of a smoke. journal is the helper's journal by operation ID (what
// the read-only lookup returns); smoke answers from it or fails with a lost
// reply.
type generationChangeFixture struct {
	t                *testing.T
	cp               *renewalCP
	cfg              Config
	g1, g2           hostruntime.GenerationObservation
	mu               sync.Mutex
	current          hostruntime.GenerationObservation
	journal          map[string]hostruntime.Receipt
	lostReply        bool
	smokes, lookups  int
	lookupErr        error
	smokeGeneration  *hostruntime.GenerationObservation
	smokeFailedClean bool
}

func newGenerationChangeFixture(t *testing.T) *generationChangeFixture {
	f := &generationChangeFixture{t: t, g1: testQualificationObservation(), g2: otherQualificationObservation(), journal: map[string]hostruntime.Receipt{}}
	f.current = f.g1
	f.cp, f.cfg = newRenewalCP(t, f.g1)
	return f
}

// switchGeneration makes the node's probe and the control plane see g.
func (f *generationChangeFixture) switchGeneration(g hostruntime.GenerationObservation) {
	f.mu.Lock()
	f.current = g
	f.mu.Unlock()
	f.cp.mu.Lock()
	f.cp.g = g
	f.cp.mu.Unlock()
}

func (f *generationChangeFixture) open() *Client {
	return qualificationTestClient(f.t, f.cfg, func() hostruntime.GenerationObservation {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.current
	}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.smokes++
		f.cp.mu.Lock()
		q := f.cp.issued[len(f.cp.issued)-1]
		f.cp.mu.Unlock()
		// The helper journals the operation under the generation it
		// observes when it starts (smokeGeneration), or the current one.
		g := f.current
		if f.smokeGeneration != nil {
			g = *f.smokeGeneration
		}
		r := testQualificationReceipt(q, g)
		if f.smokeFailedClean {
			r = failedQualificationReceipt(q, g)
		}
		f.journal[id] = r
		if f.lostReply {
			return hostruntime.Receipt{}, errors.New("helper reply lost")
		}
		return r, nil
	}, func(_ context.Context, _, id string) (hostruntime.Receipt, bool, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lookups++
		if f.lookupErr != nil {
			return hostruntime.Receipt{}, false, f.lookupErr
		}
		r, ok := f.journal[id]
		return r, ok, nil
	})
}

func (f *generationChangeFixture) counts() (smokes, lookups, results, retires int) {
	f.mu.Lock()
	smokes, lookups = f.smokes, f.lookups
	f.mu.Unlock()
	f.cp.mu.Lock()
	defer f.cp.mu.Unlock()
	return smokes, lookups, len(f.cp.results), f.cp.retires
}

func abandonedMessage(id string) string {
	return "qualification attempt " + id + " abandoned after a host generation change; archived as generation_changed, the next heartbeat qualifies afresh"
}

// checkAbandoned asserts the typed, deferred end and the archive record.
func checkAbandoned(t *testing.T, c *Client, cfg Config, e error, key, id string, other *hostruntime.Receipt, own *hostruntime.Receipt) qualificationArchive {
	t.Helper()
	if !HeartbeatAccepted(e) || !QualificationAbandoned(e) || errors.Unwrap(e).Error() != abandonedMessage(id) || Retryable(e) || QualificationRecoveryRequired(e) || QualificationReceiptUnusable(e) {
		t.Fatal("not the typed abandonment", e)
	}
	if c.state.Qualification != nil {
		t.Fatal("abandoned progress retained")
	}
	if b := readStateFile(t, cfg); strings.Contains(string(b), `"qualification"`) {
		t.Fatal("abandoned progress persisted")
	}
	a := readQualificationArchive(t, cfg, key)
	p := a.Progress
	if a.Reason != "generation_changed" || p == nil || p.Key != key || p.Challenge == nil || p.Challenge.ID != id || !p.Started || p.Accepted != nil || p.RetirementKey != "" {
		t.Fatal("archive", a.Reason)
	}
	switch {
	case other != nil && (a.OtherGenerationReceipt == nil || receiptDigest(*a.OtherGenerationReceipt) != receiptDigest(*other) || p.Receipt != nil):
		t.Fatal("other-generation receipt not archived")
	case own != nil && (p.Receipt == nil || receiptDigest(*p.Receipt) != receiptDigest(*own) || a.OtherGenerationReceipt != nil):
		t.Fatal("own receipt not archived")
	}
	return a
}

// The stuck path (#606 residual 1): the host generation changes between the
// node's probe and the helper's start of the smoke, so the helper journals a
// clean receipt for the new generation. That receipt was refused as unusable,
// the attempt then waited as the previous generation's unresolved attempt on
// every heartbeat and across restarts, and explicit recovery refused the same
// receipt. Now the smoke reply ends the attempt: it is archived as
// generation_changed with that receipt, and the next heartbeat on the new
// generation qualifies afresh. Nothing is submitted or retired for it.
func TestGenerationChangeMidSmokeAbandonsAndRequalifies(t *testing.T) {
	f := newGenerationChangeFixture(t)
	f.smokeGeneration = &f.g2
	c := f.open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	e := c.Heartbeat(context.Background())
	id := strings.Repeat("1", 32)
	other := f.journal[id]
	key := ""
	if entries, _ := os.ReadDir(filepath.Join(f.cfg.StateDirectory, "qualification-history")); len(entries) == 1 {
		key = strings.TrimSuffix(entries[0].Name(), ".json")
	}
	checkAbandoned(t, c, f.cfg, e, key, id, &other, nil)
	if smokes, lookups, results, retires := f.counts(); smokes != 1 || lookups != 0 || results != 0 || retires != 0 {
		t.Fatal("abandoned attempt rerun, submitted or retired", smokes, lookups, results, retires)
	}
	// The node now reports the new generation and qualifies afresh.
	f.smokeGeneration = nil
	f.switchGeneration(f.g2)
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("fresh qualification", e)
	}
	p := c.state.Qualification
	if p == nil || p.Key == key || p.Generation != f.g2.SHA256 || p.Accepted == nil || p.Challenge.ID == id {
		t.Fatal("not qualified afresh")
	}
	if smokes, _, results, retires := f.counts(); smokes != 2 || results != 1 || retires != 0 {
		t.Fatal("fresh qualification counts", smokes, results, retires)
	}
	// Revocation still stops the node.
	f.cp.mu.Lock()
	f.cp.revoked = true
	f.cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) {
		t.Fatal("revocation", e)
	}
}

// The same end when the smoke reply is lost (or the process restarts before
// it is handled): the started attempt has no receipt, and the node then
// reports the new generation. The previous-generation path reads the helper's
// history (read-only) for the attempt's operation; a clean receipt for
// another generation ends the attempt as above, and one for the attempt's own
// generation (the lost reply of a finished smoke) is retained first and
// archived with it, as the receipt-present generation change always was. A
// crash after the archive but before progress is cleared replays the same
// record.
func TestGenerationChangeAfterLostSmokeReplyAbandons(t *testing.T) {
	for _, tc := range []struct {
		name       string
		helperSees func(f *generationChangeFixture) *hostruntime.GenerationObservation
		failed     bool
	}{
		{"other generation receipt", func(f *generationChangeFixture) *hostruntime.GenerationObservation { return &f.g2 }, false},
		{"own generation receipt", func(f *generationChangeFixture) *hostruntime.GenerationObservation { return &f.g1 }, false},
		{"own generation clean failed receipt", func(f *generationChangeFixture) *hostruntime.GenerationObservation { return &f.g1 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGenerationChangeFixture(t)
			f.smokeGeneration = tc.helperSees(f)
			f.smokeFailedClean = tc.failed
			f.lostReply = true
			c := f.open()
			defer func() { c.Close() }()
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			if e := c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !Retryable(e) {
				t.Fatal("lost reply", e)
			}
			p := c.state.Qualification
			if p == nil || !p.Started || p.Receipt != nil {
				t.Fatal("started attempt not retained")
			}
			key, id := p.Key, p.Challenge.ID
			journaled := f.journal[id]
			// Restart, then the generation change.
			c.Close()
			f.switchGeneration(f.g2)
			f.lostReply, f.smokeGeneration = false, nil
			c = f.open()
			e := c.Heartbeat(context.Background())
			var archived qualificationArchive
			if tc.helperSees(f) == &f.g2 {
				archived = checkAbandoned(t, c, f.cfg, e, key, id, &journaled, nil)
			} else {
				archived = checkAbandoned(t, c, f.cfg, e, key, id, nil, &journaled)
			}
			if smokes, lookups, results, retires := f.counts(); smokes != 1 || lookups != 1 || results != 0 || retires != 0 {
				t.Fatal("counts", smokes, lookups, results, retires)
			}
			// Crash after the archive, before progress was cleared: the
			// same record is replayed.
			raw, e := os.ReadFile(filepath.Join(f.cfg.StateDirectory, "qualification-history", key+".json"))
			if e != nil {
				t.Fatal(e)
			}
			restored := *archived.Progress
			restored.Receipt = nil
			c.mu.Lock()
			c.state.Qualification = &restored
			if e = c.save(); e != nil {
				t.Fatal(e)
			}
			c.mu.Unlock()
			c.Close()
			c = f.open()
			checkAbandoned(t, c, f.cfg, c.Heartbeat(context.Background()), key, id, nil, nil)
			if again, e := os.ReadFile(filepath.Join(f.cfg.StateDirectory, "qualification-history", key+".json")); e != nil || string(again) != string(raw) {
				t.Fatal("archive replay changed", e)
			}
			// Then the node qualifies afresh on the new generation.
			f.mu.Lock()
			f.smokeFailedClean = false
			f.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e != nil || c.state.Qualification == nil || c.state.Qualification.Accepted == nil || c.state.Qualification.Key == key {
				t.Fatal("fresh qualification", e)
			}
		})
	}
}

// Only a clean receipt for the attempt's own operation ends it. With no
// lookup hook, no record, a helper error, or a receipt without verified
// cleanup, the started attempt is ambiguous and still waits as the previous
// generation's unresolved attempt, unchanged; the read-only lookup is asked
// again at the next heartbeat, so a passing helper error heals.
func TestGenerationChangeWithoutCleanReceiptStaysUnresolved(t *testing.T) {
	f := newGenerationChangeFixture(t)
	f.lostReply = true
	c := f.open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !Retryable(e) {
		t.Fatal("lost reply", e)
	}
	id := c.state.Qualification.Challenge.ID
	before, _ := json.Marshal(c.state.Qualification)
	f.switchGeneration(f.g2)
	unresolved := func(step string) {
		t.Helper()
		e := c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !errors.Is(e, errQualificationPreviousUnsolved) || QualificationAbandoned(e) {
			t.Fatal(step, e)
		}
		if after, _ := json.Marshal(c.state.Qualification); string(after) != string(before) {
			t.Fatal(step, "progress changed")
		}
	}
	// No record (the helper never started the operation).
	journaled := f.journal[id]
	delete(f.journal, id)
	unresolved("no record")
	// A helper error.
	f.lookupErr = errors.New("helper unavailable")
	unresolved("helper error")
	f.lookupErr = nil
	// A receipt without verified cleanup.
	unclean := uncleanFailedReceipt(*c.state.Qualification.Challenge, f.g1)
	f.journal[id] = unclean
	unresolved("unverified cleanup")
	// Another operation's receipt.
	wrong := journaled
	wrong.OperationID = strings.Repeat("9", 32)
	f.journal[id] = wrong
	unresolved("other operation")
	// Another operation's clean receipt for the new generation is not the
	// attempt's evidence either.
	wrongOther := testQualificationReceipt(*c.state.Qualification.Challenge, f.g2)
	wrongOther.OperationID = strings.Repeat("9", 32)
	f.journal[id] = wrongOther
	unresolved("other operation, other generation")
	// No lookup hook.
	c.SetQualificationLookup(nil)
	unresolved("no lookup")
	if smokes, lookups, results, retires := f.counts(); smokes != 1 || lookups != 5 || results != 0 || retires != 0 {
		t.Fatal("counts", smokes, lookups, results, retires)
	}
}

// A node already waiting with a recovery marker (an operator ran
// qualification-recover on an earlier release, which refused the
// other-generation receipt) is no longer stuck either: recovery now takes
// that clean receipt as safe-retirement evidence, retires the challenge on
// the control plane and archives it with the receipt, and the next heartbeat
// qualifies afresh. An acceptance in the status reply for such an attempt is
// contradictory and is refused before anything is copied.
func TestRecoveryRetiresOtherGenerationReceipt(t *testing.T) {
	f := newGenerationChangeFixture(t)
	f.smokeGeneration = &f.g2
	f.lostReply = true
	c := f.open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !Retryable(e) {
		t.Fatal("lost reply", e)
	}
	p := c.state.Qualification
	key, id := p.Key, p.Challenge.ID
	other := f.journal[id]
	marker := legacyMarker(t, c)
	f.switchGeneration(f.g2)
	if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationRecoveryPending) {
		t.Fatal("marker", e)
	}
	// A contradictory acceptance is refused first.
	f.cp.mu.Lock()
	f.cp.mangleStatus = func(path string, m map[string]any) {
		m["accepted"] = map[string]any{"challenge_id": id, "epoch": 1, "generation_sha256": f.g1.SHA256, "receipt_sha256": receiptDigest(other), "accepted_at": "2026-11-24T10:00:00Z", "valid_until": "2026-11-24T10:10:00Z", "scope": "linux_smoke_only", "ready": false}
	}
	f.cp.mu.Unlock()
	e := c.RecoverQualification(context.Background())
	if !QualificationStatusInvalid(e) || e.Error() != "qualification recovery refused: control-plane status reply not retained: "+statusAcceptedWithoutReceipt+"; progress and recovery marker retained" {
		t.Fatal("contradictory acceptance", e)
	}
	if c.state.Qualification.Accepted != nil || c.state.Qualification.RetirementKey != marker {
		t.Fatal("acceptance copied")
	}
	f.cp.mu.Lock()
	f.cp.mangleStatus = nil
	f.cp.mu.Unlock()
	if e := c.RecoverQualification(context.Background()); e != nil {
		t.Fatal("recovery", e)
	}
	a := readQualificationArchive(t, f.cfg, key)
	if a.Reason != "explicit_retirement" || a.OtherGenerationReceipt == nil || receiptDigest(*a.OtherGenerationReceipt) != receiptDigest(other) || a.Progress.Receipt != nil || a.Progress.Retirement == nil || a.Progress.RetirementKey != marker {
		t.Fatal("archive", a.Reason)
	}
	f.cp.mu.Lock()
	retiredBy := f.cp.retired[id]
	f.cp.mu.Unlock()
	if retiredBy != marker {
		t.Fatal("not retired by this recovery")
	}
	f.mu.Lock()
	f.lostReply = false
	f.mu.Unlock()
	if e := c.Heartbeat(context.Background()); e != nil || c.state.Qualification == nil || c.state.Qualification.Accepted == nil || c.state.Qualification.Key == key {
		t.Fatal("fresh qualification", e)
	}
	if smokes, _, results, _ := f.counts(); smokes != 2 || results != 1 {
		t.Fatal("counts", smokes, results)
	}
}

// The predicates and the pinned message.
func TestQualificationAbandonedClass(t *testing.T) {
	a := &qualificationAbandoned{challenge: strings.Repeat("1", 32)}
	d := qualificationHeartbeatError(a)
	if !HeartbeatAccepted(d) || !QualificationAbandoned(d) || errors.Unwrap(d) != error(a) || Retryable(d) || QualificationRecoveryRequired(d) || QualificationReceiptUnusable(d) || QualificationRefused(d) {
		t.Fatal("class", d)
	}
	if a.Error() != abandonedMessage(strings.Repeat("1", 32)) || QualificationAbandoned(nil) || QualificationAbandoned(errQualificationPreviousUnsolved) {
		t.Fatal("message or predicate")
	}
	g, other := testQualificationObservation(), otherQualificationObservation()
	q := qualificationChallenge{ID: strings.Repeat("1", 32)}
	p := qualificationProgress{Generation: g.SHA256, Challenge: &q}
	clean := testQualificationReceipt(q, other)
	bad := clean
	bad.GenerationSHA256 = "not-a-generation"
	otherOp := clean
	otherOp.OperationID = strings.Repeat("9", 32)
	if otherGenerationReceipt(p, otherOp) {
		t.Fatal("another operation's receipt")
	}
	if !otherGenerationReceipt(p, clean) || otherGenerationReceipt(p, testQualificationReceipt(q, g)) || otherGenerationReceipt(p, uncleanFailedReceipt(q, other)) || otherGenerationReceipt(p, bad) || otherGenerationReceipt(qualificationProgress{Generation: g.SHA256}, clean) {
		t.Fatal("other-generation predicate")
	}
}

// abandonQualification archives and clears only the progress its view was
// taken from: after another commit (epoch), a replaced progress or another
// node identity it is errStateChanged, with nothing archived, cleared or
// saved, so a stale abandonment can never clear newer progress.
func TestAbandonQualificationRefusesStaleView(t *testing.T) {
	f := newGenerationChangeFixture(t)
	f.lostReply = true
	c := f.open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !Retryable(e) {
		t.Fatal("lost reply", e)
	}
	p := c.state.Qualification
	if p == nil || !p.Started || p.Challenge == nil || p.Receipt != nil {
		t.Fatal("started attempt not retained")
	}
	c.mu.Lock()
	v := c.qualificationViewLocked(p)
	c.mu.Unlock()
	before := readStateFile(t, f.cfg)
	other := *p
	for name, stale := range map[string]func(undo bool){
		"epoch": func(undo bool) {
			if undo {
				c.qualificationEpoch--
			} else {
				c.qualificationEpoch++
			}
		},
		"progress": func(undo bool) {
			if undo {
				c.state.Qualification = p
			} else {
				c.state.Qualification = &other
			}
		},
		"node": func(undo bool) {
			if undo {
				c.state.NodeID = v.node
			} else {
				c.state.NodeID = "fedcba9876543210fedcba9876543210"
			}
		},
	} {
		c.mu.Lock()
		stale(false)
		c.mu.Unlock()
		e := c.abandonQualification(p, &v, nil)
		c.mu.Lock()
		retained := c.state.Qualification
		stale(true)
		c.mu.Unlock()
		if e != errStateChanged || (name != "progress" && retained != p) || (name == "progress" && retained != &other) {
			t.Fatal(name, "stale abandonment applied", e)
		}
		if _, e := os.Stat(filepath.Join(f.cfg.StateDirectory, "qualification-history", p.Key+".json")); !os.IsNotExist(e) {
			t.Fatal(name, "stale abandonment archived", e)
		}
		if after := readStateFile(t, f.cfg); string(after) != string(before) {
			t.Fatal(name, "stale abandonment saved")
		}
	}
	// The current view still abandons.
	if e := c.abandonQualification(p, &v, nil); !QualificationAbandoned(e) || c.state.Qualification != nil {
		t.Fatal("current view not abandoned", e)
	}
}
