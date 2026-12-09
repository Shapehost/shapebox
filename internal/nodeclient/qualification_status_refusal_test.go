package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// statusBase is the retained attempt a recovery starts from.
type statusBase int

const (
	baseKeyOnly          statusBase = iota // challenge reply refused; the CP has the row
	baseStartedNoReceipt                   // smoke reply lost; the helper journaled a valid receipt
	baseStartedNoRecord                    // smoke reply lost; the helper has no record
	baseFailedReceipt                      // clean failed receipt retained
	baseValidReceipt                       // valid receipt retained; result refused
)

// statusRefusalFixture builds base on a fresh node and returns the client.
func statusRefusalFixture(t *testing.T, base statusBase) (*generationChangeFixture, *Client, *int) {
	t.Helper()
	f := newGenerationChangeFixture(t)
	switch base {
	case baseKeyOnly:
		f.cp.mangleChallenge = func(m map[string]any) { m["node_id"] = strings.Repeat("f", 32) }
	case baseStartedNoReceipt, baseStartedNoRecord:
		f.lostReply = true
	case baseFailedReceipt:
		f.smokeFailedClean = true
	case baseValidReceipt:
		f.cp.refuseResult = 409
	}
	c := f.open()
	t.Cleanup(func() { c.Close() })
	fences := 0
	c.SetQualificationFence(func(context.Context, string, string) (hostruntime.FenceReceipt, error) {
		fences++
		return hostruntime.FenceReceipt{}, errors.New("fence not available in this test")
	})
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !HeartbeatAccepted(e) {
		t.Fatal("setup", e)
	}
	f.cp.mu.Lock()
	f.cp.mangleChallenge, f.cp.refuseResult = nil, 0
	f.cp.mu.Unlock()
	p := c.state.Qualification
	switch {
	case p == nil:
		t.Fatal("setup: no progress")
	case base == baseKeyOnly && p.Challenge != nil,
		(base == baseStartedNoReceipt || base == baseStartedNoRecord) && (!p.Started || p.Receipt != nil),
		base == baseFailedReceipt && (p.Receipt == nil || p.Receipt.Success),
		base == baseValidReceipt && (p.Receipt == nil || !p.Receipt.ValidQualificationEvidence()):
		t.Fatal("setup: wrong base", base)
	}
	if base == baseStartedNoRecord {
		f.mu.Lock()
		f.journal = map[string]hostruntime.Receipt{}
		f.mu.Unlock()
	}
	return f, c, &fences
}

func statusRefusalMessage(stage, reason string) string {
	return "qualification recovery refused: control-plane " + stage + " reply not retained: " + reason + "; progress and recovery marker retained"
}

// progressWithoutMarker is the JSON form of p with its recovery marker
// cleared, so that it compares with the progress before recovery set it.
func progressWithoutMarker(p *qualificationProgress) string {
	q := *p
	q.RetirementKey = ""
	b, _ := json.Marshal(&q)
	return string(b)
}

// Residual 1 of #625: recovery copied parts of a status reply into progress
// before the rest of the reply was checked. A found reply's challenge was
// committed (and saved) first; the retirement fields, an acceptance that
// contradicts the helper's receipt or the retained attempt, and the
// challenge's own shape were checked only afterwards, some only by the
// commit backstop's untyped "invalid persisted qualification progress". So a
// reply retired by another recovery left key-only progress holding the
// control plane's challenge, a reply whose acceptance named another receipt
// left the looked-up receipt committed, and one retired by another recovery
// even had the helper write a durable fence first. Now the whole reply is
// checked before any of it is copied: a bad one is the typed
// qualificationStatusInvalid with a constant reason, progress is exactly as
// before (only the marker recovery set is new), no fence is requested,
// nothing is retired, and the same recovery completes once the control plane
// answers correctly.
func TestRecoveryRefusesStatusBeforeCopying(t *testing.T) {
	retired := func(key string) func(qualificationChallenge, hostruntime.Receipt, map[string]any) {
		return func(_ qualificationChallenge, _ hostruntime.Receipt, m map[string]any) {
			m["retired_at"] = time.Now().UTC().Format(time.RFC3339Nano)
			m["retirement_key"] = key
		}
	}
	editChallenge := func(field string, value any) func(qualificationChallenge, hostruntime.Receipt, map[string]any) {
		return func(_ qualificationChallenge, _ hostruntime.Receipt, m map[string]any) {
			m["challenge"].(map[string]any)[field] = value
		}
	}
	accepted := func(edit func(map[string]any)) func(qualificationChallenge, hostruntime.Receipt, map[string]any) {
		return func(q qualificationChallenge, r hostruntime.Receipt, m map[string]any) {
			now := time.Now().UTC()
			a := map[string]any{"challenge_id": q.ID, "epoch": q.Epoch, "generation_sha256": q.GenerationSHA256, "receipt_sha256": receiptDigest(r), "accepted_at": now, "valid_until": now.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
			if edit != nil {
				edit(a)
			}
			m["accepted"] = a
		}
	}
	for _, tc := range []struct {
		name   string
		base   statusBase
		mangle func(qualificationChallenge, hostruntime.Receipt, map[string]any)
		reason string
		heals  bool
	}{
		{"key only, retired by another recovery", baseKeyOnly, retired(strings.Repeat("8", 32)), statusRetiredOtherKey, true},
		{"key only, retirement key without time", baseKeyOnly, func(_ qualificationChallenge, _ hostruntime.Receipt, m map[string]any) {
			m["retirement_key"] = strings.Repeat("8", 32)
		}, statusRetirementKeyOnly, true},
		{"key only, challenge ID", baseKeyOnly, editChallenge("id", "Not-A-Challenge-ID"), "challenge " + malformedID, true},
		{"key only, challenge node", baseKeyOnly, editChallenge("node_id", strings.Repeat("f", 32)), "challenge " + malformedNode, true},
		{"key only, challenge epoch", baseKeyOnly, editChallenge("epoch", 0), "challenge " + malformedEpoch, true},
		{"key only, challenge generation", baseKeyOnly, editChallenge("generation_sha256", strings.Repeat("0", 64)), "challenge " + malformedGeneration, true},
		{"key only, challenge window", baseKeyOnly, editChallenge("expires_at", time.Now().UTC().Add(time.Hour)), "challenge " + malformedWindow, true},
		{"key only, acceptance of nothing started", baseKeyOnly, accepted(nil), statusAcceptedNotStarted, true},
		{"retained challenge changed", baseValidReceipt, editChallenge("expires_at", time.Now().UTC().Add(4*time.Minute)), statusChallengeChanged, true},
		{"started, acceptance names another receipt", baseStartedNoReceipt, accepted(func(a map[string]any) { a["receipt_sha256"] = strings.Repeat("0", 64) }), "acceptance " + malformedAcceptanceReceipt, true},
		{"started, acceptance names another challenge", baseStartedNoReceipt, accepted(func(a map[string]any) { a["challenge_id"] = strings.Repeat("9", 32) }), "acceptance " + malformedAcceptanceChallenge, true},
		{"started, retired by another recovery", baseStartedNoReceipt, retired(strings.Repeat("8", 32)), statusRetiredOtherKey, true},
		{"started, no record, acceptance", baseStartedNoRecord, accepted(nil), statusAcceptedWithoutReceipt, false},
		{"started, no record, retired by another recovery", baseStartedNoRecord, retired(strings.Repeat("8", 32)), statusRetiredOtherKey, false},
		{"failed receipt, acceptance", baseFailedReceipt, accepted(nil), statusAcceptedFailed, true},
		{"valid receipt, acceptance claims readiness", baseValidReceipt, accepted(func(a map[string]any) { a["ready"] = true }), "acceptance " + malformedAcceptanceReady, true},
		{"valid receipt, acceptance scope", baseValidReceipt, accepted(func(a map[string]any) { a["scope"] = "full" }), "acceptance " + malformedAcceptanceScope, true},
		{"valid receipt, acceptance window", baseValidReceipt, accepted(func(a map[string]any) { a["valid_until"] = time.Now().UTC().Add(time.Hour) }), "acceptance " + malformedWindow, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, fences := statusRefusalFixture(t, tc.base)
			before := progressWithoutMarker(c.state.Qualification)
			key := c.state.Qualification.Key
			f.cp.mu.Lock()
			q := f.cp.issued[len(f.cp.issued)-1]
			f.cp.mu.Unlock()
			f.mu.Lock()
			r := f.journal[q.ID]
			f.mu.Unlock()
			if p := c.state.Qualification; p.Receipt != nil {
				r = *p.Receipt
			}
			f.cp.mu.Lock()
			f.cp.mangleStatus = func(path string, m map[string]any) {
				if path == "/v1/nodes/qualification/status" {
					tc.mangle(q, r, m)
				}
			}
			f.cp.mu.Unlock()
			e := c.RecoverQualification(context.Background())
			if !QualificationStatusInvalid(e) || !errors.Is(e, errInvalidQualificationStatus) || e.Error() != statusRefusalMessage("status", tc.reason) {
				t.Fatal("not the typed status refusal", e)
			}
			p := c.state.Qualification
			if p == nil || p.Key != key || p.RetirementKey == "" || progressWithoutMarker(p) != before {
				t.Fatal("status reply copied into progress")
			}
			var persisted state
			if json.Unmarshal(readStateFile(t, f.cfg), &persisted) != nil || persisted.Qualification == nil || progressWithoutMarker(persisted.Qualification) != before {
				t.Fatal("status reply persisted")
			}
			if _, _, results, retires := f.counts(); retires != 0 || *fences != 0 || results != map[bool]int{true: 1, false: 0}[tc.base == baseValidReceipt] {
				t.Fatal("retired, fenced or submitted", retires, *fences, results)
			}
			if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationRecoveryPending) {
				t.Fatal("marker", e)
			}
			if !tc.heals {
				return
			}
			f.cp.mu.Lock()
			f.cp.mangleStatus = nil
			f.cp.mu.Unlock()
			if e := c.RecoverQualification(context.Background()); e != nil || c.state.Qualification != nil {
				t.Fatal("recovery did not heal", e)
			}
			if a := readQualificationArchive(t, f.cfg, key); a.Reason != "explicit_retirement" || a.Progress.Accepted != nil {
				t.Fatal("archive", a.Reason)
			}
		})
	}
}

// The retirement acknowledgement is checked as a whole before it is copied:
// an acknowledgement that does not report this recovery's retirement, names
// another challenge, or carries an acceptance of another receipt is refused
// with the typed retirement-stage reason, and progress keeps no retirement.
// The control plane did record the retirement, so the same recovery
// completes by replaying it once the reply is correct.
func TestRecoveryRefusesRetirementAcknowledgementBeforeCopying(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mangle func(q qualificationChallenge, m map[string]any)
		reason string
	}{
		{"not retired", func(_ qualificationChallenge, m map[string]any) { delete(m, "retired_at"); delete(m, "retirement_key") }, retirementMissing},
		{"retired by another recovery", func(_ qualificationChallenge, m map[string]any) { m["retirement_key"] = strings.Repeat("8", 32) }, statusRetiredOtherKey},
		{"other challenge", func(_ qualificationChallenge, m map[string]any) {
			m["challenge"].(map[string]any)["expires_at"] = time.Now().UTC().Add(4 * time.Minute)
		}, statusChallengeChanged},
		{"not found", func(_ qualificationChallenge, m map[string]any) { m["found"] = false }, statusNoChallenge},
		{"acceptance of another receipt", func(q qualificationChallenge, m map[string]any) {
			now := time.Now().UTC()
			m["accepted"] = map[string]any{"challenge_id": q.ID, "epoch": q.Epoch, "generation_sha256": q.GenerationSHA256, "receipt_sha256": strings.Repeat("0", 64), "accepted_at": now, "valid_until": now.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
		}, "acceptance " + malformedAcceptanceReceipt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, _ := statusRefusalFixture(t, baseValidReceipt)
			before := progressWithoutMarker(c.state.Qualification)
			key := c.state.Qualification.Key
			f.cp.mu.Lock()
			q := f.cp.issued[len(f.cp.issued)-1]
			f.cp.mangleStatus = func(path string, m map[string]any) {
				if path == "/v1/nodes/qualification/retire" {
					tc.mangle(q, m)
				}
			}
			f.cp.mu.Unlock()
			e := c.RecoverQualification(context.Background())
			if !QualificationStatusInvalid(e) || errors.Is(e, errInvalidQualificationStatus) || e.Error() != statusRefusalMessage("retirement", tc.reason) {
				t.Fatal("not the typed retirement refusal", e)
			}
			if p := c.state.Qualification; p == nil || p.Retirement != nil || p.Accepted != nil || progressWithoutMarker(p) != before {
				t.Fatal("acknowledgement copied into progress")
			}
			f.cp.mu.Lock()
			f.cp.mangleStatus = nil
			f.cp.mu.Unlock()
			if e := c.RecoverQualification(context.Background()); e != nil || c.state.Qualification != nil {
				t.Fatal("recovery did not heal", e)
			}
			if _, _, _, retires := f.counts(); retires != 1 {
				t.Fatal("retirement not replayed from the status", retires)
			}
			if a := readQualificationArchive(t, f.cfg, key); a.Reason != "explicit_retirement" || a.Progress.Retirement == nil || a.Progress.Accepted != nil {
				t.Fatal("archive", a.Reason)
			}
		})
	}
}

// The refusal's class, message and errors.Is mapping.
func TestQualificationStatusInvalidClass(t *testing.T) {
	s := &qualificationStatusInvalid{stage: "status", reason: statusNoChallenge}
	r := &qualificationStatusInvalid{stage: "retirement", reason: retirementMissing}
	if !QualificationStatusInvalid(s) || !QualificationStatusInvalid(r) || QualificationStatusInvalid(errInvalidQualificationStatus) || QualificationStatusInvalid(nil) {
		t.Fatal("predicate")
	}
	if !errors.Is(s, errInvalidQualificationStatus) || errors.Is(r, errInvalidQualificationStatus) {
		t.Fatal("errors.Is mapping")
	}
	if Retryable(s) || HeartbeatAccepted(qualificationHeartbeatError(s)) || QualificationRecoveryRequired(s) || QualificationKeyUnknown(s) || QualificationRecordMissing(s) {
		t.Fatal("leaks into another class")
	}
	if s.Error() != "qualification recovery refused: control-plane status reply not retained: found without a challenge; progress and recovery marker retained" {
		t.Fatal("message", s.Error())
	}
	// statusDefect is the whole check of a found reply: a reply recovery
	// writes itself (the retained challenge, no acceptance, no retirement)
	// passes.
	g := testQualificationObservation()
	now := time.Now().UTC()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: strings.Repeat("2", 32), Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	p := qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, RetirementKey: strings.Repeat("7", 32)}
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q}, p, q.NodeID); d != "" {
		t.Fatal("clean status refused", d)
	}
	at := now
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q, RetiredAt: &at, RetirementKey: p.RetirementKey}, p, q.NodeID); d != "" {
		t.Fatal("own retirement refused", d)
	}
	var zero time.Time
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q, RetiredAt: &zero, RetirementKey: p.RetirementKey}, p, q.NodeID); d != statusRetirementTime {
		t.Fatal("zero retirement time", d)
	}
	fenced := p
	fenced.Started, fenced.Fence = true, &hostruntime.FenceReceipt{}
	a := qualificationAccepted{ChallengeID: q.ID, Epoch: 1, GenerationSHA256: g.SHA256, ReceiptSHA256: strings.Repeat("a", 64), AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute), Scope: "linux_smoke_only"}
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q, Accepted: &a}, fenced, q.NodeID); d != statusAcceptedFenced {
		t.Fatal("fenced acceptance", d)
	}
	held := p
	held.Started = true
	valid := testQualificationReceipt(q, g)
	held.Receipt = &valid
	mine := a
	mine.ReceiptSHA256 = receiptDigest(valid)
	held.Accepted = &mine
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q, Accepted: &a}, held, q.NodeID); d != statusAcceptanceChanged {
		t.Fatal("changed acceptance", d)
	}
	if d := statusDefect(qualificationStatus{Found: true, Challenge: &q, Accepted: &mine}, held, q.NodeID); d != "" {
		t.Fatal("own acceptance refused", d)
	}
	if d := retirementDefect(qualificationStatus{Found: true, Challenge: &q, RetiredAt: &at, RetirementKey: p.RetirementKey}, q, held); d != retirementLostAcceptance {
		t.Fatal("lost acceptance", d)
	}
}

// An acceptance the status reply reports is committed with the rest of the
// reply, and a retirement acknowledgement that then drops it (null) is refused
// ("acceptance lost") instead of archiving the attempt without its accepted
// result. With both replies carrying it, recovery archives it unchanged.
func TestRecoveryKeepsStatusAcceptanceThroughRetirement(t *testing.T) {
	f, c, _ := statusRefusalFixture(t, baseValidReceipt)
	key := c.state.Qualification.Key
	r := *c.state.Qualification.Receipt
	f.cp.mu.Lock()
	q := f.cp.issued[len(f.cp.issued)-1]
	now := time.Now().UTC()
	accepted := map[string]any{"challenge_id": q.ID, "epoch": q.Epoch, "generation_sha256": q.GenerationSHA256, "receipt_sha256": receiptDigest(r), "accepted_at": now, "valid_until": now.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
	dropOnRetire := true
	f.cp.mangleStatus = func(path string, m map[string]any) {
		// The acknowledgement is decoded into a copy of the status reply,
		// so only an explicit null drops the acceptance there.
		if path == "/v1/nodes/qualification/retire" && dropOnRetire {
			m["accepted"] = nil
			return
		}
		m["accepted"] = accepted
	}
	f.cp.mu.Unlock()
	e := c.RecoverQualification(context.Background())
	if !QualificationStatusInvalid(e) || e.Error() != statusRefusalMessage("retirement", retirementLostAcceptance) {
		t.Fatal("dropped acceptance not refused", e)
	}
	if p := c.state.Qualification; p == nil || p.Accepted == nil || p.Accepted.ReceiptSHA256 != receiptDigest(r) || p.Retirement != nil {
		t.Fatal("status acceptance not committed, or retirement copied")
	}
	f.cp.mu.Lock()
	dropOnRetire = false
	f.cp.mu.Unlock()
	if e := c.RecoverQualification(context.Background()); e != nil || c.state.Qualification != nil {
		t.Fatal("recovery did not heal", e)
	}
	if a := readQualificationArchive(t, f.cfg, key); a.Progress.Accepted == nil || a.Progress.Accepted.ReceiptSHA256 != receiptDigest(r) || a.Progress.Retirement == nil {
		t.Fatal("acceptance not archived")
	}
}
