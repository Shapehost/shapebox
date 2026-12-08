package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The control plane's typed answers of row retention (docs/cp-qualification-
// row-retention.md §6 A.1, PR #632): the two 409 codes of the challenge, and
// the pruned tombstone of the status reply.

func TestQualificationRefusalReasonRecognizesOnlyKnownCodes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{409, `{"error":"qualification_history_full"}`, refusalQualificationHistoryFull},
		{409, `{"error":"qualification_rate_limited"}` + "\n", refusalQualificationRateLimited},
		{409, `{"error":"qualification_history_full","detail":"x"}`, refusalQualificationHistoryFull},
		{409, `{"error":"unavailable"}`, ""},
		{409, `{"error":"Qualification_History_Full"}`, ""},
		{409, `{"error":"qualification_history_full `, ""},
		{409, `not json`, ""},
		{400, `{"error":"qualification_history_full"}`, ""},
		{429, `{"error":"qualification_rate_limited"}`, ""},
	} {
		if got := qualificationRefusalReason(c.status, []byte(c.body)); got != c.want {
			t.Fatalf("%d %s: %q", c.status, c.body, got)
		}
	}
}

// Both typed refusals defer like every non-retryable challenge refusal: the
// heartbeat is accepted, progress keeps its key, the next heartbeat repeats
// the same key, and the message carries the node's constant text, never the
// control plane's. An older control plane's untyped 409 keeps its message.
func TestTypedControlPlaneRefusalsDefer(t *testing.T) {
	for _, c := range []struct {
		body, want string
	}{
		{`{"error":"qualification_history_full"}`, "qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; see the operator guide, control-plane qualification history)"},
		{`{"error":"qualification_rate_limited"}`, "qualification challenge refused by control plane (HTTP 409, control-plane qualification challenge rate limit; it clears as the 24-h window rolls)"},
		{`{"error":"unavailable"}`, "qualification challenge refused by control plane (HTTP 409)"},
		{`{"error":"cp-secret-text-should-not-leak"}`, "qualification challenge refused by control plane (HTTP 409)"},
	} {
		g := testQualificationObservation()
		cp, cfg := newRenewalCP(t, g)
		cp.refuseChallenge, cp.refuseBody = 409, c.body
		c2 := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(context.Context, string, string) (hostruntime.Receipt, error) {
			t.Error("smoke without a challenge")
			return hostruntime.Receipt{}, errors.New("unexpected")
		}, nil)
		if e := c2.EnsureEnrolled(context.Background()); e != nil {
			t.Fatal(e)
		}
		var key string
		for i := 0; i < 3; i++ {
			e := c2.Heartbeat(context.Background())
			if !HeartbeatAccepted(e) || !QualificationRefused(e) || Retryable(e) || QualificationHistoryFull(e) {
				t.Fatal(c.body, "not deferred", e)
			}
			if got := errors.Unwrap(e).Error(); got != c.want || strings.Contains(got, "cp-secret") {
				t.Fatal(c.body, "message", got)
			}
			if r := QualificationRefusalReason(e); (r == "") != (c.want == "qualification challenge refused by control plane (HTTP 409)") {
				t.Fatal(c.body, "reason", r)
			}
			if p := c2.state.Qualification; p == nil || p.Challenge != nil || (key != "" && p.Key != key) {
				t.Fatal(c.body, "key changed")
			}
			key = c2.state.Qualification.Key
		}
		cp.mu.Lock()
		if cp.challenges != 3 || len(cp.issued) != 0 {
			t.Fatal(c.body, "challenges", cp.challenges)
		}
		cp.mu.Unlock()
		c2.Close()
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func prunedBody(id string, epoch int64, generation string, issued time.Time) string {
	return `{"found":false,"pruned":{"challenge_id":"` + id + `","epoch":` + strconv.FormatInt(epoch, 10) + `,"generation_sha256":"` + generation + `","receipt_sha256":"` + strings.Repeat("c", 64) + `","issued_at":"` + issued.UTC().Format(time.RFC3339Nano) + `","expires_at":"` + issued.Add(5*time.Minute).UTC().Format(time.RFC3339Nano) + `","removed_at":"` + issued.Add(48*time.Hour).UTC().Format(time.RFC3339Nano) + `"}}`
}

// A held challenge whose key the control plane pruned (only after the node's
// state was restored or rolled back): recovery used to say "another or
// restored control-plane database". It now names the pruned challenge, still
// retires and archives nothing, and keeps progress and the marker. A
// tombstone that does not match the retained challenge is an invalid reply.
func TestRecoveryOfPrunedHeldChallenge(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return failedQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
	}, nil)
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationSmokeFailed) {
		t.Fatal("failed smoke", e)
	}
	q := *c.state.Qualification.Challenge
	cp.mu.Lock()
	cp.keys = nil
	cp.mu.Unlock()
	for name, c2 := range map[string]struct {
		body    string
		pruned  bool
		invalid string
	}{
		"matching tombstone":      {body: prunedBody(q.ID, q.Epoch, q.GenerationSHA256, q.IssuedAt), pruned: true},
		"other challenge":         {body: prunedBody(strings.Repeat("9", 32), q.Epoch, q.GenerationSHA256, q.IssuedAt), invalid: statusPrunedOther},
		"other epoch":             {body: prunedBody(q.ID, q.Epoch+1, q.GenerationSHA256, q.IssuedAt), invalid: statusPrunedOther},
		"other issue time":        {body: prunedBody(q.ID, q.Epoch, q.GenerationSHA256, q.IssuedAt.Add(time.Second)), invalid: statusPrunedOther},
		"other generation":        {body: prunedBody(q.ID, q.Epoch, strings.Repeat("f", 64), q.IssuedAt), invalid: statusPrunedInvalid},
		"invalid challenge ID":    {body: prunedBody("XYZ", q.Epoch, q.GenerationSHA256, q.IssuedAt), invalid: statusPrunedInvalid},
		"found and pruned":        {body: `{"found":true,"challenge":` + string(mustJSON(t, q)) + `,"pruned":{"challenge_id":"` + q.ID + `"}}`},
		"pruned with a challenge": {body: `{"found":false,"challenge":{"id":"` + q.ID + `"},"pruned":{"challenge_id":"` + q.ID + `"}}`},
	} {
		cp.mu.Lock()
		cp.statusBody = c2.body
		cp.mu.Unlock()
		marker := ""
		for i := 0; i < 2; i++ {
			e := c.RecoverQualification(context.Background())
			switch {
			case c2.pruned:
				if !QualificationChallengePruned(e) || QualificationRecordMissing(e) || QualificationStatusInvalid(e) {
					t.Fatal(name, e)
				}
				if want := "qualification recovery refused: control plane pruned retained challenge " + q.ID + " (settled over 24 h ago; only its tombstone remains, it cannot be retired); this node state was restored or rolled back; progress and recovery marker retained; state directory inspection required"; e.Error() != want || strings.Contains(e.Error(), "another or restored") {
					t.Fatal(name, "message", e)
				}
			case c2.invalid != "":
				if !QualificationStatusInvalid(e) || !errors.Is(e, errInvalidQualificationStatus) || !strings.Contains(e.Error(), c2.invalid) || QualificationChallengePruned(e) {
					t.Fatal(name, e)
				}
			default:
				if !errors.Is(e, errInvalidQualificationStatus) || QualificationChallengePruned(e) {
					t.Fatal(name, e)
				}
			}
			p := c.state.Qualification
			if p == nil || p.RetirementKey == "" || p.Challenge == nil || p.Challenge.ID != q.ID || p.Receipt == nil || p.Retirement != nil || (marker != "" && p.RetirementKey != marker) {
				t.Fatal(name, "progress or marker changed")
			}
			marker = p.RetirementKey
		}
	}
	cp.mu.Lock()
	if cp.retires != 0 {
		t.Fatal("retirement sent")
	}
	cp.mu.Unlock()
	if _, e := os.Stat(historyDir(cfg)); !os.IsNotExist(e) {
		t.Fatal("archived", e)
	}
	// Without a tombstone it is still the record-missing refusal.
	cp.mu.Lock()
	cp.statusBody = ""
	cp.mu.Unlock()
	if e := c.RecoverQualification(context.Background()); !QualificationRecordMissing(e) || QualificationChallengePruned(e) {
		t.Fatal("no tombstone", e)
	}
}

// Key-only progress whose key the control plane pruned: it issued a
// challenge the node never retained, and will never issue it again. Keeping
// the key (the unknown-key end) would repeat a refused challenge forever.
// Recovery archives the key-only progress as control_plane_pruned and clears
// it; the next heartbeat qualifies with a new key.
func TestRecoveryOfPrunedKeyOnlyProgress(t *testing.T) {
	f, c, key := newUnknownKeyFixture(t)
	defer func() { c.Close() }()
	f.cp.mu.Lock()
	f.cp.statusBody = prunedBody(strings.Repeat("8", 32), 1, f.g.SHA256, time.Now().Add(-49*time.Hour))
	f.cp.mu.Unlock()
	e := c.RecoverQualification(context.Background())
	if !QualificationKeyPruned(e) || QualificationKeyUnknown(e) {
		t.Fatal("pruned key", e)
	}
	if e.Error() != "qualification recovery: control plane pruned the request key's challenge, which this node never retained; the key is never issued again; progress archived as control_plane_pruned and cleared; the next heartbeat qualifies with a new key" {
		t.Fatal("message", e)
	}
	if c.state.Qualification != nil {
		t.Fatal("progress kept")
	}
	if b := readStateFile(t, f.cfg); strings.Contains(string(b), `"qualification"`) {
		t.Fatal("progress persisted")
	}
	a := readQualificationArchive(t, f.cfg, key)
	if a.Reason != "control_plane_pruned" || a.Progress.Key != key || a.Progress.Challenge != nil || a.Progress.RetirementKey == "" {
		t.Fatal("archive", a.Reason)
	}
	f.cp.mu.Lock()
	f.cp.refuseChallenge = 0
	retires := f.cp.retires
	f.cp.mu.Unlock()
	if retires != 0 {
		t.Fatal("retirement sent")
	}
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("fresh qualification", e)
	}
	if p := c.state.Qualification; p == nil || p.Key == key || p.Accepted == nil {
		t.Fatal("not qualified with a new key")
	}
	// An invalid or contradicting reply keeps the unknown-key progress and
	// its marker, and archives and clears nothing: key-only progress has no
	// challenge to compare the tombstone with, so each field is checked on
	// its own before anything changes (#629's rule).
	f2, c2, key2 := newUnknownKeyFixture(t)
	defer func() { c2.Close() }()
	id, at := strings.Repeat("8", 32), time.Now().Add(-49*time.Hour)
	for name, c3 := range map[string]struct {
		body    string
		invalid string
	}{
		"epoch 0":             {body: prunedBody(id, 0, f2.g.SHA256, at), invalid: statusPrunedInvalid},
		"other generation":    {body: prunedBody(id, 1, strings.Repeat("f", 64), at), invalid: statusPrunedInvalid},
		"invalid challenge":   {body: prunedBody("XYZ", 1, f2.g.SHA256, at), invalid: statusPrunedInvalid},
		"upper-case ID":       {body: prunedBody(strings.ToUpper(strings.Repeat("ab", 16)), 1, f2.g.SHA256, at), invalid: statusPrunedInvalid},
		"zero issue time":     {body: `{"found":false,"pruned":{"challenge_id":"` + id + `","epoch":1,"generation_sha256":"` + f2.g.SHA256 + `","issued_at":"0001-01-01T00:00:00Z"}}`, invalid: statusPrunedInvalid},
		"missing issue time":  {body: `{"found":false,"pruned":{"challenge_id":"` + id + `","epoch":1,"generation_sha256":"` + f2.g.SHA256 + `"}}`, invalid: statusPrunedInvalid},
		"empty tombstone":     {body: `{"found":false,"pruned":{}}`, invalid: statusPrunedInvalid},
		"found and pruned":    {body: strings.Replace(prunedBody(id, 1, f2.g.SHA256, at), `"found":false`, `"found":true`, 1)},
		"pruned with retired": {body: strings.Replace(prunedBody(id, 1, f2.g.SHA256, at), `"found":false`, `"found":false,"retired_at":"`+at.UTC().Format(time.RFC3339Nano)+`"`, 1)},
	} {
		f2.cp.mu.Lock()
		f2.cp.statusBody = c3.body
		f2.cp.mu.Unlock()
		e := c2.RecoverQualification(context.Background())
		if QualificationKeyPruned(e) || QualificationKeyUnknown(e) || (c3.invalid != "" && (!QualificationStatusInvalid(e) || !strings.Contains(e.Error(), c3.invalid))) || (c3.invalid == "" && !errors.Is(e, errInvalidQualificationStatus)) {
			t.Fatal(name, e)
		}
		if p := c2.state.Qualification; p == nil || p.Key != key2 || p.RetirementKey == "" {
			t.Fatal(name, "progress changed")
		}
		if b := readStateFile(t, f2.cfg); !strings.Contains(string(b), key2) {
			t.Fatal(name, "progress not persisted")
		}
		if _, e := os.Stat(filepath.Join(f2.cfg.StateDirectory, "qualification-history")); !os.IsNotExist(e) {
			t.Fatal(name, "archived", e)
		}
	}
}
