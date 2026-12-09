package nodeclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// malformedChallenges edit the wire form of a well-formed challenge into each
// shape that the challenge rule of validateQualification refuses.
var malformedChallenges = map[string]struct {
	mangle func(map[string]any)
	reason string
}{
	"other node":       {func(m map[string]any) { m["node_id"] = strings.Repeat("f", 32) }, malformedNode},
	"other generation": {func(m map[string]any) { m["generation_sha256"] = strings.Repeat("e", 64) }, malformedGeneration},
	"epoch zero":       {func(m map[string]any) { m["epoch"] = 0 }, malformedEpoch},
	"short id":         {func(m map[string]any) { m["id"] = "1234" }, malformedID},
	"zero issued_at":   {func(m map[string]any) { m["issued_at"] = time.Time{} }, malformedWindow},
	"inverted window":  {func(m map[string]any) { m["expires_at"] = m["issued_at"] }, malformedWindow},
	"long window": {func(m map[string]any) {
		issued, _ := time.Parse(time.RFC3339Nano, m["issued_at"].(string))
		m["expires_at"] = issued.Add(6*time.Minute + time.Second)
	}, malformedWindow},
	"undecodable": {func(m map[string]any) { m["id"] = 7 }, malformedUndecodable},
	"oversized":   {func(m map[string]any) { m["padding"] = strings.Repeat("x", 65536) }, malformedOversized},
}

func readStateFile(t *testing.T, cfg Config) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "identity.json"))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// A malformed challenge reply used to be installed in memory before
// validation refused it. The heartbeat was fatal, the next save of any other
// state persisted the challenge (Open then refused the state on every start),
// and each restart received the same reply for the same key: a crash loop
// that ends at the unit's start limit. Now the reply is refused before the
// commit with a typed, deferred reason: nothing is installed or saved, no
// smoke runs, the same key is repeated across a restart, and a corrected
// control plane heals with the same key and no operator step.
func TestMalformedQualificationChallengeNeverRetained(t *testing.T) {
	g := testQualificationObservation()
	for name, tc := range malformedChallenges {
		t.Run(name, func(t *testing.T) {
			cp, cfg := newRenewalCP(t, g)
			cp.mangleChallenge = tc.mangle
			var mu sync.Mutex
			smokes := 0
			smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
				mu.Lock()
				smokes++
				mu.Unlock()
				cp.mu.Lock()
				defer cp.mu.Unlock()
				return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
			}
			generation := func() hostruntime.GenerationObservation { return g }
			c := qualificationTestClient(t, cfg, generation, smoke, nil)
			defer func() { c.Close() }()
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			want := "qualification challenge from control plane not retained: " + tc.reason
			var key string
			for attempt := 0; attempt < 4; attempt++ {
				e := c.Heartbeat(context.Background())
				if !HeartbeatAccepted(e) || !QualificationChallengeMalformed(e) || Retryable(e) || QualificationRefused(e) || QualificationRecoveryRequired(e) || errors.Unwrap(e).Error() != want {
					t.Fatal("malformed challenge was not deferred", attempt, e)
				}
				c.mu.Lock()
				p := c.state.Qualification
				if p == nil || p.Challenge != nil || p.Started || p.Receipt != nil || p.Accepted != nil || p.RetirementKey != "" {
					c.mu.Unlock()
					t.Fatal("malformed challenge changed progress", attempt)
				}
				if attempt == 0 {
					key = p.Key
				} else if p.Key != key {
					c.mu.Unlock()
					t.Fatal("request key replaced", attempt)
				}
				// A save of any other state must not persist the reply.
				if e := c.save(); e != nil {
					c.mu.Unlock()
					t.Fatal(e)
				}
				c.mu.Unlock()
				if bytes.Contains(readStateFile(t, cfg), []byte(`"challenge"`)) {
					t.Fatal("malformed challenge persisted", attempt)
				}
				if attempt == 1 {
					// The restart that used to fail in Open or exit again.
					c.Close()
					c = qualificationTestClient(t, cfg, generation, smoke, nil)
				}
			}
			cp.mu.Lock()
			if cp.challenges != 4 || len(cp.keys) != 1 || cp.keys[0] != key || len(cp.results) != 0 || smokes != 0 {
				cp.mu.Unlock()
				t.Fatal("challenge not repeated for the same key, or qualification work ran", cp.challenges, len(cp.keys), len(cp.results), smokes)
			}
			cp.mangleChallenge = nil
			cp.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e != nil {
				t.Fatal("corrected control plane did not heal", e)
			}
			p := c.state.Qualification
			if p.Accepted == nil || p.Key != key || smokes != 1 || p.Challenge.ID != cp.issued[0].ID {
				t.Fatal("no qualification with the same key after the correction")
			}
		})
	}
}

// A generation change while the challenge is malformed archives the key-only
// progress and starts fresh, so the refusal leaves nothing that blocks later
// renewals; a revocation still stops the node at the refused request.
func TestMalformedQualificationChallengeGenerationChangeAndRevocation(t *testing.T) {
	g1, g2 := testQualificationObservation(), otherQualificationObservation()
	cp, cfg := newRenewalCP(t, g1)
	cp.mangleChallenge = malformedChallenges["other node"].mangle
	var mu sync.Mutex
	current := g1
	generation := func() hostruntime.GenerationObservation {
		mu.Lock()
		defer mu.Unlock()
		return current
	}
	smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return testQualificationReceipt(cp.issued[len(cp.issued)-1], generation()), nil
	}
	c := qualificationTestClient(t, cfg, generation, smoke, nil)
	defer c.Close()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !QualificationChallengeMalformed(e) {
		t.Fatal(e)
	}
	key := c.state.Qualification.Key
	cp.mu.Lock()
	cp.g = g2
	cp.mangleChallenge = nil
	cp.mu.Unlock()
	mu.Lock()
	current = g2
	mu.Unlock()
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	if p := c.state.Qualification; p.Accepted == nil || p.Key == key || p.Generation != g2.SHA256 {
		t.Fatal("no fresh qualification on the new generation")
	}
	if a := readQualificationArchive(t, cfg, key); a.Reason != "generation_changed" || a.Progress.Challenge != nil || a.Progress.Started {
		t.Fatal("key-only progress not archived unchanged", a.Reason)
	}
	// Revocation answered at the challenge request itself still stops it.
	c.mu.Lock()
	c.state.Qualification = nil
	c.qualificationEpoch++
	c.mu.Unlock()
	cp.mu.Lock()
	cp.mangleChallenge = malformedChallenges["other node"].mangle
	cp.revokeQualification = true
	cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) || QualificationChallengeMalformed(e) {
		t.Fatal("revocation not reported", e)
	}
	if _, e := os.Stat(filepath.Join(cfg.StateDirectory, "revoked.json")); e != nil {
		t.Fatal("no revocation marker", e)
	}
}

// commitQualification restores progress that fails validation, so nothing
// invalid stays in memory for a later save to persist. This is the backstop
// for every commit, including an acceptance the control plane got wrong.
func TestCommitQualificationRestoresInvalidProgress(t *testing.T) {
	g := testQualificationObservation()
	node := strings.Repeat("2", 32)
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
	r := testQualificationReceipt(q, g)
	bad := q
	bad.NodeID = strings.Repeat("f", 32)
	wrongAccept := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: strings.Repeat("0", 64), AcceptedAt: time.Now().UTC(), ValidUntil: time.Now().UTC().Add(15 * time.Minute), Scope: "linux_smoke_only"}
	for name, tc := range map[string]struct {
		start qualificationProgress
		apply func(p *qualificationProgress)
	}{
		"challenge":  {qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256}, func(p *qualificationProgress) { p.Challenge = &bad }},
		"acceptance": {qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r}, func(p *qualificationProgress) { p.Accepted = &wrongAccept }},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := tc.start
			c := &Client{cfg: Config{StateDirectory: dir}, state: state{NodeID: node, Qualification: &p}, qualificationEpoch: 7}
			if e := c.validateQualification(); e != nil {
				t.Fatal("start progress invalid", e)
			}
			v := c.qualificationViewLocked(&p)
			if e := c.commitQualification(&p, &v, func() { tc.apply(&p) }); e == nil || e.Error() != "invalid persisted qualification progress" {
				t.Fatal("invalid progress committed", e)
			}
			if p != tc.start || c.qualificationEpoch != 7 || v.epoch != 7 || v.progress != tc.start || c.validateQualification() != nil {
				t.Fatal("progress not restored", c.qualificationEpoch)
			}
			if _, e := os.Stat(filepath.Join(dir, "identity.json")); !os.IsNotExist(e) {
				t.Fatal("state saved", e)
			}
			// The restored progress still commits normally.
			if e := c.commitQualification(&p, &v, func() {}); e != nil || c.qualificationEpoch != 8 {
				t.Fatal("valid commit refused", e)
			}
		})
	}
}

func TestQualificationChallengeMalformedClass(t *testing.T) {
	m := &qualificationMalformedChallenge{reason: malformedNode}
	d := qualificationHeartbeatError(m)
	if !HeartbeatAccepted(d) || Retryable(d) || QualificationRecoveryRequired(d) || QualificationRefused(d) || QualificationReceiptUnusable(d) || errors.Unwrap(d) != error(m) {
		t.Fatal("not deferred in its own class", d)
	}
	if QualificationChallengeMalformed(nil) || QualificationChallengeMalformed(errInvalidControlPlaneResponse) || QualificationChallengeMalformed(qualificationRefusal("challenge", &RequestError{Status: 409})) || QualificationChallengeMalformed(&qualificationUnusableReceipt{}) {
		t.Fatal("predicate leaks")
	}
	// An undecodable reply outside the challenge stays fatal.
	if HeartbeatAccepted(qualificationHeartbeatError(errInvalidControlPlaneResponse)) || errInvalidControlPlaneResponse.Error() != "invalid control-plane response" {
		t.Fatal("bare invalid response deferred")
	}
	if m.Error() != "qualification challenge from control plane not retained: names another node" {
		t.Fatal("message", m.Error())
	}
	pinned := map[string]string{malformedUndecodable: "reply undecodable", malformedOversized: "reply over 64 KiB", malformedID: "invalid challenge ID", malformedNode: "names another node", malformedEpoch: "invalid epoch", malformedGeneration: "names another host generation", malformedWindow: "invalid validity window"}
	for got, want := range pinned {
		if got != want {
			t.Fatal("pinned reason", got)
		}
	}
	// challengeDefect agrees with validateQualification on every shape.
	g := testQualificationObservation()
	node := strings.Repeat("2", 32)
	now := time.Now().UTC()
	ok := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(6 * time.Minute)}
	edit := func(f func(*qualificationChallenge)) qualificationChallenge { q := ok; f(&q); return q }
	for name, tc := range map[string]struct {
		q    qualificationChallenge
		want string
	}{
		"valid, 6 min":     {ok, ""},
		"valid, 1 ns":      {edit(func(q *qualificationChallenge) { q.ExpiresAt = q.IssuedAt.Add(1) }), ""},
		"epoch 9":          {edit(func(q *qualificationChallenge) { q.Epoch = 9 }), ""},
		"upper-case id":    {edit(func(q *qualificationChallenge) { q.ID = strings.Repeat("A", 32) }), malformedID},
		"empty id":         {edit(func(q *qualificationChallenge) { q.ID = "" }), malformedID},
		"other node":       {edit(func(q *qualificationChallenge) { q.NodeID = strings.Repeat("f", 32) }), malformedNode},
		"empty node":       {edit(func(q *qualificationChallenge) { q.NodeID = "" }), malformedNode},
		"epoch 0":          {edit(func(q *qualificationChallenge) { q.Epoch = 0 }), malformedEpoch},
		"epoch -1":         {edit(func(q *qualificationChallenge) { q.Epoch = -1 }), malformedEpoch},
		"other generation": {edit(func(q *qualificationChallenge) { q.GenerationSHA256 = strings.Repeat("e", 64) }), malformedGeneration},
		"zero issued":      {edit(func(q *qualificationChallenge) { q.IssuedAt = time.Time{} }), malformedWindow},
		// Only the zero check refuses this one: the window itself is valid.
		"zero issued, 1 min": {edit(func(q *qualificationChallenge) { q.IssuedAt = time.Time{}; q.ExpiresAt = q.IssuedAt.Add(time.Minute) }), malformedWindow},
		"equal":              {edit(func(q *qualificationChallenge) { q.ExpiresAt = q.IssuedAt }), malformedWindow},
		"inverted":           {edit(func(q *qualificationChallenge) { q.ExpiresAt = q.IssuedAt.Add(-time.Second) }), malformedWindow},
		"6 min + 1 ns":       {edit(func(q *qualificationChallenge) { q.ExpiresAt = q.IssuedAt.Add(6*time.Minute + 1) }), malformedWindow},
	} {
		if got := challengeDefect(tc.q, node, g.SHA256); got != tc.want {
			t.Fatal(name, got)
		}
		q := tc.q
		c := &Client{state: state{NodeID: node, Qualification: &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q}}}
		if (c.validateQualification() == nil) != (tc.want == "") {
			t.Fatal(name, "disagrees with validateQualification")
		}
	}
}
