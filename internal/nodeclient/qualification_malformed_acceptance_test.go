package nodeclient

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// malformedAcceptances edit the wire form of a well-formed acceptance into
// each shape that the acceptance rule of validateQualification refuses.
var malformedAcceptances = map[string]struct {
	mangle func(map[string]any)
	reason string
}{
	"other challenge":  {func(m map[string]any) { m["challenge_id"] = strings.Repeat("f", 32) }, malformedAcceptanceChallenge},
	"other epoch":      {func(m map[string]any) { m["epoch"] = 2 }, malformedAcceptanceEpoch},
	"other generation": {func(m map[string]any) { m["generation_sha256"] = strings.Repeat("e", 64) }, malformedGeneration},
	"other receipt":    {func(m map[string]any) { m["receipt_sha256"] = strings.Repeat("0", 64) }, malformedAcceptanceReceipt},
	"other scope":      {func(m map[string]any) { m["scope"] = "linux_full" }, malformedAcceptanceScope},
	"ready":            {func(m map[string]any) { m["ready"] = true }, malformedAcceptanceReady},
	"zero accepted_at": {func(m map[string]any) { m["accepted_at"] = time.Time{} }, malformedWindow},
	"inverted window":  {func(m map[string]any) { m["valid_until"] = m["accepted_at"] }, malformedWindow},
	"long window": {func(m map[string]any) {
		accepted, _ := time.Parse(time.RFC3339Nano, m["accepted_at"].(string))
		m["valid_until"] = accepted.Add(16*time.Minute + time.Second)
	}, malformedWindow},
	"undecodable": {func(m map[string]any) { m["epoch"] = "one" }, malformedUndecodable},
	"oversized":   {func(m map[string]any) { m["padding"] = strings.Repeat("x", 65536) }, malformedOversized},
}

// A malformed acceptance reply was kept out of memory and state by the commit
// backstop (#620), but the heartbeat returned the bare validation error: `run`
// exited, and each restart re-sent the retained receipt, met the same reply
// and exited again until the unit's start limit. Now the reply is refused
// before the commit with a typed, deferred reason: no acceptance is installed
// or saved, the node is not qualified on it, no smoke reruns, the same receipt
// is re-sent for the same key across a restart, and a corrected control plane
// heals with that key and receipt and no operator step.
func TestMalformedQualificationAcceptanceNeverRetained(t *testing.T) {
	g := testQualificationObservation()
	for name, tc := range malformedAcceptances {
		t.Run(name, func(t *testing.T) {
			cp, cfg := newRenewalCP(t, g)
			cp.mangleAcceptance = tc.mangle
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
			var key, challenge, receipt string
			for attempt := 0; attempt < 4; attempt++ {
				e := c.Heartbeat(context.Background())
				c.mu.Lock()
				p := c.state.Qualification
				if p == nil || p.Challenge == nil || !p.Started || p.Receipt == nil || p.Accepted != nil || p.RetirementKey != "" || p.ProvenanceSHA256 != "" || p.ProvenanceUnavailable {
					c.mu.Unlock()
					t.Fatal("malformed acceptance changed progress", attempt)
				}
				if attempt == 0 {
					key, challenge, receipt = p.Key, p.Challenge.ID, receiptDigest(*p.Receipt)
				} else if p.Key != key || p.Challenge.ID != challenge || receiptDigest(*p.Receipt) != receipt {
					c.mu.Unlock()
					t.Fatal("retained attempt replaced", attempt)
				}
				// A save of any other state must not persist the reply.
				if e := c.save(); e != nil {
					c.mu.Unlock()
					t.Fatal(e)
				}
				c.mu.Unlock()
				want := "qualification acceptance of challenge " + challenge + " from control plane not retained: " + tc.reason
				if !HeartbeatAccepted(e) || !QualificationAcceptanceMalformed(e) || Retryable(e) || QualificationRefused(e) || QualificationRecoveryRequired(e) || QualificationChallengeMalformed(e) || QualificationReceiptUnusable(e) || errors.Unwrap(e).Error() != want {
					t.Fatal("malformed acceptance was not deferred", attempt, e)
				}
				if bytes.Contains(readStateFile(t, cfg), []byte(`"accepted"`)) {
					t.Fatal("malformed acceptance persisted", attempt)
				}
				if attempt == 1 {
					// The restart that used to exit again at once.
					c.Close()
					c = qualificationTestClient(t, cfg, generation, smoke, nil)
				}
			}
			cp.mu.Lock()
			if cp.challenges != 1 || len(cp.keys) != 1 || cp.keys[0] != key || len(cp.results) != 4 || smokes != 1 {
				cp.mu.Unlock()
				t.Fatal("receipt not re-sent for the same attempt, or qualification work reran", cp.challenges, len(cp.keys), len(cp.results), smokes)
			}
			for i, r := range cp.results {
				if receiptDigest(r) != receipt {
					cp.mu.Unlock()
					t.Fatal("another receipt sent", i)
				}
			}
			cp.mangleAcceptance = nil
			cp.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e != nil {
				t.Fatal("corrected control plane did not heal", e)
			}
			p := c.state.Qualification
			if p.Accepted == nil || p.Key != key || p.Challenge.ID != challenge || p.Accepted.ReceiptSHA256 != receipt || smokes != 1 || len(cp.results) != 5 {
				t.Fatal("no acceptance of the same attempt after the correction")
			}
		})
	}
}

// The malformed acceptance leaves the same exits as a refused result: local
// expiry stops the re-sends and waits for explicit recovery, which retires
// the exact attempt; a generation change archives the attempt; and a
// revocation answered at the result request still stops the node.
func TestMalformedQualificationAcceptanceExits(t *testing.T) {
	g1, g2 := testQualificationObservation(), otherQualificationObservation()
	setup := func(t *testing.T) (*renewalCP, Config, *Client, func(hostruntime.GenerationObservation), *int) {
		cp, cfg := newRenewalCP(t, g1)
		cp.mangleAcceptance = malformedAcceptances["other receipt"].mangle
		var mu sync.Mutex
		current, smokes := g1, 0
		generation := func() hostruntime.GenerationObservation {
			mu.Lock()
			defer mu.Unlock()
			return current
		}
		set := func(g hostruntime.GenerationObservation) {
			mu.Lock()
			current = g
			mu.Unlock()
		}
		smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			mu.Lock()
			smokes++
			mu.Unlock()
			cp.mu.Lock()
			defer cp.mu.Unlock()
			return testQualificationReceipt(cp.issued[len(cp.issued)-1], generation()), nil
		}
		c := qualificationTestClient(t, cfg, generation, smoke, nil)
		t.Cleanup(func() { c.Close() })
		if e := c.EnsureEnrolled(context.Background()); e != nil {
			t.Fatal(e)
		}
		if e := c.Heartbeat(context.Background()); !QualificationAcceptanceMalformed(e) {
			t.Fatal(e)
		}
		return cp, cfg, c, set, &smokes
	}
	t.Run("expiry and recovery", func(t *testing.T) {
		cp, cfg, c, _, smokes := setup(t)
		p := c.state.Qualification
		key, challenge, receipt := p.Key, *p.Challenge, receiptDigest(*p.Receipt)
		p.Challenge.IssuedAt, p.Challenge.ExpiresAt = time.Now().Add(-6*time.Minute), time.Now().Add(-time.Minute)
		if e := qualificationHeartbeatError(c.qualify(context.Background(), g1.SHA256, false)); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationExpired) {
			t.Fatal("expired malformed acceptance", e)
		}
		cp.mu.Lock()
		if len(cp.results) != 1 {
			t.Fatal("result re-sent after local expiry", len(cp.results))
		}
		cp.mu.Unlock()
		*p.Challenge = challenge
		if e := c.RecoverQualification(context.Background()); e != nil {
			t.Fatal("recovery of a malformed acceptance", e)
		}
		archived := readQualificationArchive(t, cfg, key)
		if archived.Reason != "explicit_retirement" || archived.Progress.Receipt == nil || receiptDigest(*archived.Progress.Receipt) != receipt || archived.Progress.Accepted != nil {
			t.Fatal("receipt not archived unchanged, or acceptance archived", archived.Reason)
		}
		cp.mu.Lock()
		cp.mangleAcceptance = nil
		cp.mu.Unlock()
		if e := c.Heartbeat(context.Background()); e != nil {
			t.Fatal("fresh qualification after recovery", e)
		}
		if q := c.state.Qualification; q.Key == key || q.Accepted == nil || *smokes != 2 {
			t.Fatal("recovery did not lead to fresh qualification", *smokes)
		}
	})
	t.Run("generation change", func(t *testing.T) {
		cp, cfg, c, set, smokes := setup(t)
		key := c.state.Qualification.Key
		cp.mu.Lock()
		cp.g = g2
		cp.mangleAcceptance = nil
		cp.mu.Unlock()
		set(g2)
		if e := c.Heartbeat(context.Background()); e != nil {
			t.Fatal(e)
		}
		if p := c.state.Qualification; p.Accepted == nil || p.Key == key || p.Generation != g2.SHA256 || *smokes != 2 {
			t.Fatal("no fresh qualification on the new generation")
		}
		if a := readQualificationArchive(t, cfg, key); a.Reason != "generation_changed" || a.Progress.Receipt == nil || a.Progress.Accepted != nil {
			t.Fatal("attempt not archived without acceptance", a.Reason)
		}
	})
	t.Run("revocation", func(t *testing.T) {
		cp, cfg, c, _, _ := setup(t)
		cp.mu.Lock()
		cp.revokeQualification = true
		cp.mu.Unlock()
		if e := c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) || QualificationAcceptanceMalformed(e) {
			t.Fatal("revocation not reported", e)
		}
		if _, e := os.Stat(filepath.Join(cfg.StateDirectory, "revoked.json")); e != nil {
			t.Fatal("no revocation marker", e)
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if len(cp.revokedQualification) != 1 || cp.revokedQualification[0] != "/v1/nodes/qualification/result" {
			t.Fatal("revocation not answered at the result request", cp.revokedQualification)
		}
	})
	t.Run("identity refusal stays fatal", func(t *testing.T) {
		for _, status := range []int{401, 403} {
			cp, _, c, _, _ := setup(t)
			cp.mu.Lock()
			cp.refuseResult = status
			cp.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e == nil || HeartbeatAccepted(e) || QualificationAcceptanceMalformed(e) || QualificationRefused(e) {
				t.Fatal("identity refusal deferred", status, e)
			}
		}
	})
}

func TestQualificationAcceptanceMalformedClass(t *testing.T) {
	m := &qualificationMalformedAcceptance{challenge: strings.Repeat("1", 32), reason: malformedAcceptanceReceipt}
	d := qualificationHeartbeatError(m)
	if !HeartbeatAccepted(d) || Retryable(d) || QualificationRecoveryRequired(d) || QualificationRefused(d) || QualificationReceiptUnusable(d) || QualificationChallengeMalformed(d) || errors.Unwrap(d) != error(m) {
		t.Fatal("not deferred in its own class", d)
	}
	if QualificationAcceptanceMalformed(nil) || QualificationAcceptanceMalformed(errInvalidControlPlaneResponse) || QualificationAcceptanceMalformed(qualificationRefusal("result", &RequestError{Status: 409})) || QualificationAcceptanceMalformed(&qualificationMalformedChallenge{}) || QualificationAcceptanceMalformed(&qualificationUnusableReceipt{}) {
		t.Fatal("predicate leaks")
	}
	if m.Error() != "qualification acceptance of challenge 11111111111111111111111111111111 from control plane not retained: names another receipt" {
		t.Fatal("message", m.Error())
	}
	pinned := map[string]string{malformedAcceptanceChallenge: "names another challenge", malformedAcceptanceEpoch: "names another epoch", malformedAcceptanceReceipt: "names another receipt", malformedAcceptanceScope: "invalid scope", malformedAcceptanceReady: "claims readiness"}
	for got, want := range pinned {
		if got != want {
			t.Fatal("pinned reason", got)
		}
	}
	// acceptanceDefect agrees with validateQualification on every shape.
	g := testQualificationObservation()
	node := strings.Repeat("2", 32)
	now := time.Now().UTC()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 3, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	r := testQualificationReceipt(q, g)
	ok := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), AcceptedAt: now, ValidUntil: now.Add(16 * time.Minute), Scope: "linux_smoke_only"}
	edit := func(f func(*qualificationAccepted)) qualificationAccepted { a := ok; f(&a); return a }
	for name, tc := range map[string]struct {
		a    qualificationAccepted
		want string
	}{
		"valid, 16 min":     {ok, ""},
		"valid, 1 ns":       {edit(func(a *qualificationAccepted) { a.ValidUntil = a.AcceptedAt.Add(1) }), ""},
		"other challenge":   {edit(func(a *qualificationAccepted) { a.ChallengeID = strings.Repeat("f", 32) }), malformedAcceptanceChallenge},
		"empty challenge":   {edit(func(a *qualificationAccepted) { a.ChallengeID = "" }), malformedAcceptanceChallenge},
		"epoch 1":           {edit(func(a *qualificationAccepted) { a.Epoch = 1 }), malformedAcceptanceEpoch},
		"epoch 0":           {edit(func(a *qualificationAccepted) { a.Epoch = 0 }), malformedAcceptanceEpoch},
		"other generation":  {edit(func(a *qualificationAccepted) { a.GenerationSHA256 = strings.Repeat("e", 64) }), malformedGeneration},
		"other receipt":     {edit(func(a *qualificationAccepted) { a.ReceiptSHA256 = strings.Repeat("0", 64) }), malformedAcceptanceReceipt},
		"upper-case digest": {edit(func(a *qualificationAccepted) { a.ReceiptSHA256 = strings.ToUpper(a.ReceiptSHA256) }), malformedAcceptanceReceipt},
		"empty scope":       {edit(func(a *qualificationAccepted) { a.Scope = "" }), malformedAcceptanceScope},
		"ready":             {edit(func(a *qualificationAccepted) { a.Ready = true }), malformedAcceptanceReady},
		"zero accepted":     {edit(func(a *qualificationAccepted) { a.AcceptedAt = time.Time{} }), malformedWindow},
		// Only the zero check refuses this one: the window itself is valid.
		"zero accepted, 1 min": {edit(func(a *qualificationAccepted) {
			a.AcceptedAt = time.Time{}
			a.ValidUntil = a.AcceptedAt.Add(time.Minute)
		}), malformedWindow},
		"equal":         {edit(func(a *qualificationAccepted) { a.ValidUntil = a.AcceptedAt }), malformedWindow},
		"inverted":      {edit(func(a *qualificationAccepted) { a.ValidUntil = a.AcceptedAt.Add(-time.Second) }), malformedWindow},
		"16 min + 1 ns": {edit(func(a *qualificationAccepted) { a.ValidUntil = a.AcceptedAt.Add(16*time.Minute + 1) }), malformedWindow},
	} {
		if got := acceptanceDefect(tc.a, q, g.SHA256, r); got != tc.want {
			t.Fatal(name, got)
		}
		a, qq, rr := tc.a, q, r
		c := &Client{state: state{NodeID: node, Qualification: &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &qq, Started: true, Receipt: &rr, Accepted: &a}}}
		if (c.validateQualification() == nil) != (tc.want == "") {
			t.Fatal(name, "disagrees with validateQualification")
		}
	}
}

// Only a 200 reply over the response bound is typed (and then deferred at the
// qualification stages): an oversize refusal keeps the untyped error, so an
// oversize 401 or 403 stays fatal, and the message is unchanged for both.
func TestOversizedControlPlaneResponseOnlyTypedFor200(t *testing.T) {
	for _, status := range []int{200, 401, 403, 409, 500} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write([]byte(`{"padding":"` + strings.Repeat("x", 65536) + `"}`))
		}))
		c := &Client{cfg: Config{ServerURL: server.URL}, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
		var out map[string]any
		e := c.post(context.Background(), "/v1/nodes/qualification/result", map[string]string{}, &out, false)
		server.Close()
		if e == nil || e.Error() != "response exceeds bound" || errors.Is(e, errOversizedControlPlaneResponse) != (status == 200) || Retryable(e) {
			t.Fatal("oversize reply", status, e)
		}
		if status != 200 && (HeartbeatAccepted(qualificationHeartbeatError(qualificationRefusal("result", e))) || errors.Is(e, ErrNodeRevoked)) {
			t.Fatal("oversize refusal deferred", status)
		}
	}
}
