package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// qualificationTestClient opens cfg with a passing helper probe, the given
// generation source and smoke, and a lookup that fails the test unless set.
func qualificationTestClient(t *testing.T, cfg Config, generation func() hostruntime.GenerationObservation, smoke QualificationSmoke, lookup QualificationLookup) *Client {
	t.Helper()
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return generation(), nil }, smoke)
	if lookup == nil {
		lookup = func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			t.Error("unexpected helper lookup")
			return hostruntime.Receipt{}, false, errors.New("unexpected")
		}
	}
	c.SetQualificationLookup(lookup)
	return c
}

func otherQualificationObservation() hostruntime.GenerationObservation {
	g := testQualificationObservation()
	g.Generation.BootID = "11111111-89ab-cdef-0123-456789abcdef"
	b, _ := json.Marshal(g.Generation)
	h := sha256.Sum256(b)
	g.SHA256 = hex.EncodeToString(h[:])
	return g
}

func readQualificationArchive(t *testing.T, cfg Config, key string) qualificationArchive {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", key+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var archived qualificationArchive
	if e = json.Unmarshal(raw, &archived); e != nil {
		t.Fatal(e)
	}
	return archived
}

// H2, result stage: the control plane refuses the result of a valid smoke
// with a 4xx. That was fatal for `run`, and each restart re-posted the same
// retained receipt and exited again. Now the heartbeat is accepted and
// deferred, the same receipt is re-posted unchanged at each heartbeat (no
// rerun, no new challenge), and a passing refusal heals with no operator step.
func TestRefusedQualificationResultRepeatsUnchangedAndHeals(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	cp.refuseResult = 409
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
	open := func() *Client {
		return qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, smoke, nil)
	}
	c := open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	var retained string
	for attempt := 0; attempt < 4; attempt++ {
		e := c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !QualificationRefused(e) || Retryable(e) || QualificationRecoveryRequired(e) || QualificationReceiptUnusable(e) {
			t.Fatal("refused result was not deferred", attempt, e)
		}
		if got := errors.Unwrap(e).Error(); got != "qualification result refused by control plane (HTTP 409)" {
			t.Fatal("message", got)
		}
		p := c.state.Qualification
		if p == nil || p.Receipt == nil || !p.Receipt.ValidQualificationEvidence() || p.Accepted != nil || c.validateQualification() != nil {
			t.Fatal("valid receipt not retained", attempt)
		}
		if attempt == 0 {
			retained = receiptDigest(*p.Receipt)
		} else if receiptDigest(*p.Receipt) != retained {
			t.Fatal("retained receipt replaced", attempt)
		}
		if attempt%2 == 1 {
			c.Close()
			c = open()
		}
	}
	cp.mu.Lock()
	if smokes != 1 || len(cp.issued) != 1 || cp.challenges != 1 || len(cp.results) != 4 {
		t.Fatal("refused result reran or changed the request", smokes, len(cp.issued), cp.challenges, len(cp.results))
	}
	for _, r := range cp.results {
		if receiptDigest(r) != retained {
			t.Fatal("a different receipt was submitted")
		}
	}
	cp.refuseResult = 0
	cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("refusal did not heal", e)
	}
	if p := c.state.Qualification; p.Accepted == nil || p.Accepted.ReceiptSHA256 != retained || smokes != 1 {
		t.Fatal("healed acceptance does not bind the retained receipt")
	}
}

// A lasting result refusal stops being re-sent when the challenge expires
// locally: it then waits as an expired challenge, and explicit recovery
// retires the exact attempt, archives the refused receipt unchanged and lets a
// fresh qualification follow.
func TestRefusedQualificationResultExpiresIntoExplicitRecovery(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	cp.refuseResult = 400
	smokes := 0
	c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		smokes++
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
	}, nil)
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !QualificationRefused(e) || !strings.Contains(e.(*QualificationDeferred).Unwrap().Error(), "(HTTP 400)") {
		t.Fatal("refused result", e)
	}
	p := c.state.Qualification
	key, challenge, receipt := p.Key, *p.Challenge, receiptDigest(*p.Receipt)
	p.Challenge.IssuedAt, p.Challenge.ExpiresAt = time.Now().Add(-6*time.Minute), time.Now().Add(-time.Minute)
	if e := qualificationHeartbeatError(c.qualify(context.Background(), g.SHA256, false)); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationExpired) {
		t.Fatal("expired refused result", e)
	}
	cp.mu.Lock()
	if len(cp.results) != 1 {
		t.Fatal("result re-sent after local expiry", len(cp.results))
	}
	cp.mu.Unlock()
	*p.Challenge = challenge
	if e := c.RecoverQualification(context.Background()); e != nil {
		t.Fatal("recovery of a refused result", e)
	}
	archived := readQualificationArchive(t, cfg, key)
	if archived.Reason != "explicit_retirement" || archived.Progress.Receipt == nil || receiptDigest(*archived.Progress.Receipt) != receipt || archived.Progress.Accepted != nil {
		t.Fatal("refused receipt not archived unchanged", archived.Reason)
	}
	cp.mu.Lock()
	if cp.retired[challenge.ID] == "" {
		t.Error("control plane did not retire the refused challenge")
	}
	cp.refuseResult = 0
	cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("fresh qualification after recovery", e)
	}
	if q := c.state.Qualification; q.Key == key || q.Challenge.ID == challenge.ID || q.Accepted == nil || smokes != 2 {
		t.Fatal("recovery did not lead to fresh qualification", smokes)
	}
}

// H2, challenge stage: a refused challenge has no operation ID, so nothing
// runs. The same request key is asked again at each heartbeat and across
// restarts; a passing refusal heals with that key, and a generation change
// archives the key-only progress and starts afresh.
func TestRefusedQualificationChallengeRepeatsSameKey(t *testing.T) {
	g1, g2 := testQualificationObservation(), otherQualificationObservation()
	for _, exit := range []string{"heals", "generation change"} {
		t.Run(exit, func(t *testing.T) {
			cp, cfg := newRenewalCP(t, g1)
			cp.refuseChallenge = 409
			var mu sync.Mutex
			current, smokes := g1, 0
			generation := func() hostruntime.GenerationObservation {
				mu.Lock()
				defer mu.Unlock()
				return current
			}
			smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
				mu.Lock()
				smokes++
				g := current
				mu.Unlock()
				cp.mu.Lock()
				defer cp.mu.Unlock()
				return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
			}
			c := qualificationTestClient(t, cfg, generation, smoke, nil)
			defer func() { c.Close() }()
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			var key string
			for attempt := 0; attempt < 3; attempt++ {
				e := c.Heartbeat(context.Background())
				if !HeartbeatAccepted(e) || !QualificationRefused(e) || Retryable(e) || errors.Unwrap(e).Error() != "qualification challenge refused by control plane (HTTP 409)" {
					t.Fatal("refused challenge was not deferred", attempt, e)
				}
				p := c.state.Qualification
				if p == nil || p.Challenge != nil || p.Started || p.Receipt != nil {
					t.Fatal("refused challenge changed progress", attempt)
				}
				if attempt == 0 {
					key = p.Key
				} else if p.Key != key {
					t.Fatal("request key replaced", attempt)
				}
				if attempt == 1 {
					c.Close()
					c = qualificationTestClient(t, cfg, generation, smoke, nil)
				}
			}
			cp.mu.Lock()
			if cp.challenges != 3 || smokes != 0 {
				t.Fatal("challenge not repeated or smoke ran", cp.challenges, smokes)
			}
			cp.refuseChallenge = 0
			if exit == "generation change" {
				cp.g = g2
				mu.Lock()
				current = g2
				mu.Unlock()
			}
			cp.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e != nil {
				t.Fatal(exit, e)
			}
			p := c.state.Qualification
			if p.Accepted == nil || smokes != 1 {
				t.Fatal("no qualification after", exit)
			}
			if exit == "heals" {
				if p.Key != key {
					t.Fatal("healed with another key")
				}
				return
			}
			if p.Key == key || p.Generation != g2.SHA256 {
				t.Fatal("no fresh progress for the new generation")
			}
			archived := readQualificationArchive(t, cfg, key)
			if archived.Reason != "generation_changed" || archived.Progress.Challenge != nil || archived.Progress.Started {
				t.Fatal("key-only progress not archived unchanged", archived.Reason)
			}
		})
	}
}

// A challenge that keeps being refused, and qualification-recover, as the
// operator page describes it. "Known key": the control plane issued the key's
// challenge, the reply was lost, and the challenge expired (the real control
// plane then answers 409 unavailable for that key forever); recovery retires
// it and a fresh qualification follows. "Unknown key" (the 1,024 cap, or any
// refusal before a row exists): nothing was issued for the key, so there is
// nothing to retire. Recovery used to stop with "absence is unresolved" and
// leave its retirement marker, so the agent reported "recovery pending" for
// good and never asked for the challenge again (the #606 trap). Now it clears
// its own marker, keeps the key (a delayed challenge for it stays idempotent)
// and returns the typed qualificationKeyUnknown: the refusal is visible again
// at the next heartbeat, and the same key heals once the control plane issues
// it.
func TestRefusedQualificationChallengeRecovery(t *testing.T) {
	g := testQualificationObservation()
	for _, known := range []bool{true, false} {
		t.Run(map[bool]string{true: "known key", false: "unknown key"}[known], func(t *testing.T) {
			cp, cfg := newRenewalCP(t, g)
			cp.refuseChallenge = 409
			smokes := 0
			c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
				smokes++
				cp.mu.Lock()
				defer cp.mu.Unlock()
				return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
			}, nil)
			defer func() { c.Close() }()
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			if e := c.Heartbeat(context.Background()); !QualificationRefused(e) {
				t.Fatal("refused challenge", e)
			}
			key := c.state.Qualification.Key
			lost := strings.Repeat("9", 32)
			if known {
				now := time.Now().UTC()
				cp.mu.Lock()
				cp.keys = append(cp.keys, key)
				cp.issued = append(cp.issued, qualificationChallenge{ID: lost, NodeID: cp.node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now.Add(-6 * time.Minute), ExpiresAt: now.Add(-time.Minute)})
				cp.mu.Unlock()
			}
			e := c.RecoverQualification(context.Background())
			if !known {
				if !QualificationKeyUnknown(e) || QualificationRecoveryRequired(e) || Retryable(e) || e.Error() != errQualificationKeyUnknown.Error() {
					t.Fatal("recovery of an unknown key", e)
				}
				if p := c.state.Qualification; p == nil || p.Key != key || p.Challenge != nil || p.RetirementKey != "" || p.Retirement != nil {
					t.Fatal("unknown key: marker kept or key replaced")
				}
				cp.mu.Lock()
				if cp.retires != 0 || len(cp.retired) != 0 {
					t.Fatal("retirement requested for an unknown key")
				}
				before := cp.challenges
				cp.mu.Unlock()
				// The original reason is visible again, and the same request
				// (same key) is repeated.
				if e := c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !QualificationRefused(e) || errors.Is(e, errQualificationRecoveryPending) {
					t.Fatal("after unknown-key recovery", e)
				}
				cp.mu.Lock()
				if cp.challenges != before+1 || cp.keys != nil {
					t.Fatal("refused challenge not repeated", cp.challenges-before)
				}
				cp.refuseChallenge = 0
				cp.mu.Unlock()
				// Repeating recovery is idempotent.
				if e := c.RecoverQualification(context.Background()); !QualificationKeyUnknown(e) {
					t.Fatal("repeated unknown-key recovery", e)
				}
				if e := c.Heartbeat(context.Background()); e != nil {
					t.Fatal("same key after the control plane is fixed", e)
				}
				cp.mu.Lock()
				defer cp.mu.Unlock()
				if p := c.state.Qualification; p.Key != key || p.Accepted == nil || smokes != 1 || len(cp.keys) != 1 || cp.keys[0] != key || cp.retires != 0 {
					t.Fatal("unknown key did not heal with the same key", smokes)
				}
				return
			}
			if e != nil {
				t.Fatal("recovery of a known key", e)
			}
			archived := readQualificationArchive(t, cfg, key)
			if archived.Reason != "explicit_retirement" || archived.Progress.Challenge == nil || archived.Progress.Challenge.ID != lost || archived.Progress.Started || archived.Progress.Receipt != nil {
				t.Fatal("lost challenge not archived as never started", archived.Reason)
			}
			cp.mu.Lock()
			if cp.retired[lost] == "" {
				t.Error("control plane did not retire the lost challenge")
			}
			cp.refuseChallenge = 0
			cp.mu.Unlock()
			if e := c.Heartbeat(context.Background()); e != nil {
				t.Fatal("fresh qualification after recovery", e)
			}
			if p := c.state.Qualification; p.Key == key || p.Accepted == nil || smokes != 1 {
				t.Fatal("recovery did not lead to fresh qualification", smokes)
			}
		})
	}
}

// H2 keeps revocation: a node waiting on a refused request still stops with
// ErrNodeRevoked at its next heartbeat. Identity refusals stay fatal.
func TestRefusedQualificationStillStopsOnRevocation(t *testing.T) {
	g := testQualificationObservation()
	for _, stage := range []string{"challenge", "result", "at the refused request"} {
		t.Run(stage, func(t *testing.T) {
			cp, cfg := newRenewalCP(t, g)
			if stage == "challenge" {
				cp.refuseChallenge = 404
			} else {
				cp.refuseResult = 409
			}
			c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
				cp.mu.Lock()
				defer cp.mu.Unlock()
				return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
			}, nil)
			defer c.Close()
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			if e := c.Heartbeat(context.Background()); !QualificationRefused(e) {
				t.Fatal(e)
			}
			cp.mu.Lock()
			// The last case revokes only at the refused result request: the
			// verified revocation there is never typed as a refusal.
			if stage == "at the refused request" {
				cp.revokeQualification = true
			} else {
				cp.revoked = true
			}
			cp.mu.Unlock()
			e := c.Heartbeat(context.Background())
			if !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) || QualificationRefused(e) {
				t.Fatal("revocation while refused", e)
			}
			if _, e = os.Stat(filepath.Join(cfg.StateDirectory, revocationFile)); e != nil {
				t.Fatal("no revocation marker", e)
			}
		})
	}
	for _, status := range []int{401, 403} {
		cp, cfg := newRenewalCP(t, g)
		cp.refuseChallenge = status
		c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(context.Context, string, string) (hostruntime.Receipt, error) {
			t.Fatal("smoke without a challenge")
			return hostruntime.Receipt{}, nil
		}, nil)
		if e := c.EnsureEnrolled(context.Background()); e != nil {
			t.Fatal(e)
		}
		e := c.Heartbeat(context.Background())
		var r *RequestError
		if HeartbeatAccepted(e) || QualificationRefused(e) || !errors.As(e, &r) || r.Status != status {
			t.Fatal("identity refusal deferred", status, e)
		}
		c.Close()
	}
}

// uncleanFailedReceipt is the lab02 failed receipt with cleanup NOT verified:
// a guest, or its resources, may still be present.
func uncleanFailedReceipt(q qualificationChallenge, g hostruntime.GenerationObservation) hostruntime.Receipt {
	r := failedQualificationReceipt(q, g)
	r.Evidence.CleanupVerified = false
	r.Evidence.VMState = "Running"
	return r
}

// H3: a smoke reply without verified cleanup cannot be retained (persisted
// progress forbids it). It used to be installed in memory before validation
// refused it, so every later heartbeat failed validation and exited, and each
// restart replayed the smoke and exited again. Now it is never installed: the
// node stays up, Validating, with the started attempt and no receipt, runs no
// further smoke for that challenge in this process, and neither recovery nor a
// generation change treats the attempt as safely finished. Revocation still
// stops it.
func TestUnverifiedCleanupReceiptNeverRetained(t *testing.T) {
	g1, g2 := testQualificationObservation(), otherQualificationObservation()
	cp, cfg := newRenewalCP(t, g1)
	var mu sync.Mutex
	current, smokes, lookups := g1, 0, 0
	generation := func() hostruntime.GenerationObservation {
		mu.Lock()
		defer mu.Unlock()
		return current
	}
	var challenge qualificationChallenge
	smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		mu.Lock()
		smokes++
		mu.Unlock()
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return uncleanFailedReceipt(cp.issued[len(cp.issued)-1], g1), nil
	}
	lookup := func(_ context.Context, _, id string) (hostruntime.Receipt, bool, error) {
		lookups++
		if id != challenge.ID {
			t.Error("lookup of another operation", id)
		}
		return uncleanFailedReceipt(challenge, g1), true, nil
	}
	open := func() *Client { return qualificationTestClient(t, cfg, generation, smoke, lookup) }
	c := open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	want := "qualification smoke receipt for operation " + strings.Repeat("1", 32) + " not retained: cleanup unverified; host inspection required"
	check := func(step string, e error) {
		t.Helper()
		if !HeartbeatAccepted(e) || !QualificationReceiptUnusable(e) || Retryable(e) || QualificationRecoveryRequired(e) || QualificationRefused(e) || errors.Unwrap(e).Error() != want {
			t.Fatal(step, e)
		}
		p := c.state.Qualification
		if p == nil || p.Challenge == nil || !p.Started || p.Receipt != nil || c.validateQualification() != nil {
			t.Fatal(step, "unverified receipt installed or progress invalid")
		}
	}
	for i := 0; i < 3; i++ {
		check("first process", c.Heartbeat(context.Background()))
	}
	challenge = *c.state.Qualification.Challenge
	if smokes != 1 {
		t.Fatal("smoke repeated for the blocked challenge", smokes)
	}
	// A restart reloads the started attempt without a receipt and asks the
	// helper once more for the same operation (the lost-reply resume path).
	c.Close()
	c = open()
	if p := c.state.Qualification; p == nil || !p.Started || p.Receipt != nil {
		t.Fatal("persisted progress changed")
	}
	for i := 0; i < 2; i++ {
		check("after restart", c.Heartbeat(context.Background()))
	}
	if smokes != 2 {
		t.Fatal("expected one replay per process", smokes)
	}
	// A generation change does not finish the attempt: the helper's history
	// is read once (read-only) and holds only the unverified receipt, so the
	// attempt waits as the previous generation's unresolved attempt, and
	// nothing runs.
	mu.Lock()
	current = g2
	mu.Unlock()
	cp.mu.Lock()
	cp.g = g2
	cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationPreviousUnsolved) {
		t.Fatal("generation change", e)
	}
	// Explicit recovery refuses the same receipt and retires nothing.
	c.Close()
	c = open()
	e := c.RecoverQualification(context.Background())
	if !QualificationReceiptUnusable(e) || !strings.Contains(e.Error(), unusableCleanupUnverified) || lookups != 2 {
		t.Fatal("recovery accepted an unverified receipt", e, lookups)
	}
	p := c.state.Qualification
	if p == nil || p.Receipt != nil || p.Fence != nil || p.Retirement != nil || c.validateQualification() != nil {
		t.Fatal("recovery changed the attempt")
	}
	cp.mu.Lock()
	if len(cp.retired) != 0 || len(cp.results) != 0 {
		t.Fatal("unverified attempt retired or submitted")
	}
	cp.mu.Unlock()
	// The interrupted recovery keeps the agent up as recovery-pending.
	if e = c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationRecoveryPending) {
		t.Fatal("after refused recovery", e)
	}
	cp.mu.Lock()
	cp.revoked = true
	cp.mu.Unlock()
	if e = c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) {
		t.Fatal("revocation", e)
	}
	if _, e = os.Stat(filepath.Join(cfg.StateDirectory, revocationFile)); e != nil {
		t.Fatal("no revocation marker", e)
	}
	if smokes != 2 {
		t.Fatal("smoke ran again", smokes)
	}
}

// The class boundaries: which refusals are deferred, the pinned messages, and
// the one-challenge scope of the unusable-receipt latch.
func TestQualificationRefusedAndUnusableClass(t *testing.T) {
	cause := map[int]bool{400: true, 404: true, 409: true, 413: true, 422: true, 499: true, 401: false, 403: false, 204: false, 304: false, 399: false}
	for status, refused := range cause {
		in := &RequestError{Status: status}
		out := qualificationRefusal("result", in)
		if QualificationRefused(out) != refused || (!refused && out != error(in)) {
			t.Fatal("refusal mapping", status, out)
		}
		if refused && out.Error() != "qualification result refused by control plane (HTTP "+strconv.Itoa(status)+")" {
			t.Fatal("message", out.Error())
		}
	}
	for _, e := range []error{&RequestError{Status: 429, Retryable: true}, &RequestError{Status: 503, Retryable: true}, &RequestError{Retryable: true}, ErrNodeRevoked, errors.New("invalid control-plane response"), errStateChanged} {
		if out := qualificationRefusal("challenge", e); out != e || QualificationRefused(out) {
			t.Fatal("not a refusal", e)
		}
	}
	// Deferred, and the typed errors do not leak into other classes.
	refused := qualificationRefusal("challenge", &RequestError{Status: 409})
	unusable := &qualificationUnusableReceipt{challenge: strings.Repeat("1", 32), reason: unusableMismatch}
	for _, e := range []error{refused, unusable} {
		d := qualificationHeartbeatError(e)
		if !HeartbeatAccepted(d) || Retryable(d) || QualificationRecoveryRequired(d) || errors.Unwrap(d) != e {
			t.Fatal("not deferred", e)
		}
	}
	if QualificationRefused(unusable) || QualificationReceiptUnusable(refused) || QualificationRefused(nil) || QualificationReceiptUnusable(nil) {
		t.Fatal("predicates")
	}
	// A bare refusal outside qualify (heartbeat, rotation) stays fatal.
	if e := qualificationHeartbeatError(&RequestError{Status: 409}); HeartbeatAccepted(e) {
		t.Fatal("bare 409 deferred")
	}
	// Mismatched receipts are unusable before validation would refuse them.
	g, other := testQualificationObservation(), otherQualificationObservation()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: strings.Repeat("2", 32), Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute)}
	p := qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true}
	wrongOp := testQualificationReceipt(q, g)
	wrongOp.OperationID = strings.Repeat("4", 32)
	for name, tc := range map[string]struct {
		r    hostruntime.Receipt
		want string
	}{
		"clean valid":  {testQualificationReceipt(q, g), ""},
		"clean failed": {failedQualificationReceipt(q, g), ""},
		"unclean":      {uncleanFailedReceipt(q, g), unusableCleanupUnverified},
		"other gen":    {testQualificationReceipt(q, other), unusableMismatch},
		"other op":     {wrongOp, unusableMismatch},
		// Unverified cleanup outranks the generation mismatch: it is the
		// condition that needs host inspection.
		"unclean, gen": {uncleanFailedReceipt(q, other), unusableCleanupUnverified},
	} {
		u := unusableReceipt(p, tc.r)
		// Only a clean receipt for the operation that differs in its host
		// generation is the abandonable other-generation receipt.
		if otherGenerationReceipt(p, tc.r) != (name == "other gen") {
			t.Fatal(name, "other-generation predicate")
		}
		if (u == nil) != (tc.want == "") || (u != nil && (u.reason != tc.want || u.challenge != q.ID)) {
			t.Fatal(name, u)
		}
		// Agreement with the persisted-progress rule.
		c := &Client{state: state{NodeID: q.NodeID, Qualification: &qualificationProgress{Key: p.Key, Generation: p.Generation, Challenge: &q, Started: true, Receipt: &tc.r}}}
		if (c.validateQualification() == nil) != (u == nil) {
			t.Fatal(name, "disagrees with validateQualification")
		}
	}
	if unusableCleanupUnverified != "cleanup unverified; host inspection required" || unusableMismatch != "receipt names another operation or host generation; host inspection required" {
		t.Fatal("pinned reasons")
	}
	// The latch blocks only its own challenge.
	smokes := 0
	c := &Client{cfg: Config{StateDirectory: t.TempDir()}, state: state{NodeID: q.NodeID, Qualification: &qualificationProgress{Key: p.Key, Generation: g.SHA256, Challenge: &q, Started: true}}, qualificationSmoke: func(context.Context, string, string) (hostruntime.Receipt, error) {
		smokes++
		return uncleanFailedReceipt(q, g), nil
	}}
	c.qualificationUnusable = &qualificationUnusableReceipt{challenge: strings.Repeat("5", 32), reason: unusableCleanupUnverified}
	if e := c.qualify(context.Background(), g.SHA256, false); !QualificationReceiptUnusable(e) || smokes != 1 || c.qualificationUnusable.challenge != q.ID {
		t.Fatal("latch of another challenge blocked this one", e, smokes)
	}
	if e := c.qualify(context.Background(), g.SHA256, false); !QualificationReceiptUnusable(e) || smokes != 1 {
		t.Fatal("latch did not block its challenge", e, smokes)
	}
}
