package nodeclient

import (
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

// unknownKeyFixture is an enrolled node whose challenge the control plane
// refuses (409) before any row exists, so progress holds only the request key.
type unknownKeyFixture struct {
	cp     *renewalCP
	cfg    Config
	g, cur hostruntime.GenerationObservation
	mu     sync.Mutex
	smokes int
}

func newUnknownKeyFixture(t *testing.T) (*unknownKeyFixture, *Client, string) {
	t.Helper()
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	cp.refuseChallenge = 409
	f := &unknownKeyFixture{cp: cp, cfg: cfg, g: g, cur: g}
	c := f.open(t)
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !QualificationRefused(e) {
		t.Fatal("refused challenge", e)
	}
	return f, c, c.state.Qualification.Key
}

func (f *unknownKeyFixture) open(t *testing.T) *Client {
	t.Helper()
	return qualificationTestClient(t, f.cfg, func() hostruntime.GenerationObservation {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.cur
	}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		f.mu.Lock()
		f.smokes++
		f.mu.Unlock()
		f.cp.mu.Lock()
		defer f.cp.mu.Unlock()
		return testQualificationReceipt(f.cp.issued[len(f.cp.issued)-1], f.cp.g), nil
	}, nil)
}

// legacyMarker writes the state a release before this change left after an
// unknown-key recovery: key-only progress behind a retirement marker.
func legacyMarker(t *testing.T, c *Client) string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Qualification.RetirementKey = strings.Repeat("7", 32)
	if e := c.save(); e != nil {
		t.Fatal(e)
	}
	return c.state.Qualification.RetirementKey
}

func (f *unknownKeyFixture) counts() (challenges, statuses, retires int) {
	f.cp.mu.Lock()
	defer f.cp.mu.Unlock()
	return f.cp.challenges, f.cp.statuses, f.cp.retires
}

// The #606 trap across restarts. A node already carrying the marker (left by
// an earlier release) reports recovery pending with the retained condition
// rather than a bare marker and asks for no challenge, at every start. One
// qualification-recover then ends it with the typed unknown-key result and
// clears the marker durably; the next start reports the original refusal for
// the same key, and the same key qualifies once the control plane issues it.
// Nothing is retired, archived or run before that.
func TestUnknownKeyRecoveryClearsMarkerAcrossRestart(t *testing.T) {
	f, c, key := newUnknownKeyFixture(t)
	legacyMarker(t, c)
	c.Close()
	for start := 0; start < 2; start++ {
		c = f.open(t)
		before, _, _ := f.counts()
		e := c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !errors.Is(e, errQualificationRecoveryPending) || QualificationRefused(e) {
			t.Fatal("marked start", start, e)
		}
		if got := errors.Unwrap(e).Error(); got != "qualification recovery pending; explicit recovery required (no challenge retained for the request key)" {
			t.Fatal("pending reason hidden", got)
		}
		if after, _, _ := f.counts(); after != before {
			t.Fatal("challenge requested behind the marker")
		}
		c.Close()
	}
	c = f.open(t)
	e := c.RecoverQualification(context.Background())
	c.Close()
	if !QualificationKeyUnknown(e) {
		t.Fatal("recovery", e)
	}
	if _, statuses, retires := f.counts(); statuses != 1 || retires != 0 {
		t.Fatal("unknown key retired", statuses, retires)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.StateDirectory, "qualification-history", key+".json")); !os.IsNotExist(err) {
		t.Fatal("unknown key archived", err)
	}
	// The cleared marker is durable.
	c = f.open(t)
	defer func() { c.Close() }()
	if p := c.state.Qualification; p == nil || p.Key != key || p.RetirementKey != "" || p.Challenge != nil {
		t.Fatal("persisted progress after recovery")
	}
	before, _, _ := f.counts()
	if e := c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !QualificationRefused(e) || QualificationRecoveryRequired(e) {
		t.Fatal("original reason not visible after recovery", e)
	}
	if after, _, _ := f.counts(); after != before+1 {
		t.Fatal("challenge not repeated")
	}
	f.cp.mu.Lock()
	f.cp.refuseChallenge = 0
	f.cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("heal", e)
	}
	f.cp.mu.Lock()
	defer f.cp.mu.Unlock()
	if p := c.state.Qualification; p.Key != key || p.Accepted == nil || f.smokes != 1 || len(f.cp.keys) != 1 || f.cp.keys[0] != key {
		t.Fatal("same key did not qualify", f.smokes)
	}
}

// With the marker cleared, a generation change archives the key-only progress
// unchanged as generation_changed and starts afresh. Behind the marker it
// could not: the marker is checked first.
func TestUnknownKeyRecoveryLetsGenerationChangeArchive(t *testing.T) {
	f, c, key := newUnknownKeyFixture(t)
	defer func() { c.Close() }()
	legacyMarker(t, c)
	g2 := otherQualificationObservation()
	f.mu.Lock()
	f.cur = g2
	f.mu.Unlock()
	f.cp.mu.Lock()
	f.cp.g = g2
	f.cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationRecoveryPending) {
		t.Fatal("generation change behind the marker", e)
	}
	if e := c.RecoverQualification(context.Background()); !QualificationKeyUnknown(e) {
		t.Fatal("recovery", e)
	}
	if e := c.Heartbeat(context.Background()); !QualificationRefused(e) {
		t.Fatal("after recovery", e)
	}
	archived := readQualificationArchive(t, f.cfg, key)
	if archived.Reason != "generation_changed" || archived.Progress.RetirementKey != "" || archived.Progress.Challenge != nil {
		t.Fatal("archive", archived.Reason)
	}
	if p := c.state.Qualification; p.Key == key || p.Generation != g2.SHA256 {
		t.Fatal("no fresh progress for the new generation")
	}
}

// A control plane without a row or tombstone for a challenge it issued
// (another or restored database; a pruned key answers with its tombstone,
// TestRecoveryOfPrunedHeldChallenge): absence proves nothing about the
// retained attempt. Recovery refuses with the typed record-missing error,
// sends no retirement, and keeps progress and its marker; the heartbeat then
// names the retained condition (here the failed smoke) behind the marker.
func TestRecoveryRefusesRetainedChallengeWithoutRecord(t *testing.T) {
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
	id := c.state.Qualification.Challenge.ID
	cp.mu.Lock()
	cp.keys = nil
	cp.mu.Unlock()
	var marker string
	for i := 0; i < 2; i++ {
		e := c.RecoverQualification(context.Background())
		if !QualificationRecordMissing(e) || QualificationKeyUnknown(e) || !strings.Contains(e.Error(), id) {
			t.Fatal("recovery without a record", e)
		}
		p := c.state.Qualification
		if p == nil || p.RetirementKey == "" || p.Receipt == nil || p.Retirement != nil || (marker != "" && p.RetirementKey != marker) {
			t.Fatal("progress or marker changed")
		}
		marker = p.RetirementKey
	}
	cp.mu.Lock()
	if cp.retires != 0 || len(cp.retired) != 0 {
		t.Fatal("retirement sent")
	}
	cp.mu.Unlock()
	if _, err := os.Stat(filepath.Join(cfg.StateDirectory, "qualification-history")); !os.IsNotExist(err) {
		t.Fatal("archived", err)
	}
	e := c.Heartbeat(context.Background())
	if !HeartbeatAccepted(e) || !errors.Is(e, errQualificationRecoveryPending) || errors.Is(e, errQualificationSmokeFailed) {
		t.Fatal("heartbeat", e)
	}
	if got := errors.Unwrap(e).Error(); got != errQualificationRecoveryPending.Error()+" ("+errQualificationSmokeFailed.Error()+")" {
		t.Fatal("pending reason", got)
	}
}

// Fail closed on the absence reply: anything other than a plain found:false
// (or an undecodable body) keeps the marker and progress and retires nothing.
func TestUnknownKeyRecoveryRefusesInvalidAbsence(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for name, body := range map[string]string{
		"found false with challenge":      `{"found":false,"challenge":{"id":"` + strings.Repeat("1", 32) + `"}}`,
		"found false with acceptance":     `{"found":false,"accepted":{"challenge_id":"` + strings.Repeat("1", 32) + `"}}`,
		"found false with retired_at":     `{"found":false,"retired_at":"` + now + `"}`,
		"found false with retirement key": `{"found":false,"retirement_key":"` + strings.Repeat("7", 32) + `"}`,
		"found true without challenge":    `{"found":true}`,
		"undecodable":                     `{"found":`,
	} {
		t.Run(name, func(t *testing.T) {
			f, c, key := newUnknownKeyFixture(t)
			defer func() { c.Close() }()
			marker := legacyMarker(t, c)
			f.cp.mu.Lock()
			f.cp.statusBody = body
			f.cp.mu.Unlock()
			e := c.RecoverQualification(context.Background())
			if e == nil || QualificationKeyUnknown(e) || QualificationRecordMissing(e) {
				t.Fatal("invalid absence accepted", e)
			}
			if name != "undecodable" && !errors.Is(e, errInvalidQualificationStatus) {
				t.Fatal("not the invalid-status error", e)
			}
			if p := c.state.Qualification; p.Key != key || p.RetirementKey != marker {
				t.Fatal("marker or key changed")
			}
			if _, _, retires := f.counts(); retires != 0 {
				t.Fatal("retired")
			}
			if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationRecoveryPending) {
				t.Fatal("heartbeat", e)
			}
		})
	}
}

// Key-only progress carrying a retirement acknowledgement is not a state
// recovery writes (retirement needs a committed challenge), and validation
// does not tie the acknowledgement to a challenge, so recovery refuses it
// rather than clearing the marker.
func TestUnknownKeyRecoveryRefusesRetirementWithoutChallenge(t *testing.T) {
	_, c, key := newUnknownKeyFixture(t)
	defer func() { c.Close() }()
	marker := legacyMarker(t, c)
	at := time.Now().UTC()
	c.mu.Lock()
	c.state.Qualification.Retirement = &qualificationStatus{Found: true, RetiredAt: &at, RetirementKey: marker}
	if e := c.validateQualification(); e != nil {
		t.Fatal("precondition: validation refuses the state", e)
	}
	c.mu.Unlock()
	e := c.RecoverQualification(context.Background())
	if e == nil || QualificationKeyUnknown(e) || e.Error() != "invalid persisted qualification progress" {
		t.Fatal("recovery", e)
	}
	if p := c.state.Qualification; p.Key != key || p.RetirementKey != marker || p.Retirement == nil {
		t.Fatal("progress changed")
	}
}

// A status request that fails keeps the marker: retryable failures can be
// repeated, identity refusals (401, 403) stay plain errors and are not
// deferred, and a revocation still stops the node with ErrNodeRevoked. Once
// the control plane answers, the same recovery ends with the unknown key.
func TestUnknownKeyRecoveryStatusFailuresKeepMarker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		revoke bool
	}{{"503", 503, false}, {"429", 429, false}, {"401", 401, false}, {"403", 403, false}, {"revoked", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, key := newUnknownKeyFixture(t)
			defer func() { c.Close() }()
			marker := legacyMarker(t, c)
			f.cp.mu.Lock()
			f.cp.refuseStatus, f.cp.revokeQualification = tc.status, tc.revoke
			f.cp.mu.Unlock()
			e := c.RecoverQualification(context.Background())
			if e == nil || QualificationKeyUnknown(e) || HeartbeatAccepted(e) || QualificationRefused(e) {
				t.Fatal("status failure", e)
			}
			switch {
			case tc.revoke:
				if !errors.Is(e, ErrNodeRevoked) {
					t.Fatal("revocation", e)
				}
			case tc.status == 503 || tc.status == 429:
				if !Retryable(e) {
					t.Fatal("not retryable", e)
				}
			default:
				var r *RequestError
				if !errors.As(e, &r) || r.Status != tc.status || r.Retryable {
					t.Fatal("identity refusal changed", e)
				}
			}
			if p := c.state.Qualification; p.Key != key || p.RetirementKey != marker {
				t.Fatal("marker or key changed")
			}
			if tc.revoke {
				if e := c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) {
					t.Fatal("revocation not final", e)
				}
				return
			}
			f.cp.mu.Lock()
			f.cp.refuseStatus = 0
			f.cp.mu.Unlock()
			if e := c.RecoverQualification(context.Background()); !QualificationKeyUnknown(e) {
				t.Fatal("repeated recovery", e)
			}
			if p := c.state.Qualification; p.Key != key || p.RetirementKey != "" {
				t.Fatal("marker kept")
			}
		})
	}
}

// The pending detail follows qualify's own order of reasons and is derived
// only from durable progress.
func TestRecoveryPendingDetail(t *testing.T) {
	g := testQualificationObservation()
	now := time.Now().UTC()
	fresh := func() *qualificationChallenge {
		return &qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: "n", Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	}
	expired := func() *qualificationChallenge {
		q := fresh()
		q.IssuedAt, q.ExpiresAt = now.Add(-6*time.Minute), now.Add(-time.Minute)
		return q
	}
	ok := testQualificationReceipt(*fresh(), g)
	failed := failedQualificationReceipt(*fresh(), g)
	// Smoke evidence an earlier control plane accepted, without the storage
	// evidence qualification now also requires: valid persisted acceptance,
	// but not ValidQualificationEvidence.
	smokeOnly := testQualificationReceipt(*fresh(), g)
	smokeOnly.Evidence.Storage = nil
	if !smokeOnly.ValidSmokeEvidence() || smokeOnly.ValidQualificationEvidence() {
		t.Fatal("precondition: smoke-only evidence")
	}
	fence := hostruntime.FenceReceipt{}
	accepted := qualificationAccepted{}
	for _, tc := range []struct {
		p          qualificationProgress
		generation string
		want       string
	}{
		{qualificationProgress{}, g.SHA256, "no challenge retained for the request key"},
		{qualificationProgress{Challenge: fresh(), Started: true}, strings.Repeat("f", 64), errQualificationPreviousUnsolved.reason},
		{qualificationProgress{Challenge: expired(), Started: true}, strings.Repeat("f", 64), errQualificationPreviousUnsolved.reason},
		{qualificationProgress{Challenge: expired(), Started: true, Receipt: &failed}, strings.Repeat("f", 64), errQualificationExpired.reason},
		{qualificationProgress{Challenge: expired(), Started: true, Receipt: &failed}, g.SHA256, errQualificationExpired.reason},
		{qualificationProgress{Challenge: fresh(), Started: true, Fence: &fence}, g.SHA256, "started smoke fenced as absent"},
		{qualificationProgress{Challenge: fresh(), Started: true}, g.SHA256, "started smoke has no retained receipt"},
		{qualificationProgress{Challenge: fresh(), Started: true, Receipt: &failed}, g.SHA256, errQualificationSmokeFailed.reason},
		{qualificationProgress{Challenge: fresh(), Started: true, Receipt: &ok, Accepted: &accepted}, g.SHA256, "accepted qualification retained"},
		// qualify handles accepted progress before expiry and the receipt
		// check, so neither hides the acceptance.
		{qualificationProgress{Challenge: expired(), Started: true, Receipt: &ok, Accepted: &accepted}, g.SHA256, "accepted qualification retained"},
		{qualificationProgress{Challenge: fresh(), Started: true, Receipt: &smokeOnly, Accepted: &accepted}, g.SHA256, "accepted qualification retained"},
		{qualificationProgress{Challenge: expired(), Started: true, Receipt: &ok, Accepted: &accepted}, strings.Repeat("f", 64), "accepted qualification retained"},
		{qualificationProgress{Challenge: fresh(), Started: true, Receipt: &ok}, g.SHA256, "retained receipt not accepted"},
		{qualificationProgress{Challenge: fresh()}, g.SHA256, "challenge retained, smoke not started"},
	} {
		tc.p.Generation = g.SHA256
		e := recoveryPending(&tc.p, tc.generation, now)
		if !errors.Is(e, errQualificationRecoveryPending) || !QualificationRecoveryRequired(e) || e.Error() != errQualificationRecoveryPending.Error()+" ("+tc.want+")" {
			t.Fatal(tc.want, e)
		}
		for _, other := range []error{errQualificationExpired, errQualificationSmokeFailed, errQualificationPreviousUnsolved} {
			if errors.Is(e, other) {
				t.Fatal("pending matches", other)
			}
		}
	}
	// qualify passes the observed generation: a started attempt behind the
	// marker on a changed generation names the previous-generation reason.
	q := fresh()
	q.NodeID = "0123456789abcdef0123456789abcdef"
	p := &qualificationProgress{Key: strings.Repeat("3", 32), RetirementKey: strings.Repeat("4", 32), Generation: g.SHA256, Challenge: q, Started: true}
	c := &Client{state: state{NodeID: q.NodeID, Qualification: p}}
	for generation, want := range map[string]string{g.SHA256: "started smoke has no retained receipt", strings.Repeat("f", 64): errQualificationPreviousUnsolved.reason} {
		e := qualificationHeartbeatError(c.qualify(context.Background(), generation, false))
		if !HeartbeatAccepted(e) || errors.Unwrap(e).Error() != errQualificationRecoveryPending.Error()+" ("+want+")" || c.state.Qualification != p {
			t.Fatal("qualify pending detail", generation, e)
		}
	}
	// A detail never makes a sentinel match another detail's error.
	if errors.Is(errQualificationRecoveryPending, recoveryPending(&qualificationProgress{}, g.SHA256, now)) {
		t.Fatal("sentinel matched a detailed error")
	}
}
