package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const oversizedBound = "response exceeds bound"

func oversizedMessage(request string) string {
	return "control-plane " + request + " reply over the response bound; not read, the same request is safe to repeat"
}

// checkOversized200 asserts the typed, retryable class of an oversize 200
// reply to request.
func checkOversized200(t *testing.T, step, request string, e error) {
	t.Helper()
	o := OversizedReply(e)
	if !Retryable(e) || o == nil || o.Error() != oversizedMessage(request) || errors.Is(e, ErrNodeRevoked) || QualificationRefused(e) {
		t.Fatal(step, "oversize 200 not typed retryable", e)
	}
}

// checkOversizedRefusal asserts that an oversize non-200 reply keeps the
// untyped, fatal bound error: never retryable, deferred or a revocation, even
// though its (unread) body is revocation-shaped.
func checkOversizedRefusal(t *testing.T, step string, e error, cfg Config) {
	t.Helper()
	if e == nil || e.Error() != oversizedBound || Retryable(e) || OversizedReply(e) != nil || HeartbeatAccepted(e) || errors.Is(e, ErrNodeRevoked) {
		t.Fatal(step, "oversize refusal not fatal", e)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDirectory, revocationFile)); !os.IsNotExist(err) {
		t.Fatal(step, "oversize refusal recorded as revocation", err)
	}
}

// Residual 2 of #625: a 200 reply over the 64 KiB bound was typed only at the
// qualification challenge and result; at every other request it was the
// untyped bound error, which `run` treats as fatal. For the heartbeat, the
// rotation request and its acknowledgement and the enrollment redemption,
// that was a crash loop: each restart repeated the same request and met the
// same reply. Each of these requests is safe to repeat (a new persisted
// sequence, or a persisted rotation key, CSR or ticket CSR that the control
// plane answers idempotently), so the oversize 200 is now the typed,
// retryable oversizedReply, local state is unchanged, and the same request
// heals once the reply fits. An oversize 401 or 403 stays fatal and is never
// read as a revocation.
func TestOversizedReplyRepeatsSafeRequests(t *testing.T) {
	g := testQualificationObservation()
	smoke := func(cp *renewalCP) QualificationSmoke {
		return func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			cp.mu.Lock()
			defer cp.mu.Unlock()
			return testQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
		}
	}
	setup := func(t *testing.T, enroll bool) (*renewalCP, Config, *Client) {
		cp, cfg := newRenewalCP(t, g)
		c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, smoke(cp), nil)
		t.Cleanup(func() { c.Close() })
		if enroll {
			if e := c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
		}
		return cp, cfg, c
	}
	set := func(cp *renewalCP, path string, status int) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if status == 0 {
			delete(cp.oversize, path)
		} else {
			cp.oversize[path] = status
		}
	}
	count := func(cp *renewalCP, path string) int {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return cp.requests[path]
	}

	t.Run("heartbeat", func(t *testing.T) {
		cp, cfg, c := setup(t, true)
		set(cp, "/v1/nodes/heartbeat", 200)
		for i := 0; i < 3; i++ {
			before := c.state.Sequence
			e := c.Heartbeat(context.Background())
			checkOversized200(t, "heartbeat", "heartbeat", e)
			if HeartbeatAccepted(e) || c.state.Sequence != before+1 || c.state.Qualification != nil {
				t.Fatal("heartbeat state", i)
			}
		}
		for _, status := range []int{401, 403} {
			set(cp, "/v1/nodes/heartbeat", status)
			checkOversizedRefusal(t, "heartbeat", c.Heartbeat(context.Background()), cfg)
		}
		set(cp, "/v1/nodes/heartbeat", 0)
		if e := c.Heartbeat(context.Background()); e != nil {
			t.Fatal("heartbeat did not heal", e)
		}
		if n := count(cp, "/v1/nodes/heartbeat"); n != 6 {
			t.Fatal("heartbeat requests", n)
		}
	})

	t.Run("rotation", func(t *testing.T) {
		cp, cfg, c := setup(t, true)
		old := string(c.state.CertificatePEM)
		set(cp, "/v1/nodes/rotate", 200)
		checkOversized200(t, "rotation", "rotation", c.Rotate(context.Background()))
		pending := c.state.Pending
		if pending == nil || pending.Installed || string(c.state.CertificatePEM) != old {
			t.Fatal("rotation state changed on an unread reply")
		}
		key := pending.Key
		checkOversized200(t, "rotation again", "rotation", c.Rotate(context.Background()))
		if c.state.Pending == nil || c.state.Pending.Key != key {
			t.Fatal("rotation key replaced")
		}
		for _, status := range []int{401, 403} {
			set(cp, "/v1/nodes/rotate", status)
			checkOversizedRefusal(t, "rotation", c.Rotate(context.Background()), cfg)
		}
		set(cp, "/v1/nodes/rotate", 0)
		// The acknowledgement is unread too: the installed identity is kept
		// and acknowledged by the repeated request.
		set(cp, "/v1/nodes/rotate/ack", 200)
		checkOversized200(t, "rotation acknowledgement", "rotation acknowledgement", c.Rotate(context.Background()))
		if c.state.Pending == nil || !c.state.Pending.Installed || c.state.Pending.Key != key || string(c.state.CertificatePEM) == old {
			t.Fatal("installed rotation not retained")
		}
		for _, status := range []int{401, 403} {
			set(cp, "/v1/nodes/rotate/ack", status)
			checkOversizedRefusal(t, "rotation acknowledgement", c.Rotate(context.Background()), cfg)
		}
		set(cp, "/v1/nodes/rotate/ack", 0)
		if e := c.Rotate(context.Background()); e != nil || c.state.Pending != nil {
			t.Fatal("rotation did not heal", e)
		}
		cp.mu.Lock()
		keys := len(cp.rotations)
		cp.mu.Unlock()
		if keys != 1 {
			t.Fatal("rotation repeated with another key", keys)
		}
	})

	t.Run("enrollment", func(t *testing.T) {
		cp, cfg, c := setup(t, false)
		set(cp, "/v1/node-enrollments/redeem", 200)
		csr := string(c.state.CSRPEM)
		for i := 0; i < 2; i++ {
			checkOversized200(t, "enrollment", "enrollment", c.EnsureEnrolled(context.Background()))
			if len(c.state.CertificatePEM) != 0 || c.state.NodeID != "" || string(c.state.CSRPEM) != csr {
				t.Fatal("enrollment state changed on an unread reply")
			}
		}
		// An unauthenticated refusal is never a revocation (the redemption
		// carries no identity); it stays fatal.
		for _, status := range []int{401, 403} {
			set(cp, "/v1/node-enrollments/redeem", status)
			checkOversizedRefusal(t, "enrollment", c.EnsureEnrolled(context.Background()), cfg)
		}
		set(cp, "/v1/node-enrollments/redeem", 0)
		if e := c.EnsureEnrolled(context.Background()); e != nil || c.state.NodeID != cp.node {
			t.Fatal("enrollment did not heal", e)
		}
	})
}

// A verified revocation still answers every one of these requests with
// ErrNodeRevoked (exit 77 in `run`): the oversize typing never reaches a
// reply within the bound.
func TestOversizedReplyLeavesRevocation(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, nil, nil)
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	cp.mu.Lock()
	cp.revoked = true
	cp.mu.Unlock()
	if e := c.Heartbeat(context.Background()); !errors.Is(e, ErrNodeRevoked) || OversizedReply(e) != nil || Retryable(e) {
		t.Fatal("revocation", e)
	}
	if _, e := os.Stat(filepath.Join(cfg.StateDirectory, revocationFile)); e != nil {
		t.Fatal("no revocation marker", e)
	}
}

// Qualification recovery's status and retirement requests: an oversize 200
// is the typed retryable reply, nothing is copied into progress, the marker
// is kept, and running the same recovery again (same key and retirement key)
// completes it. An oversize 401 or 403 stays the fatal bound error.
func TestOversizedRecoveryRepliesKeepMarker(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	var receipt hostruntime.Receipt
	smoke := func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		receipt = failedQualificationReceipt(cp.issued[len(cp.issued)-1], g)
		return receipt, nil
	}
	c := qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, smoke, func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
		return receipt, true, nil
	})
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Heartbeat(context.Background()); !errors.Is(e, errQualificationSmokeFailed) {
		t.Fatal("setup", e)
	}
	before, _ := json.Marshal(c.state.Qualification)
	check := func(step string) {
		t.Helper()
		p := c.state.Qualification
		if p == nil || p.RetirementKey == "" || p.Retirement != nil {
			t.Fatal(step, "progress or marker lost")
		}
		cp := *p
		cp.RetirementKey = ""
		if after, _ := json.Marshal(&cp); string(after) != string(before) {
			t.Fatal(step, "reply copied into progress")
		}
	}
	for _, path := range []string{"/v1/nodes/qualification/status", "/v1/nodes/qualification/retire"} {
		request := map[string]string{"/v1/nodes/qualification/status": "qualification status", "/v1/nodes/qualification/retire": "qualification retirement"}[path]
		cp.mu.Lock()
		cp.oversize[path] = 200
		cp.mu.Unlock()
		checkOversized200(t, path, request, c.RecoverQualification(context.Background()))
		check(path)
		for _, status := range []int{401, 403} {
			cp.mu.Lock()
			cp.oversize[path] = status
			cp.mu.Unlock()
			checkOversizedRefusal(t, path, c.RecoverQualification(context.Background()), cfg)
			check(path)
		}
		cp.mu.Lock()
		delete(cp.oversize, path)
		cp.mu.Unlock()
	}
	marker := c.state.Qualification.RetirementKey
	key := c.state.Qualification.Key
	if e := c.RecoverQualification(context.Background()); e != nil || c.state.Qualification != nil {
		t.Fatal("recovery did not heal", e)
	}
	archived := readQualificationArchive(t, cfg, key)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if archived.Reason != "explicit_retirement" || archived.Progress.RetirementKey != marker || len(cp.retired) != 1 {
		t.Fatal("recovery history", archived.Reason)
	}
}

// The provenance authorization after an acceptance: an oversize 200 reply
// used to make the heartbeat fatal (and every restart repeated the binding).
// The authorization is read-only on the control plane, so it is now the
// typed retryable reply, deferred after the accepted heartbeat, and the next
// attempt binds. An oversize 403 stays fatal.
func TestOversizedProvenanceAuthorizationRetried(t *testing.T) {
	capture, p := nodeProvenanceFixture(t)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	answer := 200
	oversize := true
	posts := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		if oversize {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(answer)
			w.Write([]byte(`{"error":"node_revoked","node_id":"node","pad":"` + strings.Repeat("x", 70000) + `"}`))
			return
		}
		a := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: p.Challenge.NodeID, ChallengeID: p.Challenge.ID, Epoch: p.Accepted.Epoch, GenerationSHA256: p.Generation, ReceiptSHA256: p.Accepted.ReceiptSHA256, ProvenanceSHA256: capture.SHA256(), AcceptedAt: p.Accepted.AcceptedAt, ValidUntil: p.Accepted.ValidUntil}
		now := time.Now().UTC()
		g, e := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), a.NodeID, a.GenerationSHA256, a.ChallengeID, now, now.Add(30*time.Second))
		if e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(machines.QualificationProvenanceAuthorization{Acceptance: a, Grant: g})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	pair := server.TLS.Certificates[0]
	private, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	cfg := Config{StateDirectory: t.TempDir(), HelperSocket: "/run/helper.sock", ServerURL: server.URL}
	c := &Client{cfg: cfg, rootPEM: cert, state: state{NodeID: p.Challenge.NodeID, Qualification: p, CertificatePEM: cert, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}}
	binds := 0
	c.SetQualificationProvenanceHelpers(func(context.Context, string, string) (*hostruntime.QualificationProvenance, error) {
		return &capture, nil
	}, func(context.Context, string, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant) error {
		binds++
		return nil
	})
	request := "qualification provenance authorization"
	e = c.bindQualificationProvenance(context.Background(), p)
	checkOversized200(t, "provenance", request, e)
	if d := qualificationHeartbeatError(e); !HeartbeatAccepted(d) || OversizedReply(d) == nil {
		t.Fatal("not deferred after an accepted heartbeat", d)
	}
	if p.ProvenanceSHA256 != "" || p.ProvenanceUnavailable || binds != 0 {
		t.Fatal("unread authorization acted on")
	}
	answer = 403
	e = c.bindQualificationProvenance(context.Background(), p)
	checkOversizedRefusal(t, "provenance", e, cfg)
	if HeartbeatAccepted(qualificationHeartbeatError(e)) {
		t.Fatal("oversize 403 deferred")
	}
	oversize = false
	if e = c.bindQualificationProvenance(context.Background(), p); e != nil || p.ProvenanceSHA256 != capture.SHA256() || binds != 1 || posts != 3 {
		t.Fatal("binding did not heal", e, binds, posts)
	}
}

// oversizedReply's predicate and message, and Retryable's view of it.
func TestOversizedReplyClass(t *testing.T) {
	for _, request := range []string{"heartbeat", "rotation", "rotation acknowledgement", "enrollment", "qualification provenance authorization", "qualification status", "qualification retirement"} {
		e := oversizedRetry(request, errOversizedControlPlaneResponse)
		if !Retryable(e) || OversizedReply(e) != e || e.Error() != oversizedMessage(request) {
			t.Fatal(request, e)
		}
		if HeartbeatAccepted(e) || QualificationRecoveryRequired(e) || QualificationRefused(e) {
			t.Fatal(request, "leaks into another class")
		}
	}
	// Every other error is returned unchanged.
	for _, e := range []error{errors.New(oversizedBound), errInvalidControlPlaneResponse, &RequestError{Status: 403}, &RequestError{Status: 200}, ErrNodeRevoked, nil} {
		if out := oversizedRetry("heartbeat", e); out != e || (e != nil && OversizedReply(out) != nil) {
			t.Fatal("changed", e)
		}
	}
	if OversizedReply(nil) != nil || errOversizedControlPlaneResponse.Error() != oversizedBound {
		t.Fatal("predicate or bound message")
	}
}

// The response bound is inclusive: a 200 reply of exactly 65,536 bytes is read
// and decoded, and one byte more is the oversize 200 that oversizedRetry types.
// The body is read through a LimitReader of bound+1, so the extra byte is what
// tells the two apart. An oversize 401 keeps the untyped, fatal bound error.
func TestControlPlaneResponseBoundIsInclusive(t *testing.T) {
	const bound = 65536
	body := func(n int) []byte {
		prefix, suffix := `{"pad":"`, `"}`
		return []byte(prefix + strings.Repeat("x", n-len(prefix)-len(suffix)) + suffix)
	}
	for _, tc := range []struct {
		status, size int
		oversize     bool
	}{{200, bound, false}, {200, bound + 1, true}, {200, bound - 1, false}, {401, bound + 1, true}} {
		raw := body(tc.size)
		if len(raw) != tc.size {
			t.Fatal("fixture size", len(raw))
		}
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			w.Write(raw)
		}))
		c := &Client{cfg: Config{ServerURL: server.URL}, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
		var out struct {
			Pad string `json:"pad"`
		}
		e := c.post(context.Background(), "/v1/nodes/heartbeat", map[string]string{}, &out, false)
		server.Close()
		typed := oversizedRetry("heartbeat", e)
		switch {
		case !tc.oversize && (e != nil || len(out.Pad) != tc.size-len(`{"pad":""}`)):
			t.Fatal("reply within the bound not read", tc.size, e)
		case tc.oversize && tc.status == 200 && (!errors.Is(e, errOversizedControlPlaneResponse) || OversizedReply(typed) == nil || !Retryable(typed)):
			t.Fatal("oversize 200 not typed", tc.size, e)
		case tc.oversize && tc.status != 200 && (e == nil || e.Error() != "response exceeds bound" || errors.Is(e, errOversizedControlPlaneResponse) || OversizedReply(typed) != nil || Retryable(typed) || errors.Is(e, ErrNodeRevoked)):
			t.Fatal("oversize refusal not fatal", tc.size, e)
		}
	}
}
