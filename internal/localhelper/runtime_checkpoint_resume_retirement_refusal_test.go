package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// retirementRefusalFake answers preparation with a typed refusal chosen per
// case, optionally after a delay, and records lookups.
type retirementRefusalFake struct {
	retirementHelperFake
	refusal func(hostruntime.CheckpointResumeRetirementPreparationRequest) error
	delay   time.Duration
	stored  *hostruntime.CheckpointResumeRetirementRefusal
	lookups int
}

func (f *retirementRefusalFake) PrepareCheckpointResumeRetirement(_ context.Context, q hostruntime.CheckpointResumeRetirementPreparationRequest) (hostruntime.CheckpointResumeRetirementPreparation, error) {
	f.calls++
	time.Sleep(f.delay)
	return hostruntime.CheckpointResumeRetirementPreparation{}, f.refusal(q)
}
func (f *retirementRefusalFake) LookupCheckpointResumeRetirementRefusal(_ context.Context, c hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementRefusal, bool, error) {
	f.lookups++
	if f.stored == nil {
		return hostruntime.CheckpointResumeRetirementRefusal{}, false, nil
	}
	return *f.stored, true, nil
}

func refusalMarker(r hostruntime.CheckpointResumeRetirementRefusal) string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CKP-103 under the #654/#656/#658 receipt rules: the handler binds a fresh
// refusal to the grant at its own stamp, inside the window and under exactly
// this request, and a replay (marked by the executor alone) at entry. Every
// other refusal is a plain 409. The marker never reaches the wire, and the
// client decodes only the typed 409 body, binding it to its command.
func TestResumeRetirementRefusalHandlerDecidesByReceiptAndMarker(t *testing.T) {
	type outcome int
	const (
		typed outcome = iota
		plain
	)
	for _, kind := range []string{"fresh", "fresh_after_grant_expiry", "replay_earlier_request", "fresh_before_grant", "fresh_other_request", "marker_other_refusal", "foreign_command", "untyped_error", "trust_rotated"} {
		t.Run(kind, func(t *testing.T) {
			c := retirementHelperCommand()
			if kind == "replay_earlier_request" {
				// The replayed refusal is stamped more than the grant's 5 s
				// issue skew before this grant: only a verification at
				// entry accepts it.
				time.Sleep(6500 * time.Millisecond)
			}
			now := time.Now().UTC()
			window := 20 * time.Second
			if kind == "fresh_after_grant_expiry" {
				window = 1500 * time.Millisecond
			}
			q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(window)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			issued := now
			if kind == "fresh_before_grant" {
				// The grant is issued after the request; the refusal is
				// stamped between them.
				issued = now.Add(300 * time.Millisecond)
			}
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointResumeRetirementPrepareScope, q.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, q.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			earlier := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Second)}
			refusal := func(r hostruntime.CheckpointResumeRetirementPreparationRequest, at time.Time) hostruntime.CheckpointResumeRetirementRefusal {
				return hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: r.SHA256(), Reason: hostruntime.ResumeRetirementRefusedOwnership, RefusedAt: at}
			}
			var want *hostruntime.CheckpointResumeRetirementRefusal
			fake := &retirementRefusalFake{}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
			fake.refusal = func(q hostruntime.CheckpointResumeRetirementPreparationRequest) error {
				var r hostruntime.CheckpointResumeRetirementRefusal
				marker := ""
				switch kind {
				case "fresh", "trust_rotated":
					r = refusal(q, time.Now().UTC())
				case "fresh_after_grant_expiry":
					r = refusal(q, q.IssuedAt.Add(10*time.Millisecond))
				case "fresh_before_grant":
					r = refusal(q, q.IssuedAt.Add(100*time.Millisecond))
				case "fresh_other_request":
					// Inside the grant, but stamped under another request.
					r = refusal(earlier, time.Now().UTC())
				case "replay_earlier_request":
					r = refusal(earlier, earlier.IssuedAt)
					marker = refusalMarker(r)
				case "marker_other_refusal":
					r = refusal(earlier, earlier.IssuedAt)
					other := r
					other.Reason = hostruntime.ResumeRetirementRefusedPolicy
					marker = refusalMarker(other)
				case "foreign_command":
					r = refusal(q, time.Now().UTC())
					r.Command.OperationID = strings.Repeat("f", 32)
				case "untyped_error":
					return hostruntime.ErrRecoveryRequired
				}
				if kind == "trust_rotated" {
					other, _ := executiongrant.GenerateKey()
					rotated, _ := executiongrant.NewSigner(other)
					h.trust.PublicKey = rotated.PublicKey()
				}
				want = &r
				return &hostruntime.CheckpointResumeRetirementRefusedError{Refusal: hostruntime.ExecutedReceipt[hostruntime.CheckpointResumeRetirementRefusal]{Result: r, ExistingResultSHA256: marker}}
			}
			if kind == "fresh_after_grant_expiry" {
				// The response is built after the grant and the preparation
				// window expired; the refusal was stamped inside them.
				fake.delay = window + 200*time.Millisecond
			}
			if kind == "fresh_before_grant" {
				time.Sleep(400 * time.Millisecond)
			}
			raw, _ := json.Marshal(checkpointResumeRetirementPrepareRequest{q, grant})
			request := httptest.NewRequest("POST", checkpointPrefix+"resume-retirement-prepare", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := &retirementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			h.ServeHTTP(response, request)
			expect := plain
			switch kind {
			case "fresh", "fresh_after_grant_expiry", "replay_earlier_request":
				expect = typed
			}
			if response.Code != 409 || fake.calls != 1 {
				t.Fatalf("%d %s calls=%d", response.Code, response.Body.String(), fake.calls)
			}
			if strings.Contains(response.Body.String(), "existing") {
				t.Fatal("replay marker reached the wire")
			}
			rejection, ok := newHelperRejectionFor(response.Result(), checkpointPrefix+"resume-retirement-prepare").(*HelperRejection)
			if !ok {
				t.Fatal("rejection type")
			}
			got, decoded := rejection.RetirementRefusal()
			if decoded != (expect == typed) {
				t.Fatalf("typed=%v body=%s", decoded, response.Body.String())
			}
			if decoded && (got.SHA256() != want.SHA256() || !got.ValidFor(c)) {
				t.Fatal("refusal changed on the wire")
			}
			// Any other route, or a REV_S3 node, never reads the body.
			if other, _ := newHelperRejectionFor(response.Result(), checkpointPrefix+"resume-retirement").(*HelperRejection); other == nil || len(other.body) != 0 {
				t.Fatal("body kept for another route")
			}
		})
	}
}

// The refusal lookup binds the node before the executor takes any lock: a
// command of another node is 403 like an unknown one, and the executor is
// never called. A REV_S3 executor without the lookup answers 409.
func TestResumeRetirementRefusalLookupRoute(t *testing.T) {
	c := retirementHelperCommand()
	stored := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: strings.Repeat("a", 64), Reason: hostruntime.ResumeRetirementRefusedSession, RefusedAt: c.IssuedAt}
	serve := func(manager persistentRuntime, node string, cmd hostruntime.CheckpointResumeRetirementCommand) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(checkpointResumeRetirementLookupRequest{cmd})
		h := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: node}}
		request := httptest.NewRequest("POST", checkpointPrefix+"resume-retirement-refusal-lookup", bytes.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		return response
	}
	fake := &retirementRefusalFake{stored: &stored}
	response := serve(fake, c.Resume.Manifest.Source.NodeID, c)
	var out checkpointLookup[hostruntime.CheckpointResumeRetirementRefusal]
	if response.Code != 200 || decodeHelperResponse(response.Body.Bytes(), &out) != nil || !out.Found || out.Result.SHA256() != stored.SHA256() || out.CommandSHA256 != c.SHA256() {
		t.Fatalf("own lookup: %d %s", response.Code, response.Body.String())
	}
	if response = serve(fake, "other-node", c); response.Code != 403 || fake.lookups != 1 {
		t.Fatalf("another node's command: %d lookups=%d", response.Code, fake.lookups)
	}
	empty := &retirementRefusalFake{}
	var none checkpointLookup[hostruntime.CheckpointResumeRetirementRefusal]
	if response = serve(empty, c.Resume.Manifest.Source.NodeID, c); response.Code != 200 || decodeHelperResponse(response.Body.Bytes(), &none) != nil || none.Found || none.Result != nil {
		t.Fatalf("not found: %d %s", response.Code, response.Body.String())
	}
	bad := stored
	bad.Command.OperationID = strings.Repeat("f", 32)
	if response = serve(&retirementRefusalFake{stored: &bad}, c.Resume.Manifest.Source.NodeID, c); response.Code != 409 {
		t.Fatalf("lookup of another command's refusal: %d", response.Code)
	}
	if response = serve(&retirementHelperFake{}, c.Resume.Manifest.Source.NodeID, c); response.Code != 409 {
		t.Fatalf("REV_S3 executor: %d", response.Code)
	}
}
