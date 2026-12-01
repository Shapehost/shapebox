package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// serveSuspendFailure sends one authorized suspend to a helper whose manager
// fails with err, and returns the response and the helper's log.
func serveSuspendFailure(t *testing.T, err error) (*httptest.ResponseRecorder, map[string]any, hostruntime.SuspendCommand) {
	t.Helper()
	c, _, _ := helperRecoveryCommands()
	observation := runtimeObservation()
	a := observation.Generation.Artifacts
	c.Source.NodeGenerationSHA256 = observation.SHA256
	c.Source.KernelSHA256, c.Source.RootFSSHA256, c.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	c.Source.FirecrackerSHA256, c.Source.JailerSHA256, c.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	c.Resources = observation.Generation.EffectiveRuntimeProfile()
	c.Source.RuntimeProfileSHA256 = c.Resources.SHA256()
	if !c.Valid() {
		t.Fatal("invalid suspend fixture")
	}
	fake := &suspendDiagnosticRuntime{err: err}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	now := time.Now().UTC()
	grant, e := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, c.SHA256(), c.Source.NodeID, c.Source.NodeGenerationSHA256, c.Source.SuspendOperationID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
	raw, _ := json.Marshal(RuntimeCheckpointSuspendRequest{Command: c, Grant: grant})
	request := httptest.NewRequest("POST", checkpointPrefix+"suspend", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	var logs bytes.Buffer
	old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	var event map[string]any
	if json.Unmarshal(logs.Bytes(), &event) != nil {
		t.Fatalf("no structured event: %q", logs.String())
	}
	return w, event, c
}

// CKP-105 follow-up S1: the suspend 409 carries the typed cause header (the
// stage after the intent, or intent_retained), bounded and decodable by the
// node's client; the event gains the stage; status and body are unchanged.
func TestCheckpointSuspendFailureCauseHeader(t *testing.T) {
	cut := fmt.Errorf("%s: %w", "GUEST_SECRET_DO_NOT_LOG /private/path", context.DeadlineExceeded)
	for _, tc := range []struct {
		name         string
		err          error
		stage, class string
		retained     bool
	}{
		{"snapshot create cut", &hostruntime.CheckpointSuspendFailure{Stage: "snapshot_create", Err: cut}, "snapshot_create", "deadline_exceeded", true},
		{"copy", &hostruntime.CheckpointSuspendFailure{Stage: "copy", Err: hostruntime.ErrRecoveryRequired}, "copy", "recovery_required", true},
		{"retained intent", fmt.Errorf("x: %w", hostruntime.ErrSuspendIntentRetained), "unknown", hostruntime.SuspendIntentRetainedClass, true},
		{"before the intent", hostruntime.ErrProfileConflict, "unknown", "profile_conflict", false},
		{"opaque", errors.New("GUEST_SECRET_DO_NOT_LOG"), "unknown", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, event, c := serveSuspendFailure(t, tc.err)
			if w.Code != 409 || w.Body.String() != "checkpoint unavailable; inspect owned journal\n" {
				t.Fatalf("changed failure response: %d %q", w.Code, w.Body.String())
			}
			values := w.Result().Header.Values(FailureCauseHeader)
			if len(values) != 1 || len(values[0]) > maxFailureCauseHeader || strings.Contains(values[0], "GUEST_SECRET") || strings.Contains(values[0], "/private") {
				t.Fatalf("header %q", values)
			}
			cause, ok := hostruntime.FailureCauseOf(newHelperRejection(w.Result()))
			if !ok || cause.Stage != tc.stage || cause.Class != tc.class || hostruntime.SuspendFailureCauseRetained(cause) != tc.retained {
				t.Fatalf("decoded cause %+v %v", cause, ok)
			}
			if event["event"] != "checkpoint_suspend_failure" || event["stage"] != tc.stage || event["class"] != tc.class || event["operation_id"] != c.Source.SuspendOperationID {
				t.Fatalf("event %v", event)
			}
			// The rejection text is unchanged for every existing caller.
			if newHelperRejection(w.Result()).Error() != "helper probe rejected" {
				t.Fatal("rejection text changed")
			}
		})
	}
}

// A cause header the client cannot trust is ignored: over the bound, two
// values, unknown fields or an invalid suspend enum pairing.
func TestSuspendFailureCauseHeaderBound(t *testing.T) {
	good := `{"version":1,"stage":"snapshot_create","class":"deadline_exceeded"}`
	if c, ok := decodeFailureCause([]string{good}); !ok || c.Stage != "snapshot_create" {
		t.Fatal("valid header refused", c, ok)
	}
	for name, values := range map[string][]string{
		"oversized":            {`{"version":1,"stage":"copy","class":"unknown","message":"` + strings.Repeat("a", maxFailureCauseHeader) + `"}`},
		"two values":           {good, good},
		"unknown field":        {`{"version":1,"stage":"copy","class":"unknown","x":1}`},
		"retained with stage":  {`{"version":1,"stage":"copy","class":"intent_retained"}`},
		"unknown suspend step": {`{"version":1,"stage":"pre_snapshot","class":"unknown"}`},
	} {
		if _, ok := decodeFailureCause(values); ok {
			t.Fatalf("%s accepted", name)
		}
	}
	if maxFailureCauseHeader != 512 {
		t.Fatal("header bound changed")
	}
}

type unsettledLookupFake struct {
	suspendedLookupFake
	unsettled hostruntime.SuspendUnsettledRuntime
	uerr      error
	ucalls    int
}

func (f *unsettledLookupFake) LookupSuspendUnsettled(_ context.Context, id string) (hostruntime.SuspendUnsettledRuntime, error) {
	f.ucalls++
	return f.unsettled, f.uerr
}

func unsettledFixture(id string) hostruntime.SuspendUnsettledRuntime {
	return hostruntime.SuspendUnsettledRuntime{Version: 1, Scope: "persistent_runtime_suspend_unsettled", OperationID: id, CommandSHA256: strings.Repeat("b", 64), SuspendOperationID: strings.Repeat("c", 32), CheckpointID: strings.Repeat("d", 32), Stage: "snapshot_create", Class: "deadline_exceeded"}
}

// The runtime lookup answers the typed unsettled state only after the
// suspended lookup declined, only for exactly this operation, and the client
// returns it as an error that is neither recovery-required nor suspended.
func TestRuntimeLookupAnswersSuspendUnsettled(t *testing.T) {
	id := strings.Repeat("a", 32)
	rr := lookupRuntimeFake{failure: hostruntime.ErrRecoveryRequired}
	t.Run("unsettled", func(t *testing.T) {
		f := &unsettledLookupFake{suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: rr, err: hostruntime.ErrRecoveryRequired}, unsettled: unsettledFixture(id)}
		w := serveSuspendedLookup(t, f, id)
		var reply RuntimeLookupResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Found || reply.Status != nil || reply.Suspended != nil || reply.SuspendUnsettled == nil || *reply.SuspendUnsettled != f.unsettled || f.calls != 1 || f.ucalls != 1 {
			t.Fatal(w.Code, w.Body.String())
		}
		status, e := runtimeLookupResult(reply, id)
		var typed *hostruntime.SuspendUnsettledRuntimeError
		if status != nil || !errors.Is(e, hostruntime.ErrRuntimeSuspendUnsettled) || !errors.As(e, &typed) || typed.Runtime != f.unsettled || errors.Is(e, hostruntime.ErrRecoveryRequired) || errors.Is(e, hostruntime.ErrRuntimeSuspended) {
			t.Fatal(status, e)
		}
	})
	t.Run("suspended wins", func(t *testing.T) {
		f := &unsettledLookupFake{suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: rr, suspended: suspendedFixture(id)}, unsettled: unsettledFixture(id)}
		w := serveSuspendedLookup(t, f, id)
		var reply RuntimeLookupResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Suspended == nil || reply.SuspendUnsettled != nil || f.ucalls != 0 {
			t.Fatal(w.Code, w.Body.String())
		}
	})
	for name, f := range map[string]*unsettledLookupFake{
		"refused":         {suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: rr, err: hostruntime.ErrRecoveryRequired}, uerr: hostruntime.ErrRecoveryRequired},
		"other operation": {suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: rr, err: hostruntime.ErrRecoveryRequired}, unsettled: unsettledFixture(strings.Repeat("e", 32))},
		"invalid":         {suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: rr, err: hostruntime.ErrRecoveryRequired}, unsettled: hostruntime.SuspendUnsettledRuntime{OperationID: id}},
	} {
		t.Run(name, func(t *testing.T) {
			if w := serveSuspendedLookup(t, f, id); w.Code != 409 || f.ucalls != 1 {
				t.Fatal(w.Code, f.ucalls, w.Body.String())
			}
		})
	}
	// Running, absent and busy answers never consult it.
	for name, failure := range map[string]error{"running": nil, "absent": hostruntime.ErrNotFound, "busy": hostruntime.ErrBusy} {
		f := &unsettledLookupFake{suspendedLookupFake: suspendedLookupFake{lookupRuntimeFake: lookupRuntimeFake{failure: failure}}, unsettled: unsettledFixture(id)}
		w := serveSuspendedLookup(t, f, id)
		if f.ucalls != 0 {
			t.Fatal("unsettled lookup consulted", name, w.Code)
		}
		var reply RuntimeLookupResponse
		if w.Code == 200 && (json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.SuspendUnsettled != nil) {
			t.Fatal(name, w.Body.String())
		}
	}
	// An ordinary answer is byte-identical: the new field is omitted.
	plain, _ := json.Marshal(RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: id})
	if strings.Contains(string(plain), "suspend_unsettled") {
		t.Fatal(string(plain))
	}
}

func TestRuntimeLookupResultRejectsMalformedSuspendUnsettled(t *testing.T) {
	id := strings.Repeat("a", 32)
	base := RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: id}
	for name, mutate := range map[string]func(*RuntimeLookupResponse){
		"found too": func(r *RuntimeLookupResponse) {
			r.Found = true
			r.Status = &hostruntime.PersistentStatus{OperationID: id}
		},
		"suspended too": func(r *RuntimeLookupResponse) { s := suspendedFixture(id); r.Suspended = &s },
		"other operation": func(r *RuntimeLookupResponse) {
			s := unsettledFixture(strings.Repeat("e", 32))
			r.SuspendUnsettled = &s
		},
		"invalid": func(r *RuntimeLookupResponse) {
			s := unsettledFixture(id)
			s.Class = hostruntime.SuspendIntentRetainedClass // only valid with stage unknown
			r.SuspendUnsettled = &s
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			s := unsettledFixture(id)
			r.SuspendUnsettled = &s
			mutate(&r)
			if _, e := runtimeLookupResult(r, id); e == nil || errors.Is(e, hostruntime.ErrRuntimeSuspendUnsettled) || errors.Is(e, hostruntime.ErrRuntimeSuspended) {
				t.Fatal(e)
			}
		})
	}
}

// Skew (helper newer than node): a REV_S3/REV_S4 node decodes the runtime
// lookup strictly with the shape below (RuntimeLookupResponse at 3cadf7d1). The
// typed unsettled answer is refused by that decoder, so the older node keeps
// failing closed as it did on the bare 409; an ordinary answer, which omits
// the new field, decodes unchanged.
func TestRuntimeLookupSuspendUnsettledSkew(t *testing.T) {
	type revS3RuntimeLookupResponse struct {
		Version     int                           `json:"version"`
		Scope       string                        `json:"scope"`
		OperationID string                        `json:"operation_id"`
		Found       bool                          `json:"found"`
		Status      *hostruntime.PersistentStatus `json:"status,omitempty"`
		Suspended   *hostruntime.SuspendedRuntime `json:"suspended,omitempty"`
	}
	id := strings.Repeat("a", 32)
	u := unsettledFixture(id)
	raw, _ := json.Marshal(RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: id, SuspendUnsettled: &u})
	var old revS3RuntimeLookupResponse
	if decodeHelperResponse(raw, &old) == nil {
		t.Fatal("an older node accepted the unsettled answer as a plain lookup")
	}
	plain, _ := json.Marshal(RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: id})
	if decodeHelperResponse(plain, &old) != nil || old.Found || old.Status != nil {
		t.Fatal("ordinary answer changed for an older node")
	}
}
