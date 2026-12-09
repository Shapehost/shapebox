package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type suspendedLookupFake struct {
	lookupRuntimeFake
	suspended hostruntime.SuspendedRuntime
	err       error
	calls     int
}

func (f *suspendedLookupFake) LookupSuspended(_ context.Context, id string) (hostruntime.SuspendedRuntime, error) {
	f.calls++
	return f.suspended, f.err
}

func suspendedFixture(id string) hostruntime.SuspendedRuntime {
	return hostruntime.SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: id, CommandSHA256: strings.Repeat("b", 64), SuspendOperationID: strings.Repeat("c", 32), CheckpointID: strings.Repeat("d", 32)}
}

func serveSuspendedLookup(t *testing.T, manager persistentRuntime, id string) *httptest.ResponseRecorder {
	t.Helper()
	h := &runtimeHandler{manager: manager}
	r := httptest.NewRequest("POST", "/v1/linux-runtime/lookup", strings.NewReader(`{"operation_id":"`+id+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRuntimeLookupAnswersSuspendedOnlyForExactCapture(t *testing.T) {
	id := strings.Repeat("a", 32)
	t.Run("suspended", func(t *testing.T) {
		f := &suspendedLookupFake{lookupRuntimeFake: lookupRuntimeFake{failure: hostruntime.ErrRecoveryRequired}, suspended: suspendedFixture(id)}
		w := serveSuspendedLookup(t, f, id)
		var reply RuntimeLookupResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Found || reply.Status != nil || reply.Suspended == nil || *reply.Suspended != f.suspended {
			t.Fatal(w.Code, w.Body.String())
		}
		status, e := runtimeLookupResult(reply, id)
		var typed *hostruntime.SuspendedRuntimeError
		if status != nil || !errors.Is(e, hostruntime.ErrRuntimeSuspended) || !errors.As(e, &typed) || typed.Runtime != f.suspended {
			t.Fatal(status, e)
		}
	})
	// Recovery required that is not the exact current suspended capture stays
	// uncertain ownership.
	for name, f := range map[string]*suspendedLookupFake{
		"inconsistent":    {lookupRuntimeFake: lookupRuntimeFake{failure: hostruntime.ErrRecoveryRequired}, err: hostruntime.ErrRecoveryRequired},
		"other operation": {lookupRuntimeFake: lookupRuntimeFake{failure: hostruntime.ErrRecoveryRequired}, suspended: suspendedFixture(strings.Repeat("e", 32))},
		"invalid answer":  {lookupRuntimeFake: lookupRuntimeFake{failure: hostruntime.ErrRecoveryRequired}, suspended: hostruntime.SuspendedRuntime{OperationID: id}},
	} {
		t.Run(name, func(t *testing.T) {
			if w := serveSuspendedLookup(t, f, id); w.Code != 409 || f.calls != 1 {
				t.Fatal(w.Code, f.calls, w.Body.String())
			}
		})
	}
	// Running, absent and busy answers never consult the suspended lookup.
	for name, failure := range map[string]error{"running": nil, "absent": hostruntime.ErrNotFound, "busy": hostruntime.ErrBusy} {
		t.Run(name, func(t *testing.T) {
			f := &suspendedLookupFake{lookupRuntimeFake: lookupRuntimeFake{failure: failure}, suspended: suspendedFixture(id)}
			w := serveSuspendedLookup(t, f, id)
			if f.calls != 0 {
				t.Fatal("suspended lookup consulted", name)
			}
			if failure == hostruntime.ErrBusy {
				if w.Code != 409 {
					t.Fatal(w.Code)
				}
				return
			}
			var reply RuntimeLookupResponse
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Suspended != nil || reply.Found != (failure == nil) {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestRuntimeLookupResultRejectsMalformedSuspended(t *testing.T) {
	id := strings.Repeat("a", 32)
	base := RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: id}
	for name, mutate := range map[string]func(*RuntimeLookupResponse){
		"found too": func(r *RuntimeLookupResponse) {
			r.Found = true
			r.Status = &hostruntime.PersistentStatus{OperationID: id}
		},
		"other operation": func(r *RuntimeLookupResponse) { s := suspendedFixture(strings.Repeat("e", 32)); r.Suspended = &s },
		"invalid":         func(r *RuntimeLookupResponse) { s := suspendedFixture(id); s.Scope = "x"; r.Suspended = &s },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			s := suspendedFixture(id)
			r.Suspended = &s
			mutate(&r)
			if _, e := runtimeLookupResult(r, id); e == nil || errors.Is(e, hostruntime.ErrRuntimeSuspended) {
				t.Fatal(e)
			}
		})
	}
	// Absent stays absent.
	if status, e := runtimeLookupResult(base, id); status != nil || e != nil {
		t.Fatal(status, e)
	}
}
