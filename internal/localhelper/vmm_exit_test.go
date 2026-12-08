package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

type vmmExitRuntime struct{ err error }

func (r vmmExitRuntime) Start(context.Context, string, string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, errors.New("unused")
}
func (r vmmExitRuntime) Inspect(context.Context, string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, r.err
}
func (r vmmExitRuntime) Stop(context.Context, string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, r.err
}

const vmmExitOperation = "0123456789abcdef0123456789abcdef"

// INS-04: an exited owned VMM keeps its 409 status and body on lookup and
// inspect; only the optional typed class header is added.
func TestRuntimeHandlerVMMExitHeader(t *testing.T) {
	quietVMMExitLog(t)
	for _, tc := range []struct {
		name, path, body string
		err              error
		class            string
	}{
		{"lookup oom", "/v1/linux-runtime/lookup", "runtime ownership uncertain\n", &hostruntime.VMMExitError{Class: hostruntime.VMMExitOOMOwnLimit}, hostruntime.VMMExitOOMOwnLimit},
		{"inspect ancestor", "/v1/linux-runtime/inspect", "runtime unavailable; inspect owned journal\n", &hostruntime.VMMExitError{Class: hostruntime.VMMExitOOMAncestor}, hostruntime.VMMExitOOMAncestor},
		{"lookup plain", "/v1/linux-runtime/lookup", "runtime ownership uncertain\n", hostruntime.ErrRecoveryRequired, ""},
		{"inspect invalid class", "/v1/linux-runtime/inspect", "runtime unavailable; inspect owned journal\n", &hostruntime.VMMExitError{Class: "invented"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &runtimeHandler{manager: vmmExitRuntime{tc.err}}
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(`{"operation_id":"`+vmmExitOperation+`"}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 409 || rec.Body.String() != tc.body {
				t.Fatalf("refusal changed: %d %q", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Values(VMMExitHeader); (tc.class == "" && len(got) != 0) || (tc.class != "" && (len(got) != 1 || got[0] != tc.class)) {
				t.Fatal("class header", got)
			}
		})
	}
}

func TestHelperRejectionDecodesVMMExit(t *testing.T) {
	for _, tc := range []struct {
		status int
		values []string
		want   string
	}{
		{409, []string{hostruntime.VMMExitOOMOwnLimit}, hostruntime.VMMExitOOMOwnLimit},
		{409, []string{hostruntime.VMMExitUnknown}, hostruntime.VMMExitUnknown},
		{409, nil, ""},
		{409, []string{"invented"}, ""},
		{409, []string{hostruntime.VMMExitOOMOwnLimit, hostruntime.VMMExitOOMAncestor}, ""},
		{409, []string{" " + hostruntime.VMMExitOOMOwnLimit}, ""},
		{500, []string{hostruntime.VMMExitOOMOwnLimit}, ""},
	} {
		response := &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: http.NoBody}
		for _, v := range tc.values {
			response.Header.Add(VMMExitHeader, v)
		}
		err := newHelperRejection(response)
		if err.Error() != "helper probe rejected" {
			t.Fatal("client error text changed", err)
		}
		got, ok := hostruntime.VMMExitClassOf(err)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatal("decoded class", tc, got, ok)
		}
		if !errors.Is(err, err) || errors.Is(err, hostruntime.ErrRecoveryRequired) {
			t.Fatal("rejection identity changed")
		}
	}
	var nilRejection *HelperRejection
	if _, ok := nilRejection.VMMExitClass(); ok {
		t.Fatal("nil rejection carried a class")
	}
}

func TestLogVMMExit(t *testing.T) {
	var logs bytes.Buffer
	old, flags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	log.SetFlags(0)
	defer func() { log.SetOutput(old); log.SetFlags(flags) }()
	logVMMExit(hostruntime.VMMExitReport{OperationID: vmmExitOperation, Class: hostruntime.VMMExitOOMOwnLimit, Events: true, OOM: 2, OOMKill: 1})
	var event map[string]any
	if json.Unmarshal(logs.Bytes(), &event) != nil || event["version"] != float64(1) || event["event"] != "persistent_vmm_exit" || event["operation_id"] != vmmExitOperation || event["class"] != hostruntime.VMMExitOOMOwnLimit || event["memory_events_read"] != true || event["oom"] != float64(2) || event["oom_kill"] != float64(1) || event["oom_group_kill"] != float64(0) {
		t.Fatal("unexpected event", logs.String())
	}
	logs.Reset()
	logVMMExit(hostruntime.VMMExitReport{OperationID: "../x", Class: hostruntime.VMMExitOOMOwnLimit})
	logVMMExit(hostruntime.VMMExitReport{OperationID: vmmExitOperation, Class: "invented"})
	if logs.Len() != 0 {
		t.Fatal("invalid report logged", logs.String())
	}
}

func quietVMMExitLog(t *testing.T) {
	t.Helper()
	old := log.Writer()
	log.SetOutput(&bytes.Buffer{})
	t.Cleanup(func() { log.SetOutput(old) })
}

type ancestorReserveRecorder struct{ calls [][2]uint64 }

func (r *ancestorReserveRecorder) ReserveAncestorMemory(h, n uint64) error {
	r.calls = append(r.calls, [2]uint64{h, n})
	return nil
}

// Serve hands the installed policy's helper and node reservations to the
// fence, and nothing for a legacy configuration (review on PR #701).
func TestReserveAncestorMemoryFromPolicy(t *testing.T) {
	r := &ancestorReserveRecorder{}
	if e := reserveAncestorMemory(r, nil); e != nil || len(r.calls) != 0 {
		t.Fatal("legacy configuration reserved memory", r.calls, e)
	}
	policy := &resourcepolicy.Policy{Host: resourcepolicy.HostAllocation{HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20}}
	if e := reserveAncestorMemory(r, policy); e != nil || len(r.calls) != 1 || r.calls[0] != [2]uint64{256 << 20, 128 << 20} {
		t.Fatal("policy reservations not passed", r.calls, e)
	}
}
