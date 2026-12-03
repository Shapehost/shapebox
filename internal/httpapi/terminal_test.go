package httpapi

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/guestpty"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/ccycv/agents-cloud/internal/streamlimit"
	"github.com/ccycv/agents-cloud/internal/terminalrelay"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTerminalSocketRejectsBoundaryBeforeUpgrade(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := terminalrelay.New(ctx)
	defer broker.Close()
	h := &Handler{origin: "https://control.example", host: "control.example", cookie: "session", terminalBroker: broker, terminalContext: ctx, terminalSlots: streamlimit.New(terminalStreamCapacity, streamlimit.DefaultShares())}
	for _, tc := range []struct {
		name, path, origin, protocol string
		status                       int
	}{
		{"missing-origin", "/v1/projects/p/machines/m/terminals/t/attach", "", "agents-cloud-terminal-v1", 403},
		{"wrong-origin", "/v1/projects/p/machines/m/terminals/t/attach", "https://evil.example", "agents-cloud-terminal-v1", 403},
		{"missing-cookie", "/v1/projects/p/machines/m/terminals/t/attach", "https://control.example", "agents-cloud-terminal-v1", 401},
		{"query-ticket", "/v1/projects/p/machines/m/terminals/t/attach?ticket=secret", "https://control.example", "agents-cloud-terminal-v1", 400},
		{"empty-query", "/v1/projects/p/machines/m/terminals/t/attach?", "https://control.example", "agents-cloud-terminal-v1", 400},
		{"wrong-protocol", "/v1/projects/p/machines/m/terminals/t/attach", "https://control.example", "wrong", 400},
		{"node-browser-origin", "/v1/nodes/terminal-relay", "https://control.example", "agents-cloud-node-terminal-v1", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://control.example"+tc.path, nil)
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Sec-WebSocket-Protocol", tc.protocol)
			w := httptest.NewRecorder()
			if !h.terminalSocket(w, r) || w.Code != tc.status {
				t.Fatal(w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "secret") {
				t.Fatal("ticket echoed")
			}
		})
	}
}
func TestTerminalBrowserFrameCannotChooseIdentityOrLease(t *testing.T) {
	r := machines.TerminalSession{ID: strings.Repeat("1", 32), OpenID: strings.Repeat("2", 32), ProjectID: strings.Repeat("3", 32), MachineID: strings.Repeat("4", 32), AssignmentID: strings.Repeat("5", 32), StartOperationID: strings.Repeat("6", 32), StartCommandSHA256: strings.Repeat("7", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("8", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("9", 32), OpenSpec: guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 1000, MaxLifetimeMS: 10000}}
	lease := strings.Repeat("a", 32)
	q, e := (terminalFrame{Op: "input", Sequence: 1, Data: []byte("x")}).request(r, lease)
	if e != nil || q.WriterLease != lease || q.Identity.SessionID != r.ID {
		t.Fatal(e)
	}
	for _, f := range []terminalFrame{{Op: "read", MaxBytes: guestpty.MaxReadBytes + 1}, {Op: "input", Sequence: 1, Data: make([]byte, guestpty.MaxInputBytes+1)}, {Op: "resize", Rows: 513, Cols: 80, Sequence: 1}, {Op: "close", Data: []byte("x")}, {Op: "open", Sequence: 1}, {Op: "unknown"}} {
		if _, e := f.request(r, lease); e == nil {
			t.Fatal("invalid browser frame accepted", f.Op)
		}
	}
}

// BRW-81: a PTY call refused for the project's own waiting calls closes
// 4429 capacity; one that found no free node call slot in time closes
// node_timeout, like a node that did not answer, so a node busy with other
// projects' calls is never revealed; every other relay failure stays
// node_unavailable. None of the reasons names a scope or another tenant.
func TestTerminalCallFailureRevealsOnlyOwnLoad(t *testing.T) {
	for _, tc := range []struct {
		e    error
		want streamClose
	}{
		{terminalrelay.ErrBusy, closeCapacity},
		{terminalrelay.ErrWaitTimeout, closeNodeTimeout},
		{terminalrelay.ErrUnavailable, closeNodeUnavailable},
		{terminalrelay.ErrUnknown, closeNodeUnavailable},
		{terminalrelay.ErrInvalid, closeNodeUnavailable},
		{noderelay.ErrReconnecting, closeNodeUnavailable},
	} {
		if got := terminalCallFailure(tc.e); got != tc.want {
			t.Fatal(tc.e, got, tc.want)
		}
	}
	for _, reason := range []streamClose{closeCapacity, closeNodeTimeout} {
		if strings.Contains(reason.Reason, "project") || strings.Contains(reason.Reason, "global") || strings.Contains(reason.Reason, "node_busy") {
			t.Fatal("close reason names a scope", reason)
		}
	}
}
