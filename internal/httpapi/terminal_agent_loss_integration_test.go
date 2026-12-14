//go:build integration

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// BRW-14: the installed guest-agent owner-loss run (report
// m3-terminal-guest-crash-2026-11-13) saw the old terminal "promptly denied"
// without wire-level proof of the reason. This drives the same boundary over the
// real gateway, relay and control plane: the guest agent that owns the shell
// restarts (new agent epoch, no sessions; same machine generation), and the
// test pins what the browser receives on each path.
//
//   - Still-attached socket: every later frame answers `rejected` with
//     error_code `stale_epoch` for the old session and old epoch; no writer
//     lease, no bytes, and the socket stays usable for the typed answers.
//   - Reattach with a fresh ticket: the original open is refused by the guest
//     (`stale_epoch`) and the gateway closes with the typed 4422
//     `session_unavailable` close. The open result is not forwarded.
//   - No adoption: the new agent holds no session and the terminal row keeps the
//     old epoch, so only an explicitly created terminal can run on the new one.
func TestTerminalOldSessionDeniedAfterAgentLossWithTypedReason(t *testing.T) {
	f, _, _, _, machine, _, _, b := coldRestartFixture(t)
	guest := &coldRestartGuest{}
	guest.reboot()
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
	}))
	defer nodeServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	// Node-side record of every PTY answer, so the test can show the guest's
	// typed refusal for the reattach open even though the browser only sees the
	// close.
	answers := make(chan guestpty.Result, 64)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for {
			q, e := terminalrelay.ReadRequest(ctx, node)
			if e != nil {
				return
			}
			r := terminalrelay.Response{Version: 1, ID: q.ID}
			if q.Discovery != nil {
				r.Discovery = guest.discover(*q.Discovery)
			} else {
				r.PTY = guest.pty(*q.PTY)
				select {
				case answers <- *r.PTY:
				default:
				}
			}
			if terminalrelay.WriteResponse(ctx, node, r) != nil {
				return
			}
		}
	}()
	defer func() { node.CloseNow(); cancel(); <-workerDone }()
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"

	old, oldID := coldRestartSession(t, f, base, "before-agent-loss", 0)
	guest.mu.Lock()
	oldEpoch := guest.epoch
	guest.mu.Unlock()
	drain := func() {
		for {
			select {
			case <-answers:
			default:
				return
			}
		}
	}
	drain()

	// The guest agent owning the shell is lost and restarted by its unit.
	guest.reboot()

	expectStale := func(c *websocket.Conn, frame terminalFrame) {
		t.Helper()
		if e := terminalWrite(ctx, c, frame); e != nil {
			t.Fatalf("%s write: %v", frame.Op, e)
		}
		var got guestpty.Result
		if e := terminalRead(ctx, c, &got); e != nil {
			t.Fatalf("%s: old terminal closed without a typed answer: %v", frame.Op, e)
		}
		if got.Status != "rejected" || got.ErrorCode != "stale_epoch" || got.SessionID != oldID || got.AgentEpoch != oldEpoch || got.WriterLease != "" || len(got.Data) != 0 || got.ExitCode != nil {
			t.Fatalf("%s after agent loss: %+v, want rejected/stale_epoch for the old session", frame.Op, got)
		}
	}
	expectStale(old, terminalFrame{Op: "input", Sequence: 3, Data: []byte("echo adopted\r")})
	expectStale(old, terminalFrame{Op: "read", MaxBytes: 1024})
	expectStale(old, terminalFrame{Op: "resize", Sequence: 3, Rows: 40, Cols: 120})
	// A rejected close does not prove the shell ended or release the
	// attachment. A later read still receives the guest's refusal.
	expectStale(old, terminalFrame{Op: "close"})
	expectStale(old, terminalFrame{Op: "read", MaxBytes: 1024})
	old.Close(websocket.StatusNormalClosure, "")

	// Reattach the same terminal with a fresh ticket. The previous attachment is
	// released by the gateway after the close, so retry briefly.
	path := base + "/" + oldID
	var ticket string
	for deadline := time.Now().Add(10 * time.Second); ticket == "" && time.Now().Before(deadline); {
		r, _ := http.NewRequest(http.MethodPost, f.server.URL+path+"/tickets", strings.NewReader(`{"mode":"control"}`))
		r.Header.Set("Origin", f.server.URL)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		var issued struct {
			Ticket string `json:"ticket"`
		}
		if resp.StatusCode == 201 {
			json.NewDecoder(resp.Body).Decode(&issued)
			ticket = issued.Ticket
		}
		resp.Body.Close()
		if ticket == "" {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if ticket == "" {
		t.Fatal("no reattach ticket for the epoch-bound terminal")
	}
	drain()
	c := terminalBrowser(t, f, path, f.token, ticket)
	var r guestpty.Result
	e = terminalRead(ctx, c, &r)
	var closed websocket.CloseError
	if !errors.As(e, &closed) || closed.Code != closeSessionUnavailable.Code || closed.Reason != closeSessionUnavailable.Reason {
		t.Fatalf("reattach after agent loss: result %+v, err %v; want close %d %q", r, e, closeSessionUnavailable.Code, closeSessionUnavailable.Reason)
	}
	select {
	case open := <-answers:
		if open.Status != "rejected" || open.ErrorCode != "stale_epoch" || open.SessionID != oldID || open.AgentEpoch != oldEpoch {
			t.Fatalf("guest answer to the reattach open: %+v", open)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reattach open never reached the guest")
	}

	// No adoption into the new agent epoch.
	guest.mu.Lock()
	sessions, newEpoch := len(guest.sessions), guest.epoch
	guest.mu.Unlock()
	if sessions != 0 || newEpoch == oldEpoch {
		t.Fatalf("old shell adopted by the new agent: sessions=%d epoch changed=%t", sessions, newEpoch != oldEpoch)
	}
	var epoch string
	if e = f.db.QueryRowContext(f.ctx, `SELECT agent_epoch FROM terminal_sessions WHERE id=$1`, oldID).Scan(&epoch); e != nil || epoch != oldEpoch {
		t.Fatalf("terminal row rebound to the new agent epoch: %q %v", epoch, e)
	}
}
