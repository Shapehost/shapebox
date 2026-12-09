//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestpty"
)

type stubPTYEndpoint struct {
	epoch  string
	handle func(context.Context, guestpty.Request) guestpty.Result
	close  func(context.Context) error
}

func (s *stubPTYEndpoint) Epoch() string { return s.epoch }
func (s *stubPTYEndpoint) Handle(ctx context.Context, q guestpty.Request) guestpty.Result {
	return s.handle(ctx, q)
}
func (s *stubPTYEndpoint) Close(ctx context.Context) error {
	if s.close != nil {
		return s.close(ctx)
	}
	return nil
}
func wireDiscovery() guestpty.Discovery {
	return guestpty.Discovery{Version: 1, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}
}
func wireIdentity(epoch string) guestpty.Identity {
	d := wireDiscovery()
	return guestpty.Identity{SessionID: strings.Repeat("a", 32), OpenID: strings.Repeat("b", 32), ProjectID: d.ProjectID, MachineID: d.MachineID, AssignmentID: d.AssignmentID, StartOperationID: d.StartOperationID, StartCommandSHA256: d.StartCommandSHA256, NodeID: d.NodeID, NodeGenerationSHA256: d.NodeGenerationSHA256, MachineGeneration: d.MachineGeneration, AssignmentEpoch: d.AssignmentEpoch, AgentEpoch: epoch}
}
func TestPTYWireCapabilitiesAndStrictPayloadIsolation(t *testing.T) {
	epoch := strings.Repeat("e", 32)
	manager := &stubPTYEndpoint{epoch: epoch, handle: func(context.Context, guestpty.Request) guestpty.Result {
		t.Error("invalid request reached PTY manager")
		return guestpty.Result{}
	}}
	setter := func(ClockRequest) error { t.Error("invalid request reached clock"); return nil }
	file := func(context.Context, guestfile.Command) guestfile.Result {
		t.Error("invalid request reached file engine")
		return guestfile.Result{}
	}
	ready := Request{Version: 1, ID: "ready", Op: "ready"}
	standalone := handleWithPTY(context.Background(), ready, setter, file, nil)
	if slices.Contains(standalone.Capabilities, guestpty.Capability) || standalone.PTYAgentEpoch != "" {
		t.Fatal("standalone handler advertises nonexistent manager")
	}
	bound := handleWithPTY(context.Background(), ready, setter, file, manager)
	if bound.Error != "" || !slices.Contains(bound.Capabilities, guestpty.Capability) || bound.PTYAgentEpoch != epoch {
		t.Fatal("manager epoch/capability missing")
	}
	q := guestpty.Request{Version: 1, Op: "inspect", Identity: wireIdentity(epoch)}
	discovery := wireDiscovery()
	f := fileTestCommand(time.Now(), "a", "get", "file", nil)
	for _, op := range []string{"ready", "exec", "file", "clock_sync", "pty", "pty_discover"} {
		request := Request{Version: 1, ID: q.Identity.SessionID, Op: op, PTY: &q, Discover: &discovery, File: &f}
		if r := handleWithPTY(context.Background(), request, setter, file, manager); r.Error != "invalid_request" || r.PTY != nil || r.Discover != nil {
			t.Fatal("mixed payload accepted", op)
		}
	}
	for _, request := range []Request{{Version: 1, ID: q.Identity.SessionID, Op: "pty"}, {Version: 1, ID: "wrong-session", Op: "pty", PTY: &q}} {
		if r := handleWithPTY(context.Background(), request, setter, file, manager); r.Error != "invalid_pty" {
			t.Fatal("invalid PTY envelope accepted")
		}
	}
	if r := handleWithPTY(context.Background(), Request{Version: 1, ID: q.Identity.SessionID, Op: "pty", PTY: &q}, setter, file, nil); r.Error != "pty_unavailable" {
		t.Fatal("PTY without manager accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := handleWithPTY(ctx, Request{Version: 1, ID: q.Identity.SessionID, Op: "pty", PTY: &q}, setter, file, manager); r.Error != "request_canceled" {
		t.Fatal("canceled PTY dispatched")
	}
	discover := Request{Version: 1, ID: "discovery", Op: "pty_discover", Discover: &discovery}
	result := handleWithPTY(context.Background(), discover, setter, file, manager)
	if result.Error != "" || result.Discover == nil || result.Discover.ValidateFor(discovery) != nil {
		t.Fatal("discovery binding failed")
	}
	manager.handle = func(context.Context, guestpty.Request) guestpty.Result {
		return guestpty.Result{Version: 1, Data: []byte("unbound private output")}
	}
	if r := handleWithPTY(context.Background(), Request{Version: 1, ID: q.Identity.SessionID, Op: "pty", PTY: &q}, setter, file, manager); r.Error != "invalid_pty_result" || r.PTY != nil {
		t.Fatal("malformed private PTY result escaped")
	}
}

func TestPTYServeOwnsOneManagerAcrossConnectionsAndReapsOnShutdown(t *testing.T) {
	newManager := ptyTestManagerFactory(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	created := make(chan *PTYManager, 1)
	var factories atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- serveWithPTY(ctx, listener, func(context.Context, time.Time) error { return nil }, func(ctx context.Context) (ownedPTY, error) {
			factories.Add(1)
			m, err := newManager(ctx)
			if err == nil {
				created <- m
			}
			return m, err
		})
	}()
	manager := <-created
	rpc := func(request Request) Response {
		t.Helper()
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err = WriteFrame(conn, request); err != nil {
			t.Fatal(err)
		}
		var response Response
		if err = ReadFrame(conn, &response); err != nil {
			t.Fatal(err)
		}
		if response.Version != 1 || response.ID != request.ID || response.Error != "" {
			t.Fatalf("wire failure: %+v", response)
		}
		return response
	}
	ready := rpc(Request{Version: 1, ID: "ready", Op: "ready"})
	if !slices.Contains(ready.Capabilities, guestpty.Capability) || ready.PTYAgentEpoch != manager.Epoch() {
		t.Fatal("ready epoch not owned by listener")
	}
	discovery := wireDiscovery()
	observed := rpc(Request{Version: 1, ID: "discovery", Op: "pty_discover", Discover: &discovery})
	if observed.Discover == nil || observed.Discover.ValidateFor(discovery) != nil || observed.Discover.AgentEpoch != ready.PTYAgentEpoch {
		t.Fatal("discovery changed manager")
	}
	identity := wireIdentity(ready.PTYAgentEpoch)
	spec := ptySpec()
	open := guestpty.Request{Version: 1, Op: "open", Identity: identity, Open: &spec}
	operation := func(q guestpty.Request) guestpty.Result {
		t.Helper()
		r := rpc(Request{Version: 1, ID: identity.SessionID, Op: "pty", PTY: &q})
		if r.PTY == nil || r.PTY.ValidateFor(q) != nil {
			t.Fatal("invalid typed PTY response")
		}
		return *r.PTY
	}
	opened := operation(open)
	if opened.Status != "running" || opened.WriterLease == "" {
		t.Fatal("PTY not opened")
	}
	input := guestpty.Request{Version: 1, Op: "input", Identity: identity, WriterLease: opened.WriterLease, Sequence: 1, Data: []byte("cd /tmp; WIRE_STATE=persistent; printf 'WIRE:%s:%s\\n' \"$PWD\" \"$WIRE_STATE\"\n")}
	if r := operation(input); r.Status != "running" {
		t.Fatal("input not accepted")
	}
	// Each RPC creates/closes a separate connection. The same shell keeps cwd/env.
	cursor := uint64(0)
	output := ""
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(output, "WIRE:/tmp:persistent") && time.Now().Before(deadline) {
		r := operation(guestpty.Request{Version: 1, Op: "read", Identity: identity, Cursor: cursor, MaxBytes: guestpty.MaxReadBytes})
		cursor = r.NextOffset
		output += string(r.Data)
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(output, "WIRE:/tmp:persistent") {
		t.Fatal("shell state did not survive connection changes")
	}
	if replay := operation(open); replay.WriterLease != opened.WriterLease {
		t.Fatal("open retry allocated new manager/session")
	}
	if factories.Load() != 1 {
		t.Fatal("manager allocated per request")
	}
	manager.mu.Lock()
	session := manager.sessions[identity.SessionID]
	count := len(manager.sessions)
	manager.mu.Unlock()
	if count != 1 {
		t.Fatal("wire replay respawned shell")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("server shutdown did not join PTY cleanup")
	}
	select {
	case <-session.done:
	default:
		t.Fatal("session outlived Serve")
	}
}

func TestPTYServeReportsCleanupFailureAndClosesOnCreationFailure(t *testing.T) {
	for _, createFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleanup", true: "creation"}[createFailure], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var closed atomic.Int32
			factory := func(context.Context) (ownedPTY, error) {
				if createFailure {
					return nil, errors.New("private constructor details")
				}
				return &stubPTYEndpoint{epoch: strings.Repeat("e", 32), close: func(ctx context.Context) error {
					closed.Add(1)
					if ctx.Err() != nil {
						t.Error("cleanup inherited canceled serve context")
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Error("cleanup unbounded")
					}
					return errors.New("private cleanup details")
				}}, nil
			}
			err = serveWithPTY(context.Background(), listener, func(context.Context, time.Time) error { return errors.New("maintenance stopped") }, factory)
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("cleanup failure hidden or leaked private details")
			}
			if !createFailure && closed.Load() != 1 {
				t.Fatal("cleanup not called exactly once")
			}
			if conn, err := net.DialTimeout("tcp", listener.Addr().String(), 100*time.Millisecond); err == nil {
				conn.Close()
				t.Fatal("failed manager left listener open")
			}
		})
	}
}
