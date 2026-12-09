//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
)

func TestFileWireRejectsMixedAndInvalidRequestsBeforeHandler(t *testing.T) {
	now := time.Now().UTC()
	c := fileTestCommand(now, "a", "put", "blob", []byte("bytes"))
	file := func(context.Context, guestfile.Command) guestfile.Result {
		t.Fatal("invalid request reached file engine")
		return guestfile.Result{}
	}
	clock := func(ClockRequest) error { t.Fatal("invalid request reached clock setter"); return nil }
	cases := []Request{
		{Version: 1, ID: c.FileID, Op: "ready", File: &c},
		{Version: 1, ID: c.FileID, Op: "exec", Exec: testExec("/bin/true"), File: &c},
		{Version: 1, ID: c.FileID, Op: "clock_sync", Clock: &ClockRequest{UnixSeconds: 1700000000}, File: &c},
		{Version: 1, ID: c.FileID, Op: "file", File: &c, Exec: testExec("/bin/true")},
		{Version: 1, ID: c.FileID, Op: "file", File: &c, Clock: &ClockRequest{UnixSeconds: 1700000000}},
	}
	for _, req := range cases {
		r := handleWithDependencies(context.Background(), req, clock, file)
		if r.Error != "invalid_request" || r.File != nil {
			t.Fatalf("mixed request accepted: %+v", r)
		}
	}
	for _, req := range []Request{{Version: 1, ID: c.FileID, Op: "file"}, {Version: 1, ID: "different", Op: "file", File: &c}} {
		if r := handleWithDependencies(context.Background(), req, clock, file); r.Error != "invalid_file" {
			t.Fatalf("invalid file request: %+v", r)
		}
	}
	invalid := c
	invalid.Name = "../outside"
	if r := handleWithDependencies(context.Background(), Request{Version: 1, ID: c.FileID, Op: "file", File: &invalid}, clock, file); r.Error != "invalid_file" {
		t.Fatal(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := handleWithDependencies(ctx, Request{Version: 1, ID: c.FileID, Op: "file", File: &c}, clock, file); r.Error != "request_canceled" {
		t.Fatal(r)
	}
	ready := handleWithDependencies(context.Background(), Request{Version: 1, ID: "ready", Op: "ready"}, clock, file)
	if ready.Error != "" || !slices.Contains(ready.Capabilities, guestfile.Capability) {
		t.Fatal("missing file capability")
	}
}

func TestFileWireBoundedFrameAndHistoricalReplay(t *testing.T) {
	// Structural wire validation allows immutable history after freshness expires;
	// the durable file engine alone decides whether this is replay or a new attempt.
	c := fileTestCommand(time.Now().Add(-time.Hour), "a", "get", "binary", nil)
	hash, _ := c.SHA256()
	payload := bytes.Repeat([]byte{0, 255, 1, 128}, guestfile.MaxFileBytes/4)
	expected := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: len(payload), ContentSHA256: guestfile.ContentHash(payload), Data: payload, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConnWithHandler(context.Background(), server, func(ctx context.Context, req Request) Response {
			return handleWithDependencies(ctx, req, func(ClockRequest) error { return nil }, func(_ context.Context, got guestfile.Command) guestfile.Result {
				if got.FileID != c.FileID {
					t.Error("command identity changed")
				}
				return expected
			})
		})
	}()
	if err := WriteFrame(client, Request{Version: 1, ID: c.FileID, Op: "file", File: &c}); err != nil {
		t.Fatal(err)
	}
	var result Response
	if err := ReadFrame(client, &result); err != nil {
		t.Fatal(err)
	}
	if result.Error != "" || result.File == nil || result.File.ValidateFor(c) != nil || !bytes.Equal(result.File.Data, payload) {
		t.Fatal("file response failed bounded binary round trip")
	}
	<-done
	put := fileTestCommand(time.Now(), "b", "put", "max", payload)
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Request{Version: 1, ID: put.FileID, Op: "file", File: &put}); err != nil {
		t.Fatal(err)
	}
	var decoded Request
	if err := ReadFrame(&wire, &decoded); err != nil || decoded.File == nil || !bytes.Equal(decoded.File.Data, payload) {
		t.Fatal("maximum upload frame failed")
	}
}

func TestFileWireRefusesMalformedEngineResult(t *testing.T) {
	c := fileTestCommand(time.Now(), "a", "get", "blob", nil)
	r := handleWithDependencies(context.Background(), Request{Version: 1, ID: c.FileID, Op: "file", File: &c}, func(ClockRequest) error { return nil }, func(context.Context, guestfile.Command) guestfile.Result {
		return guestfile.Result{Version: 1, FileID: c.FileID, Status: "completed", Data: []byte("unbound")}
	})
	if r.Error != "invalid_file_result" || r.File != nil {
		t.Fatal("unbound bytes returned")
	}
}

func TestFileMaintenanceStartsRepeatsAndStops(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := make(chan int, 8)
	var count atomic.Int32
	sweep := func(ctx context.Context, _ time.Time) error {
		n := int(count.Add(1))
		calls <- n
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > time.Second {
			t.Error("sweep lacks bounded deadline")
		}
		if n == 2 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serveWithMaintenance(ctx, listener, HandleContext, sweep, 10*time.Millisecond, time.Second)
	}()
	for expected := 1; expected <= 2; expected++ {
		select {
		case got := <-calls:
			if got != expected {
				t.Fatal("overlapping or reordered sweep")
			}
		case <-time.After(time.Second):
			t.Fatal("missing startup/periodic sweep")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance survived shutdown")
	}
	if count.Load() != 2 {
		t.Fatal("extra maintenance after cancellation")
	}
}

func TestFileMaintenanceFailureStopsOwnedServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- serveWithMaintenance(context.Background(), listener, HandleContext, func(context.Context, time.Time) error { return errors.New("private details must not escape") }, time.Minute, time.Second)
	}()
	select {
	case err := <-done:
		if err == nil || err.Error() != "guest file maintenance failed" {
			t.Fatalf("unexpected maintenance failure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("maintenance failure did not stop server")
	}
	if conn, err := net.DialTimeout("tcp", listener.Addr().String(), 100*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("listener survives maintenance failure")
	}
}

func TestFileMaintenanceOwnDeadlineDefersWithoutStoppingServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	second := make(chan struct{})
	var calls atomic.Int32
	sweep := func(sweepCtx context.Context, _ time.Time) error {
		if calls.Add(1) == 1 {
			<-sweepCtx.Done()
			return sweepCtx.Err()
		}
		if calls.Load() == 2 {
			close(second)
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serveWithMaintenance(ctx, listener, HandleContext, sweep, 10*time.Millisecond, 20*time.Millisecond)
	}()
	select {
	case <-second:
	case err := <-done:
		t.Fatalf("own sweep deadline stopped server: %v", err)
	case <-time.After(time.Second):
		t.Fatal("maintenance did not retry")
	}
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = WriteFrame(conn, Request{Version: 1, ID: "still-alive", Op: "ready"}); err != nil {
		t.Fatal(err)
	}
	var response Response
	if err = ReadFrame(conn, &response); err != nil || response.Error != "" {
		t.Fatalf("server unhealthy after deferred maintenance: %+v %v", response, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}
}

func TestFileMaintenanceReportsUninterruptibleShutdown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer func() { close(release); <-exited }()
	done := make(chan error, 1)
	go func() {
		done <- serveWithMaintenance(ctx, listener, HandleContext, func(context.Context, time.Time) error { close(entered); <-release; close(exited); return nil }, time.Minute, time.Second)
	}()
	<-entered
	cancel()
	select {
	case err := <-done:
		if err == nil || err.Error() != "guest workers did not stop within shutdown deadline" {
			t.Fatalf("uninterruptible work hidden: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown caller blocked indefinitely")
	}
}
