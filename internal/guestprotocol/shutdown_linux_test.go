//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
)

type shutdownTestPTY struct {
	closed atomic.Bool
	err    error
}

func (p *shutdownTestPTY) Epoch() string { return shutdownFixture().AgentEpoch }
func (p *shutdownTestPTY) Handle(context.Context, guestpty.Request) guestpty.Result {
	return guestpty.Result{}
}
func (p *shutdownTestPTY) Close(context.Context) error { p.closed.Store(true); return p.err }
func shutdownTestCoordinator(t *testing.T, pty *shutdownTestPTY, syncFn, poweroff func(context.Context) error) *shutdownCoordinator {
	t.Helper()
	parent, cancel := context.WithCancel(context.Background())
	work, stop := context.WithCancel(parent)
	c := newShutdownCoordinator(parent, work, stop, pty, &shutdownSupport{boot: shutdownFixture().GuestBootID, sync: syncFn, poweroff: poweroff})
	t.Cleanup(func() {
		cancel()
		if e := c.close(); e != nil {
			t.Error(e)
		}
	})
	return c
}
func shutdownOuter(q ShutdownRequest) Request {
	return Request{Version: Version, ID: q.StopOperationID, Op: "shutdown", Shutdown: &q}
}
func TestShutdownFencesAndDrainsBeforeSyncAndPoweroffAfterWrittenAck(t *testing.T) {
	pty := &shutdownTestPTY{}
	var syncs, powers atomic.Int32
	powered := make(chan struct{})
	c := shutdownTestCoordinator(t, pty, func(context.Context) error {
		if !pty.closed.Load() {
			t.Error("sync before PTY drain")
		}
		syncs.Add(1)
		return nil
	}, func(context.Context) error { powers.Add(1); close(powered); return nil })
	started, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		c.handle(context.Background(), Request{Version: 1, ID: "old", Op: "exec"}, func(ctx context.Context, q Request) Response {
			close(started)
			<-ctx.Done()
			return Response{Version: 1, ID: q.ID}
		})
	}()
	<-started
	q := shutdownFixture()
	out := c.handle(context.Background(), shutdownOuter(q), nil)
	if out.Shutdown == nil || out.Shutdown.ValidateFor(q) != nil {
		t.Fatal("shutdown acknowledgement", out.Error)
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("work not drained")
	}
	if powers.Load() != 0 || syncs.Load() != 1 {
		t.Fatal("poweroff before response write")
	}
	for _, op := range []string{"exec", "file", "pty", "clock_sync", "ready"} {
		result := c.handle(context.Background(), Request{Version: 1, ID: "new", Op: op}, func(context.Context, Request) Response { t.Fatal("work admitted after fence"); return Response{} })
		if result.Error != "shutdown_in_progress" {
			t.Fatal("missing fence", op, result.Error)
		}
	}
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConnWithHandler(context.Background(), server, func(ctx context.Context, r Request) Response { return c.handle(ctx, r, nil) }, c.afterReply)
	}()
	if e := WriteFrame(client, shutdownOuter(q)); e != nil {
		t.Fatal(e)
	}
	var reply Response
	if e := ReadFrame(client, &reply); e != nil {
		t.Fatal(e)
	}
	if reply.Shutdown == nil || reply.Shutdown.ValidateFor(q) != nil {
		t.Fatal("wire ACK invalid")
	}
	select {
	case <-powered:
	case <-time.After(time.Second):
		t.Fatal("poweroff not requested after ACK")
	}
	<-done
	c.afterReply(shutdownOuter(q), reply)
	if powers.Load() != 1 || syncs.Load() != 1 {
		t.Fatal("replay repeated shutdown effects")
	}
}
func TestShutdownRejectsStaleMixedAndConflictingRequests(t *testing.T) {
	c := shutdownTestCoordinator(t, &shutdownTestPTY{}, func(context.Context) error { return nil }, func(context.Context) error { return nil })
	q := shutdownFixture()
	bad := q
	bad.AgentEpoch = strings.Repeat("e", 32)
	if r := c.handle(context.Background(), shutdownOuter(bad), nil); r.Error != "stale_incarnation" {
		t.Fatal(r.Error)
	}
	mixed := shutdownOuter(q)
	mixed.Exec = &ExecRequest{}
	if r := c.handle(context.Background(), mixed, nil); r.Error != "invalid_request" {
		t.Fatal(r.Error)
	}
	if c.fenced {
		t.Fatal("invalid request fenced guest")
	}
	if r := c.handle(context.Background(), shutdownOuter(q), nil); r.Shutdown == nil {
		t.Fatal(r.Error)
	}
	bad = q
	bad.StopOperationID = strings.Repeat("e", 32)
	if r := c.handle(context.Background(), shutdownOuter(bad), nil); r.Error != "shutdown_conflict" {
		t.Fatal(r.Error)
	}
}
func TestShutdownFailureNeverAcknowledgesOrPowersOff(t *testing.T) {
	for _, kind := range []string{"drain", "sync"} {
		t.Run(kind, func(t *testing.T) {
			pty := &shutdownTestPTY{}
			if kind == "drain" {
				pty.err = errors.New("failed close")
			}
			var powers atomic.Int32
			c := shutdownTestCoordinator(t, pty, func(context.Context) error { return errors.New("failed sync") }, func(context.Context) error { powers.Add(1); return nil })
			q := shutdownOuter(shutdownFixture())
			out := c.handle(context.Background(), q, nil)
			c.afterReply(q, out)
			if out.Shutdown != nil || out.Error != "shutdown_unconfirmed" || powers.Load() != 0 {
				t.Fatal("failed shutdown claimed success")
			}
		})
	}
}
func TestShutdownLostResponseCanRetryExactWithoutAutomaticPoweroff(t *testing.T) {
	release, entered := make(chan struct{}), make(chan struct{})
	var syncs, powers atomic.Int32
	c := shutdownTestCoordinator(t, &shutdownTestPTY{}, func(context.Context) error { syncs.Add(1); close(entered); <-release; return nil }, func(context.Context) error { powers.Add(1); return nil })
	q := shutdownOuter(shutdownFixture())
	ctx, cancel := context.WithCancel(context.Background())
	reply := make(chan Response, 1)
	go func() { reply <- c.handle(ctx, q, nil) }()
	<-entered
	cancel()
	out := <-reply
	if out.Shutdown != nil {
		t.Fatal("canceled request acknowledged")
	}
	close(release)
	out = c.handle(context.Background(), q, nil)
	if out.Shutdown == nil || syncs.Load() != 1 || powers.Load() != 0 {
		t.Fatal("retry changed shutdown or powered off before ACK")
	}
}
func TestShutdownDefaultHandlerDoesNotEnablePoweroff(t *testing.T) {
	if out := Handle(shutdownOuter(shutdownFixture())); out.Shutdown != nil || out.Error == "" {
		t.Fatal("default shutdown enabled")
	}
	mixed := Request{Version: 1, ID: "ready", Op: "ready", Shutdown: &ShutdownRequest{}}
	if out := Handle(mixed); out.Error != "invalid_request" {
		t.Fatal("mixed shutdown accepted")
	}
}
func TestShutdownFailedAckWriteDoesNotPoweroff(t *testing.T) {
	var powers atomic.Int32
	c := shutdownTestCoordinator(t, &shutdownTestPTY{}, func(context.Context) error { return nil }, func(context.Context) error { powers.Add(1); return nil })
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConnWithHandler(context.Background(), server, func(ctx context.Context, r Request) Response { return c.handle(ctx, r, nil) }, c.afterReply)
	}()
	if e := WriteFrame(client, shutdownOuter(shutdownFixture())); e != nil {
		t.Fatal(e)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("failed response writer did not exit")
	}
	if powers.Load() != 0 {
		t.Fatal("failed ACK write powered off")
	}
}
func TestShutdownReadyCapabilityOnlyInEnabledServer(t *testing.T) {
	pty := &shutdownTestPTY{}
	c := shutdownTestCoordinator(t, pty, func(context.Context) error { return nil }, func(context.Context) error { return nil })
	q := Request{Version: 1, ID: "probe", Op: "ready"}
	next := func(ctx context.Context, q Request) Response { return handleWithPTY(ctx, q, nil, nil, pty) }
	normal := next(context.Background(), q)
	for _, capability := range normal.Capabilities {
		if capability == ShutdownCapability {
			t.Fatal("default advertised shutdown")
		}
	}
	enabled := c.handle(context.Background(), q, next)
	found := false
	for _, capability := range enabled.Capabilities {
		if capability == ShutdownCapability {
			found = true
		}
	}
	if !found || enabled.ShutdownBootID != shutdownFixture().GuestBootID || enabled.PTYAgentEpoch != shutdownFixture().AgentEpoch {
		t.Fatal("enabled identity/capability missing")
	}
}

func TestFirecrackerShutdownUsesFixedGracefulReboot(t *testing.T) {
	command := firecrackerShutdownCommand(context.Background())
	if command.Path != "/usr/bin/systemctl" || !reflect.DeepEqual(command.Args, []string{"/usr/bin/systemctl", "--no-block", "reboot"}) {
		t.Fatal("shutdown command must use the fixed graceful Firecracker reboot path")
	}
	if !reflect.DeepEqual(command.Env, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}) || command.WaitDelay != time.Second {
		t.Fatal("shutdown execution environment or wait bound changed")
	}
}
