package guestpreviewbridge

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func fixture() guestpreview.Identity {
	return guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: "http-v1"}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32)}, RouteID: strings.Repeat("3", 32), AttachmentID: strings.Repeat("4", 32)}
}
func TestBridgeCancellationJoinsBeforeSlotReleaseAndNoReopen(t *testing.T) {
	i := fixture()
	b, e := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	if e != nil {
		t.Fatal(e)
	}
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context, uint16) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	q := guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(10 * time.Second)}
	go func() { done <- b.Open(ctx, q, client) }()
	<-dialed
	a, z := net.Pipe()
	defer z.Close()
	if e = b.Open(context.Background(), q, a); !errors.Is(e, ErrBusy) {
		t.Fatal("parallel stream", e)
	}
	sent := make(chan error, 1)
	go func() { _, e := browser.Write([]byte("RFB")); sent <- e }()
	var raw [3]byte
	if _, e = io.ReadFull(display, raw[:]); e != nil || string(raw[:]) != "RFB" {
		t.Fatal(e)
	}
	if e = <-sent; e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream failed to join")
	}
	b.mu.Lock()
	active := b.active[i.AttachmentID]
	b.mu.Unlock()
	if active != nil {
		t.Fatal("slot retained after join")
	}
	a, z = net.Pipe()
	defer z.Close()
	if e = b.Open(context.Background(), q, a); !errors.Is(e, ErrBusy) {
		t.Fatal("attachment reopened", e)
	}
}
func TestBridgeLeaseExpiryRejectsRenewAndCloses(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context, uint16) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	done := make(chan error, 1)
	q := guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(80 * time.Millisecond)}
	go func() { done <- b.Open(context.Background(), q, client) }()
	<-dialed
	bad := i
	bad.AgentEpoch = strings.Repeat("5", 32)
	if e := b.Renew(context.Background(), guestpreview.Renew{Version: 1, Identity: bad, ExpiresAt: time.Now().UTC().Add(time.Second)}); e == nil {
		t.Fatal("wrong epoch renewed")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expired stream remained")
	}
	if e := b.Renew(context.Background(), guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}); e == nil {
		t.Fatal("expired stream revived")
	}
}
func TestBridgeCloseCancelsBlockedDialAndRetainsSlotUntilJoin(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	entered := make(chan struct{})
	release := make(chan struct{})
	b.dial = func(ctx context.Context, _ uint16) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		<-release
		return nil, ctx.Err()
	}
	client, browser := net.Pipe()
	defer browser.Close()
	done := make(chan error, 1)
	go func() {
		done <- b.Open(context.Background(), guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, client)
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := b.Close(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	b.mu.Lock()
	active := b.active[i.AttachmentID]
	b.mu.Unlock()
	if active == nil {
		t.Fatal("slot freed before dial joined")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial not joined")
	}
	if e := b.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
}
func TestBridgeRenewExactLeaseAndRejectReplay(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context, uint16) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	first := time.Now().UTC().Add(5 * time.Second)
	go func() { done <- b.Open(ctx, guestpreview.Open{Version: 1, Identity: i, ExpiresAt: first}, client) }()
	<-dialed
	renew := guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: first.Add(time.Second)}
	if e := b.Renew(context.Background(), renew); e != nil {
		t.Fatal(e)
	}
	b.mu.Lock()
	deadline := b.active[i.AttachmentID].deadline
	b.mu.Unlock()
	if !deadline.Equal(renew.ExpiresAt) {
		t.Fatal("renewal not installed")
	}
	if e := b.Renew(context.Background(), renew); e == nil {
		t.Fatal("replayed renewal accepted")
	}
	renew.ExpiresAt = time.Now().UTC().Add(guestpreview.MaxLease + time.Second)
	before := time.Now()
	if e := b.Renew(context.Background(), renew); e != nil {
		t.Fatal(e)
	}
	b.mu.Lock()
	bounded := !b.active[i.AttachmentID].deadline.After(time.Now().Add(guestpreview.MaxLease)) && b.active[i.AttachmentID].deadline.After(before)
	b.mu.Unlock()
	if !bounded {
		t.Fatal("unbounded guest cleanup lease")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("renewed stream failed to close")
	}
}

func TestBridgeSlowEpochProviderCannotReviveExpiredLease(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	entered, release := make(chan struct{}), make(chan struct{})
	b.epochs = func(context.Context) (guestpreview.Epochs, error) { close(entered); <-release; return i.Epochs, nil }
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	// Retain the expired stream as if its transport cleanup is still joining.
	// This exercises the exact race without depending on socket timeout scheduling.
	expires := time.Now().Add(40 * time.Millisecond)
	b.active[i.AttachmentID] = &stream{identity: i, deadline: expires, hard: time.Now().Add(time.Hour), client: client}
	done := make(chan error, 1)
	go func() {
		done <- b.Renew(context.Background(), guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(20 * time.Second)})
	}()
	<-entered
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	<-timer.C
	close(release)
	if e := <-done; e == nil {
		t.Fatal("slow provider revived expired lease")
	}
}
func TestBridgeSlowOpenProviderRejectsExpiryBeforeDialOrTombstone(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	entered, release := make(chan struct{}), make(chan struct{})
	b.epochs = func(context.Context) (guestpreview.Epochs, error) { close(entered); <-release; return i.Epochs, nil }
	b.dial = func(context.Context, uint16) (net.Conn, error) {
		t.Error("expired open dialed")
		return nil, ErrUnavailable
	}
	client, peer := net.Pipe()
	defer peer.Close()
	done := make(chan error, 1)
	expires := time.Now().UTC().Add(40 * time.Millisecond)
	go func() {
		done <- b.Open(context.Background(), guestpreview.Open{Version: 1, Identity: i, ExpiresAt: expires}, client)
	}()
	<-entered
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	<-timer.C
	close(release)
	if e := <-done; !errors.Is(e, guestpreview.ErrInvalid) {
		t.Fatal("expired open accepted", e)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.active) != 0 || len(b.seen) != 0 {
		t.Fatal("expired open consumed state")
	}
}

func TestGuestLeaseClockLagIsBoundedAndAheadFailsClosed(t *testing.T) {
	now := time.Now()
	q := guestpreview.Open{Version: 1, Identity: fixture(), ExpiresAt: now.UTC().Add(32 * time.Second)}
	if q.Request().ValidAt(now) {
		t.Fatal("public authority bound unexpectedly relaxed")
	}
	deadline, ok := localLeaseDeadline(q.Request(), now)
	if !ok || deadline.Sub(now) != guestpreview.MaxLease {
		t.Fatal("lagging guest did not cap local lease")
	}
	q.ExpiresAt = now.UTC().Add(-time.Second)
	if _, ok = localLeaseDeadline(q.Request(), now); ok {
		t.Fatal("expired request accepted")
	}
	q.ExpiresAt = now.UTC().Add(5 * time.Second)
	deadline, ok = localLeaseDeadline(q.Request(), now)
	if !ok || deadline.Sub(now) != 5*time.Second {
		t.Fatal("short remaining lease extended")
	}
}

func TestGuestCappedRenewalRetainsSourceExpiryAndHardLimit(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	now := time.Now()
	source := now.UTC().Add(time.Hour)
	hard := now.Add(15 * time.Second)
	b.active[i.AttachmentID] = &stream{identity: i, deadline: now.Add(10 * time.Second), hard: hard, sourceExpiry: source, client: client, cancel: func() {}}
	same := guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: source}
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("same capped source expiry renewed local lease")
	}
	same.ExpiresAt = source.Add(time.Second)
	if e := b.Renew(context.Background(), same); e != nil {
		t.Fatal(e)
	}
	if !b.active[i.AttachmentID].deadline.Equal(hard) || !b.active[i.AttachmentID].sourceExpiry.Equal(same.ExpiresAt) {
		t.Fatal("hard bound or source expiry lost")
	}
	same.ExpiresAt = same.ExpiresAt.Add(time.Second)
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("renewal extended past hard session bound")
	}
	b.active[i.AttachmentID].deadline = time.Now().Add(-time.Second)
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("expired effective lease resurrected")
	}
}

func TestDeclaredPortConnectsOnlyLiteralLoopback(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	i := fixture()
	i.Port = port
	b, e := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{port})
	if e != nil {
		t.Fatal(e)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	client, caller := net.Pipe()
	defer caller.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- b.Open(ctx, guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, client)
	}()
	var upstream net.Conn
	select {
	case upstream = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("no declared loopback connection")
	}
	defer upstream.Close()
	sent := make(chan error, 1)
	go func() { _, e := caller.Write([]byte("GET / HTTP/1.1\r\n\r\n")); sent <- e }()
	raw := make([]byte, 18)
	if _, e = io.ReadFull(upstream, raw); e != nil {
		t.Fatal(e)
	}
	if e = <-sent; e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not join")
	}
}
func TestUndeclaredPortDeniedBeforeDial(t *testing.T) {
	i := fixture()
	b, e := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8081})
	if e != nil {
		t.Fatal(e)
	}
	b.dial = func(context.Context, uint16) (net.Conn, error) { t.Fatal("undeclared dial"); return nil, nil }
	a, z := net.Pipe()
	defer z.Close()
	if b.Open(context.Background(), guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, a) == nil {
		t.Fatal("undeclared open")
	}
	d := guestpreview.Discovery{Version: 1, Runtime: i.Runtime, Target: i.Target, RouteID: i.RouteID, ChallengeID: strings.Repeat("9", 32)}
	if _, e = b.Discover(context.Background(), d); e == nil {
		t.Fatal("undeclared discovery")
	}
	for _, ports := range [][]uint16{nil, {0}, {8080, 8080}, {1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032}} {
		if _, e = New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, ports); e == nil {
			t.Fatal("invalid allowlist")
		}
	}
}

func TestExplicitHTTPPort80Allowed(t *testing.T) {
	i := fixture()
	i.Port = 80
	b, err := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{80, 65535})
	if err != nil {
		t.Fatal(err)
	}
	d := guestpreview.Discovery{Version: 1, Runtime: i.Runtime, Target: i.Target, RouteID: i.RouteID, ChallengeID: strings.Repeat("9", 32)}
	if _, err = b.Discover(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func TestFourIndependentStreamsAndCloseJoinsAll(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	entered := make(chan struct{}, MaxStreams)
	b.dial = func(ctx context.Context, _ uint16) (net.Conn, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan error, MaxStreams)
	for n := 0; n < MaxStreams; n++ {
		identity := i
		identity.AttachmentID = strings.Repeat(string(rune('a'+n)), 32)
		client, peer := net.Pipe()
		defer peer.Close()
		go func() {
			done <- b.Open(context.Background(), guestpreview.Open{Version: 1, Identity: identity, ExpiresAt: time.Now().UTC().Add(10 * time.Second)}, client)
		}()
		<-entered
	}
	extra, peer := net.Pipe()
	defer peer.Close()
	if err := b.Open(context.Background(), guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, extra); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < MaxStreams; n++ {
		<-done
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.active) != 0 {
		t.Fatal("streams retained after join")
	}
}

func TestCombinedByteLimitClosesBothDirectionsAndJoins(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{8080})
	server, upstream := net.Pipe()
	defer upstream.Close()
	b.dial = func(context.Context, uint16) (net.Conn, error) { return server, nil }
	client, caller := net.Pipe()
	defer caller.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- b.Open(ctx, guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(10 * time.Second)}, client)
	}()
	// Consume half the shared budget in each direction without large allocations.
	transfer := func(from, to net.Conn, count int64) {
		t.Helper()
		written := make(chan error, 1)
		go func() {
			var chunk [32768]byte
			for count > 0 {
				n := int64(len(chunk))
				if n > count {
					n = count
				}
				if _, err := from.Write(chunk[:n]); err != nil {
					written <- err
					return
				}
				count -= n
			}
			written <- nil
		}()
		if _, err := io.CopyN(io.Discard, to, MaxSessionBytes/2); err != nil {
			t.Fatal(err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
	transfer(caller, upstream, MaxSessionBytes/2)
	transfer(upstream, caller, MaxSessionBytes/2)
	if _, err := caller.Write([]byte{1}); err != nil {
		t.Fatal("excess byte did not reach guard", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("limit failed to close and join")
	}
	for _, conn := range []net.Conn{caller, upstream} {
		if _, err := conn.Write([]byte{1}); err == nil {
			t.Fatal("peer remained open")
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.active) != 0 {
		t.Fatal("slot released before join")
	}
}
