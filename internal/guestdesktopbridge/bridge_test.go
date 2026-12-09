package guestdesktopbridge

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func fixture() guestdesktop.Identity {
	return guestdesktop.Identity{Runtime: guestdesktop.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Policy: guestdesktop.FixedPolicy(), Epochs: guestdesktop.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), DesktopEpoch: strings.Repeat("2", 32)}, SessionID: strings.Repeat("3", 32), AttachmentID: strings.Repeat("4", 32), Mode: guestdesktop.ModeView}
}
func TestBridgeCancellationJoinsBeforeSlotReleaseAndNoReopen(t *testing.T) {
	i := fixture()
	b, e := testBridge(&i)
	if e != nil {
		t.Fatal(e)
	}
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	q := guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(10 * time.Second)}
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
	active := b.active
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
	b, _ := testBridge(&i)
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	done := make(chan error, 1)
	q := guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(80 * time.Millisecond)}
	go func() { done <- b.Open(context.Background(), q, client) }()
	<-dialed
	bad := i
	bad.DesktopEpoch = strings.Repeat("5", 32)
	if e := b.Renew(context.Background(), guestdesktop.Renew{Version: 1, Identity: bad, ExpiresAt: time.Now().UTC().Add(time.Second)}); e == nil {
		t.Fatal("wrong epoch renewed")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expired stream remained")
	}
	if e := b.Renew(context.Background(), guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}); e == nil {
		t.Fatal("expired stream revived")
	}
}
func TestBridgeCloseCancelsBlockedDialAndRetainsSlotUntilJoin(t *testing.T) {
	i := fixture()
	b, _ := testBridge(&i)
	entered := make(chan struct{})
	release := make(chan struct{})
	b.dial = func(ctx context.Context) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		<-release
		return nil, ctx.Err()
	}
	client, browser := net.Pipe()
	defer browser.Close()
	done := make(chan error, 1)
	go func() {
		done <- b.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, client)
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := b.Close(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	b.mu.Lock()
	active := b.active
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
	b, _ := testBridge(&i)
	server, display := net.Pipe()
	defer display.Close()
	dialed := make(chan struct{})
	b.dial = func(context.Context) (net.Conn, error) { close(dialed); return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	first := time.Now().UTC().Add(5 * time.Second)
	go func() { done <- b.Open(ctx, guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: first}, client) }()
	<-dialed
	renew := guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: first.Add(time.Second)}
	if e := b.Renew(context.Background(), renew); e != nil {
		t.Fatal(e)
	}
	b.mu.Lock()
	deadline := b.active.deadline
	b.mu.Unlock()
	if !deadline.Equal(renew.ExpiresAt) {
		t.Fatal("renewal not installed")
	}
	if e := b.Renew(context.Background(), renew); e == nil {
		t.Fatal("replayed renewal accepted")
	}
	renew.ExpiresAt = time.Now().UTC().Add(guestdesktop.MaxLease + time.Second)
	before := time.Now()
	if e := b.Renew(context.Background(), renew); e != nil {
		t.Fatal(e)
	}
	b.mu.Lock()
	bounded := !b.active.deadline.After(time.Now().Add(guestdesktop.MaxLease)) && b.active.deadline.After(before)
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
	b, _ := testBridge(&i)
	entered, release := make(chan struct{}), make(chan struct{})
	b.epochs = func(context.Context) (guestdesktop.Epochs, error) { close(entered); <-release; return i.Epochs, nil }
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	// Retain the expired stream as if its transport cleanup is still joining.
	// This exercises the exact race without depending on socket timeout scheduling.
	expires := time.Now().Add(40 * time.Millisecond)
	b.active = &stream{identity: i, deadline: expires, hard: time.Now().Add(time.Hour), client: client}
	done := make(chan error, 1)
	go func() {
		done <- b.Renew(context.Background(), guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(20 * time.Second)})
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
	b, _ := testBridge(&i)
	entered, release := make(chan struct{}), make(chan struct{})
	b.epochs = func(context.Context) (guestdesktop.Epochs, error) { close(entered); <-release; return i.Epochs, nil }
	b.dial = func(context.Context) (net.Conn, error) { t.Error("expired open dialed"); return nil, ErrUnavailable }
	client, peer := net.Pipe()
	defer peer.Close()
	done := make(chan error, 1)
	expires := time.Now().UTC().Add(40 * time.Millisecond)
	go func() {
		done <- b.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: expires}, client)
	}()
	<-entered
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	<-timer.C
	close(release)
	if e := <-done; !errors.Is(e, guestdesktop.ErrInvalid) {
		t.Fatal("expired open accepted", e)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active != nil || len(b.seen) != 0 {
		t.Fatal("expired open consumed state")
	}
}

func TestGuestLeaseClockLagIsBoundedAndAheadFailsClosed(t *testing.T) {
	now := time.Now()
	q := guestdesktop.Open{Version: 1, Identity: fixture(), ExpiresAt: now.UTC().Add(32 * time.Second)}
	if q.Request().ValidAt(now) {
		t.Fatal("public authority bound unexpectedly relaxed")
	}
	deadline, ok := localLeaseDeadline(q.Request(), now)
	if !ok || deadline.Sub(now) != guestdesktop.MaxLease {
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
	b, _ := testBridge(&i)
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	now := time.Now()
	source := now.UTC().Add(time.Hour)
	hard := now.Add(15 * time.Second)
	b.active = &stream{identity: i, deadline: now.Add(10 * time.Second), hard: hard, sourceExpiry: source, client: client, cancel: func() {}}
	same := guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: source}
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("same capped source expiry renewed local lease")
	}
	same.ExpiresAt = source.Add(time.Second)
	if e := b.Renew(context.Background(), same); e != nil {
		t.Fatal(e)
	}
	if !b.active.deadline.Equal(hard) || !b.active.sourceExpiry.Equal(same.ExpiresAt) {
		t.Fatal("hard bound or source expiry lost")
	}
	same.ExpiresAt = same.ExpiresAt.Add(time.Second)
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("renewal extended past hard session bound")
	}
	b.active.deadline = time.Now().Add(-time.Second)
	if e := b.Renew(context.Background(), same); e == nil {
		t.Fatal("expired effective lease resurrected")
	}
}

func TestBridgeRejectsForeignDisplayPolicyBeforeDial(t *testing.T) {
	i := fixture()
	b, e := testBridge(&i)
	if e != nil {
		t.Fatal(e)
	}
	d := guestdesktop.Discovery{Version: 1, Runtime: i.Runtime, Policy: guestdesktop.AndroidPolicy(), SessionID: i.SessionID, ChallengeID: strings.Repeat("5", 32), Mode: i.Mode}
	if _, e = b.Discover(context.Background(), d); !errors.Is(e, guestdesktop.ErrInvalid) {
		t.Fatal("legacy bridge advertised Android", e)
	}
	b.policy = guestdesktop.AndroidPolicy()
	result, e := b.Discover(context.Background(), d)
	if e != nil || !result.ValidFor(d) {
		t.Fatal(result, e)
	}
	i.Policy = guestdesktop.FixedPolicy()
	called := false
	b.dialIdentity = func(context.Context, guestdesktop.Identity) (net.Conn, error) {
		called = true
		return nil, ErrUnavailable
	}
	client, peer := net.Pipe()
	defer peer.Close()
	if e = b.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, client); !errors.Is(e, guestdesktop.ErrInvalid) || called {
		t.Fatal("wrong policy dialed", e, called)
	}
}

func TestDynamicAndroidPolicyRejectsOldGeometryBeforeDial(t *testing.T) {
	i := fixture()
	current := guestdesktop.AndroidLandscapePolicy()
	b, e := testBridge(&i)
	if e != nil {
		t.Fatal(e)
	}
	b.policyCheck = func(_ context.Context, p guestdesktop.Policy) bool { return p == current }
	d := guestdesktop.Discovery{Version: 1, Runtime: i.Runtime, Policy: current, SessionID: i.SessionID, ChallengeID: strings.Repeat("5", 32), Mode: i.Mode}
	if result, e := b.Discover(context.Background(), d); e != nil || !result.ValidFor(d) {
		t.Fatal(result, e)
	}
	i.Policy = current
	current = guestdesktop.AndroidPolicy()
	dialed := false
	b.dialIdentity = func(context.Context, guestdesktop.Identity) (net.Conn, error) {
		dialed = true
		return nil, ErrUnavailable
	}
	client, peer := net.Pipe()
	defer peer.Close()
	if e := b.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}, client); !errors.Is(e, guestdesktop.ErrInvalid) || dialed {
		t.Fatal("old geometry dialed", e)
	}
}

// testBridge binds i to the agent epoch minted by the new bridge.
func testBridge(i *guestdesktop.Identity) (*Bridge, error) {
	boot, display := i.Epochs.GuestBootID, i.Epochs.DesktopEpoch
	b, e := New(context.Background(), func(context.Context) (guestdesktop.Epochs, error) {
		return guestdesktop.Epochs{GuestBootID: boot, DesktopEpoch: display}, nil
	})
	if e == nil {
		i.Epochs.AgentEpoch = b.agentEpoch
	}
	return b, e
}

// BRW-34: retired attachment IDs live only as long as one bridge. A recreated
// bridge with the same boot and display must still present a new authority
// epoch, so an attachment bound to the old bridge cannot be replayed.
func TestRecreatedBridgeRotatesAgentEpochAndRejectsRetiredAttachment(t *testing.T) {
	i := fixture()
	stale := strings.Repeat("9", 32)
	provider := func(context.Context) (guestdesktop.Epochs, error) {
		// A provider-supplied agent epoch is never trusted or reused.
		return guestdesktop.Epochs{GuestBootID: i.Epochs.GuestBootID, AgentEpoch: stale, DesktopEpoch: i.Epochs.DesktopEpoch}, nil
	}
	first, e := New(context.Background(), provider)
	if e != nil {
		t.Fatal(e)
	}
	d := guestdesktop.Discovery{Version: 1, Runtime: i.Runtime, Policy: i.Policy, SessionID: i.SessionID, ChallengeID: strings.Repeat("5", 32), Mode: i.Mode}
	r1, e := first.Discover(context.Background(), d)
	if e != nil {
		t.Fatal(e)
	}
	if r1.AgentEpoch == stale || r1.Epochs.Validate() != nil {
		t.Fatalf("bridge reused provider agent epoch: %+v", r1.Epochs)
	}
	i.Epochs = r1.Epochs
	server, display := net.Pipe()
	defer display.Close()
	first.dial = func(context.Context) (net.Conn, error) { return server, nil }
	client, browser := net.Pipe()
	browser.Close()
	_ = first.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(5 * time.Second)}, client)
	if !first.seen[i.AttachmentID] {
		t.Fatal("first bridge did not retire attachment")
	}
	if e = first.Close(context.Background()); e != nil {
		t.Fatal(e)
	}

	second, e := New(context.Background(), provider)
	if e != nil {
		t.Fatal(e)
	}
	r2, e := second.Discover(context.Background(), d)
	if e != nil {
		t.Fatal(e)
	}
	if r2.AgentEpoch == r1.AgentEpoch || r2.AgentEpoch == stale {
		t.Fatal("recreated bridge did not rotate agent epoch")
	}
	if r2.GuestBootID != r1.GuestBootID || r2.DesktopEpoch != r1.DesktopEpoch {
		t.Fatal("rotation changed boot or display epoch")
	}
	second.dial = func(context.Context) (net.Conn, error) {
		t.Error("retired attachment dialed after recreation")
		return nil, ErrUnavailable
	}
	replay, peer := net.Pipe()
	defer peer.Close()
	if e = second.Open(context.Background(), guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(5 * time.Second)}, replay); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("retired attachment replay after recreation: %v", e)
	}
	renew := guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(5 * time.Second)}
	if e = second.Renew(context.Background(), renew); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("retired attachment renewal after recreation: %v", e)
	}
}

func TestBridgeMintsAgentEpochWhenProviderOmitsIt(t *testing.T) {
	i := fixture()
	b, e := New(context.Background(), func(context.Context) (guestdesktop.Epochs, error) {
		return guestdesktop.Epochs{GuestBootID: i.Epochs.GuestBootID, DesktopEpoch: i.Epochs.DesktopEpoch}, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	current, e := b.Epochs(context.Background())
	if e != nil || current.Validate() != nil || current.AgentEpoch != b.agentEpoch {
		t.Fatalf("bridge epochs: %+v %v", current, e)
	}
}

// Every construction draws a full 128-bit epoch; a short or reused draw would
// let a recreated bridge collide with an earlier one and revive its attachments.
func TestBridgeAgentEpochsAreDistinctPerConstruction(t *testing.T) {
	i := fixture()
	provider := func(context.Context) (guestdesktop.Epochs, error) {
		return guestdesktop.Epochs{GuestBootID: i.Epochs.GuestBootID, DesktopEpoch: i.Epochs.DesktopEpoch}, nil
	}
	seen := map[string]bool{}
	for n := 0; n < 64; n++ {
		b, e := New(context.Background(), provider)
		if e != nil {
			t.Fatal(e)
		}
		current, e := b.Epochs(context.Background())
		if e != nil || len(current.AgentEpoch) != 32 || current.AgentEpoch == strings.Repeat("0", 32) || seen[current.AgentEpoch] {
			t.Fatalf("construction %d: agent epoch %q reused or malformed (%v)", n, current.AgentEpoch, e)
		}
		seen[current.AgentEpoch] = true
	}
}

// A live stream cannot be renewed once the authority epochs move under it.
func TestBridgeRenewRejectsAfterEpochChange(t *testing.T) {
	i := fixture()
	b, _ := testBridge(&i)
	server, display := net.Pipe()
	defer display.Close()
	b.dial = func(context.Context) (net.Conn, error) { return server, nil }
	client, browser := net.Pipe()
	defer browser.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	first := time.Now().UTC().Add(5 * time.Second)
	go func() { done <- b.Open(ctx, guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: first}, client) }()
	go func() { _, _ = browser.Write([]byte("x")) }()
	var one [1]byte
	if _, e := io.ReadFull(display, one[:]); e != nil {
		t.Fatal(e)
	}
	moved := i.Epochs
	moved.DesktopEpoch = strings.Repeat("7", 32)
	b.epochs = func(context.Context) (guestdesktop.Epochs, error) { return moved, nil }
	if e := b.Renew(context.Background(), guestdesktop.Renew{Version: 1, Identity: i, ExpiresAt: first.Add(time.Second)}); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("renewal after epoch change: %v", e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream failed to close")
	}
}
