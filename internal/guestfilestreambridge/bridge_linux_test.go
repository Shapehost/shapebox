//go:build linux

package guestfilestreambridge

import (
	"bytes"
	"context"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func command(data []byte) guestfilestream.Command {
	now := time.Now().UTC()
	return guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("8", 32), Action: "put", Name: "file.bin", Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}
func testBridge(t *testing.T) (*Bridge, guestfilestream.Command) {
	t.Helper()
	c := command(nil)
	root := t.TempDir()
	os.Chmod(root, 0700)
	provider := func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil }
	engine, e := guestfilestream.NewEngine(root, provider)
	if e != nil {
		t.Fatal(e)
	}
	b, e := New(engine, provider)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := b.Close(context.Background()); e != nil {
			t.Error(e)
		}
	})
	return b, c
}

// watchdog bounds waits that only a hung bridge exceeds; it is not a budget
// the property under test depends on, so a loaded host cannot trip it.
const watchdog = 30 * time.Second

func exchange(t *testing.T, b *Bridge, q Request) (net.Conn, Response, <-chan struct{}) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); b.ServeConn(context.Background(), server) }()
	client.SetDeadline(time.Now().Add(watchdog))
	if e := guestfilestream.WriteMetadata(client, q); e != nil {
		t.Fatal(e)
	}
	var response Response
	if e := guestfilestream.ReadMetadata(client, &response); e != nil || !response.ValidFor(q) {
		client.Close()
		t.Fatal("exchange", e)
	}
	return client, response, done
}
func control(t *testing.T, b *Bridge, q Request) Response {
	t.Helper()
	client, r, done := exchange(t, b, q)
	client.Close()
	select {
	case <-done:
	case <-time.After(watchdog):
		t.Fatal("control did not join")
	}
	return r
}
func TestFileStreamBridgeActualEngineRoundTrip(t *testing.T) {
	b, _ := testBridge(t)
	data := bytes.Repeat([]byte("payload"), 20000)
	c := command(data)
	q := Request{Version: 2, Operation: "prepare", Command: &c, ExpiresAt: time.Now().UTC().Add(20 * time.Second)}
	r := control(t, b, q)
	if r.Status == nil || r.Status.State != "reserved" {
		t.Fatal("put reservation claim")
	}
	d := r.Status.Descriptor
	q.Operation = "write"
	q.Descriptor = d
	client, _, done := exchange(t, b, q)
	if e := guestfilestream.SendPayload(client, bytes.NewReader(data), *d); e != nil {
		t.Fatal(e)
	}
	var state guestfilestream.Status
	if e := guestfilestream.ReadMetadata(client, &state); e != nil || !state.ValidFor(c) || state.State != "prepared" {
		t.Fatal("write result", e)
	}
	client.Close()
	<-done
	q.Operation = "commit"
	r = control(t, b, q)
	if r.Status == nil || r.Status.State != "committed" {
		t.Fatal("commit missing")
	}
	get := c
	get.TransferID = strings.Repeat("9", 32)
	get.Action = "get"
	get.Size = 0
	get.ContentSHA256 = ""
	get.MaxBytes = guestfilestream.MaxFileBytes
	q.Command = &get
	q.Operation = "prepare"
	q.Descriptor = nil
	r = control(t, b, q)
	d = r.Status.Descriptor
	q.Operation = "read"
	q.Descriptor = d
	client, _, done = exchange(t, b, q)
	var out bytes.Buffer
	if e := guestfilestream.ReceivePayload(&out, client, *d); e != nil {
		t.Fatal(e)
	}
	if e := guestfilestream.ReadMetadata(client, &state); e != nil || !state.ValidFor(get) || state.State != "streamed" {
		t.Fatal("read result", e)
	}
	client.Close()
	<-done
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("bytes changed")
	}
	q.Operation = "release"
	q.Descriptor = nil
	r = control(t, b, q)
	if r.Status.State != "released" {
		t.Fatal("release missing")
	}
}
func TestFileStreamBridgeRenewalExactBindingAndNoReplay(t *testing.T) {
	b, c := testBridge(t)
	c = command([]byte("abc"))
	d, e := b.engine.Prepare(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	q := Request{Version: 2, Operation: "write", Command: &c, Descriptor: &d, ExpiresAt: time.Now().UTC().Add(MaxLease)}
	client, _, done := exchange(t, b, q)
	defer client.Close()
	renew := q
	renew.Renew = true
	renew.ExpiresAt = q.ExpiresAt.Add(time.Second)
	control(t, b, renew)
	deadline, e := guestDeadline(renew.ExpiresAt, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = b.renew(context.Background(), renew, deadline); e == nil {
		t.Fatal("renewal replay accepted")
	}
	wrong := renew
	wrong.Operation = "read"
	if e = b.renew(context.Background(), wrong, deadline); e == nil {
		t.Fatal("cross operation renewal")
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(watchdog):
		t.Fatal("disconnected transfer did not join")
	}
	// The watchdog outlasts the lease, so a transfer that only ends at its
	// deadline must not pass as joined on disconnect.
	if !time.Now().Before(q.ExpiresAt) {
		t.Fatal("transfer joined only at its deadline, not on disconnect")
	}
	b.mu.Lock()
	held := b.active != nil
	b.mu.Unlock()
	if held {
		t.Fatal("bulk slot retained after joined cancellation")
	}
}

type blockingControl struct {
	Engine
	entered chan struct{}
}

func (e *blockingControl) Prepare(ctx context.Context, c guestfilestream.Command) (guestfilestream.Descriptor, error) {
	close(e.entered)
	<-ctx.Done()
	return guestfilestream.Descriptor{}, ctx.Err()
}
func TestFileStreamControlDisconnectCancelsAndJoins(t *testing.T) {
	c := command(nil)
	e := &blockingControl{entered: make(chan struct{})}
	b, _ := New(e, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); b.ServeConn(context.Background(), server) }()
	q := Request{Version: 2, Operation: "prepare", Command: &c, ExpiresAt: time.Now().UTC().Add(20 * time.Second)}
	if err := guestfilestream.WriteMetadata(client, q); err != nil {
		t.Fatal(err)
	}
	<-e.entered
	client.Close()
	select {
	case <-done:
	case <-time.After(watchdog):
		t.Fatal("disconnect did not cancel disk work")
	}
	// The watchdog outlasts the lease: work that ends only at its deadline
	// was not canceled by the disconnect.
	if !time.Now().Before(q.ExpiresAt) {
		t.Fatal("disk work ended only at its deadline, not on disconnect")
	}
}

// BRW-83: a commit the guest definitively refused because the name exists in
// the workspace answers a released status whose receipt carries the typed
// failure, and the existing file is untouched.
func TestFileStreamBridgeCommitRefusedTargetExists(t *testing.T) {
	data := []byte("refused upload")
	c := command(data)
	root := t.TempDir()
	os.Chmod(root, 0700)
	provider := func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil }
	engine, e := guestfilestream.NewEngine(root, provider)
	if e != nil {
		t.Fatal(e)
	}
	b, e := New(engine, provider)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close(context.Background()) })
	q := Request{Version: 2, Operation: "prepare", Command: &c, ExpiresAt: time.Now().UTC().Add(20 * time.Second)}
	r := control(t, b, q)
	d := r.Status.Descriptor
	q.Operation = "write"
	q.Descriptor = d
	client, _, done := exchange(t, b, q)
	if e := guestfilestream.SendPayload(client, bytes.NewReader(data), *d); e != nil {
		t.Fatal(e)
	}
	var state guestfilestream.Status
	if e := guestfilestream.ReadMetadata(client, &state); e != nil || state.State != "prepared" {
		t.Fatal("write result", e)
	}
	client.Close()
	<-done
	target := root + "/workspace/" + c.Name
	if e := os.WriteFile(target, []byte("tenant"), 0644); e != nil {
		t.Fatal(e)
	}
	q.Operation = "commit"
	for i := 0; i < 2; i++ {
		r = control(t, b, q)
		if r.Status == nil || r.Status.State != "released" || r.Status.Receipt == nil || r.Status.Receipt.Failure != guestfilestream.FailureTargetExists || *r.Status.Descriptor != *d {
			t.Fatal("refused commit status", i, r.Status)
		}
	}
	if got, _ := os.ReadFile(target); string(got) != "tenant" {
		t.Fatal("existing file changed")
	}
	q.Operation = "lookup"
	q.Descriptor = nil
	if r = control(t, b, q); r.Status.State != "released" || r.Status.Receipt.Failure != guestfilestream.FailureTargetExists {
		t.Fatal("lookup", r.Status)
	}
}
