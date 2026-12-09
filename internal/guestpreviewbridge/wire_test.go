package guestpreviewbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"io"
	"net"
	"testing"
	"time"
)

func TestPreviewWireStrictBoundedFrames(t *testing.T) {
	for _, raw := range []string{`{"version":1,"host":"evil"}`, `{"version":1} {}`, `no-json`} {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(raw)))
		b.WriteString(raw)
		var q WireRequest
		if ReadFrame(&b, &q) == nil {
			t.Fatal("invalid frame", raw)
		}
	}
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(guestpreview.MaxEnvelopeBytes+1))
	var q WireRequest
	if ReadFrame(&b, &q) == nil {
		t.Fatal("oversized frame")
	}
}
func TestPreviewWireOpenAcknowledgementPrecedesHTTP(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{i.Port})
	server, display := net.Pipe()
	defer display.Close()
	b.dial = func(context.Context, uint16) (net.Conn, error) { return server, nil }
	host, guest := net.Pipe()
	defer host.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); defer guest.Close(); b.serveConn(ctx, guest) }()
	q := (guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}).Request()
	if e := WriteFrame(host, WireRequest{Version: 1, Request: &q}); e != nil {
		t.Fatal(e)
	}
	var ack WireResponse
	if e := ReadFrame(host, &ack); e != nil {
		t.Fatal(e)
	}
	hash, _ := q.SHA256()
	if !ack.Accepted || ack.RequestSHA256 != hash || ack.Discovery != nil {
		t.Fatal("ack binding", ack)
	}
	sent := make(chan error, 1)
	go func() { _, e := display.Write([]byte("GET")); sent <- e }()
	var raw [3]byte
	if _, e := io.ReadFull(host, raw[:]); e != nil || string(raw[:]) != "GET" {
		t.Fatal(e)
	}
	if e := <-sent; e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wire handler not joined")
	}
}

func TestPortsExplicitCanonical(t *testing.T) {
	for _, s := range []string{"", "0", "8080,8080", "8080,80", "080", "+80", " 80", "65536", "1,2,3,4,5,6,7,8,9"} {
		if _, e := ParsePorts(s); e == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	p, e := ParsePorts("1,80,8080,65535")
	if e != nil || len(p) != 4 {
		t.Fatal(p, e)
	}
}
func TestWireFreshDecodeAndNoPartialMutation(t *testing.T) {
	i := fixture()
	q := (guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}).Request()
	out := WireRequest{Version: 1, Request: &q}
	var b bytes.Buffer
	WriteFrame(&b, WireRequest{Version: 1})
	if ReadFrame(&b, &out) != nil || out.Request != nil {
		t.Fatal("stale pointer retained")
	}
	out.Version = 3
	b.Reset()
	raw := `{"version":1,"unexpected":true}`
	binary.Write(&b, binary.BigEndian, uint32(len(raw)))
	b.WriteString(raw)
	if ReadFrame(&b, &out) == nil || out.Version != 3 {
		t.Fatal("partial decode mutated caller")
	}
}
func TestPreviewWireDiscoveryAndRenew(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestpreview.Epochs, error) { return i.Epochs, nil }, []uint16{i.Port})
	d := guestpreview.Discovery{Version: 1, Runtime: i.Runtime, Target: i.Target, RouteID: i.RouteID, ChallengeID: i.AttachmentID}
	host, guest := net.Pipe()
	defer host.Close()
	done := make(chan struct{})
	go func() { defer close(done); defer guest.Close(); b.serveConn(context.Background(), guest) }()
	host.SetDeadline(time.Now().Add(time.Second))
	if WriteFrame(host, WireRequest{Version: 1, Discovery: &d}) != nil {
		t.Fatal("write")
	}
	var response WireResponse
	if ReadFrame(host, &response) != nil || response.Discovery == nil || !response.Discovery.ValidFor(d) {
		t.Fatal("discovery binding")
	}
	<-done
	// Renew has no implicit ability to allocate or resurrect an attachment.
	host, guest = net.Pipe()
	defer host.Close()
	done = make(chan struct{})
	go func() { defer close(done); defer guest.Close(); b.serveConn(context.Background(), guest) }()
	host.SetDeadline(time.Now().Add(time.Second))
	q := (guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}).Request()
	if WriteFrame(host, WireRequest{Version: 1, Request: &q}) != nil {
		t.Fatal("write renew")
	}
	if ReadFrame(host, &response) == nil {
		t.Fatal("renew resurrected missing stream")
	}
	<-done
}
