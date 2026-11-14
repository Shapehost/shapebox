package guestdesktopbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"io"
	"net"
	"testing"
	"time"
)

func TestDesktopWireStrictBoundedFrames(t *testing.T) {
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
	binary.Write(&b, binary.BigEndian, uint32(guestdesktop.MaxEnvelopeBytes+1))
	var q WireRequest
	if ReadFrame(&b, &q) == nil {
		t.Fatal("oversized frame")
	}
}
func TestDesktopWireOpenAcknowledgementPrecedesRFB(t *testing.T) {
	i := fixture()
	b, _ := New(context.Background(), func(context.Context) (guestdesktop.Epochs, error) { return i.Epochs, nil })
	server, display := net.Pipe()
	defer display.Close()
	b.dial = func(context.Context) (net.Conn, error) { return server, nil }
	host, guest := net.Pipe()
	defer host.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); defer guest.Close(); b.serveConn(ctx, guest) }()
	q := (guestdesktop.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(time.Second)}).Request()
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
	go func() { _, e := display.Write([]byte("RFB")); sent <- e }()
	var raw [3]byte
	if _, e := io.ReadFull(host, raw[:]); e != nil || string(raw[:]) != "RFB" {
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
