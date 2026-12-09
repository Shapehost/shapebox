package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"testing"
	"time"
)

func TestPartialSinkBlocksAfterExactObservedBytesUntilCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &notifyWriter{ready: make(chan []byte, 1)}
	s := &sink{ctx: ctx, hash: sha256.New(), partial: true, transfer: "owned", out: out}
	done := make(chan error, 1)
	go func() { _, e := s.Write(make([]byte, guestfilestream.MaxChunkBytes)); done <- e }()
	select {
	case raw := <-out.ready:
		var v map[string]any
		if json.Unmarshal(raw, &v) != nil || v["stage"] != "partial" || v["bytes"] != float64(guestfilestream.MaxChunkBytes) || v["transfer_id"] != "owned" {
			t.Fatal("metadata differs")
		}
	case <-time.After(time.Second):
		t.Fatal("no boundary")
	}
	select {
	case <-done:
		t.Fatal("partial returned before cancellation")
	default:
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("partial false success")
		}
	case <-time.After(time.Second):
		t.Fatal("did not join")
	}
}

type notifyWriter struct{ ready chan []byte }

func (w *notifyWriter) Write(b []byte) (int, error) { w.ready <- bytes.Clone(b); return len(b), nil }
func TestSinkBoundsAndExactHash(t *testing.T) {
	s := &sink{ctx: context.Background(), hash: sha256.New()}
	b := []byte("fixture")
	if n, e := s.Write(b); e != nil || n != len(b) {
		t.Fatal(e)
	}
	want := sha256.Sum256(b)
	if !bytes.Equal(s.hash.Sum(nil), want[:]) {
		t.Fatal("hash differs")
	}
	if _, e := s.Write(make([]byte, guestfilestream.MaxChunkBytes+1)); e == nil {
		t.Fatal("oversize chunk")
	}
	s.count = guestfilestream.MaxFileBytes
	if _, e := s.Write(b); e == nil {
		t.Fatal("oversize total")
	}
}
