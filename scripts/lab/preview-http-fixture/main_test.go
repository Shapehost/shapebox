package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFixedPathsAndMarkerValidation(t *testing.T) {
	for _, m := range []string{"", "with space", strings.Repeat("x", 65), "a\nb"} {
		if _, e := handler(m); e == nil {
			t.Fatal(m)
		}
	}
	h, e := handler("fixture-A")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		method, path string
		code         int
	}{{"GET", "/", 200}, {"GET", "/file", 404}, {"POST", "/", 400}, {"GET", "/?url=evil", 400}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code {
			t.Fatal(tc, w.Code)
		}
		if tc.code == 200 && w.Body.String() != "fixture-A\n" {
			t.Fatal(w.Body.String())
		}
	}
}
func TestStreamFlushesAndJoinsCancellation(t *testing.T) {
	h, _ := handler("tick")
	ctx, cancel := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	done := make(chan struct{})
	cancel()
	go func() { h.ServeHTTP(w, httptest.NewRequest("GET", "/stream", nil).WithContext(ctx)); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream failed to join")
	}
	if !w.Flushed || w.Body.String() != "tick\n" {
		t.Fatal("missing initial flushed marker")
	}
}
