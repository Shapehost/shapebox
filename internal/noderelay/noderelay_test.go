package noderelay

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReconnectingAnswerAndLostWindow(t *testing.T) {
	w := httptest.NewRecorder()
	WriteReconnecting(w)
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || w.Body.String() != `{"error":"node_relay_reconnecting"}`+"\n" {
		t.Fatal("typed answer", w.Code, w.Header(), w.Body.String())
	}
	l := Lost{}
	if l.Recent("node-a") {
		t.Fatal("unknown node reported")
	}
	l.Mark("node-a")
	if !l.Recent("node-a") || l.Recent("node-b") {
		t.Fatal("lost window")
	}
	l["stale"] = time.Now().Add(-ReconnectWindow)
	l.Mark("node-b")
	if _, kept := l["stale"]; kept || l.Recent("stale") {
		t.Fatal("expired entry kept")
	}
	if DrainBound >= 5*time.Minute {
		t.Fatal("drain bound must stay inside the rotation overlap")
	}
}

func TestAnswerTimeoutAnswer(t *testing.T) {
	w := httptest.NewRecorder()
	WriteTimeout(w)
	if w.Code != 503 || w.Header().Get("Retry-After") != "2" || w.Body.String() != `{"error":"node_relay_timeout"}`+"\n" {
		t.Fatal("typed answer", w.Code, w.Header(), w.Body.String())
	}
	for _, c := range []struct {
		e    error
		code string
	}{{ErrReconnecting, Code}, {fmt.Errorf("x: %w", ErrAnswerTimeout), TimeoutCode}, {fmt.Errorf("x: %w", ErrAnswerBacklog), TimeoutCode}} {
		if !Transient(c.e) {
			t.Fatal("not transient", c.e)
		}
		w := httptest.NewRecorder()
		WriteTransient(w, c.e)
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"`+c.code+`"`) {
			t.Fatal("transient answer", c.e, w.Body.String())
		}
	}
	if !errors.Is(ErrAnswerBacklog, ErrAnswerTimeout) || errors.Is(ErrAnswerTimeout, ErrAnswerBacklog) {
		t.Fatal("backlog refusal must be a typed answer timeout")
	}
	if Transient(errors.New("other")) || Transient(nil) {
		t.Fatal("untyped error reported transient")
	}
}
