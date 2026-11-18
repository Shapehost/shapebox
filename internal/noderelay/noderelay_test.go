package noderelay

import (
	"net/http/httptest"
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
