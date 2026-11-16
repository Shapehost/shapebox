package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTransitionPolicyReplayReauthorizesAndRejectsChangedInput(t *testing.T) {
	var bodies [][]byte
	deny := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("missing current authorization")
		}
		var raw json.RawMessage
		json.NewDecoder(r.Body).Decode(&raw)
		bodies = append(bodies, raw)
		if deny {
			w.WriteHeader(403)
			return
		}
		w.Write([]byte(`{"execution_authorized":false}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	p := hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("a", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: strings.Repeat("b", 64), TargetHelperSHA256: strings.Repeat("c", 64), AuditEvidenceSHA256: strings.Repeat("d", 64), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	raw, _ := json.Marshal(TransitionPolicyInput{Pool: "lab", Policy: p})
	if _, e := c.ApproveCheckpointTransitionPolicy(context.Background(), "policy-one", raw); e != nil {
		t.Fatal(e)
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.ApproveCheckpointTransitionPolicy(context.Background(), "policy-one", raw); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("restart replay changed request")
	}
	if _, e := c.ApproveCheckpointTransitionPolicy(context.Background(), "policy-one", bytes.Replace(raw, []byte("lab"), []byte("other"), 1)); e == nil || len(bodies) != 2 {
		t.Fatal("changed input escaped")
	}
	deny = true
	if _, e := c.ApproveCheckpointTransitionPolicy(context.Background(), "policy-one", raw); e == nil || len(bodies) != 3 {
		t.Fatal("cached authorization")
	}
	if _, e := c.RevokeCheckpointTransitionPolicy(context.Background(), p.PolicyID); e == nil || len(bodies) != 4 {
		t.Fatal("revoke bypassed current authority")
	}
	for _, bad := range []string{`{}`, `{"force":true}`, string(raw) + `{}`} {
		if _, e := c.PrepareCheckpointTransition(context.Background(), "prepare", "p", strings.Repeat("e", 32), []byte(bad)); e == nil {
			t.Fatal("invalid preparation input")
		}
	}
}
