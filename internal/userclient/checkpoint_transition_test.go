package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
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

func TestTransitionLifecycleTypedReplayAndCheckpointTargets(t *testing.T) {
	var paths []string
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("authority missing")
		}
		var raw json.RawMessage
		json.NewDecoder(r.Body).Decode(&raw)
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, raw)
		w.Write([]byte(`{"checkpoint":{}}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 32)
	raw := []byte(`{"preparation_id":"` + strings.Repeat("b", 32) + `"}`)
	for i := 0; i < 2; i++ {
		if _, e := c.SubmitCheckpointTransition(context.Background(), "exact-resume", "project", id, "checkpoint-transition-resume", raw); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			c.Close()
			c = openTest(t, server.URL, dir)
		}
	}
	defer c.Close()
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("replay changed request")
	}
	if _, e := c.SubmitCheckpointTransition(context.Background(), "exact-resume", "project", id, "checkpoint-transition-resume", []byte(`{"preparation_id":"`+strings.Repeat("c", 32)+`"}`)); e == nil || len(bodies) != 2 {
		t.Fatal("changed request escaped")
	}
	for _, action := range []string{"checkpoint-transition-collect", "checkpoint-transition-cleanup"} {
		if _, e := c.SubmitCheckpointTransition(context.Background(), action, "project", id, action, []byte(`{}`)); e != nil {
			t.Fatal(e)
		}
	}
	if paths[2] != "/v1/projects/project/checkpoints/"+id+"/transition-collect" || paths[3] != "/v1/projects/project/machines/"+id+"/checkpoint-transition-cleanup" {
		t.Fatal("target scope changed", paths)
	}
	if _, e := c.SubmitCheckpointTransition(context.Background(), "", "project", id, "checkpoint-transition-ownership-observation", []byte(`{}`)); e != nil {
		t.Fatal(e)
	}
	if string(bodies[4]) != "{}" {
		t.Fatal("fresh challenge gained a request key")
	}
	for _, bad := range []struct{ action, body string }{{"checkpoint-transition-cleanup", `{"force":true}`}, {"checkpoint-transition-resume", `{"preparation_id":"bad"}`}, {"checkpoint-transition-disposal", `{"terminal_operation_id":"bad"}`}, {"arbitrary", `{}`}} {
		if _, e := c.SubmitCheckpointTransition(context.Background(), "bad", "project", id, bad.action, []byte(bad.body)); e == nil {
			t.Fatal("invalid admission accepted", bad.action)
		}
	}
}

// The disposal admissions must send exactly the server's body: the handler in
// internal/httpapi/checkpoint_transition_recovery_request.go decodes
// {key, terminal_operation_id} with unknown fields rejected.
func TestTransitionDisposalAdmissionsSendServerFieldNames(t *testing.T) {
	type wire struct {
		Key        string `json:"key"`
		TerminalID string `json:"terminal_operation_id"`
	}
	var got []wire
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		var in wire
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if e := d.Decode(&in); e != nil || in.Key == "" || in.TerminalID == "" {
			w.WriteHeader(400)
			return
		}
		got = append(got, in)
		paths = append(paths, r.URL.Path)
		w.Write([]byte(`{"checkpoint":{}}`))
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	machine, terminal := strings.Repeat("a", 32), strings.Repeat("d", 32)
	actions := []string{"checkpoint-transition-disposal", "checkpoint-transition-ambiguous-disposal", "checkpoint-transition-predecessor-disposal"}
	for _, action := range actions {
		if _, e := c.SubmitCheckpointTransition(context.Background(), action, "project", machine, action, []byte(`{"terminal_operation_id":"`+terminal+`"}`)); e != nil {
			t.Fatal(action, e)
		}
	}
	if len(got) != len(actions) {
		t.Fatal("server rejected a disposal body", got)
	}
	for i, action := range actions {
		if got[i].TerminalID != terminal || paths[i] != "/v1/projects/project/machines/"+machine+"/"+action {
			t.Fatal("disposal admission changed", action, got[i], paths[i])
		}
	}
	// The old client field is an unknown input field now, refused before any request.
	if _, e := c.SubmitCheckpointTransition(context.Background(), "old-field", "project", machine, actions[0], []byte(`{"terminal_id":"`+terminal+`"}`)); e == nil || len(got) != len(actions) {
		t.Fatal("old field name accepted")
	}
}

// TestTransitionCancelRequestAndReason (G18): the cancellation sends exactly
// the server's fields, requires the acknowledgement locally, and a typed
// refusal reason reaches the operator in the error text.
func TestTransitionCancelRequestAndReason(t *testing.T) {
	var paths []string
	var bodies []map[string]any
	refuse := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, body)
		if refuse {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"conflict","reason":"transition_launch_authorized"}`))
			return
		}
		w.Write([]byte(`{"cancellation":{},"replayed":false}`))
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	machine, checkpoint, hash := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	good := `{"checkpoint_id":"` + checkpoint + `","command_sha256":"` + hash + `","acknowledge_closed_unrun":true}`
	if _, e := c.SubmitCheckpointTransition(context.Background(), "cancel", "project", machine, "checkpoint-transition-cancel", []byte(good)); e != nil {
		t.Fatal(e)
	}
	if len(paths) != 1 || paths[0] != "/v1/projects/project/machines/"+machine+"/checkpoint-transition-cancel" || bodies[0]["acknowledge_closed_unrun"] != true || bodies[0]["command_sha256"] != hash || bodies[0]["checkpoint_id"] != checkpoint || bodies[0]["key"] == nil || len(bodies[0]) != 4 {
		t.Fatal("cancellation request", paths, bodies)
	}
	for _, bad := range []string{
		`{"checkpoint_id":"` + checkpoint + `","command_sha256":"` + hash + `"}`,
		`{"checkpoint_id":"` + checkpoint + `","command_sha256":"` + hash + `","acknowledge_closed_unrun":false}`,
		`{"checkpoint_id":"bad","command_sha256":"` + hash + `","acknowledge_closed_unrun":true}`,
		`{"checkpoint_id":"` + checkpoint + `","command_sha256":"bad","acknowledge_closed_unrun":true}`,
		`{"checkpoint_id":"` + checkpoint + `","command_sha256":"` + hash + `","acknowledge_closed_unrun":true,"force":true}`,
	} {
		if _, e := c.SubmitCheckpointTransition(context.Background(), "bad", "project", machine, "checkpoint-transition-cancel", []byte(bad)); e == nil {
			t.Fatal("invalid cancellation accepted", bad)
		}
	}
	if len(paths) != 1 {
		t.Fatal("invalid cancellation reached the server")
	}
	refuse = true
	_, e := c.SubmitCheckpointTransition(context.Background(), "refused", "project", machine, "checkpoint-transition-cancel", []byte(good))
	var api *APIError
	if !errors.As(e, &api) || api.Status != 409 || api.Code != "conflict" || api.Reason != "transition_launch_authorized" || e.Error() != "API request rejected: conflict (reason: transition_launch_authorized)" {
		t.Fatal("typed reason lost", e)
	}
}
