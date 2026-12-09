package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type execJobRuntimeFake struct {
	runtimeFake
	calls   int
	actions []string
	bad     bool
}

func (f *execJobRuntimeFake) ExecJob(_ context.Context, action string, c guestexecjob.Command, _ executiongrant.Grant, _ string) (guestexecjob.Observation, error) {
	f.calls++
	f.actions = append(f.actions, action)
	hash, _ := c.SHA256()
	o := guestexecjob.Observation{Version: 1, JobID: c.JobID, CommandSHA256: hash, State: guestexecjob.StateRunning, AgentEpoch: strings.Repeat("e", 32), ObservedAt: time.Now().UTC(), Stdout: []byte("private-output"), StdoutBytes: 14}
	if f.bad {
		o.StdoutBytes = 1
	}
	return o, nil
}

func TestRuntimeExecJobAuthorityIsScopedPerAction(t *testing.T) {
	cases := []string{"valid-start", "valid-observe", "valid-cancel", "observe-grant-start", "bounded-exec-grant", "wrong-node", "expired-grant", "unknown-action", "unknown-field", "generation", "bad-observation", "invalid-command"}
	for _, reason := range cases {
		t.Run(reason, func(t *testing.T) {
			now := time.Now().UTC()
			observed := runtimeObservation()
			c := guestexecjob.Command{Kind: guestexecjob.Kind, Version: 1, JobID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "echo", "private-marker"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 120000, TailBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			hash, _ := c.SHA256()
			action := strings.TrimPrefix(reason, "valid-")
			if !guestexecjob.ValidAction(action) {
				action = guestexecjob.ActionStart
			}
			scope := executiongrant.ExecJobScope(action)
			issued := now
			if reason == "expired-grant" {
				issued = now.Add(-2 * time.Minute)
			}
			if reason == "observe-grant-start" {
				scope = executiongrant.ExecJobObserveScope
			}
			grant, e := signer.SignExecJob(scope, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, issued)
			if e != nil {
				t.Fatal(e)
			}
			if reason == "bounded-exec-grant" {
				grant, _ = signer.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, now)
			}
			if reason == "invalid-command" {
				c.Cwd = "relative"
			}
			if reason == "unknown-action" {
				action = "exec"
			}
			node := c.NodeID
			if reason == "wrong-node" {
				node = "other-node"
			}
			f := &execJobRuntimeFake{bad: reason == "bad-observation"}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if reason == "generation" {
					return hostruntime.GenerationObservation{}, nil
				}
				return observed, nil
			}}
			body, _ := json.Marshal(RuntimeExecJobRequest{Action: action, Command: c, Grant: grant})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"socket\":\"/foreign\"}")...)
			}
			req := httptest.NewRequest("POST", "/v1/linux-runtime/exec-job", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			switch {
			case strings.HasPrefix(reason, "valid-"):
				var o guestexecjob.Observation
				if w.Code != 200 || f.calls != 1 || f.actions[0] != action || json.Unmarshal(w.Body.Bytes(), &o) != nil || o.ValidateFor(c) != nil {
					t.Fatal(w.Code, f.calls, w.Body.String())
				}
			case reason == "bad-observation":
				if w.Code != 409 || f.calls != 1 || strings.Contains(w.Body.String(), "private-output") {
					t.Fatal(w.Code, f.calls)
				}
			default:
				if w.Code == 200 || f.calls != 0 {
					t.Fatal("invalid authority reached executor", w.Code, f.calls)
				}
			}
			if strings.Contains(w.Body.String(), "private-marker") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("private request leaked or cacheable")
			}
		})
	}
}
