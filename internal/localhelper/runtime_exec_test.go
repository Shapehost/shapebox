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
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type execRuntimeFake struct {
	runtimeFake
	calls     int
	badResult bool
}

func (f *execRuntimeFake) Exec(_ context.Context, c guestexec.Command, _ executiongrant.Grant, _ string) (guestexec.Result, error) {
	f.calls++
	hash, _ := c.SHA256()
	code := 0
	now := time.Now().UTC()
	result := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &code, StartedAt: now, CompletedAt: now}
	if f.badResult {
		result.CommandSHA256 = strings.Repeat("f", 64)
	}
	return result, nil
}
func TestRuntimeExecAuthorityAndPrivateResponse(t *testing.T) {
	for _, reason := range []string{"valid", "start-grant", "wrong-command", "wrong-node", "expired-grant", "unknown-field", "query", "generation", "bad-result", "invalid-command"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now().UTC()
			observed := runtimeObservation()
			c := guestexec.Command{Version: 1, ExecID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "echo", "private-marker"}, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			hash, e := c.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			issued := now
			if reason == "expired-grant" {
				issued = now.Add(-2 * time.Minute)
			}
			grant, e := signer.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, issued)
			if e != nil {
				t.Fatal(e)
			}
			if reason == "start-grant" {
				grant, e = signer.Sign(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			if reason == "wrong-command" {
				c.Argv[2] = "tampered-private-marker"
			}
			if reason == "invalid-command" {
				c.Cwd = "relative"
			}
			node := c.NodeID
			if reason == "wrong-node" {
				node = "other-node"
			}
			f := &execRuntimeFake{badResult: reason == "bad-result"}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if reason == "generation" {
					return hostruntime.GenerationObservation{}, nil
				}
				return observed, nil
			}}
			body, _ := json.Marshal(RuntimeExecRequest{Command: c, Grant: grant})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"socket\":\"/foreign\"}")...)
			}
			path := "/v1/linux-runtime/exec"
			if reason == "query" {
				path += "?socket=/foreign"
			}
			req := httptest.NewRequest("POST", path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if reason == "valid" {
				if w.Code != 200 || f.calls != 1 {
					t.Fatal(w.Code, f.calls)
				}
			} else if reason == "bad-result" {
				if w.Code != 409 || f.calls != 1 {
					t.Fatal(w.Code, f.calls)
				}
			} else if w.Code == 200 || f.calls != 0 {
				t.Fatal("invalid authority reached executor", w.Code, f.calls)
			}
			if strings.Contains(w.Body.String(), "private-marker") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("private request leaked or cacheable")
			}
		})
	}
}
