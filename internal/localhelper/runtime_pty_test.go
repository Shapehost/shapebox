package localhelper

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type ptyRuntimeFake struct {
	runtimeFake
	calls        int
	bad, private bool
}

func (f *ptyRuntimeFake) PTY(_ context.Context, q guestpty.Request, _ executiongrant.Grant, _ string) (guestpty.Result, error) {
	f.calls++
	if f.private {
		return guestpty.Result{}, errors.New("private-terminal-marker")
	}
	h, _ := q.SHA256()
	if f.bad {
		h = strings.Repeat("f", 64)
	}
	return guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", NextSequence: 2, Rows: 24, Cols: 80}, nil
}
func (f *ptyRuntimeFake) DiscoverPTY(_ context.Context, q guestpty.Discovery, _ executiongrant.Grant, _ string) (guestpty.DiscoveryResult, error) {
	f.calls++
	if f.private {
		return guestpty.DiscoveryResult{}, errors.New("private-terminal-marker")
	}
	h, _ := q.SHA256()
	if f.bad {
		h = strings.Repeat("f", 64)
	}
	return guestpty.DiscoveryResult{Version: 1, RequestSHA256: h, AgentEpoch: strings.Repeat("a", 32), Capability: guestpty.Capability}, nil
}
func TestPTYHelperAuthorityAndPrivateErrors(t *testing.T) {
	for _, discovery := range []bool{false, true} {
		for _, reason := range []string{"valid", "start-scope", "other-pty-scope", "wrong-node", "wrong-hash", "expired", "generation", "unknown-field", "trailing-json", "oversize", "method", "query", "media", "bad-result", "private-error"} {
			name := reason
			if discovery {
				name = "discovery-" + name
			}
			t.Run(name, func(t *testing.T) {
				now := time.Now().UTC()
				observed := runtimeObservation()
				id := guestpty.Identity{SessionID: strings.Repeat("1", 32), OpenID: strings.Repeat("2", 32), ProjectID: strings.Repeat("3", 32), MachineID: strings.Repeat("4", 32), AssignmentID: strings.Repeat("5", 32), StartOperationID: strings.Repeat("6", 32), StartCommandSHA256: strings.Repeat("7", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("a", 32)}
				q := guestpty.Request{Version: 1, Op: "input", Identity: id, WriterLease: strings.Repeat("b", 32), Sequence: 1, Data: []byte("private-terminal-marker")}
				d := guestpty.Discovery{Version: 1, ProjectID: id.ProjectID, MachineID: id.MachineID, AssignmentID: id.AssignmentID, StartOperationID: id.StartOperationID, StartCommandSHA256: id.StartCommandSHA256, NodeID: id.NodeID, NodeGenerationSHA256: id.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1}
				h, err := q.SHA256()
				if discovery {
					h, err = d.SHA256()
				}
				if err != nil {
					t.Fatal(err)
				}
				key, err := executiongrant.GenerateKey()
				if err != nil {
					t.Fatal(err)
				}
				signer, err := executiongrant.NewSigner(key)
				if err != nil {
					t.Fatal(err)
				}
				issued := now
				if reason == "expired" {
					issued = now.Add(-2 * time.Minute)
				}
				grant, err := signer.SignPTY(h, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, id.SessionID, issued)
				if discovery {
					grant, err = signer.SignPTYDiscovery(h, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, issued)
				}
				if reason == "start-scope" {
					grant, err = signer.Sign(h, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, issued)
				}
				if reason == "other-pty-scope" {
					if discovery {
						grant, err = signer.SignPTY(h, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, id.SessionID, issued)
					} else {
						grant, err = signer.SignPTYDiscovery(h, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, issued)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if reason == "wrong-hash" {
					q.Data = []byte("changed")
					d.MachineGeneration++
				}
				node := id.NodeID
				if reason == "wrong-node" {
					node = "other-node"
				}
				fake := &ptyRuntimeFake{bad: reason == "bad-result", private: reason == "private-error"}
				handler := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
					if reason == "generation" {
						return hostruntime.GenerationObservation{}, nil
					}
					return observed, nil
				}}
				body, _ := json.Marshal(RuntimePTYRequest{Request: q, Grant: grant})
				path := "/v1/linux-runtime/pty"
				if discovery {
					body, _ = json.Marshal(RuntimePTYDiscoveryRequest{Discovery: d, Grant: grant})
					path += "-discovery"
				}
				switch reason {
				case "unknown-field":
					body = append(body[:len(body)-1], []byte(",\"socket\":\"/foreign\"}")...)
				case "trailing-json":
					body = append(body, []byte("{}")...)
				case "oversize":
					body = append(body, bytes.Repeat([]byte(" "), 65537)...)
				case "query":
					path += "?socket=/foreign"
				}
				req := httptest.NewRequest("POST", path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				if reason == "method" {
					req.Method = "GET"
				}
				if reason == "media" {
					req.Header.Set("Content-Type", "text/plain")
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if reason == "valid" {
					if w.Code != 200 || fake.calls != 1 {
						t.Fatal(w.Code, fake.calls, w.Body.String())
					}
				} else if reason == "bad-result" || reason == "private-error" {
					if w.Code != 409 || fake.calls != 1 {
						t.Fatal(w.Code, fake.calls)
					}
				} else if w.Code == 200 || fake.calls != 0 {
					t.Fatal("invalid authority reached executor", w.Code, fake.calls)
				}
				if strings.Contains(w.Body.String(), "private-terminal-marker") || strings.Contains(w.Body.String(), base64.StdEncoding.EncodeToString([]byte("private-terminal-marker"))) || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("private data leaked or cacheable")
				}
			})
		}
	}
}
