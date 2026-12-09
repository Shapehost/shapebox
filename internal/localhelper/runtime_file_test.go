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
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type fileRuntimeFake struct {
	runtimeFake
	calls        int
	badResult    bool
	privateError bool
}

func (f *fileRuntimeFake) File(_ context.Context, c guestfile.Command, _ executiongrant.Grant, _ string) (guestfile.Result, error) {
	f.calls++
	hash, _ := c.SHA256()
	if f.privateError {
		return guestfile.Result{}, errors.New("private-marker backend details")
	}
	now := time.Now().UTC()
	result := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: now, CompletedAt: now}
	if f.badResult {
		result.CommandSHA256 = strings.Repeat("f", 64)
	}
	return result, nil
}
func TestRuntimeFileAuthorityAndPrivateResponse(t *testing.T) {
	for _, reason := range []string{"valid", "start-grant", "exec-grant", "private-error", "trailing-json", "oversize", "method", "media", "wrong-command", "wrong-node", "expired-grant", "unknown-field", "query", "generation", "bad-result", "invalid-command"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now().UTC()
			observed := runtimeObservation()
			c := guestfile.Command{Version: 1, FileID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionPut, Name: "sample", Data: []byte("private-marker"), Size: len("private-marker"), ContentSHA256: guestfile.ContentHash([]byte("private-marker")), TimeoutMS: 1000, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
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
			grant, e := signer.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, issued)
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
				c.Name = "tampered-private-marker"
			}
			if reason == "invalid-command" {
				c.Name = "../escape"
			}
			if reason == "exec-grant" {
				grant, e = signer.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			node := c.NodeID
			if reason == "wrong-node" {
				node = "other-node"
			}
			f := &fileRuntimeFake{badResult: reason == "bad-result", privateError: reason == "private-error"}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if reason == "generation" {
					return hostruntime.GenerationObservation{}, nil
				}
				return observed, nil
			}}
			body, _ := json.Marshal(RuntimeFileRequest{Command: c, Grant: grant})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"socket\":\"/foreign\"}")...)
			}
			if reason == "trailing-json" {
				body = append(body, []byte("{}")...)
			}
			if reason == "oversize" {
				body = append(body, bytes.Repeat([]byte(" "), 65537)...)
			}
			path := "/v1/linux-runtime/file"
			if reason == "query" {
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
			h.ServeHTTP(w, req)
			if reason == "valid" {
				if w.Code != 200 || f.calls != 1 {
					t.Fatal(w.Code, f.calls)
				}
			} else if reason == "bad-result" || reason == "private-error" {
				if w.Code != 409 || f.calls != 1 {
					t.Fatal(w.Code, f.calls)
				}
			} else if w.Code == 200 || f.calls != 0 {
				t.Fatal("invalid authority reached executor", w.Code, f.calls)
			}
			if (strings.Contains(w.Body.String(), "private-marker") || strings.Contains(w.Body.String(), base64.StdEncoding.EncodeToString([]byte("private-marker")))) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("private request leaked or cacheable")
			}
		})
	}
}
