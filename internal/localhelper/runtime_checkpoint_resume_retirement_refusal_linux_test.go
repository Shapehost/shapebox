//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// CKP-103 review: over the real Unix transport, the preparation client turns
// a typed 409 refusal that binds its command into a typed refusal error with
// no replay marker, refuses a typed refusal of another command, and keeps a
// plain (REV_S3) 409 an ordinary helper rejection.
func TestResumeRetirementRefusalClientBindsCommand(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	c := retirementHelperCommand()
	now := time.Now().UTC()
	q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	bound := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: q.SHA256(), Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: now}
	foreign := bound
	foreign.Command.OperationID = "0123456789abcdef0123456789abcdef"
	if !foreign.ValidFor(foreign.Command) || foreign.ValidFor(c) {
		t.Fatal("foreign refusal fixture")
	}
	for _, tc := range []struct {
		name string
		body any
	}{{"bound", bound}, {"foreign", foreign}, {"plain", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "helper.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Read the request first, as the helper's decoder does. A
				// server that answers and closes with the request unread
				// resets the Unix socket (ECONNRESET at the client), which
				// can lose the 409 body or the whole response (TST-149).
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					http.Error(w, "request", 400)
					return
				}
				if r.URL.Path != checkpointPrefix+"resume-retirement-prepare" {
					http.Error(w, "route", 404)
					return
				}
				if tc.body == nil {
					http.Error(w, "preparation unavailable", 409)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				json.NewEncoder(w).Encode(map[string]any{"version": 1, "refusal": tc.body})
			}))
			server.Listener.Close()
			server.Listener = listener
			server.Start()
			defer server.Close()
			_, err = PrepareCheckpointResumeRetirement(context.Background(), socket, q, executiongrant.Grant{})
			var refused *hostruntime.CheckpointResumeRetirementRefusedError
			var rejection *HelperRejection
			switch tc.name {
			case "bound":
				if !errors.As(err, &refused) || refused.Refusal.ExistingResultSHA256 != "" || refused.Refusal.Result.SHA256() != bound.SHA256() {
					t.Fatalf("bound refusal: %v", err)
				}
			case "foreign":
				if errors.As(err, &refused) || !errors.Is(err, hostruntime.ErrInvalid) {
					t.Fatalf("foreign refusal adopted: %v", err)
				}
			case "plain":
				if errors.As(err, &refused) || !errors.As(err, &rejection) || rejection.Status != 409 {
					t.Fatalf("plain rejection: %v", err)
				}
			}
		})
	}
}
