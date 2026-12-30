package androidacceptance

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Exercise the authenticated client, including cancellation of an in-flight
// read. A timeout must leave the admitted operation identifiable for review.
func TestClientAndroidActionDeadline(t *testing.T) {
	project, machine, op, command := hexN(1, 32), hexN(2, 32), hexN(3, 32), hexN(4, 64)
	base := "/v1/projects/" + project + "/machines/" + machine + "/android/actions"
	binding := androidops.Binding{Version: 2, GuestBootID: "00000001-0000-0000-0000-000000000001",
		AgentEpoch: hexN(5, 32), ProfileSHA256: hexN(6, 64), ContainerID: hexN(7, 64), ContainerEpoch: hexN(8, 64)}
	q := AndroidRequest{Action: "list", Binding: &binding}
	stdout, err := json.Marshal(androidops.Result{Version: 1, OperationID: op, DeviceID: machine,
		Action: q.Action, Binding: binding, Packages: []string{ProbePackage}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		wantError error
		wantReads int32
	}{
		{"completed", nil, 2},
		{"refused", nil, 1},
		{"foreign machine", nil, 1},
		{"late completion", context.DeadlineExceeded, 1},
		{"late refusal", context.DeadlineExceeded, 1},
		{"poll crosses deadline", context.DeadlineExceeded, 1},
		{"caller canceled", context.Canceled, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var posts, reads atomic.Int32
			pending := machines.ExecRecord{ID: op, ProjectID: project, MachineID: machine, CommandSHA256: command, Status: "pending"}
			final := pending
			final.Status = "completed"
			code := 0
			final.Result = &guestexec.Result{Version: 1, ExecID: op, CommandSHA256: command, Status: final.Status, ExitCode: &code, Stdout: stdout}
			if tc.name == "refused" || tc.name == "late refusal" {
				code = 1
				final.Result.Stdout = nil
			}
			if tc.name == "foreign machine" {
				final.MachineID = hexN(9, 32)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/login":
					http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "fixture", Path: "/", HttpOnly: true})
					enc.Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "fixture", "expires_at": time.Now().Add(time.Hour)})
				case "POST " + base:
					posts.Add(1)
					var in userclient.AndroidActionInput
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.Key == "" || in.Action != q.Action || in.Binding == nil || *in.Binding != binding {
						t.Error("unexpected action admission")
					}
					w.WriteHeader(http.StatusAccepted)
					enc.Encode(map[string]any{"operation": pending})
				case "GET " + base + "/" + op:
					n := reads.Add(1)
					switch tc.name {
					case "completed", "poll crosses deadline":
						if n == 1 {
							enc.Encode(pending)
							return
						}
					case "late completion", "late refusal", "caller canceled":
						if tc.name == "caller canceled" {
							cancel()
						} else if tc.name == "late refusal" {
							// Block after headers so reading the body must also honor the deadline.
							w.(http.Flusher).Flush()
						}
						// An unbounded client gets a valid terminal reply after
						// its budget. The bounded client must cancel this GET.
						select {
						case <-r.Context().Done():
							return
						case <-time.After(2 * time.Second):
							t.Error("operation read was not canceled")
						}
					}
					enc.Encode(final)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			client, err := userclient.Open(userclient.Config{Origin: srv.URL, StateDirectory: dir, DevLoopback: true})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.Login(ctx, "user@example.test", "test"); err != nil {
				t.Fatal(err)
			}
			api := ClientAPI{C: client, Project: project, Poll: time.Millisecond}
			if tc.wantError == context.DeadlineExceeded {
				api.ActionTimeout = 300 * time.Millisecond
			}
			if tc.name == "poll crosses deadline" {
				api.Poll = 700 * time.Millisecond
			}
			got, err := api.Android(ctx, machine, q)
			if posts.Load() != 1 || reads.Load() != tc.wantReads || got.OperationID != op {
				t.Fatalf("admissions=%d reads=%d operation=%q", posts.Load(), reads.Load(), got.OperationID)
			}
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("error %v, want %v", err, tc.wantError)
			}
			switch tc.name {
			case "completed":
				if got.Result == nil || got.Result.Binding != binding || got.Refused {
					t.Fatal("lost timely completion")
				}
			case "refused":
				if !refusedOutcome(got, err) {
					t.Fatal("lost timely refusal")
				}
			case "foreign machine":
				if got.Status != "invalid_result" || got.Refused || got.Result != nil {
					t.Fatal("credited foreign machine")
				}
			default:
				if got.Result != nil || got.Refused || got.Status == "completed" {
					t.Fatal("credited an unconfirmed reply")
				}
			}
		})
	}
}
