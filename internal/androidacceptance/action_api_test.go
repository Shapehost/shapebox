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
	list := AndroidRequest{Action: "list", Binding: &binding}
	text := AndroidRequest{Action: "text", Binding: &binding, Text: "acceptance", DisplayEpoch: hexN(10, 32)}
	rotate := AndroidRequest{Action: "orientation", Binding: &binding, Orientation: "portrait", DisplayEpoch: text.DisplayEpoch}
	stdout, err := json.Marshal(androidops.Result{Version: 1, OperationID: op, DeviceID: machine,
		Action: list.Action, Binding: binding, Packages: []string{ProbePackage}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		request      AndroidRequest
		wantError    error
		wantReads    int32
		rejectStatus int
		rejectCode   string
	}{
		{name: "completed", request: list, wantReads: 2},
		{name: "no editor", request: text, wantReads: 1},
		{name: "stale epoch", request: rotate, wantReads: 1},
		{name: "busy", request: text, rejectStatus: http.StatusConflict, rejectCode: "conflict"},
		{name: "quota", request: rotate, rejectStatus: http.StatusConflict, rejectCode: "quota_exceeded"},
		{name: "invalid", request: text, rejectStatus: http.StatusBadRequest, rejectCode: "invalid_request"},
		{name: "foreign admission", request: text},
		{name: "empty admission digest", request: rotate},
		{name: "different start", request: rotate, wantReads: 1},
		{name: "wrong start refusal", request: text},
		{name: "wrong start success", request: list},
		{name: "missing start pin", request: rotate},
		{name: "malformed start pin", request: list},
		{name: "different pending", request: text, wantReads: 1},
		{name: "different success", request: list, wantReads: 1},
		{name: "different command", request: rotate, wantReads: 1},
		{name: "foreign machine", request: list, wantReads: 1},
		{name: "late completion", request: list, wantError: context.DeadlineExceeded, wantReads: 1},
		{name: "late refusal", request: text, wantError: context.DeadlineExceeded, wantReads: 1},
		{name: "poll crosses deadline", request: list, wantError: context.DeadlineExceeded, wantReads: 1},
		{name: "caller canceled", request: list, wantError: context.Canceled, wantReads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var posts, reads atomic.Int32
			pending := machines.ExecRecord{ID: op, ProjectID: project, MachineID: machine, StartOperationID: hexN(12, 32), CommandSHA256: command, Status: "pending"}
			final := pending
			final.Status = "completed"
			code := 0
			final.Result = &guestexec.Result{Version: 1, ExecID: op, CommandSHA256: command, Status: final.Status, ExitCode: &code, Stdout: stdout}
			q := tc.request
			q.ExpectedStartOperationID = hexN(12, 32)
			if q.Action == "text" || q.Action == "orientation" {
				code = 1
				final.Result.Stdout = nil
			}
			switch tc.name {
			case "foreign admission":
				pending.ProjectID = hexN(13, 32)
			case "empty admission digest":
				pending.CommandSHA256 = ""
			case "missing start pin":
				q.ExpectedStartOperationID = ""
			case "malformed start pin":
				q.ExpectedStartOperationID = "unverified"
				pending.StartOperationID = q.ExpectedStartOperationID
				final.StartOperationID = pending.StartOperationID
			case "wrong start refusal", "wrong start success":
				// Both responses name the same stale start.
				pending.StartOperationID = hexN(13, 32)
				final.StartOperationID = pending.StartOperationID
			case "different start":
				final.StartOperationID = hexN(13, 32)
			case "different command", "different success":
				final.CommandSHA256 = hexN(11, 64)
				final.Result.CommandSHA256 = final.CommandSHA256
			case "foreign machine":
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
					decoder := json.NewDecoder(r.Body)
					decoder.DisallowUnknownFields()
					if decoder.Decode(&in) != nil || in.Key == "" || in.Action != q.Action || in.Binding == nil || *in.Binding != binding ||
						in.Text != q.Text || in.Orientation != q.Orientation || in.DisplayEpoch != q.DisplayEpoch {
						t.Error("unexpected action admission")
					}
					if tc.rejectStatus != 0 {
						w.WriteHeader(tc.rejectStatus)
						enc.Encode(map[string]string{"error": tc.rejectCode})
						return
					}
					w.WriteHeader(http.StatusAccepted)
					enc.Encode(map[string]any{"operation": pending})
				case "GET " + base + "/" + op:
					n := reads.Add(1)
					switch tc.name {
					case "different pending":
						if n == 1 {
							other := pending
							other.ID = hexN(14, 32)
							enc.Encode(other)
							return
						}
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
			if tc.name == "missing start pin" || tc.name == "malformed start pin" {
				if err == nil || posts.Load() != 0 || reads.Load() != 0 || got != (AndroidOutcome{}) {
					t.Fatal("sent or credited an action without a start pin")
				}
				return
			}
			if tc.rejectStatus != 0 {
				if posts.Load() != 1 || reads.Load() != 0 || err != nil || got.Status != "rejected_at_admission" ||
					got.OperationID != "" || got.Result != nil || got.Refused || refusedOutcome(got, err) {
					t.Fatalf("unexpected admission outcome %+v, err=%v, posts=%d reads=%d", got, err, posts.Load(), reads.Load())
				}
				return
			}
			if posts.Load() != 1 || reads.Load() != tc.wantReads || got.OperationID != op {
				t.Fatalf("admissions=%d reads=%d operation=%q refusal=%t success=%t", posts.Load(), reads.Load(), got.OperationID, refusedOutcome(got, err), got.Result != nil)
			}
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("error %v, want %v", err, tc.wantError)
			}
			switch tc.name {
			case "completed":
				if got.Result == nil || got.Result.Binding != binding || got.Refused {
					t.Fatal("lost timely completion")
				}
			case "no editor", "stale epoch":
				if !refusedOutcome(got, err) {
					t.Fatal("lost timely refusal")
				}
			case "foreign machine", "different command", "foreign admission", "empty admission digest",
				"wrong start refusal", "wrong start success", "different start", "different pending", "different success":
				if got.Status != "invalid_result" || got.Refused || got.Result != nil {
					t.Fatal("credited a mismatched operation")
				}
			default:
				if got.Result != nil || got.Refused || got.Status == "completed" {
					t.Fatal("credited an unconfirmed reply")
				}
			}
		})
	}
}

// Compare against the simulated machine independently of the driver's copy.
type startCheckingAPI struct{ fakeAPI }

func (a startCheckingAPI) Android(ctx context.Context, machine string, q AndroidRequest) (AndroidOutcome, error) {
	current := a.w.machines[machine]
	if current == nil || q.ExpectedStartOperationID != current.m.CurrentOperationID {
		return AndroidOutcome{}, errors.New("Android action pinned to a different runtime")
	}
	return a.fakeAPI.Android(ctx, machine, q)
}

func TestDriverUsesCurrentAndroidStart(t *testing.T) {
	// No API is configured. A foreign or empty target must fail locally.
	for _, target := range []string{"", hexN(91, 32)} {
		if _, err := (&Driver{}).requestAndroid(t.Context(), target, AndroidRequest{Action: "describe"}); err == nil {
			t.Fatal("accepted an untracked Android target")
		}
	}
	w := newWorld()
	d := driver(w, 2)
	d.API = startCheckingAPI{fakeAPI{w}}
	if r := d.Run(t.Context()); !r.Passed {
		t.Fatalf("source, fork, restart or resume start mismatch: %v", r.Failures)
	}
}
