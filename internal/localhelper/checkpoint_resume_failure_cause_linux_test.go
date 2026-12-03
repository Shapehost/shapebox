//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// CKP-12: a typed resume failure crosses the real helper handler and the real
// node-side client over a Unix socket. The 409 status and body, and the
// client's error text, are unchanged; the cause arrives only as the typed,
// validated header and never carries the error's text.
func TestCheckpointResumeFailureCauseCrossesHelperSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("RuntimeCheckpointResume authenticates a root helper peer")
	}
	secret := "GUEST_SECRET /private/path \x1b[31m"
	for _, tc := range []struct {
		name string
		err  error
		want hostruntime.FailureCause
	}{
		{"runtime_network errno", &hostruntime.CheckpointResumeFailure{Stage: "runtime_network", Err: &os.PathError{Op: "open", Path: "/run/netns/" + secret, Err: syscall.ENOENT}},
			hostruntime.FailureCause{Version: 1, Stage: "runtime_network", Class: "not_found", Errno: int(syscall.ENOENT), ErrnoName: "ENOENT"}},
		{"network_probe", errors.Join(&hostruntime.CheckpointResumeFailure{Stage: "network_probe", Probe: "dns-allow", Err: fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)}, hostruntime.ErrRecoveryRequired),
			hostruntime.FailureCause{Version: 1, Stage: "network_probe", Class: "deadline_exceeded", Probe: "dns-allow"}},
		{"backend_start recovery", &hostruntime.CheckpointResumeFailure{Stage: "backend_start", Err: fmt.Errorf("%s: %w", secret, hostruntime.ErrRecoveryRequired)},
			hostruntime.FailureCause{Version: 1, Stage: "backend_start", Class: "recovery_required"}},
		{"opaque", errors.New(secret),
			hostruntime.FailureCause{Version: 1, Stage: "unknown", Class: "unknown"}},
		{"invalid result", nil,
			hostruntime.FailureCause{Version: 1, Stage: "response_validation", Class: "invalid_result"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, observation := diagnosticResumeFixture(t)
			r := *c.CheckpointResume
			fake := &resumeDiagnosticRuntime{err: tc.err}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			now := time.Now().UTC()
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, r.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, now, now.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
			var header, body string
			var status int
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				rec := &recordingWriter{ResponseWriter: w}
				h.ServeHTTP(rec, req)
				status, header, body = rec.status, w.Header().Get(FailureCauseHeader), rec.body.String()
			}))
			var logs bytes.Buffer
			old, flags := log.Writer(), log.Flags()
			log.SetOutput(&logs)
			log.SetFlags(0)
			defer func() { log.SetOutput(old); log.SetFlags(flags) }()
			_, err = RuntimeCheckpointResume(context.Background(), socket, RuntimeCheckpointResumeRequest{Command: c, Grant: grant})
			if err == nil || err.Error() != "helper probe rejected" || fake.calls != 1 {
				t.Fatalf("client error contract changed: %v calls=%d", err, fake.calls)
			}
			if status != 409 || body != "checkpoint unavailable; inspect owned journal\n" {
				t.Fatalf("helper refusal changed: %d %q", status, body)
			}
			var rejection *HelperRejection
			if !errors.As(err, &rejection) || rejection.Status != 409 {
				t.Fatal("status not typed", err)
			}
			got, ok := hostruntime.FailureCauseOf(err)
			if !ok || got != tc.want {
				t.Fatalf("cause\n got %+v %t\nwant %+v", got, ok, tc.want)
			}
			for _, leak := range []string{"GUEST_SECRET", "private", "\x1b", grant.Signature} {
				if strings.Contains(header, leak) || strings.Contains(logs.String(), leak) {
					t.Fatalf("leaked %q: header=%s log=%s", leak, header, logs.String())
				}
			}
			var event map[string]any
			if json.Unmarshal(logs.Bytes(), &event) != nil || event["version"] != float64(1) || event["stage"] != tc.want.Stage || event["class"] != tc.want.Class || event["operation_id"] != c.OperationID {
				t.Fatal("journal event changed", logs.String())
			}
			if tc.want.Errno != 0 && (event["errno"] != float64(tc.want.Errno) || event["errno_name"] != tc.want.ErrnoName) {
				t.Fatal("journal lost errno", logs.String())
			}
		})
	}
}

type recordingWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (w *recordingWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }
func (w *recordingWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	w.body.Write(p)
	return w.ResponseWriter.Write(p)
}

// A forged, malformed, duplicated or oversized header never becomes a cause.
func TestHelperRejectionIgnoresUntrustedCauseHeaders(t *testing.T) {
	valid := `{"version":1,"stage":"guest_ready","class":"deadline_exceeded"}`
	for name, values := range map[string][]string{
		"absent":        nil,
		"unknown field": {`{"version":1,"stage":"guest_ready","class":"deadline_exceeded","raw":"GUEST"}`},
		"stage":         {`{"version":1,"stage":"guest_said","class":"unknown"}`},
		"message":       {`{"version":1,"stage":"guest_ready","class":"unknown","message":"open /etc/shadow"}`},
		"trailing":      {valid + `{}`},
		"duplicate":     {valid, valid},
		"oversized":     {`{"version":1,"stage":"guest_ready","class":"unknown","message":"` + strings.Repeat("a", 600) + `"}`},
		"not json":      {"guest_ready"},
	} {
		header := http.Header{}
		for _, v := range values {
			header.Add(FailureCauseHeader, v)
		}
		err := newHelperRejection(&http.Response{StatusCode: 409, Header: header})
		if _, ok := hostruntime.FailureCauseOf(err); ok || err.Error() != "helper probe rejected" {
			t.Fatalf("%s: accepted untrusted header", name)
		}
		// The rejection itself, not only FailureCauseOf, holds no cause.
		var rejection *HelperRejection
		if !errors.As(err, &rejection) || rejection.Status != 409 {
			t.Fatalf("%s: status lost", name)
		}
		if _, ok := rejection.FailureCause(); ok {
			t.Fatalf("%s: rejection kept an untrusted cause", name)
		}
	}
	header := http.Header{}
	header.Set(FailureCauseHeader, valid)
	if c, ok := hostruntime.FailureCauseOf(newHelperRejection(&http.Response{StatusCode: 409, Header: header})); !ok || c.Stage != "guest_ready" {
		t.Fatal("valid header refused")
	}
}
