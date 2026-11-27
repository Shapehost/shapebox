package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type suspendDiagnosticRuntime struct {
	runtimeFake
	runtimeCheckpointer
	err      error
	calls    int
	deadline time.Time
	bounded  bool
}

func (f *suspendDiagnosticRuntime) Suspend(ctx context.Context, _ hostruntime.SuspendCommand) (hostruntime.SuspendResult, error) {
	f.calls++
	f.deadline, f.bounded = ctx.Deadline()
	return hostruntime.SuspendResult{}, f.err
}

// A failed suspend now leaves one bounded structured helper line (W3″: 33
// node-side failures and no helper reason). The response is unchanged, and a
// denied request logs nothing.
func TestCheckpointSuspendFailureLoggedAtHTTPBoundary(t *testing.T) {
	for _, scenario := range []string{"snapshot-deadline", "opaque", "denied"} {
		t.Run(scenario, func(t *testing.T) {
			c, _, _ := helperRecoveryCommands()
			observation := runtimeObservation()
			a := observation.Generation.Artifacts
			c.Source.NodeGenerationSHA256 = observation.SHA256
			c.Source.KernelSHA256, c.Source.RootFSSHA256, c.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
			c.Source.FirecrackerSHA256, c.Source.JailerSHA256, c.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
			c.Resources = observation.Generation.EffectiveRuntimeProfile()
			c.Source.RuntimeProfileSHA256 = c.Resources.SHA256()
			if !c.Valid() {
				t.Fatal("invalid suspend fixture")
			}
			secret := "GUEST_SECRET_DO_NOT_LOG /private/path bearer-token"
			failure := error(errors.New(secret))
			if scenario == "snapshot-deadline" {
				failure = fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)
			}
			fake := &suspendDiagnosticRuntime{err: failure}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			now := time.Now().UTC()
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, c.SHA256(), c.Source.NodeID, c.Source.NodeGenerationSHA256, c.Source.SuspendOperationID, now, now.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "denied" {
				grant.Signature = "invalid"
			}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
			raw, _ := json.Marshal(RuntimeCheckpointSuspendRequest{Command: c, Grant: grant})
			request := httptest.NewRequest("POST", checkpointPrefix+"suspend", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			var logs bytes.Buffer
			old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
			log.SetOutput(&logs)
			log.SetFlags(0)
			log.SetPrefix("")
			defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if scenario == "denied" {
				if response.Code != 403 || fake.calls != 0 || logs.Len() != 0 {
					t.Fatalf("denied: %d calls=%d logs=%q", response.Code, fake.calls, logs.String())
				}
				return
			}
			if response.Code != 409 || response.Body.String() != "checkpoint unavailable; inspect owned journal\n" || fake.calls != 1 {
				t.Fatalf("changed failure response: %d %s", response.Code, response.Body.String())
			}
			// The snapshot create's own bound (60 s) is longer than the grant;
			// the grant expiry still bounds the whole suspend.
			if !fake.bounded || !fake.deadline.Equal(grant.Payload.ExpiresAt) {
				t.Fatalf("suspend context deadline %v (bounded %v), want grant expiry %v", fake.deadline, fake.bounded, grant.Payload.ExpiresAt)
			}
			if strings.Contains(logs.String(), "GUEST_SECRET") || strings.Contains(logs.String(), "/private/path") || strings.Contains(logs.String(), grant.Signature) {
				t.Fatal("sensitive diagnostic leaked", logs.String())
			}
			var event map[string]any
			if json.Unmarshal(logs.Bytes(), &event) != nil || event["event"] != "checkpoint_suspend_failure" || event["checkpoint_id"] != c.CheckpointID || event["operation_id"] != c.Source.SuspendOperationID || event["command_sha256"] != c.SHA256() {
				t.Fatal("missing bound structured event", logs.String())
			}
			// The host detail ("checkpoint snapshot create") is covered by
			// TestCheckpointSuspendFailureCause; error text never becomes one.
			wantClass := "unknown"
			if scenario == "snapshot-deadline" {
				wantClass = "deadline_exceeded"
			}
			if event["class"] != wantClass || event["message"] != nil {
				t.Fatal("wrong failure projection", event)
			}
		})
	}
}
