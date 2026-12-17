package localhelper

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type queuedStopInspection struct {
	stopRuntimeFake
	delay    time.Duration
	deadline time.Time
}

// Simulate waiting on the manager until the last instant of authority.
// Return matching ownership even if the request context has since expired.
func (f *queuedStopInspection) Inspect(ctx context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.deadline, _ = ctx.Deadline()
	time.Sleep(f.delay)
	synctest.Wait()
	return f.stopRuntimeFake.Inspect(ctx, id)
}

func TestRuntimeAuthorizedStopChecksExpiryAfterInspection(t *testing.T) {
	for _, tc := range []struct {
		name          string
		delay         time.Duration
		status, calls int
	}{
		{"last_valid_instant", executiongrant.MaxLifetime - time.Nanosecond, http.StatusOK, 1},
		{"expired", executiongrant.MaxLifetime, http.StatusForbidden, 0},
		{"caller_deadline", time.Second, http.StatusConflict, 0},
		{"already_canceled", 0, http.StatusConflict, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := runtimeCreateCommand(t, runtimeObservation())
				signer := sec15Signer(t)
				stopID := strings.Repeat("d", 32)
				now := time.Now().UTC()
				grant, err := signer.SignStop(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, stopID, now)
				if err != nil {
					t.Fatal(err)
				}
				f := &queuedStopInspection{delay: tc.delay}
				f.owned = stopEvidenceFixture(hostruntime.PersistentStatus{
					Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic",
					OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64),
					State: "stopped", StartedAt: now.Add(-time.Minute), StoppedAt: &now,
				}, stopID)
				if !f.owned.ValidObservation() {
					t.Fatal("invalid stop fixture")
				}
				h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}}
				deadline := grant.Payload.ExpiresAt
				caller := deadline.Add(time.Minute)
				if tc.name == "caller_deadline" {
					caller = now.Add(time.Second)
					deadline = caller
				}
				ctx, cancel := context.WithDeadline(context.Background(), caller)
				defer cancel()
				expectedInspection := c.OperationID
				if tc.name == "already_canceled" {
					cancel()
					expectedInspection = ""
					deadline = time.Time{}
				}
				w := postRuntimeWithContext(t, ctx, &h, "/v1/linux-runtime/authorized-stop", RuntimeStopRequest{Command: c, Grant: grant, StopOperationID: stopID})
				if w.Code != tc.status || f.calls != tc.calls || f.inspected != expectedInspection || !f.deadline.Equal(deadline) {
					t.Fatalf("status=%d stops=%d inspected=%t deadline=%v", w.Code, f.calls, f.inspected == c.OperationID, f.deadline)
				}
			})
		})
	}
}

func TestRuntimeAuthorizedStopRejectsForeignSignedBindings(t *testing.T) {
	c := runtimeCreateCommand(t, runtimeObservation())
	signer := sec15Signer(t)
	stopID := strings.Repeat("d", 32)
	for _, tc := range []struct {
		name                    string
		issuer                  *executiongrant.Signer
		node, generation, start string
	}{
		{"issuer", sec15Signer(t), c.NodeID, c.NodeGeneration, c.OperationID},
		{"node", signer, "node-b", c.NodeGeneration, c.OperationID},
		{"generation", signer, c.NodeID, strings.Repeat("e", 64), c.OperationID},
		{"start", signer, c.NodeID, c.NodeGeneration, strings.Repeat("e", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant, err := tc.issuer.SignStop(c.SHA256(), tc.node, tc.generation, tc.start, stopID, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			f := &stopRuntimeFake{}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}}
			w := sec15Post(&h, "/v1/linux-runtime/authorized-stop", RuntimeStopRequest{Command: c, Grant: grant, StopOperationID: stopID})
			if w.Code != http.StatusForbidden || f.inspected != "" || f.calls != 0 {
				t.Fatalf("status=%d inspections=%q stops=%d", w.Code, f.inspected, f.calls)
			}
		})
	}
}
