package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-29: the node keeps no durable copy of a read-only refusal observation.
// If CP commits the classification and the acknowledgement is lost, the next
// flush asks for a new probe, CP answers 409 (the observation already exists),
// and the node fails closed: it does not probe the helper again, does not post a
// second observation and does not treat the conflict as evidence.
func TestCheckpointRefusalAckLossRetryFailsClosedWithoutSecondObservation(t *testing.T) {
	command, resume := checkpointLifecycleFixture(t)
	now := time.Now().UTC()
	q := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("a", 32), Resume: resume.Command, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	var committed *hostruntime.CheckpointResumeRefusalResult
	probes, observations, helper := 0, 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/refusal-probe":
			probes++
			if committed != nil {
				// Mirrors machines.CheckpointRefusalProbe once refusal_observation is set.
				http.Error(w, `{"error":"conflict"}`, http.StatusConflict)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"probe": q})
		case "/v1/nodes/checkpoints/refusal-observed":
			observations++
			var result hostruntime.CheckpointResumeRefusalResult
			if json.NewDecoder(r.Body).Decode(&result) != nil || !result.ValidFor(q) {
				t.Error("invalid observation")
			}
			committed = &result
			// CP committed; the acknowledgement never reaches the node.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("response writer cannot drop the connection")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		default:
			t.Error("unexpected request after refusal", r.URL.Path)
			http.Error(w, "denied", http.StatusForbidden)
		}
	}))
	client := open()
	defer client.Close()
	client.cfg.HelperSocket = "/fake/helper.sock"
	client.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
		return hostruntime.PersistentStatus{}, errors.New("inspect unavailable")
	}
	client.SetCheckpointRefusalObserver(func(ctx context.Context, socket string, probe hostruntime.CheckpointResumeRefusalProbe, grant executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error) {
		helper++
		current := probe.Resume.CurrentCompatibility
		current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
		source := probe.Resume.Manifest.Source
		exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: current.HostBootID, PID: 10, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: probe.Resume.Manifest.CreatedAt.Add(time.Second)}
		return hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), CurrentCompatibility: current, SourceExit: exit, OwnershipRevision: 1, Classification: hostruntime.CheckpointResumeRefusalClassification, ObservedAt: time.Now().UTC()}, nil
	})

	if err := client.observeFailedCheckpointRefusal(context.Background(), command); err == nil {
		t.Fatal("lost acknowledgement reported as success")
	}
	if committed == nil || probes != 1 || helper != 1 || observations != 1 {
		t.Fatalf("first attempt: committed=%t probes=%d helper=%d observations=%d", committed != nil, probes, helper, observations)
	}

	err := client.observeFailedCheckpointRefusal(context.Background(), command)
	var rejected *RequestError
	if !errors.As(err, &rejected) || rejected.Status != http.StatusConflict {
		t.Fatalf("retry after lost acknowledgement: got %v, want CP 409", err)
	}
	if probes != 2 || helper != 1 || observations != 1 {
		t.Fatalf("retry re-observed: probes=%d helper=%d observations=%d", probes, helper, observations)
	}
}
