package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// TestTransitionResumeStaleCanceledRecordBlocksOtherCommand pins a G12
// (frozen REV_S review) observation: a node delivery record without
// authority that an I.5 attempt left behind (the authorize call was refused
// without a grant row, then the CP canceled the admission, G18) is discarded
// only by a delivery of that exact old command hash. Until then a delivery of
// any other command for the same checkpoint (for example a re-admission's) is
// refused locally with "transition selection changed", before the CP is
// contacted. It fails closed; nothing launches.
//
// This is a characterization of the current behaviour (documented in
// docs/checkpoint-transition-execution.md and docs/runbooks/m5-rev-s-review.md
// R2), not a requirement: the optional product follow-up, reconciliation
// discarding records the CP reports as canceled, is expected to change it.
func TestTransitionResumeStaleCanceledRecordBlocksOtherCommand(t *testing.T) {
	command, _ := transitionNodeCommand(t)
	q := *command.CheckpointTransition
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	var canceled atomic.Bool
	var calls, selects atomic.Int32
	refuse := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(409)
		w.Write([]byte(body))
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		send := func(v any) { json.NewEncoder(w).Encode(v) }
		if r.URL.Path == "/v1/nodes/checkpoints/transition-resume-select" {
			selects.Add(1)
		}
		if canceled.Load() {
			refuse(w, `{"error":"conflict","reason":"`+machines.TransitionCanceled+`"}`)
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/transition-resume-select":
			send(map[string]any{"checkpoint": machines.TransitionOperation{CheckpointID: q.Manifest.CheckpointID, Command: command}})
		case "/v1/nodes/checkpoints/transition-resume-prepare-authorize":
			now := time.Now().UTC().Add(-time.Minute)
			request := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, request.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, request.ExpiresAt)
			if e != nil {
				t.Error(e)
			}
			send(map[string]any{"request": request, "grant": g})
		case "/v1/nodes/checkpoints/transition-resume-authorization-lookup":
			send(map[string]any{"found": false})
		case "/v1/nodes/checkpoints/transition-resume-authorize":
			// Refused without a grant row (for example a stale target).
			refuse(w, `{"error":"conflict"}`)
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	executes := 0
	runtime := CheckpointRuntime{TransitionResumePrepare: func(_ context.Context, _ string, request hostruntime.TransitionResumePreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionResumePreparation, error) {
		e := q.Evidence
		return hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("d", 32), SourceProvenanceSHA256: e.Source.ProvenanceSHA256, TargetProvenanceSHA256: e.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestDigest(e.Target.Root), CurrentLaneSHA256: e.TargetNodeGenerationSHA256, PayloadInventorySHA256: strings.Repeat("e", 64), PreparedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt}, nil
	}, TransitionResumeLookup: func(context.Context, string, hostruntime.TransitionResumeCommand) (hostruntime.TransitionResumeResult, bool, error) {
		return hostruntime.TransitionResumeResult{}, false, nil
	}, TransitionResumeExecute: func(context.Context, string, hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
		executes++
		return hostruntime.TransitionResumeResult{}, errors.New("must not launch")
	}}
	client := open()
	defer func() { client.Close() }()
	client.cfg.HelperSocket = "/fixture"
	client.SetCheckpointRuntime(runtime)
	records := func() int {
		t.Helper()
		r, e := client.readCheckpointInventoryMode(false, false)
		if e != nil {
			t.Fatal(e)
		}
		return len(r)
	}
	cp, old := q.Manifest.CheckpointID, command.SHA256()
	if err := client.DeliverTransitionResume(context.Background(), cp, old); err == nil || errors.Is(err, ErrTransitionCanceled) || records() != 1 {
		t.Fatal("refused authorize must keep the record", err)
	}
	// The CP cancels the admission (G18) and the operator re-admits: a new
	// command hash for the same checkpoint.
	canceled.Store(true)
	other := strings.Repeat("a", 64)
	before := calls.Load()
	err := client.DeliverTransitionResume(context.Background(), cp, other)
	if err == nil || !strings.Contains(err.Error(), "transition selection changed") || calls.Load() != before || records() != 1 {
		t.Fatal("a new command must be refused locally while the stale record exists", err, calls.Load()-before)
	}
	// One delivery of the old hash receives transition_canceled and discards it.
	if err = client.DeliverTransitionResume(context.Background(), cp, old); !errors.Is(err, ErrTransitionCanceled) || records() != 0 {
		t.Fatal("old hash must discard the stale record", err)
	}
	// Only now does the new command reach the CP.
	s := selects.Load()
	_ = client.DeliverTransitionResume(context.Background(), cp, other)
	if selects.Load() != s+1 {
		t.Fatal("new command did not reach select after the discard")
	}
	if executes != 0 {
		t.Fatal("canceled transition launched")
	}
}
