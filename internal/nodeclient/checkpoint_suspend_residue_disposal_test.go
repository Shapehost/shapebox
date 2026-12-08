package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// suspendDisposalHarness serves the CP side of the R4 residue disposal
// delivery (CKP-105 S5b) for one admitted disposal of the node's suspend.
type suspendDisposalHarness struct {
	t                           *testing.T
	command                     hostruntime.SuspendResidueDisposalCommand
	signer                      *executiongrant.Signer
	nextStatus                  int
	nexts, grants, completes    int
	completed                   *hostruntime.SuspendResidueDisposalResult
	mutateGrant                 func(scope, hash, node, generation, operation *string)
	open                        func() *Client
	disposes, lookups           int
	disposeErr                  error
	lookupFound                 *hostruntime.SuspendResidueDisposalResult
	intentDurableAtFirstDispose bool
}

func newSuspendDisposalHarness(t *testing.T) *suspendDisposalHarness {
	t.Helper()
	s, _ := nodeCheckpointFixture()
	now := time.Now().UTC()
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueOwnerLost, Residue: []hostruntime.SuspendResidueObject{{Name: "jail/checkpoint-" + s.CheckpointID + "-memory.bin", Device: 1, Inode: 7, Bytes: 1 << 20}}, ObservedAt: now}
	c := hostruntime.SuspendResidueDisposalCommand{Version: 1, OperationID: strings.Repeat("6", 32), Observation: o, IssuedAt: now}
	if !c.Valid() {
		t.Fatal("fixture")
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	x := &suspendDisposalHarness{t: t, command: c, signer: signer}
	x.open, _ = commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/suspend-residue-next":
			x.nexts++
			if x.nextStatus != 0 {
				http.Error(w, `{"error":"x"}`, x.nextStatus)
				return
			}
			if x.completed != nil {
				json.NewEncoder(w).Encode(map[string]any{"disposal": nil})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"disposal": machines.SuspendResidueDisposalOperation{OperationID: c.OperationID, CheckpointID: s.CheckpointID, MachineID: s.Source.MachineID, ProjectID: s.Source.ProjectID, NodeID: s.Source.NodeID, IssuerID: "admin", Command: c, AdmittedAt: now}})
		case "/v1/nodes/checkpoints/suspend-residue-authorize":
			x.grants++
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["operation_id"] != c.OperationID || in["command_sha256"] != c.SHA256() {
				t.Error("authorize request", in)
			}
			scope, hash, node, generation, operation := executiongrant.CheckpointSuspendResidueDisposalScope, c.SHA256(), s.Source.NodeID, s.Source.NodeGenerationSHA256, c.OperationID
			if x.mutateGrant != nil {
				x.mutateGrant(&scope, &hash, &node, &generation, &operation)
			}
			g, e := signer.SignCheckpoint(scope, hash, node, generation, operation, time.Now().UTC(), time.Now().UTC().Add(20*time.Second))
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		case "/v1/nodes/checkpoints/suspend-residue-complete":
			x.completes++
			var in hostruntime.SuspendResidueDisposalResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(c) {
				t.Error("invalid receipt posted")
			}
			x.completed = &in
			json.NewEncoder(w).Encode(map[string]any{"disposal": machines.SuspendResidueDisposalOperation{OperationID: c.OperationID, CheckpointID: s.CheckpointID, NodeID: s.Source.NodeID, Command: c, Receipt: &in}, "replayed": false})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	return x
}

func (x *suspendDisposalHarness) client() *Client {
	c := x.open()
	x.t.Cleanup(func() { c.Close() })
	c.cfg.HelperSocket = "/fixture"
	c.SetSuspendResidueDisposer(func(_ context.Context, _ string, q hostruntime.SuspendResidueDisposalCommand, g executiongrant.Grant) (hostruntime.SuspendResidueDisposalResult, error) {
		x.disposes++
		if x.disposes == 1 {
			r, e := c.readSuspendDisposal(q.OperationID)
			x.intentDurableAtFirstDispose = e == nil && r != nil && r.Intent
		}
		if x.disposeErr != nil {
			return hostruntime.SuspendResidueDisposalResult{}, x.disposeErr
		}
		return hostruntime.SuspendResidueDisposalResult{Version: 1, Command: q, CommandSHA256: q.SHA256(), Removed: q.Observation.Residue, CompletedAt: time.Now().UTC()}, nil
	}, func(_ context.Context, _ string, q hostruntime.SuspendResidueDisposalCommand) (*hostruntime.SuspendResidueDisposalResult, bool, error) {
		x.lookups++
		return x.lookupFound, x.lookupFound != nil, nil
	})
	return c
}

// The node delivers the disposal: grant bound to the disposal, the intent
// durable before the helper call, one helper call, the receipt posted once;
// a later pass finds nothing pending.
func TestSuspendResidueDisposalDelivery(t *testing.T) {
	x := newSuspendDisposalHarness(t)
	c := x.client()
	if !c.suspendResidueDisposalAdvertised() {
		t.Fatal("capability not advertised")
	}
	if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil {
		t.Fatal(e)
	}
	if x.disposes != 1 || x.grants != 1 || x.completes != 1 || x.lookups != 0 || !x.intentDurableAtFirstDispose {
		t.Fatalf("disposes %d grants %d completes %d lookups %d intent %v", x.disposes, x.grants, x.completes, x.lookups, x.intentDurableAtFirstDispose)
	}
	// The acknowledged record is removed: the CP holds the receipt.
	if r, e := c.readSuspendDisposal(x.command.OperationID); e != nil || r != nil {
		t.Fatal("acknowledged record retained", e)
	}
	if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil || x.disposes != 1 || x.completes != 1 {
		t.Fatal("second pass", e)
	}
}

// A lost helper response: the next pass asks the helper's journal once and
// posts the receipt it finds, without a second helper call.
func TestSuspendResidueDisposalLostResponse(t *testing.T) {
	x := newSuspendDisposalHarness(t)
	c := x.client()
	x.disposeErr = errors.New("helper response lost")
	if e := c.ReconcileSuspendResidueDisposals(context.Background()); e == nil || x.disposes != 1 || x.completes != 0 {
		t.Fatal("first pass", e)
	}
	found := hostruntime.SuspendResidueDisposalResult{Version: 1, Command: x.command, CommandSHA256: x.command.SHA256(), Removed: x.command.Observation.Residue, CompletedAt: time.Now().UTC()}
	x.lookupFound, x.disposeErr = &found, nil
	if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil {
		t.Fatal("second pass", e)
	}
	if x.lookups != 1 || x.disposes != 1 || x.completes != 1 || x.completed == nil || !x.completed.CompletedAt.Equal(found.CompletedAt) {
		t.Fatalf("lookups %d disposes %d completes %d", x.lookups, x.disposes, x.completes)
	}
}

// A grant bound to anything but this disposal calls no helper and writes no
// intent; a control plane without the route is not an error.
func TestSuspendResidueDisposalGrantBinding(t *testing.T) {
	for name, mutate := range map[string]func(scope, hash, node, generation, operation *string){
		"abort scope":       func(scope, _, _, _, _ *string) { *scope = executiongrant.CheckpointSuspendAbortScope },
		"probe scope":       func(scope, _, _, _, _ *string) { *scope = executiongrant.CheckpointSuspendRecoveryProbeScope },
		"suspend operation": func(_, _, _, _, operation *string) { *operation = strings.Repeat("d", 32) },
		"other command":     func(_, hash, _, _, _ *string) { *hash = strings.Repeat("0", 64) },
		"other generation":  func(_, _, _, generation, _ *string) { *generation = strings.Repeat("e", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			x := newSuspendDisposalHarness(t)
			x.mutateGrant = mutate
			c := x.client()
			if e := c.ReconcileSuspendResidueDisposals(context.Background()); e == nil || x.disposes != 0 || x.completes != 0 {
				t.Fatal("foreign grant", e, x.disposes)
			}
			if r, e := c.readSuspendDisposal(x.command.OperationID); e != nil || r == nil || r.Intent {
				t.Fatal("intent written for a foreign grant", e)
			}
		})
	}
	t.Run("old control plane", func(t *testing.T) {
		x := newSuspendDisposalHarness(t)
		x.nextStatus = 404
		c := x.client()
		if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil || x.grants != 0 || x.disposes != 0 {
			t.Fatal(e)
		}
	})
	t.Run("not installed", func(t *testing.T) {
		x := newSuspendDisposalHarness(t)
		c := x.open()
		t.Cleanup(func() { c.Close() })
		c.cfg.HelperSocket = "/fixture"
		if c.suspendResidueDisposalAdvertised() {
			t.Fatal("advertised without the helper disposal")
		}
		if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil || x.nexts != 0 {
			t.Fatal("delivered without the helper disposal", e)
		}
	})
}

// Review (#989): the record bound limits retained work, not the node's
// lifetime number of disposals. With the directory full of acknowledged
// records, the next disposal is still delivered, and a pass prunes them.
func TestSuspendResidueDisposalBoundCountsRetainedWorkOnly(t *testing.T) {
	x := newSuspendDisposalHarness(t)
	c := x.client()
	for i := 0; i < suspendDisposalRecordLimit; i++ {
		done := x.command
		done.OperationID = fmt.Sprintf("%032x", i+1)
		if !done.Valid() {
			t.Fatal("fixture", i)
		}
		result := hostruntime.SuspendResidueDisposalResult{Version: 1, Command: done, CommandSHA256: done.SHA256(), Removed: done.Observation.Residue, CompletedAt: done.IssuedAt}
		if e := c.saveSuspendDisposal(suspendDisposalRecord{Version: 1, Command: done, Intent: true, Result: &result, Completed: true}); e != nil {
			t.Fatal("fixture record", i, e)
		}
	}
	if e := c.ReconcileSuspendResidueDisposals(context.Background()); e != nil || x.disposes != 1 || x.completes != 1 {
		t.Fatal("delivery with a full directory of acknowledged records", e, x.disposes, x.completes)
	}
	entries, e := os.ReadDir(filepath.Join(c.cfg.StateDirectory, suspendDisposalDirectory))
	if e != nil || len(entries) != 0 {
		t.Fatal("acknowledged records retained", len(entries), e)
	}
	// An unacknowledged record is never pruned.
	pending := suspendDisposalRecord{Version: 1, Command: x.command, Intent: true}
	if e = c.saveSuspendDisposal(pending); e != nil {
		t.Fatal(e)
	}
	if e = c.pruneCompletedSuspendDisposals(); e != nil {
		t.Fatal(e)
	}
	if r, e := c.readSuspendDisposal(x.command.OperationID); e != nil || r == nil || !r.Intent {
		t.Fatal("unacknowledged record pruned", e)
	}
}
