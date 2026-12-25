package nodeclient

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestSnapshotFailedCaptureAllowsIndependentProgress(t *testing.T) {
	for _, scenario := range []string{"helper", "late-lookup", "late-authorize", "old-peer", "busy-source", "bad-grant", "bad-lookup", "bad-redirect", "bad-truncated-forbidden", "bad-truncated-grant", "late-unavailable", "independent-hard-stop"} {
		t.Run(scenario, func(t *testing.T) { snapshotIndependentProgress(t, scenario, false, false) })
	}
}

func TestSnapshotDeletionIndependentProgress(t *testing.T) {
	for name, actions := range map[string][2]bool{
		"delete then capture": {true, false},
		"capture then delete": {false, true},
		"delete then delete":  {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, scenario := range []string{"helper", "late-lookup", "late-authorize", "old-peer", "busy-source", "bad-grant", "independent-hard-stop"} {
				t.Run(scenario, func(t *testing.T) { snapshotIndependentProgress(t, scenario, actions[0], actions[1]) })
			}
		})
	}
}

func snapshotIndependentProgress(t *testing.T, scenario string, firstDelete, secondDelete bool) {
	var hints atomic.Int32
	first, original := nodeSnapshotFixture()
	second, result := nodeSnapshotFixture()
	second.SourceMachineID = strings.Repeat("e", 32)
	second.OperationID = strings.Repeat("d", 32)
	second.SnapshotID = strings.Repeat("f", 32)
	result.Manifest.Command = second
	result.CommandSHA256 = second.SHA256()
	result.OperationID = second.OperationID
	result.SnapshotID = second.SnapshotID
	result.ManifestSHA256 = result.Manifest.SHA256()
	if firstDelete {
		first.Action = "delete"
		first.OperationID = strings.Repeat("1", 32)
		first.IssuedAt = original.Manifest.CreatedAt.Add(time.Millisecond)
		first.SnapshotManifestSHA256 = original.ManifestSHA256
	}
	if secondDelete {
		second.Action = "delete"
		second.OperationID = strings.Repeat("2", 32)
		second.IssuedAt = result.Manifest.CreatedAt.Add(time.Millisecond)
		second.SnapshotManifestSHA256 = result.ManifestSHA256
		result.OperationID = second.OperationID
		result.CommandSHA256 = second.SHA256()
		result.State = "deleted"
	}
	scope := func(id string) string {
		if (id == first.OperationID && firstDelete) || (id == second.OperationID && secondDelete) {
			return executiongrant.SnapshotDeleteScope
		}
		return executiongrant.SnapshotCreateScope
	}
	if !first.Valid() || first.SourceMachineID == second.SourceMachineID || result.ValidateFor(second) != nil {
		t.Fatal("bad fixture")
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/snapshots/next":
			var in struct {
				Busy []string `json:"busy_source_machine_ids"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			cmd := first
			if len(in.Busy) > 0 {
				if len(in.Busy) != 1 || in.Busy[0] != first.SourceMachineID {
					t.Error("wrong deferred source")
				}
				if hints.Add(1) == 1 {
					switch scenario {
					case "old-peer":
						http.Error(w, "unsupported", 400)
						return
					case "late-lookup", "late-authorize", "late-unavailable":
						json.NewEncoder(w).Encode(map[string]any{"operation": nil})
						return
					case "busy-source": // Refuse the reply independently of the server filter.
					default:
						cmd = second
					}
				} else {
					cmd = second
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"operation": machines.SnapshotOperation{OperationID: cmd.OperationID, SnapshotID: cmd.SnapshotID, NodeID: cmd.SourceNodeID, Action: cmd.Action, Command: cmd, CommandSHA256: cmd.SHA256(), RequestedAt: cmd.IssuedAt}})
		case "/v1/nodes/snapshots/authorize":
			var in struct {
				ID   string `json:"operation_id"`
				Hash string `json:"command_sha256"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			switch scenario {
			case "independent-hard-stop":
				if in.ID == second.OperationID {
					w.Write([]byte("{"))
					return
				}
			case "bad-redirect":
				http.Redirect(w, r, "/other", http.StatusFound)
				return
			case "bad-truncated-forbidden", "bad-truncated-grant":
				w.Header().Set("Content-Length", "200")
				if scenario == "bad-truncated-forbidden" {
					w.WriteHeader(http.StatusForbidden)
				}
				w.Write([]byte("{"))
				return
			case "late-unavailable":
				if in.ID == first.OperationID && hints.Load() > 0 {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
			case "bad-grant":
				w.Write([]byte("{"))
				return
			}
			if scenario == "late-authorize" && in.ID == first.OperationID && hints.Load() > 0 {
				http.Error(w, "generation changed", 409)
				return
			}
			grant, err := signer.SignSnapshot(scope(in.ID), in.Hash, first.SourceNodeID, first.SourceNodeGenerationSHA256, in.ID, time.Now().UTC())
			if err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(machines.SnapshotAuthorization{Grant: grant})
		case "/v1/nodes/snapshots/complete":
			var receipt hostruntime.SnapshotResult
			if json.NewDecoder(r.Body).Decode(&receipt) != nil || receipt.ValidateFor(second) != nil {
				t.Error("wrong completion")
			}
			json.NewEncoder(w).Encode(map[string]any{"completion": machines.SnapshotCompletion{OperationID: second.OperationID, SnapshotID: second.SnapshotID, CommandSHA256: second.SHA256(), ManifestSHA256: result.ManifestSHA256, State: result.State, DiskReservationHeld: !secondDelete, CompletedAt: time.Now().UTC()}})
		default:
			t.Error(r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/unused-test-helper"
	c.SetRuntimeSnapshotLookup(func(_ context.Context, _ string, cmd hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
		if scenario == "bad-lookup" {
			return hostruntime.SnapshotResult{}, true, nil
		}
		if scenario == "late-lookup" && cmd.OperationID == first.OperationID && hints.Load() > 0 {
			return hostruntime.SnapshotResult{}, false, hostruntime.ErrSnapshotUnavailable
		}
		return hostruntime.SnapshotResult{}, false, nil
	})
	var attempts []string
	c.SetRuntimeSnapshot(func(_ context.Context, _ string, cmd hostruntime.SnapshotCommand, g executiongrant.Grant) (hostruntime.SnapshotResult, error) {
		if err := executiongrant.VerifySnapshotFor(signer.PublicKey(), g, scope(cmd.OperationID), cmd.SHA256(), cmd.SourceNodeID, cmd.SourceNodeGenerationSHA256, cmd.OperationID, time.Now()); err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, cmd.OperationID)
		if cmd.SHA256() == second.SHA256() {
			return result, nil
		}
		if cmd.SHA256() != first.SHA256() {
			t.Fatal("first intent changed")
		}
		return hostruntime.SnapshotResult{}, hostruntime.ErrSnapshotUnavailable
	})
	ctx := context.Background()
	if c.ReconcileSnapshots(ctx) == nil {
		t.Fatal("lost reply treated as success")
	}
	if strings.HasPrefix(scenario, "bad-") {
		if c.ReconcileSnapshots(ctx) == nil || hints.Load() != 0 || len(attempts) != 0 {
			t.Fatal("invalid reply allowed independent dispatch")
		}
		return
	}
	if scenario == "independent-hard-stop" {
		for range 3 {
			if c.ReconcileSnapshots(ctx) == nil || hints.Load() != 1 || len(attempts) != 1 {
				t.Fatal("malformed independent grant did not stop dispatch")
			}
		}
		return
	}
	if scenario != "helper" {
		err := c.ReconcileSnapshots(ctx)
		if (scenario == "old-peer" || scenario == "busy-source") != (err != nil) {
			t.Fatal("unexpected first hint result", err)
		}
		if c.ReconcileSnapshots(ctx) == nil {
			t.Fatal("missing failed retry before late arrival")
		}
	}
	if err := c.ReconcileSnapshots(ctx); err != nil {
		t.Fatalf("independent operation blocked: %v", err)
	}
	if c.ReconcileSnapshots(ctx) == nil {
		t.Fatal("original intent never retried")
	}
	want := []string{first.OperationID, second.OperationID, first.OperationID}
	switch scenario {
	case "late-authorize", "late-lookup", "late-unavailable":
		want = want[:2]
	case "old-peer", "busy-source":
		want = append([]string{first.OperationID}, want...)
	}
	if !slices.Equal(attempts, want) {
		t.Fatal("unexpected attempts", attempts, want)
	}
	inbox, err := c.readSnapshots(ctx)
	if err != nil || len(inbox) != 2 || !inbox[first.OperationID].Intent || inbox[first.OperationID].Result != nil || inbox[second.OperationID].Completion == nil {
		t.Fatal("unexpected retained state", err)
	}
}

// The retry cursor and independent poll hint are lost on restart. Both
// outstanding sources must still be excluded while a third makes progress.
func TestSnapshotRestartRotatesTwoFailedCaptures(t *testing.T) {
	a, _ := nodeSnapshotFixture()
	b, _ := nodeSnapshotFixture()
	b.OperationID, b.SnapshotID, b.SourceMachineID = strings.Repeat("d", 32), strings.Repeat("e", 32), strings.Repeat("f", 32)
	capture, result := nodeSnapshotFixture()
	capture.OperationID, capture.SnapshotID, capture.SourceMachineID = strings.Repeat("7", 32), strings.Repeat("8", 32), strings.Repeat("9", 32)
	result.Manifest.Command = capture
	result.CommandSHA256, result.ManifestSHA256 = capture.SHA256(), result.Manifest.SHA256()
	result.OperationID, result.SnapshotID = capture.OperationID, capture.SnapshotID
	if !a.Valid() || !b.Valid() || result.ValidateFor(capture) != nil {
		t.Fatal("bad capture fixture")
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	queue := []hostruntime.SnapshotCommand{a, b, capture}
	var polls atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/snapshots/next":
			var in struct {
				Busy []string `json:"busy_source_machine_ids"`
			}
			i := int(polls.Add(1)) - 1
			if i >= len(queue) || json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("unexpected poll")
				http.Error(w, "unexpected poll", 400)
				return
			}
			slices.Sort(in.Busy)
			if !slices.Equal(in.Busy, []string{a.SourceMachineID, b.SourceMachineID}[:i]) {
				t.Errorf("poll %d excluded the wrong sources: %v", i, in.Busy)
			}
			cmd := queue[i]
			json.NewEncoder(w).Encode(map[string]any{"operation": machines.SnapshotOperation{
				OperationID: cmd.OperationID, SnapshotID: cmd.SnapshotID, NodeID: cmd.SourceNodeID,
				Action: cmd.Action, Command: cmd, CommandSHA256: cmd.SHA256(), RequestedAt: cmd.IssuedAt,
			}})
		case "/v1/nodes/snapshots/authorize":
			var in struct {
				ID   string `json:"operation_id"`
				Hash string `json:"command_sha256"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("malformed authorization request")
				return
			}
			grant, err := signer.SignSnapshot(executiongrant.SnapshotCreateScope, in.Hash, a.SourceNodeID, a.SourceNodeGenerationSHA256, in.ID, time.Now().UTC())
			if err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(machines.SnapshotAuthorization{Grant: grant})
		case "/v1/nodes/snapshots/complete":
			var got hostruntime.SnapshotResult
			if json.NewDecoder(r.Body).Decode(&got) != nil || got.ValidateFor(capture) != nil {
				t.Error("unexpected completion")
			}
			json.NewEncoder(w).Encode(map[string]any{"completion": machines.SnapshotCompletion{
				OperationID: capture.OperationID, SnapshotID: capture.SnapshotID, CommandSHA256: capture.SHA256(),
				ManifestSHA256: result.ManifestSHA256, State: result.State, DiskReservationHeld: true, CompletedAt: time.Now().UTC(),
			}})
		default:
			t.Error(r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	var attempts []string
	start := func() *Client {
		client := open()
		client.cfg.HelperSocket = "/unused-test-helper"
		client.SetRuntimeSnapshotLookup(func(context.Context, string, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
			return hostruntime.SnapshotResult{}, false, nil
		})
		client.SetRuntimeSnapshot(func(_ context.Context, _ string, cmd hostruntime.SnapshotCommand, grant executiongrant.Grant) (hostruntime.SnapshotResult, error) {
			if err := executiongrant.VerifySnapshotFor(signer.PublicKey(), grant, executiongrant.SnapshotCreateScope, cmd.SHA256(), cmd.SourceNodeID, cmd.SourceNodeGenerationSHA256, cmd.OperationID, time.Now()); err != nil {
				t.Fatal(err)
			}
			attempts = append(attempts, cmd.SHA256())
			if cmd.SHA256() == capture.SHA256() {
				return result, nil
			}
			return hostruntime.SnapshotResult{}, hostruntime.ErrSnapshotUnavailable
		})
		return client
	}
	ctx := t.Context()
	client := start()
	defer func() { client.Close() }()
	for i, cmd := range []hostruntime.SnapshotCommand{a, b, a, capture, b} {
		if i == 2 {
			client.Close()
			client = start()
		}
		err := client.ReconcileSnapshots(ctx)
		if cmd.OperationID == capture.OperationID {
			if err != nil {
				t.Fatal(err)
			}
		} else if err != hostruntime.ErrSnapshotUnavailable {
			t.Fatalf("step %d expected deferred capture, got %v", i, err)
		}
		if len(attempts) != i+1 || attempts[i] != cmd.SHA256() {
			t.Fatalf("step %d lost retry order or changed an intent: %v", i, attempts)
		}
	}
	inbox, err := client.readSnapshots(ctx)
	if err != nil || len(inbox) != 3 || inbox[capture.OperationID].Completion == nil {
		t.Fatal("independent capture did not complete", err)
	}
	for _, cmd := range queue[:2] {
		s := inbox[cmd.OperationID]
		if !s.Intent || s.CommandSHA256 != cmd.SHA256() || s.Result != nil || s.Completion != nil {
			t.Fatal("failed capture intent changed", cmd.OperationID)
		}
	}
}
