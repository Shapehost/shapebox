package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetainedDeletionDurableReceiptAndLostAcknowledgement(t *testing.T) {
	command := testAssignedCommand()
	deletion := strings.Repeat("b", 32)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	receipt := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: deletion, ProfileSHA256: strings.Repeat("c", 64), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	completion := machines.DeletionCompletion{MachineID: command.MachineID, OperationID: deletion, CreateOperationID: command.OperationID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ObservedState: "deleted", ResourcesReleased: true, CompletedAt: time.Now().UTC()}
	var grants, posts atomic.Int32
	var dir string
	open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/authorize-delete":
			grants.Add(1)
			g, e := signer.SignDelete(command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, deletion, time.Now())
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(machines.DeleteAuthorization{Grant: g, DeleteOperationID: deletion})
		case "/v1/nodes/commands/deleted":
			var in struct {
				Receipt hostruntime.DeleteReceipt `json:"receipt"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || !reflect.DeepEqual(in.Receipt, receipt) {
				t.Error("completion changed helper receipt")
			}
			raw, e := readCommandFile(filepath.Join(dir, "runtime-deletions", command.OperationID+".json"))
			var saved deletionState
			if e != nil || json.Unmarshal(raw, &saved) != nil || saved.Receipt == nil || !reflect.DeepEqual(*saved.Receipt, receipt) || saved.Completion != nil {
				t.Error("completion preceded durable root receipt", e)
			}
			if posts.Add(1) == 1 {
				http.Error(w, "lost acknowledgement", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": completion, "replayed": true})
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	dir = stateDir
	c := open()
	c.cfg.HelperSocket = "/fake/helper.sock"
	seedRuntimeInbox(t, c, command)
	helpers := 0
	c.SetRuntimeDelete(func(ctx context.Context, socket string, cmd machines.Command, g executiongrant.Grant, id string) (hostruntime.DeleteReceipt, error) {
		helpers++
		if executiongrant.VerifyDeleteFor(signer.PublicKey(), g, cmd.SHA256(), cmd.NodeID, cmd.NodeGeneration, cmd.OperationID, id, time.Now()) != nil {
			t.Fatal("invalid grant")
		}
		raw, e := readCommandFile(filepath.Join(dir, "runtime-deletions", command.OperationID+".json"))
		var saved deletionState
		if e != nil || json.Unmarshal(raw, &saved) != nil || saved.DeleteOperationID != deletion || saved.Receipt != nil {
			t.Fatal("helper preceded durable intent")
		}
		return receipt, nil
	})
	if _, e := c.DeliverRetainedDeletion(context.Background(), command.OperationID, command.SHA256(), deletion); e == nil {
		t.Fatal("lost acknowledgement ignored")
	}
	before := grants.Load()
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fake/helper.sock"
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		t.Error("deleted runtime looked up")
		return nil, errors.New("unexpected lookup")
	})
	if e := c.ReconcileRuntimes(context.Background()); e != nil {
		t.Fatal(e)
	}
	got, e := c.DeliverRetainedDeletion(context.Background(), command.OperationID, command.SHA256(), deletion)
	if e != nil || !reflect.DeepEqual(got, completion) {
		t.Fatal(got, e)
	}
	if helpers != 1 || posts.Load() != 2 || grants.Load() != before {
		t.Fatal("replay called helper or fetched fresh grant", helpers, posts.Load(), grants.Load())
	}
}

func TestRetainedStopReportsOriginalWithoutSignaling(t *testing.T) {
	q := testAssignedCommand()
	stop := strings.Repeat("b", 32)
	status := runtimeStatusFixture(q)
	status.State = "stopped"
	now := time.Now().UTC()
	status.StoppedAt = &now
	status.Evidence.CleanupVerified = true
	reports, completions, lookups := 0, 0, 0
	completion := machines.StopCompletion{MachineID: q.MachineID, OperationID: stop, CreateOperationID: q.OperationID, NodeID: q.NodeID, CommandSHA256: q.SHA256(), ObservedState: "stopped", ReservationsHeld: true, CompletedAt: now}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/desired":
			json.NewEncoder(w).Encode(machines.DesiredState{OperationID: q.OperationID, CommandSHA256: q.SHA256(), MachineID: q.MachineID, AssignmentID: q.AssignmentID, NodeID: q.NodeID, DesiredState: "stopped", StopOperationID: stop})
		case "/v1/nodes/commands/observe":
			reports++
			var in machines.RuntimeObservation
			json.NewDecoder(r.Body).Decode(&in)
			if !reflect.DeepEqual(in.Status, status) || in.Status.Shutdown != nil {
				t.Error("original stop changed")
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": reportReceipt(in, q)})
		case "/v1/nodes/commands/stopped":
			completions++
			var in machines.StopResult
			json.NewDecoder(r.Body).Decode(&in)
			if in.StopOperationID != stop || !reflect.DeepEqual(in.Status, status) {
				t.Error("wrong completion")
			}
			if completions == 1 {
				http.Error(w, "lost", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": completion})
		default:
			t.Error("normal mutation/poll invoked", r.URL.Path)
			http.Error(w, "forbidden", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	seedRuntimeInbox(t, c, q)
	lookup := func(context.Context, string, machines.Command) (*hostruntime.PersistentStatus, error) {
		lookups++
		return &status, nil
	}
	if _, err := c.ReconcileRetainedStop(context.Background(), q.OperationID, q.SHA256(), stop, lookup); err == nil {
		t.Fatal("lost acknowledgment accepted")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	if _, err := c.ReconcileRetainedStop(context.Background(), q.OperationID, q.SHA256(), stop, lookup); err != nil {
		t.Fatal(err)
	}
	if reports != 1 || lookups != 1 || completions != 2 {
		t.Fatal("receipt replay called helper or changed report", reports, lookups, completions)
	}
	if _, err := c.ReconcileRetainedStop(context.Background(), q.OperationID, q.SHA256(), strings.Repeat("f", 32), lookup); err == nil {
		t.Fatal("foreign stop accepted")
	}
}
