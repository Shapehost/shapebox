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

func TestDeletionDurableReceiptAndLostAcknowledgement(t *testing.T) {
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
	if _, e := c.DeleteRuntime(context.Background(), command.OperationID); e == nil {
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
	got, e := c.DeleteRuntime(context.Background(), command.OperationID)
	if e != nil || !reflect.DeepEqual(got, completion) {
		t.Fatal(got, e)
	}
	if helpers != 1 || posts.Load() != 2 || grants.Load() != before {
		t.Fatal("replay called helper or fetched fresh grant", helpers, posts.Load(), grants.Load())
	}
}
func TestDeletedObservationReceiptRequiresReleasedReservations(t *testing.T) {
	command := testAssignedCommand()
	in := machines.RuntimeObservation{ReportKey: strings.Repeat("a", 32), OperationID: command.OperationID, CommandSHA256: command.SHA256(), Status: runtimeStatusFixture(command)}
	r := reportReceipt(in, command)
	r.ObservedState = "deleted"
	r.ReservationsHeld = false
	r.Applied = false
	if !validReportReceipt(r, in, command) {
		t.Fatal("terminal acknowledgement rejected")
	}
	r.ObservedState = "stopped"
	if validReportReceipt(r, in, command) {
		t.Fatal("released stopped reservation accepted")
	}
	r.ObservedState = "deleted"
	r.ReservationsHeld = true
	if validReportReceipt(r, in, command) {
		t.Fatal("held deleted reservation accepted")
	}
}
func TestDeletionLostHelperResponseRetainsIntent(t *testing.T) {
	command := testAssignedCommand()
	deletion := strings.Repeat("b", 32)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	var denied atomic.Bool
	var grants atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/authorize-delete" {
			t.Error("unexpected completion after lost helper response")
			http.Error(w, "bad", 500)
			return
		}
		grants.Add(1)
		if denied.Load() {
			http.Error(w, "denied", 403)
			return
		}
		g, _ := signer.SignDelete(command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, deletion, time.Now())
		json.NewEncoder(w).Encode(machines.DeleteAuthorization{Grant: g, DeleteOperationID: deletion})
	}))
	c := open()
	c.cfg.HelperSocket = "/fake/helper.sock"
	seedRuntimeInbox(t, c, command)
	helpers := 0
	callback := func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error) {
		helpers++
		return hostruntime.DeleteReceipt{}, errors.New("lost helper response")
	}
	c.SetRuntimeDelete(callback)
	if _, e := c.DeleteRuntime(context.Background(), command.OperationID); e == nil {
		t.Fatal("lost helper response ignored")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fake/helper.sock"
	c.SetRuntimeDelete(callback)
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		t.Fatal("lookup before intent recovery")
		return nil, nil
	})
	records, e := c.readDeletions(map[string]machines.Command{command.OperationID: command})
	if e != nil || len(records) != 1 || records[command.OperationID].Receipt != nil {
		t.Fatal("intent lost", records, e)
	}
	denied.Store(true)
	before := grants.Load()
	if e = c.ReconcileRuntimes(context.Background()); e == nil || helpers != 1 || grants.Load() != before+1 {
		t.Fatal("helper retried without fresh authority", e, helpers)
	}
	denied.Store(false)
	if e = c.ReconcileRuntimes(context.Background()); e == nil || helpers != 2 {
		t.Fatal("durable intent was not retried", e, helpers)
	}
}
