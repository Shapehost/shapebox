package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimeRequiresReceiptAndFreshAuthorization(t *testing.T) {
	command := testAssignedCommand()
	var calls atomic.Int32
	var denied atomic.Bool
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/authorize-start" {
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "bad", 500)
			return
		}
		calls.Add(1)
		if denied.Load() {
			http.Error(w, "denied", 403)
			return
		}
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil || in["operation_id"] != command.OperationID || in["command_sha256"] != command.SHA256() {
			t.Error("incorrect grant request binding")
		}
		g, e := signer.Sign(command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, time.Now())
		if e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(g)
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fake/helper.sock"
	starts, inspects, stops := 0, 0, 0
	status := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: command.OperationID, CommandSHA256: command.SHA256()}
	c.SetRuntimeHelpers(func(_ context.Context, socket string, cmd machines.Command, g executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		starts++
		if calls.Load() != int32(starts) || socket != c.cfg.HelperSocket || executiongrant.VerifyFor(signer.PublicKey(), g, cmd.SHA256(), cmd.NodeID, cmd.NodeGeneration, cmd.OperationID, time.Now()) != nil {
			t.Fatal("helper preceded fresh grant or binding mismatch")
		}
		return status, nil
	}, func(_ context.Context, _ string, id string) (hostruntime.PersistentStatus, error) {
		inspects++
		if id != command.OperationID {
			t.Fatal(id)
		}
		return status, nil
	}, func(_ context.Context, _ string, id string) (hostruntime.PersistentStatus, error) {
		stops++
		if id != command.OperationID {
			t.Fatal(id)
		}
		return status, nil
	})
	ctx := context.Background()
	if _, e = c.RuntimeCommand(ctx, command.OperationID, "start"); e == nil || calls.Load() != 0 || starts != 0 {
		t.Fatal("missing inbox authorized", e)
	}
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	if e = c.ensureCommandInbox(dir); e != nil {
		t.Fatal(e)
	}
	raw, e := canonicalCommand(command)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeCommandImmutable(dir, command.OperationID+".command.json", raw); e != nil {
		t.Fatal(e)
	}
	if _, e = c.RuntimeCommand(ctx, command.OperationID, "start"); e == nil || calls.Load() != 0 {
		t.Fatal("missing receipt authorized", e)
	}
	receipt := machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
	raw, _ = json.Marshal(receipt)
	if e = writeCommandImmutable(dir, command.OperationID+".receipt.json", raw); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = c.RuntimeCommand(ctx, command.OperationID, "start"); e != nil {
			t.Fatal(e)
		}
	}
	denied.Store(true)
	if _, e = c.RuntimeCommand(ctx, command.OperationID, "start"); e == nil || starts != 2 {
		t.Fatal("denied authorization launched", e, starts)
	}
	before := calls.Load()
	for _, action := range []string{"inspect", "stop"} {
		if _, e = c.RuntimeCommand(ctx, command.OperationID, action); e != nil {
			t.Fatal(e)
		}
	}
	if calls.Load() != before || inspects != 1 || stops != 1 {
		t.Fatal("cleanup required fresh authority")
	}
	status.CommandSHA256 = "wrong"
	if _, e = c.RuntimeCommand(ctx, command.OperationID, "inspect"); e == nil {
		t.Fatal("foreign observation accepted")
	}
}
