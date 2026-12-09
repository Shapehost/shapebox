package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecRetirementLostAckPreservesDurableProof(t *testing.T) {
	for _, mode := range []string{"valid", "valid_full", "valid_changed_complete", "missing", "duplicate", "hash", "received_at"} {
		t.Run(mode, func(t *testing.T) {
			command := nodeExecCommand()
			command.RequestWindowUnix = time.Now().Add(-time.Hour).Unix()
			command.IssuedAt = time.Unix(command.RequestWindowUnix, 0).UTC()
			command.ExpiresAt = command.IssuedAt.Add(5 * time.Minute)
			result := nodeExecResult(command)
			completion := nodeExecReceipt(command, result)
			hash, _ := command.SHA256()
			batch := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: command.StartOperationID, NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: time.Now().Add(-30 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{{ExecID: command.ExecID, CommandSHA256: hash, StartOperationID: command.StartOperationID, RequestWindowUnix: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, ResultSHA256: completion.ResultSHA256, Status: "completed"}}}
			digest, _ := batch.SHA256()
			receipt := guestexec.RetirementReceipt{RetiredCount: uint64(len(batch.Entries)), Version: 1, RetirementID: batch.RetirementID, OwnerOperationID: batch.OwnerOperationID, CommandSHA256: digest, Sequence: 1, RejectThroughUnix: batch.RejectThroughUnix, CompletedAt: time.Now().UTC()}
			completions := []machines.ExecCompletion{completion}
			switch mode {
			case "missing":
				completions = nil
			case "duplicate":
				completions = append(completions, completion)
			case "hash":
				completions[0].ResultSHA256 = strings.Repeat("f", 64)
			case "received_at":
				completions[0].ReceivedAt = time.Time{}
			}
			acks, helpers := 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/exec/retirement-next":
					json.NewEncoder(w).Encode(map[string]any{"retirement": machines.ExecRetirement{Completions: completions, Command: batch}})
				case "/v1/nodes/exec/retirement-authorize":
					json.NewEncoder(w).Encode(executiongrant.Grant{})
				case "/v1/nodes/exec/retirement-complete":
					if mode == "valid_changed_complete" {
						completions[0].ReceivedAt = completions[0].ReceivedAt.Add(time.Second)
					}
					json.NewEncoder(w).Encode(machines.ExecRetirement{Completions: completions, Command: batch, Receipt: &receipt})
				case "/v1/nodes/exec/retirement-ack":
					acks++
					if acks == 1 {
						http.Error(w, "lost", 500)
						return
					}
					json.NewEncoder(w).Encode(machines.ExecRetirement{Completions: completions, Command: batch, Receipt: &receipt, Acknowledged: true})
				default:
					t.Error("unexpected path", r.URL.Path)
					http.Error(w, "bad", 400)
				}
			}))
			c := open()
			defer c.Close()
			c.state.NodeID = command.NodeID
			c.SetRuntimeExecRetirement(func(context.Context, string, guestexec.RetirementCommand, executiongrant.Grant) (guestexec.RetirementReceipt, error) {
				helpers++
				if helpers == 1 {
					return guestexec.RetirementReceipt{}, errors.New("owned helper interruption")
				}
				return receipt, nil
			})
			state := execState{Version: 1, ID: command.ExecID, Hash: hash, Window: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Retired: true, Collectible: false, Completion: nil, ResultHash: completion.ResultSHA256}
			if mode == "valid_full" {
				state.Retired = false
				state.Command = &command
				state.Result = &result
			}
			if e := c.saveExec(state); e != nil {
				t.Fatal(e)
			}
			if e := c.flushExecRetirement(context.Background()); e == nil {
				t.Fatal("helper interruption accepted")
			}
			if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "guest-execs", command.ExecID+".json")); e != nil {
				t.Fatal("helper failure collected inbox", e)
			}
			if acks != 0 {
				t.Fatal("helper failure reached ACK")
			}
			if !strings.HasPrefix(mode, "valid") {
				if helpers != 0 {
					t.Fatal("invalid completion envelope reached helper")
				}
				return
			}
			recovered, err := c.readExecs()
			if err != nil || recovered[command.ExecID].Completion == nil || *recovered[command.ExecID].Completion != completion || !recovered[command.ExecID].Collectible {
				t.Fatal("lost completion not durably recovered before helper", err)
			}

			if e := c.flushExecRetirement(context.Background()); e == nil {
				t.Fatal("lostACK accepted")
			}
			if mode == "valid_changed_complete" {
				if acks != 0 {
					t.Fatal("altered completion reached ACK")
				}
				if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "guest-execs", command.ExecID+".json")); e != nil {
					t.Fatal("altered completion collected inbox", e)
				}
				return
			}
			if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "exec-retirement.json")); e != nil {
				t.Fatal("durable proof absent", e)
			}
			if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "guest-execs", command.ExecID+".json")); !os.IsNotExist(e) {
				t.Fatal("acknowledged helper entry not collected", e)
			}
			if e := c.flushExecRetirement(context.Background()); e != nil {
				t.Fatal(e)
			}
			if helpers != 2 || acks != 2 {
				t.Fatal("helper repeated after durable receipt", helpers, acks)
			}
			if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "exec-retirement.json")); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("completed local batch retained", e)
			}
			floor, e := c.execRejectionFloor()
			if e != nil || floor < batch.RejectThroughUnix {
				t.Fatal("replayfloor absent", floor, e)
			}
		})
	}
}
