package nodeclient

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestDamageRecoveryDispatch(t *testing.T) {
	for _, kind := range []string{"valid", "lost", "changed", "unmanaged", "stop", "late_stop", "held", "foreign"} {
		t.Run(kind, func(t *testing.T) {
			r := damageStopFixture(t)
			cmd := r.Command
			id := cmd.Candidate.Identity
			hash := cmd.SHA256()
			var grants, polls atomic.Int32
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			var active atomic.Pointer[Client]
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				var in map[string]string
				if json.NewDecoder(q.Body).Decode(&in) != nil {
					t.Error("body")
					return
				}
				switch q.URL.Path {
				case "/v1/nodes/checkpoints/damage-recovery-next":
					polls.Add(1)
					d := machines.DamageRecoveryDelivery{OperationID: id.OperationID, Command: &cmd}
					if kind == "held" {
						d.Command = nil
					}
					if kind == "foreign" {
						d.OperationID = id.AssignmentID
					}
					json.NewEncoder(w).Encode(map[string]any{"recovery": d})
				case "/v1/nodes/checkpoints/damage-recovery-authorize":
					grants.Add(1)
					if kind == "late_stop" {
						c := active.Load()
						c.lifecycleMu.Lock()
						c.queueDamageStopLocked(damageStopHint{operation: id.OperationID})
						c.lifecycleMu.Unlock()
					}
					now := time.Now().UTC()
					g, e := signer.SignDamageRecovery(hash, commandTestNode, id.NodeGenerationSHA256, id.OperationID, in["damage_challenge"], now, now.Add(20*time.Second))
					if e != nil {
						t.Error(e)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": g})
				default:
					t.Error("unexpected request", q.URL.Path)
				}
			}))
			c := open()
			c.cfg.HelperSocket = "fixture"
			calls, manages := 0, 0
			manage := func(ctx context.Context, socket, node string, ref hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error) {
				manages++
				if !ref.Matches(r, node) || socket != "fixture" {
					t.Fatal("unbound handoff")
				}
				if kind == "unmanaged" {
					return hostruntime.CheckpointDamageRecoveryResult{}, hostruntime.ErrRecoveryRequired
				}
				got := r
				if kind == "changed" {
					got.CompletedAt = got.CompletedAt.Add(time.Second)
				}
				return got, nil
			}
			c.SetRuntimeDamageStartup(manage)
			active.Store(c)
			helper := func(ctx context.Context, socket, node string, input hostruntime.CheckpointDamageRecoveryCommand, sign func(context.Context, string, string, string) (executiongrant.Grant, error)) (hostruntime.CheckpointDamageRecoveryResult, error) {
				calls++
				if socket != "fixture" || node != commandTestNode || input.SHA256() != hash || !c.lifecycleMu.TryLock() {
					t.Fatal("helper blocked lifecycle or lost binding")
				}
				if kind == "stop" {
					c.queueDamageStopLocked(damageStopHint{operation: id.OperationID})
				}
				c.lifecycleMu.Unlock()
				g, e := sign(ctx, id.OperationID, hash, "boot:"+strings.Repeat("a", 32))
				if e != nil {
					return hostruntime.CheckpointDamageRecoveryResult{}, e
				}
				if cmd.VerifyGrant(signer.PublicKey(), node, id.NodeGenerationSHA256, g, time.Now()) != nil {
					t.Fatal("grant")
				}
				if kind == "lost" {
					return hostruntime.CheckpointDamageRecoveryResult{}, hostruntime.ErrRecoveryRequired
				}
				return r, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = c.dispatchDamageRecovery(ctx, helper)
			cursor := c.damageRecoveryCursor
			c.Close()
			reopened := open()
			defer reopened.Close()
			reopened.cfg.HelperSocket = "fixture"
			reopened.SetRuntimeDamageStartup(manage)
			if kind == "valid" {
				if e := reopened.dispatchDamageRecovery(ctx, helper); e != nil {
					t.Fatal(e)
				}
			}
			out, e := reopened.readStartupInventoryLocked(damageStartupOutbox)
			if e != nil {
				t.Fatal(e)
			}
			accepted, e := reopened.readDamageStartupsLocked()
			if e != nil || len(accepted) != 0 {
				t.Fatal("accepted before receipt", e)
			}
			wantCalls, wantGrants, wantManage, wantPolls := 1, 1, 1, 1
			switch kind {
			case "held", "foreign":
				wantCalls, wantGrants, wantManage = 0, 0, 0
			case "stop":
				wantGrants, wantManage = 0, 0
			case "late_stop", "lost":
				wantManage = 0
			case "valid":
				wantPolls = 2
			}
			if (err == nil) != (kind == "held" || kind == "valid") || cursor == "" || calls != wantCalls || int(grants.Load()) != wantGrants || manages != wantManage || int(polls.Load()) != wantPolls {
				t.Fatal(kind, err, cursor, calls, grants.Load(), manages, polls.Load())
			}
			if kind == "valid" {
				if out[id.OperationID].SHA256() != r.SHA256() {
					t.Fatal("lost startup")
				}
			} else if len(out) != 0 {
				t.Fatal("queued uncertain startup")
			}
		})
	}
}
