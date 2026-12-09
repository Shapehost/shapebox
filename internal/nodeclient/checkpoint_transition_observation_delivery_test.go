package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTransitionObservationDeliveryPersistsExactResult(t *testing.T) {
	for _, mode := range []string{"fresh", "wrong_scope", "wrong_selection", "lost_completion", "invalid_ack"} {
		t.Run(mode, func(t *testing.T) {
			q := transitiontest.Observation(time.Now().UTC())
			command := q.Resume.Command
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			reads, completions := 0, 0
			var durable *hostruntime.TransitionOwnershipObservationResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-ownership-observation-authorize":
					scope := executiongrant.CheckpointTransitionOwnershipObservationScope
					if mode == "wrong_scope" {
						scope = executiongrant.CheckpointTransitionTerminalScope
					}
					g, e := signer.SignCheckpoint(scope, q.SHA256(), command.Manifest.Source.NodeID, command.Identity.NodeGenerationSHA256, command.Identity.OperationID, q.IssuedAt, q.ExpiresAt)
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(map[string]any{"request": q, "grant": g})
				case "/v1/nodes/checkpoints/transition-ownership-observation-complete":
					completions++
					if mode == "lost_completion" && completions == 1 {
						http.Error(w, "lost reply", 500)
						return
					}
					var got hostruntime.TransitionOwnershipObservationResult
					if json.NewDecoder(r.Body).Decode(&got) != nil || durable == nil || !sameCheckpointJSON(got, *durable) {
						t.Error("observation changed")
					}
					hash := got.SHA256()
					if mode == "invalid_ack" {
						hash = strings.Repeat("f", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"challenge_id": q.ChallengeID, "result_sha256": hash, "replayed": completions > 1})
				default:
					t.Error("unexpected endpoint", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			client.SetCheckpointRuntime(CheckpointRuntime{TransitionObservation: func(_ context.Context, _ string, in hostruntime.TransitionOwnershipObservationRequest, _ executiongrant.Grant) (hostruntime.TransitionOwnershipObservationResult, error) {
				reads++
				records, e := client.readCheckpointInventoryMode(false, false)
				if e != nil {
					t.Error(e)
				}
				if !records["transition-observation-"+q.SHA256()].Intent {
					t.Error("request not journaled")
				}
				result := transitiontest.ObservationResult(in, signer, time.Now().UTC())
				durable = &result
				return result, nil
			}})
			hash := q.SHA256()
			if mode == "wrong_selection" {
				hash = strings.Repeat("f", 64)
			}
			e := client.DeliverTransitionRecovery(context.Background(), "transition-observation", q.ChallengeID, hash)
			if strings.HasPrefix(mode, "wrong_") {
				defer client.Close()
				if e == nil || reads != 0 || completions != 0 {
					t.Fatal("wrong authority reached observation", e, reads, completions)
				}
				return
			}
			if mode == "invalid_ack" {
				defer client.Close()
				if e == nil {
					t.Fatal("changed acknowledgement accepted")
				}
				records, err := client.readCheckpointInventoryMode(false, false)
				if err != nil || records["transition-observation-"+q.SHA256()].Completed {
					t.Fatal("bad acknowledgement marked complete", err)
				}
				return
			}
			if mode == "lost_completion" {
				if e == nil {
					t.Fatal("lost reply hidden")
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				e = client.DeliverTransitionRecovery(context.Background(), "transition-observation", q.ChallengeID, q.SHA256())
			}
			defer client.Close()
			if e != nil || reads != 1 {
				t.Fatal("observation repeated", e, reads)
			}
			records, e := client.readCheckpointInventoryMode(false, false)
			if e != nil || !records["transition-observation-"+q.SHA256()].Completed {
				t.Fatal("completion not durable", e)
			}
		})
	}
}
