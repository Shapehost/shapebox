package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// TestTransitionResumeCanceledDiscardsUnauthorizedJournal: after the CP
// cancels an admitted transition (G18), the node's launch endpoints answer
// the exact command with the typed 409 reason transition_canceled. A local
// delivery record that holds no authority, intent or result is discarded and
// the delivery fails with ErrTransitionCanceled; an untyped conflict keeps it;
// a record holding authority is never discarded.
func TestTransitionResumeCanceledDiscardsUnauthorizedJournal(t *testing.T) {
	canceledBody := `{"error":"conflict","reason":"` + machines.TransitionCanceled + `"}`
	for _, mode := range []string{"select", "prepare", "authorize", "lookup_after_lost_authorize", "untyped", "other_reason", "with_authority"} {
		t.Run(mode, func(t *testing.T) {
			command, _ := transitionNodeCommand(t)
			q := *command.CheckpointTransition
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			canceled := false
			prepares, executes := 0, 0
			refuse := func(w http.ResponseWriter, body string) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				w.Write([]byte(body))
			}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				send := func(v any) { json.NewEncoder(w).Encode(v) }
				if canceled && r.URL.Path != "/v1/nodes/checkpoints/transition-resume-select" || mode == "select" {
					refuse(w, canceledBody)
					return
				}
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-resume-select":
					if canceled {
						refuse(w, canceledBody)
						return
					}
					send(map[string]any{"checkpoint": machines.TransitionOperation{CheckpointID: q.Manifest.CheckpointID, Command: command}})
				case "/v1/nodes/checkpoints/transition-resume-prepare-authorize":
					if mode == "prepare" {
						refuse(w, canceledBody)
						return
					}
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
					switch mode {
					case "authorize":
						refuse(w, canceledBody)
					case "untyped":
						refuse(w, `{"error":"conflict"}`)
					case "other_reason":
						refuse(w, `{"error":"conflict","reason":"transition_launch_authorized"}`)
					case "lookup_after_lost_authorize":
						// The reply is lost; the CP then cancels (no row was written).
						canceled = true
						http.Error(w, "lost", 503)
					case "with_authority":
						// An expired grant is retained as authority for recovery.
						var execution hostruntime.TransitionResumeExecution
						if json.NewDecoder(r.Body).Decode(&execution) != nil {
							t.Error("execution decode")
						}
						now := time.Now().UTC().Add(-31 * time.Second)
						g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, now.Add(30*time.Second))
						if e != nil {
							t.Error(e)
						}
						send(map[string]any{"grant": g})
					}
				default:
					t.Error("unexpected endpoint", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			runtime := CheckpointRuntime{TransitionResumePrepare: func(_ context.Context, _ string, request hostruntime.TransitionResumePreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionResumePreparation, error) {
				prepares++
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
			records := func() map[string]checkpointState {
				t.Helper()
				r, e := client.readCheckpointInventoryMode(false, false)
				if e != nil {
					t.Fatal(e)
				}
				return r
			}
			err := client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, command.SHA256())
			if mode == "lookup_after_lost_authorize" {
				if err == nil || errors.Is(err, ErrTransitionCanceled) || len(records()) != 1 {
					t.Fatal("lost authorization reply", err)
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				client.SetCheckpointRuntime(runtime)
				err = client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, command.SHA256())
			}
			if executes != 0 {
				t.Fatal("canceled transition launched")
			}
			switch mode {
			case "untyped", "other_reason":
				if err == nil || errors.Is(err, ErrTransitionCanceled) || len(records()) != 1 {
					t.Fatal("untyped conflict discarded the journal", err)
				}
				// The discard is scoped to the exact canceled checkpoint and
				// command: another checkpoint's or another command's record
				// without authority (for example one whose authorization reply
				// was lost while its grant row exists) is never touched.
				for _, s := range records() {
					other := s
					other.CheckpointID = strings.Repeat("f", 32)
					if e := client.discardCanceledTransitionJournal(other); e != nil {
						t.Fatal(e)
					}
					other = s
					other.SHA256 = strings.Repeat("f", 64)
					if e := client.discardCanceledTransitionJournal(other); e != nil {
						t.Fatal(e)
					}
					if len(records()) != 1 {
						t.Fatal("discard reached another checkpoint's or command's record")
					}
					if e := client.discardCanceledTransitionJournal(s); e != nil || len(records()) != 0 {
						t.Fatal("exact record without authority not discarded", e)
					}
				}
				return
			case "with_authority":
				if err == nil || errors.Is(err, ErrTransitionCanceled) {
					t.Fatal("expired authority", err)
				}
				held := records()
				if len(held) != 1 {
					t.Fatal("authority record missing")
				}
				for _, s := range held {
					if s.TransitionResume.Authority == nil {
						t.Fatal("authority not retained")
					}
					if e := client.discardCanceledTransitionJournal(s); e != nil {
						t.Fatal(e)
					}
				}
				if len(records()) != 1 {
					t.Fatal("a record holding authority was discarded")
				}
				return
			}
			if !errors.Is(err, ErrTransitionCanceled) {
				t.Fatal("want ErrTransitionCanceled", err)
			}
			if n := len(records()); n != 0 {
				t.Fatal("canceled journal retained", n)
			}
			if mode == "select" && prepares != 0 {
				t.Fatal("prepared a canceled selection")
			}
		})
	}
}
