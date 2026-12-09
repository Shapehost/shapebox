package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// CKP-10 slice S1: a refusal probe the helper could not answer is followed by
// one read-only damage diagnosis: an exact CP challenge and grant, the
// helper's diagnosis, and its report. The diagnosis never changes the
// delivery's error, and nothing else runs.
func TestCheckpointDamageProbeAfterUnansweredRefusal(t *testing.T) {
	for _, scenario := range []string{"diagnosed", "refusal_answered", "no_observer", "cp_not_due", "cp_unsupported", "wrong_scope", "wrong_operation", "changed_resume", "helper_unavailable", "invalid_observation", "changed_ack", "spaced"} {
		t.Run(scenario, func(t *testing.T) {
			command, resume := checkpointLifecycleFixture(t)
			now := time.Now().UTC()
			refusal := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("a", 32), Resume: resume.Command, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
			q := hostruntime.CheckpointDamageProbe{Version: 1, ChallengeID: strings.Repeat("d", 32), Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: resume.Command, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
			requests := map[string]int{}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests[r.URL.Path]++
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/refusal-probe":
					json.NewEncoder(w).Encode(map[string]any{"probe": refusal})
				case "/v1/nodes/checkpoints/refusal-observed":
					var result hostruntime.CheckpointResumeRefusalResult
					json.NewDecoder(r.Body).Decode(&result)
					json.NewEncoder(w).Encode(map[string]any{"observation": result, "replay": false})
				case "/v1/nodes/checkpoints/damage-probe":
					var in map[string]string
					if json.NewDecoder(r.Body).Decode(&in) != nil || in["operation_id"] != command.OperationID || in["command_sha256"] != command.SHA256() {
						t.Error("damage probe request names another command", in)
					}
					switch scenario {
					case "cp_not_due":
						http.Error(w, `{"error":"conflict"}`, 409)
						return
					case "cp_unsupported":
						http.Error(w, "not found", 404)
						return
					}
					p := q
					if scenario == "changed_resume" {
						p.Resume.Identity.OperationID = strings.Repeat("b", 32)
					}
					g := executiongrant.Payload{Version: 1, Scope: executiongrant.CheckpointDamageProbeScope, CommandSHA256: p.SHA256(), NodeID: p.Resume.Manifest.Source.NodeID, NodeGenerationSHA256: p.Resume.Identity.NodeGenerationSHA256, OperationID: command.OperationID, IssuedAt: now, ExpiresAt: p.ExpiresAt}
					if scenario == "wrong_scope" {
						g.Scope = executiongrant.CheckpointResumeRefusalProbeScope
					}
					if scenario == "wrong_operation" {
						g.OperationID = strings.Repeat("c", 32)
					}
					json.NewEncoder(w).Encode(map[string]any{"probe": p, "grant": executiongrant.Grant{Payload: g}})
				case "/v1/nodes/checkpoints/damage-observed":
					var o hostruntime.CheckpointDamageObservation
					if json.NewDecoder(r.Body).Decode(&o) != nil || !o.ValidFor(q) {
						t.Error("invalid damage observation posted")
					}
					if scenario == "changed_ack" {
						o.Diagnosis.ObservedAt = o.Diagnosis.ObservedAt.Add(time.Nanosecond)
					}
					json.NewEncoder(w).Encode(map[string]any{"observation": o, "replay": false})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fake/helper.sock"
			client.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
				return hostruntime.PersistentStatus{}, errors.New("inspect unavailable")
			}
			client.SetCheckpointRefusalObserver(func(ctx context.Context, socket string, probe hostruntime.CheckpointResumeRefusalProbe, grant executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error) {
				if scenario == "refusal_answered" {
					current := probe.Resume.CurrentCompatibility
					current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
					source := probe.Resume.Manifest.Source
					exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: current.HostBootID, PID: 10, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: probe.Resume.Manifest.CreatedAt.Add(time.Second)}
					return hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), CurrentCompatibility: current, SourceExit: exit, OwnershipRevision: 1, Classification: hostruntime.CheckpointResumeRefusalClassification, ObservedAt: time.Now().UTC()}, nil
				}
				return hostruntime.CheckpointResumeRefusalResult{}, hostruntime.ErrRecoveryRequired
			})
			diagnosed := 0
			if scenario != "no_observer" {
				client.SetCheckpointDamageObserver(func(ctx context.Context, socket string, probe hostruntime.CheckpointDamageProbe, grant executiongrant.Grant) (hostruntime.CheckpointDamageObservation, error) {
					diagnosed++
					if socket != "/fake/helper.sock" || grant.Payload.Scope != executiongrant.CheckpointDamageProbeScope {
						t.Error("helper call binding", socket, grant.Payload.Scope)
					}
					if scenario == "helper_unavailable" {
						return hostruntime.CheckpointDamageObservation{}, hostruntime.ErrRecoveryRequired
					}
					o := hostruntime.CheckpointDamageObservation{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), Diagnosis: transitiontest.DamageDiagnosis(probe.Resume.Manifest, probe.Trigger, time.Now().UTC())}
					if scenario == "invalid_observation" {
						o.RequestSHA256 = strings.Repeat("0", 64)
					}
					return o, nil
				})
			}
			ctx := context.WithValue(context.Background(), recoveryProbeBudgetKey{}, &recoveryProbeBudget{})
			err := client.observeFailedCheckpointRefusal(ctx, command)
			if scenario == "spaced" {
				// A second failing pass inside the spacing asks the CP for nothing.
				err = client.observeFailedCheckpointRefusal(ctx, command)
			}
			if scenario == "refusal_answered" {
				if err != nil || requests["/v1/nodes/checkpoints/damage-probe"] != 0 || diagnosed != 0 {
					t.Fatal("an answered refusal was followed by a damage probe", err, requests)
				}
				return
			}
			if err == nil || !errors.Is(err, hostruntime.ErrRecoveryRequired) || !errors.Is(err, errCheckpointRefusalUnobserved) {
				t.Fatal("the delivery's refusal error changed", err)
			}
			probes, observed := requests["/v1/nodes/checkpoints/damage-probe"], requests["/v1/nodes/checkpoints/damage-observed"]
			switch scenario {
			case "diagnosed", "changed_ack", "spaced":
				if probes != 1 || diagnosed != 1 || observed != 1 {
					t.Fatal("damage probe flow", probes, diagnosed, observed)
				}
			case "no_observer":
				if probes != 0 || observed != 0 {
					t.Fatal("damage probe without a helper observer", probes)
				}
			case "cp_not_due", "cp_unsupported", "wrong_scope", "wrong_operation", "changed_resume":
				if probes != 1 || diagnosed != 0 || observed != 0 {
					t.Fatal("unbound probe reached the helper", probes, diagnosed, observed)
				}
			case "helper_unavailable", "invalid_observation":
				if probes != 1 || diagnosed != 1 || observed != 0 {
					t.Fatal("no diagnosis reported", probes, diagnosed, observed)
				}
			}
		})
	}
}
