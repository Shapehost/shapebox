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

func TestCheckpointRecoveryRequiresFailedInspectAndExactCPProbe(t *testing.T) {
	for _, scenario := range []string{"healthy", "valid", "changed_probe", "helper_refused", "changed_ack"} {
		t.Run(scenario, func(t *testing.T) {
			command, resume := checkpointLifecycleFixture(t)
			now := time.Now().UTC()
			q := hostruntime.CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("a", 32), Resume: resume, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
			inspected, authorized, observed, helper := 0, 0, 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/recovery-probe":
					authorized++
					if inspected != 1 {
						t.Error("authority before failed inspect")
					}
					p := q
					if scenario == "changed_probe" {
						p.Resume.Command.Identity.OperationID = strings.Repeat("b", 32)
					}
					json.NewEncoder(w).Encode(checkpointRecoveryRequest{Probe: p})
				case "/v1/nodes/checkpoints/recovery-observed":
					observed++
					var result hostruntime.CheckpointRecoveryProbeResult
					if json.NewDecoder(r.Body).Decode(&result) != nil || !result.ValidFor(q) {
						t.Error("invalid observation")
					}
					if scenario == "changed_ack" {
						result.PreparedSHA256 = strings.Repeat("e", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"observation": result, "replay": false})
				default:
					t.Error("unexpected execution or cleanup request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fake/helper.sock"
			client.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
				inspected++
				if scenario == "healthy" {
					return resume.Status, nil
				}
				return hostruntime.PersistentStatus{}, errors.New("inspect unavailable")
			}
			client.SetCheckpointRecoveryObserver(func(ctx context.Context, socket string, probe hostruntime.CheckpointRecoveryProbe, grant executiongrant.Grant) (hostruntime.CheckpointRecoveryProbeResult, error) {
				helper++
				if scenario == "helper_refused" {
					return hostruntime.CheckpointRecoveryProbeResult{}, hostruntime.ErrRecoveryRequired
				}
				return hostruntime.CheckpointRecoveryProbeResult{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), PreparedSHA256: strings.Repeat("c", 64), LaunchedSHA256: strings.Repeat("d", 64), Classification: "dead_resume_recovery_required", ObservedAt: time.Now().UTC()}, nil
			})
			ctx := context.WithValue(context.Background(), recoveryProbeBudgetKey{}, &recoveryProbeBudget{})
			err := client.observeFailedCheckpoint(ctx, command)
			if scenario == "healthy" {
				if err != nil || authorized != 0 || helper != 0 || observed != 0 {
					t.Fatal("healthy runtime probed", err)
				}
				return
			}
			if scenario == "valid" {
				if again := client.observeFailedCheckpoint(ctx, command); again != nil || inspected != 1 {
					t.Fatal("probe budget did not preserve batch fairness", again, inspected)
				}
				if err != nil || authorized != 1 || helper != 1 || observed != 1 {
					t.Fatal("probe flow", err)
				}
				return
			}
			if err == nil {
				t.Fatal("unsafe observation accepted")
			}
			if scenario == "changed_probe" && helper != 0 {
				t.Fatal("changed command reached helper")
			}
			if scenario == "helper_refused" && observed != 0 {
				t.Fatal("helper refusal reported as death")
			}
		})
	}
}

func TestCheckpointRecoveryRotationDoesNotStarveCurrentAfterObsoleteFailure(t *testing.T) {
	current, resume := checkpointLifecycleFixture(t)
	old := current
	old.OperationID = strings.Repeat("0", 32)
	commands := map[string]machines.Command{old.OperationID: old, current.OperationID: current}
	ids := []string{old.OperationID, current.OperationID}
	now := time.Now().UTC()
	q := hostruntime.CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("a", 32), Resume: resume, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	reports := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/nodes/checkpoints/recovery-probe" {
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["operation_id"] == old.OperationID {
				http.Error(w, "obsolete", 409)
				return
			}
			json.NewEncoder(w).Encode(checkpointRecoveryRequest{Probe: q})
			return
		}
		if r.URL.Path == "/v1/nodes/checkpoints/recovery-observed" {
			reports++
			var result hostruntime.CheckpointRecoveryProbeResult
			json.NewDecoder(r.Body).Decode(&result)
			json.NewEncoder(w).Encode(map[string]any{"observation": result})
			return
		}
		t.Error("unexpected authority", r.URL.Path)
		http.Error(w, "denied", 403)
	}))
	client := open()
	defer client.Close()
	client.cfg.HelperSocket = "/fake/helper.sock"
	client.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
		return hostruntime.PersistentStatus{}, hostruntime.ErrRecoveryRequired
	}
	client.SetCheckpointRecoveryObserver(func(_ context.Context, _ string, q hostruntime.CheckpointRecoveryProbe, _ executiongrant.Grant) (hostruntime.CheckpointRecoveryProbeResult, error) {
		return hostruntime.CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: strings.Repeat("c", 64), LaunchedSHA256: strings.Repeat("d", 64), Classification: hostruntime.CheckpointRecoveryClassification, ObservedAt: time.Now().UTC()}, nil
	})
	cursor := ""
	for tick := 0; tick < 2; tick++ {
		selected := nextRecoveryProbe(ids, commands, cursor, nil)
		cursor = selected
		ctx := context.WithValue(context.Background(), recoveryProbeBudgetKey{}, &recoveryProbeBudget{target: selected})
		err := client.observeFailedCheckpoint(ctx, commands[selected])
		if tick == 0 && (selected != old.OperationID || err == nil) {
			t.Fatal("obsolete fixture not refused", err)
		}
		if tick == 1 && (selected != current.OperationID || err != nil) {
			t.Fatal("current runtime starved", err)
		}
	}
	if reports != 1 {
		t.Fatal("current observation missing", reports)
	}
}
