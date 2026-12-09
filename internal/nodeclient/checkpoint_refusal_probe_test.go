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
)

func TestCheckpointRefusalRequiresFailedInspectAndExactCPProbe(t *testing.T) {
	for _, scenario := range []string{"healthy", "valid", "valid_integrity", "changed_integrity_ack", "changed_probe", "helper_refused", "changed_ack"} {
		t.Run(scenario, func(t *testing.T) {
			command, resume := checkpointLifecycleFixture(t)
			now := time.Now().UTC()
			q := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("a", 32), Resume: resume.Command, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
			inspected, authorized, observed, helper := 0, 0, 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/refusal-probe":
					authorized++
					if inspected != 1 {
						t.Error("authority before failed inspect")
					}
					p := q
					if scenario == "changed_probe" {
						p.Resume.Identity.OperationID = strings.Repeat("b", 32)
					}
					json.NewEncoder(w).Encode(map[string]any{"probe": p})
				case "/v1/nodes/checkpoints/refusal-observed":
					observed++
					var result hostruntime.CheckpointResumeRefusalResult
					if json.NewDecoder(r.Body).Decode(&result) != nil || !result.ValidFor(q) {
						t.Error("invalid observation")
					}
					if scenario == "changed_integrity_ack" && result.Integrity != nil {
						result.Integrity.Memory.ObservedSHA256 = strings.Repeat("f", 64)
					}
					if scenario == "changed_ack" {
						result.CurrentCompatibility.MicrocodeFingerprintSHA256 = strings.Repeat("e", 64)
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
			client.SetCheckpointRefusalObserver(func(ctx context.Context, socket string, probe hostruntime.CheckpointResumeRefusalProbe, grant executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error) {
				helper++
				if scenario == "helper_refused" {
					return hostruntime.CheckpointResumeRefusalResult{}, hostruntime.ErrRecoveryRequired
				}
				current := probe.Resume.CurrentCompatibility
				current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
				source := probe.Resume.Manifest.Source
				exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: current.HostBootID, PID: 10, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: probe.Resume.Manifest.CreatedAt.Add(time.Second)}
				result := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), CurrentCompatibility: current, SourceExit: exit, OwnershipRevision: 1, Classification: hostruntime.CheckpointResumeRefusalClassification, ObservedAt: time.Now().UTC()}
				if scenario == "valid_integrity" || scenario == "changed_integrity_ack" {
					m := probe.Resume.Manifest
					result.CurrentCompatibility = probe.Resume.CurrentCompatibility
					result.Classification = hostruntime.CheckpointIntegrityRefusalClassification
					result.Integrity = &checkpoint.DiskRecoveryEvidence{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), ProvenanceSHA256: strings.Repeat("a", 64), Memory: checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.Memory.SHA256, ObservedSHA256: strings.Repeat("e", 64), Bytes: m.Artifacts.Memory.Bytes, Device: 1, Inode: 2}, State: checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.State.SHA256, ObservedSHA256: m.Artifacts.State.SHA256, Bytes: m.Artifacts.State.Bytes, Device: 1, Inode: 3}}
				}
				return result, nil
			})
			ctx := context.WithValue(context.Background(), recoveryProbeBudgetKey{}, &recoveryProbeBudget{})
			err := client.observeFailedCheckpointRefusal(ctx, command)
			if scenario == "healthy" {
				if err != nil || authorized != 0 || helper != 0 || observed != 0 {
					t.Fatal("healthy runtime probed", err)
				}
				return
			}
			if scenario == "valid" || scenario == "valid_integrity" {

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
