package nodeclient

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The #654 review left the RemoteResultSHA256 check in the ordinary cleanup
// lookup untested: its only test receipt was also invalid for the command, so
// ValidFor refused it first. Here the looked-up receipt is valid for the
// command, and only its digest decides against the CP's recorded result.
func TestOrdinaryCleanupLookupBindsCPRecordedResult(t *testing.T) {
	for _, mode := range []string{"remote_matches", "remote_differs"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryCleanupNodeFixture(t)
			now := time.Now().UTC()
			request := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			remote := ordinaryCleanupNodeResult(hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: ordinaryCleanupNodePreparation(request)})
			helper := remote
			if mode == "remote_differs" {
				// Another valid receipt of the same execution: only its
				// completion time differs from what the CP recorded.
				helper.CompletedAt = remote.CompletedAt.Add(time.Millisecond)
			}
			if !helper.ValidFor(q) || !remote.ValidFor(q) || (mode == "remote_differs") == (helper.SHA256() == remote.SHA256()) {
				t.Fatal("fixture does not isolate the recorded-result digest")
			}
			acks, lookups, other := 0, 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next":
					json.NewEncoder(w).Encode(map[string]any{"cleanup": map[string]any{"checkpoint_id": q.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, "command": q, "result": remote}})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
					acks++
					var got hostruntime.OrdinaryResumeCleanupResult
					json.NewDecoder(r.Body).Decode(&got)
					json.NewEncoder(w).Encode(map[string]any{"cleanup": got, "replayed": true})
				default:
					other++
					http.Error(w, "forbidden", 403)
				}
			}))
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fixture"
			client.SetCheckpointRuntime(CheckpointRuntime{
				OrdinaryResumeCleanupLookup: func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
					lookups++
					return helper, true, nil
				},
				OrdinaryResumeCleanupPrepare: func(context.Context, string, hostruntime.OrdinaryResumeCleanupPreparationRequest, executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
					t.Error("known result prepared again")
					return hostruntime.OrdinaryResumeCleanupPreparation{}, nil
				},
				OrdinaryResumeCleanupExecute: func(context.Context, string, hostruntime.OrdinaryResumeCleanupExecution, executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error) {
					t.Error("known result executed again")
					return hostruntime.OrdinaryResumeCleanupResult{}, nil
				},
			})
			err := client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
			records, e := client.readCheckpoints()
			if e != nil {
				t.Fatal(e)
			}
			state := records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
			if lookups != 1 || other != 0 {
				t.Fatal("lookup or traffic", lookups, other)
			}
			if mode == "remote_matches" {
				if err != nil || acks != 1 || state == nil || state.Result == nil || state.Result.SHA256() != remote.SHA256() {
					t.Fatal("receipt matching the CP result not adopted", err, acks)
				}
				return
			}
			// The lookup itself refuses the receipt; the journal validator
			// (which would also refuse to record it) is not what decides.
			if err == nil || err.Error() != "invalid ordinary cleanup lookup" || acks != 0 || state == nil || state.Result != nil || state.RemoteResultSHA256 != remote.SHA256() {
				t.Fatal("receipt differing from the CP result adopted", err, acks)
			}
		})
	}
}
