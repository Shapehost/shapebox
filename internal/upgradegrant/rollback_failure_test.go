package upgradegrant

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestRollbackFailureReceipt(t *testing.T) {
	failure := func(n int) RollbackFailureReceipt {
		r := fullReceipt()
		e := *r.Completion
		e.ToGenerationSHA256 = ""
		e.StageTimes = append(e.StageTimes[:n], e.StageTimes[len(e.StageTimes)-1])
		return RollbackFailureReceipt{
			Binding: r.Binding, Stages: append(r.Stages[:n], "rollback_intent"),
			LastStageSHA256: r.LastStageSHA256, Outcome: "rollback_failed", Evidence: e,
		}
	}
	for n := 0; n <= len(CompletedStages()); n++ {
		if failure(n).Valid() != (n == 6 || n == 8) {
			t.Fatalf("unexpected rollback eligibility after %d forward stages", n)
		}
	}
	for _, n := range []int{6, 8} {
		t.Run(CompletedStages()[n-1], func(t *testing.T) {
			for _, forwarding := range []bool{false, true} {
				r := failure(n)
				if !forwarding {
					f := r.Evidence.Files
					r.Evidence.Files = append(f[:2], f[3:]...)
				}
				raw, err := json.Marshal(r)
				var got RollbackFailureReceipt
				if err != nil || json.Unmarshal(raw, &got) != nil || !got.Valid() || !reflect.DeepEqual(got, r) {
					t.Fatal("invalid rollback failure round trip", forwarding, err)
				}
				var completed JournalReceipt
				var unverified UnverifiedReceipt
				if json.Unmarshal(raw, &completed) != nil || completed.Completion != nil || completed.ValidCompletion() ||
					json.Unmarshal(raw, &unverified) != nil || unverified.Valid() || !reflect.DeepEqual(unverified.Evidence, r.Evidence) {
					t.Fatal("rollback evidence lost or accepted as a forward outcome")
				}
			}
		})
	}
	for name, mutate := range map[string]func(*RollbackFailureReceipt){
		"completed":       func(r *RollbackFailureReceipt) { r.Outcome = "completed" },
		"node_unverified": func(r *RollbackFailureReceipt) { r.Outcome = "node_unverified" },
		"rolled_back":     func(r *RollbackFailureReceipt) { r.Outcome = "rolled_back" },
		"empty":           func(r *RollbackFailureReceipt) { r.Stages = nil },
		"reopen":          func(r *RollbackFailureReceipt) { r.Stages[8] = "admission_reopen_intent" },
		"forward":         func(r *RollbackFailureReceipt) { r.Stages[8] = "helper_verified" },
		"duplicate":       func(r *RollbackFailureReceipt) { r.Stages[7] = "rollback_intent" },
		"prefix":          func(r *RollbackFailureReceipt) { r.Stages[5] = "swapped" },
		"binding":         func(r *RollbackFailureReceipt) { r.Binding.FromReceiptSHA256 = "" },
		"last":            func(r *RollbackFailureReceipt) { r.LastStageSHA256 = "" },
		"version":         func(r *RollbackFailureReceipt) { r.Evidence.Version++ },
		"class":           func(r *RollbackFailureReceipt) { r.Evidence.Class = "i" },
		"ready":           func(r *RollbackFailureReceipt) { r.Evidence.Ready = "ready" },
		"manifest":        func(r *RollbackFailureReceipt) { r.Evidence.ToManifestSHA256 = r.Evidence.FromManifestSHA256 },
		"source":          func(r *RollbackFailureReceipt) { r.Evidence.FromGenerationSHA256 = "" },
		"target": func(r *RollbackFailureReceipt) {
			r.Evidence.ToGenerationSHA256 = fullReceipt().Completion.ToGenerationSHA256
		},
		"unknown":       func(r *RollbackFailureReceipt) { r.Evidence.ToGenerationSHA256 = "unknown" },
		"missing_time":  func(r *RollbackFailureReceipt) { r.Evidence.StageTimes = r.Evidence.StageTimes[:8] },
		"zero_time":     func(r *RollbackFailureReceipt) { r.Evidence.StageTimes[8] = time.Time{} },
		"reversed":      func(r *RollbackFailureReceipt) { r.Evidence.StageTimes[8] = r.Evidence.StageTimes[0] },
		"missing_agent": func(r *RollbackFailureReceipt) { r.Evidence.Files = r.Evidence.Files[:4] },
		"alias":         func(r *RollbackFailureReceipt) { r.Evidence.Files[1].Inode = 1 },
		"mode":          func(r *RollbackFailureReceipt) { r.Evidence.Files[0].Mode = 0644 },
		"release":       func(r *RollbackFailureReceipt) { r.Evidence.Files[4].SHA256 = r.Evidence.Files[3].SHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			r := failure(8)
			mutate(&r)
			if r.Valid() {
				t.Fatal("accepted invalid rollback failure receipt")
			}
		})
	}
}
