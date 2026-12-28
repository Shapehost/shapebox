package upgradegrant

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestUnverifiedReceipt(t *testing.T) {
	prefix := func(n int) UnverifiedReceipt {
		r := fullReceipt()
		r.Completion.StageTimes = r.Completion.StageTimes[:n]
		return UnverifiedReceipt{
			Binding: r.Binding, Stages: r.Stages[:n], LastStageSHA256: r.LastStageSHA256,
			Outcome: "node_unverified", Evidence: *r.Completion,
		}
	}
	for n := 0; n <= len(CompletedStages()); n++ {
		r := prefix(n)
		if r.Valid() != (n == 10 || n == 11) {
			t.Fatalf("unexpected result for %d recorded stages", n)
		}
	}
	for _, n := range []int{10, 11} {
		t.Run(CompletedStages()[n-1], func(t *testing.T) {
			for _, forwarding := range []bool{false, true} {
				r := prefix(n)
				if !forwarding {
					f := r.Evidence.Files
					r.Evidence.Files = append(f[:2], f[3:]...)
				}
				raw, err := json.Marshal(r)
				var got UnverifiedReceipt
				if err != nil || !bytes.Contains(raw, []byte(`"evidence":{`)) ||
					json.Unmarshal(raw, &got) != nil || !got.Valid() {
					t.Fatal("invalid unverified receipt round trip", forwarding, err)
				}
				var completed JournalReceipt
				if json.Unmarshal(raw, &completed) != nil || completed.Completion != nil || completed.ValidCompletion() {
					t.Fatal("failure evidence crossed into completion", forwarding)
				}
			}
		})
	}
	for name, mutate := range map[string]func(*UnverifiedReceipt){
		"completed":       func(r *UnverifiedReceipt) { r.Outcome = "completed" },
		"rollback_failed": func(r *UnverifiedReceipt) { r.Outcome = "rollback_failed" },
		"rolled_back":     func(r *UnverifiedReceipt) { r.Outcome = "rolled_back" },
		"reopen":          func(r *UnverifiedReceipt) { r.Stages[9] = "rollback_intent" },
		"started":         func(r *UnverifiedReceipt) { r.Stages[10] = "node_verified" },
		"binding":         func(r *UnverifiedReceipt) { r.Binding.AuthorizationSHA256 = "" },
		"last":            func(r *UnverifiedReceipt) { r.LastStageSHA256 = "" },
		"version":         func(r *UnverifiedReceipt) { r.Evidence.Version++ },
		"class":           func(r *UnverifiedReceipt) { r.Evidence.Class = "i" },
		"ready":           func(r *UnverifiedReceipt) { r.Evidence.Ready = "ready" },
		"manifest":        func(r *UnverifiedReceipt) { r.Evidence.ToManifestSHA256 = r.Evidence.FromManifestSHA256 },
		"generation":      func(r *UnverifiedReceipt) { r.Evidence.ToGenerationSHA256 = r.Evidence.FromGenerationSHA256 },
		"missing_time":    func(r *UnverifiedReceipt) { r.Evidence.StageTimes = r.Evidence.StageTimes[:10] },
		"zero_time":       func(r *UnverifiedReceipt) { r.Evidence.StageTimes[10] = time.Time{} },
		"reversed":        func(r *UnverifiedReceipt) { r.Evidence.StageTimes[10] = r.Evidence.StageTimes[0] },
		"missing_file":    func(r *UnverifiedReceipt) { r.Evidence.Files = r.Evidence.Files[1:] },
		"alias":           func(r *UnverifiedReceipt) { r.Evidence.Files[1].Inode = 1 },
		"mode":            func(r *UnverifiedReceipt) { r.Evidence.Files[0].Mode = 0644 },
		"release":         func(r *UnverifiedReceipt) { r.Evidence.Files[4].SHA256 = r.Evidence.Files[3].SHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			r := prefix(11)
			mutate(&r)
			if r.Valid() {
				t.Fatal("accepted invalid unverified receipt")
			}
		})
	}
}
