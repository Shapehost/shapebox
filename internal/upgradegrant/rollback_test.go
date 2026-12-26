package upgradegrant

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestRollbackReceipt(t *testing.T) {
	restored := func(n int) RollbackReceipt {
		r := fullReceipt()
		e := *r.Completion
		at := e.StageTimes[len(e.StageTimes)-1]
		e.StageTimes = append(e.StageTimes[:n], at)
		return RollbackReceipt{
			UnverifiedReceipt: UnverifiedReceipt{
				Binding: r.Binding, Stages: append(r.Stages[:n], "rollback_intent"),
				LastStageSHA256: r.LastStageSHA256, Outcome: "rolled_back", Evidence: e,
			},
			RestoredCgroupInode: 42, VerifiedAt: at,
		}
	}
	for n := 0; n <= len(CompletedStages()); n++ {
		if restored(n).Valid() != (n == 6 || n == 8) {
			t.Fatalf("unexpected rollback eligibility after %d forward stages", n)
		}
	}
	for _, n := range []int{6, 8} {
		t.Run(CompletedStages()[n-1], func(t *testing.T) {
			for _, forwarding := range []bool{false, true} {
				r := restored(n)
				if !forwarding {
					f := r.Evidence.Files
					r.Evidence.Files = append(f[:2], f[3:]...)
					r.VerifiedAt = r.VerifiedAt.Add(time.Nanosecond)
				}
				raw, err := json.Marshal(r)
				var got RollbackReceipt
				if err != nil || !bytes.Contains(raw, []byte(`"restored_cgroup_inode":42,"verified_at":`)) ||
					json.Unmarshal(raw, &got) != nil || !got.Valid() || !reflect.DeepEqual(got, r) {
					t.Fatal("invalid rollback round trip", forwarding, err)
				}
				var completed JournalReceipt
				var unverified UnverifiedReceipt
				var failed RollbackFailureReceipt
				if json.Unmarshal(raw, &completed) != nil || completed.ValidCompletion() ||
					json.Unmarshal(raw, &unverified) != nil || unverified.Valid() ||
					json.Unmarshal(raw, &failed) != nil || failed.Valid() {
					t.Fatal("rollback accepted as a different outcome")
				}
			}
		})
	}
	for name, mutate := range map[string]func(*RollbackReceipt){
		"completed":       func(r *RollbackReceipt) { r.Outcome = "completed" },
		"node_unverified": func(r *RollbackReceipt) { r.Outcome = "node_unverified" },
		"rollback_failed": func(r *RollbackReceipt) { r.Outcome = "rollback_failed" },
		"empty":           func(r *RollbackReceipt) { r.Stages = nil },
		"reopen":          func(r *RollbackReceipt) { r.Stages[8] = "admission_reopen_intent" },
		"prefix":          func(r *RollbackReceipt) { r.Stages[7] = "rollback_intent" },
		"binding":         func(r *RollbackReceipt) { r.Binding.PlanSHA256 = "" },
		"last":            func(r *RollbackReceipt) { r.LastStageSHA256 = "" },
		"ready":           func(r *RollbackReceipt) { r.Evidence.Ready = "ready" },
		"generation":      func(r *RollbackReceipt) { r.Evidence.ToGenerationSHA256 = r.Evidence.FromGenerationSHA256 },
		"missing":         func(r *RollbackReceipt) { r.Evidence.ToGenerationSHA256 = "" },
		"file":            func(r *RollbackReceipt) { r.Evidence.Files[0].UID++ },
		"times":           func(r *RollbackReceipt) { r.Evidence.StageTimes = nil },
		"inode":           func(r *RollbackReceipt) { r.RestoredCgroupInode = 0 },
		"zero":            func(r *RollbackReceipt) { r.VerifiedAt = time.Time{} },
		"early":           func(r *RollbackReceipt) { r.VerifiedAt = r.VerifiedAt.Add(-time.Nanosecond) },
		"zone":            func(r *RollbackReceipt) { r.VerifiedAt = r.VerifiedAt.In(time.FixedZone("other", 0)) },
		"overflow":        func(r *RollbackReceipt) { r.VerifiedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		t.Run(name, func(t *testing.T) {
			r := restored(8)
			mutate(&r)
			if r.Valid() {
				t.Fatal("accepted invalid rollback receipt")
			}
		})
	}
}
