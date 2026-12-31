package upgradegrant

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestRollbackReceiptSwappedHistory(t *testing.T) {
	receipt := func(forward int) RollbackReceipt {
		r := fullReceipt()
		e := *r.Completion
		at := e.StageTimes[len(e.StageTimes)-1]
		e.StageTimes = append(e.StageTimes[:forward], at)
		return RollbackReceipt{
			UnverifiedReceipt: UnverifiedReceipt{
				Binding: r.Binding, Stages: append(r.Stages[:forward], "rollback_intent"),
				LastStageSHA256: r.LastStageSHA256, Outcome: "rolled_back", Evidence: e,
			},
			RestoredCgroupInode: 42, VerifiedAt: at,
		}
	}
	for n := 0; n <= len(CompletedStages()); n++ {
		r := receipt(n)
		if r.MatchesSwappedHistory() != (n == 7) || r.Valid() != (n == 6 || n == 8) {
			t.Fatalf("unexpected receipt boundary after %d forward records", n)
		}
		failure := RollbackFailureReceipt(r.UnverifiedReceipt)
		failure.Outcome = "rollback_failed"
		failure.Evidence.ToGenerationSHA256 = ""
		if failure.Valid() != (n == 6 || n == 8) {
			t.Fatalf("changed failure boundary after %d forward records", n)
		}
	}
	for _, forwarding := range []bool{false, true} {
		r := receipt(7)
		if !forwarding {
			files := r.Evidence.Files
			r.Evidence.Files = append(files[:2], files[3:]...)
		}
		raw, err := json.Marshal(r)
		var parsed RollbackReceipt
		if err != nil || len(raw) > 16<<10 || json.Unmarshal(raw, &parsed) != nil || !reflect.DeepEqual(parsed, r) ||
			!parsed.MatchesSwappedHistory() || parsed.Valid() || parsed.UnverifiedReceipt.Valid() {
			t.Fatal("historical form did not stay distinct on round trip", err)
		}
	}
	for name, mutate := range map[string]func(*RollbackReceipt){
		"completed":   func(r *RollbackReceipt) { r.Outcome = "completed" },
		"failed":      func(r *RollbackReceipt) { r.Outcome = "rollback_failed" },
		"reopen":      func(r *RollbackReceipt) { r.Stages[6] = "admission_reopen_intent" },
		"started":     func(r *RollbackReceipt) { r.Stages[6] = "helper_started" },
		"intent":      func(r *RollbackReceipt) { r.Stages[7] = "helper_started" },
		"binding":     func(r *RollbackReceipt) { r.Binding.AuthorizationSHA256 = "" },
		"last":        func(r *RollbackReceipt) { r.LastStageSHA256 = "" },
		"ready":       func(r *RollbackReceipt) { r.Evidence.Ready = "ready" },
		"generation":  func(r *RollbackReceipt) { r.Evidence.ToGenerationSHA256 = r.Evidence.FromGenerationSHA256 },
		"file":        func(r *RollbackReceipt) { r.Evidence.Files[0].UID++ },
		"times":       func(r *RollbackReceipt) { r.Evidence.StageTimes = nil },
		"inode":       func(r *RollbackReceipt) { r.RestoredCgroupInode = 0 },
		"verified_at": func(r *RollbackReceipt) { r.VerifiedAt = r.VerifiedAt.Add(-time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			r := receipt(7)
			mutate(&r)
			if r.MatchesSwappedHistory() || r.Valid() {
				t.Fatal("accepted malformed historical rollback")
			}
		})
	}
}
