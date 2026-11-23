package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// historyReceipts builds n completed receipts one renewal apart, ending at end.
func historyReceipts(n int, end time.Time) map[string]Receipt {
	out := map[string]Receipt{}
	for i := 0; i < n; i++ {
		started := end.Add(-time.Duration(n-1-i) * retentionStep)
		out[retentionID(i)] = Receipt{OperationID: retentionID(i), StartedAt: started, CompletedAt: started.Add(90 * time.Second)}
	}
	return out
}

func historyReleased(ids ...string) map[string]qualificationHistoryPool {
	out := map[string]qualificationHistoryPool{}
	for _, id := range ids {
		out[id] = qualificationHistoryPool{Namespace: "ac-qualification-" + id, Released: true}
	}
	return out
}

// Each retention clause keeps exactly the operations it names; everything
// else older than the floor goes, oldest first.
func TestQualificationHistoryVictimsKeepEveryReference(t *testing.T) {
	now := retentionBase.Add(1000 * retentionStep)
	receipts := historyReceipts(200, now)
	floor := 0 // the oldest operation completed within the age floor
	for i := 0; i < 200; i++ {
		if receipts[retentionID(i)].CompletedAt.Add(qualificationHistoryMinAge).After(now) {
			floor = i
			break
		}
	}
	pool := historyReleased()
	for id := range receipts {
		pool[id] = qualificationHistoryPool{Namespace: "ac-qualification-" + id, Released: true}
	}
	victims := func(captured map[string]bool, pool map[string]qualificationHistoryPool, running string) []string {
		return qualificationHistoryVictims(receipts, captured, pool, running, now)
	}
	var all []string
	for i := 0; i < floor; i++ {
		all = append(all, retentionID(i))
	}
	if got := victims(nil, pool, ""); !reflect.DeepEqual(got, all) {
		t.Fatalf("victims %v, want the %d operations below the age floor (%d)", got, len(all), floor)
	}
	if floor < 90 || 200-floor < qualificationHistoryRetainNewest {
		t.Fatalf("fixture does not exercise the floor: %d", floor)
	}
	without := func(drop ...int) []string {
		var out []string
		for _, id := range all {
			keep := true
			for _, d := range drop {
				if id == retentionID(d) {
					keep = false
				}
			}
			if keep {
				out = append(out, id)
			}
		}
		return out
	}
	// A capture or acceptance on disk.
	if got := victims(map[string]bool{retentionID(3): true}, pool, ""); !reflect.DeepEqual(got, without(3)) {
		t.Fatal("captured operation pruned", got)
	}
	// The challenge about to run.
	if got := victims(nil, pool, retentionID(4)); !reflect.DeepEqual(got, without(4)) {
		t.Fatal("running operation pruned", got)
	}
	// An unreleased or foreign allocation under the operation's ID.
	unreleased := historyReleased()
	for k, v := range pool {
		unreleased[k] = v
	}
	unreleased[retentionID(5)] = qualificationHistoryPool{Namespace: "ac-qualification-" + retentionID(5)}
	unreleased[retentionID(6)] = qualificationHistoryPool{Namespace: "ac-persistent-" + retentionID(6), Released: true}
	if got := victims(nil, unreleased, ""); !reflect.DeepEqual(got, without(5, 6)) {
		t.Fatal("unsettled allocation pruned", got)
	}
	// No pool history at all (a failed run, or a profile without a pool).
	if got := victims(nil, nil, ""); !reflect.DeepEqual(got, all) {
		t.Fatal("history without pool records kept", got)
	}
	// The newest operations are kept whatever their age.
	old := historyReceipts(qualificationHistoryRetainNewest+3, now.Add(-100*time.Hour))
	if got := qualificationHistoryVictims(old, nil, nil, "", now); !reflect.DeepEqual(got, []string{retentionID(0), retentionID(1), retentionID(2)}) {
		t.Fatal("newest operations pruned", got)
	}
	// Ties on start time order by ID, deterministically.
	tie := map[string]Receipt{}
	for i := 0; i < qualificationHistoryRetainNewest+2; i++ {
		tie[retentionID(i)] = Receipt{OperationID: retentionID(i), StartedAt: retentionBase, CompletedAt: retentionBase.Add(time.Minute)}
	}
	if got := qualificationHistoryVictims(tie, nil, nil, "", now); !reflect.DeepEqual(got, []string{retentionID(0), retentionID(1)}) {
		t.Fatal("tie-break", got)
	}
}

// Over 1300 renewals the rule keeps a bounded set: about one day of
// renewals plus the newest margin, never more.
func TestQualificationHistoryVictimsBoundedOverLongRun(t *testing.T) {
	receipts := map[string]Receipt{}
	max := 0
	for i := 0; i < 1300; i++ {
		at := retentionBase.Add(time.Duration(i) * retentionStep)
		for _, id := range qualificationHistoryVictims(receipts, nil, nil, retentionID(i), at) {
			delete(receipts, id)
		}
		receipts[retentionID(i)] = Receipt{OperationID: retentionID(i), StartedAt: at, CompletedAt: at.Add(90 * time.Second)}
		if len(receipts) > max {
			max = len(receipts)
		}
	}
	bound := int(qualificationHistoryMinAge/retentionStep) + 2
	if max > bound || max*2 > 2048 {
		t.Fatalf("retained %d operations, bound %d", max, bound)
	}
}

// A lone receipt (a history prune's committed midpoint) is complete
// evidence in the qualification lane journal: lookup returns it, Run replays
// it without relaunching, Fence refuses it, and the lane's clean check
// passes. An intent without its receipt still fails every scan.
func TestJournalLoneReceiptIsCompleteEvidence(t *testing.T) {
	p, f := fixture(t)
	p.qualificationNetwork = true
	r, err := run(context.Background(), p, testID, f, fixedGeneration)
	if err != nil || !r.Success {
		t.Fatal(r, err)
	}
	dir := filepath.Join(p.Workspace, "operations")
	if err = os.Remove(filepath.Join(dir, testID+".intent.json")); err != nil {
		t.Fatal(err)
	}
	journal, err := scanJournal(context.Background(), dir, false, true, laneJournal)
	if err != nil || !journal.Retiring[testID] || !reflect.DeepEqual(journal.Receipts[testID], r) {
		t.Fatal("lone receipt", err)
	}
	if got, err := lookup(context.Background(), p, testID); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatal("lookup", err)
	}
	if again, err := run(context.Background(), p, testID, f, fixedGeneration); err != nil || !reflect.DeepEqual(again, r) || f.calls != 1 {
		t.Fatal("replay relaunched or changed", err, f.calls)
	}
	if _, err = fence(context.Background(), p, testID, func(Profile) error { return nil }); !errors.Is(err, ErrOperationConflict) {
		t.Fatal("fence of a completed operation", err)
	}
	if err = laneJournalClean(context.Background(), p); err != nil {
		t.Fatal("lane clean check", err)
	}
	// The other half stays refused.
	other := fmt.Sprintf("%032x", 7)
	if err = writeExclusive(dir, other+".intent.json", intent{OperationID: other, ProfileSHA256: r.ProfileSHA256, StartedAt: time.Now().UTC(), GenerationSHA256: r.GenerationSHA256}); err != nil {
		t.Fatal(err)
	}
	if _, err = scanJournal(context.Background(), dir, false, true, laneJournal); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("unfinished intent accepted", err)
	}
}

// Only the lane journal accepts a lone receipt: no prune edits a standalone
// smoke journal or the legacy root journal, so a receipt without its intent
// there is damage. Every reader of such a journal refuses it, exactly as
// before history retention, and Run does not relaunch over it.
func TestJournalLoneReceiptRefusedOutsideTheLane(t *testing.T) {
	p, f := fixture(t)
	r, err := run(context.Background(), p, testID, f, fixedGeneration)
	if err != nil || !r.Success {
		t.Fatal(r, err)
	}
	dir := filepath.Join(p.Workspace, "operations")
	if err = os.Remove(filepath.Join(dir, testID+".intent.json")); err != nil {
		t.Fatal(err)
	}
	if journalScopeOf(p) != smokeJournal {
		t.Fatal("a profile without the lane marker scanned as the lane")
	}
	for _, durable := range []bool{false, true} {
		if _, err = scanJournal(context.Background(), dir, false, durable, smokeJournal); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("smoke journal accepted a lone receipt", durable, err)
		}
	}
	if _, err = lookup(context.Background(), p, testID); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("lookup", err)
	}
	if _, err = run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(err, ErrRecoveryRequired) || f.calls != 1 {
		t.Fatal("run over a lone receipt", err, f.calls)
	}
	if _, err = fence(context.Background(), p, testID, func(Profile) error { return nil }); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("fence", err)
	}
	if err = laneJournalClean(context.Background(), p); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("legacy clean check", err)
	}
	// The same tree read as the lane journal is the prune's midpoint.
	if _, err = scanJournal(context.Background(), dir, false, true, laneJournal); err != nil {
		t.Fatal("lane scan", err)
	}
}
