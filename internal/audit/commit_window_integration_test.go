//go:build integration

package audit

import (
	"errors"
	"testing"
	"time"
)

func TestRecordAndCommitRequiresEveryWindow(t *testing.T) {
	db, ctx := fixture(t)
	var now time.Time
	if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	good := revokeEvent(1).WithCommitWindow(now, now.Add(time.Hour))
	past := revokeEvent(2).WithCommitWindow(now.Add(-time.Hour), now)
	future := revokeEvent(3).WithCommitWindow(now.Add(time.Hour), now.Add(2*time.Hour))
	for _, events := range [][]Event{{good, past}, {future, good}, {revokeEvent(4), past}} {
		if err := record(t, ctx, db, Recorder{}, 1, events...); !errors.Is(err, ErrCommitWindow) {
			t.Fatal("wanted rollback for invalid event window", err)
		}
		if seq, _ := head(t, ctx, db); seq != 0 || count(t, ctx, db, "SELECT count(*) FROM audited_action") != 0 {
			t.Fatal("action or chain changed")
		}
	}
	if err := record(t, ctx, db, Recorder{}, 1, revokeEvent(4), good); err != nil {
		t.Fatal(err)
	}
	if r := verify(t, ctx, db); r.Result != ResultPassUnanchoredTail || r.Events != 2 {
		t.Fatal("valid batch", r)
	}
}
