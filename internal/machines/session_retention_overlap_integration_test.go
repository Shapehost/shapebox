//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Two workers select overlapping batches before either takes the admission
// lock. The second must count only records still present after the first
// loses its commit reply. The third eligible row belongs to a later pass.
func TestSessionPruneOverlappingBatches(t *testing.T) {
	for _, v := range retentionSurfaces {
		for _, commit := range []bool{false, true} {
			outcome := map[bool]string{false: "rollback", true: "lost-reply"}[commit]
			t.Run(v.name+"/"+outcome, func(t *testing.T) {
				f := newRetentionFixture(t)
				machine := f.first.MachineID
				keys := []string{"oldest", "second", "third", "active"}
				ages := []string{"34 days", "33 days", "32 days", ""}
				ids := make([]string, len(keys))
				children := make([]int, len(keys))
				for i, key := range keys {
					id, err := v.create(f, f.p, machine, key)
					if err != nil {
						t.Fatal(err)
					}
					ids[i] = id
					addRetentionChildren(t, f, v.name, id)
					if ages[i] != "" {
						if err = v.end(f, f.p, machine, id); err != nil {
							t.Fatal(err)
						}
						f.exec(t, v.age, id, ages[i])
					}
					children[i] = retentionChildren(t, f, v.name, id)
				}

				check := func(pruned int) {
					t.Helper()
					for i, id := range ids {
						bodies := f.count(t, "SELECT count(*) FROM "+v.table+" WHERE id=$1", id)
						tombs := f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE surface=$1 AND id=$2 AND request_key_sha256=sha256(convert_to($3,'UTF8'))`, v.name, id, keys[i])
						left := retentionChildren(t, f, v.name, id)
						if i < pruned {
							if bodies != 0 || tombs != 1 || left != 0 {
								t.Fatalf("%s: partial prune: bodies=%d tombstones=%d children=%d", keys[i], bodies, tombs, left)
							}
							if _, err := v.create(f, f.p, machine, keys[i]); !errors.Is(err, ErrConflict) {
								t.Fatalf("%s: pruned key accepted: %v", keys[i], err)
							}
						} else if bodies != 1 || tombs != 0 || left != children[i] {
							t.Fatalf("%s: affected outside confirmed set: bodies=%d tombstones=%d children=%d", keys[i], bodies, tombs, left)
						}
					}
				}
				ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
				defer cancel()
				holder, err := f.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Rollback()
				var pid int
				if err = holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					t.Fatal(err)
				}
				lock := ""
				for _, surface := range sessionSurfaces {
					if surface.name == v.name {
						lock = surface.lock
						break
					}
				}
				if lock == "" {
					t.Fatal("missing admission lock for", v.name)
				}
				if err = execLock(ctx, holder, lock+execProject); err != nil {
					t.Fatal(err)
				}
				type result struct {
					report SessionRecordRetention
					err    error
				}
				// PostgreSQL confirms each worker is waiting on this fixture's lock
				// before starting the next one or releasing the lock.
				queue := func(s *Store, limit, waiting int) <-chan result {
					t.Helper()
					done := make(chan result, 1)
					go func() { report, err := s.RetainSessionRecords(ctx, limit); done <- result{report, err} }()
					for {
						var n int
						if err := f.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, pid).Scan(&n); err != nil {
							t.Fatal(err)
						}
						if n == waiting {
							return done
						}
						select {
						case r := <-done:
							t.Fatalf("worker returned before admission: %+v", r)
						case <-time.After(10 * time.Millisecond):
						}
					}
				}
				first := queue(unconfirmedRelease(t, ctx, f.s, commit), 1, 1)
				second := queue(f.s, 2, 2)
				if err = holder.Commit(); err != nil {
					t.Fatal(err)
				}
				if got := <-first; !errors.Is(got.err, errReleaseCommit) || got.report.Pruned[v.name] != 0 {
					t.Fatalf("unconfirmed pass: %+v", got)
				}
				want := 2
				if commit {
					want = 1
				}
				if got := <-second; got.err != nil || got.report.Pruned[v.name] != want {
					t.Fatalf("second pass: %+v, want %d", got, want)
				}
				check(2)
				for _, want := range []int{1, 0} {
					report, err := f.s.RetainSessionRecords(f.ctx, 2)
					if err != nil || report.Pruned[v.name] != want {
						t.Fatalf("retry: got %+v, %v; want %d", report, err, want)
					}
					check(3)
				}
				if id, err := v.create(f, f.p, machine, "active"); err != nil || id != ids[3] {
					t.Fatal("active record lost", err)
				}
			})
		}
	}
}
