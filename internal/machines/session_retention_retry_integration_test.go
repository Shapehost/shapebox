//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A pass can lose its database reply after earlier surfaces have committed.
// Operator history and child records must agree with the database outcome,
// even when the caller cannot report a count for the last transactions.
func TestSessionPruneRetryAfterPartialPass(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "rollback", true: "lost-reply"}[commit], func(t *testing.T) {
			f := newRetentionFixture(t)
			machine := f.first.MachineID
			ids, children := map[string]string{}, map[string]int{}
			for _, v := range retentionSurfaces {
				id, err := v.create(f, f.p, machine, "old-"+v.name)
				if err != nil {
					t.Fatal(err)
				}
				addRetentionChildren(t, f, v.name, id)
				if err = v.end(f, f.p, machine, id); err != nil {
					t.Fatal(err)
				}
				f.exec(t, v.age, id, "32 days")
				ids[v.name] = id
				children[v.name] = retentionChildren(t, f, v.name, id)
			}
			initial := auditCount(t, f.ctx, f.db)
			check := func(finished bool) {
				t.Helper()
				for i, v := range retentionSurfaces {
					id := ids[v.name]
					kept := 1
					if i < 2 || finished {
						kept = 0
					}
					if n := f.count(t, "SELECT count(*) FROM "+v.table+" WHERE id=$1", id); n != kept || retentionChildren(t, f, v.name, id) != children[v.name]*kept {
						t.Fatal("parent and child records", v.name, n)
					}
					if n := f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE id=$1 AND surface=$2 AND machine_id=$3 AND project_id=$4 AND request_key_sha256=sha256(convert_to($5,'UTF8')) AND user_id=$6`, id, v.name, machine, execProject, "old-"+v.name, f.p.User.ID); n != 1-kept {
						t.Fatal("support history", v.name, n)
					}
				}
				if auditCount(t, f.ctx, f.db) != initial {
					t.Fatal("pruning changed audit events")
				}
				auditChainVerifies(t, f.ctx, f.db)
			}
			got, err := unconfirmedAfter(t, f.ctx, f.s, commit, 2).RetainSessionRecords(f.ctx, 256)
			if !errors.Is(err, errReleaseCommit) || got.Pruned["terminal"] != 1 || got.Pruned["desktop"] != 1 || got.Pruned["file_transfer"] != 0 || got.Pruned["preview"] != 0 {
				t.Fatal("unconfirmed counts", got, err)
			}
			check(commit)
			for attempt := 0; attempt < 2; attempt++ {
				got, err = f.s.RetainSessionRecords(f.ctx, 256)
				if err != nil {
					t.Fatal(err)
				}
				for i, v := range retentionSurfaces {
					want := 0
					if i >= 2 && !commit && attempt == 0 {
						want = 1
					}
					if got.Pruned[v.name] != want {
						t.Fatal("retry count", v.name, got)
					}
				}
				check(true)
			}
			for _, v := range retentionSurfaces {
				if _, err := v.create(f, f.p, machine, "old-"+v.name); !errors.Is(err, ErrConflict) {
					t.Fatal("reused tombstoned key", v.name, err)
				}
			}
		})
	}
}

// Hold the machine until both workers have selected it. Inject a reboot
// retirement while they wait, or allow them to compete for the same work.
func TestSessionRetentionRechecksWaitingCandidates(t *testing.T) {
	for _, fenced := range []bool{false, true} {
		t.Run(map[bool]string{false: "competing-workers", true: "new-reboot-hold"}[fenced], func(t *testing.T) {
			f := newRetentionFixture(t)
			ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
			defer cancel()
			machine := f.first.MachineID
			for _, v := range retentionSurfaces {
				if _, err := v.create(f, f.p, machine, "live-"+v.name); err != nil {
					t.Fatal(err)
				}
			}
			markMachineDeleted(t, f, machine)
			holder, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			var pid int
			if err = holder.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			type result struct {
				report SessionRecordRetention
				err    error
			}
			done := make(chan result, 2)
			for range 2 {
				go func() { report, err := f.s.RetainSessionRecords(ctx, 256); done <- result{report, err} }()
			}
			for {
				var n int
				if err = f.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, pid).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n == 2 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if fenced {
				if _, err = holder.ExecContext(ctx, `INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(md5('registration'),$1,'admin',repeat('a',64),'{}','{}','{}')`, f.first.NodeID); err != nil {
					t.Fatal(err)
				}
				if _, err = holder.ExecContext(ctx, `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(md5('fence'),md5('registration'),$1,$2,$3,'admin','fence',1,repeat('a',64),'{}','{}')`, f.first.NodeID, machine, execProject); err != nil {
					t.Fatal(err)
				}
			}
			if err = holder.Commit(); err != nil {
				t.Fatal(err)
			}
			retired := 0
			for range 2 {
				r := <-done
				if r.err != nil {
					t.Fatal(r.err)
				}
				retired += r.report.RetiredMachines
			}
			want, live := 1, 0
			if fenced {
				want, live = 0, 4
			}
			n := f.count(t, `SELECT (SELECT count(*) FROM terminal_sessions WHERE machine_id=$1 AND `+terminalLive+`)+(SELECT count(*) FROM desktop_sessions WHERE machine_id=$1 AND `+desktopLive+`)+(SELECT count(*) FROM preview_routes WHERE machine_id=$1 AND `+previewLive+`)+(SELECT count(*) FROM file_transfers WHERE machine_id=$1 AND `+transferLive+`)`, machine)
			if retired != want || n != live {
				t.Fatalf("reported %d retirements and %d live records, want %d and %d", retired, n, want, live)
			}
			if got, err := f.s.RetainSessionRecords(ctx, 256); err != nil || got.RetiredMachines != 0 {
				t.Fatal("repeated maintenance", got, err)
			}
		})
	}
}
