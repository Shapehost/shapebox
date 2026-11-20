//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestRebootFenceSerializesWithCheckpointGrantPrologue is the two-connection
// race of step 2 of docs/design/multi-generation-reboot-contract.md, written
// for the fence/grant serialization that exists today. (The step 4/7 "zero
// grant rows" check in the fence transaction does not exist yet; its race test
// belongs to that step.)
//
// The grant side is checkpointNode, the prologue every checkpoint grant runs
// first, including both signers of the transition resume scope
// (authorizeTransitionResume and LookupCheckpointTransitionAuthorization): it
// authenticates the node (lockIdentity: nodes FOR UPDATE), locks the machine
// and only then reads the fence (rebootUnfenced). The fence side is the real
// AdmitRebootRetirement, which takes nodes FOR UPDATE before validating
// ownership and inserting the fence. No production code is hooked: a third
// connection holds the machine row so each contender can be observed parked
// on the other's lock (pg_blocking_pids) before it is released.
//
//   - fence first: the fence transaction holds the node row while the grant
//     prologue waits for it; once the fence commits, the prologue's fence read
//     (a later statement, with a fresh snapshot) refuses.
//   - grant first: the prologue holds the node and machine rows while the
//     fence transaction waits for the node row; the prologue passes, commits,
//     and only then does the fence proceed. (No existing grant writes state
//     that makes the retirement refuse, so both succeed in this order; "never
//     both" for transition grants is step 7's check.)
//
// The pin is that the serializing lock is the node row, taken by both sides
// before any fence read or write: a fence check moved before the node lock
// would read a pre-fence snapshot and fail the fence-first case.
func TestRebootFenceSerializesWithCheckpointGrantPrologue(t *testing.T) {
	for _, fenceFirst := range []bool{true, false} {
		name := "grant-first"
		if fenceFirst {
			name = "fence-first"
		}
		t.Run(name, func(t *testing.T) {
			f := newRebootCollectionCP(t, true, false)
			ctx, machine := f.ctx, f.start.MachineID
			conn := func() (*sql.Conn, int) {
				t.Helper()
				c, e := f.db.Conn(ctx)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { c.Close() })
				var pid int
				if e = c.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
					t.Fatal(e)
				}
				return c, pid
			}
			type outcome struct{ err error }
			grant := make(chan outcome, 1)
			fence := make(chan error, 1)
			// waitBlocked returns the backend waiting on a lock held by
			// blocker (optionally pid itself) and the statement it waits in.
			waitBlocked := func(blocker, pid int) (int, string) {
				t.Helper()
				deadline := time.Now().Add(15 * time.Second)
				for {
					var waiter int
					var query string
					e := f.db.QueryRowContext(ctx, `SELECT pid,query FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND ($2=0 OR pid=$2) AND application_name=current_setting('application_name') ORDER BY pid LIMIT 1`, blocker, pid).Scan(&waiter, &query)
					if e == nil {
						return waiter, query
					}
					if !errors.Is(e, sql.ErrNoRows) {
						t.Fatal(e)
					}
					if time.Now().After(deadline) {
						rows, _ := f.db.QueryContext(ctx, `SELECT pid,state,COALESCE(wait_event_type,''),COALESCE(wait_event,''),pg_blocking_pids(pid)::text,left(query,120) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()`)
						for rows != nil && rows.Next() {
							var p int
							var st, wt, we, b, q string
							rows.Scan(&p, &st, &wt, &we, &b, &q)
							t.Log(p, st, wt, we, b, q)
						}
						select {
						case g := <-grant:
							t.Log("grant returned", g.err)
						case e := <-fence:
							t.Log("fence returned", e)
						default:
						}
						t.Fatal("contender never parked on the other's lock", blocker, pid)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			holder, holderPID := conn()
			hold, e := holder.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer hold.Rollback()
			if _, e = hold.ExecContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine); e != nil {
				t.Fatal(e)
			}
			grantConn, grantPID := conn()
			runGrant := func() {
				tx, err := grantConn.BeginTx(ctx, nil)
				if err != nil {
					grant <- outcome{err}
					return
				}
				defer tx.Rollback()
				if _, err = checkpointNode(ctx, tx, f.cert, f.cpID); err != nil {
					grant <- outcome{err}
					return
				}
				grant <- outcome{tx.Commit()}
			}
			runFence := func() {
				_, err := f.s.AdmitRebootRetirement(context.Background(), "operator", execProject, machine, f.input.Registration.RegistrationID, "race", true)
				fence <- err
			}
			if fenceFirst {
				go runFence()
				fencePID, _ := waitBlocked(holderPID, 0)
				go runGrant()
				_, query := waitBlocked(fencePID, grantPID)
				if !strings.Contains(query, "FROM nodes WHERE id=$1 FOR UPDATE") {
					t.Fatal("grant prologue serialized on another statement:", query)
				}
			} else {
				go runGrant()
				_, query := waitBlocked(holderPID, grantPID)
				if !strings.Contains(query, "FROM machines WHERE id=$1 FOR UPDATE") {
					t.Fatal("grant prologue parked before its machine lock:", query)
				}
				go runFence()
				_, query = waitBlocked(grantPID, 0)
				if !strings.Contains(query, "FROM nodes WHERE id=$1 FOR UPDATE") {
					t.Fatal("fence serialized on another statement:", query)
				}
			}
			if e = hold.Rollback(); e != nil {
				t.Fatal(e)
			}
			var g outcome
			var fenced error
			for range 2 {
				select {
				case g = <-grant:
				case fenced = <-fence:
				case <-time.After(30 * time.Second):
					t.Fatal("contenders did not finish")
				}
			}
			if fenced != nil {
				t.Fatal("fence refused", fenced)
			}
			if fenceFirst && !errors.Is(g.err, ErrConflict) {
				t.Fatal("grant prologue passed after the fence committed", g.err)
			}
			if !fenceFirst && g.err != nil {
				t.Fatal("grant prologue that won the node lock refused", g.err)
			}
			// Either way the fence now stands, and later grants are refused.
			tx, e := f.db.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			if _, e = checkpointNode(ctx, tx, f.cert, f.cpID); !errors.Is(e, ErrConflict) {
				t.Fatal("grant prologue after the fence", e)
			}
		})
	}
}
