//go:build integration

package machines

import (
	"errors"
	"testing"
)

// A worker that loses the second machine's commit reply must report only the
// confirmed prefix. The next pass has to use current records and reboot holds,
// even if they differ from what the interrupted worker selected.
func TestSessionRetirementUnconfirmedSecondMachine(t *testing.T) {
	for _, tc := range []struct {
		name            string
		committed, hold bool
	}{
		{"rollback", false, false},
		{"rollback-then-hold", false, true},
		{"lost-reply", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRetentionFixture(t)
			first, second := f.first.MachineID, f.second.MachineID
			if first > second {
				first, second = second, first
			}
			for _, v := range retentionSurfaces {
				if _, err := v.create(f, f.p, first, "first-"+v.name); err != nil {
					t.Fatal(err)
				}
				if _, err := v.create(f, f.other, second, "second-"+v.name); err != nil {
					t.Fatal(err)
				}
			}
			markMachineDeleted(t, f, first)
			markMachineDeleted(t, f, second)

			// Compare actual row versions, including unchanged timestamps on
			// retry, independently of the worker's live-record predicate.
			state := func(machine string, ended bool) string {
				t.Helper()
				var closed, live bool
				var versions string
				err := f.db.QueryRowContext(f.ctx, `SELECT
					t.phase='closed' AND d.revoked_at IS NOT NULL AND p.revoked_at IS NOT NULL AND x.ended_at IS NOT NULL AND x.body->>'phase'='canceled',
					t.phase<>'closed' AND d.revoked_at IS NULL AND p.revoked_at IS NULL AND x.ended_at IS NULL AND x.body->>'phase'<>'canceled',
					concat_ws('/',t.xmin,d.xmin,p.xmin,x.xmin)
					FROM terminal_sessions t JOIN desktop_sessions d USING(machine_id)
					JOIN preview_routes p USING(machine_id) JOIN file_transfers x USING(machine_id)
					WHERE t.machine_id=$1`, machine).Scan(&closed, &live, &versions)
				if err != nil || ended != closed || ended == live {
					t.Fatal("inconsistent records", ended, closed, live, err)
				}
				return versions
			}
			before := state(second, false)
			got, err := unconfirmedAfter(t, f.ctx, f.s, tc.committed, 1).RetainSessionRecords(f.ctx, 2)
			if !errors.Is(err, errReleaseCommit) || got.RetiredMachines != 1 {
				t.Fatal("wrong confirmed prefix", got, err)
			}
			firstVersion := state(first, true)
			secondVersion := state(second, tc.committed)
			if !tc.committed && before != secondVersion {
				t.Fatal("rollback changed session records")
			}
			if tc.hold {
				f.exec(t, `INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(md5('registration'),$1,'admin',repeat('a',64),'{}','{}','{}')`, f.first.NodeID)
				f.exec(t, `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(md5('fence'),md5('registration'),$1,$2,$3,'admin','fence',1,repeat('a',64),'{}','{}')`, f.first.NodeID, second, execProject)
			}
			for attempt := 0; attempt < 2; attempt++ {
				want := 0
				if attempt == 0 && !tc.committed && !tc.hold {
					want = 1
				}
				got, err = f.s.RetainSessionRecords(f.ctx, 1)
				if err != nil || got.RetiredMachines != want {
					t.Fatal("wrong retry count", got, err)
				}
				if state(first, true) != firstVersion {
					t.Fatal("retry rewrote the confirmed machine")
				}
				current := state(second, !tc.hold)
				if want == 0 && current != secondVersion {
					t.Fatal("retry rewrote a held or completed machine")
				}
				secondVersion = current
			}
		})
	}
}
