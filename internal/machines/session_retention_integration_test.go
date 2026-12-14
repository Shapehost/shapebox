//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/auth"
)

// Session record retention (BRW-05): the project bound counts live records
// only, ended records past the retention window are pruned into tombstones,
// and a deleted machine's records are ended.

type retentionFixture struct {
	s        *Store
	db       *sql.DB
	ctx      context.Context
	first    Command
	second   Command
	p, other auth.Principal
	cert     *x509.Certificate
	template Template
}

func newRetentionFixture(t *testing.T) *retentionFixture {
	t.Helper()
	s, db, ctx, cert, start, template := execStoreFixture(t)
	second := execStoreMachine(t, s, ctx, cert, template, "retention-second")
	// node-b only carries seeded file transfers, so they never hold node-a's
	// two-transfer share and only the project bound is exercised.
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,last_heartbeat_at,capabilities,reported_generation,qualification_epoch) VALUES('node-b','lab','node-b',decode(repeat('bb',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',1,clock_timestamp(),'{}',repeat('d',64),1)`); e != nil {
		t.Fatal(e)
	}
	return &retentionFixture{s: s, db: db, ctx: ctx, first: start, second: second, p: terminalTestPrincipal(t, db, ctx, "operator"), other: terminalTestPrincipal(t, db, ctx, "operator"), cert: cert, template: template}
}

type retentionSurface struct {
	name, table string
	create      func(f *retentionFixture, p auth.Principal, machine, key string) (string, error)
	end         func(f *retentionFixture, p auth.Principal, machine, id string) error
	get         func(f *retentionFixture, p auth.Principal, machine, id string) error
	// age moves an ended record's times back by $2 (an interval).
	age string
	// seed copies record $1 into $2 rows keyed seed-<i>, live; $3 is the
	// first index. file transfers go to node-b.
	seed string
	// expire makes the seeded rows $1..$2 not live by expiry or by end.
	expire, finish string
}

func previewHostFor(key string) string {
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("r%x.preview.test", sum[:8])
}

var retentionSurfaces = []retentionSurface{
	{
		name: "terminal", table: "terminal_sessions",
		create: func(f *retentionFixture, p auth.Principal, machine, key string) (string, error) {
			r, _, e := f.s.CreateTerminal(f.ctx, p, execProject, machine, key, terminalTestSpec())
			return r.ID, e
		},
		end: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.CloseTerminal(f.ctx, p, execProject, machine, id)
			return e
		},
		get: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.GetTerminal(f.ctx, p, execProject, machine, id)
			return e
		},
		age: `UPDATE terminal_sessions SET created_at=created_at-$2::interval,expires_at=expires_at-$2::interval WHERE id=$1`,
		seed: `INSERT INTO terminal_sessions(id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,request_key,request_sha256,created_at,expires_at)
 SELECT md5('terminal-seed-'||i),md5('terminal-open-'||i),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,'seed-'||i,request_sha256,created_at,expires_at FROM terminal_sessions CROSS JOIN generate_series($3::int,$3::int+$2::int-1) i WHERE id=$1`,
		expire: `UPDATE terminal_sessions SET created_at=created_at-interval '2 hours',expires_at=expires_at-interval '2 hours' WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
		finish: `UPDATE terminal_sessions SET phase='closed' WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
	},
	{
		name: "desktop", table: "desktop_sessions",
		create: func(f *retentionFixture, p auth.Principal, machine, key string) (string, error) {
			r, _, e := f.s.CreateDesktop(f.ctx, p, execProject, machine, key, "view")
			return r.ID, e
		},
		end: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.RevokeDesktop(f.ctx, p, execProject, machine, id)
			return e
		},
		get: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.GetDesktop(f.ctx, p, execProject, machine, id)
			return e
		},
		age: `UPDATE desktop_sessions SET created_at=created_at-$2::interval,expires_at=expires_at-$2::interval,discovery_expires_at=discovery_expires_at-$2::interval,revoked_at=revoked_at-$2::interval WHERE id=$1`,
		seed: `INSERT INTO desktop_sessions(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,mode,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at)
 SELECT md5('desktop-seed-'||i),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,mode,discovery,phase,'seed-'||i,request_sha256,created_at,expires_at,discovery_expires_at FROM desktop_sessions CROSS JOIN generate_series($3::int,$3::int+$2::int-1) i WHERE id=$1`,
		expire: `UPDATE desktop_sessions SET created_at=created_at-interval '2 hours',expires_at=expires_at-interval '2 hours',discovery_expires_at=discovery_expires_at-interval '2 hours' WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
		finish: `UPDATE desktop_sessions SET phase='revoked',revoked_at=clock_timestamp() WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
	},
	{
		name: "file_transfer", table: "file_transfers",
		create: func(f *retentionFixture, p auth.Principal, machine, key string) (string, error) {
			r, _, e := f.s.CreateFileTransfer(f.ctx, p, execProject, machine, key, FileTransferInput{Action: "get", Name: "out.txt", MaxBytes: 1})
			return r.ID, e
		},
		end: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.ReleaseFileTransfer(f.ctx, p, execProject, machine, id)
			return e
		},
		get: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.GetFileTransfer(f.ctx, p, execProject, machine, id)
			return e
		},
		age: `UPDATE file_transfers SET ended_at=ended_at-$2::interval,body=jsonb_set(jsonb_set(body,'{expires_at}',to_jsonb((body->>'expires_at')::timestamptz-$2::interval)),'{created_at}',to_jsonb((body->>'created_at')::timestamptz-$2::interval)) WHERE id=$1`,
		seed: `INSERT INTO file_transfers(id,project_id,machine_id,user_id,auth_session_id,node_id,request_key,request_sha256,body)
 SELECT md5('transfer-seed-'||i),project_id,machine_id,user_id,auth_session_id,'node-b','seed-'||i,request_sha256,body FROM file_transfers CROSS JOIN generate_series($3::int,$3::int+$2::int-1) i WHERE id=$1`,
		// A transfer of a deleted machine stays in its phase and is ended.
		expire: `UPDATE file_transfers SET ended_at=clock_timestamp() WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
		finish: `UPDATE file_transfers SET body=jsonb_set(body,'{phase}','"canceled"') WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
	},
	{
		name: "preview", table: "preview_routes",
		create: func(f *retentionFixture, p auth.Principal, machine, key string) (string, error) {
			r, _, e := f.s.CreatePreview(f.ctx, p, execProject, machine, key, 8080, previewHostFor(key))
			return r.ID, e
		},
		end: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.RevokePreview(f.ctx, p, execProject, machine, id)
			return e
		},
		get: func(f *retentionFixture, p auth.Principal, machine, id string) error {
			_, e := f.s.GetPreview(f.ctx, p, execProject, machine, id)
			return e
		},
		age: `UPDATE preview_routes SET created_at=created_at-$2::interval,expires_at=expires_at-$2::interval,discovery_expires_at=discovery_expires_at-$2::interval,revoked_at=revoked_at-$2::interval WHERE id=$1`,
		seed: `INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at)
 SELECT md5('preview-seed-'||i),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,'seed'||i||'.preview.test',discovery,phase,'seed-'||i,request_sha256,created_at,expires_at,discovery_expires_at FROM preview_routes CROSS JOIN generate_series($3::int,$3::int+$2::int-1) i WHERE id=$1`,
		expire: `UPDATE preview_routes SET created_at=created_at-interval '2 hours',expires_at=expires_at-interval '2 hours',discovery_expires_at=discovery_expires_at-interval '2 hours' WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
		finish: `UPDATE preview_routes SET phase='revoked',revoked_at=clock_timestamp() WHERE request_key IN(SELECT 'seed-'||i FROM generate_series($1::int,$2::int) i)`,
	},
}

func (f *retentionFixture) exec(t *testing.T, q string, args ...any) int64 {
	t.Helper()
	r, e := f.db.ExecContext(f.ctx, q, args...)
	if e != nil {
		t.Fatal(q, e)
	}
	n, _ := r.RowsAffected()
	return n
}
func (f *retentionFixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if e := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); e != nil {
		t.Fatal(q, e)
	}
	return n
}

// TestSessionLifetimeBeyondProjectBound is the BRW-05 reproduction: every
// surface admits more than 1,024 records over a project's lifetime when each
// is ended before the next, with no pruning in between.
func TestSessionLifetimeBeyondProjectBound(t *testing.T) {
	for _, v := range retentionSurfaces {
		t.Run(v.name, func(t *testing.T) {
			f := newRetentionFixture(t)
			const total = MaxSessionProjectRecords + 8
			for i := 0; i < total; i++ {
				id, e := v.create(f, f.p, f.first.MachineID, fmt.Sprintf("lifetime-%d", i))
				if e != nil {
					t.Fatalf("record %d refused: %v", i, e)
				}
				if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
					t.Fatalf("record %d end: %v", i, e)
				}
			}
			if n := f.count(t, `SELECT count(*) FROM `+v.table+` WHERE project_id=$1`, execProject); n != total {
				t.Fatal("retained records", n)
			}
		})
	}
}

// TestSessionProjectBoundCountsLiveRecordsOnly holds the project bound at
// exactly 1,024 live records while ended records (closed or revoked, expired,
// or ended with their machine) never count.
func TestSessionProjectBoundCountsLiveRecordsOnly(t *testing.T) {
	for _, v := range retentionSurfaces {
		t.Run(v.name, func(t *testing.T) {
			f := newRetentionFixture(t)
			template, e := v.create(f, f.other, f.second.MachineID, "seed-0")
			if e != nil {
				t.Fatal(e)
			}
			// The third machine has no machine-bound record, and node-a holds
			// only bound-a, so the project bound is the one that refuses.
			third := execStoreMachine(t, f.s, f.ctx, f.cert, f.template, "retention-third")
			f.exec(t, `UPDATE file_transfers SET node_id='node-b' WHERE id=$1`, template)
			// 1,023 live records on the second machine, and 64 more that ended
			// by each route the surface has.
			f.exec(t, v.seed, template, MaxSessionProjectRecords-2+64, 1)
			f.exec(t, v.expire, MaxSessionProjectRecords-1, MaxSessionProjectRecords+30)
			f.exec(t, v.finish, MaxSessionProjectRecords+31, MaxSessionProjectRecords+62)
			a, e := v.create(f, f.p, f.first.MachineID, "bound-a")
			if e != nil {
				t.Fatal("1,024th live record refused while ended ones counted", e)
			}
			if _, e = v.create(f, f.p, third.MachineID, "bound-b"); !errors.Is(e, ErrQuotaExceeded) {
				t.Fatal("1,025th live record admitted", e)
			}
			if e = v.end(f, f.p, f.first.MachineID, a); e != nil {
				t.Fatal(e)
			}
			if _, e = v.create(f, f.p, third.MachineID, "bound-b"); e != nil {
				t.Fatal("ended record still counted", e)
			}
			// A replay of an existing key is not an admission.
			if _, e = v.create(f, f.p, f.first.MachineID, "bound-a"); e != nil {
				t.Fatal("bound blocked a replay", e)
			}
		})
	}
}

// TestSessionPruneTombstonesRecordsPastRetention prunes an ended record with
// its tickets and attachments once the window passed, keeps live and recent
// records, and refuses the pruned request key and ID forever.
func TestSessionPruneTombstonesRecordsPastRetention(t *testing.T) {
	for _, v := range retentionSurfaces {
		t.Run(v.name, func(t *testing.T) {
			f := newRetentionFixture(t)
			if e := f.s.SetSessionRecordRetention(48 * time.Hour); e != nil {
				t.Fatal(e)
			}
			old, e := v.create(f, f.p, f.first.MachineID, "old")
			if e != nil {
				t.Fatal(e)
			}
			addRetentionChildren(t, f, v.name, old)
			if e = v.end(f, f.p, f.first.MachineID, old); e != nil {
				t.Fatal(e)
			}
			if v.name == "file_transfer" && f.count(t, `SELECT count(*) FROM file_transfers WHERE id=$1 AND ended_at IS NOT NULL`, old) != 1 {
				t.Fatal("ended transfer has no ended_at")
			}
			f.exec(t, v.age, old, "72 hours")
			recent, e := v.create(f, f.p, f.first.MachineID, "recent")
			if e != nil {
				t.Fatal(e)
			}
			if e = v.end(f, f.p, f.first.MachineID, recent); e != nil {
				t.Fatal(e)
			}
			f.exec(t, v.age, recent, "36 hours")
			live, e := v.create(f, f.p, f.first.MachineID, "live")
			if e != nil {
				t.Fatal(e)
			}
			var userID, machineID string
			var requestSHA []byte
			if e = f.db.QueryRowContext(f.ctx, `SELECT user_id,machine_id,request_sha256 FROM `+v.table+` WHERE id=$1`, old).Scan(&userID, &machineID, &requestSHA); e != nil {
				t.Fatal(e)
			}
			got, e := f.s.RetainSessionRecords(f.ctx, 256)
			if e != nil || got.Pruned[v.name] != 1 || got.RetiredMachines != 0 {
				t.Fatal(got, e)
			}
			for _, other := range retentionSurfaces {
				if other.name != v.name && got.Pruned[other.name] != 0 {
					t.Fatal("other surface pruned", got)
				}
			}
			if f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id=$1`, old) != 0 || f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id IN($1,$2)`, recent, live) != 2 {
				t.Fatal("wrong records pruned")
			}
			if n := retentionChildren(t, f, v.name, old); n != 0 {
				t.Fatal("children kept", n)
			}
			key := sha256.Sum256([]byte("old"))
			if f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE surface=$1 AND id=$2 AND project_id=$3 AND machine_id=$4 AND user_id=$5 AND request_key_sha256=$6 AND request_sha256=$7 AND created_at<expires_at AND pruned_at>expires_at`, v.name, old, execProject, machineID, userID, key[:], requestSHA) != 1 {
				t.Fatal("tombstone does not describe the record")
			}
			if _, e = v.create(f, f.p, f.first.MachineID, "old"); !errors.Is(e, ErrConflict) {
				t.Fatal("pruned request key recreated a record", e)
			}
			if e = v.get(f, f.p, f.first.MachineID, old); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("pruned record readable or answered unlike an unknown ID", e)
			}
			if got, e = f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.Pruned[v.name] != 0 {
				t.Fatal("second pass", got, e)
			}
			// Shortening the window to its floor reaches the recent record.
			if e = f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
				t.Fatal(e)
			}
			if got, e = f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.Pruned[v.name] != 1 || f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id=$1`, live) != 1 {
				t.Fatal("floor pass", got, e)
			}
		})
	}
}

func TestSessionRecordRetentionBounds(t *testing.T) {
	s := &Store{}
	if s.sessionRecordRetention() != DefaultSessionRecordRetention || DefaultSessionRecordRetention != 30*24*time.Hour {
		t.Fatal("default")
	}
	for d, ok := range map[time.Duration]bool{0: true, MinSessionRecordRetention: true, MaxSessionRecordRetention: true, MinSessionRecordRetention - time.Second: false, MaxSessionRecordRetention + time.Second: false, -time.Hour: false} {
		if e := s.SetSessionRecordRetention(d); (e == nil) != ok {
			t.Fatal(d, e)
		}
	}
	if e := s.SetSessionRecordRetention(0); e != nil || s.sessionRecordRetention() != DefaultSessionRecordRetention {
		t.Fatal("zero restores the default")
	}
	if _, e := s.RetainSessionRecords(context.Background(), 0); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, e := s.RetainSessionRecords(context.Background(), 1025); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

func addRetentionChildren(t *testing.T, f *retentionFixture, surface, id string) {
	t.Helper()
	switch surface {
	case "terminal":
		f.exec(t, `INSERT INTO terminal_tickets(token_hash,terminal_id,user_id,auth_session_id,project_id,machine_id,machine_generation,mode,issued_at,expires_at) SELECT sha256(convert_to(id,'UTF8')),id,user_id,auth_session_id,project_id,machine_id,machine_generation,'control',clock_timestamp(),clock_timestamp()+interval '30 seconds' FROM terminal_sessions WHERE id=$1`, id)
	case "desktop":
		f.exec(t, `INSERT INTO desktop_tickets(token_hash,desktop_id,issued_at,expires_at) VALUES(sha256(convert_to($1,'UTF8')),$1,clock_timestamp(),clock_timestamp()+interval '20 seconds')`, id)
		f.exec(t, `INSERT INTO desktop_attachments(id,desktop_id,identity,created_at,leased_at,expires_at) VALUES(md5($1),$1,'{}',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '20 seconds')`, id)
	case "preview":
		f.exec(t, `INSERT INTO preview_tickets(token_hash,preview_id,issued_at,expires_at) VALUES(sha256(convert_to($1,'UTF8')),$1,clock_timestamp(),clock_timestamp()+interval '20 seconds')`, id)
		f.exec(t, `INSERT INTO preview_browser_sessions(id,preview_id,token_hash,created_at,expires_at) VALUES(md5($1),$1,sha256(convert_to('browser'||$1,'UTF8')),clock_timestamp(),clock_timestamp()+interval '5 minutes')`, id)
		f.exec(t, `INSERT INTO preview_attachments(id,preview_id,session_id,identity,created_at,leased_at,expires_at) VALUES(md5('a'||$1),$1,md5($1),'{}',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '20 seconds')`, id)
	}
	if retentionChildren(t, f, surface, id) == 0 && surface != "file_transfer" {
		t.Fatal("no children")
	}
}
func retentionChildren(t *testing.T, f *retentionFixture, surface, id string) int {
	t.Helper()
	return f.count(t, `SELECT (SELECT count(*) FROM terminal_tickets WHERE terminal_id=$1)+(SELECT count(*) FROM desktop_tickets WHERE desktop_id=$1)+(SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1)+(SELECT count(*) FROM preview_tickets WHERE preview_id=$1)+(SELECT count(*) FROM preview_browser_sessions WHERE preview_id=$1)+(SELECT count(*) FROM preview_attachments WHERE preview_id=$1)`, id)
}

// TestFileTransferPruneAgesUnstampedEndedRows covers transfers that ended
// before migration 0088 (no ended_at): they age from their expiry or their
// last cleanup attempt, whichever is later.
func TestFileTransferPruneAgesUnstampedEndedRows(t *testing.T) {
	f := newRetentionFixture(t)
	v := retentionSurfaces[2]
	var ids []string
	for _, key := range []string{"legacy-old", "legacy-cleanup"} {
		id, e := v.create(f, f.p, f.first.MachineID, key)
		if e != nil {
			t.Fatal(e)
		}
		if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
			t.Fatal(e)
		}
		f.exec(t, v.age, id, "72 hours")
		f.exec(t, `UPDATE file_transfers SET ended_at=NULL WHERE id=$1`, id)
		ids = append(ids, id)
	}
	f.exec(t, `UPDATE file_transfers SET cleanup_attempt_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, ids[1])
	open, e := v.create(f, f.other, f.second.MachineID, "legacy-open")
	if e != nil {
		t.Fatal(e)
	}
	f.exec(t, v.age, open, "72 hours")
	if e = f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
		t.Fatal(e)
	}
	got, e := f.s.RetainSessionRecords(f.ctx, 256)
	if e != nil || got.Pruned["file_transfer"] != 1 {
		t.Fatal(got, e)
	}
	if f.count(t, `SELECT count(*) FROM file_transfers WHERE id=$1`, ids[0]) != 0 || f.count(t, `SELECT count(*) FROM file_transfers WHERE id IN($1,$2)`, ids[1], open) != 2 {
		t.Fatal("wrong unstamped transfers pruned")
	}
}

// TestSessionRecordDatabaseGuards checks the 0088 backstops that hold even if
// a code path skips the store: no insert of a tombstoned key or ID, no removal
// of a live, recent or untombstoned row, and immutable tombstones.
func TestSessionRecordDatabaseGuards(t *testing.T) {
	f := newRetentionFixture(t)
	v := retentionSurfaces[0]
	old, e := v.create(f, f.p, f.first.MachineID, "guard-old")
	if e != nil {
		t.Fatal(e)
	}
	if e = v.end(f, f.p, f.first.MachineID, old); e != nil {
		t.Fatal(e)
	}
	live, e := v.create(f, f.p, f.first.MachineID, "guard-live")
	if e != nil {
		t.Fatal(e)
	}
	constraint := func(e error) string {
		var pe *pgconn.PgError
		if errors.As(e, &pe) {
			return pe.ConstraintName
		}
		return fmt.Sprint(e)
	}
	tombstone := `INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,request_sha256,created_at,expires_at) SELECT 'terminal',id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),request_sha256,created_at,expires_at FROM terminal_sessions WHERE id=$1`
	deleteWith := func(id string, withTombstone bool) error {
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(f.ctx, `DELETE FROM terminal_tickets WHERE terminal_id=$1`, id); e != nil {
			t.Fatal(e)
		}
		if withTombstone {
			if _, e = tx.ExecContext(f.ctx, tombstone, id); e != nil {
				t.Fatal(e)
			}
		}
		if _, e = tx.ExecContext(f.ctx, `DELETE FROM terminal_sessions WHERE id=$1`, id); e != nil {
			return e
		}
		return tx.Commit()
	}
	// Ended 23 hours ago: inside the database floor even with a tombstone.
	f.exec(t, v.age, old, "23 hours")
	if c := constraint(deleteWith(old, true)); c != "session_record_tombstone_required" {
		t.Fatal("recent row removed", c)
	}
	f.exec(t, v.age, old, "2 hours")
	if c := constraint(deleteWith(old, false)); c != "session_record_tombstone_required" {
		t.Fatal("row removed without its tombstone", c)
	}
	if c := constraint(deleteWith(live, true)); c != "session_record_tombstone_required" {
		t.Fatal("live row removed", c)
	}
	if e = deleteWith(old, true); e != nil {
		t.Fatal("tombstoned ended row kept", e)
	}
	// The tombstone refuses the key and the ID, whatever the code path.
	for _, q := range []string{
		`INSERT INTO terminal_sessions(id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,request_key,request_sha256,created_at,expires_at) SELECT md5('fresh-id'||$2),md5('fresh-open'),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,'closed','guard-old',request_sha256,created_at,expires_at FROM terminal_sessions WHERE id=$1`,
		`INSERT INTO terminal_sessions(id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,request_key,request_sha256,created_at,expires_at) SELECT $2,md5('fresh-open-2'),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,'closed','fresh-key',request_sha256,created_at,expires_at FROM terminal_sessions WHERE id=$1`,
		`UPDATE terminal_sessions SET request_key='guard-old' WHERE id=$1 AND id<>$2`,
	} {
		if _, e = f.db.ExecContext(f.ctx, q, live, old); constraint(e) != "session_record_tombstoned" {
			t.Fatal("tombstoned identity reused", q, e)
		}
	}
	for _, q := range []string{`UPDATE session_record_tombstones SET user_id='viewer'`, `DELETE FROM session_record_tombstones`, `TRUNCATE session_record_tombstones`} {
		if _, e = f.db.ExecContext(f.ctx, q); constraint(e) != "session_record_tombstone_immutable" {
			t.Fatal("tombstone changed", q, e)
		}
	}
}

// markMachineDeleted stands in for a completed deletion, which the
// deletion tests cover; retention reads only observed_state.
func markMachineDeleted(t *testing.T, f *retentionFixture, machine string) {
	t.Helper()
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE machines SET desired_state='deleted',observed_state='deleted' WHERE id='` + machine + `'`} {
		if _, e = tx.ExecContext(f.ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

// TestDeletedMachineRecordsAreRetired ends every live record of a deleted
// machine: terminals close, desktops and previews are revoked with their
// attachments, a never-dispatched transfer is canceled and a dispatched one
// is ended in its phase. Records of other machines are untouched.
func TestDeletedMachineRecordsAreRetired(t *testing.T) {
	f := newRetentionFixture(t)
	ids := map[string][2]string{}
	for _, v := range retentionSurfaces {
		gone, e := v.create(f, f.other, f.second.MachineID, "deleted-"+v.name)
		if e != nil {
			t.Fatal(v.name, e)
		}
		kept, e := v.create(f, f.p, f.first.MachineID, "kept-"+v.name)
		if e != nil {
			t.Fatal(v.name, e)
		}
		ids[v.name] = [2]string{gone, kept}
	}
	addRetentionChildren(t, f, "desktop", ids["desktop"][0])
	addRetentionChildren(t, f, "preview", ids["preview"][0])
	// The transfer reached a guest stage: a deleted machine's dispatched
	// transfer keeps its phase and gets no fabricated receipt.
	f.exec(t, `UPDATE file_transfers SET body=jsonb_set(jsonb_set(body,'{phase}','"releasing"'),'{command}','{"version":2}'),ticket_hash=decode(repeat('ab',32),'hex') WHERE id=$1`, ids["file_transfer"][0])
	before := f.count(t, `SELECT count(*) FROM file_transfers WHERE node_id=$1 AND `+transferLive, f.second.NodeID)
	markMachineDeleted(t, f, f.second.MachineID)
	got, e := f.s.RetainSessionRecords(f.ctx, 256)
	if e != nil || got.RetiredMachines != 1 {
		t.Fatal(got, e)
	}
	gone := func(i int) []any {
		return []any{ids["terminal"][i], ids["desktop"][i], ids["preview"][i], ids["file_transfer"][i]}
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM terminal_sessions WHERE id=$1 AND phase='closed' AND attachment_id IS NULL)+(SELECT count(*) FROM desktop_sessions WHERE id=$2 AND phase='revoked' AND revoked_at IS NOT NULL)+(SELECT count(*) FROM preview_routes WHERE id=$3 AND phase='revoked' AND revoked_at IS NOT NULL)+(SELECT count(*) FROM file_transfers WHERE id=$4 AND ended_at IS NOT NULL AND body->>'phase'='releasing' AND ticket_hash IS NULL)`, gone(0)...); n != 4 {
		t.Fatal("deleted machine records not ended", n)
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1 AND revoked_at IS NULL)+(SELECT count(*) FROM preview_attachments WHERE preview_id=$2 AND revoked_at IS NULL)`, ids["desktop"][0], ids["preview"][0]); n != 0 {
		t.Fatal("attachments live", n)
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive+`)+(SELECT count(*) FROM desktop_sessions WHERE id=$2 AND `+desktopLive+`)+(SELECT count(*) FROM preview_routes WHERE id=$3 AND `+previewLive+`)+(SELECT count(*) FROM file_transfers WHERE id=$4 AND `+transferLive+`)`, gone(1)...); n != 4 {
		t.Fatal("other machine records touched", n)
	}
	if after := f.count(t, `SELECT count(*) FROM file_transfers WHERE node_id=$1 AND `+transferLive, f.second.NodeID); after != before-1 {
		t.Fatal("deleted machine transfer still holds its node share", before, after)
	}
	// node-a held two open transfers; the ended one no longer takes a share,
	// so a third machine on node-a is admitted.
	third := execStoreMachine(t, f.s, f.ctx, f.cert, f.template, "retention-third")
	if _, e = retentionSurfaces[2].create(f, f.p, third.MachineID, "after-delete"); e != nil {
		t.Fatal("ended transfer still counted in the node share", e)
	}
	if got, e = f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.RetiredMachines != 0 {
		t.Fatal("second pass", got, e)
	}
}

// TestDeletedMachineCancelsUndispatchedTransfer: a transfer that never got a
// command is canceled, the shape a never-dispatched release has.
func TestDeletedMachineCancelsUndispatchedTransfer(t *testing.T) {
	f := newRetentionFixture(t)
	id, e := retentionSurfaces[2].create(f, f.other, f.second.MachineID, "undispatched")
	if e != nil {
		t.Fatal(e)
	}
	markMachineDeleted(t, f, f.second.MachineID)
	if got, e := f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.RetiredMachines != 1 {
		t.Fatal(got, e)
	}
	r, e := scanTransfer(f.db.QueryRowContext(f.ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1`, id))
	if e != nil || r.Phase != "canceled" || r.Command != nil || f.count(t, `SELECT count(*) FROM file_transfers WHERE id=$1 AND ended_at IS NOT NULL`, id) != 1 {
		t.Fatal(r.Phase, e)
	}
}

// TestSessionAdmissionRacesPrune runs replays of ended records, fresh
// admissions at the project bound and the prune together. The bound is never
// exceeded, a pruned key never yields a new record, and every old key ends as
// exactly its original row or its tombstone.
func TestSessionAdmissionRacesPrune(t *testing.T) {
	for _, v := range []retentionSurface{retentionSurfaces[0], retentionSurfaces[3]} {
		t.Run(v.name, func(t *testing.T) {
			f := newRetentionFixture(t)
			if e := f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
				t.Fatal(e)
			}
			const old = 160
			original := make([]string, old)
			for i := range original {
				id, e := v.create(f, f.p, f.first.MachineID, fmt.Sprintf("race-%d", i))
				if e != nil {
					t.Fatal(e)
				}
				if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
					t.Fatal(e)
				}
				f.exec(t, v.age, id, "72 hours")
				original[i] = id
			}
			template, e := v.create(f, f.other, f.second.MachineID, "seed-0")
			if e != nil {
				t.Fatal(e)
			}
			f.exec(t, v.seed, template, MaxSessionProjectRecords-2, 1)
			var fresh []auth.Principal
			for i := 0; i < 4; i++ {
				fresh = append(fresh, terminalTestPrincipal(t, f.db, f.ctx, "operator"))
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			var failures []string
			fail := func(format string, args ...any) {
				mu.Lock()
				failures = append(failures, fmt.Sprintf(format, args...))
				mu.Unlock()
			}
			admitted := 0
			done := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					got, e := f.s.RetainSessionRecords(f.ctx, 4)
					if e != nil {
						fail("prune: %v", e)
						return
					}
					var left int
					if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM `+v.table+` WHERE request_key LIKE 'race-%'`).Scan(&left); e != nil {
						fail("count: %v", e)
						return
					}
					if got.Pruned[v.name] == 0 && left == 0 {
						close(done)
						return
					}
				}
			}()
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					order := rand.New(rand.NewSource(int64(g))).Perm(old)
					for _, i := range order {
						id, e := v.create(f, f.p, f.first.MachineID, fmt.Sprintf("race-%d", i))
						switch {
						case e == nil && id != original[i]:
							fail("key race-%d recreated as %s", i, id)
						case e != nil && !errors.Is(e, ErrConflict):
							fail("replay race-%d: %v", i, e)
						}
					}
				}(g)
			}
			for g, p := range fresh {
				wg.Add(1)
				go func(g int, p auth.Principal) {
					defer wg.Done()
					for j := 0; ; j++ {
						select {
						case <-done:
							return
						default:
						}
						machine := f.first.MachineID
						_, e := v.create(f, p, machine, fmt.Sprintf("fresh-%d-%d", g, j))
						switch {
						case e == nil:
							mu.Lock()
							admitted++
							mu.Unlock()
						case !errors.Is(e, ErrQuotaExceeded):
							fail("fresh %d-%d: %v", g, j, e)
							return
						}
						if j > 4000 {
							fail("prune did not finish")
							return
						}
					}
				}(g, p)
			}
			wg.Wait()
			if len(failures) > 0 {
				t.Fatal(failures)
			}
			if admitted != 1 {
				t.Fatal("fresh admissions at the bound", admitted)
			}
			live := map[string]string{"terminal": terminalLive, "preview": previewLive}[v.name]
			if n := f.count(t, `SELECT count(*) FROM `+v.table+` WHERE project_id=$1 AND `+live, execProject); n != MaxSessionProjectRecords {
				t.Fatal("live records", n)
			}
			for i, id := range original {
				key := fmt.Sprintf("race-%d", i)
				digest := sha256.Sum256([]byte(key))
				rows := f.count(t, `SELECT count(*) FROM `+v.table+` WHERE project_id=$1 AND request_key=$2`, execProject, key)
				tombs := f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE surface=$1 AND id=$2 AND request_key_sha256=$3`, v.name, id, digest[:])
				if rows != 0 || tombs != 1 {
					t.Fatal("key", key, rows, tombs)
				}
			}
		})
	}
}

// TestSessionPruneInterruptedLeavesNoPartialBatch interrupts a prune that
// waits on a locked record, by deadline and by killing its database session.
// A project batch is one transaction: it either moved every record to its
// tombstone or left all of them, and the next pass completes it.
func TestSessionPruneInterruptedLeavesNoPartialBatch(t *testing.T) {
	for _, kill := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "backend-killed"}[kill], func(t *testing.T) {
			f := newRetentionFixture(t)
			if e := f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
				t.Fatal(e)
			}
			v := retentionSurfaces[0]
			var ids []string
			for i := 0; i < 3; i++ {
				id, e := v.create(f, f.p, f.first.MachineID, fmt.Sprintf("interrupt-%d", i))
				if e != nil {
					t.Fatal(e)
				}
				if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
					t.Fatal(e)
				}
				f.exec(t, v.age, id, "72 hours")
				ids = append(ids, id)
			}
			holder, e := f.db.BeginTx(f.ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer holder.Rollback()
			if _, e = holder.ExecContext(f.ctx, `SELECT id FROM terminal_sessions WHERE id=$1 FOR UPDATE`, ids[2]); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
			if !kill {
				cancel()
				ctx, cancel = context.WithTimeout(f.ctx, 750*time.Millisecond)
			}
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, e := f.s.RetainSessionRecords(ctx, 256)
				result <- e
			}()
			if kill {
				deadline := time.Now().Add(20 * time.Second)
				for {
					var killed bool
					e := f.db.QueryRowContext(f.ctx, `SELECT COALESCE(bool_or(pg_terminate_backend(pid)),false) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event_type='Lock' AND application_name=current_setting('application_name') AND query LIKE '%FROM terminal_sessions WHERE project_id=%FOR UPDATE%'`).Scan(&killed)
					if e != nil {
						t.Fatal(e)
					}
					if killed {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("prune never waited on the locked record")
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			if e = <-result; e == nil {
				t.Fatal("interrupted prune reported success")
			}
			if n := f.count(t, `SELECT count(*) FROM terminal_sessions WHERE id IN($1,$2,$3)`, ids[0], ids[1], ids[2]); n != 3 {
				t.Fatal("partial batch committed", n)
			}
			if n := f.count(t, `SELECT count(*) FROM session_record_tombstones`); n != 0 {
				t.Fatal("tombstones without their prune", n)
			}
			if e = holder.Rollback(); e != nil {
				t.Fatal(e)
			}
			got, e := f.s.RetainSessionRecords(f.ctx, 256)
			if e != nil || got.Pruned["terminal"] != 3 {
				t.Fatal("resumed prune", got, e)
			}
			if n := f.count(t, `SELECT count(*) FROM session_record_tombstones t WHERE t.surface='terminal' AND NOT EXISTS(SELECT 1 FROM terminal_sessions s WHERE s.id=t.id)`); n != 3 {
				t.Fatal("tombstones", n)
			}
		})
	}
}

// TestDeletedMachineRetirementInterrupted interrupts the retirement of a
// deleted machine's records: it is one transaction per machine, so either all
// of the machine's records are ended or none is, and the next pass finishes.
func TestDeletedMachineRetirementInterrupted(t *testing.T) {
	f := newRetentionFixture(t)
	var ids []string
	for _, v := range retentionSurfaces {
		id, e := v.create(f, f.other, f.second.MachineID, "interrupted-"+v.name)
		if e != nil {
			t.Fatal(v.name, e)
		}
		ids = append(ids, id)
	}
	markMachineDeleted(t, f, f.second.MachineID)
	holder, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	// The preview row is updated after the terminal and desktop rows.
	if _, e = holder.ExecContext(f.ctx, `SELECT id FROM preview_routes WHERE id=$1 FOR UPDATE`, ids[3]); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 750*time.Millisecond)
	defer cancel()
	if _, e = f.s.RetainSessionRecords(ctx, 256); e == nil {
		t.Fatal("interrupted retirement reported success")
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive+`)+(SELECT count(*) FROM desktop_sessions WHERE id=$2 AND `+desktopLive+`)`, ids[0], ids[1]); n != 2 {
		t.Fatal("partial retirement committed", n)
	}
	if e = holder.Rollback(); e != nil {
		t.Fatal(e)
	}
	got, e := f.s.RetainSessionRecords(f.ctx, 256)
	if e != nil || got.RetiredMachines != 1 {
		t.Fatal(got, e)
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive+`)+(SELECT count(*) FROM desktop_sessions WHERE id=$2 AND `+desktopLive+`)+(SELECT count(*) FROM preview_routes WHERE id=$4 AND `+previewLive+`)+(SELECT count(*) FROM file_transfers WHERE id=$3 AND `+transferLive+`)`, ids[0], ids[1], ids[2], ids[3]); n != 0 {
		t.Fatal("records still live", n)
	}
}

// TestDeletedMachineUnderRebootRetirementIsSkipped: a machine under reboot
// retirement is fenced; its records are left for the reboot flow and do not
// fail the pass for other machines.
func TestDeletedMachineUnderRebootRetirementIsSkipped(t *testing.T) {
	f := newRetentionFixture(t)
	id, e := retentionSurfaces[0].create(f, f.other, f.second.MachineID, "fenced")
	if e != nil {
		t.Fatal(e)
	}
	markMachineDeleted(t, f, f.second.MachineID)
	other, e := retentionSurfaces[0].create(f, f.p, f.first.MachineID, "unfenced")
	if e != nil {
		t.Fatal(e)
	}
	markMachineDeleted(t, f, f.first.MachineID)
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	// Only the row's existence matters to the fence; replica mode skips the
	// registration foreign key this fixture does not build.
	for _, q := range []string{`SET LOCAL session_replication_role=replica`, `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(md5('fence'),'unbuilt-registration','` + f.second.NodeID + `','` + f.second.MachineID + `','` + execProject + `','admin','fence',1,repeat('f',64),'{}','{}')`} {
		if _, e = tx.ExecContext(f.ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if got, e := f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.RetiredMachines != 1 {
		t.Fatal(got, e)
	}
	if f.count(t, `SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive, other) != 0 {
		t.Fatal("unfenced deleted machine record kept live")
	}
	if f.count(t, `SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive, id) != 1 {
		t.Fatal("fenced record changed")
	}
}

// TestRetireMachineSessionsRechecksDeletion: the per-machine transaction
// re-reads the machine under its row lock and ends nothing on a machine that
// is not deleted, whatever the candidate scan saw.
func TestRetireMachineSessionsRechecksDeletion(t *testing.T) {
	f := newRetentionFixture(t)
	id, e := retentionSurfaces[0].create(f, f.p, f.first.MachineID, "running")
	if e != nil {
		t.Fatal(e)
	}
	if changed, err := f.s.retireMachineSessions(f.ctx, f.first.MachineID); err != nil || changed {
		t.Fatal("retired running machine", changed, err)
	}
	if f.count(t, `SELECT count(*) FROM terminal_sessions WHERE id=$1 AND `+terminalLive, id) != 1 {
		t.Fatal("running machine record ended")
	}
}

// TestSessionPruneWaitsForProjectAdmissionLock: the prune takes the
// project's admission lock before it touches a row, so an admission holding
// it finishes its lookup, tombstone check and insert first.
func TestSessionPruneWaitsForProjectAdmissionLock(t *testing.T) {
	f := newRetentionFixture(t)
	if e := f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
		t.Fatal(e)
	}
	v := retentionSurfaces[0]
	id, e := v.create(f, f.p, f.first.MachineID, "locked")
	if e != nil {
		t.Fatal(e)
	}
	if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
		t.Fatal(e)
	}
	f.exec(t, v.age, id, "72 hours")
	holder, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if e = execLock(f.ctx, holder, "terminal-project:"+execProject); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 750*time.Millisecond)
	defer cancel()
	if got, e := f.s.RetainSessionRecords(ctx, 256); e == nil || got.Pruned["terminal"] != 0 {
		t.Fatal("prune ran inside a held admission lock", got, e)
	}
	if f.count(t, `SELECT count(*) FROM terminal_sessions WHERE id=$1`, id) != 1 {
		t.Fatal("record pruned under the admission lock")
	}
	if e = holder.Rollback(); e != nil {
		t.Fatal(e)
	}
	if got, e := f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.Pruned["terminal"] != 1 {
		t.Fatal(got, e)
	}
}

// TestFileTransferEndedAtKeptOnLaterSave: a later save of an ended transfer
// (a released receipt after committed, a repeated cleanup) keeps the first
// end time, so retention is not restarted.
func TestFileTransferEndedAtKeptOnLaterSave(t *testing.T) {
	f := newRetentionFixture(t)
	v := retentionSurfaces[2]
	id, e := v.create(f, f.p, f.first.MachineID, "saved")
	if e != nil {
		t.Fatal(e)
	}
	if e = v.end(f, f.p, f.first.MachineID, id); e != nil {
		t.Fatal(e)
	}
	f.exec(t, `UPDATE file_transfers SET ended_at=ended_at-interval '72 hours' WHERE id=$1`, id)
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	r, e := scanTransfer(tx.QueryRowContext(f.ctx, `SELECT body,user_id,auth_session_id FROM file_transfers WHERE id=$1 FOR UPDATE`, id))
	if e != nil {
		t.Fatal(e)
	}
	if e = saveTransfer(f.ctx, tx, r); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if f.count(t, `SELECT count(*) FROM file_transfers WHERE id=$1 AND ended_at<clock_timestamp()-interval '71 hours'`, id) != 1 {
		t.Fatal("end time restamped")
	}
}

// TestFileTransferOpenRowNeverDeleted: an open transfer, however old and even
// with a forged tombstone, cannot be removed (the 0088 delete guard).
func TestFileTransferOpenRowNeverDeleted(t *testing.T) {
	f := newRetentionFixture(t)
	v := retentionSurfaces[2]
	id, e := v.create(f, f.p, f.first.MachineID, "open")
	if e != nil {
		t.Fatal(e)
	}
	f.exec(t, v.age, id, "72 hours")
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range []string{
		`INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,request_sha256,created_at,expires_at) SELECT 'file_transfer',` + v.tombstoneColumnsAfterSurface() + ` FROM file_transfers WHERE id=$1`,
		`DELETE FROM file_transfers WHERE id=$1`,
	} {
		if _, e = tx.ExecContext(f.ctx, q, id); e != nil {
			t.Fatal(q, e)
		}
	}
	var pe *pgconn.PgError
	if e = tx.Commit(); !errors.As(e, &pe) || pe.ConstraintName != "session_record_tombstone_required" {
		t.Fatal("open transfer removed", e)
	}
}

func (v retentionSurface) tombstoneColumnsAfterSurface() string {
	return `id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),request_sha256,(body->>'created_at')::timestamptz,(body->>'expires_at')::timestamptz`
}

// TestPrunedPreviewHostIsNeverReissued keeps SEC-08 across pruning: the
// tombstone holds the route's host, so neither the store nor a direct insert
// can bind it to another route, and a route cannot be removed without it.
func TestPrunedPreviewHostIsNeverReissued(t *testing.T) {
	f := newRetentionFixture(t)
	if e := f.s.SetSessionRecordRetention(MinSessionRecordRetention); e != nil {
		t.Fatal(e)
	}
	v := retentionSurfaces[3]
	host := previewHostFor("pruned-host")
	r, _, e := f.s.CreatePreview(f.ctx, f.p, execProject, f.first.MachineID, "pruned-host", 8080, host)
	if e != nil {
		t.Fatal(e)
	}
	if e = v.end(f, f.p, f.first.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	f.exec(t, v.age, r.ID, "72 hours")
	// A forged tombstone without the host cannot cover the route's removal.
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,request_sha256,created_at,expires_at,preview_host) SELECT 'preview',id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),request_sha256,created_at,expires_at,'other.preview.test' FROM preview_routes WHERE id=$1`,
		`DELETE FROM preview_routes WHERE id=$1`,
	} {
		if _, e = tx.ExecContext(f.ctx, q, r.ID); e != nil {
			t.Fatal(q, e)
		}
	}
	var pe *pgconn.PgError
	if e = tx.Commit(); !errors.As(e, &pe) || pe.ConstraintName != "session_record_tombstone_required" {
		t.Fatal("route removed without its host", e)
	}
	if got, e := f.s.RetainSessionRecords(f.ctx, 256); e != nil || got.Pruned["preview"] != 1 {
		t.Fatal(got, e)
	}
	if f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE surface='preview' AND id=$1 AND preview_host=$2`, r.ID, host) != 1 {
		t.Fatal("tombstone does not hold the host")
	}
	for _, p := range []auth.Principal{f.p, f.other} {
		if _, _, e = f.s.CreatePreview(f.ctx, p, execProject, f.second.MachineID, "another-key", 8080, host); !errors.Is(e, ErrConflict) {
			t.Fatal("pruned host reissued", e)
		}
	}
	live, _, e := f.s.CreatePreview(f.ctx, f.p, execProject, f.first.MachineID, "live-host", 8080, previewHostFor("live-host"))
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at) SELECT md5('rebound'),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,$2,discovery,phase,'rebound',request_sha256,created_at,expires_at,discovery_expires_at FROM preview_routes WHERE id=$1`,
		`UPDATE preview_routes SET expected_host=$2 WHERE id=$1`,
	} {
		if _, e = f.db.ExecContext(f.ctx, q, live.ID, host); !errors.As(e, &pe) || pe.ConstraintName != "session_record_tombstoned" {
			t.Fatal("pruned host bound by SQL", q, e)
		}
	}
}

// TestPrunedPreviewHostRacesCreate keeps SEC-08 while a prune is in flight. A
// prune of another project holds no admission lock the create takes, so the
// prune here is a raw transaction: it writes the route's tombstone and deletes
// the route, then stays open while a create names the same host. The create
// must wait for the prune and then answer 409. Without the host lock it
// passed the tombstone check before the prune committed and took the host as
// soon as the route's unique index entry died with the prune's delete.
func TestPrunedPreviewHostRacesCreate(t *testing.T) {
	f := newRetentionFixture(t)
	v := retentionSurfaces[3]
	host := previewHostFor("raced-host")
	r, _, e := f.s.CreatePreview(f.ctx, f.p, execProject, f.first.MachineID, "raced-host", 8080, host)
	if e != nil {
		t.Fatal(e)
	}
	if e = v.end(f, f.p, f.first.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	f.exec(t, v.age, r.ID, "72 hours")
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, q := range []string{
		`INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,request_sha256,created_at,expires_at,ended_at,preview_host) SELECT 'preview',id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),request_sha256,created_at,expires_at,revoked_at,expected_host FROM preview_routes WHERE id=$1`,
		`DELETE FROM preview_routes WHERE id=$1`,
	} {
		if _, e = tx.ExecContext(f.ctx, q, r.ID); e != nil {
			t.Fatal(q, e)
		}
	}
	type created struct {
		id string
		e  error
	}
	done := make(chan created, 1)
	go func() {
		r, _, e := f.s.CreatePreview(f.ctx, f.other, execProject, f.second.MachineID, "race-taker", 8080, host)
		done <- created{r.ID, e}
	}()
	for deadline := time.Now().Add(10 * time.Second); ; {
		select {
		case got := <-done:
			t.Fatal("create finished while the prune was open", got.id, got.e)
		default:
		}
		if f.count(t, `SELECT count(*) FROM pg_locks WHERE NOT granted`) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("create never waited for the prune")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if got := <-done; !errors.Is(got.e, ErrConflict) {
		t.Fatal("host reissued while its route was pruned", got.id, got.e)
	}
	if n := f.count(t, `SELECT count(*) FROM preview_routes WHERE expected_host=$1`, host); n != 0 {
		t.Fatal("routes holding the pruned host", n)
	}
}
