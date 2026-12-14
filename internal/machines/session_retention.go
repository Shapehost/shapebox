package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Session record retention (register BRW-05, docs/session-record-retention.md).
//
// Terminal sessions, desktop sessions, file transfers and preview routes count
// against their project's 1,024 admission bound only while live:
//
//   - a terminal session until it is closed or expires;
//   - a desktop session or preview route until it is revoked or expires;
//   - a file transfer until it is released, committed or canceled, or until
//     its machine is deleted while it is still open (ended_at).
//
// A record that has been ended for the retention window is pruned with its
// tickets and attachments, in its project's admission lock, and leaves a
// body-less tombstone (migration 0088) that refuses its ID and request key
// forever. Lock order: the project admission lock, then the record rows; the
// prune never locks a machine row. Retirement of a deleted machine's records
// takes the machine row FOR SHARE, then the record rows, the order of every
// fresh writer (execRuntime locks the machine before the record).

const (
	// MaxSessionProjectRecords is the per-project bound on live records of
	// each surface.
	MaxSessionProjectRecords = 1024
	// DefaultSessionRecordRetention keeps ended records for support for 30 days.
	DefaultSessionRecordRetention = 30 * 24 * time.Hour
	// MinSessionRecordRetention matches the database floor of migration 0088.
	MinSessionRecordRetention = 24 * time.Hour
	MaxSessionRecordRetention = 365 * 24 * time.Hour

	terminalLive = `phase<>'closed' AND expires_at>clock_timestamp()`
	desktopLive  = `revoked_at IS NULL AND expires_at>clock_timestamp()`
	previewLive  = desktopLive
	transferLive = `ended_at IS NULL AND body->>'phase' NOT IN('released','committed','canceled')`
)

// SetSessionRecordRetention configures how long ended records are kept.
// Zero restores DefaultSessionRecordRetention.
func (s *Store) SetSessionRecordRetention(d time.Duration) error {
	if d == 0 {
		d = DefaultSessionRecordRetention
	}
	if d < MinSessionRecordRetention || d > MaxSessionRecordRetention {
		return ErrInvalid
	}
	s.sessionRetention = d
	return nil
}
func (s *Store) sessionRecordRetention() time.Duration {
	if s.sessionRetention == 0 {
		return DefaultSessionRecordRetention
	}
	return s.sessionRetention
}

// sessionKeyPruned reports a request key whose record was pruned. Callers hold
// the surface's project admission lock, which the prune also takes, so the
// key cannot be pruned between the idempotency lookup and this check.
func sessionKeyPruned(ctx context.Context, tx *sql.Tx, surface, project, key string) error {
	digest := sha256.Sum256([]byte(key))
	var pruned bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM session_record_tombstones WHERE surface=$1 AND project_id=$2 AND request_key_sha256=$3)`, surface, project, digest[:]).Scan(&pruned); e != nil {
		return e
	}
	if pruned {
		return ErrConflict
	}
	return nil
}

type sessionSurface struct {
	name, table, lock string
	// prunable selects rows ended at or before $1.
	prunable, order string
	// children deletes a pruned record's dependent rows; $1 is the JSON ID list.
	children []string
	// ended is the tombstone's ended_at: the recorded end, if the table has one.
	ended string
}

var sessionSurfaces = []sessionSurface{
	{name: "terminal", table: "terminal_sessions", lock: "terminal-project:", prunable: `expires_at<=$1`, order: `expires_at,id`, ended: `NULL::timestamptz`,
		children: []string{`DELETE FROM terminal_tickets WHERE terminal_id IN(SELECT jsonb_array_elements_text($1::jsonb))`}},
	{name: "desktop", table: "desktop_sessions", lock: "desktop-project:", prunable: `expires_at<=$1`, order: `expires_at,id`, ended: `revoked_at`,
		children: []string{`DELETE FROM desktop_tickets WHERE desktop_id IN(SELECT jsonb_array_elements_text($1::jsonb))`, `DELETE FROM desktop_attachments WHERE desktop_id IN(SELECT jsonb_array_elements_text($1::jsonb))`}},
	{name: "file_transfer", table: "file_transfers", lock: "file-transfer-project:", prunable: `(ended_at<=$1 OR (ended_at IS NULL AND body->>'phase' IN('released','committed','canceled') AND GREATEST((body->>'expires_at')::timestamptz,cleanup_attempt_at)<=$1))`, order: `COALESCE(ended_at,(body->>'expires_at')::timestamptz),id`, ended: `ended_at`},
	{name: "preview", table: "preview_routes", lock: "preview-project:", prunable: `expires_at<=$1`, order: `expires_at,id`, ended: `revoked_at`,
		children: []string{`DELETE FROM preview_tickets WHERE preview_id IN(SELECT jsonb_array_elements_text($1::jsonb))`, `DELETE FROM preview_attachments WHERE preview_id IN(SELECT jsonb_array_elements_text($1::jsonb))`, `DELETE FROM preview_browser_sessions WHERE preview_id IN(SELECT jsonb_array_elements_text($1::jsonb))`}},
}

func (v sessionSurface) tombstoneColumns() string {
	created, expires := `created_at`, `expires_at`
	if v.table == "file_transfers" {
		created, expires = `(body->>'created_at')::timestamptz`, `(body->>'expires_at')::timestamptz`
	}
	host := `NULL`
	if v.table == "preview_routes" {
		// SEC-08: the tombstone keeps the host reserved for this route.
		host = `expected_host`
	}
	return `'` + v.name + `',id,project_id,machine_id,user_id,sha256(convert_to(request_key,'UTF8')),request_sha256,` + created + `,` + expires + `,` + v.ended + `,` + host
}

// SessionRecordRetention reports one bounded retention pass.
type SessionRecordRetention struct {
	// RetiredMachines counts deleted machines whose live records were ended.
	RetiredMachines int `json:"retired_machines"`
	// Pruned counts records moved to tombstones, by surface.
	Pruned map[string]int `json:"pruned"`
}

// RetainSessionRecords runs one bounded pass: it ends the live records of at
// most limit deleted machines, then prunes at most limit ended records of each
// surface. Each machine and each project batch is its own transaction, so an
// interrupted pass leaves every record either untouched or fully pruned with
// its tombstone, and the next pass continues.
func (s *Store) RetainSessionRecords(ctx context.Context, limit int) (SessionRecordRetention, error) {
	out := SessionRecordRetention{Pruned: map[string]int{}}
	if limit < 1 || limit > 1024 {
		return out, ErrInvalid
	}
	n, err := s.retireDeletedMachineSessions(ctx, limit)
	out.RetiredMachines = n
	for _, v := range sessionSurfaces {
		pruned, e := s.pruneSessionSurface(ctx, v, limit)
		out.Pruned[v.name] = pruned
		if err == nil {
			err = e
		}
	}
	return out, err
}

// retireDeletedMachineSessions ends every live record of a machine whose
// deletion completed: it closes terminals, revokes desktops and previews with
// their attachments, cancels never-dispatched file transfers and marks the
// rest ended (the guest that held their stage is gone). Machines under reboot
// retirement are skipped; their records are fenced.
func (s *Store) retireDeletedMachineSessions(ctx context.Context, limit int) (int, error) {
	rows, e := s.db.QueryContext(ctx, `SELECT DISTINCT live.machine_id FROM (
 SELECT machine_id FROM terminal_sessions WHERE `+terminalLive+`
 UNION ALL SELECT machine_id FROM desktop_sessions WHERE `+desktopLive+`
 UNION ALL SELECT machine_id FROM preview_routes WHERE `+previewLive+`
 UNION ALL SELECT machine_id FROM file_transfers WHERE `+transferLive+`) live
 JOIN machines m ON m.id=live.machine_id
 WHERE m.observed_state='deleted' AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements r WHERE r.machine_id=m.id)
 ORDER BY live.machine_id LIMIT $1`, limit)
	if e != nil {
		return 0, e
	}
	var machines []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return 0, e
		}
		machines = append(machines, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	done := 0
	var first error
	for _, machine := range machines {
		changed, e := s.retireMachineSessions(ctx, machine)
		if e != nil {
			if first == nil {
				first = e
			}
			if ctx.Err() != nil {
				return done, first
			}
			continue
		}
		if changed {
			done++
		}
	}
	return done, first
}

func (s *Store) retireMachineSessions(ctx context.Context, machine string) (bool, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	var deleted bool
	if e = tx.QueryRowContext(ctx, `SELECT observed_state='deleted' FROM machines WHERE id=$1 FOR SHARE`, machine).Scan(&deleted); e != nil {
		return false, e
	}
	// A reboot retirement can commit while the machine lock is pending.
	// Use a fresh statement snapshot after the wait to observe its hold.
	var fenced bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=$1)`, machine).Scan(&fenced); e != nil {
		return false, e
	}
	if !deleted || fenced {
		return false, tx.Commit()
	}
	// Another worker can finish a candidate between selection and the
	// updates. Count the machine only if this transaction changed a row.
	changed := false
	for _, q := range []string{
		`UPDATE terminal_sessions SET phase='closed',revision=revision+1,attachment_id=NULL,attachment_expires_at=NULL WHERE machine_id=$1 AND phase<>'closed'`,
		`UPDATE desktop_sessions SET phase='revoked',revoked_at=clock_timestamp() WHERE machine_id=$1 AND revoked_at IS NULL`,
		`UPDATE desktop_attachments SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL AND desktop_id IN(SELECT id FROM desktop_sessions WHERE machine_id=$1)`,
		`UPDATE preview_routes SET phase='revoked',revoked_at=clock_timestamp() WHERE machine_id=$1 AND revoked_at IS NULL`,
		`UPDATE preview_attachments SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL AND preview_id IN(SELECT id FROM preview_routes WHERE machine_id=$1)`,
		`UPDATE file_transfers SET body=CASE WHEN body->'command' IS NULL OR body->'command'='null'::jsonb THEN jsonb_set(body,'{phase}','"canceled"') ELSE body END,ended_at=clock_timestamp(),ticket_hash=NULL,attachment_expires_at=NULL WHERE machine_id=$1 AND ` + transferLive,
	} {
		result, err := tx.ExecContext(ctx, q, machine)
		if err != nil {
			return false, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		changed = changed || n > 0
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return changed, nil
}

func (s *Store) pruneSessionSurface(ctx context.Context, v sessionSurface, limit int) (int, error) {
	// One cutoff per pass, from the database clock the 0088 floor uses.
	var cutoff time.Time
	if e := s.db.QueryRowContext(ctx, `SELECT clock_timestamp()-$1*interval '1 second'`, int64(s.sessionRecordRetention()/time.Second)).Scan(&cutoff); e != nil {
		return 0, e
	}
	rows, e := s.db.QueryContext(ctx, `SELECT project_id,jsonb_agg(id ORDER BY id)::text FROM (SELECT project_id,id FROM `+v.table+` WHERE `+v.prunable+` ORDER BY `+v.order+` LIMIT $2) c GROUP BY project_id ORDER BY project_id`, cutoff, limit)
	if e != nil {
		return 0, e
	}
	type batch struct{ project, ids string }
	var batches []batch
	for rows.Next() {
		var b batch
		if e = rows.Scan(&b.project, &b.ids); e != nil {
			rows.Close()
			return 0, e
		}
		batches = append(batches, b)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	pruned := 0
	var first error
	for _, b := range batches {
		n, err := s.pruneSessionBatch(ctx, v, b.project, b.ids, cutoff)
		pruned += n
		if err != nil {
			if first == nil {
				first = err
			}
			if ctx.Err() != nil {
				return pruned, first
			}
		}
	}
	return pruned, first
}

func (s *Store) pruneSessionBatch(ctx context.Context, v sessionSurface, project, candidates string, cutoff time.Time) (int, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	// The admission lock first: a concurrent admission either finished its
	// idempotency lookup and insert before this, or sees the tombstones after.
	if e = execLock(ctx, tx, v.lock+project); e != nil {
		return 0, e
	}
	// Re-check under the lock and row locks; an ended record never becomes
	// live again, but a row may already be gone.
	rows, e := tx.QueryContext(ctx, `SELECT id FROM `+v.table+` WHERE project_id=$2 AND id IN(SELECT jsonb_array_elements_text($3::jsonb)) AND `+v.prunable+` ORDER BY id FOR UPDATE`, cutoff, project, candidates)
	if e != nil {
		return 0, e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return 0, e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	if len(ids) == 0 {
		return 0, tx.Commit()
	}
	raw, _ := json.Marshal(ids)
	for _, q := range v.children {
		if _, e = tx.ExecContext(ctx, q, string(raw)); e != nil {
			return 0, e
		}
	}
	result, e := tx.ExecContext(ctx, `INSERT INTO session_record_tombstones(surface,id,project_id,machine_id,user_id,request_key_sha256,request_sha256,created_at,expires_at,ended_at,preview_host) SELECT `+v.tombstoneColumns()+` FROM `+v.table+` WHERE id IN(SELECT jsonb_array_elements_text($1::jsonb))`, string(raw))
	if e != nil {
		return 0, e
	}
	if n, err := result.RowsAffected(); err != nil || n != int64(len(ids)) {
		return 0, errors.Join(ErrConflict, err)
	}
	result, e = tx.ExecContext(ctx, `DELETE FROM `+v.table+` WHERE id IN(SELECT jsonb_array_elements_text($1::jsonb))`, string(raw))
	if e != nil {
		return 0, e
	}
	if n, err := result.RowsAffected(); err != nil || n != int64(len(ids)) {
		return 0, errors.Join(ErrConflict, err)
	}
	if e = tx.Commit(); e != nil {
		return 0, e
	}
	return len(ids), nil
}
