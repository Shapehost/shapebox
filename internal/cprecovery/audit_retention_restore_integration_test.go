package cprecovery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/config"
)

const removedAuditActor = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// A restore must preserve event age, including an expired event behind a
// younger one in sequence order. Only the leading expired row can serve as
// the checkpoint candidate. The reviewer never authorizes a prune.
func TestRestoreAuditEventAges(t *testing.T) {
	testRestoreAuditEventAges(t, false)
}

// An older backup can pass both fenced restore and signed audit review
// while carrying a stale account lookup. No service is started here.
func TestRestoreBeforeActorRemoval(t *testing.T) {
	testRestoreAuditEventAges(t, true)
}

func testRestoreAuditEventAges(t *testing.T, backupBeforeRemoval bool) {
	t.Helper()
	// Use separate databases on the disposable test cluster by default.
	// When configured, also require a distinct restore cluster.
	source := testServer(t)
	target := source
	if url := os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL"); url != "" {
		target = testServerAt(t, url)
		if clusterID(t, source) == clusterID(t, target) {
			t.Fatal("expected independent restore cluster")
		}
	}
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	backup := filepath.Join(privateDir(t), "backup")

	var times [3]time.Time
	var boundary audit.CheckpointCandidate
	review := func(t *testing.T, s pgServer, db *sql.DB, name, role, password string, expectOriginal bool) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), "GRANT SELECT ON audit_events, audit_chain_head TO "+role); err != nil {
			t.Fatal(err)
		}
		reader := s.open(s.url(name, role, password, "public"))
		r, err := audit.ReviewRetention(t.Context(), reader)
		if err != nil {
			t.Fatal(err)
		}
		if r.Events != 3 || r.Expired != 2 || r.ExpiredPrefix != 1 || r.BlockedExpired != 1 || r.Future != 0 ||
			r.Candidate == nil || *r.Candidate != boundary || r.Chain != audit.ResultPassUnanchoredTail || r.DeletionAuthorized || r.HoldStatus != "unknown" ||
			!r.Cutoff.Equal(r.CheckedAt.Add(-400*24*time.Hour)) {
			t.Fatal("unexpected retention review", r)
		}
		// Keep event two halfway between the warning boundaries so small
		// clock differences across the two clusters do not change the result.
		for days, due := range map[time.Duration]int64{9: 0, 10: 1} {
			w, err := audit.ReviewRetentionWarning(t.Context(), reader, days*24*time.Hour)
			if err != nil || w.DueSoon != due || w.Events != 3 || w.Expired != 2 || w.BlockedExpired != 1 ||
				w.Candidate == nil || *w.Candidate != boundary || w.DeletionAuthorized || w.HoldStatus != "unknown" {
				t.Fatalf("unexpected %d-day warning: %+v %v", days, w, err)
			}
		}
		// Only the fixture owner checks the account table. The audit
		// reader still has grants solely on the chain and events.
		wantActor := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		if expectOriginal {
			wantActor = removedAuditActor
		}
		var accounts, matching int
		err = db.QueryRowContext(t.Context(), `SELECT count(*),
 count(*) FILTER (WHERE id=$2 AND email='former@example.test')
 FROM auth_users WHERE id IN ($1, repeat('b',32))`, removedAuditActor, wantActor).Scan(&accounts, &matching)
		if err != nil || accounts != 1 || matching != 1 {
			t.Fatal("account fixture differs from snapshot", accounts, matching, err)
		}
		for i, want := range times {
			var got time.Time
			if err := reader.QueryRowContext(t.Context(), "SELECT occurred_at FROM audit_events WHERE seq=$1 AND actor_id=$2", i+1, removedAuditActor).Scan(&got); err != nil || !got.Equal(want) {
				t.Fatalf("event %d timestamp changed: %v", i+1, err)
			}
		}
	}

	// Source cleanup runs at the subtest boundary. Only its backup and
	// expected values survive into the restore.
	var sourceName, manifest string
	var history []audit.SignedCheckpoint
	id := sha256.Sum256([]byte("disposable source installation"))
	var pin [32]byte
	if !t.Run("source", func(t *testing.T) {
		public, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pin = [32]byte(public)
		s := testServer(t)
		role, pw := s.role(managedRestoreRole)
		server, name := publicSourceDB(t, s)
		sourceName = name
		db := s.open(s.url(name, "", "", ""))
		// Simulate only an isolated lookup removal, never account erasure
		// through a product API. Sign before removing the original actor.
		if _, err := db.ExecContext(t.Context(), `INSERT INTO auth_users(id,email,password_hash,created_at)
 VALUES ($1,'former@example.test','unused',clock_timestamp()-interval '410 days')`, removedAuditActor); err != nil {
			t.Fatal(err)
		}
		times, boundary = seedAuditEventAges(t, db)
		history = append(history, signAuditHead(t, db, id, key))
		takeBackup := func() {
			t.Helper()
			cfg, err := config.Load(server)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Backup(t.Context(), BackupOptions{Config: cfg, Output: backup, PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil {
				t.Fatal("backup", err)
			}
			verified, err := VerifyBackup(backup)
			if err != nil {
				t.Fatal(err)
			}
			manifest = verified.ManifestSHA256
		}
		if backupBeforeRemoval {
			takeBackup()
		}
		var removed string
		if err := db.QueryRowContext(t.Context(), "DELETE FROM auth_users WHERE id=$1 RETURNING id", removedAuditActor).Scan(&removed); err != nil || removed != removedAuditActor {
			t.Fatal("remove fixture actor", err)
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO auth_users(id,email,password_hash)
 VALUES (repeat('b',32),'former@example.test','unused')`); err != nil {
			t.Fatal(err)
		}
		review(t, s, db, name, role, pw, false)
		if !backupBeforeRemoval {
			takeBackup()
		}
		// Record three events on the source after the backup. Only two
		// later checkpoints will survive source removal.
		recordEvents(t, t.Context(), db, 4, 1)
		history = append(history, signAuditHead(t, db, id, key))
		recordEvents(t, t.Context(), db, 5, 2)
		history = append(history, signAuditHead(t, db, id, key))
		srcReader := s.open(s.url(name, role, pw, "public"))
		got, err := audit.VerifyCheckpoints(t.Context(), srcReader, id, pin, history)
		if err != nil || got.LastSignedSeq != 6 || got.UnsignedEvents != 0 {
			t.Fatal("source coverage", got, err)
		}
	}) {
		return
	}
	var exists bool
	if err := source.admin.QueryRowContext(t.Context(), "SELECT EXISTS(SELECT FROM pg_database WHERE datname=$1)", sourceName).Scan(&exists); err != nil || exists {
		t.Fatal("source cleanup unconfirmed", err)
	}
	owner, pw := target.role(managedRestoreRole)
	reader, readerPW := target.role(managedRestoreRole)
	name := target.database(owner)
	dsn := target.url(name, owner, pw, "public")
	fresh := newRestoreTarget(t, name, dsn)
	receipt, err := Restore(t.Context(), RestoreOptions{Backup: backup, TargetConfigPath: fresh.configPath, PostgresBin: pgBin,
		Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
	if err != nil || !receipt.Completed || receipt.BackupManifestSHA256 != manifest {
		t.Fatal("fenced restore", err)
	}
	db := target.open(dsn)
	if err := receipt.CheckDatabase(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	review(t, target, db, name, reader, readerPW, backupBeforeRemoval)
	restored := target.open(target.url(name, reader, readerPW, "public"))
	if _, err := audit.VerifyCheckpoints(t.Context(), restored, id, pin, history); !errors.Is(err, audit.ErrCheckpointMismatch) {
		t.Fatal("ordinary verification must reject the missing source tail", err)
	}
	got, err := audit.ReviewRestoredSource(t.Context(), restored, id, pin, history, history[0])
	if err != nil || got.BackupSeq != 3 || got.LostWithSource.Count != 2 || got.LostWithSource.FirstSeq != 4 || got.LostWithSource.LastSeq != 6 {
		t.Fatal("restored source coverage", got, err)
	}
	combined, err := audit.ReviewRestoredSourceRetention(t.Context(), restored, id, pin, history, history[0])
	if err != nil || combined.RestoredSourceReview != got || combined.Events != 3 || combined.Expired != 2 ||
		combined.ExpiredPrefix != 1 || combined.BlockedExpired != 1 || combined.Future != 0 ||
		combined.Candidate == nil || *combined.Candidate != boundary || combined.DeletionAuthorized ||
		combined.HoldStatus != "unknown" || !combined.Cutoff.Equal(combined.CheckedAt.Add(-400*24*time.Hour)) {
		t.Fatal("restored source and ages", combined, err)
	}
}

// Independently frame a non-rotating checkpoint for this test only.
func signAuditHead(t *testing.T, db *sql.DB, installation [32]byte, key ed25519.PrivateKey) audit.SignedCheckpoint {
	t.Helper()
	c := audit.SignedCheckpoint{KeyID: sha256.Sum256(key.Public().(ed25519.PublicKey)), MACKeyID: sha256.Sum256([]byte("test MAC key ID")), CreatedMicros: time.Now().UnixMicro()}
	var hash []byte
	if err := db.QueryRowContext(t.Context(), "SELECT seq,row_hash FROM audit_chain_head").Scan(&c.Seq, &hash); err != nil || len(hash) != 32 {
		t.Fatal("source audit head", err)
	}
	c.RowHash = [32]byte(hash)
	msg := []byte("shapebox/audit-checkpoint/v1\x00")
	for _, field := range [][]byte{installation[:], binary.BigEndian.AppendUint64(nil, uint64(c.Seq)), hash, binary.BigEndian.AppendUint64(nil, uint64(c.CreatedMicros)), c.KeyID[:], c.MACKeyID[:], nil, nil, nil} {
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(field)))
		msg = append(msg, field...)
	}
	c.Signature = [64]byte(ed25519.Sign(key, msg))
	return c
}

// Insert historical events with the same hashes the recorder would produce.
// Leave append-only and chain-link checks enabled.
func seedAuditEventAges(t *testing.T, db *sql.DB) ([3]time.Time, audit.CheckpointCandidate) {
	t.Helper()
	ctx := t.Context()
	var now time.Time
	if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	times := [3]time.Time{now.Add(-401 * 24 * time.Hour), now.Add(-(390*24 + 12) * time.Hour), now.Add(-402 * 24 * time.Hour)}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	prev := make([]byte, 32)
	var boundary audit.CheckpointCandidate
	for i, at := range times {
		seq := int64(i + 1)
		row := audit.Row{Seq: seq, EventID: fmt.Sprintf("%032x", seq), Schema: audit.Schema, OccurredAt: at,
			ActorKind: "user", ActorID: removedAuditActor, AuthnMethod: "session", Action: "auth.logout", Outcome: "succeeded",
			TargetKind: "session", TargetID: fmt.Sprintf("session-%d", seq), Details: []byte("{}")}
		hash := audit.Hash(row, prev)
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,
 auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,
 operation_id,request_id,details,prev_hash,row_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,'','',false,$8,$9,'','',$10,$11,'','','{}',$12,$13)`,
			row.Seq, row.EventID, row.Schema, row.OccurredAt, row.ActorKind, row.ActorID, row.AuthnMethod, row.Action, row.Outcome, row.TargetKind, row.TargetID, prev, hash); err != nil {
			t.Fatal(err)
		}
		if seq == 1 {
			boundary = audit.CheckpointCandidate{Seq: seq, RowHash: fmt.Sprintf("%x", hash), FirstRetainedSeq: 2}
		}
		prev = hash
	}
	if _, err := tx.ExecContext(ctx, "UPDATE audit_chain_head SET seq=$1,row_hash=$2", len(times), prev); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return times, boundary
}
