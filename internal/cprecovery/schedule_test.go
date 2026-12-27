package cprecovery

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
)

var day0 = time.Date(2026, 11, 2, 3, 0, 0, 0, time.UTC) // a Monday

// planNow is the retention clock of the unit tests: after every fixture
// except the deliberately future-dated ones.
var planNow = day0.AddDate(0, 3, 0)

func entryNameAt(t time.Time) string { return "cp-" + t.UTC().Format("20060102T150405Z") }

// fakeEntry writes an entry directory: verified entries get a record whose
// file list matches a sealed file of the given (sparse) size.
func fakeEntry(t *testing.T, root string, at, snapshot time.Time, verified bool, size int64) backupEntry {
	t.Helper()
	name := entryNameAt(at)
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, sealedFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if verified {
		r := BackupRecord{Format: recordFormat, Name: name, CreatedAt: snapshot, SnapshotAt: snapshot, VerifiedAt: snapshot.Add(time.Minute),
			ManifestSHA256: strings.Repeat("b", 64), Inventory: InventorySummary{Tables: 2, Rows: 3},
			RestoreCheck: RestoreCheck{Database: "ac_backup_verify_" + strings.Repeat("c", 32), Tables: 2, Rows: 3, Dropped: true},
			Encrypted:    true, EncryptionKeyID: strings.Repeat("d", 32), Files: map[string]FileDigest{sealedFile: {SHA256: strings.Repeat("a", 64), Bytes: size}}}
		if err = createPrivateJSON(filepath.Join(dir, recordFile), r); err != nil {
			t.Fatal(err)
		}
	}
	return backupEntry{Name: name}
}

func names(actions []pruneAction) []string {
	var out []string
	for _, a := range actions {
		out = append(out, a.entry.Name+":"+a.reason)
	}
	sort.Strings(out)
	return out
}

func TestRetentionKeepsDailyAndWeekly(t *testing.T) {
	root := privateDir(t)
	// 30 daily backups, plus a second backup on the newest day.
	for i := 0; i < 30; i++ {
		at := day0.AddDate(0, 0, i)
		fakeEntry(t, root, at, at, true, 1<<20)
	}
	last := day0.AddDate(0, 0, 29).Add(6 * time.Hour)
	fakeEntry(t, root, last, last, true, 1<<20)
	entries, err := scanEntries(root)
	if err != nil || len(entries) != 31 {
		t.Fatal(err, len(entries))
	}
	actions, st := planPrune(entries, RetentionPolicy{Daily: 7, Weekly: 4, MaxTotalBytes: 1 << 40, KeepFailedAttempts: 2}, true, "", planNow)
	deleted := map[string]bool{}
	for _, a := range actions {
		if a.reason != "retention" {
			t.Fatal("unexpected reason", a.reason)
		}
		deleted[a.entry.Name] = true
	}
	var kept []string
	for _, e := range entries {
		if !deleted[e.Name] {
			kept = append(kept, e.Name[3:11])
		}
	}
	// Nov 25 - Dec 1 are the 7 newest days (Dec 1 keeps only its 09:00
	// entry). The 4 newest ISO weeks start Nov 30, 23, 16 and 9; their newest
	// entries add Nov 22 and Nov 15.
	want := []string{"20261115", "20261122", "20261125", "20261126", "20261127", "20261128", "20261129", "20261130", "20261201"}
	if strings.Join(kept, ",") != strings.Join(want, ",") {
		t.Fatalf("kept %v, want %v", kept, want)
	}
	if st.NewestVerified != entryNameAt(last) || st.Verified != 31 || st.OverBound {
		t.Fatalf("status %+v", st)
	}
}

func TestRetentionNeverDeletesNewestVerified(t *testing.T) {
	t.Run("alone over the size bound", func(t *testing.T) {
		root := privateDir(t)
		e := fakeEntry(t, root, day0, day0, true, 5<<30)
		entries, _ := scanEntries(root)
		actions, st := planPrune(entries, RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, KeepFailedAttempts: 1}, true, "", planNow)
		if len(actions) != 0 || !st.OverBound || st.NewestVerified != e.Name {
			t.Fatal(names(actions), st)
		}
		run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 16, KeepFailedAttempts: 1}}}
		if got := run.prune(true, backupEntry{}); len(got.Deleted) != 0 || !got.OverBound || got.Verified != 1 {
			t.Fatal(got)
		}
		if _, err := os.Stat(filepath.Join(root, e.Name, recordFile)); err != nil {
			t.Fatal("newest verified backup was touched", err)
		}
	})
	t.Run("size bound removes older kept entries only", func(t *testing.T) {
		root := privateDir(t)
		for i := 0; i < 5; i++ {
			at := day0.AddDate(0, 0, i)
			fakeEntry(t, root, at, at, true, 1<<30)
		}
		entries, _ := scanEntries(root)
		actions, st := planPrune(entries, RetentionPolicy{Daily: 5, MaxTotalBytes: 2<<30 + 1<<20, KeepFailedAttempts: 1}, true, "", planNow)
		want := []string{entryNameAt(day0) + ":size_bound", entryNameAt(day0.AddDate(0, 0, 1)) + ":size_bound", entryNameAt(day0.AddDate(0, 0, 2)) + ":size_bound"}
		if strings.Join(names(actions), ",") != strings.Join(want, ",") || st.OverBound {
			t.Fatal(names(actions), st.OverBound)
		}
	})
	t.Run("newest by snapshot, not by name", func(t *testing.T) {
		root := privateDir(t)
		// The later-named entry holds the older snapshot (a clock step back).
		fakeEntry(t, root, day0.Add(2*time.Hour), day0, true, 1<<20)
		newest := fakeEntry(t, root, day0.Add(time.Hour), day0.Add(time.Hour), true, 1<<20)
		entries, _ := scanEntries(root)
		actions, st := planPrune(entries, RetentionPolicy{Daily: 1, MaxTotalBytes: 1, KeepFailedAttempts: 1}, true, "", planNow)
		if st.NewestVerified != newest.Name || len(actions) != 1 || actions[0].entry.Name == newest.Name {
			t.Fatal(names(actions), st.NewestVerified)
		}
	})
	// A skewed clock gives one entry a future snapshot time: it then ranks
	// newest forever. The run's own just-verified entry holds the latest data
	// and must survive both the day/week policy and the size bound.
	t.Run("this run's entry survives a future-dated record", func(t *testing.T) {
		for _, p := range []RetentionPolicy{
			{Daily: 1, MaxTotalBytes: 1 << 40, KeepFailedAttempts: 1},
			{Daily: 5, Weekly: 2, MaxTotalBytes: 1, KeepFailedAttempts: 1},
		} {
			root := privateDir(t)
			future := day0.AddDate(4, 0, 0)
			skewed := fakeEntry(t, root, future, future, true, 1<<30)
			older := fakeEntry(t, root, day0.Add(-24*time.Hour), day0.Add(-24*time.Hour), true, 1<<30)
			current := fakeEntry(t, root, day0, day0, true, 1<<30)
			entries, _ := scanEntries(root)
			// With the clock at the skewed time every record is trusted and the
			// skewed entry ranks newest: the current entry must still survive.
			actions, st := planPrune(entries, p, true, current.Name, future)
			if st.NewestVerified != skewed.Name || len(actions) != 1 || actions[0].entry.Name != older.Name {
				t.Fatalf("policy %+v planned %v, newest %s", p, names(actions), st.NewestVerified)
			}
			// With the job's real clock the future-dated record is not ranked:
			// the current entry is the newest, the skewed one is never planned.
			actions, st = planPrune(entries, p, true, current.Name, planNow)
			if st.NewestVerified != current.Name || st.FutureDated != 1 || st.Verified != 3 || len(actions) != 1 || actions[0].entry.Name != older.Name {
				t.Fatalf("policy %+v planned %v, newest %s", p, names(actions), st.NewestVerified)
			}
			run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: p}}
			run.Config.Retention.MaxDeletionsPerRun = 16
			if got := run.prune(true, inspectEntry(filepath.Join(root, current.Name))); len(got.Deleted) != 1 || got.Verified != 2 {
				t.Fatalf("prune %+v", got)
			}
			for _, e := range []backupEntry{skewed, current} {
				if _, err := os.Stat(filepath.Join(root, e.Name, recordFile)); err != nil {
					t.Fatal("protected entry deleted", e.Name, err)
				}
			}
		}
	})
	t.Run("failed run deletes no verified entry", func(t *testing.T) {
		root := privateDir(t)
		for i := 0; i < 4; i++ {
			at := day0.AddDate(0, 0, i)
			fakeEntry(t, root, at, at, true, 1<<30)
		}
		// Three failed attempts since: the newest two are kept.
		for i := 1; i <= 3; i++ {
			fakeEntry(t, root, day0.AddDate(0, 0, 3+i), time.Time{}, false, 1<<20)
		}
		entries, _ := scanEntries(root)
		actions, st := planPrune(entries, RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, KeepFailedAttempts: 2}, false, "", planNow)
		want := []string{entryNameAt(day0.AddDate(0, 0, 4)) + ":failed_attempt_cap"}
		if strings.Join(names(actions), ",") != strings.Join(want, ",") || !st.OverBound {
			t.Fatal(names(actions), st)
		}
		run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 16, KeepFailedAttempts: 2}}}
		got := run.prune(false, backupEntry{})
		if len(got.Deleted) != 1 || got.Deleted[0].Reason != "failed_attempt_cap" || got.Verified != 4 {
			t.Fatalf("failed-run prune %+v", got)
		}
	})
	// Property: for random policies and entry sets the plan never names the
	// newest verified entry or a foreign one, and never deletes a verified
	// entry on a failed run.
	t.Run("random policies", func(t *testing.T) {
		r := mrand.New(mrand.NewSource(3))
		for iter := 0; iter < 2000; iter++ {
			var entries []backupEntry
			n := r.Intn(25)
			for i := 0; i < n; i++ {
				at := day0.Add(time.Duration(r.Intn(60*24)) * time.Hour)
				e := backupEntry{Name: entryNameAt(at) + fmt.Sprint(i), Bytes: int64(r.Intn(4)) << 30}
				switch r.Intn(4) {
				case 0:
					e.Foreign = true
				case 1:
				default:
					e.Verified = true
					e.Record.SnapshotAt = at.Add(-time.Duration(r.Intn(3)) * time.Hour)
				}
				entries = append(entries, e)
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
			p := RetentionPolicy{Daily: 1 + r.Intn(10), Weekly: r.Intn(5), MaxTotalBytes: int64(r.Intn(8)) << 30, KeepFailedAttempts: 1 + r.Intn(3)}
			success := r.Intn(2) == 0
			current := ""
			if success && n > 0 {
				current = entries[r.Intn(n)].Name
			}
			now := day0.Add(time.Duration(r.Intn(60*24)) * time.Hour)
			actions, st := planPrune(entries, p, success, current, now)
			for _, a := range actions {
				future := a.entry.Verified && a.entry.Record.SnapshotAt.After(now.Add(maxSnapshotSkew))
				if a.entry.Name == st.NewestVerified || a.entry.Name == current || a.entry.Foreign || future || (!success && a.entry.Verified) {
					t.Fatalf("iteration %d planned %s (%s), newest %s, success %v", iter, a.entry.Name, a.reason, st.NewestVerified, success)
				}
			}
		}
	})
}

func TestPruneIsBoundedAndLogged(t *testing.T) {
	root := privateDir(t)
	for i := 0; i < 8; i++ {
		at := day0.AddDate(0, 0, i)
		fakeEntry(t, root, at, at, true, 1<<20)
	}
	var log bytes.Buffer
	run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 2, MaxTotalBytes: 1 << 40, MaxDeletionsPerRun: 4, KeepFailedAttempts: 2}}, Log: &log}
	st := run.prune(true, backupEntry{})
	if len(st.Deleted) != 4 || st.Deferred != 2 || st.Verified != 4 {
		t.Fatalf("first prune %+v", st)
	}
	for i, d := range st.Deleted {
		if d.Name != entryNameAt(day0.AddDate(0, 0, i)) || d.Reason != "retention" || d.Bytes <= 1<<20 {
			t.Fatal("deleted out of order or without size", d)
		}
		if _, err := os.Lstat(filepath.Join(root, d.Name)); !os.IsNotExist(err) {
			t.Fatal("deleted entry still present", err)
		}
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], `"event":"backup_deleted"`) || !strings.Contains(lines[4], `"event":"retention_deferred"`) {
		t.Fatal("log", log.String())
	}
	if st = run.prune(true, backupEntry{}); len(st.Deleted) != 2 || st.Deferred != 0 || st.Verified != 2 {
		t.Fatalf("second prune %+v", st)
	}
	if st = run.prune(true, backupEntry{}); len(st.Deleted) != 0 {
		t.Fatalf("third prune %+v", st)
	}
}

func TestPruneNeverTouchesForeignEntries(t *testing.T) {
	root := privateDir(t)
	old := fakeEntry(t, root, day0, day0, true, 1<<20)
	fakeEntry(t, root, day0.AddDate(0, 0, 1), day0.AddDate(0, 0, 1), true, 1<<20)
	if err := os.WriteFile(filepath.Join(root, old.Name, "notes.txt"), []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A symlinked entry name and a non-entry directory are ignored or foreign.
	if err := os.Symlink(filepath.Join(root, old.Name), filepath.Join(root, entryNameAt(day0.AddDate(0, 0, -1)))); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "keep-me"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 40, MaxDeletionsPerRun: 16, KeepFailedAttempts: 1}}}
	st := run.prune(true, backupEntry{})
	if len(st.Deleted) != 0 || st.Foreign != 2 || st.Verified != 1 {
		t.Fatalf("%+v", st)
	}
	for _, p := range []string{filepath.Join(old.Name, "notes.txt"), filepath.Join(old.Name, recordFile), "keep-me"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err != nil {
			t.Fatal("foreign content touched", p, err)
		}
	}
	reg := BackupMetrics(ScheduleStatus{StartedAt: day0, FinishedAt: day0, Retention: st})
	var b bytes.Buffer
	reg.WriteTo(&b)
	if !strings.Contains(b.String(), "shapebox_backup_retention_incomplete 1\n") {
		t.Fatal(b.String())
	}
}

func TestScheduledBackupDirectoryModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"read_only", 0o500},
		{"sticky", os.ModeSticky | 0o700},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := func(dir string) {
				t.Helper()
				if err := os.Chmod(dir, tc.mode); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Chmod(dir, 0o700); err != nil {
						t.Error(err)
					}
				})
			}
			badRoot := privateDir(t)
			change(badRoot)
			if err := guardBackupRoot(badRoot); err == nil || !strings.Contains(err.Error(), "private (0700)") {
				t.Fatal("expected backup root mode refusal", err)
			}

			// A hook or a long scan can outlive the initial root check.
			changed := privateDir(t)
			pin := fakeEntry(t, changed, day0, day0, true, 1024)
			entry := inspectEntry(filepath.Join(changed, pin.Name))
			if !entry.Verified {
				t.Fatal("expected a verified entry before the mode change")
			}
			change(changed)
			if _, err := scanEntries(changed); err == nil {
				t.Fatal("ranked entries under a changed root")
			}
			if err := deleteEntry(entry); err == nil || !entry.unchanged(inspectEntry(entry.Path)) {
				t.Fatal("retention did not preserve the original entry")
			}
			if err := writeStatus(changed, ScheduleStatus{}); err == nil {
				t.Fatal("published status under a changed root")
			}

			// A foreign entry must neither be pruned as an older copy nor
			// displace the valid recovery point as a newer copy.
			root := privateDir(t)
			good := fakeEntry(t, root, day0, day0, true, 1024)
			for _, at := range []time.Time{day0.Add(-time.Hour), day0.Add(time.Hour)} {
				entry := fakeEntry(t, root, at, at, true, 1024)
				change(filepath.Join(root, entry.Name))
			}
			run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{
				BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 16},
			}}
			st := run.prune(true, backupEntry{})
			if st.Foreign != 2 || st.Verified != 1 || st.NewestVerified != good.Name || st.Refused != 0 || len(st.Deleted) != 0 {
				t.Fatalf("unexpected retention result: %+v", st)
			}
		})
	}
}

func TestDamagedRecordIsNotVerified(t *testing.T) {
	root := privateDir(t)
	e := fakeEntry(t, root, day0, day0, true, 1<<20)
	if err := os.Truncate(filepath.Join(root, e.Name, sealedFile), 10); err != nil {
		t.Fatal(err)
	}
	entries, _ := scanEntries(root)
	if len(entries) != 1 || entries[0].Verified || entries[0].Foreign {
		t.Fatalf("%+v", entries)
	}
}

func TestRetentionRequiresExplicitZeroEvidence(t *testing.T) {
	root := privateDir(t)
	entry := fakeEntry(t, root, day0, day0, true, 1024)
	dir := filepath.Join(root, entry.Name)
	record := inspectEntry(dir).Record
	record.Inventory.Rows, record.RestoreCheck.Rows = 0, 0
	record.Encrypted, record.EncryptionKeyID = false, ""
	if err := os.Remove(filepath.Join(dir, sealedFile)); err != nil {
		t.Fatal(err)
	}
	record.Files = make(map[string]FileDigest)
	for _, name := range sealOrder {
		writeSecret(t, filepath.Join(dir, name), []byte("x"))
		record.Files[name] = FileDigest{SHA256: sha256Hex([]byte("x")), Bytes: 1}
	}
	record.ManifestSHA256 = record.Files[manifestFile].SHA256
	path := filepath.Join(dir, recordFile)
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	writeOver(t, path, raw)
	if got := inspectEntry(dir); !got.Verified || got.Foreign {
		t.Fatal("explicit zero counts and plaintext declaration refused")
	}
	for _, field := range []string{"inventory.rows", "inventory.sequences", "restore_check.rows", "restore_check.duration_ms", "encrypted"} {
		t.Run(field, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			obj, key := doc, field
			if section, member, ok := strings.Cut(field, "."); ok {
				obj, key = doc[section].(map[string]any), member
			}
			delete(obj, key)
			for _, variant := range []string{"missing", "null"} {
				if variant == "null" {
					obj[key] = nil
				}
				edited, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				writeOver(t, path, edited)
				if got := inspectEntry(dir); got.Verified || !got.Foreign {
					t.Errorf("%s field must exclude record from ranking and deletion", variant)
				}
			}
		})
	}
}

func TestRecordMustDescribeItsEntry(t *testing.T) {
	cases := map[string]func(*BackupRecord){
		"other entry's record":     func(r *BackupRecord) { r.Name = "cp-20000101T000000Z" },
		"wrong format":             func(r *BackupRecord) { r.Format = "agents-cloud-control-plane-backup-verification-v0" },
		"no snapshot":              func(r *BackupRecord) { r.SnapshotAt = time.Time{} },
		"no creation time":         func(r *BackupRecord) { r.CreatedAt = time.Time{} },
		"no verification time":     func(r *BackupRecord) { r.VerifiedAt = time.Time{} },
		"invalid manifest digest":  func(r *BackupRecord) { r.ManifestSHA256 = "absent" },
		"no scratch identity":      func(r *BackupRecord) { r.RestoreCheck.Database = "" },
		"scratch cleanup failed":   func(r *BackupRecord) { r.RestoreCheck.Dropped = false },
		"table mismatch":           func(r *BackupRecord) { r.RestoreCheck.Tables++ },
		"row mismatch":             func(r *BackupRecord) { r.RestoreCheck.Rows++ },
		"empty inventory":          func(r *BackupRecord) { r.RestoreCheck.Tables, r.Inventory.Tables = 0, 0 },
		"negative rows":            func(r *BackupRecord) { r.RestoreCheck.Rows, r.Inventory.Rows = -1, -1 },
		"no key identifier":        func(r *BackupRecord) { r.EncryptionKeyID = "" },
		"sealed file as plaintext": func(r *BackupRecord) { r.Encrypted, r.EncryptionKeyID = false, "" },
		"missing file hash":        func(r *BackupRecord) { r.Files[sealedFile] = FileDigest{Bytes: 1 << 20} },
		"no files":                 func(r *BackupRecord) { r.Files = map[string]FileDigest{} },
		"unlisted file":            func(r *BackupRecord) { r.Files = map[string]FileDigest{manifestFile: {Bytes: 1}} },
	}
	t.Run("extra backup file beside the record", func(t *testing.T) {
		root := privateDir(t)
		e := fakeEntry(t, root, day0, day0, true, 1<<20)
		writeSecret(t, filepath.Join(root, e.Name, dumpFile), []byte("PGDMP left behind"))
		if entries, _ := scanEntries(root); len(entries) != 1 || entries[0].Verified {
			t.Fatal("entry with an unlisted backup file taken for verified")
		}
	})
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			root := privateDir(t)
			e := fakeEntry(t, root, day0, day0, true, 1<<20)
			p := filepath.Join(root, e.Name, recordFile)
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var r BackupRecord
			if err = json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			damage(&r)
			if err = os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := createPrivateJSON(p, r); err != nil {
				t.Fatal(err)
			}
			// A damaged record must neither displace the last known
			// recovery point nor be removed as an incomplete attempt.
			prior := day0.Add(-time.Hour)
			good := fakeEntry(t, root, prior, prior, true, 1<<20)
			// A clock correction gave this run an earlier snapshot.
			current := fakeEntry(t, root, day0.Add(time.Hour), prior.Add(-time.Hour), true, 1<<20)
			run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root,
				Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 20, MaxDeletionsPerRun: 1}}}
			got := run.prune(true, inspectEntry(filepath.Join(root, current.Name)))
			if got.Foreign != 1 || got.Verified != 2 || got.NewestVerified != good.Name || len(got.Deleted) != 0 {
				t.Fatalf("unexpected retention: %+v", got)
			}
		})
	}
}

// sealMembers seals arbitrary tar members with key, bypassing SealBackup's
// own checks, to prove OpenSealed checks them independently.
func sealMembers(t *testing.T, keyPath string, members [][2]string) string {
	t.Helper()
	key, keyID, err := readWrappingKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := gcmFor(key)
	prefix := make([]byte, 7)
	rand.Read(prefix)
	header, _ := json.Marshal(sealHeader{Format: sealedFormat, Cipher: sealedCipher, KeyID: keyID, NoncePrefix: hex.EncodeToString(prefix), CreatedAt: day0})
	aad := sha256.Sum256(header)
	var out bytes.Buffer
	out.Write(append(header, '\n'))
	sw := &sealWriter{w: &out, aead: aead, prefix: prefix, aad: aad[:]}
	tw := tar.NewWriter(sw)
	for _, m := range members {
		tw.WriteHeader(&tar.Header{Name: m[0], Mode: 0o600, Size: int64(len(m[1])), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR})
		tw.Write([]byte(m[1]))
	}
	tw.Close()
	sw.Close()
	p := filepath.Join(privateDir(t), sealedFile)
	writeSecret(t, p, out.Bytes())
	return p
}

func TestOpenSealedChecksMembersAgainstManifest(t *testing.T) {
	key := filepath.Join(privateDir(t), "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	dir, _ := bigBackup(t, 4096)
	files := map[string]string{}
	for _, n := range sealOrder {
		raw, _ := os.ReadFile(filepath.Join(dir, n))
		files[n] = string(raw)
	}
	in := func(dump string, order ...string) [][2]string {
		var m [][2]string
		for _, n := range order {
			v := files[n]
			if n == dumpFile {
				v = dump
			}
			m = append(m, [2]string{n, v})
		}
		return m
	}
	good := sealMembers(t, key, in(files[dumpFile], sealOrder...))
	if _, err := OpenSealed(good, key, "", ""); err != nil {
		t.Fatal("hand-sealed good backup refused", err)
	}
	cases := map[string][][2]string{
		"dump differs from manifest": in(strings.Repeat("x", 4096), sealOrder...),
		"members reordered":          in(files[dumpFile], inventoryFile, manifestFile, artifactsFile, dumpFile),
		"member missing":             in(files[dumpFile], manifestFile, inventoryFile, artifactsFile),
		"extra member":               append(in(files[dumpFile], sealOrder...), [2]string{"extra", "x"}),
		"renamed member":             append(in(files[dumpFile], manifestFile, inventoryFile, artifactsFile), [2]string{"../" + dumpFile, files[dumpFile]}),
	}
	for name, members := range cases {
		if _, err := OpenSealed(sealMembers(t, key, members), key, "", ""); err == nil || !errors.Is(err, ErrRefused) {
			t.Error(name, "accepted", err)
		}
	}
}

// bigBackup is a VerifyBackup-valid directory whose dump spans several frames.
func bigBackup(t *testing.T, dumpBytes int) (string, []byte) {
	t.Helper()
	dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
	dump := make([]byte, dumpBytes)
	rand.Read(dump)
	writeOver(t, filepath.Join(dir, dumpFile), dump)
	resealManifest(t, dir, ArtifactSummary{})
	if _, err := VerifyBackup(dir); err != nil {
		t.Fatal(err)
	}
	return dir, dump
}

func TestSealRoundTripAndRefusals(t *testing.T) {
	keys := privateDir(t)
	key, other := filepath.Join(keys, "backup.key"), filepath.Join(keys, "other.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	if err := GenerateWrappingKey(other); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 100, sealFrame - 600, sealFrame, 2*sealFrame + 12345} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dir, dump := bigBackup(t, size)
			v, _ := VerifyBackup(dir)
			digest, keyID, err := SealBackup(dir, key, v.ManifestSHA256)
			if err != nil || keyID == "" || digest.Bytes == 0 {
				t.Fatal(err)
			}
			sealed := filepath.Join(dir, sealedFile)
			raw, _ := os.ReadFile(sealed)
			if size > 64 && bytes.Contains(raw, dump[:64]) {
				t.Fatal("sealed file contains plaintext dump bytes")
			}
			out := filepath.Join(privateDir(t), "restored")
			sum, err := OpenSealed(sealed, key, v.ManifestSHA256, out)
			if err != nil || sum != v.ManifestSHA256 {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(filepath.Join(out, dumpFile))
			if !bytes.Equal(got, dump) {
				t.Fatal("round trip changed the dump")
			}
			if _, err = VerifyBackup(out); err != nil {
				t.Fatal("unsealed backup does not verify", err)
			}
			if _, err = OpenSealed(sealed, other, "", ""); err == nil || !strings.Contains(err.Error(), "another key") {
				t.Fatal("wrong key accepted", err)
			}
			if _, err = OpenSealed(sealed, key, strings.Repeat("0", 64), ""); err == nil {
				t.Fatal("different manifest accepted")
			}
			damage := map[string]func([]byte) []byte{
				"flipped byte": func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)-20] ^= 1; return c },
				"truncated":    func(b []byte) []byte { return b[:len(b)-1] },
				"last frame dropped": func(b []byte) []byte {
					start := bytes.IndexByte(b, '\n') + 1
					first := start + 4 + int(binary.BigEndian.Uint32(b[start:start+4]))
					if first == len(b) {
						return b[:start]
					}
					return b[:first]
				},
				"appended": func(b []byte) []byte { return append(append([]byte(nil), b...), 0) },
				"header":   func(b []byte) []byte { return bytes.Replace(b, []byte(`"created_at":"`), []byte(`"created_at":"1`), 1) },
			}
			for name, f := range damage {
				p := filepath.Join(privateDir(t), "damaged")
				writeSecret(t, p, f(raw))
				if _, err := OpenSealed(p, key, "", ""); err == nil || !errors.Is(err, ErrRefused) {
					t.Fatal(name, "accepted", err)
				}
			}
		})
	}
}

// A dump of 8 GiB or more does not fit a USTAR size field; sealing must
// still accept it (PAX) and the reader must return the full size.
func TestSealHeaderAllowsLargeDumps(t *testing.T) {
	const size = 9 << 30
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(sealMemberHeader(dumpFile, size)); err != nil {
		t.Fatal("9 GiB member refused", err)
	}
	hdr, err := tar.NewReader(&b).Next()
	if err != nil || hdr.Name != dumpFile || hdr.Size != size || hdr.Typeflag != tar.TypeReg {
		t.Fatal(hdr, err)
	}
}

func TestScheduleConfigValidation(t *testing.T) {
	good := func() ScheduleConfig {
		return ScheduleConfig{Version: 1, ServerConfig: "/etc/shapebox/control-plane.json", BackupRoot: "/var/lib/shapebox-backup", PostgresBin: "/usr/lib/postgresql/16/bin",
			VerifyDatabaseURLFile: "/etc/shapebox/backup-verify.url", Retention: RetentionPolicy{Daily: 7, Weekly: 4, MaxTotalBytes: 50 << 30}}
	}
	c := good()
	if err := c.validate(); err != nil || c.Retention.MaxDeletionsPerRun != 16 || c.Retention.KeepFailedAttempts != 2 || c.timeout != time.Hour {
		t.Fatal(err, c.Retention, c.timeout)
	}
	cases := map[string]func(*ScheduleConfig){
		"version":          func(c *ScheduleConfig) { c.Version = 2 },
		"relative root":    func(c *ScheduleConfig) { c.BackupRoot = "backups" },
		"no daily":         func(c *ScheduleConfig) { c.Retention.Daily = 0 },
		"tiny bound":       func(c *ScheduleConfig) { c.Retention.MaxTotalBytes = 1 << 20 },
		"textfile suffix":  func(c *ScheduleConfig) { c.MetricsTextfile = "/var/lib/node-exporter/backup.txt" },
		"timeout":          func(c *ScheduleConfig) { c.Timeout = "5s" },
		"offsite no key":   func(c *ScheduleConfig) { c.Offsite = &OffsiteHook{Command: "/usr/local/sbin/copy"} },
		"offsite relative": func(c *ScheduleConfig) { c.EncryptionKeyFile = "/k"; c.Offsite = &OffsiteHook{Command: "copy"} },
	}
	for name, mutate := range cases {
		c := good()
		mutate(&c)
		if err := c.validate(); err == nil {
			t.Error(name, "accepted")
		}
	}
	dir := privateDir(t)
	p := filepath.Join(dir, "schedule.json")
	raw, _ := json.Marshal(good())
	writeSecret(t, p, bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"destination":"s3://x"`), 1))
	if _, err := LoadSchedule(p); err == nil {
		t.Fatal("unknown field accepted")
	}
	os.Remove(p)
	writeSecret(t, p, raw)
	if _, err := LoadSchedule(p); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o666)
	if _, err := LoadSchedule(p); err == nil {
		t.Fatal("world-writable schedule accepted")
	}
}

func TestOffsiteHook(t *testing.T) {
	hooks := privateDir(t)
	seen := filepath.Join(hooks, "seen")
	script := func(name, body string) string {
		p := filepath.Join(hooks, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The hook gets a minimal environment, not the job's.
	t.Setenv("SHAPEBOX_TEST_JOB_ONLY", "1")
	t.Setenv("NOTIFY_SOCKET", "/test/notify")
	t.Setenv("CREDENTIALS_DIRECTORY", "/test/credentials")
	t.Setenv("PGPASSWORD", "parent-only")
	ok := script("ok", `[ -z "${SHAPEBOX_TEST_JOB_ONLY+x}${NOTIFY_SOCKET+x}${CREDENTIALS_DIRECTORY+x}${PGPASSWORD+x}" ] || exit 9; printf '%s %s %s' "$1" "$SHAPEBOX_BACKUP_NAME" "$SHAPEBOX_BACKUP_SEALED" > `+seen+`; echo secret-destination-output`)
	bad := script("bad", "exit 3")
	slow := script("slow", "exec sleep 30")
	run := func(cmd string, timeout time.Duration) OffsiteStatus {
		r := ScheduleRun{Config: ScheduleConfig{Offsite: &OffsiteHook{Command: cmd, timeout: timeout}}, Now: func() time.Time { return day0 }}
		return r.offsite(context.Background(), "/backups/cp-x", "cp-x", nil)
	}
	st := run(ok, time.Minute)
	got, _ := os.ReadFile(seen)
	if st.Result != "succeeded" || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(day0) || string(got) != "/backups/cp-x cp-x /backups/cp-x/backup.sealed" {
		t.Fatal(st, string(got))
	}
	if st = run(bad, time.Minute); st.Result != "failed" || st.ExitCode != 3 || st.LastSuccessAt != nil {
		t.Fatal(st)
	}
	if st = run(slow, 200*time.Millisecond); st.Result != "timed_out" || st.Millis < 100 {
		t.Fatal(st)
	}
	// The hook's output reaches neither the job's stderr (the journal) nor
	// its log.
	loud := script("loud", "echo secret-destination-stdout; echo secret-destination-stderr >&2")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	var log bytes.Buffer
	st = ScheduleRun{Config: ScheduleConfig{Offsite: &OffsiteHook{Command: loud, timeout: time.Minute}}, Log: &log}.offsite(context.Background(), "/backups/cp-x", "cp-x", nil)
	os.Stderr = saved
	w.Close()
	leaked, _ := io.ReadAll(r)
	if st.Result != "succeeded" || bytes.Contains(leaked, []byte("secret-destination")) || strings.Contains(log.String(), "secret-destination") {
		t.Fatalf("hook output leaked: %q %q %+v", leaked, log.String(), st)
	}
	os.Chmod(ok, 0o722)
	if st = run(ok, time.Minute); st.Result != "failed" {
		t.Fatal("group-writable hook ran", st)
	}
}

func TestTextfileAndStatus(t *testing.T) {
	dir := privateDir(t)
	snap := day0.Add(-time.Minute)
	last := day0.Add(-time.Hour)
	st := ScheduleStatus{Format: statusFormat, StartedAt: day0, FinishedAt: day0.Add(90 * time.Second), Success: true,
		Offsite:   OffsiteStatus{Configured: true, Result: "succeeded", LastSuccessAt: &last},
		Retention: RetentionStatus{Verified: 3, StoredBytes: 123, MaxBytes: 456, NewestVerifiedSnapshotAt: &snap, Deleted: []DeletedEntry{{"a", "retention", 1}}}}
	path := filepath.Join(dir, "shapebox_backup.prom")
	for i := 0; i < 2; i++ {
		if err := writeTextfile(path, st); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := os.Open(path)
	exp, err := metrics.ParseText(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		"shapebox_backup_last_run_success": 1, "shapebox_backup_last_run_duration_seconds": 90,
		"shapebox_backup_last_verified_snapshot_timestamp_seconds": float64(snap.Unix()), "shapebox_backup_verified_backups": 3,
		"shapebox_backup_stored_bytes": 123, "shapebox_backup_max_stored_bytes": 456, "shapebox_backup_last_run_deleted_backups": 1,
		"shapebox_backup_offsite_last_success_timestamp_seconds": float64(last.Unix()), "shapebox_backup_retention_incomplete": 0,
	}
	for _, s := range exp.Samples {
		if v, ok := want[s.Name]; ok {
			if s.Value != v {
				t.Errorf("%s = %v, want %v", s.Name, s.Value, v)
			}
			delete(want, s.Name)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing samples", want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatal("textfile mode", fi.Mode())
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(leftovers) != 0 {
		t.Fatal("temporary left", leftovers)
	}
	if err := writeStatus(dir, st); err != nil {
		t.Fatal(err)
	}
	if err := writeStatus(dir, st); err != nil {
		t.Fatal("status not replaceable", err)
	}
	if _, err := readProtected(filepath.Join(dir, statusFile), 1<<20); err != nil {
		t.Fatal("status not private", err)
	}
}

func TestRunRefusesUnsafeRootAndConcurrentRuns(t *testing.T) {
	root := privateDir(t)
	first, err := lockRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err = lockRoot(root); err == nil || !strings.Contains(err.Error(), "another scheduled backup") {
		t.Fatal("concurrent run allowed", err)
	}
	open := privateDir(t)
	os.Chmod(open, 0o750)
	if err = guardBackupRoot(open); err == nil {
		t.Fatal("group-readable root accepted")
	}
	c := ScheduleConfig{Version: 1, ServerConfig: "/nonexistent/cp.json", BackupRoot: open, PostgresBin: "/usr/bin", VerifyDatabaseURLFile: "/nonexistent/url", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
	if _, err = (ScheduleRun{Config: c}).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "private (0700)") {
		t.Fatal(err)
	}
	// A run that fails at configuration still records status and metrics and
	// keeps nothing new.
	ok := privateDir(t)
	c.BackupRoot = ok
	// Older verified entries a successful run's daily-1 policy would prune:
	// a failed run must hand none of them to retention.
	for i := 1; i <= 3; i++ {
		at := day0.AddDate(0, 0, -i)
		fakeEntry(t, ok, at, at, true, 1<<20)
	}
	metricsDir := privateDir(t)
	c.MetricsTextfile = filepath.Join(metricsDir, "shapebox_backup.prom")
	st, err := (ScheduleRun{Config: c, Now: func() time.Time { return day0 }}).Run(context.Background())
	if err == nil || st.Success || st.FailedStage != "configuration" {
		t.Fatal(st, err)
	}
	if st.Retention.Verified != 3 || len(st.Retention.Deleted) != 0 {
		t.Fatalf("failed run pruned verified entries: %+v", st.Retention)
	}
	raw, err := readProtected(filepath.Join(ok, statusFile), 1<<20)
	if err != nil || !bytes.Contains(raw, []byte(`"failed_stage": "configuration"`)) {
		t.Fatal(string(raw), err)
	}
	prom, _ := os.ReadFile(c.MetricsTextfile)
	if !bytes.Contains(prom, []byte("shapebox_backup_last_run_success 0\n")) || !bytes.Contains(prom, []byte("shapebox_backup_last_verified_snapshot_timestamp_seconds "+strconv.FormatFloat(float64(day0.AddDate(0, 0, -1).Unix()), 'g', -1, 64)+"\n")) {
		t.Fatal(string(prom))
	}
}

// A future-dated record must not mask the staleness alert: the newest
// trusted snapshot is reported and the retention alert is raised.
func TestFutureDatedRecordIsReported(t *testing.T) {
	root := privateDir(t)
	future := planNow.AddDate(1, 0, 0)
	skewed := fakeEntry(t, root, future, future, true, 1<<20)
	trusted := fakeEntry(t, root, day0, day0, true, 1<<20)
	var log bytes.Buffer
	run := ScheduleRun{Now: func() time.Time { return planNow }, Log: &log, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 40, MaxDeletionsPerRun: 16, KeepFailedAttempts: 1}}}
	got := run.prune(true, backupEntry{})
	if got.FutureDated != 1 || got.Verified != 2 || got.NewestVerified != trusted.Name || !got.NewestVerifiedSnapshotAt.Equal(day0) || len(got.Deleted) != 0 {
		t.Fatalf("%+v", got)
	}
	if _, err := os.Stat(filepath.Join(root, skewed.Name, recordFile)); err != nil {
		t.Fatal("future-dated entry deleted")
	}
	if !strings.Contains(log.String(), `"event":"retention_future_snapshot"`) {
		t.Fatal(log.String())
	}
	text, err := BackupTextfile(ScheduleStatus{StartedAt: planNow, FinishedAt: planNow, Success: true, Retention: got})
	if err != nil || !bytes.Contains(text, []byte("shapebox_backup_retention_incomplete 1\n")) {
		t.Fatal(err, string(text))
	}
	if want := "shapebox_backup_last_verified_snapshot_timestamp_seconds " + strconv.FormatFloat(float64(day0.Unix()), 'g', -1, 64) + "\n"; !bytes.Contains(text, []byte(want)) {
		t.Fatal("textfile lacks", want, string(text))
	}
}

// A good entry whose record something outside the job touched (a second
// hard link, a wider mode) is foreign, not incomplete: incomplete entries
// older than the newest verified one are deleted.
func TestUnreadableRecordMakesEntryForeign(t *testing.T) {
	for name, touch := range map[string]func(string) error{
		"hard link":      func(p string) error { return os.Link(p, filepath.Join(filepath.Dir(filepath.Dir(p)), "staged.json")) },
		"mode 0640":      func(p string) error { return os.Chmod(p, 0o640) },
		"truncated JSON": func(p string) error { return os.Truncate(p, 5) },
		"trailing delimiter": func(p string) error {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(p, append(raw, ']'), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := privateDir(t)
			old := fakeEntry(t, root, day0, day0, true, 1<<20)
			fakeEntry(t, root, day0.AddDate(0, 0, 1), day0.AddDate(0, 0, 1), true, 1<<20)
			if err := touch(filepath.Join(root, old.Name, recordFile)); err != nil {
				t.Fatal(err)
			}
			for _, ok := range []bool{true, false} {
				run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 7, MaxTotalBytes: 1 << 40, MaxDeletionsPerRun: 16, KeepFailedAttempts: 1}}}
				if got := run.prune(ok, backupEntry{}); got.Foreign != 1 || got.Incomplete != 0 || len(got.Deleted) != 0 {
					t.Fatalf("prune(%v) %+v", ok, got)
				}
			}
			if _, err := os.Stat(filepath.Join(root, old.Name, sealedFile)); err != nil {
				t.Fatal("touched entry deleted")
			}
		})
	}
}

// An interrupted deletion leaves an entry that is no longer verified: the
// record goes first.
func TestInterruptedDeletionLeavesNoVerifiedEntry(t *testing.T) {
	root := privateDir(t)
	e := fakeEntry(t, root, day0, day0, true, 1<<20)
	entries, _ := scanEntries(root)
	if len(entries) != 1 || !entries[0].Verified {
		t.Fatal("fixture not verified")
	}
	remove := removeEntryFile
	removeEntryFile = func(p string) error {
		if filepath.Base(p) != recordFile {
			return errors.New("interrupted")
		}
		return remove(p)
	}
	defer func() { removeEntryFile = remove }()
	if err := deleteEntry(entries[0]); err == nil {
		t.Fatal("interrupted deletion reported success")
	}
	after, _ := scanEntries(root)
	if len(after) != 1 || after[0].Verified || after[0].Foreign {
		t.Fatalf("after an interrupted deletion %+v", after)
	}
	if _, err := os.Stat(filepath.Join(root, e.Name, sealedFile)); err != nil {
		t.Fatal(err)
	}
}

// Frames carry their position in the nonce: swapping, dropping or repeating
// a frame is refused even though each frame is individually authentic.
func TestSealFramesAreBoundToTheirPosition(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, _ := gcmFor(key)
	prefix := make([]byte, 7)
	rand.Read(prefix)
	aad := []byte("header")
	plain := make([]byte, 3*sealFrame+17)
	rand.Read(plain)
	var out bytes.Buffer
	sw := &sealWriter{w: &out, aead: aead, prefix: prefix, aad: aad}
	sw.Write(plain)
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	var frames [][]byte
	for raw := out.Bytes(); len(raw) > 0; {
		n := 4 + int(binary.BigEndian.Uint32(raw[:4]))
		frames, raw = append(frames, raw[:n]), raw[n:]
	}
	if len(frames) != 4 {
		t.Fatal("frames", len(frames))
	}
	read := func(fs ...[]byte) ([]byte, error) {
		sr := &sealReader{r: bufio.NewReader(bytes.NewReader(bytes.Join(fs, nil))), aead: aead, prefix: prefix, aad: aad}
		return io.ReadAll(sr)
	}
	if got, err := read(frames...); err != nil || !bytes.Equal(got, plain) {
		t.Fatal("round trip", err)
	}
	for name, fs := range map[string][][]byte{
		"swapped":       {frames[1], frames[0], frames[2], frames[3]},
		"repeated":      {frames[0], frames[0], frames[2], frames[3]},
		"dropped inner": {frames[0], frames[2], frames[3]},
		"no final":      {frames[0], frames[1], frames[2]},
		"final early":   {frames[0], frames[3]},
	} {
		if _, err := read(fs...); err == nil {
			t.Errorf("%s frames accepted", name)
		}
	}
}

func TestRetentionProtectsVerifiedEntriesUntilCustodyMatches(t *testing.T) {
	root := privateDir(t)
	old := fakeEntry(t, root, day0, day0, true, 1024)
	now := day0.Add(time.Hour)
	fresh := fakeEntry(t, root, now, now, true, 1024)
	run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, CustodyIdentityFile: "configured", Retention: RetentionPolicy{Daily: 7, Weekly: 4, MaxTotalBytes: 1, MaxDeletionsPerRun: 16}}}
	for _, result := range []string{KeyIdentityUnexported, KeyIdentityUnavailable} {
		st := run.pruneRun(true, inspectEntry(filepath.Join(root, fresh.Name)), &KeyIdentityStatus{Result: result})
		if !st.OverBound || st.Verified != 2 || len(st.Deleted) != 0 {
			t.Fatalf("%s: %+v", result, st)
		}
	}
	st := run.pruneRun(true, inspectEntry(filepath.Join(root, fresh.Name)), &KeyIdentityStatus{Result: KeyIdentityExported})
	if st.Verified != 1 || len(st.Deleted) != 1 || st.Deleted[0].Name != old.Name {
		t.Fatalf("after export: %+v", st)
	}
}

func TestScheduledCopyClockRollback(t *testing.T) {
	for _, tc := range []struct {
		name                string
		last, finished, end time.Time
		keep                bool
	}{
		{"prior failure retained a valid copy", day0.Add(-time.Hour), day0, day0, true},
		{"exact boundary", day0, day0, day0, true},
		{"clock rolled back", day0.Add(time.Hour), day0.Add(time.Hour), day0, false},
		{"copy after previous finish", day0, day0.Add(-time.Minute), day0, false},
		{"rollback during run", day0, day0, day0.Add(-time.Second), false},
		{"missing finish", day0, time.Time{}, day0, false},
		{"before Unix epoch", time.Date(1442, 5, 26, 0, 25, 26, 0, time.UTC), day0, day0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := privateDir(t)
			prev := ScheduleStatus{Format: statusFormat, StartedAt: day0.Add(-time.Minute), FinishedAt: tc.finished,
				Offsite: OffsiteStatus{Configured: true, Result: "failed", LastSuccessAt: &tc.last}}
			if err := writeStatus(root, prev); err != nil {
				t.Fatal(err)
			}
			cfg := ScheduleConfig{Version: 1, ServerConfig: "/nonexistent/cp.json", BackupRoot: root, PostgresBin: "/usr/bin",
				VerifyDatabaseURLFile: "/nonexistent/url", EncryptionKeyFile: "/nonexistent/key", Offsite: &OffsiteHook{Command: "/nonexistent/hook"},
				MetricsTextfile: filepath.Join(privateDir(t), "backup.prom"), Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
			now := day0
			st, err := (ScheduleRun{Config: cfg, Now: func() time.Time {
				current := now
				now = tc.end
				return current
			}}).Run(t.Context())
			if err == nil || st.FailedStage != "configuration" || st.Offsite.Result != "skipped" {
				t.Fatal(st, err)
			}
			if last := st.Offsite.LastSuccessAt; (last != nil) != tc.keep || last != nil && !last.Equal(tc.last) {
				t.Fatalf("last successful copy = %v", last)
			}
			raw, err := os.ReadFile(cfg.MetricsTextfile)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.keep && !bytes.Contains(raw, []byte("\nshapebox_backup_offsite_last_success_timestamp_seconds 0\n")) {
				t.Fatal("missing zero copy timestamp")
			}
		})
	}
}

func TestScheduledCopyStatusEvidence(t *testing.T) {
	// A prior run can carry a successful copy across a later failed run.
	// Use a v1 record without the optional custody or restore check fields.
	const prior = `{"format":"%s","finished_at":"2026-11-02T03:00:00Z","offsite":{"configured":true,"result":"failed","last_success_at":"2026-11-02T02:00:00Z"}}`
	valid := fmt.Sprintf(prior, statusFormat)
	state := func(fields string) string {
		return strings.Replace(valid, `"configured":true,"result":"failed"`, fields, 1)
	}
	for _, tc := range []struct {
		name, raw string
		keep      bool
	}{
		{"prior v1", valid, true},
		{"hook success", state(`"configured":true,"result":"succeeded","duration_ms":1`), true},
		{"killed hook", state(`"configured":true,"result":"failed","exit_code":-1`), true},
		{"failed hook", state(`"configured":true,"result":"failed","exit_code":14`), true},
		{"timeout", state(`"configured":true,"result":"timed_out","duration_ms":15`), true},
		{"skipped", state(`"configured":true,"result":"skipped"`), true},
		{"disabled", state(`"configured":false,"result":"not_configured"`), true},
		{"missing result", state(`"configured":true`), false},
		{"unknown result", state(`"configured":true,"result":"copied"`), false},
		{"null result", state(`"configured":true,"result":null`), false},
		{"disabled success", state(`"configured":false,"result":"succeeded"`), false},
		{"missing configured", state(`"result":"not_configured"`), false},
		{"null configured", state(`"configured":null,"result":"not_configured"`), false},
		{"failed exit on success", state(`"configured":true,"result":"succeeded","exit_code":1`), false},
		{"null exit", state(`"configured":true,"result":"succeeded","exit_code":null`), false},
		{"invalid exit", state(`"configured":true,"result":"failed","exit_code":256`), false},
		{"negative duration", state(`"configured":true,"result":"failed","duration_ms":-1`), false},
		{"null duration", state(`"configured":true,"result":"failed","duration_ms":null`), false},
		{"timed skip", state(`"configured":true,"result":"skipped","duration_ms":1`), false},
		{"success before start", strings.Replace(state(`"configured":true,"result":"succeeded"`), `"finished_at":`, `"started_at":"2026-11-02T02:30:00Z","finished_at":`, 1), false},
		{"duplicate timestamp", strings.Replace(valid, `"last_success_at":`, `"last_success_at":null,"last_success_at":`, 1), false},
		{"wrong case", strings.Replace(valid, "last_success_at", "Last_success_at", 1), false},
		{"invalid UTF-8", strings.Replace(valid, "failed", "fail\xffed", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := privateDir(t)
			writeSecret(t, filepath.Join(root, statusFile), []byte(tc.raw))
			cfg := ScheduleConfig{Version: 1, ServerConfig: "/nonexistent/cp.json", BackupRoot: root, PostgresBin: "/usr/bin",
				VerifyDatabaseURLFile: "/nonexistent/url", EncryptionKeyFile: "/nonexistent/key", Offsite: &OffsiteHook{Command: "/nonexistent/hook"},
				MetricsTextfile: filepath.Join(privateDir(t), "backup.prom"), Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
			st, err := (ScheduleRun{Config: cfg, Now: func() time.Time { return day0 }}).Run(t.Context())
			if err == nil || st.FailedStage != "configuration" || st.Offsite.Result != "skipped" {
				t.Fatal(st, err)
			}
			last := st.Offsite.LastSuccessAt
			if (last != nil) != tc.keep || last != nil && !last.Equal(day0.Add(-time.Hour)) {
				t.Fatalf("last successful copy = %v", last)
			}
			raw, err := os.ReadFile(cfg.MetricsTextfile)
			if err != nil {
				t.Fatal(err)
			}
			var want float64
			if tc.keep {
				want = float64(day0.Add(-time.Hour).Unix())
			}
			checkBackupMetrics(t, raw, map[string]float64{"shapebox_backup_offsite_last_success_timestamp_seconds": want})
		})
	}
}

func TestBackupMetricTimestampRange(t *testing.T) {
	ancient := time.Date(1442, 5, 26, 0, 25, 26, 0, time.UTC)
	future := time.Date(2500, 1, 1, 0, 0, 0, 500000000, time.UTC)
	raw, err := BackupTextfile(ScheduleStatus{StartedAt: future, FinishedAt: future, Offsite: OffsiteStatus{LastSuccessAt: &ancient}, Retention: RetentionStatus{NewestVerifiedSnapshotAt: &future}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{"shapebox_backup_last_run_timestamp_seconds": float64(future.Unix()) + .5, "shapebox_backup_offsite_last_success_timestamp_seconds": 0, "shapebox_backup_last_verified_snapshot_timestamp_seconds": float64(future.Unix()) + .5}
	checkBackupMetrics(t, raw, want)
}

func checkBackupMetrics(t *testing.T, raw []byte, want map[string]float64) {
	t.Helper()
	exp, err := metrics.ParseText(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range exp.Samples {
		if v, ok := want[s.Name]; ok {
			if v != s.Value {
				t.Errorf("%s got %v want %v", s.Name, s.Value, v)
			}
			delete(want, s.Name)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing metrics", want)
	}
}

// Retention must not replace the last usable recovery point with a newer
// sealed file that the restore reader will refuse before decryption.
func TestRetentionProtectsRecoveryPointAfterPayloadChange(t *testing.T) {
	for name, change := range map[string]func(string) error{
		"hard link": func(path string) error {
			return os.Link(path, filepath.Join(filepath.Dir(filepath.Dir(path)), "staged.sealed"))
		},
		"group readable": func(path string) error { return os.Chmod(path, 0o640) },
	} {
		t.Run(name, func(t *testing.T) {
			root := privateDir(t)
			good := fakeEntry(t, root, day0, day0, true, 1<<20)
			newer := day0.Add(time.Hour)
			bad := fakeEntry(t, root, newer, newer, true, 1<<20)
			path := filepath.Join(root, bad.Name, sealedFile)
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			if file, _, err := openProtected(path); err == nil {
				file.Close()
				t.Fatal("expected restore reader to refuse changed protection")
			}
			run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root,
				Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 20, MaxDeletionsPerRun: 1}}}
			st := run.prune(true, inspectEntry(filepath.Join(root, bad.Name)))
			if st.Foreign != 1 || st.NewestVerified != good.Name || st.Verified != 1 || len(st.Deleted) != 0 || !st.OverBound {
				t.Fatalf("unsafe retention: %+v", st)
			}
			for _, entry := range []backupEntry{good, bad} {
				for _, file := range []string{sealedFile, recordFile} {
					if _, err := os.Stat(filepath.Join(root, entry.Name, file)); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestRetentionRechecksPayloadBeforeDeletion(t *testing.T) {
	root := privateDir(t)
	old := fakeEntry(t, root, day0, day0, true, 1024)
	entries, err := scanEntries(root)
	if err != nil || len(entries) != 1 || !entries[0].Verified {
		t.Fatal("missing verified fixture", err)
	}
	dir := filepath.Join(root, old.Name)
	if err := os.Chmod(filepath.Join(dir, sealedFile), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := deleteEntry(entries[0]); err == nil {
		t.Fatal("deleted an entry after its payload became foreign")
	}
	if _, err := os.Stat(filepath.Join(dir, recordFile)); err != nil {
		t.Fatal("deleted the verification record before checking the payload", err)
	}
}

func TestRetentionRefusesChangedDeletionTarget(t *testing.T) {
	for _, variant := range []string{"new record", "new directory", "replacement payload", "damaged record"} {
		t.Run(variant, func(t *testing.T) {
			root := privateDir(t)
			e := fakeEntry(t, root, day0, day0, true, 1024)
			dir := filepath.Join(root, e.Name)
			record := filepath.Join(dir, recordFile)
			saved := filepath.Join(root, "saved")
			if variant == "new record" {
				if err := os.Rename(record, saved); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := scanEntries(root)
			if err != nil || len(entries) != 1 || entries[0].Verified != (variant != "new record") {
				t.Fatal("wrong scan", err)
			}
			switch variant {
			case "new record":
				err = os.Rename(saved, record)
			case "new directory":
				if err = os.Rename(dir, saved); err == nil {
					fakeEntry(t, root, day0, day0, true, 1024)
				}
			case "replacement payload":
				path := filepath.Join(dir, sealedFile)
				if err = os.Rename(path, saved); err == nil {
					err = os.WriteFile(path, make([]byte, 1024), 0o600)
				}
			case "damaged record":
				err = os.Truncate(record, 2)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := deleteEntry(entries[0]); err == nil {
				t.Fatal("deleted changed entry")
			}
			if _, err := os.Stat(record); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRetentionRechecksProtectedCopies(t *testing.T) {
	for _, variant := range []string{"newest changed", "newest replaced", "current changed", "current already missing", "current replaced by hook"} {
		t.Run(variant, func(t *testing.T) {
			root := privateDir(t)
			old := fakeEntry(t, root, day0, day0, true, 1024)
			newest := fakeEntry(t, root, day0.Add(time.Hour), day0.Add(time.Hour), true, 1024)
			current := fakeEntry(t, root, day0.Add(2*time.Hour), day0.Add(-time.Hour), true, 1024)
			pin := inspectEntry(filepath.Join(root, current.Name))
			target := current
			if variant == "newest changed" {
				target = newest
			}
			if variant == "current already missing" || variant == "current replaced by hook" {
				if err := os.Rename(filepath.Join(root, current.Name), filepath.Join(root, "moved")); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "current replaced by hook" {
				fakeEntry(t, root, day0.Add(2*time.Hour), day0.Add(3*time.Hour), true, 1024)
			}
			// prune samples the clock after the directory scan.
			run := ScheduleRun{Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1, MaxDeletionsPerRun: 1}},
				Now: func() time.Time {
					if variant == "newest replaced" {
						if err := os.Rename(filepath.Join(root, newest.Name), filepath.Join(root, "moved")); err != nil {
							t.Fatal(err)
						}
						fakeEntry(t, root, day0.Add(time.Hour), day0.Add(3*time.Hour), true, 1024)
					}
					if variant == "newest changed" || variant == "current changed" {
						if err := os.Chmod(filepath.Join(root, target.Name, sealedFile), 0o640); err != nil {
							t.Fatal(err)
						}
					}
					return planNow
				}}
			st := run.prune(true, pin)
			want := newest.Name
			if strings.HasPrefix(variant, "newest") {
				want = old.Name
			}
			if len(st.Deleted) != 0 || st.Refused == 0 || !st.OverBound || st.NewestVerified != want {
				t.Fatalf("unsafe prune %+v", st)
			}
			if _, err := os.Stat(filepath.Join(root, old.Name, recordFile)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPruneFinalProtectedCheck(t *testing.T) {
	for _, tc := range []struct {
		name              string
		deleted, deferred int
		verifiedTarget    bool
	}{
		{"no deletions", 0, 0, false},
		{"incomplete only", 1, 0, false},
		{"last verified deletion", 1, 0, true},
		{"deletion limit", 1, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := privateDir(t)
			for i := 0; i < tc.deleted+tc.deferred; i++ {
				at := day0.Add(time.Duration(i) * time.Hour)
				fakeEntry(t, root, at, at, tc.verifiedTarget, 32)
			}
			at := day0.Add(2 * time.Hour)
			newest := fakeEntry(t, root, at, at, true, 32)
			pin := inspectEntry(filepath.Join(root, newest.Name))
			change := func() {
				t.Helper()
				writeSecret(t, copyPendingPath(pin.Path), []byte("pending"))
			}
			var log bytes.Buffer
			run := ScheduleRun{Log: &log, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 1}},
				Now: func() time.Time {
					if tc.deleted == 0 {
						change() // After the initial scan.
					}
					return planNow
				}}
			remove := removeEntryFile
			defer func() { removeEntryFile = remove }()
			removeEntryFile = func(path string) error {
				if filepath.Base(path) == sealedFile {
					change()
				}
				return remove(path)
			}
			st := run.prune(true, pin)
			if st.Refused != 1 || st.Foreign != 1 || st.Verified != tc.deferred || st.Deferred != tc.deferred || len(st.Deleted) != tc.deleted ||
				st.NewestVerified == newest.Name || (st.NewestVerifiedSnapshotAt == nil) != (tc.deferred == 0) {
				t.Fatalf("stale inventory: %+v", st)
			}
			if strings.Count(log.String(), `"event":"retention_deferred"`) != tc.deferred {
				t.Fatal("incorrect deferral log", log.String())
			}
			raw, err := BackupTextfile(ScheduleStatus{Retention: st})
			if err != nil {
				t.Fatal(err)
			}
			var snapshot float64
			if tc.deferred != 0 {
				snapshot = float64(day0.Add(time.Hour).Unix())
			}
			checkBackupMetrics(t, raw, map[string]float64{
				"shapebox_backup_retention_incomplete":                     1,
				"shapebox_backup_last_verified_snapshot_timestamp_seconds": snapshot,
				"shapebox_backup_last_run_deleted_backups":                 float64(tc.deleted),
			})
		})
	}
}

func TestPruneInterruptedRemovalRefreshesInventory(t *testing.T) {
	root := privateDir(t)
	var names []string
	for i := 0; i < 4; i++ {
		at := day0.Add(time.Duration(i) * time.Hour)
		names = append(names, fakeEntry(t, root, at, at, true, 1024).Name)
	}
	// Remove the first backup, then lose the second verification record
	// before the payload removal fails. The third must survive this run.
	remove := removeEntryFile
	removeEntryFile = func(p string) error {
		if filepath.Base(filepath.Dir(p)) == names[1] && filepath.Base(p) != recordFile {
			return errors.New("interrupted")
		}
		return remove(p)
	}
	defer func() { removeEntryFile = remove }()
	run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 4}}}
	pin := inspectEntry(filepath.Join(root, names[3]))
	st := run.prune(true, pin)
	entries, err := scanEntries(root)
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	for _, e := range entries {
		size += e.Bytes
	}
	if st.Refused != 1 || st.Deferred != 1 || len(st.Deleted) != 1 || st.Deleted[0].Name != names[0] || st.Verified != 2 || st.Incomplete != 1 || st.NewestVerified != names[3] || st.StoredBytes != size || len(entries) != 3 || entries[0].Verified || !entries[1].Verified {
		t.Fatalf("stale inventory or continued deletion after interruption: %+v", st)
	}
	removeEntryFile = remove
	retry := run.prune(true, pin)
	if retry.Refused != 0 || retry.Deferred != 0 || len(retry.Deleted) != 2 || retry.Incomplete != 0 || retry.Verified != 1 || retry.NewestVerified != names[3] {
		t.Fatalf("retry: %+v", retry)
	}
}

func TestPruneRefusesReplacementDuringDeletion(t *testing.T) {
	for _, tc := range []struct {
		name, after string
	}{
		{"payload_after_record", recordFile},
		{"directory_before_rmdir", sealedFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := privateDir(t)
			entry := func(offset time.Duration) backupEntry {
				t.Helper()
				at := day0.Add(offset)
				e := fakeEntry(t, root, at, at, true, 1024)
				return inspectEntry(filepath.Join(root, e.Name))
			}
			old, later, current := entry(0), entry(time.Hour), entry(2*time.Hour)
			path := old.Path
			if tc.after == recordFile {
				path = filepath.Join(old.Path, sealedFile)
			}
			var replacement os.FileInfo
			remove := removeEntryFile
			defer func() { removeEntryFile = remove }()
			removeEntryFile = func(p string) error {
				if err := remove(p); err != nil {
					return err
				}
				if p != filepath.Join(old.Path, tc.after) {
					return nil
				}
				// Keep the old inode alive and preserve the original mode and
				// modification time. The replacement directory is empty so an
				// unchecked rmdir would succeed.
				prior, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
					t.Fatal(err)
				}
				if prior.IsDir() {
					err = os.Mkdir(path, prior.Mode().Perm())
				} else {
					err = os.WriteFile(path, make([]byte, prior.Size()), prior.Mode().Perm())
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, prior.ModTime(), prior.ModTime()); err != nil {
					t.Fatal(err)
				}
				replacement, err = os.Lstat(path)
				if err != nil || os.SameFile(prior, replacement) {
					t.Fatal("expected a replacement inode", err)
				}
				return nil
			}
			run := ScheduleRun{Now: func() time.Time { return planNow }, Config: ScheduleConfig{
				BackupRoot: root, Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30, MaxDeletionsPerRun: 4},
			}}
			st := run.prune(true, current)
			if got, err := os.Lstat(path); err != nil || replacement == nil || !os.SameFile(got, replacement) {
				t.Fatal("replacement missing or changed", err)
			}
			if st.Refused != 1 || st.Deferred != 1 || len(st.Deleted) != 0 || st.Incomplete != 1 || st.Verified != 2 || st.NewestVerified != current.Name {
				t.Fatalf("unexpected retention after replacement: %+v", st)
			}
			for _, pin := range []backupEntry{later, current} {
				if !pin.unchanged(inspectEntry(pin.Path)) {
					t.Fatal("changed another backup after refusal", pin.Name)
				}
			}
		})
	}
}

func TestPruneIncompleteEntryWithMultipleFiles(t *testing.T) {
	root := privateDir(t)
	dir := filepath.Join(root, entryNameAt(day0))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile, manifestFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := inspectEntry(dir)
	if e.Foreign || e.Verified || len(e.files) != 4 {
		t.Fatal("expected an incomplete entry with four known files")
	}
	if err := deleteEntry(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("incomplete directory remained", err)
	}
}

func TestSealRejectsAnotherValidSealOfSameBackup(t *testing.T) {
	dir, _ := bigBackup(t, 100)
	v, err := VerifyBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(privateDir(t), "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SealBackup(dir, key, v.ManifestSHA256); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, sealedFile)
	prior, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	saved := sealWritten
	defer func() { sealWritten = saved }()
	sealWritten = func(path string) {
		if err := os.WriteFile(path, prior, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := SealBackup(dir, key, v.ManifestSHA256); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "sealed bytes changed") {
		t.Fatal("accepted a different seal", err)
	}
}

func TestRecheckSealAfterHook(t *testing.T) {
	for _, mode := range []string{"modified", "replaced", "canceled", "absent"} {
		t.Run(mode, func(t *testing.T) {
			root := privateDir(t)
			now := time.Now().UTC()
			entry := fakeEntry(t, root, now, now, true, 32)
			dir := filepath.Join(root, entry.Name)
			before := inspectEntry(dir)
			if !before.Verified {
				t.Fatal("missing initial verification")
			}
			seal := filepath.Join(dir, sealedFile)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "modified":
				if err := os.WriteFile(seal, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
					t.Fatal(err)
				}
				later := now.Add(time.Hour)
				if err := os.Chtimes(seal, later, later); err != nil {
					t.Fatal(err)
				}
			case "replaced":
				if err := os.Rename(seal, filepath.Join(root, "original")); err != nil {
					t.Fatal(err)
				}
				writeSecret(t, seal, make([]byte, 32))
			case "canceled":
				cancel()
			case "absent":
				if err := os.Remove(seal); err != nil {
					t.Fatal(err)
				}
			}
			if err := before.recheckSeal(ctx, before.Record.Files[sealedFile]); err == nil {
				t.Fatal("trusted changed or unconfirmed seal")
			}
			_, err := os.Lstat(filepath.Join(dir, "seal-mismatch"))
			if mode == "modified" {
				if err != nil || !inspectEntry(dir).Foreign {
					t.Fatal("confirmed damage must remain excluded", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("marked an unconfirmed mismatch", err)
			}
		})
	}
}

func TestOffsitePendingMarker(t *testing.T) {
	for _, mode := range []string{"success", "failed", "occupied", "replaced", "edited", "late"} {
		t.Run(mode, func(t *testing.T) {
			root := privateDir(t)
			name := fakeEntry(t, root, day0, day0, true, 32).Name
			dir := filepath.Join(root, name)
			record := inspectEntry(dir).Record
			want := FileDigest{SHA256: sha256Hex(make([]byte, 32)), Bytes: 32}
			record.Files[sealedFile] = want
			raw, err := privateJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, filepath.Join(dir, recordFile), raw)
			e := inspectEntry(dir)
			marker := copyPendingPath(dir)
			if mode == "late" {
				if err := os.Symlink("missing", marker); err != nil {
					t.Fatal(err)
				}
				if deleteEntry(e) == nil || !inspectEntry(dir).Foreign || !inspectEntryFiles(dir).Verified {
					t.Fatal("late marker failed to protect entry")
				}
				return
			}
			hook := filepath.Join(privateDir(t), "hook")
			script := `#!/bin/sh
set -eu
umask 077
marker="${1%/*}/.$SHAPEBOX_BACKUP_NAME.copy-pending"
test -f "$marker"
`
			switch mode {
			case "failed":
				script += "exit 17\n"
			case "occupied":
				writeSecret(t, marker, []byte("existing"))
			case "replaced":
				script += `mv "$marker" "$marker.old" && cp "$marker.old" "$marker"`
			case "edited":
				script += `printf changed > "$marker"`
			}
			if err := os.WriteFile(hook, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			job := ScheduleRun{Config: ScheduleConfig{BackupRoot: root, Offsite: &OffsiteHook{Command: hook, timeout: time.Minute}}}
			status := OffsiteStatus{Result: "skipped"}
			err = job.copyAndRecheck(t.Context(), e, want, &status, &stageClock{})
			switch mode {
			case "success", "failed":
				if err != nil || copyPending(dir) || !inspectEntry(dir).Verified {
					t.Fatal("local verification failed", err)
				}
				if mode == "success" && status.Result != "succeeded" || mode == "failed" && status.ExitCode != 17 {
					t.Fatal(status)
				}
			default:
				if err == nil || !inspectEntry(dir).Foreign || !copyPending(dir) {
					t.Fatal("unexpected marker removal")
				}
				if mode == "occupied" {
					if data, err := os.ReadFile(marker); err != nil || string(data) != "existing" || status.Result != "skipped" {
						t.Fatal("reused pending marker")
					}
				} else if status.Result != "succeeded" {
					t.Fatal(status)
				}
			}
		})
	}
}
