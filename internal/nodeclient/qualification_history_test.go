package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Node-local qualification history retention (docs/cp-qualification-row-
// retention.md §6 A.2).

func historyDir(cfg Config) string { return filepath.Join(cfg.StateDirectory, "qualification-history") }

func historyKey(i int) string { return fmt.Sprintf("%032x", 0xa000000+i) }

// pruneQualificationHistory runs the prune over the history directory at dir
// (pruneQualificationHistoryAt through a descriptor of it).
func pruneQualificationHistory(dir string, now time.Time, archiving, current string) (int, error) {
	f, e := os.Open(dir)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	return pruneQualificationHistoryAt(f, now, archiving, current)
}

// writeHistoryRecord writes one record file as the agent would (0600) with
// the given modification time.
func writeHistoryRecord(t *testing.T, dir, name string, body []byte, at time.Time) {
	t.Helper()
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, name)
	if e := os.WriteFile(path, body, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chtimes(path, at, at); e != nil {
		t.Fatal(e)
	}
}

// rev3Record is a key-only accepted_renewal-shaped record of an earlier
// attempt, as a REV_S3 agent left them.
func rev3Record(t *testing.T, node, key, generation string) []byte {
	t.Helper()
	b, e := json.Marshal(qualificationArchive{Version: 1, NodeID: node, Reason: "accepted_renewal", Progress: &qualificationProgress{Key: key, Generation: generation}})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// fillHistory writes n records, the newest age old, one renewal cycle
// (867.5 s, the M-B cadence) apart, as a REV_S3 node accumulates them.
func fillHistory(t *testing.T, cfg Config, node, generation string, n int, newest time.Duration) map[string][]byte {
	t.Helper()
	return fillHistorySpaced(t, cfg, node, generation, n, newest, 867500*time.Millisecond)
}

// fillHistorySpaced is fillHistory with records spacing apart.
func fillHistorySpaced(t *testing.T, cfg Config, node, generation string, n int, newest, spacing time.Duration) map[string][]byte {
	t.Helper()
	now := time.Now()
	out := map[string][]byte{}
	for i := 0; i < n; i++ {
		key := historyKey(i)
		body := rev3Record(t, node, key, generation)
		writeHistoryRecord(t, historyDir(cfg), key+".json", body, now.Add(-newest-time.Duration(n-1-i)*spacing))
		out[key] = body
	}
	return out
}

// historyFiles reads every entry of the history directory.
func historyFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	out := map[string][]byte{}
	for _, entry := range entries {
		b, e := os.ReadFile(filepath.Join(dir, entry.Name()))
		if e != nil && !entry.IsDir() {
			t.Fatal(e)
		}
		out[entry.Name()] = b
	}
	return out
}

// ageHistory moves every entry's modification time back by d, as if d had
// passed.
func ageHistory(t *testing.T, dir string, d time.Duration) {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		info, e := entry.Info()
		if e != nil {
			t.Fatal(e)
		}
		at := info.ModTime().Add(-d)
		if e = os.Chtimes(filepath.Join(dir, entry.Name()), at, at); e != nil {
			t.Fatal(e)
		}
	}
}

// expectedArchive is the exact record the agent writes for p.
func expectedArchive(t *testing.T, node string, p *qualificationProgress, reason string) []byte {
	t.Helper()
	b, e := json.Marshal(qualificationArchive{Version: 1, NodeID: node, Reason: reason, Progress: p})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// historyFixture is one enrolled node whose first qualification was accepted;
// the control plane answers linux_smoke_current=false, so every heartbeat
// archives the accepted attempt (accepted_renewal) and renews.
type historyFixture struct {
	t   *testing.T
	cp  *renewalCP
	cfg Config
	g   hostruntime.GenerationObservation
	gen func() hostruntime.GenerationObservation
	c   *Client
}

func newHistoryFixture(t *testing.T) *historyFixture {
	t.Helper()
	f := &historyFixture{t: t, g: testQualificationObservation()}
	f.gen = func() hostruntime.GenerationObservation { return f.g }
	f.cp, f.cfg = newRenewalCP(t, f.g)
	f.cp.hexIDs = true
	f.open()
	t.Cleanup(func() {
		if f.c != nil {
			f.c.Close()
		}
	})
	if e := f.c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := f.c.Heartbeat(context.Background()); e != nil {
		t.Fatal("first qualification", e)
	}
	if f.c.state.Qualification == nil || f.c.state.Qualification.Accepted == nil {
		t.Fatal("first qualification not accepted")
	}
	return f
}

func (f *historyFixture) open() {
	f.t.Helper()
	f.c = qualificationTestClient(f.t, f.cfg, func() hostruntime.GenerationObservation { return f.gen() }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		f.cp.mu.Lock()
		defer f.cp.mu.Unlock()
		return testQualificationReceipt(f.cp.issued[len(f.cp.issued)-1], f.gen()), nil
	}, nil)
}

func (f *historyFixture) restart() {
	f.t.Helper()
	f.c.Close()
	f.open()
}

// TestQualificationHistoryPruneKeepRules: each keep-rule of the design alone
// keeps a record that the others would remove.
func TestQualificationHistoryPruneKeepRules(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	record := []byte(`{"version":1}`)
	t.Run("newest 16, archiving key, current key, 24 h", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "h")
		// 0..9 are young (1 h + i min); 10..49 are old (25 h + i min).
		for i := 0; i < 50; i++ {
			age := time.Hour + time.Duration(i)*time.Minute
			if i >= 10 {
				age = day + time.Hour + time.Duration(i)*time.Minute
			}
			writeHistoryRecord(t, dir, historyKey(i)+".json", record, now.Add(-age))
		}
		count, e := pruneQualificationHistory(dir, now, historyKey(49), historyKey(30))
		if e != nil {
			t.Fatal(e)
		}
		left := historyFiles(t, dir)
		for i := 0; i < 50; i++ {
			_, kept := left[historyKey(i)+".json"]
			// 0..15 are the 16 newest (0..9 young as well); 49 is being
			// archived; 30 is the current key; 16..48 else are old.
			want := i < 16 || i == 49 || i == 30
			if kept != want {
				t.Fatalf("record %d kept=%v, want %v", i, kept, want)
			}
		}
		if count != 18 || len(left) != 18 {
			t.Fatal("count", count, len(left))
		}
	})
	t.Run("24 h rule outside the newest 16", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "h")
		for i := 0; i < 40; i++ {
			age := time.Duration(i) * 30 * time.Minute // 0 .. 19.5 h
			writeHistoryRecord(t, dir, historyKey(i)+".json", record, now.Add(-age))
		}
		writeHistoryRecord(t, dir, historyKey(99)+".json", record, now.Add(-day-time.Second))
		writeHistoryRecord(t, dir, historyKey(98)+".json", record, now.Add(-day+time.Second))
		count, e := pruneQualificationHistory(dir, now, "", "")
		if e != nil {
			t.Fatal(e)
		}
		left := historyFiles(t, dir)
		if _, ok := left[historyKey(99)+".json"]; ok || count != 41 {
			t.Fatal("record over 24 h kept", count)
		}
		if _, ok := left[historyKey(98)+".json"]; !ok {
			t.Fatal("record under 24 h removed")
		}
	})
	t.Run("batch bound, oldest first", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "h")
		for i := 0; i < 200; i++ {
			writeHistoryRecord(t, dir, historyKey(i)+".json", record, now.Add(-2*day-time.Duration(i)*time.Minute))
		}
		count, e := pruneQualificationHistory(dir, now, "", "")
		if e != nil {
			t.Fatal(e)
		}
		left := historyFiles(t, dir)
		if count != 200-qualificationHistoryPruneBatch || len(left) != count {
			t.Fatal("batch", count, len(left))
		}
		// The 64 oldest (136..199) went first.
		for i := 0; i < 200; i++ {
			if _, kept := left[historyKey(i)+".json"]; kept != (i < 136) {
				t.Fatalf("record %d kept=%v", i, kept)
			}
		}
	})
	t.Run("equal times: name order", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "h")
		at := now.Add(-2 * day)
		for i := 0; i < 20; i++ {
			writeHistoryRecord(t, dir, historyKey(i)+".json", record, at)
		}
		if _, e := pruneQualificationHistory(dir, now, "", ""); e != nil {
			t.Fatal(e)
		}
		left := historyFiles(t, dir)
		for i := 0; i < 20; i++ {
			if _, kept := left[historyKey(i)+".json"]; kept != (i >= 4) {
				t.Fatalf("record %d kept=%v", i, kept)
			}
		}
	})
	t.Run("only whole records of ours; staged files removed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "h")
		old := now.Add(-3 * day)
		for i := 0; i < 20; i++ {
			writeHistoryRecord(t, dir, historyKey(i)+".json", record, now)
		}
		writeHistoryRecord(t, dir, "notes.txt", record, old)
		writeHistoryRecord(t, dir, historyKey(100)+".json.bak", record, old)
		writeHistoryRecord(t, dir, strings.ToUpper(historyKey(101))+".json", record, old)
		writeHistoryRecord(t, dir, historyKey(102)+".json", record, old)
		if e := os.Chmod(filepath.Join(dir, historyKey(102)+".json"), 0644); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(filepath.Join(dir, historyKey(103)+".json"), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink(filepath.Join(dir, "notes.txt"), filepath.Join(dir, historyKey(104)+".json")); e != nil {
			t.Fatal(e)
		}
		// A 0600 entry with a record's name that is not a regular file.
		if e := syscall.Mkfifo(filepath.Join(dir, historyKey(105)+".json"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(filepath.Join(dir, historyKey(106)+".json"), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(filepath.Join(dir, historyKey(106)+".json"), 0600); e != nil {
			t.Fatal(e)
		}
		// Entries with the staging prefix that are not this agent's staged
		// files: a symlink, a 0644 file, an empty directory and a 0600 FIFO.
		// They are kept and counted like any foreign entry.
		if e := os.Symlink(filepath.Join(dir, "notes.txt"), filepath.Join(dir, qualificationArchiveStaging+"link")); e != nil {
			t.Fatal(e)
		}
		writeHistoryRecord(t, dir, qualificationArchiveStaging+"wide", record, old)
		if e := os.Chmod(filepath.Join(dir, qualificationArchiveStaging+"wide"), 0644); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(filepath.Join(dir, qualificationArchiveStaging+"dir"), 0700); e != nil {
			t.Fatal(e)
		}
		if e := syscall.Mkfifo(filepath.Join(dir, qualificationArchiveStaging+"fifo"), 0600); e != nil {
			t.Fatal(e)
		}
		foreignStaged := []string{"link", "wide", "dir", "fifo"}
		writeHistoryRecord(t, dir, qualificationArchiveStaging+"0011223344556677", record, now)
		writeHistoryRecord(t, dir, qualificationArchiveStaging+"8899aabbccddeeff", nil, old)
		count, e := pruneQualificationHistory(dir, now, "", "")
		if e != nil {
			t.Fatal(e)
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			t.Fatal(e)
		}
		left := map[string]bool{}
		for _, entry := range entries {
			left[entry.Name()] = true
		}
		for _, n := range foreignStaged {
			if !left[qualificationArchiveStaging+n] {
				t.Fatal("foreign staged entry removed", n)
			}
			delete(left, qualificationArchiveStaging+n)
		}
		for name := range left {
			if strings.HasPrefix(name, qualificationArchiveStaging) {
				t.Fatal("staged file kept", name)
			}
		}
		for _, i := range []int{105, 106} {
			if !left[historyKey(i)+".json"] {
				t.Fatal("non-regular entry removed", i)
			}
		}
		// 20 young records, 8 foreign entries and 4 foreign staged
		// entries, all kept and counted.
		if count != 32 || len(entries) != 32 {
			t.Fatal("foreign entries", count, len(entries))
		}
	})
}

// TestQualificationHistoryFullDefersAndHeals: a history of 1,024 records,
// none prunable yet (all under 24 h old), used to make the archive a plain
// error, and `run` exited on it. Now the renewal is the typed deferral:
// progress is kept unchanged, nothing is requested from the control plane, a
// restart meets the same deferral, and once the records are 24 h old the same
// renewal archives and qualifies with no operator step.
func TestQualificationHistoryFullDefersAndHeals(t *testing.T) {
	f := newHistoryFixture(t)
	// 1,024 records within the last 18 h: more than 24 h of renewals'
	// worth, as only a node requalifying every minute writes them.
	fillHistorySpaced(t, f.cfg, f.cp.node, f.g.SHA256, qualificationHistoryCap, time.Hour, time.Minute)
	p := f.c.state.Qualification
	key, accepted := p.Key, *p.Accepted
	f.cp.mu.Lock()
	challenges := f.cp.challenges
	f.cp.mu.Unlock()
	for round := 0; round < 2; round++ {
		e := f.c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !QualificationHistoryFull(e) || Retryable(e) || QualificationRecoveryRequired(e) || QualificationRefused(e) {
			t.Fatal("not the typed deferral", round, e)
		}
		if got := errors.Unwrap(e).Error(); got != "qualification history full: 1,024 archived attempts and none prunable yet (each under 24 h old or among the 16 newest); progress retained, the next heartbeat repeats the archive" {
			t.Fatal("message", got)
		}
		q := f.c.state.Qualification
		if q == nil || q.Key != key || q.Accepted == nil || *q.Accepted != accepted {
			t.Fatal("progress changed")
		}
		if _, e := os.Lstat(filepath.Join(historyDir(f.cfg), key+".json")); !os.IsNotExist(e) {
			t.Fatal("archived into a full history", e)
		}
		if n := len(historyFiles(t, historyDir(f.cfg))); n != qualificationHistoryCap {
			t.Fatal("young records pruned", n)
		}
		f.restart()
	}
	f.cp.mu.Lock()
	if f.cp.challenges != challenges {
		t.Fatal("challenge requested while the archive was refused")
	}
	f.cp.mu.Unlock()
	ageHistory(t, historyDir(f.cfg), 24*time.Hour)
	if e := f.c.Heartbeat(context.Background()); e != nil {
		t.Fatal("renewal after the records aged", e)
	}
	got := historyFiles(t, historyDir(f.cfg))
	if !bytes.Equal(got[key+".json"], expectedArchive(t, f.cp.node, p, "accepted_renewal")) {
		t.Fatal("renewal archive")
	}
	if len(got) != qualificationHistoryCap-qualificationHistoryPruneBatch+1 {
		t.Fatal("prune", len(got))
	}
	if q := f.c.state.Qualification; q == nil || q.Key == key || q.Accepted == nil {
		t.Fatal("not renewed")
	}
}

// TestREVS3FullHistoryUpgradeRecovers: a REV_S3 node has 1,024 (or 1,023)
// records, the oldest about 10.3 days old, and would exit at its next
// renewal, generation change or recovery. After the upgrade each of those
// succeeds with no operator step: the archive prunes the 64 oldest records
// first.
func TestREVS3FullHistoryUpgradeRecovers(t *testing.T) {
	for _, n := range []int{qualificationHistoryCap, qualificationHistoryCap - 1} {
		t.Run(fmt.Sprintf("renewal/%d", n), func(t *testing.T) {
			f := newHistoryFixture(t)
			fillHistory(t, f.cfg, f.cp.node, f.g.SHA256, n, 15*time.Minute)
			p := f.c.state.Qualification
			// The upgrade: a new agent opens the REV_S3 state.
			f.restart()
			for i := 0; i < 3; i++ {
				if e := f.c.Heartbeat(context.Background()); e != nil {
					t.Fatal("renewal", i, e)
				}
			}
			got := historyFiles(t, historyDir(f.cfg))
			if !bytes.Equal(got[p.Key+".json"], expectedArchive(t, f.cp.node, p, "accepted_renewal")) {
				t.Fatal("renewal archive")
			}
			if want := n + 3 - 3*qualificationHistoryPruneBatch; len(got) != want {
				t.Fatal("count", len(got), want)
			}
			// The oldest went first; the newest records of the REV_S3
			// history are still there.
			if _, ok := got[historyKey(0)+".json"]; ok {
				t.Fatal("oldest kept")
			}
			if _, ok := got[historyKey(n-1)+".json"]; !ok {
				t.Fatal("newest pruned")
			}
		})
		t.Run(fmt.Sprintf("generation change of key-only progress/%d", n), func(t *testing.T) {
			// §3's second fatal path: the control plane refuses the
			// challenge, so progress holds only a key; a generation change
			// then archives it into a full history.
			f := newHistoryFixture(t)
			f.cp.mu.Lock()
			f.cp.refuseChallenge = 409
			f.cp.mu.Unlock()
			if e := f.c.Heartbeat(context.Background()); !QualificationRefused(e) {
				t.Fatal("refused challenge", e)
			}
			p := f.c.state.Qualification
			if p.Challenge != nil {
				t.Fatal("not key-only")
			}
			fillHistory(t, f.cfg, f.cp.node, f.g.SHA256, n, 15*time.Minute)
			f.restart()
			g2 := otherQualificationObservation()
			f.cp.mu.Lock()
			f.cp.g = g2
			f.cp.refuseChallenge = 0
			f.cp.mu.Unlock()
			f.gen = func() hostruntime.GenerationObservation { return g2 }
			if e := f.c.Heartbeat(context.Background()); e != nil {
				t.Fatal("generation change", e)
			}
			if a := readQualificationArchive(t, f.cfg, p.Key); a.Reason != "generation_changed" || a.Progress.Challenge != nil {
				t.Fatal("archive", a.Reason)
			}
			if q := f.c.state.Qualification; q == nil || q.Generation != g2.SHA256 || q.Accepted == nil {
				t.Fatal("not qualified on the new generation")
			}
		})
	}
	t.Run("qualification-recover at the cap", func(t *testing.T) {
		// Worst case: every record is young, so nothing is prunable. The
		// automatic path defers; the operator's recovery still archives.
		f := newHistoryFixture(t)
		f.cp.mu.Lock()
		f.cp.refuseResult = 409
		f.cp.mu.Unlock()
		if e := f.c.Heartbeat(context.Background()); !QualificationRefused(e) {
			t.Fatal("refused result", e)
		}
		p := f.c.state.Qualification
		fillHistorySpaced(t, f.cfg, f.cp.node, f.g.SHA256, qualificationHistoryCap, time.Minute, time.Minute)
		f.c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			return *p.Receipt, true, nil
		})
		before := len(historyFiles(t, historyDir(f.cfg)))
		if before < qualificationHistoryCap {
			t.Fatal("history not full", before)
		}
		if e := f.c.RecoverQualification(context.Background()); e != nil {
			t.Fatal("recovery at the cap", e)
		}
		if a := readQualificationArchive(t, f.cfg, p.Key); a.Reason != "explicit_retirement" || a.Progress.Retirement == nil {
			t.Fatal("retirement archive", a.Reason)
		}
		if f.c.state.Qualification != nil {
			t.Fatal("progress not cleared")
		}
		if n := len(historyFiles(t, historyDir(f.cfg))); n != before+1 {
			t.Fatal("count", n, before)
		}
	})
	t.Run("record left incomplete by the REV_S3 writer", func(t *testing.T) {
		// REV_S3 created the record in place (O_EXCL, write, fsync): a crash
		// in between left a prefix, which every later archive of the same
		// progress refused as a collision, fatally. It is now completed
		// atomically. A record that is not a prefix is still a collision.
		for _, cut := range []int{0, 1, 100, -1} {
			f := newHistoryFixture(t)
			p := f.c.state.Qualification
			want := expectedArchive(t, f.cp.node, p, "accepted_renewal")
			prefix := want[:len(want)/2]
			switch {
			case cut >= 0:
				prefix = want[:cut]
			}
			writeHistoryRecord(t, historyDir(f.cfg), p.Key+".json", prefix, time.Now().Add(-time.Minute))
			f.restart()
			if e := f.c.Heartbeat(context.Background()); e != nil {
				t.Fatal("prefix", cut, e)
			}
			if got := historyFiles(t, historyDir(f.cfg)); !bytes.Equal(got[p.Key+".json"], want) || len(got) != 1 {
				t.Fatal("record not completed", cut)
			}
		}
		f := newHistoryFixture(t)
		p := f.c.state.Qualification
		other := append([]byte(`{"x":1}`), expectedArchive(t, f.cp.node, p, "accepted_renewal")...)
		writeHistoryRecord(t, historyDir(f.cfg), p.Key+".json", other[:20], time.Now())
		e := f.c.Heartbeat(context.Background())
		if e == nil || HeartbeatAccepted(e) || !strings.Contains(e.Error(), "qualification history collision") {
			t.Fatal("collision", e)
		}
		if got := historyFiles(t, historyDir(f.cfg)); !bytes.Equal(got[p.Key+".json"], other[:20]) {
			t.Fatal("collision replaced")
		}
	})
}

// TestQualificationHistoryLongRun: 1,150 renewals at the M-B cadence (one
// every 867.5 s, about 11.5 days, past both old caps) with two generation
// changes, a control-plane refusal stretch and restarts. The node never
// leaves the heartbeat path, the history stays at about one day of renewals
// plus the keep window, and every record under 24 h old or among the 16
// newest is still there.
func TestQualificationHistoryLongRun(t *testing.T) {
	checkQualificationHistoryCadence(t, 867500*time.Millisecond, 120)
}

// The issuance-to-acceptance interval can trigger the 180s cap. Assume
// instantaneous completion to stress the fastest steady archive rate.
func TestQualificationHistoryEarlyRenewal(t *testing.T) {
	checkQualificationHistoryCadence(t, 720*time.Second, 138)
}

func checkQualificationHistoryCadence(t *testing.T, cycle time.Duration, limit int) {
	t.Helper()
	if testing.Short() {
		t.Skip("long run")
	}
	f := newHistoryFixture(t)
	dir := historyDir(f.cfg)
	g2 := otherQualificationObservation()
	// archived maps each record to the simulated time it was written.
	archived := map[string]time.Duration{}
	var clock time.Duration
	max := 0
	const renewals = 1150
	for i := 0; i < renewals; i++ {
		switch i {
		case 400, 800:
			// A generation change (the handoff of a transition).
			g := g2
			if i == 800 {
				g = testQualificationObservation()
			}
			f.cp.mu.Lock()
			f.cp.g = g
			f.cp.mu.Unlock()
			f.gen = func() hostruntime.GenerationObservation { return g }
		case 600:
			// A refused stretch: the attempt stays key-only for 5 cycles.
			f.cp.mu.Lock()
			f.cp.refuseChallenge = 409
			f.cp.mu.Unlock()
		case 605:
			f.cp.mu.Lock()
			f.cp.refuseChallenge = 0
			f.cp.mu.Unlock()
		}
		if i%300 == 299 {
			f.restart()
		}
		before := f.c.state.Qualification
		e := f.c.Heartbeat(context.Background())
		if e != nil && !(QualificationRefused(e) && HeartbeatAccepted(e)) {
			t.Fatal("renewal", i, e)
		}
		if before != nil && f.c.state.Qualification != nil && f.c.state.Qualification.Key != before.Key {
			archived[before.Key] = clock
		}
		ageHistory(t, dir, cycle)
		clock += cycle
		files := historyFiles(t, dir)
		if len(files) > max {
			max = len(files)
		}
		for name := range files {
			if !qualificationArchiveName.MatchString(name) {
				t.Fatal("stray entry", name)
			}
		}
	}
	files := historyFiles(t, dir)
	// Allow for the 16 newest records and batch slack at each cadence.
	if max > limit || len(files) > limit || len(archived) < renewals-10 {
		t.Fatal("history not bounded", max, len(files), len(archived))
	}
	var keys []string
	for k := range archived {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return archived[keys[i]] > archived[keys[j]] })
	for rank, k := range keys {
		_, kept := files[k+".json"]
		// The margin covers the test's own run time, which also ages the
		// files.
		young := clock-archived[k] <= 24*time.Hour-2*cycle
		if (young || rank < qualificationHistoryKeepNewest) && !kept {
			t.Fatal("kept record pruned", rank, clock-archived[k])
		}
		if clock-archived[k] > 24*time.Hour+2*cycle && kept {
			t.Fatal("old record kept", rank, clock-archived[k])
		}
	}
}

// TestQualificationHistoryForeignEntriesCountTowardCap
// (docs/qualification-anchor-retention.md §1.7): entries that are not the
// agent's 0600 <32 hex>.json records are never removed, whatever their age,
// and count toward the 1,024 cap. 1,024 of them keep the history full (the
// typed deferral, not an exit) until an operator removes them; then the same
// renewal archives.
func TestQualificationHistoryForeignEntriesCountTowardCap(t *testing.T) {
	f := newHistoryFixture(t)
	dir := historyDir(f.cfg)
	old := time.Now().Add(-30 * 24 * time.Hour)
	for i := 0; i < qualificationHistoryCap; i++ {
		writeHistoryRecord(t, dir, fmt.Sprintf("operator-note-%04d.txt", i), []byte("kept for inspection"), old)
	}
	key := f.c.state.Qualification.Key
	for round := 0; round < 2; round++ {
		e := f.c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !QualificationHistoryFull(e) || Retryable(e) {
			t.Fatal("foreign entries did not fill the history", round, e)
		}
		got := historyFiles(t, dir)
		if len(got) != qualificationHistoryCap {
			t.Fatal("foreign entries removed or record archived", len(got))
		}
		for name := range got {
			if !strings.HasPrefix(name, "operator-note-") {
				t.Fatal("unexpected entry", name)
			}
		}
		if q := f.c.state.Qualification; q == nil || q.Key != key {
			t.Fatal("progress changed")
		}
	}
	if e := os.Remove(filepath.Join(dir, "operator-note-0000.txt")); e != nil {
		t.Fatal(e)
	}
	if e := f.c.Heartbeat(context.Background()); e != nil {
		t.Fatal("renewal after the operator removed an entry", e)
	}
	if got := historyFiles(t, dir); len(got) != qualificationHistoryCap || got[key+".json"] == nil {
		t.Fatal("archive after removal", len(got))
	}
}
