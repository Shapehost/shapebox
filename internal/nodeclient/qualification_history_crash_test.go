package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var errArchiveCrash = errors.New("simulated crash")

// copyStateDirectory copies a closed state directory with modes and
// modification times.
func copyStateDirectory(t *testing.T, from, to string) {
	t.Helper()
	e := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err = os.WriteFile(target, b, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chtimes(target, info.ModTime(), info.ModTime())
	})
	if e != nil {
		t.Fatal(e)
	}
	// Directory times last: writing the files changed them.
	filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			info, _ := d.Info()
			rel, _ := filepath.Rel(from, path)
			os.Chtimes(filepath.Join(to, rel), info.ModTime(), info.ModTime())
		}
		return nil
	})
}

// powerLossModel records the archive's namespace changes and file data since
// the last directory fsync. lose undoes them, as a power loss before the next
// barrier may: an unlinked record reappears unchanged, a created, linked or
// renamed name disappears (a rename restores the replaced record), and a
// staged file whose data was not fsynced loses it. Undoing all of them is the
// strictest case; a process death (no undo) is the other end.
type powerLossModel struct {
	dir     string
	pending []func()
	saved   map[string][]byte
	times   map[string]time.Time
	// unsynced names staged files written but not fsynced; aliases are the
	// record names linked or renamed from them (the same inode). Directory
	// fsyncs do not make file data durable.
	unsynced map[string]bool
	aliases  map[string]string
	staged   string
}

func (m *powerLossModel) observe(op qualificationArchiveOp) {
	path := filepath.Join(m.dir, op.Name)
	if !op.Done {
		if op.Kind == "unlink" || op.Kind == "unlink-staged" || op.Kind == "rename" {
			if b, e := os.ReadFile(path); e == nil {
				info, _ := os.Stat(path)
				m.saved[op.Name], m.times[op.Name] = b, info.ModTime()
			}
		}
		return
	}
	name := op.Name
	switch op.Kind {
	case "write":
		m.unsynced[name] = true
	case "fsync":
		delete(m.unsynced, name)
	}
	if op.Kind == "create" {
		m.staged = name
	}
	if (op.Kind == "link" || op.Kind == "rename") && m.staged != "" {
		m.aliases[m.staged] = name
	}
	switch op.Kind {
	case "dirfsync":
		m.pending = nil
	case "unlink", "unlink-staged":
		b, at := m.saved[name], m.times[name]
		m.pending = append(m.pending, func() {
			os.WriteFile(path, b, 0600)
			os.Chtimes(path, at, at)
		})
	case "create", "link":
		m.pending = append(m.pending, func() { os.Remove(path) })
	case "rename":
		b, at := m.saved[name], m.times[name]
		m.pending = append(m.pending, func() {
			os.WriteFile(path, b, 0600)
			os.Chtimes(path, at, at)
		})
	}
}

func (m *powerLossModel) lose() {
	for staged := range m.unsynced {
		for _, name := range []string{staged, m.aliases[staged]} {
			if name != "" {
				if _, e := os.Lstat(filepath.Join(m.dir, name)); e == nil {
					os.Truncate(filepath.Join(m.dir, name), 0)
				}
			}
		}
	}
	for i := len(m.pending) - 1; i >= 0; i-- {
		m.pending[i]()
	}
}

// TestQualificationHistoryPruneCrashMatrix stops one archive (stale staged
// files removed, 14 records pruned, the new record staged, fsynced, linked
// and its directory fsynced) at every operation, before and after it ran, as
// a process death and as a power loss that drops everything since the last
// directory fsync. Every case leaves each record either old (unchanged) or
// gone, the new record either absent or complete, and progress unchanged;
// the next start's renewal then archives the same progress byte for byte and
// qualifies, with no operator step and no staged file left.
func TestQualificationHistoryPruneCrashMatrix(t *testing.T) {
	f := newHistoryFixture(t)
	node, g := f.cp.node, f.g
	// 30 records over 24 h old (14 prunable outside the newest 16) and two
	// staged files a crash of an earlier archive left.
	old := fillHistory(t, f.cfg, node, g.SHA256, 30, 25*time.Hour)
	dir := historyDir(f.cfg)
	writeHistoryRecord(t, dir, qualificationArchiveStaging+"00000000000000aa", []byte(`{"version":1`), time.Now())
	writeHistoryRecord(t, dir, qualificationArchiveStaging+"00000000000000bb", nil, time.Now().Add(-48*time.Hour))
	p := f.c.state.Qualification
	want := expectedArchive(t, node, p, "accepted_renewal")
	f.c.Close()
	f.c = nil
	baseQualification := stateQualification(t, f.cfg.StateDirectory)
	base := f.cfg.StateDirectory

	open := func(cfg Config) *Client {
		return qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			f.cp.mu.Lock()
			defer f.cp.mu.Unlock()
			return testQualificationReceipt(f.cp.issued[len(f.cp.issued)-1], g), nil
		}, nil)
	}
	fresh := func(name string) Config {
		cfg := f.cfg
		cfg.StateDirectory = filepath.Join(t.TempDir(), name)
		copyStateDirectory(t, base, cfg.StateDirectory)
		return cfg
	}
	t.Cleanup(func() { qualificationArchiveHook = nil })

	// The operations of one archive, in order.
	var kinds []string
	cfg := fresh("trace")
	c := open(cfg)
	qualificationArchiveHook = func(op qualificationArchiveOp) error {
		if !op.Done {
			kinds = append(kinds, op.Kind)
		}
		return nil
	}
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("trace", e)
	}
	qualificationArchiveHook = nil
	c.Close()
	if got := strings.Join(kinds, ","); got != "unlink-staged,unlink-staged,"+strings.Repeat("unlink,", 14)+"dirfsync,create,write,fsync,link,unlink-staged,dirfsync" {
		t.Fatal("operations", got)
	}

	cases := 0
	for i := range kinds {
		for _, after := range []bool{false, true} {
			for _, power := range []bool{false, true} {
				label := fmt.Sprintf("op %d %s after=%v power=%v", i, kinds[i], after, power)
				cfg := fresh(fmt.Sprintf("case-%d-%v-%v", i, after, power))
				dir := historyDir(cfg)
				model := &powerLossModel{dir: dir, saved: map[string][]byte{}, times: map[string]time.Time{}, unsynced: map[string]bool{}, aliases: map[string]string{}}
				c := open(cfg)
				n := -1
				qualificationArchiveHook = func(op qualificationArchiveOp) error {
					model.observe(op)
					if !op.Done {
						n++
					}
					if n == i && op.Done == after {
						return errArchiveCrash
					}
					return nil
				}
				e := c.Heartbeat(context.Background())
				qualificationArchiveHook = nil
				if !errors.Is(e, errArchiveCrash) {
					t.Fatal(label, "crash not reached", e)
				}
				c.Close()
				if power {
					model.lose()
				}
				// Old or new, never partial.
				linked := false
				for name, b := range historyFiles(t, dir) {
					switch {
					case strings.HasPrefix(name, qualificationArchiveStaging):
					case name == p.Key+".json":
						if !bytes.Equal(b, want) {
							t.Fatal(label, "partial new record")
						}
						linked = true
					default:
						o, ok := old[strings.TrimSuffix(name, ".json")]
						if !ok || !bytes.Equal(b, o) {
							t.Fatal(label, "record changed", name)
						}
					}
				}
				if q := stateQualification(t, cfg.StateDirectory); !bytes.Equal(q, baseQualification) {
					t.Fatal(label, "progress changed")
				}
				// The next start completes it.
				c = open(cfg)
				if e := c.Heartbeat(context.Background()); e != nil {
					t.Fatal(label, "restart", e)
				}
				q := c.state.Qualification
				c.Close()
				files := historyFiles(t, dir)
				if !bytes.Equal(files[p.Key+".json"], want) || q == nil || q.Key == p.Key || q.Accepted == nil {
					t.Fatal(label, "not completed")
				}
				for name := range files {
					if strings.HasPrefix(name, qualificationArchiveStaging) {
						t.Fatal(label, "staged file left")
					}
				}
				// The 16 newest old records and the new one. A record linked
				// before the crash is itself among the 16 newest when the
				// restart's replay prunes, so one more old record goes.
				if want := 17; len(files) != want && !(linked && len(files) == want-1) {
					t.Fatal(label, "count", len(files))
				}
				cases++
			}
		}
	}
	if cases != 4*len(kinds) {
		t.Fatal("cases", cases)
	}
}

// stateQualification is the raw .qualification of identity.json.
func stateQualification(t *testing.T, stateDirectory string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(stateDirectory, "identity.json"))
	if e != nil {
		t.Fatal(e)
	}
	var s map[string]json.RawMessage
	if e = json.Unmarshal(b, &s); e != nil {
		t.Fatal(e)
	}
	return s["qualification"]
}

// TestQualificationHistoryCompletionCrashMatrix stops the completion of a
// record a REV_S3 agent left incomplete (5 records pruned, then the whole
// record staged, fsynced and renamed over the prefix, and the directory
// fsynced) at every operation, before and after it ran, as a process death
// and as a power loss. Every case leaves each old record unchanged or gone
// and the key's record either the original prefix or the whole record, never
// anything else, with progress unchanged; the next start then completes it
// byte for byte and qualifies, with no staged file left.
func TestQualificationHistoryCompletionCrashMatrix(t *testing.T) {
	f := newHistoryFixture(t)
	node, g := f.cp.node, f.g
	// 20 records over 24 h old; with the young prefix among the newest 16,
	// 5 are prunable.
	old := fillHistory(t, f.cfg, node, g.SHA256, 20, 25*time.Hour)
	dir := historyDir(f.cfg)
	p := f.c.state.Qualification
	want := expectedArchive(t, node, p, "accepted_renewal")
	prefix := append([]byte(nil), want[:len(want)/2]...)
	writeHistoryRecord(t, dir, p.Key+".json", prefix, time.Now().Add(-time.Minute))
	f.c.Close()
	f.c = nil
	baseQualification := stateQualification(t, f.cfg.StateDirectory)
	base := f.cfg.StateDirectory

	open := func(cfg Config) *Client {
		return qualificationTestClient(t, cfg, func() hostruntime.GenerationObservation { return g }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			f.cp.mu.Lock()
			defer f.cp.mu.Unlock()
			return testQualificationReceipt(f.cp.issued[len(f.cp.issued)-1], g), nil
		}, nil)
	}
	fresh := func(name string) Config {
		cfg := f.cfg
		cfg.StateDirectory = filepath.Join(t.TempDir(), name)
		copyStateDirectory(t, base, cfg.StateDirectory)
		return cfg
	}
	t.Cleanup(func() { qualificationArchiveHook = nil })

	var kinds []string
	cfg := fresh("trace")
	c := open(cfg)
	qualificationArchiveHook = func(op qualificationArchiveOp) error {
		if !op.Done {
			kinds = append(kinds, op.Kind)
		}
		return nil
	}
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("trace", e)
	}
	qualificationArchiveHook = nil
	c.Close()
	if got := strings.Join(kinds, ","); got != strings.Repeat("unlink,", 5)+"dirfsync,create,write,fsync,rename,dirfsync" {
		t.Fatal("operations", got)
	}

	cases := 0
	for i := range kinds {
		for _, after := range []bool{false, true} {
			for _, power := range []bool{false, true} {
				label := fmt.Sprintf("op %d %s after=%v power=%v", i, kinds[i], after, power)
				cfg := fresh(fmt.Sprintf("case-%d-%v-%v", i, after, power))
				dir := historyDir(cfg)
				model := &powerLossModel{dir: dir, saved: map[string][]byte{}, times: map[string]time.Time{}, unsynced: map[string]bool{}, aliases: map[string]string{}}
				c := open(cfg)
				n := -1
				qualificationArchiveHook = func(op qualificationArchiveOp) error {
					model.observe(op)
					if !op.Done {
						n++
					}
					if n == i && op.Done == after {
						return errArchiveCrash
					}
					return nil
				}
				e := c.Heartbeat(context.Background())
				qualificationArchiveHook = nil
				if !errors.Is(e, errArchiveCrash) {
					t.Fatal(label, "crash not reached", e)
				}
				c.Close()
				if power {
					model.lose()
				}
				for name, b := range historyFiles(t, dir) {
					switch {
					case strings.HasPrefix(name, qualificationArchiveStaging):
					case name == p.Key+".json":
						if !bytes.Equal(b, want) && !bytes.Equal(b, prefix) {
							t.Fatal(label, "key record neither prefix nor whole")
						}
					default:
						o, ok := old[strings.TrimSuffix(name, ".json")]
						if !ok || !bytes.Equal(b, o) {
							t.Fatal(label, "record changed", name)
						}
					}
				}
				if _, ok := historyFiles(t, dir)[p.Key+".json"]; !ok {
					t.Fatal(label, "key record lost")
				}
				if q := stateQualification(t, cfg.StateDirectory); !bytes.Equal(q, baseQualification) {
					t.Fatal(label, "progress changed")
				}
				c = open(cfg)
				if e := c.Heartbeat(context.Background()); e != nil {
					t.Fatal(label, "restart", e)
				}
				q := c.state.Qualification
				c.Close()
				files := historyFiles(t, dir)
				if !bytes.Equal(files[p.Key+".json"], want) || q == nil || q.Key == p.Key || q.Accepted == nil {
					t.Fatal(label, "not completed")
				}
				for name := range files {
					if strings.HasPrefix(name, qualificationArchiveStaging) {
						t.Fatal(label, "staged file left")
					}
				}
				// The 15 newest old records and the completed one.
				if len(files) != 16 {
					t.Fatal(label, "count", len(files))
				}
				cases++
			}
		}
	}
	if cases != 4*len(kinds) {
		t.Fatal("cases", cases)
	}
}
