//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// BRW-80: a failed or interrupted journal write must not disable file
// transfers on the machine. These tests model a crash as a step that stops
// the operation with no cleanup, then reopen the engine with a new agent
// epoch, as a restarted guest agent has.

var epochB = strings.Repeat("b", 32)

func setFault(t *testing.T, f func(string, int) (int, error)) {
	t.Helper()
	fault = f
	t.Cleanup(func() { fault = nil })
}
func reopen(t *testing.T, root, epoch string) *Engine {
	t.Helper()
	c := engineCommand("1", nil)
	e, err := NewEngine(root, func(context.Context) (string, string, error) { return c.GuestBootID, epoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(context.Background()) })
	return e
}
func commandAt(id, name, epoch string, data []byte) Command {
	c := engineCommand(id, data)
	c.Name = name
	c.AgentEpoch = epoch
	return c
}
func getCommand(id, name string) Command {
	c := engineCommand(id, nil)
	c.Action = ActionGet
	c.Size = 0
	c.ContentSHA256 = ""
	c.MaxBytes = MaxFileBytes
	c.Name = name
	return c
}
func journalDir(root, id string) string {
	return filepath.Join(root, ".agents-cloud-file-stream", id)
}
func names(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, v := range list {
		out = append(out, v.Name())
	}
	sort.Strings(out)
	return out
}
func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// evidenceKinds returns "kind:entry" for every evidence record of id.
func evidenceKinds(t *testing.T, root, id string) []string {
	t.Helper()
	dir := filepath.Join(root, QuarantineDirectory, id)
	out := []string{}
	for _, n := range names(t, dir) {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		var r RecoveryEvidence
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err = d.Decode(&r); err != nil || !r.valid() || r.TransferID != id {
			t.Fatal("invalid evidence", n, err)
		}
		out = append(out, r.Kind+":"+r.Entry)
	}
	sort.Strings(out)
	return out
}
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, p)
		if info.Mode().IsRegular() {
			raw, _ := os.ReadFile(p)
			out[rel] = string(raw)
		} else {
			out[rel] = info.Mode().String()
		}
		return nil
	})
	return out
}

type lifecycle struct {
	name string
	run  func(e *Engine, root string, c Command, data []byte) error
}

var lifecycles = []lifecycle{
	{"put", func(e *Engine, root string, c Command, data []byte) error {
		ctx := context.Background()
		d, err := e.Prepare(ctx, c)
		if err != nil {
			return err
		}
		if _, err = e.Write(ctx, c, io.NopCloser(bytes.NewReader(data))); err != nil {
			return err
		}
		if _, err = e.Commit(ctx, c, d); err != nil {
			return err
		}
		_, err = e.Release(ctx, c)
		return err
	}},
	{"get", func(e *Engine, root string, c Command, data []byte) error {
		ctx := context.Background()
		d, err := e.Prepare(ctx, c)
		if err != nil {
			return err
		}
		if _, err = e.Read(ctx, c, d, &bufferCloser{}); err != nil {
			return err
		}
		_, err = e.Release(ctx, c)
		return err
	}},
}

func lifecycleCommand(kind string, data []byte) Command {
	if kind == "get" {
		return getCommand("1", "source.bin")
	}
	return engineCommand("1", data)
}
func seedSource(t *testing.T, root string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "workspace"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "workspace"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "workspace", "source.bin"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// recordSteps runs a lifecycle once and returns every mutation step in order.
func recordSteps(t *testing.T, l lifecycle, data []byte) []string {
	t.Helper()
	e, root := engineFixture(t)
	seedSource(t, root, data)
	var steps []string
	setFault(t, func(s string, n int) (int, error) { steps = append(steps, s); return -1, nil })
	if err := l.run(e, root, lifecycleCommand(l.name, data), data); err != nil {
		t.Fatal(err)
	}
	fault = nil
	return steps
}

type crash struct {
	label string
	keep  func(n int) int
	err   error
}

func crashesAt(step string) []crash {
	if !strings.HasSuffix(step, ":write") {
		return []crash{{"stop", nil, errStop}}
	}
	return []crash{
		{"empty", func(int) int { return 0 }, errStop},
		{"torn", func(n int) int { return n / 2 }, errStop},
		{"zero-tail", func(n int) int { return n / 3 }, errStopZeroed},
		{"one-short", func(n int) int { return n - 1 }, errStop},
	}
}

// checkRecovered verifies the state after recovery and that the machine takes
// a new transfer, unless the crashed one is an uncertain commit whose payload
// is still in staging (BRW-37). An uncertain commit whose payload left
// staging holds only itself (BRW-80): it stays refused, the machine is not.
func checkRecovered(t *testing.T, e *Engine, root string, c Command, data []byte, epoch string, recoverErr error) {
	t.Helper()
	dir := journalDir(root, c.TransferID)
	target := filepath.Join(root, "workspace", c.Name)
	if c.Action == ActionPut && exists(target) {
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("partial or foreign data published", err)
		}
	}
	if c.Action == ActionGet {
		got, err := os.ReadFile(filepath.Join(root, "workspace", "source.bin"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("GET source changed", err)
		}
	}
	for _, n := range names(t, dir) {
		if strings.HasSuffix(n, ".pending") {
			t.Fatal("pending record survived recovery", n)
		}
	}
	uncertain := exists(filepath.Join(dir, "commit.json")) && !exists(filepath.Join(dir, "committed.json"))
	switch {
	case recoverErr == nil:
		if uncertain {
			t.Fatal("uncertain commit released")
		}
		got := names(t, dir)
		if len(got) > 0 && (!contains(got, "released.json") || contains(got, "payload")) {
			t.Fatal("released transfer kept state", got)
		}
	case uncertain:
		if !errors.Is(recoverErr, ErrUncertain) {
			t.Fatal("uncertain commit not refused typed", recoverErr)
		}
	case !exists(dir) && errors.Is(recoverErr, ErrUncertain):
	default:
		t.Fatal("recovery refused", recoverErr, names(t, dir))
	}
	staged := exists(filepath.Join(dir, "payload"))
	payload := []byte("next transfer")
	next := commandAt("9", "next.bin", epoch, payload)
	d, err := e.Prepare(context.Background(), next)
	if uncertain && staged {
		if !errors.Is(err, ErrCapacity) {
			t.Fatal("staged uncertain commit lost its hold", err)
		}
		return
	}
	if err != nil {
		t.Fatal("machine still refuses new transfers", err)
	}
	if uncertain {
		before := tree(t, dir)
		if _, err := e.Prepare(context.Background(), c); !errors.Is(err, ErrUncertain) {
			t.Fatal("uncertain transfer prepared again", err)
		}
		if _, err := e.Release(context.Background(), c); !errors.Is(err, ErrUncertain) {
			t.Fatal("uncertain transfer released", err)
		}
		if st, err := e.Lookup(context.Background(), c); err == nil && st.State != "uncertain" {
			t.Fatal("uncertain transfer reads as", st.State)
		}
		if after := tree(t, dir); !reflect.DeepEqual(before, after) {
			t.Fatal("uncertain transfer changed beside a new transfer")
		}
	}
	if _, err = e.Write(context.Background(), next, io.NopCloser(bytes.NewReader(payload))); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Commit(context.Background(), next, d); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "workspace", "next.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("new transfer content", err)
	}
}
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestRecoveryAfterCrashAtEveryJournalStep(t *testing.T) {
	data := bytes.Repeat([]byte("journal"), 20000)
	for _, l := range lifecycles {
		steps := recordSteps(t, l, data)
		if len(steps) < 10 {
			t.Fatal("too few steps recorded", steps)
		}
		for _, step := range steps {
			for _, x := range crashesAt(step) {
				for _, path := range []string{"release", "sweep"} {
					t.Run(l.name+"/"+step+"/"+x.label+"/"+path, func(t *testing.T) {
						e, root := engineFixture(t)
						seedSource(t, root, data)
						c := lifecycleCommand(l.name, data)
						hit := false
						setFault(t, func(s string, n int) (int, error) {
							if s != step || hit {
								return -1, nil
							}
							hit = true
							if x.keep != nil {
								return x.keep(n), x.err
							}
							return -1, x.err
						})
						// Commit reports a failed committed.json as ErrUncertain.
						if err := l.run(e, root, c, data); !hit || err == nil {
							t.Fatal("crash not reached", err)
						}
						fault = nil
						after := reopen(t, root, epochB)
						var err error
						if path == "release" {
							_, err = after.Release(context.Background(), c)
						} else {
							err = after.Sweep(context.Background(), c.ExpiresAt.Add(Retention))
						}
						checkRecovered(t, after, root, c, data, epochB, err)
					})
				}
			}
		}
	}
}

func TestRecoveryFullDiskOnEveryRecordWrite(t *testing.T) {
	data := bytes.Repeat([]byte("full"), 30000)
	for _, l := range lifecycles {
		for _, step := range recordSteps(t, l, data) {
			if !strings.HasSuffix(step, ":write") {
				continue
			}
			for _, cleanup := range []bool{true, false} {
				label := "cleaned"
				if !cleanup {
					label = "cleanup-failed"
				}
				t.Run(l.name+"/"+step+"/"+label, func(t *testing.T) {
					e, root := engineFixture(t)
					seedSource(t, root, data)
					c := lifecycleCommand(l.name, data)
					record := strings.TrimSuffix(step, ":write")
					hit := false
					setFault(t, func(s string, n int) (int, error) {
						switch {
						case s == step && !hit:
							hit = true
							return 7, unix.ENOSPC
						case s == record+":cleanup" && !cleanup:
							return -1, unix.ENOSPC
						}
						return -1, nil
					})
					err := l.run(e, root, c, data)
					if err == nil || errors.Is(err, errStop) {
						t.Fatal("full disk not reported", err)
					}
					dir := journalDir(root, c.TransferID)
					left := exists(filepath.Join(dir, record+".pending"))
					if left == cleanup {
						t.Fatal("pending residue after failed write: cleanup", cleanup, names(t, dir))
					}
					fault = nil
					// Same agent, space freed: Release recovers in place.
					_, err = e.Release(context.Background(), c)
					checkRecovered(t, e, root, c, data, c.AgentEpoch, err)
					kinds := evidenceKinds(t, root, c.TransferID)
					if !cleanup && !contains(kinds, RecoveryTornPending+":"+record+".pending") {
						t.Fatal("no typed evidence for the quarantined record", kinds)
					}
					if cleanup && len(kinds) != 0 {
						t.Fatal("self-cleaned write left residue for repair", kinds)
					}
				})
			}
		}
	}
}

func TestRecoveryEvidenceNeedsSpaceAndChangesNothingWithout(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("abc")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	dir := journalDir(root, c.TransferID)
	setFault(t, func(s string, n int) (int, error) {
		if s == "commit.json:write" {
			return 5, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(context.Background(), c, d); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	before := tree(t, root)
	setFault(t, func(s string, n int) (int, error) {
		if strings.HasPrefix(s, RecoveryTornPending+".") && strings.HasSuffix(s, ":write") {
			return 0, unix.ENOSPC
		}
		return -1, nil
	})
	for i := 0; i < 2; i++ {
		if _, err := e.Lookup(context.Background(), c); !errors.Is(err, unix.ENOSPC) {
			t.Fatal("evidence write failure hidden", err)
		}
	}
	after := tree(t, root)
	delete(after, QuarantineDirectory)
	for k := range after {
		if strings.HasPrefix(k, QuarantineDirectory+"/") {
			if after[k] != "drwx------" {
				t.Fatal("evidence residue", k)
			}
			delete(after, k)
		}
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatal("journal changed without evidence", k)
		}
	}
	if !exists(filepath.Join(dir, "commit.json.pending")) {
		t.Fatal("torn record removed before its evidence")
	}
	fault = nil
	r, err := e.Commit(context.Background(), c, d)
	if err != nil || !r.ValidFor(c) {
		t.Fatal("commit after recovery", err)
	}
	if got := evidenceKinds(t, root, c.TransferID); len(got) != 1 || got[0] != RecoveryTornPending+":commit.json.pending" {
		t.Fatal(got)
	}
}

func TestRecoveryRepeatedIdenticalTornRecord(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("abc")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	dir := journalDir(root, c.TransferID)
	for i := 0; i < 2; i++ {
		if err := os.WriteFile(filepath.Join(dir, "commit.json.pending"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if st, err := e.Lookup(context.Background(), c); err != nil || st.State != "prepared" {
			t.Fatal("repeat", i, st.State, err)
		}
		if exists(filepath.Join(dir, "commit.json.pending")) {
			t.Fatal("identical torn record kept", i)
		}
	}
	if got := evidenceKinds(t, root, c.TransferID); len(got) != 1 {
		t.Fatal(got)
	}
	if _, err := e.Commit(context.Background(), c, d); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryQuarantineBoundsFailClosed(t *testing.T) {
	for _, full := range []string{"transfers", "entries"} {
		t.Run(full, func(t *testing.T) {
			e, root := engineFixture(t)
			data := []byte("abc")
			c := engineCommand("1", data)
			preparedPut(t, e, c, data)
			top := filepath.Join(root, QuarantineDirectory)
			if err := os.Mkdir(top, 0700); err != nil {
				t.Fatal(err)
			}
			if full == "transfers" {
				for i := 0; i < MaxTransfers; i++ {
					if err := os.Mkdir(filepath.Join(top, strings.Repeat("0", 28)+strings.Repeat("0", 4-len(itoa(i)))+itoa(i)), 0700); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				q := filepath.Join(top, c.TransferID)
				if err := os.Mkdir(q, 0700); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < maxQuarantineEntries; i++ {
					if err := os.WriteFile(filepath.Join(q, "x"+itoa(i)), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			pending := filepath.Join(journalDir(root, c.TransferID), "release.json.pending")
			if err := os.WriteFile(pending, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			var j *JournalError
			if _, err := e.Lookup(context.Background(), c); !errors.As(err, &j) || j.Kind != JournalQuarantine || !IsJournalRepair(err) {
				t.Fatal("full quarantine not a typed repair error", err)
			}
			if !exists(pending) {
				t.Fatal("record removed without evidence")
			}
		})
	}
}
func itoa(i int) string { return strconv.Itoa(i) }

func TestRecoveryDamagedTransferNeverAdvances(t *testing.T) {
	ctx := context.Background()
	t.Run("put-intent", func(t *testing.T) {
		e, root := engineFixture(t)
		data := []byte("abc")
		c := engineCommand("1", data)
		if _, err := e.Prepare(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "release.json"), []byte(`{"comm`), 0600); err != nil {
			t.Fatal(err)
		}
		var j *JournalError
		if _, err := e.Write(ctx, c, io.NopCloser(bytes.NewReader(data))); !errors.As(err, &j) || j.Kind != JournalDamaged {
			t.Fatal("damaged transfer took bytes", err)
		}
		if exists(filepath.Join(journalDir(root, c.TransferID), "payload")) {
			t.Fatal("damaged transfer allocated")
		}
		if _, err := e.Release(ctx, c); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("get-prepared", func(t *testing.T) {
		e, root := engineFixture(t)
		seedSource(t, root, []byte("secret"))
		c := getCommand("1", "source.bin")
		d, err := e.Prepare(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "release.json"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		out := &bufferCloser{}
		var j *JournalError
		if _, err = e.Read(ctx, c, d, out); !errors.As(err, &j) || j.Kind != JournalDamaged || out.Len() != 0 {
			t.Fatal("damaged spool streamed", err)
		}
		if _, err = e.Prepare(ctx, c); !errors.As(err, &j) || j.Kind != JournalDamaged {
			t.Fatal("damaged spool replayed", err)
		}
		if _, err = e.Release(ctx, c); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSweepKeepsUnexpiredIntentPending(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	c := engineCommand("1", []byte("abc"))
	setFault(t, func(s string, n int) (int, error) {
		if s == "intent.json:rename" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Prepare(ctx, c); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	dir := journalDir(root, c.TransferID)
	if err := e.Sweep(ctx, c.ExpiresAt.Add(Retention-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, "intent.json.pending")) {
		t.Fatal("unexpired intent removed by the sweep")
	}
	if err := e.Sweep(ctx, c.ExpiresAt.Add(Retention)); err != nil {
		t.Fatal(err)
	}
	if exists(dir) {
		t.Fatal("expired intent kept")
	}
	if got := evidenceKinds(t, root, c.TransferID); strings.Join(got, " ") != RecoveryAbandonedPending+":intent.json.pending "+RecoveryEmptyTransfer+":" {
		t.Fatal(got)
	}
}

func TestRecoveryCrashDuringQuarantineIsIdempotent(t *testing.T) {
	for _, point := range []string{"create", "write", "sync", "rename", "dirsync", "quarantine:move"} {
		t.Run(point, func(t *testing.T) {
			e, root := engineFixture(t)
			data := []byte("abc")
			c := engineCommand("1", data)
			preparedPut(t, e, c, data)
			dir := journalDir(root, c.TransferID)
			if err := os.WriteFile(filepath.Join(dir, "release.json.pending"), []byte(`{"command":{"vers`), 0600); err != nil {
				t.Fatal(err)
			}
			hit := false
			setFault(t, func(s string, n int) (int, error) {
				if hit {
					return -1, nil
				}
				if point == "quarantine:move" && s == point || strings.HasPrefix(s, RecoveryTornPending+".") && strings.HasSuffix(s, ":"+point) {
					hit = true
					return 3, errStop
				}
				return -1, nil
			})
			if _, err := e.Release(context.Background(), c); !errors.Is(err, errStop) {
				t.Fatal("quarantine crash not reached", err)
			}
			fault = nil
			after := reopen(t, root, epochB)
			if _, err := after.Release(context.Background(), c); err != nil {
				t.Fatal("release after quarantine crash", err)
			}
			if got := evidenceKinds(t, root, c.TransferID); len(got) != 1 || got[0] != RecoveryTornPending+":release.json.pending" {
				t.Fatal("evidence not exactly once", got)
			}
			for _, n := range names(t, filepath.Join(root, QuarantineDirectory, c.TransferID)) {
				if strings.HasSuffix(n, ".pending") {
					t.Fatal("evidence scratch left", n)
				}
			}
		})
	}
}

// J2 of the installed fault matrix: a truncated final commit.json in a
// prepared PUT. Commit is refused with a typed error and publishes nothing;
// the record is quarantined with evidence; Release frees the transfer and the
// machine takes the next one.
func TestRecoveryJ2TruncatedCommitRecord(t *testing.T) {
	e, root := engineFixture(t)
	data := bytes.Repeat([]byte("j2"), 32768)
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	dir := journalDir(root, c.TransferID)
	if err := os.WriteFile(filepath.Join(dir, "commit.json"), []byte(`{"command":`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := e.Commit(context.Background(), c, d)
	var j *JournalError
	if !errors.As(err, &j) || j.Kind != JournalDamaged || !errors.Is(err, ErrUncertain) || IsJournalRepair(err) {
		t.Fatal("J2 commit not a typed refusal", err)
	}
	if exists(filepath.Join(root, "workspace", c.Name)) {
		t.Fatal("J2 published a file")
	}
	if got := names(t, dir); strings.Join(got, " ") != "allocated.json intent.json payload prepared.json" {
		t.Fatal("J2 journal after quarantine", got)
	}
	if got := evidenceKinds(t, root, c.TransferID); len(got) != 1 || got[0] != RecoveryTornRecord+":commit.json" {
		t.Fatal("J2 evidence", got)
	}
	st, err := e.Lookup(context.Background(), c)
	if err != nil || st.State != "prepared" || !st.ValidFor(c) {
		t.Fatal("J2 lookup", st.State, err)
	}
	for i := 0; i < 2; i++ {
		if _, err = e.Commit(context.Background(), c, d); !errors.As(err, &j) || j.Kind != JournalDamaged {
			t.Fatal("damaged transfer advanced", err)
		}
		if _, err = e.Prepare(context.Background(), c); !errors.As(err, &j) || j.Kind != JournalDamaged {
			t.Fatal("damaged transfer replayed prepare", err)
		}
	}
	if _, err = e.Write(context.Background(), c, io.NopCloser(bytes.NewReader(data))); !errors.Is(err, ErrUncertain) {
		t.Fatal("damaged transfer took bytes", err)
	}
	r, err := e.Release(context.Background(), c)
	if err != nil || r.State != "released" {
		t.Fatal("J2 release", err)
	}
	if exists(filepath.Join(root, "workspace", c.Name)) || exists(filepath.Join(dir, "payload")) {
		t.Fatal("J2 release kept or published the payload")
	}
	checkRecovered(t, e, root, c, data, c.AgentEpoch, nil)
}

func TestRecoveryLiveTransferBesideQuarantinedDeadOnes(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	// A: committed, then the agent died while writing release.json.
	a := engineCommand("1", []byte("aaa"))
	a.Name = "a.bin"
	a.ExpiresAt = time.Now().UTC().Add(30 * time.Second)
	ad := preparedPut(t, e, a, []byte("aaa"))
	if _, err := e.Commit(ctx, a, ad); err != nil {
		t.Fatal(err)
	}
	// E: the agent died while writing intent.json.
	x := engineCommand("5", []byte("eee"))
	x.Name = "e.bin"
	setFault(t, func(s string, n int) (int, error) {
		if s == "intent.json:write" {
			return 20, errStop
		}
		return -1, nil
	})
	if _, err := e.Prepare(ctx, x); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	// A: then the agent died while writing A's release.json.
	setFault(t, func(s string, n int) (int, error) {
		if s == "release.json:write" {
			return 9, errStop
		}
		return -1, nil
	})
	if _, err := e.Release(ctx, a); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	// D: the agent died between the directory and its intent.
	if err := os.Mkdir(journalDir(root, strings.Repeat("4", 32)), 0700); err != nil {
		t.Fatal(err)
	}
	after := reopen(t, root, epochB)
	// B: a live transfer on the restarted agent.
	data := bytes.Repeat([]byte("live"), 4096)
	b := commandAt("2", "b.bin", epochB, data)
	bd, err := after.Prepare(ctx, b)
	if err != nil {
		t.Fatal("live transfer refused beside dead ones", err)
	}
	if _, err = after.Write(ctx, b, io.NopCloser(bytes.NewReader(data))); err != nil {
		t.Fatal(err)
	}
	if got := evidenceKinds(t, root, a.TransferID); strings.Join(got, " ") != RecoveryTornPending+":release.json.pending" {
		t.Fatal("A evidence", got)
	}
	if got := evidenceKinds(t, root, x.TransferID); strings.Join(got, " ") != RecoveryEmptyTransfer+": "+RecoveryTornPending+":intent.json.pending" {
		t.Fatal("E evidence", got)
	}
	if got := evidenceKinds(t, root, strings.Repeat("4", 32)); strings.Join(got, " ") != RecoveryEmptyTransfer+":" {
		t.Fatal("D evidence", got)
	}
	if exists(journalDir(root, x.TransferID)) || exists(journalDir(root, strings.Repeat("4", 32))) {
		t.Fatal("dead directories kept")
	}
	if st, err := after.Lookup(ctx, a); err != nil || st.State != "committed" {
		t.Fatal("A lost its commit", st.State, err)
	}
	live := tree(t, journalDir(root, b.TransferID))
	// The sweep releases A (expired) and leaves live B byte for byte.
	if err = after.Sweep(ctx, a.ExpiresAt.Add(Retention)); err != nil {
		t.Fatal(err)
	}
	if st, err := after.Lookup(ctx, a); err != nil || st.State != "released" {
		t.Fatal("A not released by the sweep", st.State, err)
	}
	if got := tree(t, journalDir(root, b.TransferID)); len(got) != len(live) {
		t.Fatal("sweep touched the live transfer")
	} else {
		for k, v := range live {
			if got[k] != v {
				t.Fatal("sweep changed live entry", k)
			}
		}
	}
	if len(evidenceKinds(t, root, b.TransferID)) != 0 {
		t.Fatal("live transfer quarantined")
	}
	if _, err = after.Commit(ctx, b, bd); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "workspace", "a.bin")); string(got) != "aaa" {
		t.Fatal("A's published file changed")
	}
	if got, _ := os.ReadFile(filepath.Join(root, "workspace", "b.bin")); !bytes.Equal(got, data) {
		t.Fatal("B content")
	}
}

func TestRecoveryKeepsCompletePendingOfLiveTransfer(t *testing.T) {
	for _, path := range []string{"release", "sweep"} {
		t.Run(path, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := []byte("live pending")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			setFault(t, func(s string, n int) (int, error) {
				if s == "commit.json:rename" {
					return -1, errStop
				}
				return -1, nil
			})
			if _, err := e.Commit(ctx, c, d); !errors.Is(err, errStop) {
				t.Fatal(err)
			}
			fault = nil
			pending := filepath.Join(journalDir(root, c.TransferID), "commit.json.pending")
			kept, err := os.ReadFile(pending)
			if err != nil {
				t.Fatal(err)
			}
			var j *JournalError
			if _, err = e.Lookup(ctx, c); !errors.As(err, &j) || j.Kind != JournalHeldPending || !j.Held() || IsJournalRepair(err) {
				t.Fatal("complete pending of a live transfer not held", err)
			}
			if _, err = e.Commit(ctx, c, d); !errors.As(err, &j) || j.Kind != JournalHeldPending {
				t.Fatal("commit advanced past a held pending", err)
			}
			other := engineCommand("2", []byte("x"))
			other.Name = "other.bin"
			if _, err = e.Prepare(ctx, other); !errors.Is(err, ErrCapacity) {
				t.Fatal("held transfer released its allowance", err)
			}
			if err = e.Sweep(ctx, c.ExpiresAt.Add(Retention-time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(pending); err != nil || !bytes.Equal(got, kept) {
				t.Fatal("complete record of a live transfer removed", err)
			}
			if len(evidenceKinds(t, root, c.TransferID)) != 0 {
				t.Fatal("live pending quarantined")
			}
			if path == "release" {
				if _, err = e.Release(ctx, c); err != nil {
					t.Fatal(err)
				}
			} else if err = e.Sweep(ctx, c.ExpiresAt.Add(Retention)); err != nil {
				t.Fatal(err)
			}
			if got := evidenceKinds(t, root, c.TransferID); strings.Join(got, " ") != RecoveryAbandonedPending+":commit.json.pending" {
				t.Fatal("abandoned pending evidence", got)
			}
			if exists(filepath.Join(root, "workspace", c.Name)) {
				t.Fatal("abandoned commit published")
			}
			checkRecovered(t, e, root, c, data, c.AgentEpoch, nil)
		})
	}
}

func TestRecoveryReleaseOfAnotherCommandKeepsPending(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("abc")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "commit.json:rename" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	impostor := c
	impostor.Name = "other.bin"
	if _, err := e.Release(ctx, impostor); err == nil {
		t.Fatal("another command released the transfer")
	}
	if !exists(filepath.Join(journalDir(root, c.TransferID), "commit.json.pending")) || len(evidenceKinds(t, root, c.TransferID)) != 0 {
		t.Fatal("another command abandoned the pending record")
	}
}

func TestRecoveryFailsClosedOnAmbiguousEntries(t *testing.T) {
	foreign := func(t *testing.T, c Command) []byte {
		other := c
		other.Name = "other.bin"
		raw, err := json.Marshal(diskRecord{Command: other})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cases := []struct {
		name, entry string
		kind        string
		plant       func(t *testing.T, dir string, c Command)
	}{
		{"garbage-pending", "commit.json.pending", JournalUnreadable, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), []byte("not json"), 0600)
		}},
		{"trailing-bytes", "commit.json.pending", JournalUnreadable, func(t *testing.T, dir string, c Command) {
			raw, _ := os.ReadFile(filepath.Join(dir, "prepared.json"))
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), append(raw, 'x'), 0600)
		}},
		{"zero-inside", "commit.json", JournalUnreadable, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json"), []byte("{\"comm\x00and\":"), 0600)
		}},
		{"complete-then-zeros", "commit.json.pending", JournalUnreadable, func(t *testing.T, dir string, c Command) {
			raw, _ := os.ReadFile(filepath.Join(dir, "prepared.json"))
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), append(raw, 0, 0, 0), 0600)
		}},
		{"unknown-name", "notes.txt", JournalUnknownEntry, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0600)
		}},
		{"unknown-pending", "payload.pending", JournalUnknownEntry, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "payload.pending"), nil, 0600)
		}},
		{"public-mode", "commit.json.pending", JournalUnsafeEntry, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), nil, 0600)
			os.Chmod(filepath.Join(dir, "commit.json.pending"), 0644)
		}},
		{"symlink", "commit.json.pending", JournalUnsafeEntry, func(t *testing.T, dir string, c Command) {
			os.Symlink("/etc/hostname", filepath.Join(dir, "commit.json.pending"))
		}},
		{"hardlink", "commit.json.pending", JournalUnsafeEntry, func(t *testing.T, dir string, c Command) {
			outside := filepath.Join(filepath.Dir(filepath.Dir(dir)), "linked")
			os.WriteFile(outside, nil, 0600)
			os.Link(outside, filepath.Join(dir, "commit.json.pending"))
		}},
		{"fifo", "commit.json.pending", JournalUnsafeEntry, func(t *testing.T, dir string, c Command) {
			unix.Mkfifo(filepath.Join(dir, "commit.json.pending"), 0600)
		}},
		{"foreign-pending", "commit.json.pending", JournalForeignRecord, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), foreign(t, c), 0600)
		}},
		{"foreign-final", "commit.json", JournalForeignRecord, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json"), foreign(t, c), 0600)
		}},
		{"oversized", "commit.json.pending", JournalUnreadable, func(t *testing.T, dir string, c Command) {
			os.WriteFile(filepath.Join(dir, "commit.json.pending"), append([]byte("{"), bytes.Repeat([]byte(" "), MaxMetadataBytes)...), 0600)
		}},
		{"payload-without-allocation", "payload", JournalInconsistent, func(t *testing.T, dir string, c Command) {
			os.Remove(filepath.Join(dir, "allocated.json"))
		}},
		{"payload-without-intent", "payload", JournalMissingIntent, func(t *testing.T, dir string, c Command) {
			for _, n := range []string{"intent.json", "allocated.json", "prepared.json"} {
				os.Remove(filepath.Join(dir, n))
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := []byte("abc")
			c := engineCommand("1", data)
			c.ExpiresAt = time.Now().UTC().Add(30 * time.Second)
			d := preparedPut(t, e, c, data)
			dir := journalDir(root, c.TransferID)
			tc.plant(t, dir, c)
			before := tree(t, root)
			other := engineCommand("2", []byte("x"))
			other.Name = "other.bin"
			check := func(op string, err error) {
				var j *JournalError
				if !errors.As(err, &j) || !IsJournalRepair(err) || j.Kind != tc.kind || j.TransferID != c.TransferID || j.Entry != tc.entry {
					t.Fatal(op, "not a typed repair error", err)
				}
			}
			_, err := e.Lookup(ctx, c)
			check("lookup", err)
			_, err = e.Commit(ctx, c, d)
			check("commit", err)
			_, err = e.Release(ctx, c)
			check("release", err)
			_, err = e.Prepare(ctx, other)
			check("prepare other", err)
			check("sweep", e.Sweep(ctx, c.ExpiresAt.Add(Retention)))
			after := tree(t, root)
			if len(after) != len(before) {
				t.Fatal("ambiguous journal changed", len(before), len(after))
			}
			for k, v := range before {
				if after[k] != v {
					t.Fatal("ambiguous journal changed", k)
				}
			}
			if exists(filepath.Join(root, QuarantineDirectory)) || exists(filepath.Join(root, "workspace", c.Name)) {
				t.Fatal("ambiguity quarantined or published")
			}
		})
	}
}

func TestSweepContinuesPastOneFailedTransfer(t *testing.T) {
	// Directory order is not sorted, so two transfers fail: the sweep must
	// report both, and release the good one, whatever order it lists them in.
	e, root := engineFixture(t)
	ctx := context.Background()
	journal := filepath.Join(root, ".agents-cloud-file-stream")
	var failing []Command
	for _, id := range []string{"1", "3"} {
		c := engineCommand(id, []byte(id))
		c.Name = id + ".bin"
		preparedPut(t, e, c, []byte(id))
		if err := os.Rename(filepath.Join(journal, c.TransferID), filepath.Join(root, "aside-"+id)); err != nil {
			t.Fatal(err)
		}
		failing = append(failing, c)
	}
	b := engineCommand("2", []byte("b"))
	b.Name = "b.bin"
	preparedPut(t, e, b, []byte("b"))
	for _, c := range failing {
		if err := os.Rename(filepath.Join(root, "aside-"+c.Name[:1]), filepath.Join(journal, c.TransferID)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journal, c.TransferID, "release.json.pending"), []byte("garbage"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	err := e.Sweep(ctx, b.ExpiresAt.Add(Retention))
	if !IsJournalRepair(err) {
		t.Fatal("failed transfer hidden", err)
	}
	reported := map[string]bool{}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, x := range joined.Unwrap() {
			var j *JournalError
			if errors.As(x, &j) && j.Entry == "release.json.pending" {
				reported[j.TransferID] = true
			}
		}
	}
	if len(reported) != 2 || !reported[failing[0].TransferID] || !reported[failing[1].TransferID] {
		t.Fatal("sweep stopped at the first failed transfer", err)
	}
	if st, err := e.Lookup(ctx, b); err != nil || st.State != "released" {
		t.Fatal("sweep stopped at the failed transfer", st.State, err)
	}
}

func TestTornPrefix(t *testing.T) {
	record, err := json.Marshal(diskRecord{Command: engineCommand("1", []byte("abc"))})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(record); i++ {
		if !tornPrefix(record[:i]) || !tornPrefix(append(append([]byte{}, record[:i]...), make([]byte, 64)...)) {
			t.Fatal("prefix not torn", i)
		}
	}
	for _, b := range [][]byte{record, append(append([]byte{}, record...), 0), []byte("x"), []byte(" {"), []byte(`{"a":1}x`), []byte("{\x00\"a\""), []byte(`{"a":}`), []byte("[1,")} {
		if tornPrefix(b) {
			t.Fatalf("%q classified torn", b)
		}
	}
}

// A commit record torn after its payload was published must not let the
// transfer pass as prepared: without commit.json and without the payload,
// nothing proves the publish did not happen. The journal is inconsistent, so
// Lookup, Release and the sweep fail closed and keep the transfer and the
// file (as a BRW-37 uncertain commit); the machine takes no new transfer
// until an operator repair (BRW-80 remaining).
func TestRecoveryTornCommitAfterPublishFailsClosed(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := bytes.Repeat([]byte("p"), 4096)
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "committed.json:create" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); !errors.Is(err, ErrUncertain) {
		t.Fatal("commit after publish", err)
	}
	fault = nil
	target := filepath.Join(root, "workspace", c.Name)
	if !exists(target) {
		t.Fatal("publish did not happen")
	}
	dir := journalDir(root, c.TransferID)
	if err := os.WriteFile(filepath.Join(dir, "commit.json"), []byte(`{"command":`), 0600); err != nil {
		t.Fatal(err)
	}
	if st, err := e.Lookup(ctx, c); !errors.Is(err, ErrUncertain) {
		t.Fatal("torn commit after publish reads as", st.State, err)
	}
	if got := evidenceKinds(t, root, c.TransferID); len(got) != 1 || got[0] != RecoveryTornRecord+":commit.json" {
		t.Fatal("evidence", got)
	}
	if _, err := e.Commit(ctx, c, d); err == nil {
		t.Fatal("damaged transfer advanced")
	}
	if _, err := e.Release(ctx, c); !errors.Is(err, ErrUncertain) {
		t.Fatal("released a possibly published commit", err)
	}
	if err := e.Sweep(ctx, c.ExpiresAt.Add(Retention)); !errors.Is(err, ErrUncertain) {
		t.Fatal("sweep released a possibly published commit", err)
	}
	// The payload has left staging: the transfer holds only itself (BRW-80).
	next := engineCommand("2", []byte("next"))
	next.Name = "next.bin"
	nd := preparedPut(t, e, next, []byte("next"))
	if _, err := e.Commit(ctx, next, nd); err != nil {
		t.Fatal("machine refused a new transfer beside one uncertain transfer", err)
	}
	var j *JournalError
	for _, op := range []func() error{
		func() error { _, err := e.Prepare(ctx, c); return err },
		func() error { _, err := e.Commit(ctx, c, d); return err },
		func() error { _, err := e.Release(ctx, c); return err },
		func() error { _, err := e.Lookup(ctx, c); return err },
	} {
		if err := op(); !errors.As(err, &j) || j.Kind != JournalInconsistent || j.Entry != "commit.json" || j.TransferID != c.TransferID || !IsJournalRepair(err) {
			t.Fatal("uncertain transfer not refused typed", err)
		}
	}
	if got := strings.Join(names(t, dir), " "); got != "allocated.json intent.json prepared.json" || !exists(target) {
		t.Fatal("uncertain commit not held", got)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
		t.Fatal("published file changed", err)
	}
}

// Evidence already under the quarantine name of an entry is reused only when
// it describes the same bytes. Evidence that does not match fails closed:
// the entry stays in the journal and no new evidence replaces the old.
func TestRecoveryMismatchedEvidenceFailsClosed(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("abc")
	c := engineCommand("1", data)
	preparedPut(t, e, c, data)
	dir := journalDir(root, c.TransferID)
	torn := []byte(`{"command":`)
	if err := os.WriteFile(filepath.Join(dir, "release.json.pending"), torn, 0600); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(root, QuarantineDirectory, c.TransferID)
	if err := os.MkdirAll(q, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(torn)
	digest := hex.EncodeToString(sum[:])
	wrong := RecoveryEvidence{Version: 1, TransferID: c.TransferID, Entry: "release.json.pending", Kind: RecoveryTornPending, Size: int64(len(torn)) + 1, ContentSHA256: digest, RecordedAt: time.Now().UTC()}
	b, err := json.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(q, RecoveryTornPending+".release.json.pending."+digest[:16]+".json")
	if err = os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
	before := tree(t, root)
	_, err = e.Lookup(ctx, c)
	var j *JournalError
	if !errors.As(err, &j) || j.Kind != JournalQuarantine || !IsJournalRepair(err) {
		t.Fatal("mismatched evidence reused", err)
	}
	if got := tree(t, root); !reflect.DeepEqual(got, before) {
		t.Fatal("mismatched evidence changed the tree")
	}
}

// A complete pending intent that names another transfer is never moved aside
// for this one, even once its own retention has passed: Lookup and the sweep
// fail closed with a typed foreign_record and leave the tree unchanged.
func TestRecoveryForeignPendingIntentIsNeverConsumed(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	other := engineCommand("2", []byte("abc"))
	setFault(t, func(s string, n int) (int, error) {
		if s == "intent.json:rename" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Prepare(ctx, other); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	fault = nil
	c := engineCommand("3", []byte("abc"))
	if err := os.Rename(journalDir(root, other.TransferID), journalDir(root, c.TransferID)); err != nil {
		t.Fatal(err)
	}
	before := tree(t, root)
	var j *JournalError
	if _, err := e.Lookup(ctx, c); !errors.As(err, &j) || j.Kind != JournalForeignRecord || !IsJournalRepair(err) {
		t.Fatal("foreign pending intent", err)
	}
	if err := e.Sweep(ctx, other.ExpiresAt.Add(Retention)); !errors.As(err, &j) || j.Kind != JournalForeignRecord {
		t.Fatal("sweep consumed a foreign pending intent", err)
	}
	if got := tree(t, root); !reflect.DeepEqual(got, before) {
		t.Fatal("foreign pending intent changed the tree")
	}
}
