package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// CKP-10 S2 (rv988): a large object is hashed across bounded calls. Each
// call stops at its budget and keeps its progress, bound to the file's full
// identity; the next call resumes, and the digest is that of the bytes.

// budgetAfter makes every DamageHashFile call stop after n chunk reads.
func budgetAfter(t *testing.T, n int) {
	t.Helper()
	old, oldAge := damageHashClock, damageHashMinAge
	damageHashMinAge = 0
	t.Cleanup(func() { damageHashClock, damageHashMinAge = old, oldAge })
	reads := 0
	damageHashClock = func() time.Time {
		reads++
		if reads%(n+1) == 0 {
			return time.Now().Add(time.Hour)
		}
		return time.Now()
	}
}

func resetDamageHashes(t *testing.T) {
	t.Helper()
	damageHashes.Lock()
	damageHashes.m = map[damageHashKey]damageHashEntry{}
	damageHashes.Unlock()
}

func damageHashFixture(t *testing.T, chunks int) (string, string) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "disk")
	raw := make([]byte, chunks*damageHashChunk+123)
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	if e := os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	return name, hex.EncodeToString(sum[:])
}

func hashOnce(t *testing.T, name string) (string, int64, error) {
	t.Helper()
	f, e := os.Open(name)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &st); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	return DamageHashFile(ctx, f, &st)
}

func TestDamageHashResumesAcrossBoundedCalls(t *testing.T) {
	resetDamageHashes(t)
	budgetAfter(t, 2)
	name, want := damageHashFixture(t, 5)
	calls := 0
	for {
		calls++
		got, n, e := hashOnce(t, name)
		if errors.Is(e, ErrDamageHashIncomplete) {
			if calls > 10 {
				t.Fatal("no progress across calls")
			}
			continue
		}
		if e != nil || got != want || n != 5*damageHashChunk+123 {
			t.Fatal("digest", e, got, want, n)
		}
		break
	}
	if calls < 3 {
		t.Fatalf("a 6-chunk file finished in %d calls of 2 chunks", calls)
	}
	// A completed digest is reused while the identity holds.
	damageHashClock = func() time.Time { return time.Now().Add(time.Hour) }
	if got, _, e := hashOnce(t, name); e != nil || got != want {
		t.Fatal("completed digest not reused", e)
	}
}

func TestDamageHashProgressBoundToIdentity(t *testing.T) {
	resetDamageHashes(t)
	budgetAfter(t, 2)
	name, _ := damageHashFixture(t, 5)
	if _, _, e := hashOnce(t, name); !errors.Is(e, ErrDamageHashIncomplete) {
		t.Fatal("first call", e)
	}
	// Rewrite the first chunk in place, same size: the saved state must not
	// be resumed, or the digest would mix old and new bytes.
	f, e := os.OpenFile(name, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("changed"), 0); e != nil {
		t.Fatal(e)
	}
	f.Close()
	raw, _ := os.ReadFile(name)
	sum := sha256.Sum256(raw)
	want := hex.EncodeToString(sum[:])
	damageHashClock = time.Now
	if got, _, e := hashOnce(t, name); e != nil || got != want {
		t.Fatal("a changed file resumed stale progress", e)
	}
	// A completed digest is not reused after a change either.
	if e = os.WriteFile(name, []byte("other"), 0600); e != nil {
		t.Fatal(e)
	}
	raw, _ = os.ReadFile(name)
	sum = sha256.Sum256(raw)
	if got, _, e := hashOnce(t, name); e != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatal("a changed file reused its old digest", e)
	}
}

// rewriteKeepingMtime overwrites the first bytes of name in place and puts
// its mtime back, as a writer hiding a change would: only the ctime (which
// user space cannot set) still tells the new bytes apart. It returns the
// digest of the new contents.
func rewriteKeepingMtime(t *testing.T, name string) string {
	t.Helper()
	var before unix.Stat_t
	if e := unix.Stat(name, &before); e != nil {
		t.Fatal(e)
	}
	// Past any coarse timestamp granularity, so the rewrite gets a later
	// ctime than the identity the saved progress is bound to.
	time.Sleep(50 * time.Millisecond)
	f, e := os.OpenFile(name, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("hidden"), 0); e != nil {
		t.Fatal(e)
	}
	f.Close()
	mtime := time.Unix(int64(before.Mtim.Sec), int64(before.Mtim.Nsec))
	if e = os.Chtimes(name, mtime, mtime); e != nil {
		t.Fatal(e)
	}
	var after unix.Stat_t
	if e = unix.Stat(name, &after); e != nil {
		t.Fatal(e)
	}
	if after.Mtim != before.Mtim || after.Size != before.Size || after.Ino != before.Ino || after.Ctim == before.Ctim {
		t.Fatal("fixture: only the ctime may differ")
	}
	raw, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// rv995: a change that keeps the size and restores the mtime still changes
// the ctime, so neither saved progress nor a completed digest survives it.
func TestDamageHashIdentityIncludesCtime(t *testing.T) {
	t.Run("partial progress", func(t *testing.T) {
		resetDamageHashes(t)
		budgetAfter(t, 2)
		name, _ := damageHashFixture(t, 5)
		if _, _, e := hashOnce(t, name); !errors.Is(e, ErrDamageHashIncomplete) {
			t.Fatal("first call", e)
		}
		want := rewriteKeepingMtime(t, name)
		damageHashClock = time.Now
		if got, _, e := hashOnce(t, name); e != nil || got != want {
			t.Fatal("resumed progress across a ctime-only identity change", e)
		}
	})
	t.Run("completed digest", func(t *testing.T) {
		resetDamageHashes(t)
		old := damageHashMinAge
		damageHashMinAge = 0
		t.Cleanup(func() { damageHashMinAge = old })
		name, first := damageHashFixture(t, 1)
		if got, _, e := hashOnce(t, name); e != nil || got != first {
			t.Fatal("first call", e)
		}
		want := rewriteKeepingMtime(t, name)
		if got, _, e := hashOnce(t, name); e != nil || got != want {
			t.Fatal("reused a completed digest across a ctime-only identity change", e)
		}
	})
}

// rv995: saved progress expires after damageHashTTL and is then dropped.
func TestDamageHashEntriesExpire(t *testing.T) {
	resetDamageHashes(t)
	k := damageHashKey{dev: 1, ino: 2, size: 3}
	now := time.Now()
	damageHashStore(k, damageHashEntry{offset: 1, state: []byte{1}, saved: now.Add(-damageHashTTL)})
	if _, ok := damageHashLoad(k, now); ok {
		t.Fatal("an expired entry was resumed")
	}
	damageHashes.Lock()
	n := len(damageHashes.m)
	damageHashes.Unlock()
	if n != 0 {
		t.Fatal("an expired entry was kept")
	}
	damageHashStore(k, damageHashEntry{offset: 1, state: []byte{1}, saved: now.Add(-damageHashTTL + time.Minute)})
	if _, ok := damageHashLoad(k, now); !ok {
		t.Fatal("a fresh entry was dropped")
	}
}

func TestDamageHashYoungFilesAreNeverSaved(t *testing.T) {
	resetDamageHashes(t)
	budgetAfter(t, 1)
	damageHashMinAge = time.Hour
	name, _ := damageHashFixture(t, 3)
	if _, _, e := hashOnce(t, name); !errors.Is(e, ErrDamageHashIncomplete) {
		t.Fatal(e)
	}
	damageHashes.Lock()
	n := len(damageHashes.m)
	damageHashes.Unlock()
	if n != 0 {
		t.Fatal("progress of a file changed within the ctime granularity was saved")
	}
}

func TestDamageHashTableBounded(t *testing.T) {
	resetDamageHashes(t)
	old := damageHashMinAge
	damageHashMinAge = 0
	t.Cleanup(func() { damageHashMinAge = old })
	dir := t.TempDir()
	for i := 0; i < damageHashEntries+8; i++ {
		name := filepath.Join(dir, string(rune('a'+i%26))+string(rune('a'+i/26)))
		if e := os.WriteFile(name, []byte{byte(i)}, 0600); e != nil {
			t.Fatal(e)
		}
		if _, _, e := hashOnce(t, name); e != nil {
			t.Fatal(e)
		}
	}
	damageHashes.Lock()
	n := len(damageHashes.m)
	damageHashes.Unlock()
	if n > damageHashEntries {
		t.Fatalf("%d entries, bound %d", n, damageHashEntries)
	}
}

// DiagnoseDamage over a store whose objects need several budgets answers
// ErrDamageHashIncomplete until it can finish, then the same diagnosis a
// single unbounded call gives.
func TestDamageDiagnosisIncrementalEqualsUnbounded(t *testing.T) {
	resetDamageHashes(t)
	s, root, m := publishedDamageFixture(t)
	flipByte(MemoryFileName)(t, root, m)
	full, e := s.DiagnoseDamage(context.Background(), m, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches)
	if e != nil {
		t.Fatal(e)
	}
	resetDamageHashes(t)
	budgetAfter(t, 4)
	var got DamageDiagnosis
	calls := 0
	for i := 0; ; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		got, e = s.DiagnoseDamage(ctx, m, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches)
		cancel()
		if !errors.Is(e, ErrDamageHashIncomplete) {
			break
		}
		if i > 100000 {
			t.Fatal("no progress")
		}
		calls = i + 1
	}
	if calls < 2 {
		t.Fatal("the budget never stopped a diagnosis")
	}
	if e != nil || !SameDamageObservations(got, full) {
		t.Fatalf("incremental diagnosis differs: %v\n%+v\n%+v", e, got, full)
	}
}
