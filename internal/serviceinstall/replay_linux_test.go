//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rootFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned replay namespace fixture requires root")
	}
	dir, e := os.MkdirTemp("/root", "service-install-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
func TestIncompleteJournalNeverAdopted(t *testing.T) {
	dir := rootFixture(t)
	journal := filepath.Join(dir, "journal")
	if e := os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	p := fixturePlan()
	if _, e := replay(context.Background(), p, journal, filepath.Join(dir, "state")); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("adopted empty journal", e)
	}
	if e := exclusive(filepath.Join(journal, "intent.json"), []byte(`{"version":1}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := replay(context.Background(), p, journal, filepath.Join(dir, "state")); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("adopted interrupted intent", e)
	}
}
func TestStateOwnershipBoundToRootJournalInode(t *testing.T) {
	dir := rootFixture(t)
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0700)
	os.Chown(state, int(UID), int(GID))
	r, e := recordPath(state, 0700, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyRecord(r, true); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(state, "identity.json"), []byte("mutable identity"), 0600)
	if e = verifyRecord(r, true); e != nil {
		t.Fatal("legitimate state contents changed ownership proof", e)
	}
	os.Rename(state, state+"-prior")
	os.Mkdir(state, 0700)
	os.Chown(state, int(UID), int(GID))
	if e = verifyRecord(r, true); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("accepted replacement state inode", e)
	}
	r, e = recordPath(state, 0700, true)
	if e != nil {
		t.Fatal(e)
	}
	os.Chown(state, int(UID), 0)
	if e = verifyRecord(r, true); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("accepted group drift", e)
	}
}
func TestRootBindTargetCannotHideForeignFiles(t *testing.T) {
	dir := rootFixture(t)
	target := filepath.Join(dir, "target")
	os.Mkdir(target, 0700)
	r, e := recordPath(target, 0700, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyRootMountTarget(r, target); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(target, "foreign"), nil, 0600)
	if e = verifyRootMountTarget(r, target); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("accepted nonempty host bind target", e)
	}
}

func TestTicketRecordOmitsDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ticket")
	if e := os.WriteFile(path, []byte("sensitive-ticket"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := recordPath(path, 0600, true)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	if r.SHA256 != "" || strings.Contains(string(b), "sensitive-ticket") {
		t.Fatal("ticket recorded beyond inode metadata")
	}
}

func TestInterruptedCompletionReplay(t *testing.T) {
	journal := rootFixture(t)
	p := fixturePlan()
	intent := installIntentBytes(p)
	path := filepath.Join(journal, "intent.json")
	if err := exclusive(path, intent, 0600); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(journal, "complete.json")
	for _, body := range []string{"", `{"version":1,"plan_sha256":`} {
		if body != "" {
			if err := exclusive(partial, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			got, err := replay(context.Background(), p, journal, filepath.Join(journal, "state"))
			if !errors.Is(err, ErrRecoveryRequired) || got.Status != "Incomplete" {
				t.Fatalf("interrupted replay: %+v %v", got, err)
			}
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != string(intent) {
			t.Fatal("intent changed", err)
		}
		if raw, err := os.ReadFile(partial); (body == "" && !os.IsNotExist(err)) || (body != "" && (err != nil || string(raw) != body)) {
			t.Fatal("completion changed", err)
		}
	}
}
