//go:build linux

package serviceinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRolledBackJournalVerifierIsStrict(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-teardown-verify-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	before := forwardingFixture()
	sha := strings.Repeat("a", 64)
	write := func(name string, raw []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	marshal := func(v any) []byte { b, _ := json.Marshal(v); return b }
	write("intent.json", marshal(networkIntent{1, sha, before}))
	write("complete.json", marshal(networkCompletion{1, sha, forwardingTarget(before)}))
	if e = verifyRolledBackJournal(dir, sha, before); e == nil {
		t.Fatal("prepared journal accepted as rolled back")
	}
	write("rollback.json", marshal(struct {
		Version      int    `json:"version"`
		ConfigSHA256 string `json:"config_sha256"`
	}{1, sha}))
	if e = verifyRolledBackJournal(dir, sha, before); e == nil {
		t.Fatal("interrupted rollback accepted")
	}
	write("rolled-back.json", []byte("{\"version\":1}\n"))
	if e = verifyRolledBackJournal(dir, sha, before); e != nil {
		t.Fatal(e)
	}
	if e = verifyRolledBackJournal(dir, strings.Repeat("b", 64), before); e == nil {
		t.Fatal("foreign configuration accepted")
	}
	if e = verifyRolledBackJournal(dir, sha, forwardingTarget(before)); e == nil {
		t.Fatal("forwarding still enabled accepted")
	}
	other := forwardingFixture()
	other.BootID = "00000000-0000-0000-0000-000000000002"
	if e = verifyRolledBackJournal(dir, sha, other); e == nil {
		t.Fatal("different boot accepted")
	}
	write("extra.json", []byte("{}"))
	if e = verifyRolledBackJournal(dir, sha, before); e == nil {
		t.Fatal("unexpected journal file accepted")
	}
	os.Remove(filepath.Join(dir, "extra.json"))
	write("rolled-back.json", []byte("{\"version\":2}\n"))
	if e = verifyRolledBackJournal(dir, sha, before); e == nil {
		t.Fatal("tampered rollback completion accepted")
	}
	os.Remove(filepath.Join(dir, "rolled-back.json"))
	if e = os.Symlink("intent.json", filepath.Join(dir, "rolled-back.json")); e != nil {
		t.Fatal(e)
	}
	if e = verifyRolledBackJournal(dir, sha, before); e == nil {
		t.Fatal("symlinked completion accepted")
	}
}
