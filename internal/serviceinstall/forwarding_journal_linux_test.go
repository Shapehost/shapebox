//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForwardingJournalCrashReplayAndDrift(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-forwarding-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	before := forwardingFixture()
	now := forwardingTarget(before)
	sha := strings.Repeat("a", 64)
	write := func(name string, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = verifyForwardingJournal(dir, sha, now); e == nil {
		t.Fatal("empty journal accepted")
	}
	write("intent.json", networkIntent{1, sha, before})
	if e = verifyForwardingJournal(dir, sha, now); e == nil {
		t.Fatal("interrupted intent accepted")
	}
	write("complete.json", networkCompletion{1, sha, now})
	if e = verifyForwardingJournal(dir, sha, now); e != nil {
		t.Fatal(e)
	}
	if e = verifyForwardingJournal(dir, strings.Repeat("b", 64), now); e == nil {
		t.Fatal("config mismatch accepted")
	}
	changed := forwardingTarget(before)
	changed.Values["all/rp_filter"] = 0
	if e = verifyForwardingJournal(dir, sha, changed); e == nil {
		t.Fatal("current drift accepted")
	}
	changed = forwardingTarget(before)
	changed.BootID = "00000000-0000-0000-0000-000000000002"
	if e = verifyForwardingJournal(dir, sha, changed); e == nil {
		t.Fatal("boot mismatch accepted")
	}
	write("rollback.json", map[string]int{"version": 1})
	if e = verifyForwardingJournal(dir, sha, now); e == nil {
		t.Fatal("rollback intent replay accepted")
	}
	os.Remove(filepath.Join(dir, "rollback.json"))
	os.Remove(filepath.Join(dir, "complete.json"))
	if e = os.Symlink("intent.json", filepath.Join(dir, "complete.json")); e != nil {
		t.Fatal(e)
	}
	if e = verifyForwardingJournal(dir, sha, now); e == nil {
		t.Fatal("symlink completion accepted")
	}
}

func TestForwardingDrainRejectsUncertainOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-drain-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = drainedWorkspace(context.Background(), dir); e != nil {
		t.Fatal(e)
	}
	pending := filepath.Join(dir, "persistent")
	os.Mkdir(pending, 0700)
	id := strings.Repeat("a", 32)
	os.WriteFile(filepath.Join(pending, id+".intent.json"), []byte(`{}`), 0600)
	if e = drainedWorkspace(context.Background(), dir); e == nil {
		t.Fatal("unfinished runtime intent considered drained")
	}
	os.RemoveAll(pending)
	os.Mkdir(filepath.Join(dir, "runs"), 0700)
	os.Mkdir(filepath.Join(dir, "runs", id), 0700)
	if e = drainedWorkspace(context.Background(), dir); e == nil {
		t.Fatal("owned runtime residue considered drained")
	}
	os.RemoveAll(filepath.Join(dir, "runs"))
	os.Mkdir(filepath.Join(dir, "fleet"), 0700)
	b, _ := json.Marshal(map[string]string{"owner": id, "operation_id": id, "command_sha256": strings.Repeat("b", 64)})
	os.WriteFile(filepath.Join(dir, "fleet", id+".json"), b, 0600)
	if e = drainedWorkspace(context.Background(), dir); e == nil {
		t.Fatal("orphan fleet route considered drained")
	}
}

func TestForwardingDrainCoversLegacyPersistentCgroups(t *testing.T) {
	required := map[string]bool{"/sys/fs/cgroup/system.slice/agents-cloud-helper.service": false, "/sys/fs/cgroup/agents-cloud-m0": false, "/sys/fs/cgroup/agents-cloud-helper-smoke": false, "/sys/fs/cgroup/agents-cloud-helper-persistent": false}
	for _, root := range forwardingCgroupRoots {
		if _, ok := required[root]; !ok {
			t.Fatalf("unexpected root %s", root)
		}
		if required[root] {
			t.Fatalf("duplicate root %s", root)
		}
		required[root] = true
	}
	for root, found := range required {
		if !found {
			t.Fatalf("orphan runtime path not inspected: %s", root)
		}
	}
}

func TestForwardingPrivateReadBoundAndType(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-forwarding-read-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "input.json")
	if e = os.WriteFile(p, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readForwardingPrivate(p, 16); e != nil || string(b) != "{}" {
		t.Fatal(string(b), e)
	}
	if e = os.WriteFile(p, []byte(strings.Repeat("x", 17)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readForwardingPrivate(p, 16); e == nil {
		t.Fatal("oversized input accepted")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = readForwardingPrivate(p, 16); e == nil {
		t.Fatal("directory accepted")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	// Set the negative fixture explicitly; creation permissions are masked by umask.
	if e = os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = readForwardingPrivate(p, 16); e == nil {
		t.Fatal("nonprivate input accepted")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("missing", p); e != nil {
		t.Fatal(e)
	}
	if _, e = readForwardingPrivate(p, 16); e == nil {
		t.Fatal("symlink accepted")
	}
}
