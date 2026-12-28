package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/securityepoch"
)

// Slice A2 of docs/design/release-anti-rollback.md: the node floor, report only.

func floorDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "state")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}

func writePrivate(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if e := os.WriteFile(path, []byte(data), mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, mode); e != nil {
		t.Fatal(e)
	}
}

func floorOnDisk(t *testing.T, dir string) string {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(dir, SecurityFloorFile))
	if errors.Is(e, os.ErrNotExist) {
		return ""
	}
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestSecurityFloorRaisesAndNeverLowers(t *testing.T) {
	dir := floorDir(t)
	// A fresh node has no file and floor 0; epoch 0 writes nothing.
	s, e := observeSecurityFloor(dir, 0)
	if e != nil || s.Floor != 0 || s.Raised || s.WouldRefuse() || floorOnDisk(t, dir) != "" {
		t.Fatalf("epoch 0 on a fresh node: %+v %v %q", s, e, floorOnDisk(t, dir))
	}
	s, e = observeSecurityFloor(dir, 3)
	if e != nil || !s.Raised || s.Floor != 3 || floorOnDisk(t, dir) != `{"version":1,"epoch":3}`+"\n" {
		t.Fatalf("raise to 3: %+v %v %q", s, e, floorOnDisk(t, dir))
	}
	info, _ := os.Stat(filepath.Join(dir, SecurityFloorFile))
	if info.Mode().Perm() != 0600 {
		t.Fatal("floor mode", info.Mode())
	}
	// The same epoch again changes nothing.
	if s, e = observeSecurityFloor(dir, 3); e != nil || s.Raised || s.WouldRefuse() {
		t.Fatalf("same epoch: %+v %v", s, e)
	}
	// A downgrade: an older agent sees the higher floor, would refuse, and never
	// lowers it.
	for _, older := range []int{2, 0} {
		s, e = observeSecurityFloor(dir, older)
		if e != nil || s.Raised || s.Floor != 3 || !s.WouldRefuse() || !strings.Contains(s.Message(), "below this node's floor 3") {
			t.Fatalf("older agent at %d: %+v %v", older, s, e)
		}
		if floorOnDisk(t, dir) != `{"version":1,"epoch":3}`+"\n" {
			t.Fatal("an older agent lowered the floor", floorOnDisk(t, dir))
		}
	}
	if s, e = observeSecurityFloor(dir, securityepoch.MaxEpoch); e != nil || !s.Raised || s.Floor != securityepoch.MaxEpoch {
		t.Fatalf("raise to max: %+v %v", s, e)
	}
}

// TestSecurityFloorPendingUpgradeDefersRaise pins the §3.2 rule: while the INS-01
// pending record lacks a valid completion report, the agent checks but does not raise,
// so an automatic rollback of that upgrade never meets a raised floor.
func TestSecurityFloorPendingUpgradeDefersRaise(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	completed := `{"authorization_sha256":"` + a + `","plan_sha256":"` + b + `","receipt_sha256":"` + c + `","outcome":"completed"}`
	for name, c := range map[string]struct {
		pending string
		raise   bool
	}{
		"pending, no outcome": {`{"authorization_sha256":"aa","plan_sha256":"bb"}`, false},
		"node_unverified":     {`{"authorization_sha256":"aa","plan_sha256":"bb","receipt_sha256":"cc","outcome":"node_unverified"}`, false},
		"rolled_back":         {`{"outcome":"rolled_back"}`, false},
		"rollback_failed":     {`{"outcome":"rollback_failed"}`, false},
		"case variant":        {`{"outcome":"Completed"}`, false},
		"null outcome":        {`{"outcome":null}`, false},
		"empty":               {``, false},
		"undecodable":         {`{"outcome":`, false},
		"not an object":       {`["completed"]`, false},
		"completed":           {completed, true},
		"incomplete":          {`{"outcome":"completed"}`, false},
		"authorization":       {strings.Replace(completed, a, "aa", 1), false},
		"plan":                {strings.Replace(completed, b, "bb", 1), false},
		"receipt":             {strings.Replace(completed, c, "cc", 1), false},
		"duplicate":           {`{"outcome":"rolled_back",` + completed[1:], false},
		"alias":               {strings.Replace(completed, "outcome", "Outcome", 1), false},
		"unknown":             {`{"extra":true,` + completed[1:], false},
		"reordered":           {`{"outcome":"completed",` + strings.Split(completed[1:], `,"outcome"`)[0] + "}", true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := floorDir(t)
			writePrivate(t, filepath.Join(dir, SecurityFloorFile), `{"version":1,"epoch":1}`+"\n", 0600)
			writePrivate(t, filepath.Join(dir, ServiceUpgradePendingFile), c.pending, 0400)
			s, e := observeSecurityFloor(dir, 2)
			if e != nil || s.Raised != c.raise || s.Deferred == c.raise || s.WouldRefuse() {
				t.Fatalf("%+v %v", s, e)
			}
			want := `{"version":1,"epoch":1}` + "\n"
			if c.raise {
				want = `{"version":1,"epoch":2}` + "\n"
			}
			if floorOnDisk(t, dir) != want {
				t.Fatal("floor", floorOnDisk(t, dir))
			}
		})
	}
	for _, name := range []string{"writable", "hardlink"} {
		t.Run(name, func(t *testing.T) {
			dir := floorDir(t)
			path := filepath.Join(dir, ServiceUpgradePendingFile)
			writePrivate(t, path, completed, 0400)
			if name == "writable" {
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
				t.Fatal(err)
			}
			if status, err := observeSecurityFloor(dir, 2); err != nil || !status.Deferred || status.Raised || floorOnDisk(t, dir) != "" {
				t.Fatal(status, err)
			}
		})
	}
	// A pending record the agent cannot read (another owner's mode) defers too.
	dir := floorDir(t)
	writePrivate(t, filepath.Join(dir, ServiceUpgradePendingFile), completed, 0644)
	if s, _ := observeSecurityFloor(dir, 2); !s.Deferred || s.Raised || floorOnDisk(t, dir) != "" {
		t.Fatalf("unreadable pending record raised: %+v", s)
	}
	// Once the record is gone, the next observation raises.
	os.Remove(filepath.Join(dir, ServiceUpgradePendingFile))
	if s, _ := observeSecurityFloor(dir, 2); !s.Raised || s.Floor != 2 {
		t.Fatalf("raise after the window closed: %+v", s)
	}
}

func TestSecurityFloorLateUpgrade(t *testing.T) {
	dir := floorDir(t)
	const prior = `{"version":1,"epoch":1}` + "\n"
	writePrivate(t, filepath.Join(dir, SecurityFloorFile), prior, 0600)
	securityFloorBeforeRename = func() error {
		writePrivate(t, filepath.Join(dir, ServiceUpgradePendingFile), "{}", 0400)
		return nil
	}
	t.Cleanup(func() { securityFloorBeforeRename = nil })
	status, err := observeSecurityFloor(dir, 2)
	if err != nil || !status.Deferred || status.Raised || status.Floor != 1 || floorOnDisk(t, dir) != prior {
		t.Fatal(status, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("temporary floor survived refusal", err)
	}
}

// TestSecurityFloorUnreadableIsKept pins that an invalid floor file is neither
// trusted nor replaced: an enforcing agent would refuse, and the report says so.
func TestSecurityFloorUnreadableIsKept(t *testing.T) {
	for name, data := range map[string]string{
		"empty":         ``,
		"no newline":    `{"version":1,"epoch":1}`,
		"whitespace":    `{"version":1, "epoch":1}` + "\n",
		"version 2":     `{"version":2,"epoch":1}` + "\n",
		"negative":      `{"version":1,"epoch":-1}` + "\n",
		"over max":      `{"version":1,"epoch":65536}` + "\n",
		"unknown field": `{"version":1,"epoch":1,"x":1}` + "\n",
		"missing epoch": `{"version":1}` + "\n",
		"float":         `{"version":1,"epoch":1.0}` + "\n",
		"trailing":      `{"version":1,"epoch":1}` + "\n{}",
		"reordered":     `{"epoch":1,"version":1}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := floorDir(t)
			writePrivate(t, filepath.Join(dir, SecurityFloorFile), data, 0600)
			s, e := observeSecurityFloor(dir, 5)
			if e != nil || !s.Unreadable || s.Raised || !s.WouldRefuse() || !strings.Contains(s.Message(), "unreadable") || s.capability().Floor != nil {
				t.Fatalf("%+v %v", s, e)
			}
			if floorOnDisk(t, dir) != data {
				t.Fatal("unreadable floor replaced")
			}
		})
	}
	dir := floorDir(t)
	writePrivate(t, filepath.Join(dir, SecurityFloorFile), `{"version":1,"epoch":1}`+"\n", 0644)
	if s, _ := observeSecurityFloor(dir, 5); !s.Unreadable || s.Raised {
		t.Fatalf("group-readable floor trusted: %+v", s)
	}
	dir = floorDir(t)
	if e := os.Symlink("/dev/null", filepath.Join(dir, SecurityFloorFile)); e != nil {
		t.Fatal(e)
	}
	if s, _ := observeSecurityFloor(dir, 5); !s.Unreadable || s.Raised {
		t.Fatalf("linked floor trusted: %+v", s)
	}
}

// TestSecurityFloorCrashBetweenCheckAndRaise injects a crash after the temporary
// record is written and synced and before the rename: the old floor stays complete,
// no temporary file is left, and the next observation raises.
func TestSecurityFloorCrashBetweenCheckAndRaise(t *testing.T) {
	dir := floorDir(t)
	writePrivate(t, filepath.Join(dir, SecurityFloorFile), `{"version":1,"epoch":1}`+"\n", 0600)
	crash := errors.New("crash before rename")
	securityFloorBeforeRename = func() error { return crash }
	t.Cleanup(func() { securityFloorBeforeRename = nil })
	s, e := observeSecurityFloor(dir, 4)
	if !errors.Is(e, crash) || s.Raised || s.Floor != 1 {
		t.Fatalf("crashed raise: %+v %v", s, e)
	}
	if floorOnDisk(t, dir) != `{"version":1,"epoch":1}`+"\n" {
		t.Fatal("crash left a partial floor", floorOnDisk(t, dir))
	}
	securityFloorBeforeRename = nil
	if s, e = observeSecurityFloor(dir, 4); e != nil || !s.Raised || s.Floor != 4 {
		t.Fatalf("retry after crash: %+v %v", s, e)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatal("temporary files left", entries)
	}
	// A real write failure (read-only directory) leaves the old floor too.
	if os.Geteuid() != 0 {
		os.Chmod(dir, 0500)
		defer os.Chmod(dir, 0700)
		if s, e = observeSecurityFloor(dir, 6); e == nil || s.Raised || s.Floor != 4 {
			t.Fatalf("raise into a read-only directory: %+v %v", s, e)
		}
	}
}

// TestHeartbeatReportsSecurityEpoch pins the heartbeat half and the capability skew:
// the agent reports {version, epoch, floor}, raises the floor during the heartbeat,
// and a control plane that ignores the capability (a REV_S3-era CP) still accepts the
// heartbeat unchanged.
func TestHeartbeatReportsSecurityEpoch(t *testing.T) {
	cp := newRevocationCP(t)
	var mu sync.Mutex
	var reports []json.RawMessage
	cp.set(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		reports = append(reports, in.Capabilities[SecurityFloorCapability])
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Validating", "sequence": in.Sequence})
	})
	c := cp.enrolled(t)
	epoch := 2
	c.epochOverride = &epoch
	writePrivate(t, filepath.Join(cp.cfg.StateDirectory, ServiceUpgradePendingFile), `{"outcome":"node_unverified"}`, 0400)
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	os.Remove(filepath.Join(cp.cfg.StateDirectory, ServiceUpgradePendingFile))
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	older := 1
	c.epochOverride = &older
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal("report-only agent below its floor must keep heartbeating", e)
	}
	want := []string{`{"version":1,"epoch":2,"floor":0}`, `{"version":1,"epoch":2,"floor":2}`, `{"version":1,"epoch":1,"floor":2}`}
	if len(reports) != len(want) {
		t.Fatal(len(reports))
	}
	for i := range want {
		if string(reports[i]) != want[i] {
			t.Fatalf("report %d: %s", i, reports[i])
		}
		if _, e := securityepoch.ParseReport(reports[i]); e != nil {
			t.Fatal("the control plane reader refuses the agent's report", e)
		}
	}
	s, e := c.SecurityFloor()
	if e != nil || !s.WouldRefuse() || s.Floor != 2 {
		t.Fatalf("start check: %+v %v", s, e)
	}
	c.Close()
	if _, e = c.SecurityFloor(); e == nil {
		t.Fatal("closed client observed the floor")
	}
}

// TestCompiledEpochIsDefault pins that, without the test override, the agent uses
// the compiled constant.
func TestCompiledEpochIsDefault(t *testing.T) {
	if (&Client{}).securityEpoch() != securityepoch.Current {
		t.Fatal("compiled epoch")
	}
}
