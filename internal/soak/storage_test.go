package soak

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func storageFixture() (storageFile[ownerPaths], storageFile[[]string]) {
	a := storagePair[ownerPaths]{}
	b := storagePair[[]string]{}
	for _, s := range []struct {
		label  string
		minute int
		owners *storageCapture[ownerPaths]
		host   *storageCapture[[]string]
	}{
		{"before", -1, &a.Baseline, &b.Baseline}, {"after", 17, &a.Final, &b.Final},
	} {
		*s.owners = storageCapture[ownerPaths]{s.label, at(s.minute), true, map[string]ownerPaths{
			"runtime": {"fleet/private/path": "private_owner"}, "checkpoint": {}, "snapshot": {"pair/seals.json": "private_snapshot"},
		}}
		*s.host = storageCapture[[]string]{s.label, at(s.minute), true, map[string][]string{
			"runtime": {"fleet/private/path"}, "checkpoint": {}, "snapshot": {"pair/seals.json"},
		}}
	}
	return storageFile[ownerPaths]{1, "control_plane", "A", map[string]storagePair[ownerPaths]{"node-1": a}},
		storageFile[[]string]{1, "host", "A", map[string]storagePair[[]string]{"node-1": b}}
}

func putStorage(t *testing.T, dir, name string, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func TestStorageComparison(t *testing.T) {
	a, _ := overlapping()
	a.finalReserved = 1
	dir := writeRun(t, a)
	owners, host := storageFixture()
	o := owners.Nodes["node-1"]
	h := host.Nodes["node-1"]
	h.Baseline.Roots["checkpoint"] = []string{"old"}
	report := func(pass bool) *StorageEvidence {
		t.Helper()
		osum := putStorage(t, dir, storageOwners, owners)
		hsum := putStorage(t, dir, storageHost, host)
		rep, err := BuildReport(dir)
		if err != nil || rep.Pass != pass || rep.Storage == nil || rep.Storage.OwnersSHA256 != osum || rep.Storage.HostSHA256 != hsum || len(rep.Storage.Counts) != 3 {
			t.Fatalf("pass=%t err=%v checks=%+v", rep.Pass, err, rep.Checks)
		}
		b, _ := json.Marshal(rep)
		if strings.Contains(string(b), "private") || strings.Contains(Markdown(rep), "private") {
			t.Fatal("shared report contains private identifiers")
		}
		return rep.Storage
	}
	if c := report(true).Counts[1]; c.Root != "checkpoint" || c.BaselineUnowned != 1 || c.FinalUnowned != 0 {
		t.Fatal(c)
	}
	h.Final.Roots["checkpoint"] = []string{"old", "fleet/private/path"}
	delete(o.Final.Roots["runtime"], "fleet/private/path")
	h.Final.Roots["snapshot"] = []string{}
	c := report(false).Counts
	if c[0].FinalUnowned != 1 || c[0].NewUnowned != 1 || c[1].NewUnowned != 1 || c[1].FinalUnowned != 2 || c[2].FinalMissing != 1 {
		t.Fatal(c)
	}
}

func TestStorageComparisonRejectsIncompleteEvidence(t *testing.T) {
	a, _ := overlapping()
	a.finalReserved = 1
	dir := writeRun(t, a)
	rep, err := BuildReport(dir)
	if err != nil || !rep.Pass || check(rep, "storage_paths").Status != "skipped" {
		t.Fatal("legacy run", err)
	}
	owners, host := storageFixture()
	putStorage(t, dir, storageOwners, owners)
	fail := func(t *testing.T) {
		t.Helper()
		rep, err := BuildReport(dir)
		if err != nil || rep.Pass || rep.Storage != nil || check(rep, "storage_paths").Status != "fail" {
			t.Fatalf("bad evidence accepted: %v %+v", err, rep.Storage)
		}
	}
	fail(t)
	raw, _ := json.Marshal(host)
	body := string(raw)
	for _, tc := range []struct{ name, from, to string }{
		{"wrong role", `"host"`, `"control_plane"`},
		{"wrong run", `"A"`, `"B"`},
		{"wrong node", `"node-1"`, `"node-2"`},
		{"duplicate member", `"version":1`, `"version":1,"version":1`},
		{"unknown member", `"version":1`, `"version":1,"other":0`},
		{"wrong case", `"version"`, `"Version"`},
		{"partial", `"complete":true`, `"complete":false`},
		{"wrong capture", `"before"`, `"other"`},
		{"duplicate path", `["fleet/private/path"]`, `["fleet/private/path","fleet/private/path"]`},
		{"wrong root", `"checkpoint"`, `"other"`},
		{"null list", `"checkpoint":[]`, `"checkpoint":null`},
		{"unsafe path", "fleet/private/path", "../private/path"},
		{"missing baseline file", `["fleet/private/path"]`, `[]`},
		{"late baseline", at(-1).Format(time.RFC3339), at(3).Format(time.RFC3339)},
		{"early final", at(17).Format(time.RFC3339), at(10).Format(time.RFC3339)},
		{"trailing data", body, body + "{}"},
		{"oversize", body, body + strings.Repeat(" ", storageMaxBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(body, tc.from, tc.to, 1)
			if changed == body {
				t.Fatal("fixture unchanged")
			}
			if err := os.WriteFile(filepath.Join(dir, storageHost), []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			fail(t)
		})
	}
	putStorage(t, dir, storageHost, host)
	if err := os.Rename(filepath.Join(dir, storageHost), filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(dir, storageHost)); err != nil {
		t.Fatal(err)
	}
	fail(t)
}

func TestStorageCombinedWindow(t *testing.T) {
	a, b := overlapping()
	da, db := writeRun(t, a), writeRun(t, b)
	owners, host := storageFixture()
	putStorage(t, da, storageOwners, owners)
	putStorage(t, da, storageHost, host)
	control := func(pass bool) {
		t.Helper()
		rep, err := Combine([]string{db, da})
		if err != nil || rep.Pass != pass || rep.Storage == nil && pass {
			t.Fatal(err, rep.Checks)
		}
	}
	control(true)
	h := host.Nodes["node-1"]
	h.Final.Taken = at(13)
	host.Nodes["node-1"] = h
	putStorage(t, da, storageHost, host)
	control(false)
	h.Final.Taken = at(17)
	host.Nodes["node-1"] = h
	putStorage(t, da, storageHost, host)
	owners.RunID, host.RunID = "B", "B"
	putStorage(t, db, storageOwners, owners)
	putStorage(t, db, storageHost, host)
	control(false)
}

func TestStoragePathBounds(t *testing.T) {
	for _, p := range []string{"", "/root", ".", "a//b", "a/../b", "a/./b", "a/", "a\\b", "a\nb", strings.Repeat("a", 256), strings.Repeat("a/", 512) + "b"} {
		if validStoragePath(p) {
			t.Fatal("invalid path accepted")
		}
	}
	if _, _, ok := storageDifference([]string{"file", "file/child"}, ownerPaths{"file": "m", "file/child": "m"}); ok {
		t.Fatal("file used as directory")
	}
	if _, _, ok := storageDifference(make([]string, storageMaxPaths+1), ownerPaths{}); ok {
		t.Fatal("oversized host inventory")
	}
	if _, _, ok := storageDifference([]string{}, ownerPaths{"path": ""}); ok {
		t.Fatal("empty owner ID")
	}
}

func TestStorageCoversKernelNodesAndAllRoots(t *testing.T) {
	dir := t.TempDir()
	owners, host := storageFixture()
	putStorage(t, dir, storageOwners, owners)
	putStorage(t, dir, storageHost, host)
	rep := Report{Started: at(0), Finished: at(16), Kernel: []InventoryDiff{{Node: "node-2"}}}
	if compareStorage(&rep, dir, "A") != nil {
		t.Fatal("kernel node missing")
	}
	rep.Kernel = nil
	owners.Nodes["node-1"].Final.Roots["runtime"] = nil
	putStorage(t, dir, storageOwners, owners)
	if compareStorage(&rep, dir, "A") != nil {
		t.Fatal("missing owner paths")
	}
}
