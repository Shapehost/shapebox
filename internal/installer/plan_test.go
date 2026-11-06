package installer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureConfig() Config {
	return Config{DataDir: "/var/lib/example", Artifacts: []Artifact{{Kind: "node-agent", Path: "/opt/example/node-agent", SHA256: strings.Repeat("a", 64)}}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: "/etc/example/node.json"}
}
func fixtureSnapshot() Snapshot {
	return Snapshot{DataDir: "/var/lib/example", MachineIDHash: strings.Repeat("b", 64), MountID: "42", DataInode: 15, ObservedAt: time.Now().UTC(), Status: "Blocked"}
}
func TestPlanRoundTripIntegrityAndExclusiveWrite(t *testing.T) {
	p, err := BuildPlan(fixtureConfig(), fixtureSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err = WritePlan(path, p); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("plan permissions: %v", err)
	}
	if _, err = ReadPlan(path); err != nil {
		t.Fatal(err)
	}
	if err = WritePlan(path, p); err == nil {
		t.Fatal("overwrote plan")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) {
		t.Fatal("changed existing plan")
	}
	p.Snapshot.DataInode++
	data, _ := json.Marshal(p)
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadPlan(path); err == nil {
		t.Fatal("accepted modified observation")
	}
}
func TestConfigStrictPrivateAndExplicitPolicy(t *testing.T) {
	c := fixtureConfig()
	path := filepath.Join(t.TempDir(), "config.json")
	b, _ := json.Marshal(c)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	c.MinMemoryBytes = 0
	b, _ = json.Marshal(c)
	os.WriteFile(path, b, 0600)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("invented memory minimum")
	}
	os.WriteFile(path, []byte(`{"unknown":1}`), 0600)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted unknown config")
	}
	os.WriteFile(path, []byte(`{}`), 0600)
	os.Chmod(path, 0644)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted public config")
	}
}
func TestPlanPassedSnapshotMustMatchArtifacts(t *testing.T) {
	c, s := fixtureConfig(), fixtureSnapshot()
	s.Status = "PreflightPassed"
	if _, err := BuildPlan(c, s); err == nil {
		t.Fatal("accepted incomplete passed observation")
	}
	s.Artifacts = []ArtifactObservation{{Kind: c.Artifacts[0].Kind, Path: c.Artifacts[0].Path, SHA256: c.Artifacts[0].SHA256, SizeBytes: 10}}
	if _, err := BuildPlan(c, s); err != nil {
		t.Fatal(err)
	}
	s.Artifacts[0].SHA256 = strings.Repeat("c", 64)
	if _, err := BuildPlan(c, s); err == nil {
		t.Fatal("accepted mismatched artifact")
	}
}
func TestReadPlanRejectsSymlinkAndOversize(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte(strings.Repeat("x", maxPlanBytes+1)), 0600)
	if _, err := ReadPlan(target); err == nil {
		t.Fatal("accepted oversized plan")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPlan(link); err == nil {
		t.Fatal("accepted symlink")
	}
}
