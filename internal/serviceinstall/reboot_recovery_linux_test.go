//go:build linux

package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRebootRecoveryInstallPreservesAndRechecksProtectedDirectories(t *testing.T) {
	root := rootFixture(t)
	state, parent := filepath.Join(root, "registry"), filepath.Join(root, "retained")
	for _, path := range []string{state, parent} {
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Chown(state, 0, int(GID)); e != nil {
		t.Fatal(e)
	}
	p := recoveryInstallFixture()
	p.Config.RebootRecovery = &RebootRecoveryConfig{StateDirectory: state, AllowedParents: []string{parent}}
	var e error
	p.RebootRecovery, e = buildRebootRecoveryPlan(p.Config.RebootRecovery)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyRebootRecoveryDirectories(p); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(parent, "retained"), []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifyFreshRebootRecoveryDirectories(p); e != nil {
		t.Fatal("empty registry with retained parent", e)
	}
	marker := filepath.Join(state, "retained-journal")
	if e = os.WriteFile(marker, []byte("retain"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifyRebootRecoveryDirectories(p); e != nil {
		t.Fatal("replay rejected mutable journal contents", e)
	}
	if e = verifyFreshRebootRecoveryDirectories(p); e != ErrRecoveryRequired {
		t.Fatal("fresh apply accepted a journal added after planning", e)
	}
	if _, e = buildRebootRecoveryPlan(p.Config.RebootRecovery); e == nil {
		t.Fatal("fresh install adopted occupied registry")
	}
	raw, e := os.ReadFile(marker)
	if e != nil || string(raw) != "retain" {
		t.Fatal("installer changed retained registry", e)
	}
	if e = os.Rename(state, state+".old"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(state, 0, int(GID)); e != nil {
		t.Fatal(e)
	}
	if e = verifyRebootRecoveryDirectories(p); e == nil {
		t.Fatal("replacement registry inode accepted")
	}
	if emptyRecoveryRegistry(p.RebootRecovery.State) || verifyFreshRebootRecoveryDirectories(p) != ErrRecoveryRequired {
		t.Fatal("empty replacement registry accepted")
	}
	if e = os.Remove(state); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(state+".old", state); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(parent, 0770); e != nil {
		t.Fatal(e)
	}
	if e = verifyRebootRecoveryDirectories(p); e == nil {
		t.Fatal("writable retained parent accepted")
	}
}
