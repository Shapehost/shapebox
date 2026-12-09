//go:build linux

package localhelper

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"testing"
)

func TestRebootRecoveryConfigRequiresSeparatePinnedRegistry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected helper configuration requires root")
	}
	root, e := os.MkdirTemp("/root", "reboot-helper-config-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	state, parent := filepath.Join(root, "registry"), filepath.Join(root, "retained")
	for _, path := range []string{state, parent} {
		if e = os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	identity, e := hostruntime.RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "fixture.json")
	if e = os.WriteFile(file, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	uid := uint32(61002)
	cfg := Config{AllowedUID: &uid, SocketPath: filepath.Join(root, "helper.sock"), PreflightConfigFile: file, SmokeProfileFile: file, RuntimeTrustFile: file, RebootRecovery: &RebootRecoveryConfig{StateDirectory: state, StateDirectoryIdentity: identity, AllowedParents: []string{parent}}}
	if e = validateConfig(cfg); e != nil {
		t.Fatal("valid protected config", e)
	}
	interloper := parent + "-else"
	child := filepath.Join(parent, "child")
	for _, path := range []string{interloper, child} {
		if e = os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	cfg.RebootRecovery.AllowedParents = []string{parent, interloper, child}
	if validateConfig(cfg) == nil {
		t.Fatal("nonadjacent lexical interloper hid overlapping parents")
	}
	cfg.RebootRecovery.AllowedParents = []string{child, interloper, parent}
	if validateConfig(cfg) == nil {
		t.Fatal("reverse-order overlapping parents accepted")
	}
	parentInfo, e := os.Stat(parent)
	if e != nil {
		t.Fatal(e)
	}
	aliasInfo, e := os.Stat(parent)
	if e != nil {
		t.Fatal(e)
	}
	interloperInfo, e := os.Stat(interloper)
	if e != nil {
		t.Fatal(e)
	}
	if recoveryDirectoryDistinct([]os.FileInfo{parentInfo, interloperInfo}, aliasInfo) {
		t.Fatal("same-inode nonadjacent directory accepted")
	}
	cfg.RebootRecovery.AllowedParents = []string{parent, interloper}
	if e = validateConfig(cfg); e != nil {
		t.Fatal("disjoint lexical siblings refused", e)
	}
	cfg.RebootRecovery.AllowedParents = []string{root}
	if validateConfig(cfg) == nil {
		t.Fatal("registry inside retained parent accepted")
	}
	cfg.RebootRecovery.AllowedParents = []string{parent}
	cfg.RebootRecovery.StateDirectoryIdentity.Inode++
	if validateConfig(cfg) == nil {
		t.Fatal("foreign registry identity accepted")
	}
	cfg.RebootRecovery.StateDirectoryIdentity = identity
	if e = os.Rename(state, state+".retained"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	if validateConfig(cfg) == nil {
		t.Fatal("restart accepted replacement registry")
	}
}
