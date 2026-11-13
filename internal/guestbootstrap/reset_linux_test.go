//go:build linux

package guestbootstrap

import (
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResetIdentityReplayFreshNonceAndUserData(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership checks")
	}
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "application-data"), []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	r := fixtureIdentity()
	one, e := ResetIdentity(root, r)
	if e != nil {
		t.Fatal(e)
	}
	if one.OSMachineID == r.MachineID || len(one.OSMachineID) != 32 {
		t.Fatal("OS id")
	}
	key, e := os.ReadFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ssh.ParseRawPrivateKey(key); e != nil {
		t.Fatal(e)
	}
	replay, e := ResetIdentity(root, r)
	if e != nil || replay != one {
		t.Fatal("replay changed identity", e)
	}
	key2, _ := os.ReadFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"))
	if string(key) != string(key2) {
		t.Fatal("replay key changed")
	}
	r.Nonce = strings.Repeat("e", 64)
	two, e := ResetIdentity(root, r)
	if e != nil || two.OSMachineID == one.OSMachineID {
		t.Fatal("new nonce did not reset", e)
	}
	key2, _ = os.ReadFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"))
	if string(key) == string(key2) {
		t.Fatal("fork key reused")
	}
	data, _ := os.ReadFile(filepath.Join(root, "application-data"))
	if string(data) != "preserve" {
		t.Fatal("application data changed")
	}
	target, e := os.Readlink(filepath.Join(root, "var/lib/dbus/machine-id"))
	if e != nil || target != "/etc/machine-id" {
		t.Fatal("dbus binding", e)
	}
}
func TestResetRejectsSymlinkAndMalformedMarker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership checks")
	}
	root := t.TempDir()
	outside := t.TempDir()
	if e := os.Symlink(outside, filepath.Join(root, "etc")); e != nil {
		t.Fatal(e)
	}
	if _, e := ResetIdentity(root, fixtureIdentity()); e == nil {
		t.Fatal("followed foreign etc")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatal("mutated foreign path")
	}
	root = t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "etc/agents-cloud"), 0755); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(root, "etc/agents-cloud/instance.json"), []byte("partial"), 0600)
	if _, e := ResetIdentity(root, fixtureIdentity()); e == nil {
		t.Fatal("accepted invalid marker")
	}
}
func TestInterruptedResetDoesNotPublishCompletion(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership checks")
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0755)
	outside := t.TempDir()
	os.Symlink(outside, filepath.Join(root, "etc/ssh"))
	r := fixtureIdentity()
	if _, e := ResetIdentity(root, r); e == nil {
		t.Fatal("accepted foreign SSH directory")
	}
	if _, e := os.Stat(filepath.Join(root, "etc/agents-cloud/instance.json")); !os.IsNotExist(e) {
		t.Fatal("premature completion marker")
	}
	os.Remove(filepath.Join(root, "etc/ssh"))
	if _, e := ResetIdentity(root, r); e != nil {
		t.Fatal("retry after partial reset", e)
	}
	files, _ := os.ReadDir(outside)
	if len(files) != 0 {
		t.Fatal("foreign directory modified")
	}
}

// Umask is process-wide: deliberately do not run this test in parallel.
func TestResetIdentityPublishedModesUnderPrivateUmask(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership checks")
	}
	previous := unix.Umask(0077)
	defer unix.Umask(previous)
	root := t.TempDir()
	if _, err := ResetIdentity(root, fixtureIdentity()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{
		"etc/machine-id":                   0444,
		"etc/hostname":                     0644,
		"etc/ssh/ssh_host_ed25519_key":     0600,
		"etc/ssh/ssh_host_ed25519_key.pub": 0644,
		"etc/agents-cloud/instance.json":   0600,
	} {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != want {
			t.Fatalf("%s mode = %v, want %v", name, info.Mode(), want)
		}
	}
}
