package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func fixture(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	apk, observer := []byte("apk"), []byte("#!/bin/sh\n")
	os.WriteFile(filepath.Join(dir, "probe.apk"), apk, 0600)
	os.WriteFile(filepath.Join(dir, "observer"), observer, 0700)
	cfg := map[string]any{"origin": "https://cp.lab.test", "project": "p1", "template_id": "t1", "apk": filepath.Join(dir, "probe.apk"), "apk_sha256": sum(apk),
		"cycles": 2, "observer": filepath.Join(dir, "observer"), "observer_sha256": sum(observer), "operator_email": "op@example.test", "foreign_email": "foreign@example.test",
		"external_adb_targets": []string{"192.0.2.10:1"}}
	if mutate != nil {
		mutate(cfg)
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, raw, 0600)
	return path
}

func TestLoadConfigAcceptsPinnedInputs(t *testing.T) {
	c, apk, e := loadConfig(fixture(t, nil))
	if e != nil || string(apk) != "apk" || c.Cycles != 2 {
		t.Fatal(c, e)
	}
}

func TestLoadConfigRefusesUnsafeOrUnpinnedInputs(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"http origin":         func(c map[string]any) { c["origin"] = "http://cp.lab.test" },
		"apk pin":             func(c map[string]any) { c["apk_sha256"] = strings.Repeat("0", 64) },
		"observer pin":        func(c map[string]any) { c["observer_sha256"] = strings.Repeat("0", 64) },
		"zero cycles":         func(c map[string]any) { c["cycles"] = 0 },
		"over request budget": func(c map[string]any) { c["cycles"] = maxCycles + 1 },
		"same identities":     func(c map[string]any) { c["foreign_email"] = c["operator_email"] },
		"no vantage targets":  func(c map[string]any) { c["external_adb_targets"] = []string{} },
		"unknown field":       func(c map[string]any) { c["password"] = "x" },
		"relative apk":        func(c map[string]any) { c["apk"] = "probe.apk" },
	} {
		if _, _, e := loadConfig(fixture(t, mutate)); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	path := fixture(t, nil)
	os.Chmod(path, 0666)
	if _, _, e := loadConfig(path); e == nil {
		t.Fatal("group/world-writable config accepted")
	}
}

func TestReadPasswordsRequiresTwoRedirectedLines(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) *os.File {
		p := filepath.Join(dir, "in")
		os.WriteFile(p, []byte(s), 0600)
		f, _ := os.Open(p)
		t.Cleanup(func() { f.Close() })
		return f
	}
	if a, b, e := readPasswords(write("one\ntwo\n")); e != nil || a != "one" || b != "two" {
		t.Fatal(a, b, e)
	}
	for _, s := range []string{"", "one\n", "one\ntwo\nthree\n", "\ntwo\n"} {
		if _, _, e := readPasswords(write(s)); e == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestRunRefusesExistingOutputBeforeLogin(t *testing.T) {
	path := fixture(t, nil)
	dir := t.TempDir()
	if e := run([]string{"--config", path, "--state-dir", filepath.Join(dir, "state"), "--output", dir}, os.Stdin, os.Stdout); e == nil || !strings.Contains(e.Error(), "must not exist") {
		t.Fatal(e)
	}
	if e := run([]string{"--config", path}, os.Stdin, os.Stdout); e == nil {
		t.Fatal("missing directories accepted")
	}
}

func TestObserverRunsFromPrivateVerifiedCopy(t *testing.T) {
	c, _, e := loadConfig(fixture(t, nil))
	if e != nil {
		t.Fatal(e)
	}
	// Swapping the configured wrapper after verification must not change
	// what the run executes.
	if e = os.WriteFile(c.Observer, []byte("#!/bin/sh\necho swapped\n"), 0700); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(t.TempDir(), "state")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	path, e := pinObserver(state, c.observer)
	if e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(path)
	if e != nil || sum(got) != c.ObserverSHA256 {
		t.Fatalf("pinned observer differs from the verified bytes: %v", e)
	}
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0500 {
		t.Fatalf("pinned observer mode: %v %v", st, e)
	}
	if _, e = pinObserver(state, c.observer); e == nil {
		t.Fatal("existing pinned observer overwritten")
	}
}
