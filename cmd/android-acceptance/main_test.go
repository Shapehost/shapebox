package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
		"external_adb_targets": []string{"192.0.2.10:5555", "192.0.2.10:5037", "[2001:db8::10]:5555", "[2001:db8::10]:5037"}}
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
		"negative readiness":  func(c map[string]any) { c["readiness_timeout_seconds"] = -1 },
		"readiness overflow":  func(c map[string]any) { c["readiness_timeout_seconds"] = int64(9223372037) },
		"negative dwell":      func(c map[string]any) { c["suspend_dwell_seconds"] = -1 },
		"dwell overflow":      func(c map[string]any) { c["suspend_dwell_seconds"] = int64(9223372037) },
		"negative clock":      func(c map[string]any) { c["clock_tolerance_ms"] = -1 },
		"clock overflow":      func(c map[string]any) { c["clock_tolerance_ms"] = int64(9223372036855) },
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

func TestLoadConfigRefusesAmbiguousReview(t *testing.T) {
	for _, tc := range []struct{ field, override string }{
		{`"cycles":2`, `"cycles":100,"cycles":2`},
		{`"cycles":2`, `"CYCLES":100,"cycles":2`},
		{`"app_set":"proposed"`, `"app_set":"other","app_set":"proposed"`},
		{`"kind":"durable"`, `"KIND":"abi_refused","kind":"durable"`},
	} {
		path := m604Fixture(t, nil)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		altered := strings.Replace(string(raw), tc.field, tc.override, 1)
		if altered == string(raw) {
			t.Fatal("missing fixture field", tc.field)
		}
		if err := os.WriteFile(path, []byte(altered), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "strict JSON") {
			t.Errorf("ambiguous %s: %v", tc.field, err)
		}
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

// m604Fixture adds an m6_04 block with two named sets; "proposed" is selected.
func m604Fixture(t *testing.T, mutate func(m map[string]any, dir string)) string {
	t.Helper()
	return fixture(t, func(c map[string]any) {
		dir := filepath.Dir(c["apk"].(string))
		app := func(name, pkg, kind string) map[string]any {
			data := []byte(name + " bytes")
			path := filepath.Join(dir, name+".apk")
			os.WriteFile(path, data, 0600)
			return map[string]any{"name": name, "package": pkg, "kind": kind, "apk": path, "apk_sha256": sum(data)}
		}
		m := map[string]any{"app_set": "proposed", "graphics_swipes": 20, "concurrent_viewers": 2, "app_sets": map[string]any{
			"proposed": []any{app("kotlin-durable", "com.agentscloud.kotlindurable", "durable"), app("jni-durable", "com.agentscloud.jnidurable", "durable"), app("arm-only", "com.agentscloud.armonly", "abi_refused")},
			// An unselected set is shape-checked but its APK is never read.
			"kotlin-only": []any{map[string]any{"name": "kotlin-durable", "package": "com.agentscloud.kotlindurable", "kind": "durable", "apk": filepath.Join(dir, "absent.apk"), "apk_sha256": strings.Repeat("a", 64)}},
		}}
		if mutate != nil {
			mutate(m, dir)
		}
		c["m6_04"] = m
	})
}

func TestLoadConfigSelectsOneNamedAppSet(t *testing.T) {
	c, _, e := loadConfig(m604Fixture(t, nil))
	if e != nil || c.m604 == nil || c.m604.AppSet != "proposed" || len(c.m604.Apps) != 3 || string(c.m604.Apps[2].APK) != "arm-only bytes" || c.m604.Apps[2].Kind != "abi_refused" || c.m604.ConcurrentViewers != 2 {
		t.Fatal(c.m604, e)
	}
	if d := driverConfig(c, []byte("apk"), true); d.M604 != c.m604 || !d.KeepOnFailure || d.Cycles != 2 || string(d.APK) != "apk" {
		t.Fatalf("driver config %+v", d)
	}
	if c, _, e := loadConfig(fixture(t, nil)); e != nil || c.m604 != nil || driverConfig(c, nil, false).M604 != nil {
		t.Fatal("config without m6_04 gained an app set", e)
	}
}

func TestLoadConfigRefusesHistoricalDurablePins(t *testing.T) {
	raw, err := os.ReadFile("../../docs/reports/evidence/android-sample-apks-2026-11-30/reproducibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Builds map[string]map[string]struct {
			Pin string `json:"apk_sha256"`
		} `json:"builds"`
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	for _, build := range []string{"build-a", "build-b"} {
		for _, fixture := range []string{"kotlin-durable", "jni-durable", "arm-only"} {
			pin := record.Builds[build][fixture].Pin
			if !hex64.MatchString(pin) {
				t.Fatal("missing historical pin", build, fixture)
			}
			for i, slot := range []string{"kotlin", "jni", "abi-refused"} {
				t.Run(build+"/"+fixture+"/"+slot, func(t *testing.T) {
					path := m604Fixture(t, func(m map[string]any, _ string) {
						set := m["app_sets"].(map[string]any)["proposed"].([]any)
						set[i].(map[string]any)["apk_sha256"] = pin
					})
					// Private APKs are not in the repository. Require the
					// pin refusal specifically, before the ordinary mismatch
					// with synthetic bytes. ARM-only keeps the ordinary check.
					want := "historical durable APK"
					if fixture == "arm-only" {
						want = "bytes differ from apk_sha256"
					}
					if _, _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("want %q, got %v", want, err)
					}
				})
			}
		}
	}
}

func TestLoadConfigRefusesUnsafeAppSets(t *testing.T) {
	set := func(m map[string]any) []any { return m["app_sets"].(map[string]any)["proposed"].([]any) }
	app := func(m map[string]any, i int) map[string]any { return set(m)[i].(map[string]any) }
	for name, mutate := range map[string]func(map[string]any, string){
		"unknown selection":   func(m map[string]any, _ string) { m["app_set"] = "other" },
		"no sets":             func(m map[string]any, _ string) { m["app_sets"] = map[string]any{} },
		"bad set name":        func(m map[string]any, _ string) { m["app_sets"].(map[string]any)["bad name"] = []any{} },
		"unknown app field":   func(m map[string]any, _ string) { app(m, 0)["password"] = "x" },
		"unknown block field": func(m map[string]any, _ string) { m["skip_refusal"] = true },
		"apk pin":             func(m map[string]any, _ string) { app(m, 0)["apk_sha256"] = strings.Repeat("0", 64) },
		"short pin elsewhere": func(m map[string]any, _ string) {
			m["app_sets"].(map[string]any)["kotlin-only"].([]any)[0].(map[string]any)["apk_sha256"] = "abc"
		},
		"relative apk":      func(m map[string]any, _ string) { app(m, 1)["apk"] = "jni-durable.apk" },
		"missing apk":       func(m map[string]any, dir string) { app(m, 1)["apk"] = filepath.Join(dir, "absent.apk") },
		"unknown kind":      func(m map[string]any, _ string) { app(m, 0)["kind"] = "launch_only" },
		"unknown durable":   func(m map[string]any, _ string) { app(m, 0)["package"] = "com.example.app" },
		"probe package":     func(m map[string]any, _ string) { app(m, 2)["package"] = "com.agentscloud.apiprobe" },
		"repeated name":     func(m map[string]any, _ string) { app(m, 1)["name"] = "kotlin-durable" },
		"no viewers":        func(m map[string]any, _ string) { m["concurrent_viewers"] = 0 },
		"over viewer limit": func(m map[string]any, _ string) { m["concurrent_viewers"] = 5 },
		"no swipes":         func(m map[string]any, _ string) { delete(m, "graphics_swipes") },
		"too many sets": func(m map[string]any, _ string) {
			for i := 0; i < 16; i++ {
				m["app_sets"].(map[string]any)[fmt.Sprintf("extra-%d", i)] = []any{}
			}
		},
		"only a refused app":    func(m map[string]any, _ string) { m["app_sets"].(map[string]any)["proposed"] = set(m)[2:] },
		"writable app by other": func(m map[string]any, _ string) { os.Chmod(app(m, 0)["apk"].(string), 0666) },
	} {
		if _, _, e := loadConfig(m604Fixture(t, mutate)); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestReviewClockRejectsInvalidInputsOffline(t *testing.T) {
	raw := "private-evidence"
	args := []string{"--report-sha256", sum([]byte(raw)), "--run", "android-accept-abcdef123456", "--machine", strings.Repeat("a", 32), "--owner", strings.Repeat("b", 32), "--cycles", "100", "--dwell-seconds", "0", "--tolerance-ms", "0"}
	for i, value := range map[int]string{1: strings.Repeat("1", 64), 9: "301", 11: "9223372037", 13: "9223372036855"} {
		copyArgs := append([]string(nil), args...)
		copyArgs[i] = value
		var out strings.Builder
		in := strings.NewReader(raw)
		err := reviewClock(copyArgs, in, &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), raw) || (i != 1 && in.Len() != len(raw)) {
			t.Fatalf("bad flag at %d: %v", i, err)
		}
	}
}

func TestIncompleteReleaseReadbackBeforeLogin(t *testing.T) {
	cfg := fixture(t, nil)
	state, out := filepath.Join(filepath.Dir(cfg), "state"), filepath.Join(filepath.Dir(cfg), "out")
	for _, arg := range []string{"--release-readback=", "--release-readback=" + cfg, "--release-readback-sha256=" + sum(nil), "--review-sha256=" + sum(nil),
		"--qualification-review=", "--qualification-review=" + cfg, "--qualification-review-sha256=" + sum(nil), "--qualification-receipt-sha256=" + sum(nil)} {
		if err := run([]string{"--config", cfg, "--state-dir", state, "--output", out, arg}, nil, nil); err != errReleaseReadback {
			t.Fatal(arg, err)
		}
		for _, dir := range []string{state, out} {
			if _, err := os.Lstat(dir); !os.IsNotExist(err) {
				t.Fatal(dir, err)
			}
		}
	}
}
