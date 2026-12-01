package serviceinstall

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestM1FollowOnPlanDigestMatchesPlanHash checks the M1 follow-on R3 payload
// (scripts/lab/m1_followon/m1f-installer-negative.sh). It recomputes an
// installed plan's digest in Python and stamps a changed plan one second later.
// Both must equal planHash, or the lab payload would refuse (nothing sent) or
// send a plan that LoadPlan rejects for its digest instead of reaching the
// replay check the payload means to show.
func TestM1FollowOnPlanDigestMatchesPlanHash(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("python3 required for the M1 follow-on payload interoperability")
	}
	_, file, _, _ := runtime.Caller(0)
	payload, e := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "scripts", "lab", "m1_followon", "m1f-installer-negative.sh"))
	if e != nil {
		t.Fatal(e)
	}
	text := string(payload)
	begin, end := strings.Index(text, "# --- plan digest (begin)"), strings.Index(text, "# --- plan digest (end)")
	if begin < 0 || end < begin {
		t.Fatal("plan digest section not found in the payload")
	}
	driver := "import datetime, hashlib, json, re, sys\n" + text[begin:end] + `
plan = go_load(open(sys.argv[1], 'rb').read())
changed = dict(plan)
changed['created_at'] = one_second_later(plan['created_at'])
changed['plan_sha256'] = ''
print(plan_digest(plan))
print(changed['created_at'])
changed['plan_sha256'] = plan_digest(changed)
open(sys.argv[2], 'w', encoding='utf-8').write(go_compact(changed) + '\n')
print(changed['plan_sha256'])
`
	dir := t.TempDir()
	script := filepath.Join(dir, "digest.py")
	if e = os.WriteFile(script, []byte(driver), 0600); e != nil {
		t.Fatal(e)
	}
	plans := map[string]Plan{"fixture": fixturePlan(), "recovery": recoveryInstallFixture()}
	escaped := fixturePlan()
	escaped.CreatedAt = time.Date(2026, 12, 1, 10, 0, 0, 120000000, time.UTC)
	escaped.ProposedActions = append(escaped.ProposedActions, "<a&b>   é \"q\" \\ \b\f\x01")
	escaped.Digest = planHash(escaped)
	plans["escaped"] = escaped
	whole := fixturePlan()
	whole.CreatedAt = time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	whole.Digest = planHash(whole)
	plans["whole-second"] = whole
	for name, p := range plans {
		b, e := json.MarshalIndent(p, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, name+".json")
		if e = os.WriteFile(path, append(b, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
		written := filepath.Join(dir, name+"-changed.json")
		out, e := exec.Command(python, "-I", script, path, written).CombinedOutput()
		if e != nil {
			t.Fatalf("%s: python: %v: %s", name, e, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) != 3 {
			t.Fatalf("%s: unexpected output %q", name, out)
		}
		if lines[0] != p.Digest {
			t.Fatalf("%s: python digest %s, planHash %s", name, lines[0], p.Digest)
		}
		var loaded Plan
		if e = json.Unmarshal(b, &loaded); e != nil {
			t.Fatal(e)
		}
		changed := loaded
		if e = changed.CreatedAt.UnmarshalText([]byte(lines[1])); e != nil {
			t.Fatalf("%s: changed created_at %q: %v", name, lines[1], e)
		}
		if !changed.CreatedAt.Equal(loaded.CreatedAt.Add(time.Second)) {
			t.Fatalf("%s: changed created_at %s is not one second after %s", name, changed.CreatedAt, loaded.CreatedAt)
		}
		changed.Digest = planHash(changed)
		if lines[2] != changed.Digest || changed.Digest == p.Digest {
			t.Fatalf("%s: python changed digest %s, planHash %s (original %s)", name, lines[2], changed.Digest, p.Digest)
		}
		// The bytes the payload sends decode strictly into the same plan.
		raw, e := os.ReadFile(written)
		if e != nil {
			t.Fatal(e)
		}
		var sent Plan
		if e = decode(raw, &sent); e != nil {
			t.Fatalf("%s: the changed plan the payload writes does not decode: %v", name, e)
		}
		if sent.Digest != changed.Digest || planHash(sent) != changed.Digest {
			t.Fatalf("%s: the written changed plan has digest %s, planHash %s, want %s", name, sent.Digest, planHash(sent), changed.Digest)
		}
		if name != "escaped" {
			if e = ValidatePlan(changed); e != nil {
				t.Fatalf("%s: the changed plan does not validate: %v", name, e)
			}
		}
	}
}
