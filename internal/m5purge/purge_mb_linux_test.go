//go:build linux

package m5purge

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// The M-B shape (InstallM5W5Abandon) with its exact rows: a file that r4
// recorded but the review did not see refuses at plan, before anything is
// written, even when the class table would remove it (an optional secret)
// or keep it (a secret-like name in a stage). Without the exact rows the
// same archive plans (the control), so it is the exact binding that refuses.

func w5Owner(in *m3teardown.Installation) string {
	a := in.M5.Abandon
	return a.Quarantine + "/fleet/" + a.Owner
}

func TestW5RecordedExtrasRefuseOnlyWithTheExactBinding(t *testing.T) {
	in := m3teardown.InstallM5W5Abandon
	for _, tc := range []struct {
		name string
		opts fixtureOpts
		// removed or keptLike is what the class table does with the extra
		// file when the exact rows are absent.
		removed, keptLike string
	}{
		{"certificate recovery (optional class)", fixtureOpts{lab: []node{fl("service-agent/certificate-recovery.json", nodeID, nodeID, 0o600, `{"key_pem":"k"}`)}},
			labPath(in, "service-agent/certificate-recovery.json"), ""},
		{"archived certificate recovery", fixtureOpts{lab: []node{fl("service-agent/certificate-recovery-"+hexA+".json", nodeID, nodeID, 0o600, "{}")}},
			labPath(in, "service-agent/certificate-recovery-"+hexA+".json"), ""},
		{"interrupted certificate recovery write", fixtureOpts{lab: []node{fl("service-agent/.certificate-recovery-77", nodeID, nodeID, 0o600, "{}")}},
			labPath(in, "service-agent/.certificate-recovery-77"), ""},
		{"second interrupted identity write", fixtureOpts{lab: []node{fl("service-agent/.identity-99", nodeID, nodeID, 0o600, "{}")}},
			labPath(in, "service-agent/.identity-99"), ""},
		{"copied guest memory image in the quarantine", fixtureOpts{lab: []node{d(w5Owner(in)+"/checkpoint-captures/x", 0, nodeID, 0o700),
			fl(w5Owner(in)+"/checkpoint-captures/x/memory.bin", 0, nodeID, 0o600, "ram")}},
			labPath(in, w5Owner(in)+"/checkpoint-captures/x/memory.bin"), ""},
		{"copied guest disk in the workspace", fixtureOpts{lab: []node{fl("workspace/fleet/root.ext4", 0, nodeID, 0o600, "disk")}},
			labPath(in, "workspace/fleet/root.ext4"), ""},
		{"publication credentials (optional class)", fixtureOpts{tree: map[string][]node{m3teardown.ConfigRoot: {fl("publication-credentials.json", 0, 0, 0o600, `{"secret":"s"}`)}}},
			AnchorsOf(in.Name)[0] + "/services-configuration/publication-credentials.json", ""},
		{"secret-like name in the handoff stage", fixtureOpts{tree: map[string][]node{in.M5.HandoffStage: {fl("runs/handoff/session.json", 0, 0, 0o600, "{}")}}},
			"", AnchorsOf(in.Name)[1] + "/handoff-stage/runs/handoff/session.json"},
		{"secret-like name in the delivery stage inputs", fixtureOpts{tree: map[string][]node{in.M5.DeliveryStage: {fl("inputs/token.json", 0, 0, 0o600, "{}")}}},
			"", AnchorsOf(in.Name)[1] + "/delivery-stage/inputs/token.json"},
		{"secret-like name in the lab copy", fixtureOpts{lab: []node{fl("service-agent/credentials.json", nodeID, nodeID, 0o600, "{}")}},
			"", labPath(in, "service-agent/credentials.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtureWith(t, modeW5, tc.opts)
			before := f.snapshot()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "exact") {
				t.Fatalf("plan with an unreviewed recorded file: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
				t.Fatal("refused plan wrote a plan")
			}
			o := tc.opts
			o.noExact = true
			c := newFixtureWith(t, modeW5, o)
			if c.td().Exact != nil {
				t.Fatal("control has exact rows")
			}
			_, p, err := c.plan()
			if err != nil {
				t.Fatalf("control plan: %v", err)
			}
			got := removalPaths(p.Removals)
			if tc.removed != "" && (len(got) != len(expected(c.in))+1 || !contains(got, tc.removed)) {
				t.Fatalf("control removals %v lack %s", got, tc.removed)
			}
			if tc.keptLike != "" && (!contains(p.KeptSecretLike, tc.keptLike) || len(got) != len(expected(c.in))) {
				t.Fatalf("control kept %v lack %s", p.KeptSecretLike, tc.keptLike)
			}
		})
	}
}

// cloneExact is a deep copy of the fixture's exact rows.
func cloneExact(x *Exact) *Exact {
	c := *x
	c.VerifiedInPlace, c.Removals = map[string]string{}, map[string]string{}
	for k, v := range x.VerifiedInPlace {
		c.VerifiedInPlace[k] = v
	}
	for k, v := range x.Removals {
		c.Removals[k] = v
	}
	c.SpecialFiles = append([]m3teardown.SpecialFile(nil), x.SpecialFiles...)
	c.KeptSecretLike = append([]string{}, x.KeptSecretLike...)
	return &c
}

var exactEdits = map[string]func(f *fixture, x *Exact){
	"removal dropped": func(f *fixture, x *Exact) { delete(x.Removals, expected(f.in)[9]) },
	"removal added": func(f *fixture, x *Exact) {
		x.Removals[f.secret("service-agent/certificate-recovery.json")] = "node-certificate-recovery"
	},
	"removal reclassed": func(f *fixture, x *Exact) { x.Removals[expected(f.in)[0]] = "bootstrap-token" },
	"removal moved": func(f *fixture, x *Exact) {
		delete(x.Removals, expected(f.in)[8])
		x.Removals[f.secret("service-agent/.identity-4712")] = "node-identity"
	},
	"verified image dropped": func(f *fixture, x *Exact) {
		delete(x.VerifiedInPlace, "linux-images/"+f.in.M5.CandidateName+"/root.ext4")
	},
	"verified image digest": func(f *fixture, x *Exact) {
		x.VerifiedInPlace["linux-images/"+f.in.M5.CandidateName+"/root.ext4"] = hexA
	},
	"verified image added": func(f *fixture, x *Exact) {
		x.VerifiedInPlace[w5Owner(f.in)+"/checkpoint-artifacts/x/memory.bin"] = hexA
	},
	"special file dropped": func(f *fixture, x *Exact) { x.SpecialFiles = x.SpecialFiles[1:] },
	"special file mode":    func(f *fixture, x *Exact) { x.SpecialFiles[2].Mode = 0o666 },
	"special file device":  func(f *fixture, x *Exact) { x.SpecialFiles[1].Minor++ },
	"special files reordered": func(f *fixture, x *Exact) {
		x.SpecialFiles[0], x.SpecialFiles[1] = x.SpecialFiles[1], x.SpecialFiles[0]
	},
	"kept secret-like added":   func(f *fixture, x *Exact) { x.KeptSecretLike = append(x.KeptSecretLike, f.secret("zz/session.json")) },
	"kept secret-like dropped": func(f *fixture, x *Exact) { x.KeptSecretLike = []string{} },
	"kept secret-like replaced": func(f *fixture, x *Exact) {
		x.KeptSecretLike = []string{f.secret("service-agent/identity.json.baj")}
	},
}

// TestW5ExactBindingEditsRefuse: each changed exact row refuses at plan,
// and at apply when the binary's rows differ from the ones plan derived.
func TestW5ExactBindingEditsRefuse(t *testing.T) {
	for name, edit := range exactEdits {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeW5)
			good := f.td()
			td := *good
			td.Exact = cloneExact(good.Exact)
			edit(f, td.Exact)
			if reflect.DeepEqual(td.Exact, good.Exact) {
				t.Fatal("edit changed nothing")
			}
			before := f.snapshot()
			f.env.Teardown = &td
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "exact") {
				t.Fatalf("plan: %v", err)
			}
			f.env.Teardown = good
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			sha, _ := f.mustPlan()
			f.env.Teardown = &td
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted changed exact rows")
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if names, _ := os.ReadDir(f.p(f.td().StateDir() + "/" + stepsDirName)); len(names) != 0 {
				t.Fatalf("refused apply wrote journal records %v", names)
			}
			// The reviewed rows still apply.
			f.env.Teardown = good
			if _, err := f.apply(sha); err != nil {
				t.Fatal(err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), expected(f.in))
		})
	}
}

// TestW5ShapeIsTheMBShape: the W5 fixture archives what M-B's receipt and
// binding name: 20 targets with the handoff stage (15 paths) and the
// delivery stage (40 paths), six special files and ten verified images, the
// abandoned owner under abandoned-w5-i2; and with the abandon mode's
// removals plan and apply remove exactly the exact rows.
func TestW5ShapeIsTheMBShape(t *testing.T) {
	f := newFixtureMode(t, modeW5)
	_, p := f.mustPlan()
	tb := p.Teardown
	if tb.Name != "fixture" || tb.Abandon != "w5-i2" || len(tb.Archived) != 21 || len(tb.LabSkipped) != 10 || len(tb.LabSpecials) != 6 {
		t.Fatalf("teardown binding %+v", tb)
	}
	paths := map[string]int{}
	for _, a := range tb.Archived {
		paths[a.Target[strings.LastIndex(a.Target, "/")+1:]] = a.Paths
	}
	if paths["handoff-stage"] != 15 || paths["delivery-stage"] != 40 || paths["g4-fault"] != 9 {
		t.Fatalf("stage paths %v", paths)
	}
	for k := range tb.LabSkipped {
		if !strings.HasPrefix(k, "abandoned-w5-i2/fleet/") && !strings.HasPrefix(k, "linux-images/") {
			t.Fatalf("verified in place %s", k)
		}
	}
	if !reflect.DeepEqual(sortedStrings(removalPaths(p.Removals)), sortedStrings(expected(f.in))) {
		t.Fatalf("removals %v", removalPaths(p.Removals))
	}
	for _, r := range p.Removals {
		if f.td().Exact.Removals[r.Path] != r.Class {
			t.Fatalf("removal %s class %s", r.Path, r.Class)
		}
	}
}
