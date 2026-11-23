package hostruntime

import "testing"

// PreflightPolicyDigestForTest is the helper's real version 2 preflight digest
// (installer.PreflightPolicyDigest) of a fixed config whose node-agent pin
// names the release pinned, observed by a helper running helper. It is set by
// preflight_digest_bridge_test.go (package hostruntime_test): installer
// imports nodeclient, which imports hostruntime, so an in-package test cannot
// import installer.
var PreflightPolicyDigestForTest func(pinned, helper string) (string, error)

func selfRelativePreflight(t *testing.T, pinned, helper string) string {
	t.Helper()
	if PreflightPolicyDigestForTest == nil {
		t.Fatal("preflight digest bridge not linked")
	}
	d, err := PreflightPolicyDigestForTest(pinned, helper)
	if err != nil || !digestPattern.MatchString(d) {
		t.Fatal("preflight digest", d, err)
	}
	return d
}

// TestRebootV3GenerationSetSelfRelativePreflight: rebootGenerationComparable
// (unchanged) clears the same fields as ValidateCheckpointTransitionDiff, and
// not the preflight digest. With the version 2 digest an A/B helper-upgrade
// set whose members each pin their own helper's release is valid; a member
// with a stale or foreign pin, or a version 1 digest, stays divergent.
func TestRebootV3GenerationSetSelfRelativePreflight(t *testing.T) {
	g2, _ := capturedLaneGraph(t)
	helperA := g2.QualifiedGeneration.HelperSHA256
	helperB := rebootV3Digest("9")
	if helperA == helperB || !digestPattern.MatchString(helperA) {
		t.Fatal("fixture helper", helperA)
	}
	a := *g2.QualifiedGeneration
	a.PreflightPolicySHA256 = selfRelativePreflight(t, helperA, helperA)
	member := func(pinned string) HostGeneration {
		b := rebootV3Member(a, helperB)
		b.PreflightPolicySHA256 = selfRelativePreflight(t, pinned, helperB)
		return b
	}
	b := member(helperB)
	if a.PreflightPolicySHA256 != b.PreflightPolicySHA256 || a.HelperSHA256 == b.HelperSHA256 || a.hash() == b.hash() {
		t.Fatal("self re-pin is not an A/B pair with one digest")
	}
	for _, anchor := range []HostGeneration{a, b} {
		if reason := rebootGenerationSetRefusal(anchor, rebootV3SortedSet(a, b)); reason != "" {
			t.Fatal("A/B self re-pin set refused", reason)
		}
	}
	if reason := rebootGraphGenerationSetRefusal(g2.FleetProfile, rebootV3SortedSet(a, b), g2.QualificationDirectories[0]); reason != "" {
		t.Fatal("A/B self re-pin set does not bind its lane", reason)
	}
	if RebootGenerationSetSHA256(rebootV3SortedSet(a, b)) == "" {
		t.Fatal("valid set has no digest")
	}
	v1 := b
	v1.PreflightPolicySHA256 = rebootV3Digest("d") // a version 1 digest: never equal to any version 2 digest
	for name, x := range map[string]HostGeneration{"stale pin": member(helperA), "foreign pin": member(rebootV3Digest("f")), "version 1 digest": v1} {
		t.Run(name, func(t *testing.T) {
			if x.PreflightPolicySHA256 == a.PreflightPolicySHA256 {
				t.Fatal("non-self member kept the digest")
			}
			if reason := rebootGenerationSetRefusal(a, rebootV3SortedSet(a, x)); reason != RebootGenerationSetDivergent {
				t.Fatalf("set validity %q, want %q", reason, RebootGenerationSetDivergent)
			}
		})
	}
}
