//go:build linux && integration && ins01vm

package serviceinstall

import "testing"

func TestINS01PairCompatibility(t *testing.T) {
	if INS01RollbackPair {
		if !INS01EligiblePair || ins01R1 != "v0.0.0-ci.5" || ins01R2 != "v0.0.0-ci.6" || ins01SourceFloor != "v0.0.0-ci.4" {
			t.Fatal("changed rollback pair or lost the installed floor")
		}
	} else if INS01EligiblePair {
		if ins01R1 != "v0.0.0-ci.4" || ins01R2 != "v0.0.0-ci.5" || ins01SourceFloor != "v0.0.0-ci.3" {
			t.Fatal("changed eligible pair or lost the previous source floor")
		}
	} else if ins01R1 != ins01SourceFloor || ins01R2 == "v0.0.0-ci.5" {
		t.Fatal("changed writer pair")
	}
	for _, role := range []struct {
		version, floor string
		writes         bool
	}{
		{ins01R1, ins01SourceFloor, !INS01RollbackPair}, {ins01R2, ins01R1, !INS01EligiblePair},
	} {
		if !ins01ExpectedRelease(role.version, role.floor, role.writes) ||
			ins01ExpectedRelease(role.version, role.floor, !role.writes) ||
			ins01ExpectedRelease(role.version, ins01R2, role.writes) ||
			ins01ExpectedRelease(role.version, "", role.writes) ||
			ins01ExpectedRelease("", role.floor, role.writes) {
			t.Fatal("wrong compatibility accepted for", role.version)
		}
	}
	if INS01EligiblePair && (ins01ExpectedRelease(ins01R1, ins01R1, !INS01RollbackPair) ||
		ins01ExpectedRelease(ins01R2, ins01SourceFloor, false)) {
		t.Fatal("interchanged signed floors")
	}
	if ins01ExpectedAcknowledgements([]string{}) != INS01EligiblePair ||
		ins01ExpectedAcknowledgements([]string{"no_automatic_rollback"}) == INS01EligiblePair ||
		ins01ExpectedAcknowledgements(nil) || ins01ExpectedAcknowledgements([]string{"downgrade"}) ||
		ins01ExpectedAcknowledgements([]string{"no_automatic_rollback", "downgrade"}) {
		t.Fatal("accepted wrong review acknowledgements")
	}
	f := newUpgradeFixture(t)
	f.e.InstalledRelease, f.e.DataFloor = ins01R1, ins01SourceFloor
	f.e.Compat.Record.NodeRollbackFloor = ins01R1
	f.e.Compat.Record.HelperStartWritesState = !INS01EligiblePair
	got, err := rollbackDisposition(upgradeHistoricalProof{f.e, f.now}, 7)
	if err != nil || got != ins01ExpectedDisposition() {
		t.Fatal("incorrect rollback result once the candidate could have started")
	}
	f.e.Compat.Record.NodeRollbackFloor = ins01R2
	if got, err := rollbackDisposition(upgradeHistoricalProof{f.e, f.now}, 7); err != nil || got != upgradeRetainStateRisk {
		t.Fatal("a raised floor must prohibit rollback")
	}
}
