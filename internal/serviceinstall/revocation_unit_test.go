package serviceinstall

import (
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// A revoked node agent exits with nodeclient.RevokedExitStatus. The node unit
// must neither restart it into the start limit nor leave the unit failed, and
// ordinary failures must keep restarting.
func TestNodeUnitStopsCleanlyOnRevocation(t *testing.T) {
	p := fixturePlan()
	status := strconv.Itoa(nodeclient.RevokedExitStatus)
	if status != "77" {
		t.Fatal("revoked exit status changed without a reviewed unit change", status)
	}
	for _, line := range []string{"Restart=on-failure", "SuccessExitStatus=" + status, "RestartPreventExitStatus=" + status} {
		if strings.Count(p.NodeUnit, "\n"+line+"\n") != 1 {
			t.Fatalf("node unit lacks exactly one %q", line)
		}
	}
	if strings.Contains(p.HelperUnit, "ExitStatus=") {
		t.Fatal("helper unit gained a revocation exit policy")
	}
	// A plan rendered before this change (no revocation policy) no longer
	// validates: the next release needs a fresh service plan.
	old := fixturePlan()
	old.NodeUnit = strings.Replace(strings.Replace(old.NodeUnit, "SuccessExitStatus="+status+"\n", "", 1), "RestartPreventExitStatus="+status+"\n", "", 1)
	old.Digest = planHash(old)
	if ValidatePlan(old) == nil {
		t.Fatal("unit without the revocation policy accepted")
	}
}
