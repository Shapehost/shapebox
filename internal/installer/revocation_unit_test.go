package installer

import (
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestInstallerNodeUnitStopsCleanlyOnRevocation(t *testing.T) {
	unit, err := NodeUnit(fixtureApplyPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	status := strconv.Itoa(nodeclient.RevokedExitStatus)
	for _, line := range []string{"Restart=on-failure", "SuccessExitStatus=" + status, "RestartPreventExitStatus=" + status} {
		if strings.Count(string(unit), "\n"+line+"\n") != 1 {
			t.Fatalf("node unit lacks exactly one %q", line)
		}
	}
}
