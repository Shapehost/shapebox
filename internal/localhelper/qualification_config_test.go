package localhelper

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestQualificationReserveRequiresExplicitFleetBudget(t *testing.T) {
	for _, config := range []Config{{QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}}, {QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 17, MemoryMiB: 768, DiskMiB: 768}, RuntimeCapacity: &hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 300000, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 1536}}} {
		if e := validateConfig(config); e == nil || !strings.Contains(e.Error(), "qualification reserve") {
			t.Fatal("implicit or out-of-bounds reserve accepted", e)
		}
	}
}
