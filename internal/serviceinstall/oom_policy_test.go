package serviceinstall

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// INS-37, owner decision U4 (2026-12-05): every rendered helper unit carries
// an explicit OOMPolicy=continue, so a VMM's OOM kill below the unit does not
// make systemd stop the unit and every co-tenant VMM with it.

// Digests of the deterministic fixtures of retirement_policy_test.go as the
// installer rendered them before OOMPolicy=continue became the default
// (printed on 4b79667b; the legacy and envelope values equal the c4215550
// values TestRetirementPolicyAbsentKeepsInstallBytes pinned until then). The
// on-host rename (rename slice R8) changed the unit, path and account names
// the fixtures render, so every value was re-measured with it; nothing else in
// the plans moved.
const (
	preOOMPolicyLegacyPlanBytesSHA   = "8394d98707d548ea3d8240c21bf6dbb142c3bc803c9c809880f3d6a7c1ed71f3"
	preOOMPolicyLegacyPlanDigest     = "4ebc82bebc03b57ecbf78589c3d27ea6f64445ce55024a3e877e4506f529f455"
	preOOMPolicyEnvelopePlanBytesSHA = "a59fe9ec4be434a7d8602a528f21c02662e8151f0047c2a5da80ab4960deb880"
	preOOMPolicyEnvelopePlanDigest   = "510467bc60f1d0c218d5bb96778b766ea41316df07f3ecd049d21688ce858df4"
	preOOMPolicyHelperUnitSHA        = "bab6d74e41569d1f9c911f2926aa6396d5f0b6694795e32a22955a8bba0403b1"

	// The helper_memory_limit opt-in already rendered OOMPolicy=continue.
	optInPlanBytesSHA  = "57f7ce2e1071fc05b856be8958cedf542b5f1d020a2bf2d07e7afaa85a601776"
	optInPlanDigest    = "a4b60091c3d1a6411e76718263e84efc864629fca5d71112f949a9ae8338a307"
	optInHelperUnitSHA = "ea8d8a0c54f9e1bac71afbc1b174255a40b6dc3b561f5ab30a619d4866e5ef51"
)

// preOOMPolicyHelperUnit is unit as the earlier installer rendered it by
// default: without its one OOMPolicy=continue line.
func preOOMPolicyHelperUnit(t *testing.T, unit string) string {
	t.Helper()
	if strings.Count(unit, "\nOOMPolicy=continue\n") != 1 || strings.Contains(unit, "MemoryMax=") {
		t.Fatal("not a default helper unit")
	}
	return strings.Replace(unit, "\nOOMPolicy=continue\n", "\n", 1)
}

func optInFixture() Plan {
	p := envelopeFixture()
	p.Config.HelperMemoryLimit = true
	return sealFixture(p)
}

func unitLines(unit string) []string { return strings.Split(strings.TrimSuffix(unit, "\n"), "\n") }

func TestHelperUnitRendersOOMPolicyContinueByDefault(t *testing.T) {
	forwarding := fixturePlan()
	forwarding.Config.ManagedIPv4Forwarding = true
	forwarding.Forwarding = &ForwardingPlan{Unit: networkUnit(forwarding)}
	policyOnly := fixturePlan()
	policyOnly.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 3 << 30}}
	policyOnly.Snapshot.MemoryTotalBytes = 8 << 30
	for _, tc := range []struct {
		name  string
		plan  Plan
		valid bool // a complete plan fixture: ValidatePlan must accept it
	}{
		{"minimal", sealFixture(fixturePlan()), true},
		{"forwarding", forwarding, false},
		{"policy-only", sealFixture(policyOnly), true},
		{"envelope", envelopeFixture(), true},
		{"m5", m5DeliveryUnitPlan(), false},
		{"publication", sealFixture(publicationPlanFixture(t)), true},
		{"recovery", sealFixture(recoveryInstallFixture()), true},
		{"retirement", retirementFixture(), true},
		{"opt-in", optInFixture(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.plan
			if tc.valid {
				if e := ValidatePlan(p); e != nil {
					t.Fatal(e)
				}
			}
			node, helper := renderUnits(p)
			section, policies, service := "", 0, false
			for _, line := range unitLines(helper) {
				if strings.HasPrefix(line, "[") {
					section = line
					continue
				}
				if k, v, _ := strings.Cut(line, "="); k == "OOMPolicy" {
					policies++
					service = section == "[Service]" && v == "continue"
				}
				if strings.HasPrefix(line, "KillMode=") {
					t.Fatal("helper unit sets KillMode")
				}
			}
			if policies != 1 || !service {
				t.Fatalf("helper unit needs exactly one [Service] OOMPolicy=continue:\n%s", helper)
			}
			// Only the helper unit hosts VMMs; the node and network units
			// keep the host default.
			for _, unit := range []string{node, networkUnit(p)} {
				if strings.Contains(unit, "OOMPolicy") {
					t.Fatalf("OOMPolicy outside the helper unit:\n%s", unit)
				}
			}
			if _, opted := helperMemoryLimit(p); opted != strings.Contains(helper, "\nMemoryMax=") {
				t.Fatal("MemoryMax rendered without the opt-in, or missing with it")
			}
		})
	}
}

// The rendering change invalidates every plan an earlier installer made by
// default, exactly as any other unit template change does: the re-rendered
// unit differs, so ValidatePlan (and so LoadPlan, service-apply's replay and
// the teardown planner) refuses the plan, and a completed install's
// earlier helper unit bytes no longer match a new plan's file record.
func TestOOMPolicyDefaultInvalidatesEarlierPlans(t *testing.T) {
	for _, tc := range []struct {
		name          string
		plan          Plan
		bytes, digest string
	}{
		{"legacy", sealFixture(fixturePlan()), preOOMPolicyLegacyPlanBytesSHA, preOOMPolicyLegacyPlanDigest},
		{"envelope", envelopeFixture(), preOOMPolicyEnvelopePlanBytesSHA, preOOMPolicyEnvelopePlanDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.plan
			earlier := p
			earlier.HelperUnit = preOOMPolicyHelperUnit(t, p.HelperUnit)
			// Those installers also rendered the node unit before INS-42.
			earlier.NodeUnit = preINS42NodeUnit(t, p.NodeUnit)
			earlier.Digest = planHash(earlier)
			raw, _ := json.Marshal(earlier)
			// Byte for byte the plan the earlier installer wrote.
			if hash(raw) != tc.bytes || earlier.Digest != tc.digest || hash([]byte(earlier.HelperUnit)) != preOOMPolicyHelperUnitSHA {
				t.Fatalf("not the earlier plan: bytes=%s digest=%s helperunit=%s", hash(raw), earlier.Digest, hash([]byte(earlier.HelperUnit)))
			}
			var decoded Plan
			if e := decode(raw, &decoded); e != nil {
				t.Fatal("earlier plan no longer decodes", e)
			}
			if e := ValidatePlan(decoded); e == nil || e.Error() != "unit template mismatch" {
				t.Fatal("earlier default plan not refused as a unit template change", e)
			}
			if p.Digest == earlier.Digest {
				t.Fatal("new default plan kept the earlier digest")
			}
			// Re-sealing (the teardown view's re-derivation) yields today's
			// plan, never the earlier unit bytes.
			if sealed := SealPlan(earlier); sealed.HelperUnit != p.HelperUnit || ValidatePlan(sealed) != nil {
				t.Fatal("re-sealed plan differs from the new rendering")
			}
			// Replay of a completed earlier install under a new plan: the
			// installed helper unit's record no longer matches.
			unit := record{Path: unitPath(helperUnitName), SHA256: hash([]byte(earlier.HelperUnit)), Mode: 0644, UID: 0}
			if validateFileRecord(p, unit) == nil {
				t.Fatal("earlier helper unit bytes accepted on replay of a new plan")
			}
			unit.SHA256 = hash([]byte(p.HelperUnit))
			if e := validateFileRecord(p, unit); e != nil {
				t.Fatal(e)
			}
		})
	}
}

// Opted-in plans (helper_memory_limit) already rendered OOMPolicy=continue
// and kept their exact bytes and digest. INS-42 later changed the node unit of
// every plan, opted-in ones included: with the pre-INS-42 node unit the plan is
// still byte for byte the one pinned here, and its helper unit is unchanged.
func TestOOMPolicyDefaultKeepsOptedInPlans(t *testing.T) {
	p := optInFixture()
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	earlier := p
	earlier.NodeUnit = preINS42NodeUnit(t, p.NodeUnit)
	earlier.Digest = planHash(earlier)
	raw, _ := json.Marshal(earlier)
	if hash(raw) != optInPlanBytesSHA || earlier.Digest != optInPlanDigest || hash([]byte(p.HelperUnit)) != optInHelperUnitSHA {
		t.Fatalf("opted-in plan changed: bytes=%s digest=%s helperunit=%s", hash(raw), earlier.Digest, hash([]byte(p.HelperUnit)))
	}
}
