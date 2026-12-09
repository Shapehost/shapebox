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
// values TestRetirementPolicyAbsentKeepsInstallBytes pinned until then).
const (
	preOOMPolicyLegacyPlanBytesSHA   = "f86def28768f4d8e0207d65daa5628bda50dcdfe6f45190fa86533e944d64972"
	preOOMPolicyLegacyPlanDigest     = "8d2e58da1a83211936067374a62af6115cf01192cda26b95f7cf69b9f99dcdfb"
	preOOMPolicyEnvelopePlanBytesSHA = "3219a22b7d1ebb6e15b68a143b1bde540fb0f5a11d23247b4b7d20a2a7d73433"
	preOOMPolicyEnvelopePlanDigest   = "0d166f06ff858bf2c751c00338fd7f743aa9b567d443fdef2b4f1d4afd21e73e"
	preOOMPolicyHelperUnitSHA        = "ec022325038088500c26409f91809820b6dd8fcacd23331ee3c6fed28d455ac3"

	// The helper_memory_limit opt-in already rendered OOMPolicy=continue.
	optInPlanBytesSHA  = "5edc669f3b1ae468d25a6a84cf096582ba8bf958ca963b171111e0b7bcc80e78"
	optInPlanDigest    = "8a5c3994d690b9c3952734ab28e3967e56923a693bb5e4e1c04bb663a3c24f31"
	optInHelperUnitSHA = "4d76e9de361d68677b3287e8351b80166e566ff8d7c0f1fe76f889c0692c1e2a"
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
// and keep their exact bytes and digest.
func TestOOMPolicyDefaultKeepsOptedInPlans(t *testing.T) {
	p := optInFixture()
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(p)
	if hash(raw) != optInPlanBytesSHA || p.Digest != optInPlanDigest || hash([]byte(p.HelperUnit)) != optInHelperUnitSHA {
		t.Fatalf("opted-in plan changed: bytes=%s digest=%s helperunit=%s", hash(raw), p.Digest, hash([]byte(p.HelperUnit)))
	}
}
