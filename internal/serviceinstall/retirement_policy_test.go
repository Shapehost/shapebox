package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// Digests of the deterministic fixtures below, computed on c4215550 before
// the retirement-policy input existed. An install without the policy must
// keep every one of them. The default OOMPolicy=continue (INS-37, U4)
// changed the helper unit and so both plans' bytes and digests (their
// earlier values are the preOOMPolicy* constants in oom_policy_test.go);
// helper.json and the node unit kept theirs. The on-host rename (rename slice
// R8) changed the unit, path and account names in every fixture, so all values
// were re-measured with it. INS-42 replaced RestrictSUIDSGID=yes in the node
// unit with a comment, NoExecPaths=, ExecPaths= and BindReadOnlyPaths= for
// the agent, and so changed both plans' bytes and digests and both node units
// (their earlier values are the preINS42* constants in unit_openat2_test.go);
// the helper unit and helper.json kept theirs. INS-45 added ReadOnlyPaths=/run
// to the node unit, with the same effect (earlier values: the preINS45*
// constants in unit_run_readonly_test.go).
const (
	legacyPlanBytesSHA   = "ac577c10122ca6cd11bcda8fd866c2256044045a4d59c98f04110514a3bac299"
	legacyPlanDigest     = "7b111a357f5473a96e071e860d19c5a167bd386553e87e2ef8d2f70a2f501b0b"
	legacyHelperSHA      = "a22bc2f5dfdc586d2cb65c71afa177ab68874f354040579670e45f1428925873"
	legacyNodeUnitSHA    = "e3ea044da3d89ab766de7e4c4d1fd362c5f3e5068d32d6b22a96905be354b64d"
	envelopePlanBytesSHA = "7aa3f7d6e8a7554e68372b6f23853c4071824b7ecd7149c3f058973012324f86"
	envelopePlanDigest   = "fb407fea1f07c5124f4d2177f39c7895b30f4c0ad60a149742150603a9566bc5"
	envelopeHelperSHA    = "11b586b51193174ab5e75376abc64e42b18d336526a71f568326556861832cdd"
	envelopeNodeUnitSHA  = "6bb6ad6f07a5a09cbcc0fcd214bdc5765f9fd4dc078a22b9f26ef71ea75e8b99"
	helperUnitSHA        = "8fc1db9ab8861aefbfb75a7d0763445576dd293e5d8e8ef2fc241520a217998c"
)

func sealFixture(p Plan) Plan {
	at := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	p.CreatedAt, p.Snapshot.ObservedAt = at, at
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p
}

// envelopeFixture is the M5 install shape without the policy: runtime with
// a qualification reserve, smoke profile, resource envelope and policy.
func envelopeFixture() Plan {
	p := fixturePlan()
	p.Config.Runtime = &RuntimeConfig{TrustFile: "/etc/source/trust.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}}
	p.RuntimeTrust = &Pin{p.Config.Runtime.TrustFile, strings.Repeat("b", 64)}
	p.SmokeProfile = &Pin{"/etc/source/profile.json", strings.Repeat("c", 64)}
	p.Config.SmokeProfileFile = p.SmokeProfile.Path
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 3 << 30}}
	p.Config.ResourceEnvelope = true
	p.Snapshot.MemoryTotalBytes = 8 << 30
	p.AutomaticQualification = true
	return sealFixture(p)
}

func retirementFixture() Plan {
	p := envelopeFixture()
	p.Config.ResumeRetirementPolicy = &hostruntime.CheckpointResumeRetirementPolicy{Version: 2, HistoricalHelperSHA256: p.Agent.SHA256, HistoricalHelperPath: releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent", Contract: "current-qualified-helper-before-start-v1"}
	return sealFixture(p)
}

func TestRetirementPolicyAbsentKeepsInstallBytes(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		plan                      Plan
		planBytes, digest, helper string
		nodeUnit                  string
	}{
		{"legacy", sealFixture(fixturePlan()), legacyPlanBytesSHA, legacyPlanDigest, legacyHelperSHA, legacyNodeUnitSHA},
		{"envelope", envelopeFixture(), envelopePlanBytesSHA, envelopePlanDigest, envelopeHelperSHA, envelopeNodeUnitSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.plan
			if e := ValidatePlan(p); e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(p)
			hb := helperConfigBytes(p)
			if hash(raw) != tc.planBytes || p.Digest != tc.digest || hash(hb) != tc.helper || hash([]byte(p.NodeUnit)) != tc.nodeUnit || hash([]byte(p.HelperUnit)) != helperUnitSHA {
				t.Fatalf("install without policy changed: plan=%s digest=%s helper=%s node=%s helperunit=%s", hash(raw), p.Digest, hash(hb), hash([]byte(p.NodeUnit)), hash([]byte(p.HelperUnit)))
			}
			done, _ := json.Marshal(completion{Version: 1, PlanDigest: p.Digest})
			result, _ := json.Marshal(Result{Status: "SplitServicesRunning"})
			for _, b := range [][]byte{raw, hb, done, result} {
				if bytes.Contains(b, []byte("resume_retirement_policy")) {
					t.Fatal("absent policy serialized")
				}
			}
			// Earlier installs keep replaying whatever helper.json their
			// installer generated: no hash binding without the policy.
			if e := validateFileRecord(p, record{Path: configRoot + "/helper.json", SHA256: strings.Repeat("9", 64), Mode: 0600}); e != nil {
				t.Fatal("legacy helper.json replay newly bound", e)
			}
			if e := verifyRetirementReceipt(p, completion{}, "/nonexistent/helper.json"); e != nil {
				t.Fatal("legacy receipt refused", e)
			}
		})
	}
	// An existing plan file (no key) still decodes under the strict decoder.
	raw, _ := json.Marshal(envelopeFixture())
	var old Plan
	if e := decode(raw, &old); e != nil || old.Config.ResumeRetirementPolicy != nil || ValidatePlan(old) != nil {
		t.Fatal("existing plan no longer loads unchanged", e)
	}
}

func TestRetirementPolicyPlanApplyRoundTrip(t *testing.T) {
	p := retirementFixture()
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	base := envelopeFixture()
	if p.NodeUnit != base.NodeUnit || p.HelperUnit != base.HelperUnit || !reflect.DeepEqual(expectedInstalledFiles(p), expectedInstalledFiles(base)) {
		t.Fatal("policy changed units or installed file set")
	}
	if p.Digest == base.Digest {
		t.Fatal("policy not bound into plan digest")
	}
	// Plan-visible: in the config and in exactly one added action.
	if len(p.ProposedActions) != len(base.ProposedActions)+1 || !reflect.DeepEqual(p.ProposedActions[:len(base.ProposedActions)], base.ProposedActions) {
		t.Fatal("policy did not append exactly one action")
	}
	last := p.ProposedActions[len(p.ProposedActions)-1]
	for _, want := range []string{p.Agent.SHA256, installedAgentPath(p), "current-qualified-helper-before-start-v1"} {
		if !strings.Contains(last, want) {
			t.Fatal("action omits", want)
		}
	}
	// service-plan writes it; service-apply loads it back unchanged.
	path := filepath.Join(t.TempDir(), "plan.json")
	if e := WritePlan(path, p); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var loaded Plan
	if e = decode(raw, &loaded); e != nil {
		t.Fatal(e)
	}
	if e = ValidatePlan(loaded); e != nil || !reflect.DeepEqual(loaded.Config.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) || loaded.Digest != p.Digest {
		t.Fatal("plan round trip lost the policy", e)
	}
	// Tampering after the plan is written is caught by the digest.
	loaded.Config.ResumeRetirementPolicy.HistoricalHelperSHA256 = strings.Repeat("f", 64)
	if ValidatePlan(loaded) == nil {
		t.Fatal("tampered policy accepted")
	}

	// Apply writes this helper.json; the helper's own strict decoder takes it
	// and its version-2 preconditions hold.
	hb := helperConfigBytes(p)
	var helper localhelper.Config
	d := json.NewDecoder(bytes.NewReader(hb))
	d.DisallowUnknownFields()
	if e = d.Decode(&helper); e != nil {
		t.Fatal(e)
	}
	r := helper.ResumeRetirementPolicy
	if r == nil || *r != *p.Config.ResumeRetirementPolicy || !r.Valid() || helper.HistoricalRecovery != nil || helper.QualificationReserve == nil || helper.ResourcePolicy == nil || helper.RuntimeCapacity == nil || helper.RuntimeTrustFile == "" || helper.SmokeProfileFile == "" {
		t.Fatal("generated helper config fails the helper's v2 retirement preconditions")
	}
	// Receipt: read back from the written file, bound on replay.
	installed := filepath.Join(t.TempDir(), "helper.json")
	if e = os.WriteFile(installed, hb, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := readBackRetirementPolicy(p, installed)
	if e != nil || !reflect.DeepEqual(got, p.Config.ResumeRetirementPolicy) {
		t.Fatal("receipt read-back failed", e)
	}
	done := completion{Version: 1, PlanDigest: p.Digest, ResumeRetirementPolicy: got}
	b, _ := json.Marshal(done)
	var replayed completion
	if e = decode(b, &replayed); e != nil || verifyRetirementReceipt(p, replayed, installed) != nil {
		t.Fatal("receipt does not replay", e)
	}
	if e = validateFileRecord(p, record{Path: configRoot + "/helper.json", SHA256: hash(hb), Mode: 0600}); e != nil {
		t.Fatal(e)
	}

	// Drift: receipt without or with another policy, helper.json edited.
	other := *p.Config.ResumeRetirementPolicy
	other.HistoricalHelperSHA256 = strings.Repeat("f", 64)
	for _, bad := range []completion{{}, {ResumeRetirementPolicy: &other}} {
		if !errors.Is(verifyRetirementReceipt(p, bad, installed), ErrRecoveryRequired) {
			t.Fatal("receipt policy drift accepted")
		}
	}
	if !errors.Is(verifyRetirementReceipt(envelopeFixture(), done, installed), ErrRecoveryRequired) {
		t.Fatal("receipt policy accepted for a plan without one")
	}
	edited := bytes.Replace(hb, []byte(p.Agent.SHA256+`",`), []byte(strings.Repeat("f", 64)+`",`), 1)
	if bytes.Equal(edited, hb) {
		t.Fatal("fixture edit did not apply")
	}
	if e = os.WriteFile(installed, edited, 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(verifyRetirementReceipt(p, done, installed), ErrRecoveryRequired) {
		t.Fatal("hand-edited helper.json accepted on replay")
	}
	if validateFileRecord(p, record{Path: configRoot + "/helper.json", SHA256: hash(edited), Mode: 0600}) == nil {
		t.Fatal("helper.json hash drift accepted")
	}
	if e = os.WriteFile(installed, helperConfigBytes(envelopeFixture()), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readBackRetirementPolicy(p, installed); e == nil {
		t.Fatal("helper.json without the policy accepted at read-back")
	}
}

func TestRetirementPolicyInvalidRefusedBeforeHostChange(t *testing.T) {
	for name, mutate := range map[string]func(*Plan){
		"version-1": func(p *Plan) {
			r := p.Config.ResumeRetirementPolicy
			r.Version, r.HistoricalProvenanceSHA256, r.Contract = 1, strings.Repeat("e", 64), "prepare-ownership-before-start-v1"
		},
		"version-3":            func(p *Plan) { p.Config.ResumeRetirementPolicy.Version = 3 },
		"other-helper-sha":     func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalHelperSHA256 = strings.Repeat("f", 64) },
		"uppercase-helper-sha": func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalHelperSHA256 = strings.Repeat("A", 64) },
		"source-path":          func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalHelperPath = p.Agent.Path },
		"other-release-path": func(p *Plan) {
			p.Config.ResumeRetirementPolicy.HistoricalHelperPath = releaseRoot + "/releases/" + strings.Repeat("f", 64) + "/node-agent"
		},
		"unclean-path": func(p *Plan) {
			p.Config.ResumeRetirementPolicy.HistoricalHelperPath = releaseRoot + "/releases/../releases/" + p.Agent.SHA256 + "/node-agent"
		},
		"relative-path":  func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalHelperPath = "node-agent" },
		"provenance-set": func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalProvenanceSHA256 = strings.Repeat("e", 64) },
		"contract":       func(p *Plan) { p.Config.ResumeRetirementPolicy.Contract = "prepare-ownership-before-start-v1" },
		"empty-contract": func(p *Plan) { p.Config.ResumeRetirementPolicy.Contract = "" },
		"no-envelope":    func(p *Plan) { p.Config.ResourceEnvelope = false },
		"no-reserve":     func(p *Plan) { p.Config.Runtime.QualificationReserve = nil; p.AutomaticQualification = false },
		"no-runtime-or-envelope": func(p *Plan) {
			p.Config.Runtime, p.RuntimeTrust, p.Config.ResourceEnvelope, p.Config.ResourcePolicy = nil, nil, false, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := retirementFixture()
			mutate(&p)
			p = sealFixture(p)
			err := ValidatePlan(p)
			if err == nil {
				t.Fatal("invalid retirement policy accepted")
			}
			// service-plan never writes it.
			out := filepath.Join(t.TempDir(), "plan.json")
			if WritePlan(out, p) == nil {
				t.Fatal("invalid plan written")
			}
			if _, e := os.Lstat(out); !os.IsNotExist(e) {
				t.Fatal("refused plan left a file")
			}
			// service-apply refuses before any host observation or write.
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				return
			}
			if _, e := Apply(context.Background(), p); e == nil || e.Error() != err.Error() {
				t.Fatal("apply did not refuse at plan validation", e)
			}
			if _, e := os.Lstat(p.Config.Installer.DataDir); !os.IsNotExist(e) {
				t.Fatal("apply touched the host", e)
			}
		})
	}
}
