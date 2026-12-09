package serviceinstall

import (
	"encoding/json"
	"errors"
	"reflect"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The only resume-retirement policy the split installer writes: version 2,
// whose historical helper is the node-agent this installation pins, at its
// content-addressed release path. Version 1 needs an administrative
// provenance attestation and historical recovery binding, which this
// installer never generates, so it is refused rather than passed through.

func installedAgentPath(p Plan) string {
	return releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"
}

// validateRetirementPolicy mirrors the helper's own load-time refusals for a
// version-2 policy (localhelper validateConfig) and adds the installer's
// binding to the pinned agent, so an invalid value is refused by service-plan,
// by LoadPlan and by Apply before any host change.
func validateRetirementPolicy(p Plan) error {
	r := p.Config.ResumeRetirementPolicy
	if r == nil {
		return nil
	}
	// Valid fixes the version-2 contract and the empty historical provenance.
	if r.Version != 2 || !r.Valid() {
		return errors.New("installer writes only a valid version-2 resume retirement policy")
	}
	if r.HistoricalHelperSHA256 != p.Agent.SHA256 || r.HistoricalHelperPath != installedAgentPath(p) {
		return errors.New("resume retirement policy must name the installed node-agent and its release path")
	}
	if !p.Config.ResourceEnvelope || p.Config.ResourcePolicy == nil {
		return errors.New("resume retirement policy requires the resource envelope")
	}
	if p.Config.Runtime == nil || p.Config.Runtime.QualificationReserve == nil || p.SmokeProfile == nil || p.RuntimeTrust == nil {
		return errors.New("resume retirement policy requires runtime trust, capacity, qualification reserve and smoke profile")
	}
	return nil
}

func helperConfigBytes(p Plan) []byte {
	b, _ := json.MarshalIndent(generatedHelperConfig(p), "", "  ")
	return b
}

// readBackRetirementPolicy reads the policy from the installed helper.json
// exactly as written; the receipt records what the helper will load, not the
// plan's intent.
func readBackRetirementPolicy(p Plan, path string) (*hostruntime.CheckpointResumeRetirementPolicy, error) {
	b, e := protected.ReadSecret(path)
	if e != nil {
		return nil, e
	}
	var cfg struct {
		Policy *hostruntime.CheckpointResumeRetirementPolicy `json:"resume_retirement_policy"`
	}
	if e = json.Unmarshal(b, &cfg); e != nil || !reflect.DeepEqual(cfg.Policy, p.Config.ResumeRetirementPolicy) {
		return nil, errors.New("installed helper resume retirement policy differs from plan")
	}
	return cfg.Policy, nil
}

// verifyRetirementReceipt binds a replayed receipt to the plan: the recorded
// policy equals the planned one (both absent for installs without it), and
// with a policy the installed helper.json still carries it.
func verifyRetirementReceipt(p Plan, done completion, helperPath string) error {
	if !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) {
		return ErrRecoveryRequired
	}
	if p.Config.ResumeRetirementPolicy == nil {
		return nil
	}
	if _, e := readBackRetirementPolicy(p, helperPath); e != nil {
		return ErrRecoveryRequired
	}
	return nil
}
