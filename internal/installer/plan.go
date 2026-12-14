package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	protected "github.com/shapehost/shapebox/internal/config"
)

const PlanVersion = 1
const maxPlanBytes = 16384

type Plan struct {
	Version         int       `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	Config          Config    `json:"config"`
	ConfigDigest    string    `json:"config_sha256"`
	Snapshot        Snapshot  `json:"snapshot"`
	ProposedChanges []string  `json:"proposed_changes"`
	ApplyStatus     string    `json:"apply_status"`
	Digest          string    `json:"plan_sha256"`
}

func hashJSON(value any) (string, error) {
	b, e := json.Marshal(value)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
func BuildPlan(c Config, s Snapshot) (Plan, error) {
	c, err := normalize(c)
	if err != nil {
		return Plan{}, err
	}
	if s.Status != "Blocked" && s.Status != "NeedsReboot" && s.Status != "PreflightPassed" {
		return Plan{}, errors.New("invalid preflight status")
	}
	if s.DataDir != c.DataDir || s.ObservedAt.IsZero() {
		return Plan{}, errors.New("snapshot configuration/time mismatch")
	}
	if s.MachineIDHash != "" && !validDigest(s.MachineIDHash) {
		return Plan{}, errors.New("invalid machine identity hash")
	}
	if !validHostIdentity(s) {
		return Plan{}, errors.New("invalid boot or filesystem identity")
	}
	if s.Status == "PreflightPassed" {
		if !s.PreflightPassed() {
			return Plan{}, errors.New("passed snapshot contradicts reboot or blocking evidence")
		}
		if !validDigest(s.MachineIDHash) || s.MountID == "" || s.DataInode == 0 || len(s.Artifacts) != len(c.Artifacts) {
			return Plan{}, errors.New("incomplete passed snapshot")
		}
		found := map[string]bool{}
		for _, observed := range s.Artifacts {
			for _, requested := range c.Artifacts {
				if observed.Kind == requested.Kind && observed.Path == requested.Path && observed.SHA256 == requested.SHA256 && observed.SizeBytes >= 0 {
					found[requested.Kind] = true
				}
			}
		}
		if len(found) != len(c.Artifacts) {
			return Plan{}, errors.New("artifact observation mismatch")
		}
	}
	digest, err := hashJSON(c)
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Version: PlanVersion, CreatedAt: time.Now().UTC(), Config: c, ConfigDigest: digest, Snapshot: s, ApplyStatus: "apply_not_implemented", ProposedChanges: []string{"Review unmet preflight gates before preparing any host changes.", "Future apply must revalidate host identity, mount/device/inode, configuration and pinned artifact hashes.", "No installation, service, storage, firewall or enrollment changes are executed by this plan."}}
	p.Digest, err = planDigest(p)
	return p, err
}
func planDigest(p Plan) (string, error) { p.Digest = ""; return hashJSON(p) }
func validatePlan(p Plan) error {
	if p.Version != PlanVersion || p.ApplyStatus != "apply_not_implemented" || p.CreatedAt.IsZero() {
		return errors.New("unsupported plan")
	}
	normalized, err := normalize(p.Config)
	if err != nil {
		return err
	}
	digest, err := hashJSON(normalized)
	if err != nil || digest != p.ConfigDigest {
		return errors.New("plan configuration digest mismatch")
	}
	if _, err = BuildPlan(p.Config, p.Snapshot); err != nil {
		return err
	}
	digest, err = planDigest(p)
	if err != nil || !validDigest(p.Digest) || digest != p.Digest {
		return errors.New("plan digest mismatch")
	}
	return nil
}

// The digest detects accidental edits; it is not a signature or authorization.
// A future apply must independently re-observe the host and authorize changes.
func WritePlan(path string, p Plan) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute clean plan path required")
	}
	if err := validatePlan(p); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > maxPlanBytes {
		return errors.New("plan exceeds bound")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = parent.Sync()
	closeErr = parent.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func ReadPlan(path string) (Plan, error) {
	var p Plan
	b, err := protected.ReadSecret(path)
	if err != nil {
		return p, err
	}
	if len(b) > maxPlanBytes {
		return p, errors.New("plan exceeds bound")
	}
	if err = decodeStrict(b, &p); err != nil {
		return p, err
	}
	return p, validatePlan(p)
}
