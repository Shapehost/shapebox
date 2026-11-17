package localhelper

import (
	"bytes"
	"encoding/json"
	"errors"
	protected "github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/resourcepolicy"
	"io"
	"os"
	"path/filepath"
)

type Config struct {
	OrdinaryResumeRecoveryPolicy *hostruntime.OrdinaryResumeRecoveryPolicy     `json:"ordinary_resume_recovery_policy,omitempty"`
	HistoricalRecovery           *hostruntime.RetainedRecoveryBinding          `json:"historical_recovery,omitempty"`
	ResumeRetirementPolicy       *hostruntime.CheckpointResumeRetirementPolicy `json:"resume_retirement_policy,omitempty"`
	ResourcePolicy               *resourcepolicy.Policy                        `json:"resource_policy,omitempty"`
	QualificationReserve         *hostruntime.QualificationReserve             `json:"qualification_reserve,omitempty"`
	RuntimeCapacity              *hostruntime.FleetLimits                      `json:"runtime_capacity,omitempty"`
	RuntimeTrustFile             string                                        `json:"runtime_trust_file,omitempty"`
	SmokeProfileFile             string                                        `json:"smoke_profile_file,omitempty"`
	SocketPath                   string                                        `json:"socket_path"`
	AllowedUID                   *uint32                                       `json:"allowed_uid"`
	SocketGID                    uint32                                        `json:"socket_gid"`
	PreflightConfigFile          string                                        `json:"preflight_config_file"`
}

func LoadConfig(path string) (Config, error) {
	var c Config
	if err := trustedPath(path, false); err != nil {
		return c, err
	}
	b, err := protected.ReadSecret(path)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return c, errors.New("trailing helper configuration")
	}
	return c, validateConfig(c)
}
func validateConfig(c Config) error {
	if c.OrdinaryResumeRecoveryPolicy != nil && (!c.OrdinaryResumeRecoveryPolicy.Valid() || c.RuntimeCapacity == nil || c.RuntimeTrustFile == "" || c.SmokeProfileFile == "") {
		return errors.New("ordinary recovery requires trusted provenance and initialized fleet")
	}

	if c.HistoricalRecovery != nil && (!c.HistoricalRecovery.Valid() || (c.ResumeRetirementPolicy == nil && c.OrdinaryResumeRecoveryPolicy == nil) || c.RuntimeCapacity == nil || c.RuntimeTrustFile == "" || c.SmokeProfileFile == "") {
		return errors.New("historical recovery requires exact retained binding, trust and provenance policy")
	}
	if c.ResumeRetirementPolicy != nil && c.ResumeRetirementPolicy.Version == 2 && (c.HistoricalRecovery != nil || c.QualificationReserve == nil || c.ResourcePolicy == nil) {
		return errors.New("current retirement requires an initialized qualification lane and resource policy")
	}
	if c.ResumeRetirementPolicy != nil && (!c.ResumeRetirementPolicy.Valid() || c.RuntimeCapacity == nil || c.RuntimeTrustFile == "" || c.SmokeProfileFile == "") {
		return errors.New("resume retirement requires trusted provenance and initialized fleet")
	}
	if c.ResourcePolicy != nil && (c.ResourcePolicy.ValidateStructure() != nil || c.RuntimeCapacity == nil || !c.RuntimeCapacity.Valid() || c.RuntimeTrustFile == "" || c.SmokeProfileFile == "") {
		return errors.New("resource envelope requires explicit policy and initialized fleet")
	}
	if c.QualificationReserve != nil && (!c.QualificationReserve.Valid() || c.RuntimeCapacity == nil) {
		return errors.New("qualification reserve requires fixed dedicated budget and fleet capacity")
	}
	if c.RuntimeCapacity != nil && (!c.RuntimeCapacity.Valid() || c.RuntimeTrustFile == "") {
		return errors.New("runtime capacity requires valid limits and runtime trust")
	}
	if c.AllowedUID == nil {
		return errors.New("allowed_uid must be explicitly configured")
	}
	if !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath || len(c.SocketPath) > 100 {
		return errors.New("invalid socket path")
	}
	if err := trustedPath(filepath.Dir(c.SocketPath), true); err != nil {
		return err
	}
	parent, err := os.Lstat(filepath.Dir(c.SocketPath))
	if err != nil {
		return err
	}
	if parent.Mode().Perm() != 0700 && parent.Mode().Perm() != 0750 {
		return errors.New("socket parent must have mode 0700 or 0750")
	}
	if c.RuntimeTrustFile != "" {
		if c.SmokeProfileFile == "" {
			return errors.New("runtime trust requires pinned smoke profile")
		}
		if err := trustedPath(c.RuntimeTrustFile, false); err != nil {
			return err
		}
	}
	if c.SmokeProfileFile != "" {
		if err := trustedPath(c.SmokeProfileFile, false); err != nil {
			return err
		}
	}
	return trustedPath(c.PreflightConfigFile, false)
}
func trustedPath(path string, directory bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("trusted path must be clean and absolute")
	}
	for current := path; ; current = filepath.Dir(current) {
		st, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 || !ownedByRoot(st) {
			return errors.New("path must be root-owned without symlinks or writable ancestors")
		}
		if current != path || directory {
			if !st.IsDir() {
				return errors.New("expected directory")
			}
		} else if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return errors.New("configuration must be private regular file")
		}
		if current == "/" {
			break
		}
	}
	return nil
}
