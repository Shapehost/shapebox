package localhelper

import (
	"bytes"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type RebootRecoveryConfig struct {
	StateDirectoryBootID         string                     `json:"state_directory_boot_id,omitempty"`
	StateDirectoryFilesystemUUID string                     `json:"state_directory_filesystem_uuid,omitempty"`
	StateDirectoryIdentity       hostruntime.ObjectIdentity `json:"state_directory_identity"`
	StateDirectory               string                     `json:"state_directory"`
	AllowedParents               []string                   `json:"allowed_parents"`
}

type Config struct {
	RebootRecovery               *RebootRecoveryConfig                         `json:"reboot_recovery,omitempty"`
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
func validateConfig(c Config) error { return bindLiveRecoveryState(&c) }

// Resolve the protected config once per helper boot. All later admissions,
// including alias refusals, must compare the live device. Never rewrite the
// stored binding or mutate configuration shared with another caller.
func bindLiveRecoveryState(c *Config) error {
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
	if c.RebootRecovery != nil {
		if c.RuntimeTrustFile == "" || c.SmokeProfileFile == "" || len(c.RebootRecovery.AllowedParents) == 0 || len(c.RebootRecovery.AllowedParents) > 16 {
			return errors.New("reboot recovery requires configured trust and bounded parents")
		}
		if e := trustedPath(c.RebootRecovery.StateDirectory, true); e != nil {
			return e
		}
		info, e := os.Stat(c.RebootRecovery.StateDirectory)
		if e != nil || info.Mode().Perm() != 0700 {
			return errors.New("reboot state must be private")
		}
		identity, e := hostruntime.RecoveryRegistryIdentity(c.RebootRecovery.StateDirectory)
		r := c.RebootRecovery
		stamp := fsidentity.Stamp{BootID: r.StateDirectoryBootID, FilesystemUUID: r.StateDirectoryFilesystemUUID}
		if e != nil || !r.StateDirectoryIdentity.Valid() || identity.Inode != r.StateDirectoryIdentity.Inode || !stamp.MatchesPath(r.StateDirectory, r.StateDirectoryIdentity.Device, identity.Device, identity.Inode) {
			return errors.New("recovery registry identity changed")
		}
		resolved := *r
		resolved.StateDirectoryIdentity = identity
		c.RebootRecovery = &resolved
		seen := map[string]bool{}
		directories := []os.FileInfo{info}
		for i, parent := range c.RebootRecovery.AllowedParents {
			if parent == "/" || seen[parent] || parent == c.RebootRecovery.StateDirectory || strings.HasPrefix(c.RebootRecovery.StateDirectory, parent+"/") || strings.HasPrefix(parent, c.RebootRecovery.StateDirectory+"/") {
				return errors.New("invalid recovery parent")
			}
			for _, other := range c.RebootRecovery.AllowedParents[:i] {
				if strings.HasPrefix(parent, other+"/") || strings.HasPrefix(other, parent+"/") {
					return errors.New("overlapping recovery parents")
				}
			}
			seen[parent] = true
			if e := trustedPath(parent, true); e != nil {
				return e
			}
			parentInfo, e := os.Stat(parent)
			if e != nil {
				return e
			}
			if !recoveryDirectoryDistinct(directories, parentInfo) {
				return errors.New("aliased recovery directories")
			}
			directories = append(directories, parentInfo)
		}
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

func recoveryDirectoryDistinct(existing []os.FileInfo, candidate os.FileInfo) bool {
	for _, previous := range existing {
		if os.SameFile(previous, candidate) {
			return false
		}
	}
	return true
}
