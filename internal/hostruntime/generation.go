package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
)

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// HostGeneration binds a smoke to the execution environment. It is not a
// migration compatibility guarantee, a capacity reservation, or a Ready grant.
type HostGeneration struct {
	Version           int    `json:"version"`
	BootID            string `json:"boot_id"`
	MachineIDHash     string `json:"machine_id_hash"`
	Architecture      string `json:"architecture"`
	Kernel            string `json:"kernel"`
	CPUIdentitySHA256 string `json:"cpu_identity_sha256"`
	HelperSHA256      string `json:"helper_sha256"`
	ProfileSHA256     string `json:"profile_sha256"`
	WorkspaceDevice   uint64 `json:"workspace_device"`
	WorkspaceInode    uint64 `json:"workspace_inode"`
	FilesystemType    int64  `json:"filesystem_type"`
}

func (g HostGeneration) valid() bool {
	return g.Version == 1 && bootIDPattern.MatchString(g.BootID) && digestPattern.MatchString(g.MachineIDHash) && g.Architecture != "" && len(g.Architecture) <= 32 && g.Kernel != "" && len(g.Kernel) <= 512 && digestPattern.MatchString(g.CPUIdentitySHA256) && digestPattern.MatchString(g.HelperSHA256) && digestPattern.MatchString(g.ProfileSHA256) && g.WorkspaceInode != 0 && g.FilesystemType != 0
}
func (g HostGeneration) hash() string {
	b, _ := json.Marshal(g)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
