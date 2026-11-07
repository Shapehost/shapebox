package localhelper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/installer"
	"sort"
)

// Bind configuration and stable identity, not fluctuating available capacity or
// observation timestamps. Fresh Observe checks enforce the configured floors.
func preflightPolicy(c installer.Config, s installer.Snapshot) (string, error) {
	if s.Status != "PreflightPassed" || s.RebootRequired || !s.ClockSynchronized || !s.Systemd || !s.KVMAccessible || !s.CPUVirtualization || s.Filesystem != "xfs" || s.MachineIDHash == "" || s.MountID == "" || s.DataInode == 0 || s.DataDir != c.DataDir || s.MemoryAvailableBytes < c.MinMemoryBytes || s.DiskAvailableBytes < c.MinDiskBytes {
		return "", errors.New("mandatory preflight not passed")
	}
	for _, f := range s.Findings {
		if f.Status == "Blocked" || f.Status == "NeedsReboot" {
			return "", errors.New("preflight finding blocks qualification")
		}
	}
	controllers := append([]string(nil), s.CgroupControllers...)
	sort.Strings(controllers)
	found := map[string]bool{}
	for _, v := range controllers {
		found[v] = true
	}
	if !found["cpu"] || !found["memory"] || !found["pids"] {
		return "", errors.New("required controllers missing")
	}
	policy := struct {
		Version       int              `json:"version"`
		Config        installer.Config `json:"config"`
		MachineIDHash string           `json:"machine_id_hash"`
		OSID          string           `json:"os_id"`
		OSVersion     string           `json:"os_version"`
		Architecture  string           `json:"architecture"`
		Kernel        string           `json:"kernel"`
		Filesystem    string           `json:"filesystem"`
		MountID       string           `json:"mount_id"`
		DataDevice    uint64           `json:"data_device"`
		DataInode     uint64           `json:"data_inode"`
		Controllers   []string         `json:"controllers"`
	}{1, c, s.MachineIDHash, s.OSID, s.OSVersion, s.Architecture, s.Kernel, s.Filesystem, s.MountID, s.DataDevice, s.DataInode, controllers}
	if s.OSID != "ubuntu" || s.OSVersion != "24.04" || s.Architecture != "amd64" || s.Kernel == "" {
		return "", errors.New("unsupported qualification platform")
	}
	b, e := json.Marshal(policy)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
