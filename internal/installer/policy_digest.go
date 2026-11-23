package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

// PreflightPolicyVersion is the preimage version of PreflightPolicyDigest.
// Version 1 hashed every artifact pin literally. Version 2 hashes a node-agent
// pin that is exactly the running helper's own release as a fixed self marker
// (docs/m5-transition-preflight-digest.md). The version is part of the
// preimage, so a version 1 and a version 2 digest never compare equal.
const PreflightPolicyVersion = 2

// ServiceReleaseRoot is the split-service installation's content-addressed
// release directory. The helper and the node agent run the same binary from
// ServiceReleaseRoot/<sha256>/node-agent (serviceinstall, and the node process
// binding in hostruntime's resource envelope).
const ServiceReleaseRoot = "/opt/agents-cloud-services/releases"

// SelfNodeAgentPath is the only path a self pin may name for a running helper
// whose executable digest is helperSHA256.
func SelfNodeAgentPath(helperSHA256 string) string {
	return ServiceReleaseRoot + "/" + helperSHA256 + "/node-agent"
}

// Preimage spellings of the node-agent pin. A literal pin's path is a clean
// absolute path and its digest is lowercase hex (normalize), so neither can be
// spelled "self".
const (
	preflightNodeAgentSelf    = "self"
	preflightNodeAgentLiteral = "literal"
	preflightNodeAgentNone    = "none"
)

var (
	errPreflightHelperDigest  = errors.New("preflight policy requires the running helper digest")
	errPreflightNodeAgentPins = errors.New("preflight policy requires at most one node-agent artifact")
	errPreflightSelfObserved  = errors.New("self node-agent pin was not observed exactly")
)

// PreflightPolicyDigest binds configuration and stable host identity, not
// fluctuating available capacity or observation timestamps. Fresh Observe
// checks enforce the configured floors.
//
// The node-agent artifact is bound relative to the running helper, whose
// executable digest is runningHelperSHA256 (the generation's HelperSHA256).
// It is the self pin, hashed as a fixed marker, only when all of these hold:
//   - runningHelperSHA256 is a lowercase hex SHA-256 (otherwise: error);
//   - the config has exactly one artifact of kind "node-agent" (more than one:
//     error; none: nothing to mark);
//   - its sha256 is byte-equal to runningHelperSHA256 and its path is
//     byte-equal to SelfNodeAgentPath(runningHelperSHA256), with no cleaning,
//     case folding or symlink resolution;
//   - the snapshot holds exactly one node-agent observation, with that path and
//     that digest. Observe produces it only after hashing a regular file with
//     no symlink in any path component (safePath); a self-spelled pin without
//     that observation is an error, never a literal.
//
// Every other node-agent pin (stale, foreign, another release root, another
// digest) is hashed literally, so it still changes the digest. The running
// helper itself stays visible as HostGeneration.HelperSHA256; this digest
// never hides which helper runs, only that the pin names it.
func PreflightPolicyDigest(c Config, s Snapshot, runningHelperSHA256 string) (string, error) {
	if !validDigest(runningHelperSHA256) {
		return "", errPreflightHelperDigest
	}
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
	config, nodeAgent, err := selfRelativeConfig(c, s, runningHelperSHA256)
	if err != nil {
		return "", err
	}
	policy := struct {
		Version       int      `json:"version"`
		NodeAgent     string   `json:"node_agent"`
		Config        Config   `json:"config"`
		MachineIDHash string   `json:"machine_id_hash"`
		OSID          string   `json:"os_id"`
		OSVersion     string   `json:"os_version"`
		Architecture  string   `json:"architecture"`
		Kernel        string   `json:"kernel"`
		Filesystem    string   `json:"filesystem"`
		MountID       string   `json:"mount_id"`
		DataDevice    uint64   `json:"data_device"`
		DataInode     uint64   `json:"data_inode"`
		Controllers   []string `json:"controllers"`
	}{PreflightPolicyVersion, nodeAgent, config, s.MachineIDHash, s.OSID, s.OSVersion, s.Architecture, s.Kernel, s.Filesystem, s.MountID, s.DataDevice, s.DataInode, controllers}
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

// selfRelativeConfig returns a copy of c whose self node-agent pin (if any) is
// replaced by the marker, and the pin's preimage spelling. c is not modified.
func selfRelativeConfig(c Config, s Snapshot, helper string) (Config, string, error) {
	index := -1
	for i, a := range c.Artifacts {
		if a.Kind != "node-agent" {
			continue
		}
		if index >= 0 {
			return Config{}, "", errPreflightNodeAgentPins
		}
		index = i
	}
	if index < 0 {
		return c, preflightNodeAgentNone, nil
	}
	pin := c.Artifacts[index]
	if pin.SHA256 != helper || pin.Path != SelfNodeAgentPath(helper) {
		return c, preflightNodeAgentLiteral, nil
	}
	observed := 0
	for _, o := range s.Artifacts {
		if o.Kind != "node-agent" {
			continue
		}
		observed++
		if o.Path != pin.Path || o.SHA256 != helper {
			return Config{}, "", errPreflightSelfObserved
		}
	}
	if observed != 1 {
		return Config{}, "", errPreflightSelfObserved
	}
	c.Artifacts = append([]Artifact(nil), c.Artifacts...)
	c.Artifacts[index] = Artifact{Kind: "node-agent", Path: preflightNodeAgentSelf, SHA256: preflightNodeAgentSelf}
	return c, preflightNodeAgentSelf, nil
}
