package hostruntime_test

import (
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// Links the real installer.PreflightPolicyDigest into the in-package tests
// (see PreflightPolicyDigestForTest). The config is the W4 install's shape.
func init() {
	hostruntime.PreflightPolicyDigestForTest = func(pinned, helper string) (string, error) {
		c := installer.Config{DataDir: "/var/lib/agents-cloud/m5-desktop-runtime", Artifacts: []installer.Artifact{{Kind: "node-agent", Path: installer.SelfNodeAgentPath(pinned), SHA256: pinned}}, MinMemoryBytes: 1 << 30, MinDiskBytes: 4 << 30, NodeConfigFile: "/etc/agents-cloud-services/node.json"}
		s := installer.Snapshot{Status: "PreflightPassed", ClockSynchronized: true, Systemd: true, KVMAccessible: true, CPUVirtualization: true, Filesystem: "xfs", MachineIDHash: strings.Repeat("7", 64), MountID: "62", DataDevice: 1793, DataInode: 128, DataDir: c.DataDir, MemoryAvailableBytes: 8 << 30, DiskAvailableBytes: 64 << 30, CgroupControllers: []string{"cpu", "memory", "pids"}, OSID: "ubuntu", OSVersion: "24.04", Architecture: "amd64", Kernel: "6.8.0-88-generic", Artifacts: []installer.ArtifactObservation{{Kind: "node-agent", Path: c.Artifacts[0].Path, SHA256: pinned, SizeBytes: 1}}}
		return installer.PreflightPolicyDigest(c, s, helper)
	}
}
