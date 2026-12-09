package hostruntime

import "github.com/shapehost/shapebox/internal/hoststack"

// HostStackOf derives the CKP-22 host stack from a validated generation
// observation. Every field is one a RAM checkpoint binds through
// checkpoint.Compatibility: Architecture, HostID (= MachineIDHash), HostKernel
// (= Kernel), CPUFingerprintSHA256 (= CPUIdentitySHA256, the same cpuIdentity
// digest, which includes each processor's microcode revision) and the
// Firecracker/jailer versions, which the pinned and verified artifact hashes
// determine. The boot ID, helper, profile, workspace and cgroup are left out:
// they are not package-level host stack.
func HostStackOf(g HostGeneration) (hoststack.Stack, bool) {
	if g.Artifacts == nil {
		return hoststack.Stack{}, false
	}
	s := hoststack.Stack{Version: 1, Architecture: g.Architecture, HostIDSHA256: g.MachineIDHash, Kernel: g.Kernel, CPUFingerprintSHA256: g.CPUIdentitySHA256, FirecrackerSHA256: g.Artifacts.Firecracker, JailerSHA256: g.Artifacts.Jailer}
	return s, s.Valid()
}
