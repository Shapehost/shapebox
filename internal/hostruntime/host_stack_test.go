package hostruntime

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hoststack"
)

func TestHostStackOfUsesTheCheckpointBoundFields(t *testing.T) {
	g := HostGeneration{Artifacts: &RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("c", 64), Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}, Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "6.8.0 #1", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
	s, ok := HostStackOf(g)
	want := hoststack.Stack{Version: 1, Architecture: "amd64", HostIDSHA256: g.MachineIDHash, Kernel: g.Kernel, CPUFingerprintSHA256: g.CPUIdentitySHA256, FirecrackerSHA256: g.Artifacts.Firecracker, JailerSHA256: g.Artifacts.Jailer}
	if !ok || s != want {
		t.Fatal("host stack", s, ok)
	}
	// Boot, helper, profile, workspace and guest artifacts are not host
	// stack: a reboot or a release changes them through their own contracts.
	other := g
	a := *g.Artifacts
	a.Helper, a.Kernel, a.RootFS = strings.Repeat("6", 64), strings.Repeat("7", 64), strings.Repeat("8", 64)
	other.Artifacts = &a
	other.BootID, other.HelperSHA256, other.ProfileSHA256, other.WorkspaceInode = "11111111-89ab-cdef-0123-456789abcdef", a.Helper, strings.Repeat("9", 64), 5
	if s2, _ := HostStackOf(other); s2.SHA256() != s.SHA256() {
		t.Fatal("non-stack field changed the stack")
	}
	other = g
	other.Kernel = "6.9.0 #1"
	if s2, _ := HostStackOf(other); s2.SHA256() == s.SHA256() {
		t.Fatal("kernel change not observed")
	}
	other = g
	other.CPUIdentitySHA256 = strings.Repeat("e", 64) // e.g. a late-loaded microcode revision
	if s2, _ := HostStackOf(other); s2.SHA256() == s.SHA256() {
		t.Fatal("CPU identity change not observed")
	}
	other = g
	other.Artifacts = nil
	if _, ok = HostStackOf(other); ok {
		t.Fatal("generation without artifacts produced a stack")
	}
	other = g
	other.Kernel = ""
	if _, ok = HostStackOf(other); ok {
		t.Fatal("invalid stack reported valid")
	}
}
