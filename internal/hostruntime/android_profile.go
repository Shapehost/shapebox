package hostruntime

import (
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"path/filepath"
)

const AndroidKernelSHA256 = "19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f"

// AndroidBootProfile selects fixed, qualified-candidate boot semantics. It binds
// exact disk artifacts and guest capability configuration; it is not itself a
// qualification result and never accepts caller-provided kernel arguments.
type AndroidBootProfile struct {
	Version            int    `json:"version"`
	GuestProfileSHA256 string `json:"guest_profile_sha256"`
	KernelSHA256       string `json:"kernel_sha256"`
	RootFSSHA256       string `json:"rootfs_sha256"`
	DataDiskSHA256     string `json:"data_disk_sha256"`
}

func AndroidRuntimeShape() runtimeprofile.Shape {
	return runtimeprofile.Shape{Version: 1, VCPUs: 2, MemoryMiB: 4096, OverheadMiB: 2048, DiskMiB: 12288, SnapshotMiB: 12288, PidsMax: 2048}
}
func AndroidGuestProfileSHA256() string {
	return (guestprotocol.AndroidProfile{Version: 1, ImageID: androidruntime.ImageID, Container: androidruntime.Container, RootDevice: androidruntime.RootDevice, DataDevice: androidruntime.DataDevice}).SHA256()
}
func validAndroidBootProfile(p Profile) bool {
	if p.AndroidBoot == nil {
		return true
	}
	a := p.AndroidBoot
	networkOK := p.PersistentNetworkMode == "" || p.PersistentNetworkMode == "isolated_no_nic"
	if p.qualificationNetwork {
		networkOK = p.PersistentNetworkMode == "restricted_ipv4_egress" && filepath.IsAbs(p.networkWorkspace) && filepath.Clean(p.networkWorkspace) == p.networkWorkspace && p.Workspace == filepath.Join(p.networkWorkspace, "qualification")
	}
	return a.Version == 1 && a.GuestProfileSHA256 == AndroidGuestProfileSHA256() && a.KernelSHA256 == AndroidKernelSHA256 && a.KernelSHA256 == p.Kernel.SHA256 && digestPattern.MatchString(a.RootFSSHA256) && a.RootFSSHA256 == p.RootFS.SHA256 && digestPattern.MatchString(a.DataDiskSHA256) && a.DataDiskSHA256 == p.DataDisk.SHA256 && p.RuntimeProfile != nil && *p.RuntimeProfile == AndroidRuntimeShape() && validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) && networkOK && len(p.PreviewPorts) == 0
}
func bootPrefix(p Profile) string {
	prefix := "console=ttyS0 reboot=k panic=1 pci=off"
	if p.AndroidBoot != nil {
		prefix += " psi=1"
	}
	return prefix + " root=/dev/vda rw"
}
