package hostruntime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func androidBootFixture() Profile {
	shape := AndroidRuntimeShape()
	p := Profile{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), Kernel: Artifact{SHA256: AndroidKernelSHA256}, RootFS: Artifact{SHA256: strings.Repeat("a", 64)}, DataDisk: Artifact{SHA256: strings.Repeat("b", 64)}}
	p.AndroidBoot = &AndroidBootProfile{1, AndroidGuestProfileSHA256(), AndroidKernelSHA256, p.RootFS.SHA256, p.DataDisk.SHA256}
	return p
}
func TestAndroidBootProfileBindsArtifactsShapeAndMode(t *testing.T) {
	p := androidBootFixture()
	if !validAndroidBootProfile(p) {
		t.Fatal("valid profile")
	}
	for _, mutate := range []func(*Profile){func(p *Profile) { p.RootFS.SHA256 = strings.Repeat("c", 64) }, func(p *Profile) { p.Kernel.SHA256 = strings.Repeat("c", 64) }, func(p *Profile) { p.DataDisk.SHA256 = strings.Repeat("c", 64) }, func(p *Profile) { p.AndroidBoot.GuestProfileSHA256 = strings.Repeat("c", 64) }, func(p *Profile) {
		p.RuntimeProfile.MemoryMiB = 1024
		p.RuntimeProfileSHA256 = p.RuntimeProfile.SHA256()
	}, func(p *Profile) { p.PersistentNetworkMode = "restricted_ipv4_egress" }, func(p *Profile) { p.PreviewPorts = []uint16{8080} }} {
		q := androidBootFixture()
		mutate(&q)
		if validAndroidBootProfile(q) {
			t.Fatal("foreign profile accepted")
		}
		if _, e := normalBootSource(q); e == nil {
			t.Fatal("foreign boot accepted")
		}
	}
}
func TestAndroidFixedBootAndLegacyCompatibility(t *testing.T) {
	legacy := Profile{}
	old := "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init"
	b, e := normalBootSource(legacy)
	if e != nil || b.BootArgs != old {
		t.Fatal(b, e)
	}
	raw, _ := json.Marshal(legacy)
	if strings.Contains(string(raw), "android_boot") {
		t.Fatal("legacy JSON changed")
	}
	p := androidBootFixture()
	b, e = normalBootSource(p)
	if e != nil || !strings.Contains(b.BootArgs, " psi=1 ") || !strings.HasSuffix(b.BootArgs, "init=/sbin/init") {
		t.Fatal(b, e)
	}
	p.Initrd = &Artifact{SHA256: strings.Repeat("d", 64)}
	b, e = normalBootSource(p)
	if e != nil || b.InitrdPath != "/initrd" || !strings.HasSuffix(b.BootArgs, "init=/init ac.boot=normal") {
		t.Fatal(b, e)
	}
	copy := p
	copy.AndroidBoot = nil
	if profileHash(copy) == profileHash(p) {
		t.Fatal("profile did not bind boot semantics")
	}
}

func TestAndroidProductionQualificationLane(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root with protected /run")
	}
	workspace, e := os.MkdirTemp("/run", "ac-android-lane-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(workspace)
	p := androidBootFixture()
	p.Workspace = workspace
	p.RestrictedNetwork = true
	p.PersistentNetworkMode = "isolated_no_nic"
	if !validAndroidBootProfile(p) || persistentNetworkMode(p) != "isolated_no_nic" {
		t.Fatal("base tenant NIC changed")
	}
	lane, e := laneWorkspace(p)
	if e != nil {
		t.Fatal(e)
	}
	if !lane.qualificationNetwork || lane.networkWorkspace != workspace || lane.Workspace != filepath.Join(workspace, "qualification") || !validAndroidBootProfile(lane) {
		t.Fatal("production lane rejected")
	}
	if _, e = normalBootSource(lane); e != nil {
		t.Fatal(e)
	}
	forged := lane
	forged.qualificationNetwork = false
	if validAndroidBootProfile(forged) {
		t.Fatal("public restricted profile accepted")
	}
	forged = lane
	forged.networkWorkspace = filepath.Join(workspace, "foreign")
	if validAndroidBootProfile(forged) {
		t.Fatal("foreign lane owner accepted")
	}
	raw, _ := json.Marshal(lane)
	var reopened Profile
	if json.Unmarshal(raw, &reopened) != nil {
		t.Fatal("decode")
	}
	if validAndroidBootProfile(reopened) {
		t.Fatal("serialized lane recreated private authority")
	}
}
