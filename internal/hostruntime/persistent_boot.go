package hostruntime

import "github.com/shapehost/shapebox/internal/vmm/firecracker"

// A new work directory contains jails/firecracker/<id>/root and both disks.
// The shared persistent-disks parent may already exist.
const freshJailInodes = 5 + 2

// Even a prepared jail needs fresh Firecracker, jailer and kernel copies.
func persistentBootInodes(p Profile, prepared bool) uint64 {
	inodes := uint64(3)
	if p.Initrd != nil {
		inodes++
	}
	if !prepared {
		inodes += freshJailInodes
	}
	return inodes
}

// A fresh handoff duplicates the jail before retiring the old tree. The
// boot copies follow retirement, so the two demands need not coexist.
// An intent alone can survive before the first allocation. Only a durable
// prepared phase lets prepareRestartHandoff skip rebuilding the entire pair.
func restartInodes(p Profile, phase restartPhase) uint64 {
	if !phase.Prepared {
		return freshJailInodes
	}
	return persistentBootInodes(p, true)
}

func profileArtifacts(p Profile) []Artifact {
	out := []Artifact{p.Firecracker, p.Jailer, p.Kernel, p.RootFS, p.DataDisk}
	if p.Initrd != nil {
		out = append(out, *p.Initrd)
	}
	return out
}
func profileInitrdHash(p Profile) string {
	if p.Initrd == nil {
		return ""
	}
	return p.Initrd.SHA256
}

type bootArtifact struct {
	a    Artifact
	name string
}

func bootArtifacts(p Profile) []bootArtifact {
	out := []bootArtifact{{p.Kernel, "vmlinux"}, {p.RootFS, "root.ext4"}, {p.DataDisk, "data.ext4"}}
	if p.Initrd != nil {
		out = append(out, bootArtifact{*p.Initrd, "initrd"})
	}
	return out
}
func normalBootSource(p Profile) (firecracker.BootSource, error) {
	if !validAndroidBootProfile(p) {
		return firecracker.BootSource{}, ErrInvalid
	}
	init := "/init"
	if p.AndroidBoot != nil && p.Initrd == nil {
		init = "/sbin/init"
	}
	b := firecracker.BootSource{KernelImagePath: "/vmlinux", BootArgs: bootPrefix(p) + " init=" + init}
	if p.Initrd != nil {
		b.InitrdPath = "/initrd"
		b.BootArgs += " ac.boot=normal"
	}
	return b, nil
}
