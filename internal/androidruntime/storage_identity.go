package androidruntime

import (
	"slices"
	"strings"
)

// Linux reports a per-mount mode and a filesystem mode separately.
// A writable bind cannot override a read-only superblock.
func writableOptions(raw string) bool {
	options := strings.Split(raw, ",")
	return slices.Contains(options, "rw") && !slices.Contains(options, "ro")
}

// The device IDs come from independently verified block nodes and mounted
// filesystem stat identities. Mountinfo must agree even for the root alias.
func verifyMountIdentity(raw []byte, rootDevice, dataDevice string) error {
	if len(raw) > 65536 || rootDevice == "" || dataDevice == "" || rootDevice == dataDevice {
		return ErrUnconfirmed
	}
	required := StoragePaths()
	data, root := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		// Do not split literal Unicode whitespace in a bind mount root.
		f := strings.Split(line, " ")
		if len(f) < 10 || slices.Contains(f, "") {
			return ErrUnconfirmed
		}
		sep := -1
		for i, v := range f {
			if v == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(f) < sep+4 {
			return ErrUnconfirmed
		}
		target := f[4]
		if target != "/" && target != "/data" {
			// A second bind of the same block device can pass stat checks
			// while redirecting a required directory or the import archive.
			if slices.Contains(required, target) || strings.HasPrefix(target, ContainerBind.Path+"/") ||
				strings.HasPrefix(target, "/data/import/") || strings.HasPrefix(target, "/data/runtime/containerd/") {
				return ErrUnconfirmed
			}
			continue
		}
		if !writableOptions(f[5]) || !writableOptions(f[sep+3]) {
			return ErrUnconfirmed
		}
		if target == "/data" {
			if data || f[3] != "/" || f[2] != dataDevice || f[sep+1] != "ext4" || f[sep+2] != "/dev/vdb" {
				return ErrUnconfirmed
			}
			data = true
		}
		if target == "/" {
			if root || f[3] != "/" || f[2] != rootDevice || f[sep+1] != "ext4" || (f[sep+2] != "/dev/vda" && f[sep+2] != "/dev/root") {
				return ErrUnconfirmed
			}
			root = true
		}
	}
	if !data || !root {
		return ErrUnconfirmed
	}
	return nil
}
