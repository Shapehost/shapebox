package androidruntime

import "strings"

// The device IDs come from independently verified block nodes and mounted
// filesystem stat identities. Mountinfo must agree even for the root alias.
func verifyMountIdentity(raw []byte, rootDevice, dataDevice string) error {
	if len(raw) > 65536 || rootDevice == "" || dataDevice == "" || rootDevice == dataDevice {
		return ErrUnconfirmed
	}
	data, root := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 {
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
		if f[4] == "/data" {
			if data || f[3] != "/" || f[2] != dataDevice || f[sep+1] != "ext4" || f[sep+2] != "/dev/vdb" {
				return ErrUnconfirmed
			}
			data = true
		}
		if f[4] == "/" {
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
