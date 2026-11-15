package androidruntime

import (
	"strings"
	"testing"
)

const capturedMounts = "18 0 254:0 / / rw,relatime - ext4 /dev/root rw\n30 18 254:16 / /data rw,relatime - ext4 /dev/vdb rw\n"

func TestStorageMountIdentityRootAlias(t *testing.T) {
	for _, source := range []string{"/dev/root", "/dev/vda"} {
		if e := verifyMountIdentity([]byte(strings.Replace(capturedMounts, "/dev/root", source, 1)), "254:0", "254:16"); e != nil {
			t.Fatal(source, e)
		}
	}
}
func TestStorageMountIdentityRefusals(t *testing.T) {
	cases := map[string]string{
		"foreign-root-source": strings.Replace(capturedMounts, "/dev/root", "/dev/vdc", 1),
		"wrong-root-device":   strings.Replace(capturedMounts, "254:0", "254:1", 1),
		"wrong-data-device":   strings.Replace(capturedMounts, "254:16", "254:17", 1),
		"foreign-filesystem":  strings.Replace(capturedMounts, "ext4", "xfs", 1),
		"bind-root-subtree":   strings.Replace(capturedMounts, " / / ", " /subtree / ", 1),
		"bind-data-subtree":   strings.Replace(capturedMounts, " / /data ", " /subtree /data ", 1),
		"data-alias":          strings.Replace(capturedMounts, "/dev/vdb", "/dev/root", 1),
		"missing-data":        strings.Split(capturedMounts, "\n")[0],
		"duplicate-root":      capturedMounts + strings.Split(capturedMounts, "\n")[0],
		"duplicate-data":      capturedMounts + strings.Split(capturedMounts, "\n")[1],
		"malformed":           capturedMounts + "bogus\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if verifyMountIdentity([]byte(raw), "254:0", "254:16") == nil {
				t.Fatal("accepted foreign mount")
			}
		})
	}
	if verifyMountIdentity([]byte(capturedMounts), "254:0", "254:0") == nil {
		t.Fatal("accepted shared root/data device")
	}
}
