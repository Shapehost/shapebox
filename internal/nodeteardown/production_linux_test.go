package nodeteardown

import (
	"slices"
	"testing"
)

func TestParseMountPointsWhitespace(t *testing.T) {
	// The root of a bind mount can contain a literal nonbreaking space.
	// Treating it as a separator would silently return /sub for field 5,
	// hiding the nested mount under /data from the inventory checks.
	text := "51 42 8:1 /outside\u00a0/sub /data/nested rw - ext4 /dev/x rw\n" +
		"52 42 8:1 / /data/child\u2003dir rw - ext4 /dev/x rw\n" +
		"53 42 8:1 /root\\040dir /space\\040tab\\011line\\012slash\\134 rw - ext4 /dev/x rw\n"
	want := []string{"/data/nested", "/data/child\u2003dir", "/space tab\tline\nslash\\"}
	got, err := parseMountPoints(text)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("mount points %q, error %v, want %q", got, err, want)
	}
}

func TestParseMountPointsMalformed(t *testing.T) {
	const prefix = "51 42 8:1 / /data rw - ext4 /dev/x rw\n"
	for _, bad := range []string{
		"52 42 8:1 /",
		"52 42 8:1  /sub /data/nested rw - ext4 /dev/x rw",
		"52 42 8:1 / /data/bad\\04 rw - ext4 /dev/x rw",
		"52 42 8:1 / /data/../child rw - ext4 /dev/x rw",
	} {
		if got, err := parseMountPoints(prefix + bad + "\n"); err == nil || got != nil {
			t.Errorf("partial mount list %q, error %v for %q", got, err, bad)
		}
	}
}
