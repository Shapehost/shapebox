package m3teardown

import (
	"slices"
	"strings"
	"testing"
)

func TestMountinfoLiteralWhitespace(t *testing.T) {
	text := "7 1 8:1 /bind\u00a0root /archive/sub\rdir rw,nodev shared:1 - xfs /dev/lab\u2003disk rw,prjquota\n" +
		"8 1 8:1 /bind\vroot /archive\u2003other rw - xfs /dev/test rw\n" +
		`9 1 8:1 / /a\040b\011c\134d\012e rw - xfs /dev/test rw`
	want := []string{"/archive/sub\rdir", "/archive\u2003other", "/a b\tc\\d\ne"}
	got, err := ReadMountPoints(strings.NewReader(text))
	if err != nil || !slices.Equal(got, want) || !under(got[0], "/archive") || under(got[1], "/archive") {
		t.Fatalf("mounts %q, err %v", got, err)
	}
	entries, err := parseMountinfo(text)
	if err != nil || len(entries) != len(want) {
		t.Fatalf("lab mounts %v, err %v", entries, err)
	}
	for i, entry := range entries {
		if entry.Point != want[i] {
			t.Fatalf("mount %d: %q, want %q", i, entry.Point, want[i])
		}
	}
	m := entries[0]
	if m.MountID != "7" || m.Device != "8:1" || m.FSType != "xfs" || m.Source != "/dev/lab\u2003disk" ||
		!slices.Equal(m.Options, []string{"rw", "nodev"}) || !slices.Equal(m.SuperOptions, []string{"rw", "prjquota"}) {
		t.Fatalf("shifted mount fields: %+v", m)
	}
}

func TestMountinfoIncomplete(t *testing.T) {
	for _, line := range []string{"", "1 2 3:4 / /archive", "1 2 3:4 /  rw - xfs /dev/test rw",
		"1 2 3:4 / /archive rw - xfs /dev/test", "1 2 3:4 / /archive rw - xfs /dev/test rw\n\nbad"} {
		if _, err := ReadMountPoints(strings.NewReader(line)); err == nil {
			t.Fatalf("accepted %q", line)
		}
		if _, err := parseMountinfo(line); err == nil {
			t.Fatalf("accepted lab mount %q", line)
		}
	}
}
