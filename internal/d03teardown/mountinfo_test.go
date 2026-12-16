package d03teardown

import (
	"slices"
	"testing"
)

func TestMountinfoLiteralWhitespace(t *testing.T) {
	text := "7 1 8:1 /bind\u00a0root /archive/sub\rdir rw - xfs /dev/test rw\n" +
		"8 1 8:1 /bind\vroot /archive\u2003other rw - xfs /dev/test rw\n" +
		`9 1 8:1 / /a\040b\011c\134d\012e rw - xfs /dev/test rw`
	got, err := parseMountPoints(text)
	want := []string{"/archive/sub\rdir", "/archive\u2003other", "/a b\tc\\d\ne"}
	if err != nil || !slices.Equal(got, want) || !under(got[0], "/archive") || under(got[1], "/archive") {
		t.Fatalf("mounts %q, err %v", got, err)
	}
}

func TestMountinfoIncomplete(t *testing.T) {
	for _, line := range []string{"", "1 2 3:4 / /archive", "1 2 3:4 /  rw - xfs /dev/test rw",
		"1 2 3:4 / /archive rw - xfs /dev/test", "1 2 3:4 / /archive rw - xfs /dev/test rw\n\nbad"} {
		if _, err := parseMountPoints(line); err == nil {
			t.Fatalf("accepted %q", line)
		}
	}
}
