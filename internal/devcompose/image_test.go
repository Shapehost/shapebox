package devcompose

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// INS-33: the runtime mounts resolv.conf under /etc. UID 61003 needs search
// permission on /etc even when the certificate bundle itself is readable.
// Check the shipped recipe offline, including the final copy that previously
// applied the file's 0444 mode to directories.
func TestControlPlaneImageResolverPermissions(t *testing.T) {
	raw, err := os.ReadFile("../../packaging/control-plane/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	recipe := strings.ReplaceAll(string(raw), "\\\n", " ")
	build, final, ok := strings.Cut(recipe, "\nFROM scratch\n")
	if !ok {
		t.Fatal("missing scratch image stage")
	}

	var dirs []string
	const bundle = "/etc/ssl/certs/ca-certificates.crt"
	var bundleInstalled bool
	for _, command := range strings.Split(build, "&&") {
		fields := strings.Fields(command)
		if len(fields) < 4 || fields[0] != "install" {
			continue
		}
		switch strings.Join(fields[:4], " ") {
		case "install -d -m 0755":
			dirs = append(dirs, fields[4:]...)
		case "install -m 0444 " + bundle:
			bundleInstalled = len(fields) == 5 && fields[4] == "/rootfs"+bundle
		}
	}
	for _, dir := range []string{"/rootfs", "/rootfs/etc", "/rootfs/etc/ssl", "/rootfs/etc/ssl/certs"} {
		if !slices.Contains(dirs, dir) {
			t.Errorf("missing searchable 0755 directory %s", dir)
		}
	}
	if !bundleInstalled {
		t.Error("expected a readable 0444 CA bundle")
	}

	var copies, users []string
	for _, line := range strings.Split(final, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "COPY", "ADD":
			copies = append(copies, strings.Join(fields, " "))
		case "USER":
			users = append(users, strings.Join(fields, " "))
		}
	}
	if !slices.Equal(copies, []string{"COPY --from=build /rootfs/ /"}) {
		t.Errorf("preserve the staged directory and file modes in the final image, got %q", copies)
	}
	if !slices.Equal(users, []string{"USER 61003:61003"}) {
		t.Errorf("expected unprivileged runtime identity, got %q", users)
	}
}
