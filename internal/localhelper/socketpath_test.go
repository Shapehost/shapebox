package localhelper

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// shortSocketDir returns a fresh directory under /tmp for test Unix sockets.
// t.TempDir() lives under $TMPDIR, which on macOS is a long
// /var/folders/.../T/ path; with the test name and sequence directory added, a
// socket path there can exceed the sun_path limit (TST-018).
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ac-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// unixSocketPathLimits returns the sun_path array size and the longest
// filesystem socket path that binds on this platform. Both leave room for a
// terminating NUL: Go's BSD sockaddr rejects len >= 104 on macOS, and a
// 108-byte pathname on Linux fails bind with EINVAL (measured with Go 1.27.3).
func unixSocketPathLimits(t *testing.T) (sunPath, usable int) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		return 104, 103
	case "linux":
		return 108, 107
	}
	t.Skipf("no Unix socket path limit recorded for %s", runtime.GOOS)
	return 0, 0
}

// socketPathOfLength returns a path in dir that is exactly n bytes long.
func socketPathOfLength(t *testing.T, dir string, n int) string {
	t.Helper()
	prefix := dir + string(filepath.Separator)
	if n <= len(prefix) {
		t.Fatalf("directory %q leaves no room for a %d-byte socket path", dir, n)
	}
	return prefix + strings.Repeat("s", n-len(prefix))
}

func TestUnixSocketPathLimit(t *testing.T) {
	sunPath, usable := unixSocketPathLimits(t)
	if got := len(syscall.RawSockaddrUnix{}.Path); got != sunPath {
		t.Fatalf("sun_path is %d bytes on %s, want %d", got, runtime.GOOS, sunPath)
	}
	dir := shortSocketDir(t)

	path := socketPathOfLength(t, dir, usable)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("bind %d-byte socket path: %v", len(path), err)
	}
	listener.Close()

	path = socketPathOfLength(t, dir, usable+1)
	listener, err = net.Listen("unix", path)
	if err == nil {
		listener.Close()
		t.Fatalf("bound %d-byte socket path, over the %s limit of %d", len(path), runtime.GOOS, usable)
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("over-long socket path: got %v, want EINVAL", err)
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("over-long bind left %s behind: %v", path, statErr)
	}
}

func TestShortSocketDirFitsDarwinLimit(t *testing.T) {
	// The tightest supported limit is macOS's 103 usable bytes; every socket
	// these tests create must fit it regardless of the host running them.
	const darwinUsable = 103
	const longestTestSocketName = "ready.sock"
	dir := shortSocketDir(t)
	if !strings.HasPrefix(dir, "/tmp/") {
		t.Fatalf("socket directory %q is not under /tmp", dir)
	}
	if n := len(filepath.Join(dir, longestTestSocketName)); n > darwinUsable {
		t.Fatalf("socket path is %d bytes, over the darwin limit of %d", n, darwinUsable)
	}
	// Representative macOS t.TempDir() socket path (the TST-018 failure): it
	// does not fit, which is why socket tests must not use t.TempDir().
	macTemp := "/var/folders/7x/2k9q8m4n1p3r5t6v8w0yz1230000gn/T/TestHelperReadinessNotification1234567890/001/ready.sock"
	if len(macTemp) <= darwinUsable {
		t.Fatalf("representative macOS temp socket path is only %d bytes", len(macTemp))
	}
}
