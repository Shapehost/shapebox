//go:build linux

package nodeteardown

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrOutputPath: the output would land inside an observed installation tree
// or is not an absolute clean new path.
var ErrOutputPath = errors.New("teardown plan output must be a new absolute path outside the installation")

// WritePlanFile writes the plan exclusively (O_EXCL|O_NOFOLLOW, 0600), fsyncs
// it and its directory. It refuses a path at or below any of forbidden, and a
// path with a symlink on any component, so the planner never adds an object
// to the tree it observed.
func WritePlanFile(path string, b []byte, forbidden []string) error {
	if !cleanAbs(path) || path == "/" {
		return ErrOutputPath
	}
	for _, root := range forbidden {
		if root != "" && (path == root || strings.HasPrefix(path, root+"/")) {
			return ErrOutputPath
		}
	}
	// Walk the parent from "/" one component at a time with O_NOFOLLOW, so a
	// symlinked ancestor (for example a planted /tmp/x -> DATA) cannot carry
	// the file into a forbidden tree past the textual prefix check above.
	dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { unix.Close(dir) }()
	parts := strings.Split(path[1:], "/")
	for _, c := range parts[:len(parts)-1] {
		next, err := unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return ErrOutputPath
			}
			return err
		}
		unix.Close(dir)
		dir = next
	}
	fd, err := unix.Openat(dir, parts[len(parts)-1], unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			unix.Close(fd)
		}
	}()
	if err = unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	for written := 0; written < len(b); {
		n, err := unix.Write(fd, b[written:])
		if err != nil {
			return err
		}
		written += n
	}
	if err = unix.Fsync(fd); err != nil {
		return err
	}
	ok = true
	if err = unix.Close(fd); err != nil {
		return err
	}
	return unix.Fsync(dir)
}

// ForbiddenOutputRoots are the trees a plan must not be written into.
func ForbiddenOutputRoots(dataDir string) []string {
	return []string{dataDir, "/etc/agents-cloud-services", "/opt/agents-cloud-services", "/etc/systemd", "/var/lib/agents-cloud-node", "/run/agents-cloud-helper"}
}

// ReadProtectedFile reads an operator input (install plan, inventory
// request) through the safe openers: no symlink on the path, every ancestor
// and the file root-owned and not group/world-writable, a single link,
// bounded.
func ReadProtectedFile(path string, limit int64) ([]byte, error) {
	fs, err := openFS("/", 0)
	if err != nil {
		return nil, err
	}
	defer fs.close()
	o, err := fs.lookup(path)
	if err != nil {
		return nil, err
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Uid != 0 || o.st.Mode&0022 != 0 || o.st.Nlink != 1 {
		return nil, errors.New("protected root-owned regular file required")
	}
	return o.readAll(limit)
}
