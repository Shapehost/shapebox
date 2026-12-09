package nodeclient

// Path-based journal helpers kept for the tests' fixtures only. The agent
// opens, checks, reads and writes every journal by descriptor beneath the
// pinned state directory (SEC-86, SEC-90); these by-path forms are what the
// tests use to plant or inspect records.

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/shapehost/shapebox/internal/hoststack"
)

// commandDirectorySafe checks a journal directory, a direct child of the
// state directory, and that the state directory is still an owned,
// non-symlink directory (SEC-65): a state root swapped for a link or for
// another user's directory is refused rather than followed. Open checks its
// mode once.
func commandDirectorySafe(path string) error {
	if e := stateDirectoryCurrent(filepath.Dir(path)); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errUnsafeCommandInbox
	}
	return nil
}

func stateDirectoryCurrent(path string) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errUnsafeStateDirectory
	}
	return nil
}
func readCommandFile(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readCommandRecord(os.NewFile(uintptr(fd), path))
}

func readFileState(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return readFileRecord(os.NewFile(uintptr(fd), path))
}

// ensureCommandInbox creates the journal directory dir, a direct child of
// the state directory, by descriptor (ensureCommandJournal).
func (c *Client) ensureCommandInbox(dir string) error {
	if filepath.Dir(dir) != filepath.Clean(c.cfg.StateDirectory) {
		return errUnsafeCommandInbox
	}
	f, e := c.ensureCommandJournal(filepath.Base(dir))
	if e != nil {
		return e
	}
	return f.Close()
}

// writeCommandImmutable is writeImmutableAt below the journal directory
// dir, opened by descriptor beneath its state directory.
func writeCommandImmutable(dir, name string, data []byte) error {
	f, e := openCommandJournal(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return writeImmutableAt(f, name, data)
}

// readExecFile reads the exec record at path (SEC-90 slice 3: the agent
// reads every exec record below a descriptor, readExecFileAt).
func readExecFile(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readExecRecord(os.NewFile(uintptr(fd), path))
}

// syncQualificationDir opens path as a directory only: one replaced by a
// FIFO or another file is refused (ENOTDIR), never opened or waited on.
func syncQualificationDir(path string) error {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

// hostStackBaselinePath is the baseline's path in the state directory, for
// the fixtures that plant it. The agent reads it below the pinned state
// directory (readHostStackBaseline, SEC-90 slice 4).
func (c *Client) hostStackBaselinePath() string {
	return filepath.Join(c.cfg.StateDirectory, hoststack.BaselineFileName)
}
