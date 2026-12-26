//go:build linux || darwin

package serviceinstall

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"slices"

	"github.com/shapehost/shapebox/internal/enrollment"
	"golang.org/x/sys/unix"
)

// The caller holds a trusted private parent descriptor and exclusive ownership
// for the entire review. The independently authenticated latest observation
// must be current for this installation. Never derive it from the scan.
type retirementLatest func() (head string, fresh enrollment.TicketReceipt, err error)

func (r ticketRetirement) readRetirementHistory(parent *os.File, prior int64, latest retirementLatest) (ticketlessInstallation, error) {
	var zero ticketlessInstallation
	if parent == nil || latest == nil {
		return zero, ErrRecoveryRequired
	}
	before, err := scanRetirementHistory(parent)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	head, fresh, err := latest()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	reviewed, err := r.replayRetirement(prior, before.rows, head, fresh)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	after, err := scanRetirementHistory(parent)
	if err != nil || !reflect.DeepEqual(before, after) {
		return zero, ErrRecoveryRequired
	}
	return reviewed, nil
}

type retirementStamp struct {
	dev, ino uint64
	changed  unix.Timespec
	size     int64
}

type retirementScan struct {
	parent, directory retirementStamp
	files             []retirementStamp
	rows              [][]byte
}

func privateEntryIdentity(st unix.Stat_t, directory bool, limit int64) (retirementStamp, error) {
	mode := uint32(unix.S_IFREG | 0600)
	if directory {
		mode = unix.S_IFDIR | 0700
	} else if st.Nlink != 1 || st.Size <= 0 || st.Size > limit {
		return retirementStamp{}, ErrRecoveryRequired
	}
	if uint32(st.Mode) != mode || st.Uid != uint32(os.Geteuid()) {
		return retirementStamp{}, ErrRecoveryRequired
	}
	return retirementStamp{uint64(st.Dev), st.Ino, st.Ctim, st.Size}, nil
}

func retirementOpened(f *os.File, directory bool) (retirementStamp, error) {
	return privateEntryOpened(f, directory, maxJSON)
}

func privateEntryOpened(f *os.File, directory bool, limit int64) (retirementStamp, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &st)
	runtime.KeepAlive(f)
	if err != nil {
		return retirementStamp{}, ErrRecoveryRequired
	}
	return privateEntryIdentity(st, directory, limit)
}

func privateEntryNamed(parent *os.File, name string, directory bool, limit int64) (retirementStamp, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(parent)
	if err != nil {
		return retirementStamp{}, ErrRecoveryRequired
	}
	return privateEntryIdentity(st, directory, limit)
}

// Refuse special files before opening. Recheck both the open descriptor and
// its directory entry after reading, including identical-byte replacements.
func readRetirementEntry(parent *os.File, device uint64, name string, directory bool, read func(*os.File, int64) error) (retirementStamp, error) {
	return readPrivateEntry(parent, device, name, directory, maxJSON, read)
}

func readPrivateEntry(parent *os.File, device uint64, name string, directory bool, limit int64, read func(*os.File, int64) error) (retirementStamp, error) {
	listed, err := privateEntryNamed(parent, name, directory, limit)
	if err != nil || listed.dev != device {
		return retirementStamp{}, ErrRecoveryRequired
	}
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NOCTTY
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := openRetirementEntry(int(parent.Fd()), name, flags)
	runtime.KeepAlive(parent)
	if err != nil {
		return retirementStamp{}, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	opened, err := privateEntryOpened(f, directory, limit)
	if err != nil || opened != listed || read(f, listed.size) != nil {
		return retirementStamp{}, ErrRecoveryRequired
	}
	opened, err = privateEntryOpened(f, directory, limit)
	named, lookupErr := privateEntryNamed(parent, name, directory, limit)
	if err != nil || lookupErr != nil || opened != listed || named != listed {
		return retirementStamp{}, ErrRecoveryRequired
	}
	return listed, nil
}

func scanRetirementHistory(parent *os.File) (retirementScan, error) {
	var s retirementScan
	pin, err := retirementOpened(parent, true)
	if err != nil {
		return retirementScan{}, ErrRecoveryRequired
	}
	s.parent = pin
	s.directory, err = readRetirementEntry(parent, pin.dev, "ticket-retirement", true, func(dir *os.File, _ int64) error {
		names, err := dir.Readdirnames(1025)
		if err != nil || len(names) < 2 || len(names) > 1024 {
			return ErrRecoveryRequired
		}
		if extra, err := dir.Readdirnames(1); err != io.EOF || len(extra) != 0 {
			return ErrRecoveryRequired
		}
		slices.Sort(names)
		for i, name := range names {
			if name != fmt.Sprintf("%04d.json", i+1) {
				return ErrRecoveryRequired
			}
			stamp, err := readRetirementEntry(dir, pin.dev, name, false, func(f *os.File, size int64) error {
				raw, err := io.ReadAll(io.LimitReader(f, size+1))
				if err != nil || int64(len(raw)) != size {
					return ErrRecoveryRequired
				}
				s.rows = append(s.rows, raw)
				return nil
			})
			if err != nil {
				return ErrRecoveryRequired
			}
			s.files = append(s.files, stamp)
		}
		return nil
	})
	end, statErr := retirementOpened(parent, true)
	if err != nil || statErr != nil || end != pin {
		return retirementScan{}, ErrRecoveryRequired
	}
	return s, nil
}
