//go:build linux

// Package purgeholders checks open descriptors and memory mappings before
// the M3 and M5 lab tools remove any file.
package purgeholders

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Scan returns PIDs holding the device and inode. Do not report partial
// results when a process could not be inspected.
func Scan(dev, ino uint64) ([]int, error) {
	return scan("/proc", dev, ino, unix.Stat)
}

func vanished(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH)
}

type statFunc func(string, *unix.Stat_t) error

func scan(root string, dev, ino uint64, stat statFunc) ([]int, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := root + "/" + d.Name()
		held, err := inspect(base, dev, ino, stat)
		if err != nil {
			return nil, fmt.Errorf("inspect process %d: %w", pid, err)
		}
		if held {
			out = append(out, pid)
		}
	}
	return out, nil
}

func inspect(base string, dev, ino uint64, stat statFunc) (bool, error) {
	// Pin the proc directory while scanning. Reuse of the PID gives the new
	// process a different directory inode, even if its name is identical.
	dir, err := os.Open(base)
	if vanished(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	before, err := dir.Stat()
	if err != nil {
		return false, err
	}
	held, scanErr := holds(base, dev, ino, stat)
	if scanErr != nil && !vanished(scanErr) {
		return false, scanErr
	}
	after, err := os.Stat(base)
	if vanished(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !os.SameFile(before, after) {
		return false, errors.New("process identity changed during holder scan")
	}
	// A missing fd directory or maps file does not prove the process exited.
	return held, scanErr
}

func holds(base string, dev, ino uint64, stat statFunc) (bool, error) {
	fds, err := os.ReadDir(base + "/fd")
	if err != nil {
		return false, err
	}
	for _, fd := range fds {
		path := base + "/fd/" + fd.Name()
		var st unix.Stat_t
		// Individual descriptors can close while the process remains alive.
		err := stat(path, &st)
		if vanished(err) {
			continue
		}
		if err != nil {
			return false, &os.PathError{Op: "stat", Path: path, Err: err}
		}
		if uint64(st.Dev) == dev && st.Ino == ino {
			return true, nil
		}
	}
	return MapsHold(base+"/maps", dev, ino)
}

// MapsHold checks the complete mappings of a process.
func MapsHold(path string, dev, ino uint64) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	want := strconv.FormatUint(ino, 10)
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != want {
			continue
		}
		mm := strings.SplitN(f[3], ":", 2)
		if len(mm) != 2 {
			continue
		}
		maj, e1 := strconv.ParseUint(mm[0], 16, 32)
		min, e2 := strconv.ParseUint(mm[1], 16, 32)
		if e1 == nil && e2 == nil && unix.Mkdev(uint32(maj), uint32(min)) == dev {
			return true, nil
		}
	}
	return false, nil
}
