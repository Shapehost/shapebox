//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

// Offline only. Keep the parent and the independent head under exclusive
// ownership through publication and any subsequent external pin advancement.
// The returned digest is a candidate for that separate operation. A failure
// may leave the new name present. Never delete or overwrite it on retry.
func (r ticketRetirement) appendRetirementHistory(parent *os.File, prior int64, latest retirementLatest, next retirementObservation) (string, error) {
	if parent == nil || latest == nil {
		return "", ErrRecoveryRequired
	}
	before, err := scanRetirementPrefix(parent)
	if err != nil || len(before.rows) >= 1024 {
		return "", ErrRecoveryRequired
	}
	raw, err := r.validateRetirementAppend(before, prior, latest, next)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	checked, err := scanRetirementPrefix(parent)
	if err != nil || !reflect.DeepEqual(before, checked) {
		return "", ErrRecoveryRequired
	}
	if err = before.publishRetirementRow(parent, raw, (*os.File).Sync); err != nil {
		return "", ErrRecoveryRequired
	}
	return hash(raw), nil
}

func (r ticketRetirement) validateRetirementAppend(before retirementScan, prior int64, latest retirementLatest, next retirementObservation) ([]byte, error) {
	// Keep the caller's exact proposal if the lookup reuses a file slice.
	next.Files = slices.Clone(next.Files)
	head, fresh, err := latest()
	if err != nil || head != next.Previous || !r.issuerMatches(fresh) {
		return nil, ErrRecoveryRequired
	}
	expected, err := r.retirementRoot(prior)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	n := len(before.rows)
	if n > 0 {
		expected = hash(before.rows[n-1])
	}
	if expected != head {
		return nil, ErrRecoveryRequired
	}
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > maxJSON {
		return nil, ErrRecoveryRequired
	}
	candidate := hash(raw)
	if n == 0 {
		// A restart is a valid prefix, never a completed retirement.
		if _, err = r.confirmRestart(next.restart(), prior, next.Issuer); err != nil {
			return nil, ErrRecoveryRequired
		}
	} else {
		if _, err = r.replayRetirement(prior, append(before.rows, raw), candidate, fresh); err != nil {
			return nil, ErrRecoveryRequired
		}
	}
	return raw, nil
}

// reconcileRetirementAppend covers a lost reply or failed sync under the
// same exclusive ownership as append. The caller must independently retain
// the exact proposed observation and the prior pin. Never infer either from
// the directory. This cannot authorize removal or advance the external pin.
func (r ticketRetirement) reconcileRetirementAppend(parent *os.File, prior int64, latest retirementLatest, next retirementObservation) (string, error) {
	if parent == nil || latest == nil {
		return "", ErrRecoveryRequired
	}
	before, err := scanRetirementPrefix(parent)
	n := len(before.rows)
	if err != nil || n == 0 {
		return "", ErrRecoveryRequired
	}
	// Bound capacity so replay cannot overwrite the row being checked.
	prefix := before
	prefix.rows = before.rows[: n-1 : n-1]
	raw, err := r.validateRetirementAppend(prefix, prior, latest, next)
	if err != nil || !bytes.Equal(raw, before.rows[n-1]) {
		return "", ErrRecoveryRequired
	}
	dirStamp, err := readRetirementEntry(parent, before.parent.dev, "ticket-retirement", true, func(dir *os.File, _ int64) error {
		file, err := readRetirementEntry(dir, before.parent.dev, fmt.Sprintf("%04d.json", n), false, func(f *os.File, _ int64) error {
			return f.Sync()
		})
		if err != nil || file != before.files[n-1] {
			return ErrRecoveryRequired
		}
		return dir.Sync()
	})
	if err != nil || dirStamp != before.directory || parent.Sync() != nil {
		return "", ErrRecoveryRequired
	}
	head, fresh, err := latest()
	if err != nil || head != next.Previous || !r.issuerMatches(fresh) {
		return "", ErrRecoveryRequired
	}
	after, err := scanRetirementPrefix(parent)
	if err != nil || !reflect.DeepEqual(before, after) {
		return "", ErrRecoveryRequired
	}
	return hash(raw), nil
}

// Only the writer can accept empty and restart-only directories. For all
// longer histories use the exact same exhaustive scan as the reader.
func scanRetirementPrefix(parent *os.File) (retirementScan, error) {
	var s retirementScan
	pin, err := retirementOpened(parent, true)
	if err != nil {
		return retirementScan{}, ErrRecoveryRequired
	}
	s.parent = pin
	stamp, err := readRetirementEntry(parent, pin.dev, "ticket-retirement", true, func(dir *os.File, _ int64) error {
		names, err := dir.Readdirnames(2)
		if err != nil && err != io.EOF {
			return ErrRecoveryRequired
		}
		if len(names) == 2 {
			s, err = scanRetirementHistory(parent)
			return err
		}
		if extra, err := dir.Readdirnames(1); err != io.EOF || len(extra) != 0 {
			return ErrRecoveryRequired
		}
		if len(names) == 0 {
			return nil
		}
		if names[0] != "0001.json" {
			return ErrRecoveryRequired
		}
		file, err := readRetirementEntry(dir, pin.dev, names[0], false, func(f *os.File, size int64) error {
			raw, err := io.ReadAll(io.LimitReader(f, size+1))
			if err != nil || int64(len(raw)) != size {
				return ErrRecoveryRequired
			}
			s.rows = [][]byte{raw}
			return nil
		})
		s.files = []retirementStamp{file}
		return err
	})
	end, statErr := retirementOpened(parent, true)
	if err != nil || statErr != nil || end != pin || s.parent != pin || (len(s.rows) >= 2 && s.directory != stamp) {
		return retirementScan{}, ErrRecoveryRequired
	}
	s.directory = stamp
	return s, nil
}

func (s retirementScan) publishRetirementRow(parent *os.File, raw []byte, syncFile func(*os.File) error) (result error) {
	flags := unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := openRetirementEntry(int(parent.Fd()), "ticket-retirement", flags)
	runtime.KeepAlive(parent)
	if err != nil {
		return ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), "ticket-retirement")
	defer dir.Close()
	stamp, err := retirementOpened(dir, true)
	if err != nil || stamp != s.directory {
		return ErrRecoveryRequired
	}
	n := len(s.rows)
	name := fmt.Sprintf("%04d.json", n+1)
	// A single literal component with O_EXCL cannot follow an existing entry.
	fd, err = unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() {
		if f.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	if count, err := f.Write(raw); err != nil || count != len(raw) || syncFile(f) != nil || syncFile(dir) != nil || syncFile(parent) != nil {
		return ErrRecoveryRequired
	}
	file, err := retirementOpened(f, false)
	if err != nil {
		return ErrRecoveryRequired
	}
	directory, err := retirementOpened(dir, true)
	if err != nil {
		return ErrRecoveryRequired
	}
	after, err := scanRetirementPrefix(parent)
	if err != nil || after.parent != s.parent || after.directory != directory || len(after.rows) != n+1 ||
		!slices.Equal(after.files[:n], s.files) || after.files[n] != file || !bytes.Equal(after.rows[n], raw) {
		return ErrRecoveryRequired
	}
	for i, row := range s.rows {
		if !bytes.Equal(after.rows[i], row) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
