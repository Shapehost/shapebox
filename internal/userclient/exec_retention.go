package userclient

import (
	"errors"
	"github.com/shapehost/shapebox/internal/execidentity"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strings"
	"time"
)

type execWatermark struct {
	Version int   `json:"version"`
	Floor   int64 `json:"reject_through_unix"`
}

func (s *storage) compactExecRequests(now time.Time) (int64, error) {
	var mark execWatermark
	if e := s.read("exec-retention.json", &mark); e != nil && !errors.Is(e, os.ErrNotExist) {
		return 0, e
	}
	if mark.Version != 0 && (mark.Version != 1 || mark.Floor < 0) {
		return 0, errors.New("invalid exec retention watermark")
	}
	mark = execWatermark{1, execidentity.Floor(now, mark.Floor)}
	// Durable rejection precedes deletion; a crash cannot resurrect an old name.
	if e := s.write("exec-retention.json", mark); e != nil {
		return 0, e
	}
	fd, e := unix.Openat(s.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return 0, e
	}
	f := os.NewFile(uintptr(fd), "state")
	entries, e := f.ReadDir(2052)
	f.Close()
	if e != nil && e != io.EOF {
		return 0, e
	}
	if len(entries) > 2051 {
		return 0, errors.New("request inventory exceeds bound")
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "request-exec-exec-v2-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		var saved execRequestIdentity
		if e = s.read(name, &saved); e != nil {
			return 0, e
		}
		if saved.Version == 1 {
			continue
		} // Prefix was unrestricted in the legacy contract.
		issued, e := execidentity.Parse(strings.TrimSuffix(strings.TrimPrefix(name, "request-exec-"), ".json"))
		if e != nil {
			return 0, e
		}
		keyIssued, e := execidentity.Parse(saved.Key)
		if e != nil || issued == 0 || saved.Version != 2 || saved.Window != issued || keyIssued != issued || saved.Kind != "guest_exec" {
			return 0, errors.New("invalid expiring request inventory")
		}
		if issued <= mark.Floor && saved.Terminal {
			if e = unix.Unlinkat(s.dir, name, 0); e != nil {
				return 0, e
			}
		}
	}
	return mark.Floor, unix.Fsync(s.dir)
}
