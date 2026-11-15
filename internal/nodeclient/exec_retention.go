package nodeclient

import (
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/execidentity"
	"os"
	"path/filepath"
	"time"
)

type execRetention struct {
	Version int   `json:"version"`
	Floor   int64 `json:"reject_through_unix"`
}

func (c *Client) compactExecInbox(now time.Time) (int64, error) { return c.advanceExecFloor(now, 0) }
func (c *Client) advanceExecFloor(now time.Time, minimum int64) (int64, error) {
	path := filepath.Join(c.cfg.StateDirectory, "exec-retention.json")
	var mark execRetention
	raw, e := readExecFile(path)
	if e == nil {
		if decodeCommandFile(raw, &mark) != nil || mark.Version != 1 || mark.Floor < 0 {
			return 0, errors.New("invalid exec retention watermark")
		}
	} else if !os.IsNotExist(e) {
		return 0, e
	}
	mark = execRetention{1, execidentity.Floor(now, mark.Floor)}
	if minimum > mark.Floor {
		mark.Floor = minimum
	}
	raw, e = json.Marshal(mark)
	if e != nil {
		return 0, e
	}
	// Fsync the rejection floor before removing any acknowledged identities.
	temporary := path + ".pending"
	if _, e = readExecFile(temporary); e == nil {
		if e = os.Remove(temporary); e != nil {
			return 0, e
		}
	} else if !os.IsNotExist(e) {
		return 0, e
	}
	f, e := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return 0, e
	}
	defer os.Remove(temporary)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return 0, e
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if e = os.Rename(temporary, path); e != nil {
		return 0, e
	}
	if e = syncQualificationDir(c.cfg.StateDirectory); e != nil {
		return 0, e
	}
	return mark.Floor, nil
}

func (c *Client) execRejectionFloor() (int64, error) {
	raw, e := readExecFile(filepath.Join(c.cfg.StateDirectory, "exec-retention.json"))
	if os.IsNotExist(e) {
		return 0, nil
	}
	if e != nil {
		return 0, e
	}
	var mark execRetention
	if decodeCommandFile(raw, &mark) != nil || mark.Version != 1 || mark.Floor < 0 {
		return 0, errors.New("invalid exec rejection watermark")
	}
	return mark.Floor, nil
}
