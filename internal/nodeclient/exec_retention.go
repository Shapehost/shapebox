package nodeclient

import (
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/execidentity"
	"os"
	"time"
)

type execRetention struct {
	Version int   `json:"version"`
	Floor   int64 `json:"reject_through_unix"`
}

func (c *Client) compactExecInbox(now time.Time) (int64, error) { return c.advanceExecFloor(now, 0) }

// advanceExecFloor reads, raises and publishes the watermark below the state
// directory, pinned once (SEC-90 slice 3).
func (c *Client) advanceExecFloor(now time.Time, minimum int64) (int64, error) {
	root, e := pinStateRoot(c.cfg.StateDirectory)
	if e != nil {
		return 0, e
	}
	defer root.Close()
	var mark execRetention
	raw, e := readExecFileAt(root, execRetentionFile)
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
	if e = replaceStatePendingAt(root, execRetentionFile, raw, true); e != nil {
		return 0, e
	}
	return mark.Floor, nil
}

const execRetentionFile = "exec-retention.json"

func (c *Client) execRejectionFloor() (int64, error) {
	root, e := pinStateRoot(c.cfg.StateDirectory)
	if e != nil {
		return 0, e
	}
	defer root.Close()
	raw, e := readExecFileAt(root, execRetentionFile)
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
