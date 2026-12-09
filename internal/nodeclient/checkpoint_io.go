package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/machines"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Phase records and CP acknowledgements can contain both a 1024-pin cleanup command and its receipt.
const checkpointWireLimit = 512 << 10

func readCheckpointState(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return readCheckpointRecord(os.NewFile(uintptr(fd), path))
}

// readCheckpointStateAt is readCheckpointState for the record name below the
// journal directory descriptor (SEC-86).
func readCheckpointStateAt(dir *os.File, name string) ([]byte, error) {
	file, e := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readCheckpointRecord(file)
}

// readCheckpointRecord checks and reads an opened checkpoint record and
// closes it. Its bound follows the record's name.
func readCheckpointRecord(file *os.File) ([]byte, error) {
	defer file.Close()
	limit := checkpointWireLimit
	if strings.HasPrefix(filepath.Base(file.Name()), "ordinary-resume-cleanup-") {
		limit = ordinaryCleanupWireLimit
	}
	st, e := file.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 || st.Size() > int64(limit) {
		return nil, errUnsafeFileRecord
	}
	raw, e := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if e != nil || len(raw) > limit || int64(len(raw)) != st.Size() {
		return nil, errFileRecordSize
	}
	return raw, syncJournal(file)
}

func (c *Client) checkpointPost(ctx context.Context, path string, input, output any) error {
	limit := checkpointWireLimit
	switch path {
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next", "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize":
		limit = ordinaryCleanupWireLimit

	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete":
	case "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-next", "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-complete", "/v1/nodes/checkpoints/ordinary-resume-recovery-next", "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-complete":
	case "/v1/nodes/checkpoints/transition-resume-authorization-lookup", "/v1/nodes/checkpoints/transition-resume-select", "/v1/nodes/checkpoints/transition-resume-prepare-authorize", "/v1/nodes/checkpoints/transition-resume-authorize", "/v1/nodes/checkpoints/transition-resume-complete":

	case "/v1/nodes/checkpoints/transition-ownership-observation-authorize", "/v1/nodes/checkpoints/transition-ownership-observation-complete":
	case "/v1/nodes/checkpoints/transition-collect-authorize", "/v1/nodes/checkpoints/transition-collect-complete":
	case "/v1/nodes/checkpoints/transition-cleanup-authorize", "/v1/nodes/checkpoints/transition-cleanup-complete":
	case "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize", "/v1/nodes/checkpoints/transition-ambiguous-authorize", "/v1/nodes/checkpoints/transition-ambiguous-complete":
	case "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-predecessor-disposal-authorize", "/v1/nodes/checkpoints/transition-predecessor-disposal-complete":
	case "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-ambiguous-disposal-authorize", "/v1/nodes/checkpoints/transition-ambiguous-disposal-complete":
	case "/v1/nodes/checkpoints/transition-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-disposal-authorize", "/v1/nodes/checkpoints/transition-disposal-complete":
	case "/v1/nodes/checkpoints/transition-terminal-prepare-authorize", "/v1/nodes/checkpoints/transition-terminal-authorize", "/v1/nodes/checkpoints/transition-terminal-complete":
	case "/v1/nodes/checkpoints/suspend-abort-authorize", "/v1/nodes/checkpoints/suspend-abort-complete", "/v1/nodes/checkpoints/suspend-abort-refuse":
	case "/v1/nodes/checkpoints/damage-fence-next", "/v1/nodes/checkpoints/damage-fence-authorize", "/v1/nodes/checkpoints/damage-fence-complete":
	case "/v1/nodes/checkpoints/resume-disposal-next", "/v1/nodes/checkpoints/resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/resume-disposal-authorize", "/v1/nodes/checkpoints/resume-disposal-complete":
	case "/v1/nodes/checkpoints/resume-retirement-prepare-authorize", "/v1/nodes/checkpoints/resume-retirement-authorize", "/v1/nodes/checkpoints/resume-retirement-complete", "/v1/nodes/checkpoints/resume-retirement-refuse":
	case "/v1/nodes/checkpoints/cold-contained-recovery-authorize", "/v1/nodes/checkpoints/cold-contained-recovery-complete", "/v1/nodes/checkpoints/discovery-cancellation", "/v1/nodes/checkpoints/cold-launch-recovery-authorize", "/v1/nodes/checkpoints/cold-launch-recovery-complete", "/v1/nodes/checkpoints/cold-disposal-authorize", "/v1/nodes/checkpoints/cold-disposal-complete", "/v1/nodes/checkpoints/cold-next", "/v1/nodes/checkpoints/cold-authorize", "/v1/nodes/checkpoints/cold-complete", "/v1/nodes/checkpoints/next", "/v1/nodes/checkpoints/abort-authorize", "/v1/nodes/checkpoints/abort-complete",
		"/v1/nodes/checkpoints/discovery-authorize", "/v1/nodes/checkpoints/discovery-complete",
		"/v1/nodes/checkpoints/suspend-authorize", "/v1/nodes/checkpoints/suspend-complete",
		"/v1/nodes/checkpoints/resume-authorize", "/v1/nodes/checkpoints/resume-complete",
		"/v1/nodes/checkpoints/collect-authorize", "/v1/nodes/checkpoints/collect-complete", "/v1/nodes/checkpoints/cleanup-authorize", "/v1/nodes/checkpoints/cleanup-complete":
	default:
		return errors.New("invalid checkpoint endpoint")
	}

	raw, e := json.Marshal(input)
	if e != nil || len(raw) > limit {
		return errors.New("invalid checkpoint request size")
	}
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	client, tr, e := c.httpClient(true)
	origin := c.cfg.ServerURL
	c.mu.Unlock()
	if e != nil {
		return e
	}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
	if e != nil {
		return errors.New("invalid checkpoint endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	response, e := client.Do(req)
	if e != nil {
		return &RequestError{Retryable: true}
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if e != nil {
		return &RequestError{Retryable: true}
	}
	if len(body) > limit {
		return errors.New("checkpoint response exceeds bound")
	}
	if response.StatusCode != 200 {
		failure := &RequestError{Status: response.StatusCode, Retryable: response.StatusCode == 429 || response.StatusCode >= 500}
		if response.StatusCode == 409 {
			var refusal struct {
				Error  string `json:"error"`
				Reason string `json:"reason"`
			}
			// Only the typed canceled-transition answer is kept: it is the one
			// reason node logic acts on (flushTransitionResume).
			if json.Unmarshal(body, &refusal) == nil && refusal.Error == "conflict" && refusal.Reason == machines.TransitionCanceled {
				failure.Reason = refusal.Reason
			}
		}
		return failure
	}
	if decodeCommandFile(body, output) != nil {
		return errors.New("invalid checkpoint response")
	}
	return nil
}
