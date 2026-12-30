package nodeclient

import (
	"bytes"
	"context"

	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

type RuntimeExec func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error)

func (c *Client) SetRuntimeExec(f RuntimeExec) { c.mu.Lock(); defer c.mu.Unlock(); c.runtimeExec = f }

const execInboxLimit = 1024

type execState struct {
	Collectible  bool                     `json:"collectible,omitempty"`
	Window       int64                    `json:"request_window_unix,omitempty"`
	Version      int                      `json:"version"`
	ID           string                   `json:"exec_id"`
	Hash         string                   `json:"command_sha256"`
	ExpiresAt    time.Time                `json:"expires_at"`
	PrivateUntil time.Time                `json:"private_until"`
	Intent       bool                     `json:"intent"`
	Retired      bool                     `json:"retired"`
	Command      *guestexec.Command       `json:"command,omitempty"`
	Result       *guestexec.Result        `json:"result,omitempty"`
	ResultHash   string                   `json:"result_sha256,omitempty"`
	Completion   *machines.ExecCompletion `json:"completion,omitempty"`
}

func execResultHash(r guestexec.Result) string {
	r.StartedAt = r.StartedAt.UTC()
	r.CompletedAt = r.CompletedAt.UTC()
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func validExecCompletion(r machines.ExecCompletion, s execState) bool {
	return r.ExecID == s.ID && r.CommandSHA256 == s.Hash && r.ResultSHA256 == s.ResultHash && qualificationHex64.MatchString(r.ResultSHA256) && !r.ReceivedAt.IsZero()
}
func validExecState(s execState) bool {
	if s.Window != 0 && (s.Window < 1577836800 || s.Window >= 4102444800) {
		return false
	}
	if s.Version != 1 || !qualificationHex32.MatchString(s.ID) || !qualificationHex64.MatchString(s.Hash) || s.ExpiresAt.IsZero() || !s.PrivateUntil.Equal(s.ExpiresAt.Add(guestexec.ResultLifetime)) {
		return false
	}
	if s.Collectible && (s.Window == 0 || s.Completion == nil) {
		return false
	}
	if s.Completion != nil && !validExecCompletion(*s.Completion, s) {
		return false
	}
	if s.Retired {
		return s.Command == nil && s.Result == nil && (s.Completion != nil || !time.Now().Before(s.PrivateUntil))
	}
	if s.Command == nil || s.Command.RequestWindowUnix != s.Window || s.Command.Validate() != nil || s.Command.ExecID != s.ID || !s.Command.ExpiresAt.Equal(s.ExpiresAt) {
		return false
	}
	hash, _ := s.Command.SHA256()
	if hash != s.Hash {
		return false
	}
	if s.Result != nil && (!s.Intent || s.Result.ValidateFor(*s.Command) != nil || execResultHash(*s.Result) != s.ResultHash) {
		return false
	}
	return s.Completion == nil || s.Result != nil
}

// readExecFileAt is readExecFile for the record name below the journal
// directory descriptor (SEC-86).
func readExecFileAt(dir *os.File, name string) ([]byte, error) {
	file, e := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readExecRecord(file)
}

// readExecRecord checks and reads an opened exec record and closes it.
func readExecRecord(file *os.File) ([]byte, error) {
	defer file.Close()
	st, e := file.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 || st.Size() > 65536 {
		return nil, errUnsafeExecRecord
	}
	raw, e := io.ReadAll(io.LimitReader(file, 65537))
	if e != nil || len(raw) > 65536 {
		return nil, errExecRecordSize
	}
	return raw, syncJournal(file)
}

// All exec records must stay on the directory protected for this cycle.
// Each operation retains its own descriptor across a rename (SEC-90).
// A missing state root is never a missing inbox or retirement record.
func (c *Client) pinExecRoot() (*os.File, error) {
	root, err := pinStateRoot(c.cfg.StateDirectory)
	if os.IsNotExist(err) {
		return nil, errUnsafeStateDirectory
	}
	if err != nil {
		return nil, err
	}
	if !c.ownsExecRoot(root) {
		root.Close()
		return nil, errUnsafeStateDirectory
	}
	return root, nil
}

// Reopen the name after a blocking operation. The original shared lock
// still covers the cycle, but its directory may have moved in the meantime.
func (c *Client) checkExecRoot() error {
	root, err := c.pinExecRoot()
	if err != nil {
		return err
	}
	return root.Close()
}

func (c *Client) openExecInbox(create bool) (*os.File, error) {
	root, err := c.pinExecRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if create {
		return ensureJournalBelow(root, "guest-execs")
	}
	return openPrivateBeneath(root, "guest-execs", errUnsafeCommandInbox)
}

func (c *Client) saveExec(s execState) error {
	if !validExecState(s) {
		return errors.New("invalid exec inbox state")
	}
	// The journal is created, checked and written by descriptor beneath the
	// pinned state directory (SEC-90).
	dir, e := c.openExecInbox(true)
	if e != nil {
		return e
	}
	defer dir.Close()
	if _, e := readExecFileAt(dir, s.ID+".json"); e != nil && !os.IsNotExist(e) {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 65536 {
		return errExecRecordSize
	}
	return publishJournalRecordAt(dir, s.ID+".json", raw)
}
func (c *Client) readExecs() (map[string]execState, error) {
	out := map[string]execState{}
	// The inbox is read by descriptor beneath the pinned state directory
	// (SEC-86).
	dir, e := c.openExecInbox(false)
	if os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(execInboxLimit*2 + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > execInboxLimit*2 {
		return nil, errors.New("exec inbox exceeds bound")
	}
	for _, entry := range entries {
		raw, e := readExecFileAt(dir, entry.Name())
		if e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if e = unlinkJournalAt(dir, entry.Name()); e != nil {
				return nil, e
			}
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		var s execState
		if !strings.HasSuffix(entry.Name(), ".json") || decodeCommandFile(raw, &s) != nil || s.ID != id || !validExecState(s) {
			return nil, errors.New("invalid exec inbox")
		}
		if !time.Now().Before(s.PrivateUntil) && !s.Retired {
			s.Command = nil
			s.Result = nil
			s.Retired = true
			if e = c.saveExec(s); e != nil {
				return nil, e
			}
		}
		out[id] = s
	}
	if len(out) > execInboxLimit {
		return nil, errors.New("exec inbox identity retention required")
	}
	return out, syncJournal(dir)
}

// Snapshot the current TLS identity under mu, then release it before network or
// helper I/O. Rotation and lifecycle cleanup never wait for a 30-second exec.
func (c *Client) execPost(ctx context.Context, path string, input, output any) error {
	raw, e := json.Marshal(input)
	if e != nil || len(raw) > 65536 {
		return errors.New("invalid exec request size")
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
		return errors.New("invalid exec endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	response, e := client.Do(req)
	if e != nil {
		return &RequestError{Retryable: true}
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if e != nil {
		return &RequestError{Retryable: true}
	}
	if len(body) > 65536 {
		return errors.New("exec response exceeds bound")
	}
	if response.StatusCode != 200 {
		return &RequestError{Status: response.StatusCode, Retryable: response.StatusCode == 429 || response.StatusCode >= 500}
	}
	if decodeCommandFile(body, output) != nil {
		return errors.New("invalid exec response")
	}
	return nil
}
func (c *Client) flushExec(ctx context.Context, s execState) error {
	if s.Retired {
		return nil
	}
	if s.Command == nil {
		return errors.New("missing exec command")
	}
	command := *s.Command
	if s.Completion != nil {
		s.Retired = true
		s.Command = nil
		s.Result = nil
		return c.saveExec(s)
	}
	if s.Result == nil {
		floor, e := c.execRejectionFloor()
		if e != nil {
			return e
		}
		if !time.Now().Before(s.ExpiresAt) || (s.Window != 0 && s.Window <= floor) {
			s.Intent = true
			r := guestexec.Result{Version: 1, ExecID: s.ID, CommandSHA256: s.Hash, Status: "unknown", ErrorCode: "outcome_unknown", CompletedAt: time.Now().UTC()}
			s.Result = &r
		} else {
			var grant executiongrant.Grant
			e := c.execPost(ctx, "/v1/nodes/exec/authorize", map[string]string{"exec_id": s.ID, "command_sha256": s.Hash}, &grant)
			if e != nil {
				var request *RequestError
				if !errors.As(e, &request) || (request.Status != 403 && request.Status != 409) {
					return e
				}
				// A delivered command must not block unrelated queued work after its
				// authority is withdrawn. Without a durable send intent the helper was
				// never called, so rejection is known. With an intent, side effects are
				// uncertain and must remain UNKNOWN. Neither outcome authorizes a retry.
				status, code := "rejected", "unauthorized"
				if s.Intent {
					status, code = "unknown", "outcome_unknown"
				}
				s.Intent = true
				r := guestexec.Result{Version: 1, ExecID: s.ID, CommandSHA256: s.Hash, Status: status, ErrorCode: code, CompletedAt: time.Now().UTC()}
				s.Result = &r
			} else {
				p := grant.Payload
				if p.Scope != executiongrant.ExecScope || p.ExecOperationID != s.ID || p.CommandSHA256 != s.Hash || p.OperationID != command.StartOperationID || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGenerationSHA256 || !time.Now().Before(p.ExpiresAt) {
					return errors.New("invalid exec grant binding")
				}
				c.mu.Lock()
				helper, socket := c.runtimeExec, c.cfg.HelperSocket
				c.mu.Unlock()
				if helper == nil {
					return errors.New("exec helper unavailable")
				}
				s.Intent = true
				if e = c.saveExec(s); e != nil {
					return e
				}
				if e = c.checkExecRoot(); e != nil {
					return e
				}
				end := time.Now().Add(35 * time.Second)
				if command.ExpiresAt.Before(end) {
					end = command.ExpiresAt
				}
				if p.ExpiresAt.Before(end) {
					end = p.ExpiresAt
				}
				run, cancel := context.WithDeadline(ctx, end)
				r, e := helper(run, socket, command, grant)
				cancel()
				if e != nil {
					return errors.New("exec helper reply unavailable; durable intent retained")
				}
				if r.ValidateFor(command) != nil {
					return errors.New("invalid exec helper result")
				}
				r.StartedAt = r.StartedAt.UTC()
				r.CompletedAt = r.CompletedAt.UTC()
				s.Result = &r
			}
		}
		s.ResultHash = execResultHash(*s.Result)
		if e := c.saveExec(s); e != nil {
			return e
		}
	}
	var receipt machines.ExecCompletion
	if e := c.execPost(ctx, "/v1/nodes/exec/complete", map[string]any{"command": command, "result": s.Result}, &receipt); e != nil {
		return e
	}
	if !validExecCompletion(receipt, s) {
		return errors.New("invalid exec completion binding")
	}
	receipt.ReceivedAt = receipt.ReceivedAt.UTC()
	s.Completion = &receipt
	s.Collectible = s.Window != 0 && s.Result.Status == "completed" && s.Result.RetirementVersion == 1
	if e := c.saveExec(s); e != nil {
		return e
	}
	s.Command = nil
	s.Result = nil
	s.Retired = true
	return c.saveExec(s)
}

// ReconcileExec is independent from lifecycle reconciliation. One invocation
// recovers durable work before receiving at most one new command.
func (c *Client) ReconcileExec(ctx context.Context) (err error) {
	c.execMu.Lock()
	defer c.execMu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	c.mu.Lock()
	open := c.lock != nil
	node := c.state.NodeID
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	// A cooperating observer can exclude whole cycles between iterations.
	// Contention returns to the worker's cancellable retry loop before even
	// retirement discovery. Never defer an individual write or floor update.
	root, err := c.pinExecRoot()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := root.Close(); err == nil {
			err = closeErr
		}
	}()
	if err := syscall.Flock(int(root.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.checkExecRoot(); err != nil {
		return err
	}
	defer func() {
		if err == nil {
			// Include a nil /next reply in the final ownership check.
			err = c.checkExecRoot()
		}
	}()
	if e := c.flushExecRetirement(ctx); e != nil {
		return e
	}
	floor, e := c.compactExecInbox(time.Now())
	if e != nil {
		return e
	}
	records, e := c.readExecs()
	if e != nil {
		return e
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Saved results always precede fresh authorization or runtime checks.
	for _, id := range ids {
		s := records[id]
		if !s.Retired && s.Result != nil {
			if e = c.flushExec(ctx, s); e != nil {
				return e
			}
			s.Retired = true
			records[id] = s
		}
	}
	for _, id := range ids {
		s := records[id]
		if !s.Retired {
			if e = c.flushExec(ctx, s); e != nil {
				return e
			}
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if len(records) >= execInboxLimit {
		return errors.New("exec inbox retained identity capacity exhausted")
	}
	var response struct {
		Command *guestexec.Command `json:"command"`
	}
	if e = c.execPost(ctx, "/v1/nodes/exec/next", struct{}{}, &response); e != nil {
		return e
	}
	if response.Command == nil {
		return nil
	}
	command := *response.Command
	if command.Validate() != nil || command.NodeID != node || (command.RequestWindowUnix != 0 && command.RequestWindowUnix <= floor) {
		return errors.New("invalid assigned exec command")
	}
	hash, _ := command.SHA256()
	if old, ok := records[command.ExecID]; ok {
		if old.Hash != hash {
			return errors.New("exec identity changed")
		}
		return nil
	}
	s := execState{Window: command.RequestWindowUnix, Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Command: &command}
	if !time.Now().Before(s.PrivateUntil) {
		s.Command = nil
		s.Retired = true
	}
	if e = c.saveExec(s); e != nil {
		return e
	}
	return c.flushExec(ctx, s)
}

// RunExecWorker owns no lifecycle locks. Its caller must cancel and join it
// before closing Client. Retry reporting deliberately carries no private data.
func (c *Client) RunExecWorker(ctx context.Context, onRetry func()) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		e := c.ReconcileExec(ctx)
		wait := 2 * time.Second
		if e != nil {
			if ctx.Err() != nil {
				return
			}
			if onRetry != nil {
				onRetry()
			}
			wait = backoff
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		} else {
			backoff = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
