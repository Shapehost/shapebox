package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/machines"
)

type RuntimeFile func(context.Context, string, guestfile.Command, executiongrant.Grant) (guestfile.Result, error)

func (c *Client) SetRuntimeFile(f RuntimeFile) { c.mu.Lock(); defer c.mu.Unlock(); c.runtimeFile = f }

const fileInboxLimit = 1024

type fileState struct {
	Version      int                      `json:"version"`
	ID           string                   `json:"file_id"`
	Hash         string                   `json:"command_sha256"`
	ExpiresAt    time.Time                `json:"expires_at"`
	PrivateUntil time.Time                `json:"private_until"`
	Intent       bool                     `json:"intent"`
	Retired      bool                     `json:"retired"`
	Command      *guestfile.Command       `json:"command,omitempty"`
	Result       *guestfile.Result        `json:"result,omitempty"`
	ResultHash   string                   `json:"result_sha256,omitempty"`
	Completion   *machines.FileCompletion `json:"completion,omitempty"`
}

func fileResultHash(r guestfile.Result) string {
	r.StartedAt = r.StartedAt.UTC()
	r.CompletedAt = r.CompletedAt.UTC()
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func validFileCompletion(r machines.FileCompletion, s fileState) bool {
	return r.FileID == s.ID && r.CommandSHA256 == s.Hash && r.ResultSHA256 == s.ResultHash && qualificationHex64.MatchString(r.ResultSHA256) && !r.ReceivedAt.IsZero()
}
func validFileState(s fileState) bool {
	if s.Version != 1 || !qualificationHex32.MatchString(s.ID) || !qualificationHex64.MatchString(s.Hash) || s.ExpiresAt.IsZero() || !s.PrivateUntil.Equal(s.ExpiresAt.Add(guestfile.ResultLifetime)) {
		return false
	}
	if s.ResultHash != "" && !qualificationHex64.MatchString(s.ResultHash) {
		return false
	}
	if s.Completion != nil && !validFileCompletion(*s.Completion, s) {
		return false
	}
	if s.Retired {
		return s.Command == nil && s.Result == nil && (s.Completion != nil || !time.Now().Before(s.PrivateUntil))
	}
	if s.Command == nil || s.Command.Validate() != nil || s.Command.FileID != s.ID || !s.Command.ExpiresAt.Equal(s.ExpiresAt) {
		return false
	}
	hash, _ := s.Command.SHA256()
	if hash != s.Hash {
		return false
	}
	if s.Result == nil && s.ResultHash != "" {
		return false
	}
	if s.Result != nil && (!s.Intent || s.Result.ValidateFor(*s.Command) != nil || fileResultHash(*s.Result) != s.ResultHash) {
		return false
	}
	return s.Completion == nil || s.Result != nil
}
func readFileState(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return readFileRecord(os.NewFile(uintptr(fd), path))
}

// readFileStateAt is readFileState for the record name below the journal
// directory descriptor (SEC-86).
func readFileStateAt(dir *os.File, name string) ([]byte, error) {
	file, e := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readFileRecord(file)
}

// readFileRecord checks and reads an opened file record and closes it.
func readFileRecord(file *os.File) ([]byte, error) {
	defer file.Close()
	st, e := file.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 || st.Size() > 65536 {
		return nil, errUnsafeFileRecord
	}
	raw, e := io.ReadAll(io.LimitReader(file, 65537))
	if e != nil || len(raw) > 65536 || int64(len(raw)) != st.Size() {
		return nil, errFileRecordSize
	}
	return raw, file.Sync()
}
func (c *Client) saveFile(s fileState) error {
	if !validFileState(s) {
		return errors.New("invalid file inbox state")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "guest-files")
	if e := c.ensureCommandInbox(dir); e != nil {
		return e
	}
	path := filepath.Join(dir, s.ID+".json")
	if _, e := readFileState(path); e != nil && !os.IsNotExist(e) {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 65536 {
		return errFileRecordSize
	}
	file, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	name := file.Name()
	defer os.Remove(name)
	if e = file.Chmod(0600); e != nil {
		file.Close()
		return e
	}
	if _, e = file.Write(raw); e != nil {
		file.Close()
		return e
	}
	if e = file.Sync(); e != nil {
		file.Close()
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}
func (c *Client) readFiles(ctx context.Context) (map[string]fileState, error) {
	out := map[string]fileState{}
	// The inbox is read by descriptor beneath the pinned state directory
	// (SEC-86).
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "guest-files"))
	if os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(fileInboxLimit*2 + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > fileInboxLimit*2 {
		return nil, errors.New("file inbox exceeds bound")
	}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		raw, e := readFileStateAt(dir, entry.Name())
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
		var s fileState
		if !strings.HasSuffix(entry.Name(), ".json") || decodeCommandFile(raw, &s) != nil || s.ID != id || !validFileState(s) {
			return nil, errors.New("invalid file inbox")
		}
		if !time.Now().Before(s.PrivateUntil) && !s.Retired {
			s.Command = nil
			s.Result = nil
			s.Retired = true
			if e = c.saveFile(s); e != nil {
				return nil, e
			}
		}
		out[id] = s
	}
	if len(out) > fileInboxLimit {
		return nil, errors.New("file inbox identity retention required")
	}
	return out, dir.Sync()
}

// Reuse the bounded authenticated POST transport, which releases the identity
// mutex before any network I/O. File reconciliation has its own worker lock.
func (c *Client) filePost(ctx context.Context, path string, input, output any) error {
	return c.execPost(ctx, path, input, output)
}
func (c *Client) flushFile(ctx context.Context, s fileState) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if s.Retired {
		return nil
	}
	if !time.Now().Before(s.PrivateUntil) {
		s.Command = nil
		s.Result = nil
		s.Retired = true
		return c.saveFile(s)
	}
	if s.Command == nil {
		return errors.New("missing file command")
	}
	command := *s.Command
	if s.Completion != nil {
		s.Retired = true
		s.Command = nil
		s.Result = nil
		return c.saveFile(s)
	}
	if s.Result == nil {
		if s.Intent {
			// The previous process may have sent bytes. Never reauthorize or call the
			// helper again, even with the same ID; preserve uncertainty durably.
			r := guestfile.Result{Version: 1, FileID: s.ID, CommandSHA256: s.Hash, Status: "unknown", ErrorCode: "intent_without_result", CompletedAt: time.Now().UTC()}
			s.Result = &r
		} else if !time.Now().Before(s.ExpiresAt) {
			s.Intent = true
			r := guestfile.Result{Version: 1, FileID: s.ID, CommandSHA256: s.Hash, Status: "unknown", ErrorCode: "outcome_unknown", CompletedAt: time.Now().UTC()}
			s.Result = &r
		} else {
			var grant executiongrant.Grant
			e := c.filePost(ctx, "/v1/nodes/files/authorize", map[string]string{"file_id": s.ID, "command_sha256": s.Hash}, &grant)
			if e != nil {
				var request *RequestError
				if !errors.As(e, &request) || (request.Status != 403 && request.Status != 409) {
					return e
				}
				// A delivered command must not block unrelated queued work after its
				// authority is withdrawn. Without a durable send intent the helper was
				// never called, so rejection is known. Started intents were already
				// resolved to UNKNOWN above without any reauthorization.
				status, code := "rejected", "unauthorized"
				s.Intent = true
				r := guestfile.Result{Version: 1, FileID: s.ID, CommandSHA256: s.Hash, Status: status, ErrorCode: code, CompletedAt: time.Now().UTC()}
				s.Result = &r
			} else {
				p := grant.Payload
				if p.Scope != executiongrant.FileScope || p.FileOperationID != s.ID || p.CommandSHA256 != s.Hash || p.OperationID != command.StartOperationID || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGenerationSHA256 || !time.Now().Before(p.ExpiresAt) {
					return errors.New("invalid file grant binding")
				}
				c.mu.Lock()
				helper, socket := c.runtimeFile, c.cfg.HelperSocket
				c.mu.Unlock()
				if helper == nil {
					return errors.New("file helper unavailable")
				}
				if e = ctx.Err(); e != nil {
					return e
				}
				s.Intent = true
				if e = c.saveFile(s); e != nil {
					return e
				}
				end := time.Now().Add(35 * time.Second)
				if command.ExpiresAt.Before(end) {
					end = command.ExpiresAt
				}
				if p.ExpiresAt.Before(end) {
					end = p.ExpiresAt
				}
				if e = ctx.Err(); e != nil {
					return e
				}
				run, cancel := context.WithDeadline(ctx, end)
				r, e := helper(run, socket, command, grant)
				cancel()
				if e != nil {
					return errors.New("file helper reply unavailable; durable intent retained")
				}
				if r.ValidateFor(command) != nil {
					return errors.New("invalid file helper result")
				}
				r.StartedAt = r.StartedAt.UTC()
				r.CompletedAt = r.CompletedAt.UTC()
				s.Result = &r
			}
		}
		s.ResultHash = fileResultHash(*s.Result)
		if e := c.saveFile(s); e != nil {
			return e
		}
	}
	if !time.Now().Before(s.PrivateUntil) {
		s.Command = nil
		s.Result = nil
		s.Retired = true
		return c.saveFile(s)
	}
	var receipt machines.FileCompletion
	if e := c.filePost(ctx, "/v1/nodes/files/complete", map[string]any{"command": command, "result": s.Result}, &receipt); e != nil {
		return e
	}
	if !validFileCompletion(receipt, s) {
		return errors.New("invalid file completion binding")
	}
	receipt.ReceivedAt = receipt.ReceivedAt.UTC()
	s.Completion = &receipt
	if e := c.saveFile(s); e != nil {
		return e
	}
	s.Command = nil
	s.Result = nil
	s.Retired = true
	return c.saveFile(s)
}

// ReconcileFile is independent from lifecycle reconciliation. One invocation
// recovers durable work before receiving at most one new command.
func (c *Client) ReconcileFile(ctx context.Context) error {
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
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
	records, e := c.readFiles(ctx)
	if e != nil {
		return e
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Saved results always precede fresh authorization or runtime checks.
	// Bound recovery per pass so a queue of slow HTTP requests cannot postpone
	// the next whole-inbox TTL sweep indefinitely.
	recovered := false
	for _, id := range ids {
		s := records[id]
		if !s.Retired && s.Result != nil {
			if e = c.flushFile(ctx, s); e != nil {
				return e
			}
			s.Retired = true
			records[id] = s
			recovered = true
			break
		}
	}
	for _, id := range ids {
		if recovered {
			break
		}
		s := records[id]
		if !s.Retired {
			if e = c.flushFile(ctx, s); e != nil {
				return e
			}
			s.Retired = true
			records[id] = s
			break
		}
	}
	// Never fetch fresh work while older durable work remains. The next pass
	// begins with a full expiry sweep before recovering the next old operation.
	for _, s := range records {
		if !s.Retired {
			return nil
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if len(records) >= fileInboxLimit {
		return nil
	}
	var response struct {
		Command *guestfile.Command `json:"command"`
	}
	if e = c.filePost(ctx, "/v1/nodes/files/next", struct{}{}, &response); e != nil {
		return e
	}
	if response.Command == nil {
		return nil
	}
	command := *response.Command
	if command.Validate() != nil || command.NodeID != node {
		return errors.New("invalid assigned file command")
	}
	hash, _ := command.SHA256()
	if old, ok := records[command.FileID]; ok {
		if old.Hash != hash {
			return errors.New("file identity changed")
		}
		return nil
	}
	s := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestfile.ResultLifetime), Command: &command}
	if !time.Now().Before(s.PrivateUntil) {
		s.Command = nil
		s.Retired = true
	}
	if e = c.saveFile(s); e != nil {
		return e
	}
	return c.flushFile(ctx, s)
}

// RunFileWorker owns no lifecycle locks. Its caller must cancel and join it
// before closing Client. Retry reporting deliberately carries no private data.
func (c *Client) RunFileWorker(ctx context.Context, onRetry func()) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		e := c.ReconcileFile(ctx)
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
