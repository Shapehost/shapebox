package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// ReceiveCommand durably records assignment receipt only. It never executes a
// runtime, changes observed machine state, or treats receipt as execution authority.
func (c *Client) ReceiveCommand(ctx context.Context) (*machines.CommandReceipt, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.lock == nil {
		return nil, errors.New("client closed")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	commands, receipts, e := c.readCommandInbox(dir)
	if e != nil {
		return nil, e
	}
	pending := []string{}
	for id := range commands {
		if _, ok := receipts[id]; !ok {
			pending = append(pending, id)
		}
	}
	sort.Strings(pending)
	var command machines.Command
	if len(pending) > 0 {
		command = commands[pending[0]]
	} else {
		var next struct {
			Command *machines.Command `json:"command"`
		}
		if e = c.post(ctx, "/v1/nodes/commands/next", struct{}{}, &next, true); e != nil {
			return nil, e
		}
		if next.Command == nil {
			return nil, nil
		}
		command = *next.Command
		if !command.Valid() || command.NodeID != c.nodeID() {
			return nil, errors.New("invalid assigned command")
		}
		if old, ok := commands[command.OperationID]; ok {
			if old.SHA256() != command.SHA256() {
				return nil, errors.New("assignment changed after persistence")
			}
		} else if len(commands) >= 1024 {
			return nil, errors.New("command inbox retention required")
		}
	}
	body, e := canonicalCommand(command)
	if e != nil {
		return nil, e
	}
	if e = c.ensureCommandInbox(dir); e != nil {
		return nil, e
	}
	if e = writeCommandImmutable(dir, command.OperationID+".command.json", body); e != nil {
		return nil, e
	}
	var receipt machines.CommandReceipt
	if e = c.post(ctx, "/v1/nodes/commands/ack", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &receipt, true); e != nil {
		return nil, e
	}
	if !validCommandReceipt(receipt, command) {
		return nil, errors.New("invalid assignment receipt acknowledgement")
	}
	receipt.ReceivedAt = receipt.ReceivedAt.UTC()
	raw, e := json.Marshal(receipt)
	if e != nil {
		return nil, e
	}
	if e = writeCommandImmutable(dir, command.OperationID+".receipt.json", raw); e != nil {
		return nil, e
	}
	return &receipt, nil
}
func canonicalCommand(command machines.Command) ([]byte, error) {
	raw, e := json.Marshal(command)
	if e != nil {
		return nil, e
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if e = decoder.Decode(&value); e != nil {
		return nil, e
	}
	raw, e = json.Marshal(value)
	if e != nil || len(raw) > 65536 {
		return nil, errors.New("command exceeds inbox bound")
	}
	return raw, nil
}
func validCommandReceipt(r machines.CommandReceipt, c machines.Command) bool {
	return r.OperationID == c.OperationID && r.AssignmentID == c.AssignmentID && r.NodeID == c.NodeID && r.CommandSHA256 == c.SHA256() && r.Scope == "assignment_received" && !r.Executed && !r.ReceivedAt.IsZero()
}
func decodeCommandFile(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(value); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing inbox data")
	}
	return nil
}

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
func (c *Client) ensureCommandInbox(dir string) error {
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if e := commandDirectorySafe(dir); e != nil {
		return e
	}
	// A prior call may have created the directory but failed before publishing
	// its parent entry durably. Re-sync that entry on every retry before ACK.
	return syncQualificationDir(c.cfg.StateDirectory)
}
func readCommandFile(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readCommandRecord(os.NewFile(uintptr(fd), path))
}

// readCommandFileAt is readCommandFile for the record name below the journal
// directory descriptor (SEC-86).
func readCommandFileAt(dir *os.File, name string) ([]byte, error) {
	f, e := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	return readCommandRecord(f)
}

// readCommandRecord checks and reads an opened command record and closes it.
func readCommandRecord(f *os.File) ([]byte, error) {
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || st.Size() > 65536 {
		return nil, errUnsafeCommandRecord
	}
	data, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, e
	}
	if len(data) > 65536 {
		return nil, errCommandRecordBound
	}
	return data, nil
}

// readCommandInbox reads the durable inbox. The caller holds lifecycleMu and
// not mu.
func (c *Client) readCommandInbox(dir string) (map[string]machines.Command, map[string]machines.CommandReceipt, error) {
	node := c.nodeID()
	commands := map[string]machines.Command{}
	receipts := map[string]machines.CommandReceipt{}
	if e := commandDirectorySafe(dir); os.IsNotExist(e) {
		return commands, receipts, nil
	} else if e != nil {
		return nil, nil, e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, nil, e
	}
	if len(entries) > 2048 {
		return nil, nil, errors.New("command inbox exceeds bound")
	}
	for _, entry := range entries {
		name := entry.Name()
		var id string
		switch {
		case strings.HasSuffix(name, ".command.json"):
			id = strings.TrimSuffix(name, ".command.json")
			if !qualificationHex32.MatchString(id) {
				return nil, nil, errors.New("invalid command record name")
			}
			data, e := readCommandFile(filepath.Join(dir, name))
			if e != nil {
				return nil, nil, e
			}
			var command machines.Command
			if decodeCommandFile(data, &command) != nil || !command.Valid() || command.OperationID != id || command.NodeID != node {
				return nil, nil, errors.New("invalid persisted command")
			}
			commands[id] = command
		case strings.HasSuffix(name, ".receipt.json"):
			id = strings.TrimSuffix(name, ".receipt.json")
			if !qualificationHex32.MatchString(id) {
				return nil, nil, errors.New("invalid receipt record name")
			}
			data, e := readCommandFile(filepath.Join(dir, name))
			if e != nil {
				return nil, nil, e
			}
			var receipt machines.CommandReceipt
			if decodeCommandFile(data, &receipt) != nil {
				return nil, nil, errors.New("invalid persisted receipt")
			}
			receipts[id] = receipt
		default:
			return nil, nil, errors.New("unknown command inbox entry")
		}
	}
	if len(commands) > 1024 {
		return nil, nil, errors.New("command inbox exceeds bound")
	}
	for id, receipt := range receipts {
		command, ok := commands[id]
		if !ok || !validCommandReceipt(receipt, command) {
			return nil, nil, errors.New("orphan or conflicting command receipt")
		}
	}
	return commands, receipts, nil
}
func writeCommandImmutable(dir, name string, data []byte) error {
	path := filepath.Join(dir, name)
	fd, e := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, e := readCommandFile(path)
		if e != nil {
			return e
		}
		if !bytes.Equal(old, data) {
			return errors.New("immutable command record conflict")
		}
		fd, e = syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		if e = f.Sync(); e != nil {
			return e
		}
		return syncQualificationDir(dir)
	}
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}
