package userclient

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyPinnedFileTransfer checks an ID-only continuation against one complete
// saved request in the locked profile. It never learns an identity from a
// status or release reply. Only admission and preparation may extend a pin.
func (c *Client) VerifyPinnedFileTransfer(project, machine string, t FileTransfer) error {
	if err := c.authenticated(); err != nil {
		return err
	}
	if t.Command == nil || t.Descriptor == nil || validateTransfer(t, project, machine, t.ID) != nil {
		return ErrTransferBinding
	}
	ch, err := t.Command.SHA256()
	if err != nil {
		return ErrTransferBinding
	}
	dh, err := t.Descriptor.SHA256()
	if err != nil {
		return ErrTransferBinding
	}

	// Use the same directory descriptor and inventory bound as exec retention.
	fd, err := unix.Openat(c.store.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), "state")
	defer dir.Close()
	names, err := dir.Readdirnames(2052)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > 2051 {
		return ErrTransferBinding
	}
	found := false
	for _, name := range names {
		request, ok := strings.CutPrefix(name, "request-stream-")
		if !ok || !strings.HasSuffix(request, ".json") {
			continue
		}
		// A normal mutation named stream-* shares this filename prefix.
		var raw json.RawMessage
		if err := c.store.read(name, &raw); err != nil {
			return err
		}
		var candidate struct {
			TransferID string `json:"transfer_id"`
		}
		if !uniqueKeys(raw) || json.Unmarshal(raw, &candidate) != nil {
			return ErrTransferBinding
		}
		if candidate.TransferID != t.ID {
			continue
		}
		var saved streamRequestIdentity
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if found || !identifier.MatchString(strings.TrimSuffix(request, ".json")) || dec.Decode(&saved) != nil ||
			!saved.matches(c, project, machine) || saved.InputSHA256 != streamInputHash(t.Input) || saved.CommandSHA256 != ch || saved.DescriptorSHA256 != dh {
			return ErrTransferBinding
		}
		found = true
	}
	if !found {
		return ErrTransferBinding
	}
	return nil
}
