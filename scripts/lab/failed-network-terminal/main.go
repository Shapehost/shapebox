// failed-network-terminal validates supplied typed receipts; it does not observe
// a host, authenticate a CP response, or authorize endpoint mutation.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"os"
)

type pins struct{ Resume, Checkpoint, Start, Peer, PeerCommand string }

var d03 = pins{"b06461c93e1c8b27d5e69da2dc46b7c3", "2e508772ddd7aca23775e6485bb725ac", "57a8ea4e208c50ef49133fb5d66a1c73", "5a393fc9b4f83e409cb76a8d6f4d8746", "64b5978f02251d7d20c733cc9a20271b45054f0a2e90e6cd4065984085b9ad4e"}

type evidence struct {
	Cleanup hostruntime.OrdinaryResumeCleanupResult `json:"cleanup"`
	Peer    hostruntime.DeleteReceipt               `json:"peer"`
}

func validate(e evidence, p pins) (map[string]any, error) {
	c := e.Cleanup.Command
	r := c.Disposal.Command.Recovery.Command.Resume
	if !e.Cleanup.ValidFor(c) || !e.Peer.Valid() || r.Identity.OperationID != p.Resume || r.Manifest.CheckpointID != p.Checkpoint || c.StartOperationID != p.Start || e.Peer.OriginalOperationID != p.Peer || e.Peer.CommandSHA256 != p.PeerCommand {
		return nil, errors.New("typed terminal receipts rejected")
	}
	if p == d03 && (len(c.Checkpoints) != 13 || c.Disposal.Command.Recovery.Command.Prepared.BootID != "d7a1d856-0f6c-4926-9782-064907e41b68") {
		return nil, errors.New("wrong failed-run chain")
	}
	peer, _ := json.Marshal(e.Peer)
	h := sha256.Sum256(peer)
	return map[string]any{"version": 1, "scope": "failed_d03_typed_receipts", "resume_operation_id": p.Resume, "checkpoint_id": p.Checkpoint, "start_operation_id": p.Start, "peer_original_operation_id": p.Peer, "peer_command_sha256": p.PeerCommand, "cleanup_operation_id": c.OperationID, "cleanup_sha256": e.Cleanup.SHA256(), "recovery_sha256": c.Disposal.Command.Recovery.SHA256(), "disposal_sha256": c.Disposal.SHA256(), "peer_delete_operation_id": e.Peer.DeleteOperationID, "peer_delete_sha256": hex.EncodeToString(h[:]), "cleanup_completed_at": e.Cleanup.CompletedAt, "peer_deleted_at": e.Peer.DeletedAt}, nil
}
func run(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("input bound")
	}
	// Duplicate keys are refused recursively, including nested typed receipts.
	if err = unique(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var e evidence
	if err = dec.Decode(&e); err != nil {
		return errors.New("invalid evidence")
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing input")
	}
	result, err := validate(e, d03)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
func unique(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		v, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if v == '{' {
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errors.New("duplicate key")
				}
				seen[s] = true
				if e = walk(); e != nil {
					return e
				}
			}
		} else if v == '[' {
			for d.More() {
				if e = walk(); e != nil {
					return e
				}
			}
		} else {
			return errors.New("invalid delimiter")
		}
		_, e = d.Token()
		return e
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}
func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "failed d03 typed evidence rejected")
		os.Exit(1)
	}
}
