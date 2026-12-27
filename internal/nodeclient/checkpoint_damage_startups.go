package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const damageStartupJournal = "damage-startups"
const damageStartupOutbox = "damage-startup-outbox"

func startupPrefix(journal string) string {
	if journal == damageStartupOutbox {
		return "outgoing-"
	}
	return ""
}

const damageStartupLimit = 8 << 20

var pendingDamageStartup = regexp.MustCompile("^\\.pending-[0-9a-f]{16}$")

// The caller holds lifecycleMu. The checkpoint queue prunes completed
// entries, while these owners must survive until explicit retirement.
func (c *Client) readDamageStartupsLocked() (map[string]hostruntime.CheckpointDamageRecoveryResult, error) {
	return c.readStartupInventoryLocked(damageStartupJournal)
}

func (c *Client) readStartupInventoryLocked(journal string) (map[string]hostruntime.CheckpointDamageRecoveryResult, error) {
	if c.lock == nil {
		return nil, errors.New("closed recovery client")
	}
	dir, err := openCommandJournal(filepath.Join(c.cfg.StateDirectory, journal))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	records, _, _, err := c.damageStartupsAt(dir, journal)
	return records, err
}

func (c *Client) damageStartupsAt(dir *os.File, journal string) (map[string]hostruntime.CheckpointDamageRecoveryResult, int, int, error) {
	local := c.nodeIdentity.Load()
	entries, err := dir.ReadDir(1025)
	if local == nil || *local == "" || len(entries) > 1024 || err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, 0, errors.New("invalid recovery inventory")
	}
	records := make(map[string]hostruntime.CheckpointDamageRecoveryResult)
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		raw, err := readCommandFileAt(dir, name)
		if err != nil {
			return nil, 0, 0, err
		}
		total += len(raw)
		if total > damageStartupLimit {
			return nil, 0, 0, errors.New("recovery inventory exceeds bound")
		}
		// A staged file is never proof of acceptance. Preserve it and count
		// it towards retention even if the process died before linking it.
		if pendingDamageStartup.MatchString(name) {
			continue
		}
		var r hostruntime.CheckpointDamageRecoveryResult
		if decodeCommandFile(raw, &r) != nil || !r.ValidFor(r.Command) || r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID != *local || name != startupPrefix(journal)+r.Status.OperationID+"."+r.SHA256()+".json" {
			return nil, 0, 0, errors.New("invalid accepted recovery")
		}
		canonical, err := json.Marshal(r)
		if err != nil || !bytes.Equal(raw, canonical) {
			return nil, 0, 0, errors.New("noncanonical accepted recovery")
		}
		if _, exists := records[r.Status.OperationID]; exists {
			return nil, 0, 0, errors.New("duplicate accepted recovery")
		}
		records[r.Status.OperationID] = r
	}
	if err = syncJournal(dir); err != nil {
		return nil, 0, 0, err
	}
	return records, total, len(entries), nil
}

// confirmDamageStartup looks up an already applied result. It cannot
// submit startup evidence, apply an assignment or request a new boot.
func (c *Client) confirmDamageStartup(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	return c.confirmDamageStartupLocked(ctx, r)
}

func (c *Client) confirmDamageStartupLocked(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult) error {
	local := c.nodeIdentity.Load()
	h := r.SHA256()
	if c.lock == nil || local == nil || h == "" || *local != r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID {
		return errors.New("invalid local recovery startup")
	}
	var out struct {
		Receipt machines.DamageStartupReceipt `json:"receipt"`
	}
	if err := c.post(ctx, "/v1/nodes/checkpoints/damage-startup-receipt", map[string]string{"operation_id": r.Status.OperationID, "result_sha256": h}, &out, true); err != nil {
		return err
	}
	if out.Receipt.ResultSHA256 != h {
		return errors.New("wrong startup receipt")
	}
	return c.saveDamageStartupLocked(r, out.Receipt)
}

// Save only after the control plane confirms the dedicated startup
// observation. This record never authorizes a launch or a stop.
func (c *Client) saveDamageStartupLocked(r hostruntime.CheckpointDamageRecoveryResult, receipt machines.DamageStartupReceipt) error {
	a := receipt.Observation
	local := c.nodeIdentity.Load()
	if c.lock == nil || local == nil || !r.ValidFor(r.Command) {
		return errors.New("invalid recovery startup")
	}
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	op := r.Status.OperationID
	if receipt.ResultSHA256 != r.SHA256() || *local != source.NodeID || a.NodeID != *local || a.MachineID != source.MachineID || a.ReportKey != op || a.OperationID != op || a.CommandSHA != r.Status.CommandSHA256 || !a.Applied || !a.ReservationsHeld || a.ReceivedAt.IsZero() || a.ReportedState != "running" || a.ObservedState != "running" {
		return errors.New("unconfirmed recovery startup")
	}
	return c.writeStartupLocked(damageStartupJournal, r)
}

func (c *Client) writeStartupLocked(journal string, r hostruntime.CheckpointDamageRecoveryResult) error {
	local := c.nodeIdentity.Load()
	if c.lock == nil || local == nil || !r.ValidFor(r.Command) || r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID != *local {
		return errors.New("invalid local startup")
	}
	op := r.Status.OperationID
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > 65536 {
		return errors.New("recovery startup exceeds bound")
	}
	dir, err := c.ensureCommandJournal(journal)
	if err != nil {
		return err
	}
	defer dir.Close()
	records, total, count, err := c.damageStartupsAt(dir, journal)
	if err != nil {
		return err
	}
	if prior, ok := records[op]; ok {
		existing, err := json.Marshal(prior)
		if err != nil || !bytes.Equal(existing, raw) {
			return errors.New("conflicting recovery startup")
		}
		return nil
	}
	if count+2 > 1024 || total+2*len(raw) > damageStartupLimit {
		return errors.New("recovery startup retention required")
	}
	return publishDamageRecordAt(dir, startupPrefix(journal)+op+"."+r.SHA256()+".json", raw)
}

// Both startup and initial stop intent require a complete file before
// publication, with no replacement of an existing record.
func publishDamageRecordAt(dir *os.File, name string, raw []byte) error {
	pending, f, err := createPendingAt(dir)
	if err != nil {
		return err
	}
	defer unlinkJournalAt(dir, pending)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = syncJournal(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Publish only the complete, synced file. Never replace another owner.
	if err = linkJournalAt(dir, pending, name); err != nil {
		return err
	}
	return syncJournal(dir)
}
