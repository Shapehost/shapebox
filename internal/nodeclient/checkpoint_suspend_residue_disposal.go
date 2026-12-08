package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// SuspendResidueDisposer asks the helper to dispose of the residue of one R4
// suspend (CKP-105 follow-up, slice S5b of
// docs/design/checkpoint-post-pause-recovery.md).
type SuspendResidueDisposer func(context.Context, string, hostruntime.SuspendResidueDisposalCommand, executiongrant.Grant) (hostruntime.SuspendResidueDisposalResult, error)

// SuspendResidueDisposalLookup is the node's one lookup after a lost helper
// response: the receipt when there is one, and whether the disposal intent
// exists without one.
type SuspendResidueDisposalLookup func(context.Context, string, hostruntime.SuspendResidueDisposalCommand) (*hostruntime.SuspendResidueDisposalResult, bool, error)

// SetSuspendResidueDisposer installs the helper disposal and its lookup. With
// both, and a helper socket, the heartbeat advertises
// machines.SuspendResidueDisposalCapability and the node delivers the
// platform operator's R4 residue disposals.
func (c *Client) SetSuspendResidueDisposer(dispose SuspendResidueDisposer, lookup SuspendResidueDisposalLookup) {
	c.setLifecycleHook(func() { c.suspendResidueDisposer, c.suspendResidueLookup = dispose, lookup })
}

// suspendResidueDisposalAdvertised reports whether the heartbeat advertises
// the S5b capability. The caller holds mu.
func (c *Client) suspendResidueDisposalAdvertised() bool {
	return c.suspendResidueDisposer != nil && c.suspendResidueLookup != nil && c.cfg.HelperSocket != ""
}

// suspendDisposalDirectory holds one record per delivered disposal: the
// command, whether the helper may have been called (Intent, saved before the
// call), the helper's receipt, and whether the CP recorded it. It is separate
// from the checkpoint journal, whose records and strict decoding stay
// unchanged (as S1's checkpoint-suspend-failures).
const suspendDisposalDirectory = "checkpoint-suspend-disposals"

// suspendDisposalRecordLimit bounds the directory.
const suspendDisposalRecordLimit = 64

var suspendDisposalRecordName = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)

type suspendDisposalRecord struct {
	Version   int                                       `json:"version"`
	Command   hostruntime.SuspendResidueDisposalCommand `json:"command"`
	Intent    bool                                      `json:"intent"`
	Result    *hostruntime.SuspendResidueDisposalResult `json:"result,omitempty"`
	Completed bool                                      `json:"completed,omitempty"`
}

func (r suspendDisposalRecord) valid() bool {
	if r.Version != 1 || !r.Command.Valid() {
		return false
	}
	if r.Result != nil && (!r.Intent || !r.Result.ValidFor(r.Command)) {
		return false
	}
	return !r.Completed || r.Result != nil
}

// readSuspendDisposal reads the record of operation by descriptor beneath
// the pinned state directory (SEC-86, SEC-90). A missing journal or record
// is no record.
func (c *Client) readSuspendDisposal(operation string) (*suspendDisposalRecord, error) {
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, suspendDisposalDirectory))
	if os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	return readSuspendDisposalAt(dir, operation)
}

// readSuspendDisposalAt reads the record of operation below the journal
// descriptor.
func readSuspendDisposalAt(dir *os.File, operation string) (*suspendDisposalRecord, error) {
	raw, e := readCommandFileAt(dir, operation+".json")
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r suspendDisposalRecord
	if decodeCommandFile(raw, &r) != nil || !r.valid() || r.Command.OperationID != operation {
		return nil, errors.New("invalid checkpoint suspend disposal record")
	}
	return &r, nil
}

// saveSuspendDisposal writes r durably, bounded by
// suspendDisposalRecordLimit. The journal is created, checked and written by
// descriptor beneath the pinned state directory (SEC-90): a temporary file
// created O_EXCL below the descriptor, fsynced, renamed over the record below
// it, and the directory fsynced through it.
func (c *Client) saveSuspendDisposal(r suspendDisposalRecord) error {
	if !r.valid() {
		return errors.New("invalid checkpoint suspend disposal record")
	}
	dir, e := c.ensureCommandJournal(suspendDisposalDirectory)
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") || entry.Name() == r.Command.OperationID+".json" {
			continue
		}
		if !suspendDisposalRecordName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			return errors.New("invalid checkpoint suspend disposal inventory")
		}
		count++
	}
	if count >= suspendDisposalRecordLimit {
		return errors.New("checkpoint suspend disposal record bound")
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 65536 {
		return errors.New("invalid checkpoint suspend disposal record size")
	}
	return publishJournalRecordAt(dir, r.Command.OperationID+".json", raw)
}

// suspendDisposalNext is the CP's answer to suspend-residue-next.
type suspendDisposalNext struct {
	Disposal *machines.SuspendResidueDisposalOperation `json:"disposal"`
}

// ReconcileSuspendResidueDisposals delivers the node's oldest pending R4
// residue disposal: it journals the command, obtains a grant, saves the
// intent, calls the helper (after a lost response, one lookup first) and
// posts the receipt. Every outcome is logged (checkpoint_suspend_residue_
// disposal). A helper refusal ends this pass; the command stays pending at
// the CP, which keeps every hold.
func (c *Client) ReconcileSuspendResidueDisposals(ctx context.Context) error {
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	c.mu.Lock()
	open, node, dispose, lookup, socket := c.lock != nil, c.state.NodeID, c.suspendResidueDisposer, c.suspendResidueLookup, c.cfg.HelperSocket
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	if dispose == nil || lookup == nil || socket == "" {
		return nil
	}
	// The record bound limits retained work, not the node's lifetime count
	// of disposals: a record the CP acknowledged is removed first.
	if e := c.pruneCompletedSuspendDisposals(); e != nil {
		return e
	}
	var next suspendDisposalNext
	if e := c.post(ctx, "/v1/nodes/checkpoints/suspend-residue-next", struct{}{}, &next, true); e != nil {
		var refused *RequestError
		if errors.As(e, &refused) && (refused.Status == 404 || refused.Status == 403) {
			// A control plane without the route.
			return nil
		}
		return e
	}
	if next.Disposal == nil {
		return nil
	}
	o := next.Disposal
	q := o.Command
	if !q.Valid() || q.OperationID != o.OperationID || q.Suspend().CheckpointID != o.CheckpointID || q.Suspend().Source.NodeID != node || o.NodeID != node || o.Receipt != nil {
		return errors.New("invalid suspend residue disposal delivery")
	}
	outcome := func(v string, attrs ...any) {
		slog.Info("checkpoint_suspend_residue_disposal", append([]any{"checkpoint_id", o.CheckpointID, "operation_id", o.OperationID, "outcome", v}, attrs...)...)
	}
	r, e := c.readSuspendDisposal(q.OperationID)
	if e != nil {
		return e
	}
	if r == nil {
		r = &suspendDisposalRecord{Version: 1, Command: q}
		if e = c.saveSuspendDisposal(*r); e != nil {
			return e
		}
	} else if !reflect.DeepEqual(r.Command, q) && !sameCheckpointJSON(r.Command, q) {
		return errors.New("suspend residue disposal command changed")
	}
	if r.Result == nil && r.Intent {
		// A lost response: the helper answers from its journal first.
		found, _, e := lookup(ctx, socket, q)
		if e != nil {
			outcome("lookup_unavailable")
			return e
		}
		if found != nil {
			if !found.ValidFor(q) {
				return errors.New("invalid suspend residue disposal lookup")
			}
			r.Result = found
			if e = c.saveSuspendDisposal(*r); e != nil {
				return e
			}
		}
	}
	if r.Result == nil {
		var reply struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if e = c.post(ctx, "/v1/nodes/checkpoints/suspend-residue-authorize", map[string]string{"operation_id": q.OperationID, "command_sha256": q.SHA256()}, &reply, true); e != nil {
			outcome("authorize_refused")
			return e
		}
		g := reply.Grant.Payload
		src := q.Suspend().Source
		now := time.Now().UTC()
		if g.Scope != executiongrant.CheckpointSuspendResidueDisposalScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != src.NodeGenerationSHA256 || g.OperationID != q.OperationID || !now.Before(g.ExpiresAt) {
			outcome("binding_mismatch")
			return errors.New("invalid suspend residue disposal grant binding")
		}
		// The intent is durable before the helper may act.
		r.Intent = true
		if e = c.saveSuspendDisposal(*r); e != nil {
			return e
		}
		call, cancel := context.WithDeadline(ctx, g.ExpiresAt)
		result, e := dispose(call, socket, q, reply.Grant)
		cancel()
		if e != nil {
			outcome("helper_refused")
			return e
		}
		if !result.ValidFor(q) {
			outcome("invalid_receipt")
			return errors.New("invalid suspend residue disposal receipt")
		}
		r.Result = &result
		if e = c.saveSuspendDisposal(*r); e != nil {
			return e
		}
	}
	var reply struct {
		Disposal machines.SuspendResidueDisposalOperation `json:"disposal"`
		Replayed bool                                     `json:"replayed"`
	}
	if e = c.post(ctx, "/v1/nodes/checkpoints/suspend-residue-complete", r.Result, &reply, true); e != nil {
		outcome("complete_refused")
		return e
	}
	if reply.Disposal.Receipt == nil || !sameCheckpointJSON(*reply.Disposal.Receipt, *r.Result) {
		outcome("acknowledgment_mismatch")
		return errors.New("invalid suspend residue disposal completion")
	}
	r.Completed = true
	if e = c.saveSuspendDisposal(*r); e != nil {
		return e
	}
	outcome("disposed", "removed", len(r.Result.Removed), "replayed", reply.Replayed)
	return c.pruneCompletedSuspendDisposals()
}

// pruneCompletedSuspendDisposals removes the records whose receipt the CP
// acknowledged (Completed): the CP holds the receipt and never delivers that
// disposal again. A record that does not decode strictly stops the pass.
func (c *Client) pruneCompletedSuspendDisposals() error {
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, suspendDisposalDirectory))
	if os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	defer dir.Close()
	return pruneCompletedSuspendDisposalsAt(dir)
}

// pruneCompletedSuspendDisposalsAt is pruneCompletedSuspendDisposals below
// the journal descriptor dir: every record is listed, re-read and removed
// relative to it, and the directory fsynced through it (SEC-90).
func pruneCompletedSuspendDisposalsAt(dir *os.File) error {
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	changed := false
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".pending-") {
			continue
		}
		if !suspendDisposalRecordName.MatchString(name) || !entry.Type().IsRegular() {
			return errors.New("invalid checkpoint suspend disposal inventory")
		}
		r, e := readSuspendDisposalAt(dir, strings.TrimSuffix(name, ".json"))
		if e != nil {
			return e
		}
		if r == nil || !r.Completed {
			continue
		}
		if e = unlinkJournalAt(dir, name); e != nil {
			return e
		}
		changed = true
	}
	if changed {
		return syncJournal(dir)
	}
	return nil
}
