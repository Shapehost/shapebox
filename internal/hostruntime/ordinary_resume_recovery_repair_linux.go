//go:build linux

package hostruntime

import (
	"context"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// A missing prior delivery record is not reconstructed. Fresh signed repair
// authority may name an execution never received by this helper; any record that
// exists must match. Existing fences are compared exactly and never become
// fabricated historical execution records.
func ordinaryRecoveryPriorExecution(journal int, c OrdinaryResumeRecoveryCommand, repair *OrdinaryResumeRecoveryRepairCommand) error {
	id := c.Resume.Identity.OperationID
	var original OrdinaryResumeRecoveryExecution
	err := ordinaryReadIn(journal, id+".ordinary-execution-intent.json", &original)
	if err == nil && (!original.Valid() || original.Command.SHA256() != c.SHA256()) {
		return ErrRecoveryRequired
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var fence OrdinaryResumeRecoveryCommand
	fenceErr := ordinaryReadIn(journal, id+".ordinary-terminal-intent.json", &fence)
	if fenceErr == nil && fence.SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	if fenceErr != nil && !os.IsNotExist(fenceErr) {
		return fenceErr
	}
	if repair == nil {
		if err == nil || fenceErr == nil {
			return ErrRecoveryRequired
		}
	}
	if repair != nil && (!repair.Valid() || repair.Command.SHA256() != c.SHA256() || time.Now().Before(repair.NotBefore)) {
		return ErrInvalid
	}
	// A fresh descriptor of the held journal, so the listing starts at its
	// beginning (SEC-90 slice 3).
	if journal < 0 {
		return unix.ENOENT
	}
	directory, openErr := unix.Openat(journal, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if openErr != nil {
		return openErr
	}
	file := os.NewFile(uintptr(directory), "repair inventory")
	entries, readErr := file.ReadDir(2049)
	file.Close()
	if readErr != nil || len(entries) > 2048 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".ordinary-repair-intent.json") {
			var recorded OrdinaryResumeRecoveryRepairExecution
			if ordinaryReadIn(journal, entry.Name(), &recorded) != nil || !recorded.Valid() || entry.Name() != recorded.Repair.RepairID+".ordinary-repair-intent.json" {
				return ErrRecoveryRequired
			}
			if recorded.Repair.Command.SHA256() == c.SHA256() && (repair == nil || recorded.Repair.Sequence >= repair.Sequence || recorded.Repair.IssuedAt.After(repair.IssuedAt)) {
				return ErrRecoveryRequired
			}
		}
	}
	if repair == nil {
		return nil
	}
	if repair.PriorRepairID == "" {
		if err == nil && original.SHA256() != repair.PriorExecutionSHA256 {
			return ErrRecoveryRequired
		}
		return nil
	}
	var prior OrdinaryResumeRecoveryRepairExecution
	e := ordinaryReadIn(journal, repair.PriorRepairID+".ordinary-repair-intent.json", &prior)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !prior.Valid() || prior.Repair.Command.SHA256() != c.SHA256() || prior.Repair.RepairID != repair.PriorRepairID || prior.SHA256() != repair.PriorExecutionSHA256 {
		return ErrRecoveryRequired
	}
	return nil
}
func (f *PersistentFleet) PrepareOrdinaryResumeRecoveryRepair(ctx context.Context, q OrdinaryResumeRecoveryRepairPreparationRequest, public string) (out OrdinaryResumeRecoveryRepairPreparation, err error) {
	if !q.ValidAt(time.Now().UTC()) {
		return out, ErrInvalid
	}
	p, err := f.prepareOrdinaryResumeRecoveryBound(ctx, q.Request, public, &q.Repair)
	if err != nil {
		return out, err
	}
	f.mu.Lock()
	s := f.ordinaryRecoverySessions[p.SessionID]
	f.mu.Unlock()
	if s == nil {
		return out, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return out, ErrRecoveryRequired
	}
	out = OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: q.Repair.SHA256(), RequestSHA256: q.SHA256(), Preparation: p}
	if !out.ValidFor(q.Repair) {
		s.closeLocked()
		return OrdinaryResumeRecoveryRepairPreparation{}, ErrRecoveryRequired
	}
	s.repairPreparation = &out
	return out, nil
}
func (f *PersistentFleet) ExecuteOrdinaryResumeRecoveryRepair(ctx context.Context, e OrdinaryResumeRecoveryRepairExecution) (OrdinaryResumeRecoveryRepairResult, error) {
	return f.executeOrdinaryResumeRecoveryRepair(ctx, e, nil)
}
func (f *PersistentFleet) executeOrdinaryResumeRecoveryRepair(ctx context.Context, e OrdinaryResumeRecoveryRepairExecution, hook func(string) error) (out OrdinaryResumeRecoveryRepairResult, err error) {
	if !e.Valid() {
		return out, ErrInvalid
	}
	result, err := f.executeOrdinaryResumeRecoveryBound(ctx, e.OrdinaryExecution(), &e, hook)
	if err != nil {
		return out, err
	}
	out = OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: result}
	if !out.ValidFor(e.Repair) {
		return OrdinaryResumeRecoveryRepairResult{}, ErrRecoveryRequired
	}
	return out, nil
}

// The wrapper receipt is a deterministic view of two immutable protected
// records: exact repair execution intent and ordinary terminal result. No new
// receipt is synthesized from an intent alone, and lookup performs no writes.
func (f *PersistentFleet) LookupOrdinaryResumeRecoveryRepair(ctx context.Context, c OrdinaryResumeRecoveryRepairCommand) (out OrdinaryResumeRecoveryRepairResult, found bool, err error) {
	if !c.Valid() {
		return out, false, ErrInvalid
	}
	matches := false
	result, found, err := f.lookupOrdinaryResumeRecoveryBound(ctx, c.Command, func(root int, r OrdinaryResumeRecoveryResult) error {
		var e OrdinaryResumeRecoveryRepairExecution
		err := ordinaryReadAt(root, "persistent-checkpoints", c.RepairID+".ordinary-repair-intent.json", &e)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil || !e.Valid() || e.Repair.SHA256() != c.SHA256() {
			return ErrRecoveryRequired
		}
		if !e.OrdinaryExecution().AcceptsResult(r) {
			return nil
		}
		matches = true
		out = OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: r}
		return nil
	})
	_ = result
	if err != nil || !found || !matches {
		return OrdinaryResumeRecoveryRepairResult{}, false, err
	}
	if !out.ValidFor(c) {
		return OrdinaryResumeRecoveryRepairResult{}, false, ErrRecoveryRequired
	}
	return out, true, nil
}
