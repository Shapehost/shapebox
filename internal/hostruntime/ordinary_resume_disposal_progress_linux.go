//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"sort"
	"strings"
)

type ordinaryDisposalExecutionIntent struct {
	Version              int                             `json:"version"`
	Execution            OrdinaryResumeDisposalExecution `json:"execution"`
	PriorExecutionAbsent bool                            `json:"prior_execution_absent"`
}

func ordinaryDisposalExecutionName(id string, generation int) string {
	return fmt.Sprintf("%s.execution-%02d.json", id, generation)
}
func ordinaryDisposalProgressAt(root int, c OrdinaryResumeDisposalCommand) (OrdinaryResumeDisposalProgress, error) {
	out := OrdinaryResumeDisposalProgress{Version: 1, CommandSHA256: c.SHA256()}
	if !c.Valid() {
		return out, ErrInvalid
	}
	directory, err := ordinaryDisposalDirectory(root, "ordinary-resume-disposals")
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	f := os.NewFile(uintptr(directory), "ordinary-disposal-progress")
	defer f.Close()
	names, err := f.Readdirnames(513)
	if err != nil && err != io.EOF {
		return out, err
	}
	if len(names) > 512 {
		return out, ErrRecoveryRequired
	}
	sort.Strings(names)
	id := c.Recovery.Command.Resume.Identity.OperationID
	for _, name := range names {
		if !strings.HasPrefix(name, id+".execution-") {
			continue
		}
		var record ordinaryDisposalExecutionIntent
		if ordinaryReadAt(root, "ordinary-resume-disposals", name, &record) != nil || record.Version != 1 || !record.Execution.Valid() || record.Execution.Command.SHA256() != c.SHA256() {
			return out, ErrRecoveryRequired
		}
		repair := record.Execution.Preparation.Repair
		generation := repair.Generation
		if name != ordinaryDisposalExecutionName(id, generation) || out.ExecutionPresent && generation <= out.RepairGeneration {
			return out, ErrRecoveryRequired
		}
		if generation == 0 {
			if out.ExecutionPresent || !repair.IsZero() || record.PriorExecutionAbsent {
				return out, ErrRecoveryRequired
			}
		} else if out.ExecutionPresent {
			if record.PriorExecutionAbsent || repair.PriorExecutionSHA256 != out.LastExecutionSHA256 {
				return out, ErrRecoveryRequired
			}
		} else if !record.PriorExecutionAbsent {
			return out, ErrRecoveryRequired
		}
		out.ExecutionPresent = true
		out.LastExecutionSHA256 = record.Execution.SHA256()
		out.RepairGeneration = generation
	}
	var plan ordinaryDisposalPlan
	readErr := ordinaryReadAt(root, "ordinary-resume-disposals", id+".json", &plan)
	if readErr == nil && (!out.ExecutionPresent || !plan.validFor(c)) {
		return out, ErrRecoveryRequired
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return out, readErr
	}
	if !out.ValidFor(c) {
		return out, ErrRecoveryRequired
	}
	return out, nil
}
func ordinaryDisposalRepairMatches(progress OrdinaryResumeDisposalProgress, q OrdinaryResumeDisposalPreparationRequest) bool {
	if !progress.ValidFor(q.Command) {
		return false
	}
	if q.Repair.IsZero() {
		return !progress.ExecutionPresent
	}
	return q.Repair.ValidFor(q.Command) && (!progress.ExecutionPresent || q.Repair.Generation > progress.RepairGeneration && q.Repair.PriorExecutionSHA256 == progress.LastExecutionSHA256)
}
func (f *PersistentFleet) InspectOrdinaryResumeDisposal(ctx context.Context, c OrdinaryResumeDisposalCommand) (out OrdinaryResumeDisposalProgress, err error) {
	if !c.Valid() {
		return out, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Recovery.Command.Resume)
	if err != nil {
		return out, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.checkpointAbortLock(call); err != nil {
		return out, err
	}
	root, err := unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(root)
	if _, err = ordinaryDisposalTerminal(call, root, m, c); err != nil {
		return out, err
	}
	return ordinaryDisposalProgressAt(root, c)
}
