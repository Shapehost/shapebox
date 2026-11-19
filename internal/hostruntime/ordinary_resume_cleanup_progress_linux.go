//go:build linux

package hostruntime

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

type ordinaryCleanupExecutionIntent struct {
	Version              int                            `json:"version"`
	Execution            OrdinaryResumeCleanupExecution `json:"execution"`
	PriorExecutionAbsent bool                           `json:"prior_execution_absent"`
}

func ordinaryCleanupExecutionName(id string, generation int) string {
	return fmt.Sprintf("%s.execution-%02d.json", id, generation)
}
func ordinaryCleanupProgressAt(root int, c OrdinaryResumeCleanupCommand) (OrdinaryResumeCleanupProgress, error) {
	out := OrdinaryResumeCleanupProgress{Version: 1, CommandSHA256: c.SHA256()}
	if !c.Valid() {
		return out, ErrInvalid
	}
	directory, err := ordinaryCleanupDirectory(root, false)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	f := os.NewFile(uintptr(directory), "ordinary-disposal-progress")
	defer f.Close()
	names, err := f.Readdirnames(4097)
	if err != nil && err != io.EOF {
		return out, err
	}
	if len(names) > 4096 {
		return out, ErrRecoveryRequired
	}
	sort.Strings(names)
	id := c.OperationID
	for _, name := range names {
		if !strings.HasPrefix(name, id+".") && !strings.HasPrefix(name, ".publish-"+id+".") {
			return out, ErrRecoveryRequired
		}
		if !strings.HasPrefix(name, id+".execution-") {
			continue
		}
		var record ordinaryCleanupExecutionIntent
		if ordinaryCleanupRead(root, name, &record) != nil {
			return out, ErrRecoveryRequired
		}
		if err = ordinaryCleanupProgressStep(&out, c, name, record); err != nil {
			return out, err
		}
	}
	var plan ordinaryCleanupPlan
	readErr := ordinaryCleanupRead(root, id+".plan.json", &plan)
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

// ordinaryCleanupProgressStep applies one recorded execution, visited in name
// order, to the progress so far. It is the executor's generation rule: an
// initial record first, then strictly increasing repair generations, each
// naming the last recorded execution exactly or, with none recorded,
// declaring its predecessor absent. The reboot inventory applies the same
// step to its pinned snapshot.
func ordinaryCleanupProgressStep(out *OrdinaryResumeCleanupProgress, c OrdinaryResumeCleanupCommand, name string, record ordinaryCleanupExecutionIntent) error {
	id := c.OperationID
	if record.Version != 1 || !record.Execution.Valid() || record.Execution.Command.SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	repair := record.Execution.Preparation.Repair
	generation := repair.Generation
	if name != ordinaryCleanupExecutionName(id, generation) || out.ExecutionPresent && generation <= out.RepairGeneration {
		return ErrRecoveryRequired
	}
	if generation == 0 {
		if out.ExecutionPresent || !repair.IsZero() || record.PriorExecutionAbsent {
			return ErrRecoveryRequired
		}
	} else if out.ExecutionPresent {
		if record.PriorExecutionAbsent || repair.PriorExecutionSHA256 != out.LastExecutionSHA256 {
			return ErrRecoveryRequired
		}
	} else if !record.PriorExecutionAbsent {
		return ErrRecoveryRequired
	}
	out.ExecutionPresent = true
	out.LastExecutionSHA256 = record.Execution.SHA256()
	out.RepairGeneration = generation
	return nil
}
func ordinaryCleanupRepairMatches(progress OrdinaryResumeCleanupProgress, q OrdinaryResumeCleanupPreparationRequest) bool {
	if !progress.ValidFor(q.Command) {
		return false
	}
	if q.Repair.IsZero() {
		return !progress.ExecutionPresent
	}
	return q.Repair.ValidFor(q.Command) && (!progress.ExecutionPresent || q.Repair.Generation > progress.RepairGeneration && q.Repair.PriorExecutionSHA256 == progress.LastExecutionSHA256)
}
