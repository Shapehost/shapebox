package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/hoststack"
	"github.com/ccycv/agents-cloud/internal/machines"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type CheckpointRuntime struct {
	OrdinaryRecoveryRepairPrepare func(context.Context, string, hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error)
	OrdinaryRecoveryRepairExecute func(context.Context, string, hostruntime.OrdinaryResumeRecoveryRepairExecution, executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairResult, error)
	OrdinaryRecoveryRepairLookup  func(context.Context, string, hostruntime.OrdinaryResumeRecoveryRepairCommand) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error)

	OrdinaryResumeCleanupInspect  func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupProgress, error)
	OrdinaryResumeDisposalInspect func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalProgress, error)
	OrdinaryResumeCleanupPrepare  func(context.Context, string, hostruntime.OrdinaryResumeCleanupPreparationRequest, executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error)
	OrdinaryResumeDisposalPrepare func(context.Context, string, hostruntime.OrdinaryResumeDisposalPreparationRequest, executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalPreparation, error)
	OrdinaryResumeRecoveryPrepare func(context.Context, string, hostruntime.OrdinaryResumeRecoveryPreparationRequest, executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryPreparation, error)
	OrdinaryResumeCleanupExecute  func(context.Context, string, hostruntime.OrdinaryResumeCleanupExecution, executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error)
	OrdinaryResumeDisposalExecute func(context.Context, string, hostruntime.OrdinaryResumeDisposalExecution, executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalResult, error)
	OrdinaryResumeRecoveryExecute func(context.Context, string, hostruntime.OrdinaryResumeRecoveryExecution, executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryResult, error)
	OrdinaryResumeCleanupLookup   func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error)
	OrdinaryResumeDisposalLookup  func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalResult, bool, error)
	OrdinaryResumeRecoveryLookup  func(context.Context, string, hostruntime.OrdinaryResumeRecoveryCommand) (hostruntime.OrdinaryResumeRecoveryResult, bool, error)

	TransitionResumePrepare func(context.Context, string, hostruntime.TransitionResumePreparationRequest, executiongrant.Grant) (hostruntime.TransitionResumePreparation, error)
	TransitionResumeExecute func(context.Context, string, hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error)
	TransitionResumeLookup  func(context.Context, string, hostruntime.TransitionResumeCommand) (hostruntime.TransitionResumeResult, bool, error)

	TransitionObservation    func(context.Context, string, hostruntime.TransitionOwnershipObservationRequest, executiongrant.Grant) (hostruntime.TransitionOwnershipObservationResult, error)
	TransitionCollectExecute func(context.Context, string, hostruntime.TransitionCollectExecution, executiongrant.Grant) (hostruntime.TransitionCollectResult, error)
	TransitionCollectLookup  func(context.Context, string, hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, bool, error)

	TransitionCleanupExecute func(context.Context, string, hostruntime.TransitionCleanupExecution, executiongrant.Grant) (hostruntime.TransitionCleanupResult, error)
	TransitionCleanupLookup  func(context.Context, string, hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, bool, error)

	TransitionPredecessorDisposalPrepare func(context.Context, string, hostruntime.TransitionPredecessorDisposalPreparationRequest, executiongrant.Grant) (hostruntime.TransitionPredecessorDisposalPreparation, error)
	TransitionPredecessorDisposalExecute func(context.Context, string, hostruntime.TransitionPredecessorDisposalExecution, executiongrant.Grant) (hostruntime.TransitionPredecessorDisposalResult, error)
	TransitionPredecessorDisposalLookup  func(context.Context, string, hostruntime.TransitionPredecessorDisposalCommand) (hostruntime.TransitionPredecessorDisposalResult, bool, error)

	TransitionAmbiguousDisposalPrepare func(context.Context, string, hostruntime.TransitionAmbiguousDisposalPreparationRequest, executiongrant.Grant) (hostruntime.TransitionAmbiguousDisposalPreparation, error)
	TransitionAmbiguousDisposalExecute func(context.Context, string, hostruntime.TransitionAmbiguousDisposalExecution, executiongrant.Grant) (hostruntime.TransitionAmbiguousDisposalResult, error)
	TransitionAmbiguousDisposalLookup  func(context.Context, string, hostruntime.TransitionAmbiguousDisposalCommand) (hostruntime.TransitionAmbiguousDisposalResult, bool, error)

	TransitionDisposalPrepare func(context.Context, string, hostruntime.TransitionDisposalPreparationRequest, executiongrant.Grant) (hostruntime.TransitionDisposalPreparation, error)
	TransitionDisposalExecute func(context.Context, string, hostruntime.TransitionDisposalExecution, executiongrant.Grant) (hostruntime.TransitionDisposalResult, error)
	TransitionDisposalLookup  func(context.Context, string, hostruntime.TransitionDisposalCommand) (hostruntime.TransitionDisposalResult, bool, error)

	TransitionAmbiguousPrepare func(context.Context, string, hostruntime.TransitionAmbiguousPreparationRequest, executiongrant.Grant) (hostruntime.TransitionAmbiguousPreparation, error)
	TransitionAmbiguousExecute func(context.Context, string, hostruntime.TransitionAmbiguousExecution, executiongrant.Grant) (hostruntime.TransitionAmbiguousResult, error)
	TransitionAmbiguousLookup  func(context.Context, string, hostruntime.TransitionAmbiguousCommand) (hostruntime.TransitionAmbiguousResult, bool, error)

	TransitionTerminalPrepare func(context.Context, string, hostruntime.TransitionTerminalPreparationRequest, executiongrant.Grant) (hostruntime.TransitionTerminalPreparation, error)
	TransitionTerminalExecute func(context.Context, string, hostruntime.TransitionTerminalExecution, executiongrant.Grant) (hostruntime.TransitionTerminalResult, error)
	TransitionTerminalLookup  func(context.Context, string, hostruntime.TransitionTerminalCommand) (hostruntime.TransitionTerminalResult, bool, error)

	ResumeDisposalPrepare func(context.Context, string, hostruntime.CheckpointResumeDisposalPreparationRequest, executiongrant.Grant) (hostruntime.CheckpointResumeDisposalPreparation, error)
	ResumeDisposalExecute func(context.Context, string, hostruntime.CheckpointResumeDisposalExecution, executiongrant.Grant) (hostruntime.CheckpointResumeDisposalResult, error)
	ResumeDisposalLookup  func(context.Context, string, hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error)

	ResumeRetirementPrepare func(context.Context, string, hostruntime.CheckpointResumeRetirementPreparationRequest, executiongrant.Grant) (hostruntime.CheckpointResumeRetirementPreparation, error)
	ResumeRetirementExecute func(context.Context, string, hostruntime.CheckpointResumeRetirementExecution, executiongrant.Grant) (hostruntime.CheckpointResumeRetirementResult, error)
	ResumeRetirementLookup  func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error)
	// ResumeRetirementRefusalLookup is optional (CKP-103). Without it, or
	// against a REV_S3 helper, an untyped preparation error stays an error.
	ResumeRetirementRefusalLookup func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementRefusal, bool, error)

	Collect                     func(context.Context, string, hostruntime.CheckpointCollectCommand, executiongrant.Grant) (hostruntime.CheckpointCollectResult, error)
	CollectLookup               func(context.Context, string, hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, bool, error)
	ColdLaunchRecovery          func(context.Context, string, hostruntime.CheckpointColdLaunchRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdLaunchRecoveryResult, error)
	ColdContainedRecovery       func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdContainedRecoveryResult, error)
	ColdLaunchRecoveryLookup    func(context.Context, string, hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.CheckpointColdLaunchRecoveryResult, bool, error)
	ColdContainedRecoveryLookup func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.CheckpointColdContainedRecoveryResult, bool, error)
	ColdDisposal                func(context.Context, string, hostruntime.CheckpointColdDisposalCommand, executiongrant.Grant) (hostruntime.CheckpointColdDisposalResult, error)
	ColdDisposalLookup          func(context.Context, string, hostruntime.CheckpointColdDisposalCommand) (hostruntime.CheckpointColdDisposalResult, bool, error)
	Cold                        func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdRecoveryResult, error)
	ColdLookup                  func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error)
	// SuspendAbort and SuspendAbortLookup deliver the CKP-105 S4 suspend
	// abort. SuspendAbort returns *SuspendAbortRefused for the helper's typed
	// final refusals. With both and a helper socket, the heartbeat advertises
	// machines.SuspendAbortCapability.
	SuspendAbort       func(context.Context, string, hostruntime.SuspendAbortCommand, executiongrant.Grant) (hostruntime.SuspendAbortResult, error)
	SuspendAbortLookup func(context.Context, string, hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, error)
	Abort              func(context.Context, string, hostruntime.CheckpointAbortCommand, executiongrant.Grant) (hostruntime.CheckpointAbortResult, error)
	AbortLookup        func(context.Context, string, hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error)
	// DamageFence and DamageFenceLookup are the CKP-10 S2 helper fence and
	// its lost-response lookup. Without both the node never delivers a fence.
	DamageFence       func(context.Context, string, hostruntime.CheckpointDamageFenceCommand, executiongrant.Grant) (hostruntime.CheckpointDamageFenceResult, error)
	DamageFenceLookup func(context.Context, string, hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error)
	Cleanup            func(context.Context, string, hostruntime.CheckpointCleanupCommand, executiongrant.Grant) (hostruntime.CheckpointCleanupResult, error)
	CleanupLookup      func(context.Context, string, hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error)
	Discover           func(context.Context, string, hostruntime.CheckpointDiscovery, executiongrant.Grant) (hostruntime.CheckpointDiscoveryResult, error)
	Suspend            func(context.Context, string, hostruntime.SuspendCommand, executiongrant.Grant) (hostruntime.SuspendResult, error)
	Resume             func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.ResumeResult, error)
	SuspendLookup      func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error)
	ResumeLookup       func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error)
}

func (c *Client) SetCheckpointRuntime(r CheckpointRuntime) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkpointRuntime = r
}

type checkpointState struct {
	OrdinaryRecoveryRepair *ordinaryRecoveryRepairState `json:"ordinary_recovery_repair,omitempty"`

	OrdinaryResumeCleanup  *ordinaryResumeCleanupState  `json:"ordinary_resume_cleanup,omitempty"`
	OrdinaryResumeDisposal *ordinaryResumeDisposalState `json:"ordinary_resume_disposal,omitempty"`
	OrdinaryResumeRecovery *ordinaryResumeRecoveryState `json:"ordinary_resume_recovery,omitempty"`

	TransitionResume *transitionResumeState `json:"transition_resume,omitempty"`

	TransitionObservation         *transitionObservationState         `json:"transition_observation,omitempty"`
	TransitionCollect             *transitionCollectState             `json:"transition_collect,omitempty"`
	TransitionCleanup             *transitionCleanupState             `json:"transition_cleanup,omitempty"`
	TransitionPredecessorDisposal *transitionPredecessorDisposalState `json:"transition_predecessor_disposal,omitempty"`

	TransitionAmbiguousDisposal *transitionAmbiguousDisposalState `json:"transition_ambiguous_disposal,omitempty"`

	TransitionDisposal *transitionDisposalState `json:"transition_disposal,omitempty"`

	TransitionAmbiguous *transitionAmbiguousState `json:"transition_ambiguous,omitempty"`

	TransitionTerminal *transitionTerminalState `json:"transition_terminal,omitempty"`

	ResumeDisposal *resumeDisposalState `json:"resume_disposal,omitempty"`

	SuspendAbort *suspendAbortState `json:"suspend_abort,omitempty"`

	ResumeRetirement            *resumeRetirementState                              `json:"resume_retirement,omitempty"`
	Collect                     *hostruntime.CheckpointCollectCommand               `json:"collect,omitempty"`
	CollectResult               *hostruntime.CheckpointCollectResult                `json:"collect_result,omitempty"`
	ColdLaunchRecovery          *hostruntime.CheckpointColdLaunchRecoveryCommand    `json:"cold_launch_recovery,omitempty"`
	ColdContainedRecovery       *hostruntime.CheckpointColdContainedRecoveryCommand `json:"cold_contained_recovery,omitempty"`
	ColdLaunchRecoveryResult    *hostruntime.CheckpointColdLaunchRecoveryResult     `json:"cold_launch_recovery_result,omitempty"`
	ColdContainedRecoveryResult *hostruntime.CheckpointColdContainedRecoveryResult  `json:"cold_contained_recovery_result,omitempty"`
	PriorDisposal               *hostruntime.CheckpointColdDisposalCommand          `json:"prior_disposal,omitempty"`
	ColdDisposal                *hostruntime.CheckpointColdDisposalCommand          `json:"cold_disposal,omitempty"`
	ColdDisposalResult          *hostruntime.CheckpointColdDisposalResult           `json:"cold_disposal_result,omitempty"`
	Cold                        *machines.Command                                   `json:"cold,omitempty"`
	ColdResult                  *hostruntime.CheckpointColdRecoveryResult           `json:"cold_result,omitempty"`
	Abort                       *hostruntime.CheckpointAbortCommand                 `json:"abort,omitempty"`
	AbortResult                 *hostruntime.CheckpointAbortResult                  `json:"abort_result,omitempty"`
	Cleanup                     *hostruntime.CheckpointCleanupCommand               `json:"cleanup,omitempty"`
	CleanupResult               *hostruntime.CheckpointCleanupResult                `json:"cleanup_result,omitempty"`
	Version                     int                                                 `json:"version"`
	Phase                       string                                              `json:"phase"`
	CheckpointID                string                                              `json:"checkpoint_id"`
	SHA256                      string                                              `json:"sha256"`
	Discovery                   *hostruntime.CheckpointDiscovery                    `json:"discovery,omitempty"`
	Suspend                     *hostruntime.SuspendCommand                         `json:"suspend,omitempty"`
	Resume                      *machines.Command                                   `json:"resume,omitempty"`
	Intent                      bool                                                `json:"intent"`
	DiscoveryResult             *hostruntime.CheckpointDiscoveryResult              `json:"discovery_result,omitempty"`
	SuspendResult               *hostruntime.SuspendResult                          `json:"suspend_result,omitempty"`
	ResumeResult                *hostruntime.ResumeResult                           `json:"resume_result,omitempty"`
	Completed                   bool                                                `json:"completed"`
}

func (s checkpointState) result() any {
	if s.Phase == "ordinary-resume-recovery-repair" && s.OrdinaryRecoveryRepair != nil {
		if s.OrdinaryRecoveryRepair.Result != nil {
			return s.OrdinaryRecoveryRepair.Result
		}
		if s.OrdinaryRecoveryRepair.Resolved != nil {
			return s.OrdinaryRecoveryRepair.Resolved
		}
	}
	if s.Phase == "ordinary-resume-cleanup" && s.OrdinaryResumeCleanup != nil && s.OrdinaryResumeCleanup.Result != nil {
		return s.OrdinaryResumeCleanup.Result
	}
	if s.Phase == "ordinary-resume-disposal" && s.OrdinaryResumeDisposal != nil && s.OrdinaryResumeDisposal.Result != nil {
		return s.OrdinaryResumeDisposal.Result
	}
	if s.Phase == "ordinary-resume-recovery" && s.OrdinaryResumeRecovery != nil && s.OrdinaryResumeRecovery.Result != nil {
		return s.OrdinaryResumeRecovery.Result
	}
	if s.Phase == "transition-resume" && s.TransitionResume != nil && s.TransitionResume.Result != nil {
		return s.TransitionResume.Result
	}

	if s.Phase == "transition-observation" && s.TransitionObservation != nil && s.TransitionObservation.Result != nil {
		return s.TransitionObservation.Result
	}
	if s.Phase == "transition-collect" && s.TransitionCollect != nil && s.TransitionCollect.Result != nil {
		return s.TransitionCollect.Result
	}
	if s.Phase == "transition-cleanup" && s.TransitionCleanup != nil && s.TransitionCleanup.Result != nil {
		return s.TransitionCleanup.Result
	}
	if s.Phase == "transition-ambiguous" && s.TransitionAmbiguous != nil && s.TransitionAmbiguous.Result != nil {
		return s.TransitionAmbiguous.Result
	}
	if s.Phase == "transition-predecessor-disposal" && s.TransitionPredecessorDisposal != nil && s.TransitionPredecessorDisposal.Result != nil {
		return s.TransitionPredecessorDisposal.Result
	}
	if s.Phase == "transition-ambiguous-disposal" && s.TransitionAmbiguousDisposal != nil && s.TransitionAmbiguousDisposal.Result != nil {
		return s.TransitionAmbiguousDisposal.Result
	}
	if s.Phase == "transition-disposal" && s.TransitionDisposal != nil && s.TransitionDisposal.Result != nil {
		return s.TransitionDisposal.Result
	}
	if s.Phase == "transition-terminal" && s.TransitionTerminal != nil && s.TransitionTerminal.Result != nil {
		return s.TransitionTerminal.Result
	}
	if s.Phase == "resume-disposal" && s.ResumeDisposal != nil && s.ResumeDisposal.Result != nil {
		return s.ResumeDisposal.Result
	}
	if s.Phase == "suspend-abort" && s.SuspendAbort != nil {
		// A journaled refusal is a pending settlement too: a lost CP ACK
		// is replayed.
		if s.SuspendAbort.Result != nil {
			return s.SuspendAbort.Result
		}
		if s.SuspendAbort.Refusal != "" {
			return s.SuspendAbort.Refusal
		}
	}

	if s.Phase == "resume-retirement" && s.ResumeRetirement != nil && s.ResumeRetirement.Result != nil {
		return s.ResumeRetirement.Result
	}
	// A durable refusal is a pending settlement too: a lost CP ACK is replayed
	// even after the CP stops delivering the retirement.
	if s.Phase == "resume-retirement" && s.ResumeRetirement != nil && s.ResumeRetirement.Refusal != nil {
		return s.ResumeRetirement.Refusal
	}
	if s.Phase == "cold-contained-recovery" && s.ColdContainedRecoveryResult != nil {
		return s.ColdContainedRecoveryResult
	}
	if s.Phase == "cold-launch-recovery" && s.ColdLaunchRecoveryResult != nil {
		return s.ColdLaunchRecoveryResult
	}
	if s.Phase == "cold-disposal" && s.ColdDisposalResult != nil {
		return s.ColdDisposalResult
	}
	if s.Phase == "cold" && s.ColdResult != nil {
		return s.ColdResult
	}
	switch s.Phase {
	case "abort":
		if s.AbortResult != nil {
			return s.AbortResult
		}
	case "collect":
		if s.CollectResult != nil {
			return s.CollectResult
		}
	case "cleanup":
		if s.CleanupResult != nil {
			return s.CleanupResult
		}
	case "discovery":
		if s.DiscoveryResult != nil {
			return s.DiscoveryResult
		}
	case "suspend":
		if s.SuspendResult != nil {
			return s.SuspendResult
		}
	case "resume":
		if s.ResumeResult != nil {
			return s.ResumeResult
		}
	}
	return nil
}
func (s checkpointState) binding() (node, generation, op, hash string) {
	if s.Phase == "ordinary-resume-recovery-repair" && s.OrdinaryRecoveryRepair != nil {
		q := s.OrdinaryRecoveryRepair.Command
		return q.Command.Resume.Manifest.Source.NodeID, q.Command.Resume.Identity.NodeGenerationSHA256, q.RepairID, q.SHA256()
	}
	if s.Phase == "ordinary-resume-cleanup" && s.OrdinaryResumeCleanup != nil {
		q := s.OrdinaryResumeCleanup.Command
		return q.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, q.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, q.OperationID, q.SHA256()
	}
	if s.Phase == "ordinary-resume-disposal" && s.OrdinaryResumeDisposal != nil {
		q := s.OrdinaryResumeDisposal.Command
		return q.Recovery.Command.Resume.Manifest.Source.NodeID, q.Recovery.Command.Resume.Identity.NodeGenerationSHA256, q.OperationID, q.SHA256()
	}
	if s.Phase == "ordinary-resume-recovery" && s.OrdinaryResumeRecovery != nil {
		q := s.OrdinaryResumeRecovery.Command
		return q.Resume.Manifest.Source.NodeID, q.Resume.Identity.NodeGenerationSHA256, q.OperationID, q.SHA256()
	}
	if s.Phase == "transition-resume" && s.TransitionResume != nil {
		c := s.TransitionResume.Command
		return c.NodeID, c.NodeGeneration, c.OperationID, c.SHA256()
	}

	if s.Phase == "transition-observation" && s.TransitionObservation != nil {
		q := s.TransitionObservation.request()
		return q.Resume.Command.Manifest.Source.NodeID, q.Resume.Command.Identity.NodeGenerationSHA256, q.ChallengeID, q.SHA256()
	}
	if s.Phase == "transition-collect" && s.TransitionCollect != nil {
		q := s.TransitionCollect.command()
		return q.Resume.Command.Manifest.Source.NodeID, q.Resume.Command.Identity.NodeGenerationSHA256, q.OperationID, q.SHA256()
	}
	if s.Phase == "transition-cleanup" && s.TransitionCleanup != nil {
		q := s.TransitionCleanup.command()
		return q.NodeID, q.NodeGenerationSHA256, q.OperationID, q.SHA256()
	}
	if s.Phase == "transition-ambiguous" && s.TransitionAmbiguous != nil {
		c := s.TransitionAmbiguous.Command
		return c.Execution.Request.Command.Manifest.Source.NodeID, c.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "transition-predecessor-disposal" && s.TransitionPredecessorDisposal != nil {
		c := s.TransitionPredecessorDisposal.Command
		return c.Transition.Manifest.Source.NodeID, c.Transition.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "transition-ambiguous-disposal" && s.TransitionAmbiguousDisposal != nil {
		c := s.TransitionAmbiguousDisposal.Command
		return c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "transition-disposal" && s.TransitionDisposal != nil {
		c := s.TransitionDisposal.Command
		return c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "transition-terminal" && s.TransitionTerminal != nil {
		c := s.TransitionTerminal.Command
		return c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "resume-disposal" && s.ResumeDisposal != nil {
		c := s.ResumeDisposal.Command
		return c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "suspend-abort" && s.SuspendAbort != nil {
		c := s.SuspendAbort.Command
		src := c.Suspend().Source
		return src.NodeID, src.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}

	if s.Phase == "resume-retirement" && s.ResumeRetirement != nil {
		c := s.ResumeRetirement.Command
		return c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
	}
	if s.Phase == "cold-contained-recovery" && s.ColdContainedRecovery != nil {
		d := s.ColdContainedRecovery
		return d.Cold.Abort.Command.Resume.Manifest.Source.NodeID, d.Cold.Identity.NodeGenerationSHA256, d.OperationID, d.SHA256()
	}
	if s.Phase == "cold-launch-recovery" && s.ColdLaunchRecovery != nil {
		d := s.ColdLaunchRecovery
		return d.Cold.Abort.Command.Resume.Manifest.Source.NodeID, d.Cold.Identity.NodeGenerationSHA256, d.OperationID, d.SHA256()
	}
	if s.Phase == "cold-disposal" && s.ColdDisposal != nil {
		d := s.ColdDisposal
		return d.Cold.Abort.Command.Resume.Manifest.Source.NodeID, d.Cold.Identity.NodeGenerationSHA256, d.OperationID, d.SHA256()
	}
	if s.Phase == "cold" && s.Cold != nil {
		return s.Cold.NodeID, s.Cold.NodeGeneration, s.Cold.OperationID, s.Cold.SHA256()
	}
	switch s.Phase {
	case "abort":
		if s.Abort != nil {
			d := s.Abort
			return d.Resume.Manifest.Source.NodeID, d.Resume.Identity.NodeGenerationSHA256, d.OperationID, d.SHA256()
		}
	case "collect":
		if s.Collect != nil {
			d := s.Collect
			return d.NodeID, d.NodeGenerationSHA256, d.OperationID, d.SHA256()
		}
	case "cleanup":
		if s.Cleanup != nil {
			d := s.Cleanup
			return d.NodeID, d.NodeGenerationSHA256, d.OperationID, d.SHA256()
		}
	case "discovery":
		if s.Discovery != nil {
			d := s.Discovery
			return d.Source.NodeID, d.Source.NodeGenerationSHA256, d.Source.SuspendOperationID, d.SHA256()
		}
	case "suspend":
		if s.Suspend != nil {
			d := s.Suspend
			return d.Source.NodeID, d.Source.NodeGenerationSHA256, d.Source.SuspendOperationID, d.SHA256()
		}
	case "resume":
		if s.Resume != nil && s.Resume.CheckpointResume != nil {
			d := s.Resume.CheckpointResume
			return d.Manifest.Source.NodeID, d.Manifest.Source.NodeGenerationSHA256, d.Identity.OperationID, d.SHA256()
		}
	}
	return
}
func (s checkpointState) valid() bool {
	if s.Phase == "ordinary-resume-recovery-repair" {
		return s.validOrdinaryRecoveryRepair()
	}
	if s.OrdinaryRecoveryRepair != nil {
		return false
	}
	if s.Phase == "ordinary-resume-cleanup" {
		return s.validOrdinaryResumeCleanup()
	}
	if s.Phase == "ordinary-resume-disposal" {
		return s.validOrdinaryResumeDisposal()
	}
	if s.Phase == "ordinary-resume-recovery" {
		return s.validOrdinaryResumeRecovery()
	}
	if s.OrdinaryResumeCleanup != nil {
		return false
	}
	if s.OrdinaryResumeDisposal != nil {
		return false
	}
	if s.OrdinaryResumeRecovery != nil {
		return false
	}
	if s.Phase == "transition-resume" {
		return s.validTransitionResume()
	}
	if s.TransitionResume != nil {
		return false
	}

	if s.Phase == "transition-observation" {
		return s.validTransitionObservation()
	}
	if s.TransitionObservation != nil {
		return false
	}
	if s.Phase == "transition-collect" {
		return s.validTransitionCollect()
	}
	if s.TransitionCollect != nil {
		return false
	}
	if s.Phase == "transition-cleanup" {
		return s.validTransitionCleanup()
	}
	if s.TransitionCleanup != nil {
		return false
	}
	if s.Phase == "transition-ambiguous" {
		return s.validTransitionAmbiguous()
	}
	if s.TransitionAmbiguous != nil {
		return false
	}
	if s.Phase == "transition-predecessor-disposal" {
		return s.validTransitionPredecessorDisposal()
	}
	if s.TransitionPredecessorDisposal != nil {
		return false
	}
	if s.Phase == "transition-ambiguous-disposal" {
		return s.validTransitionAmbiguousDisposal()
	}
	if s.TransitionAmbiguousDisposal != nil {
		return false
	}
	if s.Phase == "transition-disposal" {
		return s.validTransitionDisposal()
	}
	if s.TransitionDisposal != nil {
		return false
	}
	if s.Phase == "transition-terminal" {
		return s.validTransitionTerminal()
	}
	if s.TransitionTerminal != nil {
		return false
	}
	if s.Phase == "resume-disposal" {
		return s.validResumeDisposal()
	}
	if s.ResumeDisposal != nil {
		return false
	}
	if s.Phase == "suspend-abort" {
		return s.validSuspendAbort()
	}
	if s.SuspendAbort != nil {
		return false
	}

	if s.Phase == "resume-retirement" {
		return s.validResumeRetirement()
	}
	if s.ResumeRetirement != nil {
		return false
	}
	if s.Phase != "collect" && (s.Collect != nil || s.CollectResult != nil) {
		return false
	}
	if s.Phase != "cold-contained-recovery" && (s.ColdContainedRecovery != nil || s.ColdContainedRecoveryResult != nil) {
		return false
	}
	if s.Phase != "cold-contained-recovery" && s.Phase != "cold-launch-recovery" && s.PriorDisposal != nil {
		return false
	}
	if s.Phase != "cold-launch-recovery" && (s.ColdLaunchRecovery != nil || s.ColdLaunchRecoveryResult != nil) {
		return false
	}
	if s.Phase != "cold-disposal" && (s.ColdDisposal != nil || s.ColdDisposalResult != nil) {
		return false
	}
	if s.Phase != "cold" && s.Phase != "cold-disposal" && s.Phase != "cold-launch-recovery" && s.Phase != "cold-contained-recovery" && (s.Cold != nil || s.ColdResult != nil) {
		return false
	}
	_, _, _, hash := s.binding()
	if s.Version != 1 || hash == "" || hash != s.SHA256 {
		return false
	}
	if s.Phase != "cleanup" && (s.Cleanup != nil || s.CleanupResult != nil) {
		return false
	}
	if s.Phase != "abort" && (s.Abort != nil || s.AbortResult != nil) {
		return false
	}
	switch s.Phase {
	case "cold-contained-recovery":
		if s.ColdContainedRecovery == nil || !s.ColdContainedRecovery.Valid() || s.Cold == nil || !s.Cold.Valid() || s.Cold.Version != 6 || s.Cold.CheckpointColdRecovery.SHA256() != s.ColdContainedRecovery.Cold.SHA256() || s.CheckpointID != s.ColdContainedRecovery.Cold.Abort.Command.Resume.Manifest.CheckpointID || s.ColdResult != nil || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.ColdContainedRecoveryResult != nil && !s.ColdContainedRecoveryResult.ValidFor(*s.ColdContainedRecovery) {
			return false
		}
		if s.PriorDisposal != nil && (!s.PriorDisposal.Valid() || s.PriorDisposal.Cold.SHA256() != s.ColdContainedRecovery.Cold.SHA256()) {
			return false
		}
	case "cold-launch-recovery":
		if s.ColdLaunchRecovery == nil || !s.ColdLaunchRecovery.Valid() || s.Cold == nil || !s.Cold.Valid() || s.Cold.Version != 6 || s.Cold.CheckpointColdRecovery.SHA256() != s.ColdLaunchRecovery.Cold.SHA256() || s.CheckpointID != s.ColdLaunchRecovery.Cold.Abort.Command.Resume.Manifest.CheckpointID || s.ColdResult != nil || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.ColdLaunchRecoveryResult != nil && !s.ColdLaunchRecoveryResult.ValidFor(*s.ColdLaunchRecovery) {
			return false
		}
		if s.PriorDisposal != nil && (!s.PriorDisposal.Valid() || s.PriorDisposal.Cold.SHA256() != s.ColdLaunchRecovery.Cold.SHA256()) {
			return false
		}
	case "cold-disposal":
		if s.ColdDisposal == nil || !s.ColdDisposal.Valid() || s.Cold == nil || !s.Cold.Valid() || s.Cold.Version != 6 || s.Cold.CheckpointColdRecovery.SHA256() != s.ColdDisposal.Cold.SHA256() || s.CheckpointID != s.ColdDisposal.Cold.Abort.Command.Resume.Manifest.CheckpointID || s.ColdResult != nil || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.ColdDisposalResult != nil && !s.ColdDisposalResult.ValidFor(*s.ColdDisposal) {
			return false
		}
	case "cold":
		if s.Cold == nil || s.Cold.Version != 6 || !s.Cold.Valid() || s.CheckpointID != s.Cold.CheckpointColdRecovery.Abort.Command.Resume.Manifest.CheckpointID || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.ColdResult != nil && !s.ColdResult.ValidFor(*s.Cold.CheckpointColdRecovery) {
			return false
		}
	case "abort":
		if s.Abort == nil || !s.Abort.Valid() || s.Resume == nil || !s.Resume.Valid() || s.Resume.Version != 5 || s.CheckpointID != s.Abort.Resume.Manifest.CheckpointID || s.Resume.CheckpointResume.SHA256() != s.Abort.Resume.SHA256() || s.Discovery != nil || s.Suspend != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.AbortResult != nil && !s.AbortResult.ValidFor(*s.Abort) {
			return false
		}
	case "collect":
		if s.Collect == nil || !s.Collect.Valid() || s.CheckpointID != s.Collect.Target.Manifest.CheckpointID || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.CollectResult != nil && !s.CollectResult.ValidFor(*s.Collect) {
			return false
		}
	case "cleanup":
		if s.Cleanup == nil || !s.Cleanup.Valid() || s.Discovery != nil || s.Suspend != nil || s.Resume != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.CleanupResult != nil && !s.CleanupResult.ValidFor(*s.Cleanup) {
			return false
		}
		found := false
		for _, pin := range s.Cleanup.Checkpoints {
			if pin.CheckpointID == s.CheckpointID {
				found = true
			}
		}
		if !found {
			return false
		}

	case "discovery":
		if !s.Discovery.Valid() || s.CheckpointID != s.Discovery.CheckpointID || s.Suspend != nil || s.Resume != nil || s.SuspendResult != nil || s.ResumeResult != nil || s.DiscoveryResult != nil && !s.DiscoveryResult.ValidFor(*s.Discovery) {
			return false
		}
	case "suspend":
		if !s.Suspend.Valid() || s.CheckpointID != s.Suspend.CheckpointID || s.Discovery != nil || s.Resume != nil || s.DiscoveryResult != nil || s.ResumeResult != nil || s.SuspendResult != nil && !s.SuspendResult.ValidFor(*s.Suspend) {
			return false
		}
	case "resume":
		if !s.Resume.Valid() || s.Resume.Version != 5 || s.CheckpointID != s.Resume.CheckpointResume.Manifest.CheckpointID || s.Discovery != nil || s.Suspend != nil || s.DiscoveryResult != nil || s.SuspendResult != nil || s.ResumeResult != nil && !s.ResumeResult.ValidFor(*s.Resume.CheckpointResume) {
			return false
		}
	default:
		return false
	}
	return (s.result() == nil || s.Intent) && (!s.Completed || s.result() != nil)
}
func (s checkpointState) key() string { return s.Phase + "-" + s.SHA256 }
func (c *Client) saveCheckpoint(s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid checkpoint journal")
	}
	// The journal is created, checked, listed and written by descriptor
	// beneath the pinned state directory (SEC-90).
	dir, e := c.ensureCommandJournal("checkpoints")
	if e != nil {
		return e
	}
	defer dir.Close()
	name := s.key() + ".json"
	if _, e := readCheckpointStateAt(dir, name); e != nil && !os.IsNotExist(e) {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > checkpointStateWireLimit(s.Phase) {
		return errors.New("checkpoint journal bound")
	}
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	regularBytes, cleanupBytes := 0, 0
	for _, entry := range entries {
		if entry.Name() == name || strings.HasPrefix(entry.Name(), ".pending-") {
			continue
		}
		st, err := lstatJournalAt(dir, entry.Name())
		if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("invalid checkpoint inventory")
		}
		if strings.HasPrefix(entry.Name(), "cleanup-") {
			cleanupBytes += int(st.Size)
		} else {
			regularBytes += int(st.Size)
		}
	}
	if s.Phase == "cleanup" {
		cleanupBytes += len(raw)
	} else {
		regularBytes += len(raw)
	}
	if regularBytes > 8<<20 || cleanupBytes > checkpointWireLimit {
		return errors.New("checkpoint aggregate journal bound")
	}
	return publishJournalRecordAt(dir, name, raw)
}
func (c *Client) readCheckpoints() (map[string]checkpointState, error) {
	return c.readCheckpointInventory(false)
}

func (c *Client) readCheckpointInventory(pruneCompleted bool) (map[string]checkpointState, error) {
	return c.readCheckpointInventoryMode(pruneCompleted, true)
}
func (c *Client) readCheckpointInventoryMode(pruneCompleted, removePending bool) (map[string]checkpointState, error) {
	out := map[string]checkpointState{}
	// The journal is read by descriptor beneath the pinned state directory
	// (SEC-86).
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "checkpoints"))
	if os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(4097)
	if (e != nil && !errors.Is(e, io.EOF)) || len(entries) > 4096 {
		return nil, errors.New("checkpoint inventory bound")
	}
	regularBytes, cleanupBytes := 0, 0
	c.mu.Lock()
	node := c.state.NodeID
	c.mu.Unlock()
	for _, entry := range entries {
		raw, e := readCheckpointStateAt(dir, entry.Name())
		if e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if !removePending {
				return nil, errors.New("incomplete checkpoint journal requires explicit reconciliation")
			}
			if e = unlinkJournalAt(dir, entry.Name()); e != nil {
				return nil, e
			}
			continue
		}
		var s checkpointState
		if decodeCommandFile(raw, &s) != nil || !s.valid() || entry.Name() != s.key()+".json" {
			return nil, errors.New("invalid checkpoint inbox")
		}
		n, _, _, _ := s.binding()
		if n != node {
			return nil, errors.New("checkpoint node changed")
		}
		if pruneCompleted && s.Completed {
			if e = unlinkJournalAt(dir, entry.Name()); e != nil {
				return nil, e
			}
			if e = syncJournal(dir); e != nil {
				return nil, e
			}
			continue
		}
		if s.Phase == "cleanup" {
			cleanupBytes += len(raw)
		} else {
			regularBytes += len(raw)
		}
		if regularBytes > 8<<20 || cleanupBytes > checkpointWireLimit {
			return nil, errors.New("checkpoint aggregate journal bound")
		}
		out[s.key()] = s
	}
	if len(out) > 2048 {
		return nil, errors.New("checkpoint retention bound")
	}
	return out, syncJournal(dir)
}
func checkpointAssigned(o machines.CheckpointOperation) (checkpointState, error) {
	s := checkpointState{Version: 1, CheckpointID: o.ID}
	switch o.State {
	case "resume_retiring":
		s.Phase = "resume-retirement"
		if o.ResumeRetirementCommand != nil {
			s.ResumeRetirement = &resumeRetirementState{Command: *o.ResumeRetirementCommand}
		}
	case "aborting":
		s.Phase = "abort"
		s.Abort = o.AbortCommand
		s.Resume = o.ResumeCommand
	case "suspend_aborting":
		s.Phase = "suspend-abort"
		if o.SuspendAbortCommand != nil {
			s.SuspendAbort = &suspendAbortState{Command: *o.SuspendAbortCommand}
		}
	case "collecting":
		s.Phase = "collect"
		s.Collect = o.CollectCommand
	case "cleaning":
		s.Phase = "cleanup"
		s.Cleanup = o.CleanupCommand
	case "discovering":
		s.Phase = "discovery"
		s.Discovery = &o.Discovery
	case "suspending":
		s.Phase = "suspend"
		s.Suspend = o.SuspendCommand
	case "resuming":
		s.Phase = "resume"
		s.Resume = o.ResumeCommand
	default:
		return s, errors.New("invalid checkpoint phase")
	}
	node, _, _, hash := s.binding()
	s.SHA256 = hash
	if !s.valid() || node != o.NodeID {
		return s, errors.New("invalid checkpoint delivery")
	}
	return s, nil
}
func (c *Client) flushCheckpoint(ctx context.Context, s checkpointState) (resultErr error) {
	if s.Phase == "ordinary-resume-recovery-repair" {
		return errors.New("repair requires explicit selected delivery")
	}
	if s.Phase == "ordinary-resume-cleanup" {
		return errors.New("ordinary resume disposal requires explicit selected delivery")
	}
	if s.Phase == "ordinary-resume-disposal" {
		return errors.New("ordinary resume disposal requires explicit selected delivery")
	}
	if s.Phase == "ordinary-resume-recovery" {
		return errors.New("ordinary resume recovery requires explicit selected delivery")
	}
	if s.Phase == "transition-observation" {
		return c.flushTransitionObservation(ctx, s)
	}
	if s.Phase == "transition-resume" {
		return c.flushTransitionResume(ctx, s)
	}
	if s.Phase == "transition-collect" {
		return c.flushTransitionCollect(ctx, s)
	}
	if s.Phase == "transition-cleanup" {
		return c.flushTransitionCleanup(ctx, s)
	}
	if s.Phase == "transition-ambiguous" {
		return c.flushTransitionAmbiguous(ctx, s)
	}
	if s.Phase == "transition-predecessor-disposal" {
		return c.flushTransitionPredecessorDisposal(ctx, s)
	}
	if s.Phase == "transition-ambiguous-disposal" {
		return c.flushTransitionAmbiguousDisposal(ctx, s)
	}
	if s.Phase == "transition-disposal" {
		return c.flushTransitionDisposal(ctx, s)
	}
	if s.Phase == "transition-terminal" {
		return c.flushTransitionTerminal(ctx, s)
	}
	if s.Phase == "resume-disposal" {
		return c.flushResumeDisposal(ctx, s)
	}
	if s.Phase == "suspend-abort" {
		return c.flushSuspendAbort(ctx, s)
	}

	if s.Phase == "resume-retirement" {
		return c.flushResumeRetirement(ctx, s)
	}
	if s.Phase == "cold-contained-recovery" {
		return c.flushColdContainedRecoveryCheckpoint(ctx, s)
	}
	if s.Phase == "cold-launch-recovery" {
		return c.flushColdLaunchRecoveryCheckpoint(ctx, s)
	}
	if s.Phase == "cold-disposal" {
		return c.flushColdDisposalCheckpoint(ctx, s)
	}
	if s.Phase == "cold" {
		return c.flushColdCheckpoint(ctx, s)
	}
	defer func() {
		// CKP-22: a host-stack refusal is not evidence about the checkpoint.
		// Probing would record the machine resume_refused and foreclose a
		// resume after the sanctioned stack is restored.
		var stack *hoststack.Refusal
		if resultErr != nil && s.Phase == "resume" && ctx.Err() == nil && !errors.As(resultErr, &stack) {
			resultErr = errors.Join(resultErr, c.observeFailedCheckpointRefusal(ctx, *s.Resume))
		}
	}()
	if s.Completed {
		return nil
	}
	// CKP-105 follow-up S1: the helper said this suspend can never succeed
	// (a failure after its intent, or intent_retained). No authorize request
	// and no suspend call follow; only an unsettled CP report is retried. The
	// read-only receipt lookup below still runs first: a receipt write whose
	// directory sync failed (stage "receipt") can leave a complete receipt
	// that the lookup adopts.
	var retained *suspendFailureRecord
	if s.Phase == "suspend" && s.result() == nil {
		var e error
		if retained, e = c.readSuspendFailure(s); e != nil {
			return e
		}
	}
	c.mu.Lock()
	r, socket := c.checkpointRuntime, c.cfg.HelperSocket
	c.mu.Unlock()
	if socket == "" {
		if retained != nil {
			return c.settleRetainedSuspend(ctx, s, *retained)
		}
		return errors.New("checkpoint helper unavailable")
	}
	if s.result() == nil {
		switch s.Phase {
		case "abort":
			if r.AbortLookup == nil || r.ResumeLookup == nil {
				return errors.New("checkpoint abort lookup unavailable")
			}
			v, found, e := r.AbortLookup(ctx, socket, *s.Abort)
			if e != nil {
				return e
			}
			if found {
				s.Intent = true
				s.AbortResult = &v
			} else {
				resumed, launched, e := r.ResumeLookup(ctx, socket, *s.Resume)
				if e != nil {
					return e
				}
				if launched {
					resume := checkpointState{Version: 1, Phase: "resume", CheckpointID: s.CheckpointID, SHA256: s.Resume.CheckpointResume.SHA256(), Resume: s.Resume, Intent: true, ResumeResult: &resumed}
					if e = c.saveCheckpoint(resume); e != nil {
						return e
					}
					if e = c.flushCheckpoint(ctx, resume); e != nil {
						return e
					}
					return c.compactCheckpointRecords(map[string]checkpointState{s.key(): s}, func(checkpointState) bool { return true })
				}
			}
		case "collect":
			if r.CollectLookup == nil {
				return errors.New("checkpoint collect lookup unavailable")
			}
			v, found, e := r.CollectLookup(ctx, socket, *s.Collect)
			if e != nil {
				return e
			}
			if found {
				s.Intent = true
				s.CollectResult = &v
			}
		case "cleanup":
			if r.CleanupLookup == nil {
				return errors.New("checkpoint cleanup lookup unavailable")
			}
			v, found, e := r.CleanupLookup(ctx, socket, *s.Cleanup)
			if e != nil {
				return e
			}
			if found {
				s.Intent = true
				s.CleanupResult = &v
			}

		case "suspend":
			if r.SuspendLookup == nil {
				if retained != nil {
					return c.settleRetainedSuspend(ctx, s, *retained)
				}
				return errors.New("checkpoint lookup unavailable")
			}
			v, found, e := r.SuspendLookup(ctx, socket, *s.Suspend)
			if e != nil {
				if retained != nil {
					return c.settleRetainedSuspend(ctx, s, *retained)
				}
				return e
			}
			if found {
				s.Intent = true
				s.SuspendResult = &v
			}
		case "resume":
			if r.ResumeLookup == nil {
				return errors.New("checkpoint lookup unavailable")
			}
			v, found, e := r.ResumeLookup(ctx, socket, *s.Resume)
			if e != nil {
				return e
			}
			if found {
				s.Intent = true
				s.ResumeResult = &v
			}
		}
		if s.result() != nil {
			if e := c.saveCheckpoint(s); e != nil {
				return e
			}
		}
	}
	if s.result() == nil && retained != nil {
		return c.settleRetainedSuspend(ctx, s, *retained)
	}
	if s.result() == nil {
		// CKP-22: no new RAM-checkpoint resume on an unsanctioned host stack.
		// Refused before authority is requested, so nothing durable changes.
		if s.Phase == "resume" {
			if e := c.hostStackResumeGate(); e != nil {
				return e
			}
		}
		var auth struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/"+s.Phase+"-authorize", map[string]string{"checkpoint_id": s.CheckpointID, "command_sha256": s.SHA256}, &auth); e != nil {
			return e
		}
		node, generation, op, _ := s.binding()
		p := auth.Grant.Payload
		scope := map[string]string{"collect": executiongrant.CheckpointCollectScope, "abort": executiongrant.CheckpointAbortScope, "cleanup": executiongrant.CheckpointCleanupScope, "discovery": executiongrant.CheckpointDiscoveryScope, "suspend": executiongrant.CheckpointSuspendScope, "resume": executiongrant.CheckpointResumeScope}[s.Phase]
		now := time.Now()
		if p.Scope != scope || p.CommandSHA256 != s.SHA256 || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != op || !now.Before(p.ExpiresAt) || p.IssuedAt.After(now.Add(5*time.Second)) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return errors.New("checkpoint authority binding")
		}
		if s.Phase == "resume" {
			if e := c.prepareCheckpointResume(ctx, *s.Resume); e != nil {
				return e
			}
		}
		s.Intent = true
		if e := c.saveCheckpoint(s); e != nil {
			return e
		}
		switch s.Phase {
		case "abort":
			if r.Abort == nil {
				return errors.New("checkpoint abort unavailable")
			}
			v, e := r.Abort(ctx, socket, *s.Abort, auth.Grant)
			if e != nil {
				// CKP-18/CKP-100: a refused, late or lost response does not
				// decide the outcome. One lookup in this delivery adopts the
				// durable abort of exactly this command; without one the abort
				// stays uncertain and nothing more runs in this delivery.
				if v, e = lookupAfterLostResponse(e, func() (hostruntime.CheckpointAbortResult, bool, error) {
					return r.AbortLookup(ctx, socket, *s.Abort)
				}, func(v hostruntime.CheckpointAbortResult) bool { return v.ValidFor(*s.Abort) }); e != nil {
					return e
				}
			} else if !v.ValidFor(*s.Abort) {
				return errors.New("invalid checkpoint abort receipt")
			}
			s.AbortResult = &v
		case "collect":
			if r.Collect == nil {
				return errors.New("checkpoint collect unavailable")
			}
			v, e := r.Collect(ctx, socket, *s.Collect, auth.Grant)
			if e != nil {
				return e
			}
			s.CollectResult = &v
		case "cleanup":
			if r.Cleanup == nil {
				return errors.New("checkpoint cleanup unavailable")
			}
			v, e := r.Cleanup(ctx, socket, *s.Cleanup, auth.Grant)
			if e != nil {
				return e
			}
			s.CleanupResult = &v

		case "discovery":
			if r.Discover == nil {
				return errors.New("checkpoint discovery unavailable")
			}
			v, e := r.Discover(ctx, socket, *s.Discovery, auth.Grant)
			if e != nil {
				return e
			}
			s.DiscoveryResult = &v
		case "suspend":
			if r.Suspend == nil {
				return errors.New("checkpoint suspend unavailable")
			}
			v, e := r.Suspend(ctx, socket, *s.Suspend, auth.Grant)
			if e != nil {
				// CKP-105 follow-up S1: journal the typed cause; a cause
				// that leaves the intent retained is recorded and reported
				// once, and ends this suspend's retries. The delivery still
				// fails with the original error.
				if _, ne := c.noteCheckpointSuspendFailure(ctx, s, e); ne != nil {
					return errors.Join(e, ne)
				}
				return e
			}
			s.SuspendResult = &v
		case "resume":
			if r.Resume == nil {
				return errors.New("checkpoint resume unavailable")
			}
			v, e := r.Resume(ctx, socket, *s.Resume, auth.Grant)
			if e != nil {
				// CKP-12: journal and report the typed cause; the delivery
				// still fails with the original error and nothing retries.
				c.reportCheckpointResumeFailure(ctx, *s.Resume, e)
				return e
			}
			s.ResumeResult = &v
		}
		if e := c.saveCheckpoint(s); e != nil {
			return e
		}
	}
	var ack struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                         `json:"replayed"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/"+s.Phase+"-complete", s.result(), &ack); e != nil {
		return e
	}
	o := ack.Checkpoint
	node, _, _, _ := s.binding()
	if o.ID != s.CheckpointID || o.NodeID != node {
		return errors.New("checkpoint completion binding")
	}
	switch s.Phase {
	case "abort":
		if o.AbortReceipt == nil || !sameCheckpointJSON(o.AbortReceipt, s.AbortResult) {
			return errors.New("checkpoint abort completion")
		}
	case "collect":
		if o.CollectReceipt == nil || !sameCheckpointJSON(o.CollectReceipt, s.CollectResult) || o.State != "retired" {
			return errors.New("checkpoint collect completion")
		}
	case "cleanup":
		if o.CleanupReceipt == nil || !sameCheckpointJSON(o.CleanupReceipt, s.CleanupResult) {
			return errors.New("checkpoint cleanup completion")
		}

	case "discovery":
		if o.Discovery.SHA256() != s.SHA256 || o.SuspendCommand == nil || !o.SuspendCommand.Valid() || o.SuspendCommand.CheckpointID != s.CheckpointID || o.SuspendCommand.Source != s.Discovery.Source || o.SuspendCommand.Resources != s.Discovery.Resources || o.SuspendCommand.Compatibility != s.DiscoveryResult.Compatibility || !sameCheckpointJSON(o.SuspendCommand.ColdOrigin, s.Discovery.ColdOrigin) {
			return errors.New("checkpoint discovery completion")
		}
	case "suspend":
		if o.SuspendReceipt == nil || !sameCheckpointJSON(o.SuspendReceipt, s.SuspendResult) {
			return errors.New("checkpoint suspend completion")
		}
	case "resume":
		if o.ResumeReceipt == nil || !sameCheckpointJSON(o.ResumeReceipt, s.ResumeResult) {
			return errors.New("checkpoint resume completion")
		}
		if e := c.incorporateCheckpointResume(ctx, *s.Resume, *s.ResumeResult); e != nil {
			return e
		}
	}
	s.Completed = true
	if e := c.saveCheckpoint(s); e != nil {
		return e
	}
	if s.Phase == "abort" {
		records, e := c.readCheckpoints()
		if e != nil {
			return e
		}
		return c.compactCheckpointRecords(records, func(old checkpointState) bool {
			return old.Phase == "resume" && old.CheckpointID == s.CheckpointID && old.Resume != nil && old.Resume.CheckpointResume.SHA256() == s.Abort.Resume.SHA256() && old.result() == nil
		})
	}
	return nil
}
func sameCheckpointJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
func (c *Client) ReconcileCheckpoints(ctx context.Context) (resultErr error) {
	// Normal reconciliation retains its original budget. Only a validated
	// retirement phase receives the worker's longer preparation budget.
	retirementCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	flush := func(s checkpointState) error {
		if (s.Phase == "resume-retirement" || s.Phase == "resume-disposal") && s.valid() {
			return c.flushCheckpoint(retirementCtx, s)
		}
		return c.flushCheckpoint(ctx, s)
	}
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	defer func() {
		if ctx.Err() == nil {
			resultErr = errors.Join(resultErr, c.reconcileColdCheckpoint(ctx))
		}
		// CKP-10 S2: the damage fence has its own queue under the same
		// journal mutex.
		if ctx.Err() == nil {
			resultErr = errors.Join(resultErr, c.reconcileCheckpointDamageFence(ctx))
		}
	}()
	records, e := c.readCheckpointInventory(true)
	if e != nil {
		return e
	}
	keys := make([]string, 0, len(records))
	for k, s := range records {
		n, _, _, _ := s.binding()
		if n != node {
			return errors.New("checkpoint node changed")
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// A durable validated CP ACK makes these local phase caches disposable.
	// Authoritative helper receipts still recover exact re-delivery without mutation.
	if e := c.compactCheckpointRecords(records, func(s checkpointState) bool { return s.Completed }); e != nil {
		return e
	}
	if e := c.pruneSuspendFailures(records); e != nil {
		return e
	}

	// At most one pending completion and one distinct cleanup are attempted.
	// A failed ACK remains durable and is always returned, even if cleanup succeeds.
	var pendingErr error
	failedKey := ""
	defer func() { resultErr = errors.Join(pendingErr, resultErr) }()
	// Durable mutation results survive lost CP replies, independently of delivery.
	var refusalErr error
	defer func() { resultErr = errors.Join(resultErr, refusalErr) }()
	for _, k := range keys {
		s, exists := records[k]
		// CKP-103: a journaled retirement refusal is replayed every pass,
		// but a refused ACK (for example a REV_S3 control plane without the
		// route) never blocks other deliveries: the helper keeps the refusal
		// durable and nothing on this node waits for it.
		if exists && !s.Completed && s.Phase == "resume-retirement" && s.ResumeRetirement != nil && s.ResumeRetirement.Refusal != nil {
			refusalErr = errors.Join(refusalErr, flush(s))
			continue
		}
		if exists && !s.Completed && s.Phase != "discovery" && s.result() != nil {
			pendingErr = flush(s)
			if pendingErr == nil {
				return nil
			}
			failedKey = s.key()
			break
		}
	}
	var next struct {
		Checkpoint *machines.CheckpointOperation `json:"checkpoint"`
	}
	if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/next", struct{}{}, &next); e != nil {
		return e
	}
	// Only authenticated terminal cancellation can discard a read-only discovery.
	// Mutation phases and their results never enter this compaction path.
	for _, key := range keys {
		old, ok := records[key]
		if !ok || old.Phase != "discovery" || (next.Checkpoint != nil && next.Checkpoint.ID == old.CheckpointID) {
			continue
		}
		var proof machines.CheckpointDiscoveryCancellation
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/discovery-cancellation", map[string]string{"checkpoint_id": old.CheckpointID, "discovery_sha256": old.SHA256}, &proof); e != nil {
			return e
		}
		if proof.CheckpointID != old.CheckpointID || proof.NodeID != node || proof.DiscoverySHA256 != old.SHA256 || proof.SourceOperationID != old.Discovery.Source.StartOperationID {
			return errors.New("invalid discovery cancellation binding")
		}
		if proof.Canceled {
			if e = c.compactCheckpointRecords(records, func(record checkpointState) bool { return record.Phase == "discovery" && record.key() == old.key() }); e != nil {
				return e
			}
		}
	}
	if next.Checkpoint == nil {
		return nil
	}
	current := next.Checkpoint
	if current.NodeID != node {
		return errors.New("invalid current checkpoint challenge")
	}
	// Time alone is insufficient: authenticated delivery must prove this exact
	// checkpoint's old discovery was replaced by a different valid challenge.
	if e := c.compactCheckpointRecords(records, func(old checkpointState) bool {
		return current.Discovery.Valid() && current.Discovery.Source.NodeID == node && current.Discovery.CheckpointID == current.ID && old.Phase == "discovery" && old.CheckpointID == current.ID && old.SHA256 != current.Discovery.SHA256() && !time.Now().Before(old.Discovery.ExpiresAt)
	}); e != nil {
		return e
	}
	s, e := checkpointAssigned(*next.Checkpoint)
	if e != nil {
		return e
	}
	n, _, _, _ := s.binding()
	if n != node {
		return errors.New("foreign checkpoint delivery")
	}
	if pendingErr != nil && ((s.Phase != "cleanup" && s.Phase != "abort" && s.Phase != "resume-retirement") || s.key() == failedKey) {
		return nil
	}
	if old, ok := records[s.key()]; ok {
		return flush(old)
	}
	regular, regularBytes, cleanupCount := 0, 0, 0
	for _, record := range records {
		if record.Phase != "cleanup" {
			regular++
			raw, _ := json.Marshal(record)
			regularBytes += len(raw)
		} else {
			cleanupCount++
		}
	}
	if len(records) >= 2048 || (s.Phase == "cleanup" && cleanupCount >= 1) || (s.Phase != "cleanup" && (regular >= 16 || regularBytes > (8<<20)-checkpointWireLimit)) {
		return errors.New("checkpoint retention bound")
	}
	if e = c.saveCheckpoint(s); e != nil {
		return e
	}
	return flush(s)
}
func (c *Client) RunCheckpointWorker(ctx context.Context, onError func()) {
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, executiongrant.CheckpointResumeRetirementPrepareMaxLifetime+100*time.Second)
		e := c.ReconcileCheckpoints(work)
		cancel()
		if e != nil && ctx.Err() == nil && onError != nil {
			onError()
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// checkpointMu serializes this operation with all journal writes. Never prune
// unresolved mutation intents/results. One separately reserved cleanup record
// cannot be consumed by discovery/suspend/resume records.
//
// The records are re-read and removed below the journal descriptor, opened
// beneath the pinned state directory (SEC-90); the journal is opened only
// when a record is eligible.
func (c *Client) compactCheckpointRecords(records map[string]checkpointState, eligible func(checkpointState) bool) error {
	pending := false
	for _, record := range records {
		pending = pending || eligible(record)
	}
	if !pending {
		return nil
	}
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "checkpoints"))
	if e != nil {
		return e
	}
	defer dir.Close()
	return compactCheckpointRecordsAt(dir, records, eligible)
}

// compactCheckpointRecordsAt is compactCheckpointRecords below the journal
// directory descriptor.
func compactCheckpointRecordsAt(dir *os.File, records map[string]checkpointState, eligible func(checkpointState) bool) error {
	changed := false
	for key, record := range records {
		if !eligible(record) {
			continue
		}
		name := key + ".json"
		raw, e := readCheckpointStateAt(dir, name)
		if e != nil {
			return e
		}
		var actual checkpointState
		if decodeCommandFile(raw, &actual) != nil || !actual.valid() || !sameCheckpointJSON(actual, record) {
			return errors.New("checkpoint changed during compaction")
		}
		if e = unlinkJournalAt(dir, name); e != nil {
			return e
		}
		delete(records, key)
		changed = true
	}
	if changed {
		return syncJournal(dir)
	}
	return nil
}
