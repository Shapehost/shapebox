//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
)

type checkpointTransitionNeverSession struct{}

func transitionNeverExecutor(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
	return transitionNeverExecutorEvidence{}, ErrRecoveryRequired
}
func (f *PersistentFleet) prepareTransitionNeverTerminal(context.Context, TransitionTerminalPreparationRequest, func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error), func(context.Context, Profile) (checkpoint.Compatibility, error)) (TransitionTerminalPreparation, error) {
	return TransitionTerminalPreparation{}, ErrRecoveryRequired
}
func (f *PersistentFleet) executeTransitionNeverTerminal(context.Context, TransitionTerminalExecution, func(string) error) (TransitionTerminalResult, error) {
	return TransitionTerminalResult{}, ErrRecoveryRequired
}

func (f *PersistentFleet) prepareTransitionNeverTerminalAuthority(context.Context, TransitionTerminalPreparationRequest, func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error), func(context.Context, Profile) (checkpoint.Compatibility, error), string) (TransitionTerminalPreparation, error) {
	return TransitionTerminalPreparation{}, ErrRecoveryRequired
}
