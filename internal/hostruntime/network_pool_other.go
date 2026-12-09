//go:build !linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

type PersistentNetwork struct{}

func NewPersistentNetwork(string, string, string) (*PersistentNetwork, error) {
	return nil, ErrRecoveryRequired
}
func (*PersistentNetwork) Setup(context.Context, uint32) error  { return ErrRecoveryRequired }
func (*PersistentNetwork) Close(context.Context) error          { return ErrRecoveryRequired }
func (*PersistentNetwork) VerifyGone(context.Context) error     { return ErrRecoveryRequired }
func (*PersistentNetwork) GuestConfig() PersistentNetworkConfig { return PersistentNetworkConfig{} }
func (*PersistentNetwork) Slot() int                            { return 0 }
func (*PersistentNetwork) SetLimits(runtimeprofile.NetworkLimits) error {
	return ErrRecoveryRequired
}
func (*PersistentNetwork) Limits() runtimeprofile.NetworkLimits {
	return runtimeprofile.NetworkLimits{}
}
func (*PersistentNetwork) Probe(context.Context, string) (*NetworkEvidence, error) {
	return nil, ErrRecoveryRequired
}

func (*PersistentNetwork) SetupForRestore(context.Context, uint32) (PersistentNetworkStage, error) {
	return PersistentNetworkStage{}, ErrRecoveryRequired
}
func (*PersistentNetwork) VerifyClosedForRestore(context.Context, PersistentNetworkStage) error {
	return ErrRecoveryRequired
}
func (*PersistentNetwork) ActivateForRestore(context.Context, PersistentNetworkStage) (PersistentNetworkActivation, error) {
	return PersistentNetworkActivation{}, ErrRecoveryRequired
}
func VerifyReleasedPersistentNetworkHistory(string) error { return ErrRecoveryRequired }

func VerifyReleasedPersistentNetworkHistoryExcept(string, string) error { return ErrRecoveryRequired }

func (*PersistentNetwork) SetupForRestorePreferringFreshSlot(context.Context, uint32, int) (PersistentNetworkStage, error) {
	return PersistentNetworkStage{}, ErrRecoveryRequired
}

func InspectHeldPersistentNetwork(context.Context, string, string) (HeldPersistentNetwork, error) {
	return HeldPersistentNetwork{}, ErrRecoveryRequired
}

func VerifyReleasedPersistentNetworkHistoryExceptStaged(string, string) error {
	return ErrRecoveryRequired
}

func InspectStagedPersistentNetwork(context.Context, string, string) (StagedPersistentNetwork, error) {
	return StagedPersistentNetwork{}, ErrRecoveryRequired
}

func ReleaseStagedPersistentNetwork(context.Context, string, string, StagedPersistentNetwork) error {
	return ErrRecoveryRequired
}
