package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// StoppedStackObservation binds only the stack that can be measured before
// node startup. The installer separately proves that the node stayed stopped,
// checks resource continuity and requires the complete running generation.
type StoppedStackObservation struct {
	Version int    `json:"version"`
	Scope   string `json:"scope"`
	SHA256  string `json:"sha256"`
}

const stoppedStackScope = "stopped_stack_observation"

func (s StoppedStackObservation) Valid() bool {
	return s.Version == 1 && s.Scope == stoppedStackScope && digestPattern.MatchString(s.SHA256)
}

// StoppedStackSHA256 projects a complete expected resource-bound generation.
// An invalid or missing envelope must fail before dropping it for comparison.
func (g HostGeneration) StoppedStackSHA256() string {
	if g.ResourceEnvelope == nil || !g.ValidQualificationGeneration() {
		return ""
	}
	g.ResourceEnvelope = nil
	return stoppedStackDigest(g)
}

func stoppedStackDigest(g HostGeneration) string {
	if g.ResourceEnvelope != nil || !g.ValidQualificationGeneration() || g.CgroupInode == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte("shapebox/stopped-stack/v1\x00" + g.SHA256()))
	return hex.EncodeToString(sum[:])
}

// ObserveStoppedStackWithPolicy uses the helper's initialized qualification
// profile and a fresh policy check. No running node is available to measure.
// Keep this path separate from generation observation and qualification.
func ObserveStoppedStackWithPolicy(ctx context.Context, p Profile, observe PolicyObserver) (StoppedStackObservation, error) {
	g, err := observeStoppedGeneration(ctx, p, observe)
	if err != nil {
		return StoppedStackObservation{}, err
	}
	s := StoppedStackObservation{Version: 1, Scope: stoppedStackScope, SHA256: stoppedStackDigest(g)}
	if !s.Valid() {
		return StoppedStackObservation{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return StoppedStackObservation{}, err
	}
	return s, nil
}

func observeStoppedGeneration(ctx context.Context, p Profile, observe PolicyObserver) (HostGeneration, error) {
	if observe == nil || ctx.Value(resourceEnvelopeKey{}) != nil {
		return HostGeneration{}, ErrInvalid
	}
	if err := validateProfileArtifacts(ctx, p, profileWorkspace, true); err != nil {
		return HostGeneration{}, err
	}
	g, err := policyGeneration(observe)(ctx, p)
	if err != nil {
		return HostGeneration{}, err
	}
	if err := ctx.Err(); err != nil {
		return HostGeneration{}, err
	}
	return g, nil
}
