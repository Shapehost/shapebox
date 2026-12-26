package hostruntime

import (
	"context"
	"strings"
)

// CandidateLimits describes the guest controls this helper would write.
// It does not sample a live guest or measure a running node envelope.
type CandidateLimits struct {
	Version       int                     `json:"version"`
	Scope         string                  `json:"scope"`
	Challenge     string                  `json:"challenge"`
	Stack         StoppedStackObservation `json:"stack"`
	ProfileSHA256 string                  `json:"profile_sha256"`
	MemoryMax     string                  `json:"memory_max"`
	CPUMax        string                  `json:"cpu_max"`
	PidsMax       string                  `json:"pids_max"`
}

const CandidateLimitsScope = "stopped_candidate_guest_limits"

func ValidLimitsChallenge(s string) bool {
	return digestPattern.MatchString(s) && s != strings.Repeat("0", 64)
}

// ObserveCandidateLimitsWithPolicy derives both the stack and controls
// from one policy observation. The requester cannot supply a shape.
func ObserveCandidateLimitsWithPolicy(ctx context.Context, p Profile, observe PolicyObserver, challenge string) (CandidateLimits, error) {
	if !ValidLimitsChallenge(challenge) {
		return CandidateLimits{}, ErrInvalid
	}
	g, err := observeStoppedGeneration(ctx, p, observe)
	if err != nil {
		return CandidateLimits{}, err
	}
	c, err := candidateLimits(g, challenge)
	if ctx.Err() != nil {
		return CandidateLimits{}, ctx.Err()
	}
	return c, err
}

func candidateLimits(g HostGeneration, challenge string) (CandidateLimits, error) {
	stack := StoppedStackObservation{Version: 1, Scope: stoppedStackScope, SHA256: stoppedStackDigest(g)}
	if !stack.Valid() || !ValidLimitsChallenge(challenge) {
		return CandidateLimits{}, ErrInvalid
	}
	shape := g.EffectiveRuntimeProfile()
	limits := runtimeCgroupLimits(shape)
	if len(limits) != 3 || limits["memory.max"] == "" || limits["cpu.max"] == "" || limits["pids.max"] == "" {
		return CandidateLimits{}, ErrInvalid
	}
	return CandidateLimits{Version: 1, Scope: CandidateLimitsScope, Challenge: challenge, Stack: stack, ProfileSHA256: shape.SHA256(), MemoryMax: limits["memory.max"], CPUMax: limits["cpu.max"], PidsMax: limits["pids.max"]}, nil
}

// Answers checks the protocol identity, not peer identity or freshness.
func (c CandidateLimits) Answers(challenge string) bool {
	return c.Version == 1 && c.Scope == CandidateLimitsScope && ValidLimitsChallenge(challenge) && c.Challenge == challenge
}
