package hostruntime

import (
	"context"
	"errors"
)

// PolicyObserver is supplied by the trusted helper, never by a smoke request.
// It returns a stable policy/environment digest only after fresh checks pass.
type PolicyObserver func(context.Context) (string, error)

func policyGeneration(observe PolicyObserver) func(context.Context, Profile) (HostGeneration, error) {
	return func(ctx context.Context, p Profile) (HostGeneration, error) {
		digest, e := observe(ctx)
		if e != nil {
			return HostGeneration{}, e
		}
		if !digestPattern.MatchString(digest) {
			return HostGeneration{}, errors.New("invalid qualification policy digest")
		}
		g, e := observeHostGeneration(ctx, p)
		if e != nil {
			return g, e
		}
		g.PreflightPolicySHA256 = digest
		return g, nil
	}
}
func RunWithPolicy(ctx context.Context, p Profile, id string, observe PolicyObserver) (Receipt, error) {
	if !resourceQualificationAllowed(ctx) || observe == nil || !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if e := validateProfile(ctx, p); e != nil {
		return Receipt{}, e
	}
	return run(ctx, p, id, LinuxRunner{}, policyGeneration(observe))
}
func ObserveGenerationWithPolicy(ctx context.Context, p Profile, observe PolicyObserver) (GenerationObservation, error) {
	if observe == nil {
		return GenerationObservation{}, ErrInvalid
	}
	if e := validateProfile(ctx, p); e != nil {
		return GenerationObservation{}, e
	}
	g, e := policyGeneration(observe)(ctx, p)
	if e != nil {
		return GenerationObservation{}, e
	}
	return GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.hash(), RestrictedNetwork: p.RestrictedNetwork}, nil
}
