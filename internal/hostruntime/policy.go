package hostruntime

import (
	"context"
	"errors"
)

// PolicyObserver is supplied by the trusted helper, never by a smoke request.
// It returns a stable policy/environment digest only after fresh checks pass.
// helperSHA256 is the HelperSHA256 of the generation the digest is recorded
// in (the running executable, /proc/self/exe). The helper's observer binds its
// node-agent pin relative to it (installer.PreflightPolicyDigest, version 2):
// a pin that is exactly that helper's release is hashed as a self marker.
type PolicyObserver func(ctx context.Context, helperSHA256 string) (string, error)

func policyGeneration(observe PolicyObserver) func(context.Context, Profile) (HostGeneration, error) {
	return policyGenerationFrom(observeHostGeneration, observe)
}

func policyGenerationFrom(host func(context.Context, Profile) (HostGeneration, error), observe PolicyObserver) func(context.Context, Profile) (HostGeneration, error) {
	return func(ctx context.Context, p Profile) (HostGeneration, error) {
		// The host generation is observed first: the policy digest is relative
		// to this generation's own helper digest, never to a separate reading.
		g, e := host(ctx, p)
		if e != nil {
			return g, e
		}
		if !digestPattern.MatchString(g.HelperSHA256) {
			return HostGeneration{}, errors.New("invalid helper digest")
		}
		digest, e := observe(ctx, g.HelperSHA256)
		if e != nil {
			return HostGeneration{}, e
		}
		if !digestPattern.MatchString(digest) {
			return HostGeneration{}, errors.New("invalid qualification policy digest")
		}
		g.PreflightPolicySHA256 = digest
		return g, nil
	}
}
func RunWithPolicy(ctx context.Context, p Profile, id string, observe PolicyObserver) (Receipt, error) {
	if !resourceQualificationAllowed(ctx) || observe == nil || !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	// Join both disk checks before run takes the workspace lock or observes
	// the qualification generation. Never share a result with a GET.
	if e := validateProfileArtifacts(ctx, p, profileWorkspace, true); e != nil {
		return Receipt{}, e
	}
	return run(ctx, p, id, LinuxRunner{}, policyGeneration(observe))
}
func ObserveGenerationWithPolicy(ctx context.Context, p Profile, observe PolicyObserver) (GenerationObservation, error) {
	if observe == nil {
		return GenerationObservation{}, ErrInvalid
	}
	if e := validateProfileArtifacts(ctx, p, profileWorkspace, true); e != nil {
		return GenerationObservation{}, e
	}
	g, e := policyGeneration(observe)(ctx, p)
	if e != nil {
		return GenerationObservation{}, e
	}
	return GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.hash(), RestrictedNetwork: p.RestrictedNetwork}, nil
}
