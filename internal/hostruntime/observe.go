package hostruntime

import "context"

func ObserveGeneration(ctx context.Context, p Profile) (GenerationObservation, error) {
	if e := validateProfile(ctx, p); e != nil {
		return GenerationObservation{}, e
	}
	g, e := observeHostGeneration(ctx, p)
	if e != nil {
		return GenerationObservation{}, e
	}
	return GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.hash(), RestrictedNetwork: p.RestrictedNetwork}, nil
}
