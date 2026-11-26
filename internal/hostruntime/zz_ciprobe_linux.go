//go:build linux

package hostruntime

// Scratch probe for the PR #697 review: a product reference to a retirement
// step must fail TestFleetRouteRetirementHasNoProductCaller.
func ciProbeRetire() { _ = retireFleetRoutes }
