package nodeteardown

import (
	"context"
	"sync"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// withColdInstallation supplies the local observation for one cold paired
// disclosure, including the comparison against the committed successor.
// Run it inside the blocked planner's locked callback. The caller must keep
// exclusive ownership throughout and withhold the result on any error.
// This neither establishes remote custody nor authorizes Apply.
func (p *planner) withColdInstallation(ctx context.Context, host Host, installPath string, original teardownproof.Installation, rebuild func() bool, review func(context.Context, func(context.Context) (teardownproof.Installation, error)) error) error {
	if p == nil || p.fs == nil || p.pairedOutput == nil || p.blockedDigest == "" || !checkpointLive(ctx) ||
		rebuild == nil || review == nil || !p.installationLockMatches(host) {
		return errInventoryPreview
	}
	data, root, blocked, scope := p.env.heldData, p.fs, p.blockedDigest, p.pairedOutput
	installed := Plan{Host: host, Install: p.installation, CP: p.cp}
	file, err := pinInventoryInput(ctx, root, installPath, maxConfigFile)
	if err != nil {
		return errInventoryPreview
	}
	defer file.close()
	originalFile := p.originalInstallerCheck(ctx, file, original)
	matches := func(step context.Context) bool {
		return checkpointLive(step) && checkpointLive(ctx) && p.env.heldData == data && p.fs == root &&
			p.blockedDigest == blocked && p.pairedOutput == scope && p.installationLockMatches(host) && originalFile() &&
			p.pairedInstallationMatches(installed, original) && file.matches(step) && checkpointLive(step) && checkpointLive(ctx)
	}
	stable := func(step context.Context) bool {
		return matches(step) && rebuild() && matches(step)
	}
	if !stable(ctx) {
		return errInventoryPreview
	}

	// Serialize the planner reads and retire the callback before releasing
	// the descriptors. An ignored refusal invalidates the entire review.
	var mu sync.Mutex
	closed, failed, observed := false, false, false
	observe := func(step context.Context) (teardownproof.Installation, error) {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return teardownproof.Installation{}, errInventoryPreview
		}
		if failed || !stable(step) {
			failed = true
			return teardownproof.Installation{}, errInventoryPreview
		}
		observed = true
		return original, nil
	}
	func() {
		defer func() {
			mu.Lock()
			closed = true
			mu.Unlock()
		}()
		err = review(ctx, observe)
	}()
	if err != nil || failed || !observed || !stable(ctx) {
		return errInventoryPreview
	}
	return nil
}
