package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"slices"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Provisioned in the child independently of the launch ticket. The owner
// retains all path pins and service guards until run returns.
type installedChild struct {
	scope    upgradeLaunchScope
	attempt  installedUpgradeAttempt
	path     string
	witness  upgradeIssuerWitness
	source   upgradeCurrentSource
	prior    upgradeIssuerHead
	rows     []string
	next     upgradeProposal
	approval upgradeProjectionApproval
	used     atomic.Bool
}

// The ticket can only corroborate independently supplied inputs. In
// particular it cannot select a DATA directory or extend the deadline.
func (c *installedChild) matches(ctx context.Context, ticket []byte) bool {
	if c == nil || upgradeReviewExpired(ctx) || len(ticket) == 0 || len(ticket) > 128<<10 || len(c.next.Plan) > maxJSON {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.Equal(c.scope.forward) || c.path != c.scope.dataDir || c.source.NodeID != c.scope.node {
		return false
	}
	scope, err := installedLaunchScope(c.scope.reviewed, c.next.Plan, c.next.Observation, deadline)
	return err == nil && scope == c.scope && bytes.Equal(ticket, scope.ticket()) && !upgradeReviewExpired(ctx)
}

// The inherited files must be owned separately from all retained pins.
// Consume the inherited files even on refusal. Only the installed attempt
// accepts the launcher packet and constructs the stage client.
func (c *installedChild) run(ctx context.Context, ticket []byte, image, control, stage *os.File) (upgradegrant.Terminal, error) {
	return c.runExchange(ctx, ticket, nil, image, control, stage)
}

func (c *installedChild) runExchange(ctx context.Context, ticket []byte, pipes *installedChildPipes, image, control, stage *os.File) (upgradegrant.Terminal, error) {
	var zero upgradegrant.Terminal
	defer func() {
		if image != nil {
			image.Close()
		}
		if control != nil && control != image {
			control.Close()
		}
		if stage != nil && stage != image && stage != control {
			stage.Close()
		}
	}()
	if c == nil || !c.used.CompareAndSwap(false, true) || upgradeReviewExpired(ctx) ||
		!separateStageFiles(image, control, stage) {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, c.scope.forward)
	defer cancel()
	if pipes != nil {
		if !pipes.separate(image, control, stage) {
			return zero, ErrRecoveryRequired
		}
		var err error
		ticket, err = readInstalledTicket(step, pipes.input, c.scope)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
	}
	a := c.attempt
	if !c.matches(step, ticket) || a.launcherImage != nil || a.supervision != nil || a.stageSocket != nil ||
		a.operator != nil || a.observation == nil || a.exclusive == nil || a.support != (envelopeSupport{}) ||
		a.opt == nil || a.units == nil || a.config == nil || a.freezeDir == nil || a.source == nil ||
		c.next.history != nil || c.next.Review == "" || len(c.next.Review) > maxUpgradeReview ||
		!validHash(c.approval.DocumentSHA256) || a.observation.protect == nil || a.observation.input.protected == nil ||
		a.observation.channels.plan != c.scope.reviewed || a.observation.channels.node != c.scope.node ||
		!a.observation.input.matchesInstaller(c.witness, c.source, c.prior, c.rows) ||
		len(a.observation.input.ca) > nodepki.MaxPEMBytes || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	// No callback may redirect the admitted attempt through the provisioning object.
	scope, path, next, prior, approval := c.scope, c.path, c.next, c.prior, c.approval
	witness, source, rows := c.witness, c.source.clonePins(), slices.Clone(c.rows)
	witness.Key = slices.Clone(witness.Key)
	observation := *a.observation
	observation.input = observation.input.cloneTrust()
	channels, _, err := observation.channels.freeze(step)
	if err != nil || channels.enrolled != observation.input.enrolled {
		return zero, ErrRecoveryRequired
	}
	observation.channels = channels
	a.observation = &observation
	if upgradeReviewExpired(step) || a.exclusive(step) != nil || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	a.launcherImage, a.supervision, a.stageSocket = image, control, stage
	image, control, stage = nil, nil, nil
	terminal, err := a.run(step, path, witness, source, prior, rows, next, scope.reviewed, approval)
	if err != nil || !scope.confirms(next.Plan, terminal) || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	if pipes != nil && writeInstalledResponse(step, pipes.output, scope, next.Plan, terminal) != nil {
		return zero, ErrRecoveryRequired
	}
	return terminal, nil
}
