package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const installedUpgradeChildCommand = "installed-upgrade-child"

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

// runInherited consumes the private exec transition only for a child
// provisioned independently of argv and stdin. No CLI route installs it.
func (c *installedChild) runInherited(ctx context.Context, args []string) error {
	if len(args) != 1 || args[0] != installedUpgradeChildCommand || os.Stdin.Fd() != 0 || os.Stdout.Fd() != 1 ||
		!inheritedUpgradeFile(0, unix.S_IFIFO) || !inheritedUpgradeFile(1, unix.S_IFIFO) {
		return ErrRecoveryRequired
	}
	image, control, stage, err := takeUpgradeChildFiles(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	return c.runStdio(ctx, os.Stdin, os.Stdout, image, control, stage)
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
	// Retain the approved reply binding across all callbacks in the attempt.
	scope, plan := c.scope, c.next.Plan
	a.launcherImage, a.supervision, a.stageSocket = image, control, stage
	image, control, stage = nil, nil, nil
	terminal, err := a.run(step, c.path, c.witness, c.source, c.prior, c.rows, c.next, scope.reviewed, c.approval)
	if err != nil || !scope.confirms(plan, terminal) || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	if pipes != nil && writeInstalledResponse(step, pipes.output, scope, plan, terminal) != nil {
		return zero, ErrRecoveryRequired
	}
	return terminal, nil
}
