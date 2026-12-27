package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the error determines admission. The separate exit flag reports
// whether a clean child acknowledged its own work, even on stage refusal.
// runChild owns the channels and wait. Only the stage socket transfers to
// serve. The caller retains the executable and the service grant through
// return. No installed command is exposed until provisioning is available.
func (l *installedLifetime) runChild(binary *os.File, args []string, input []byte,
	serve func(context.Context, installedStagePeer) error, expected string) (cleanExit bool, result error) {
	if expected == "" {
		return false, ErrRecoveryRequired
	}
	raw, err := l.exchangeChild(binary, args, input, serve)
	if raw != expected {
		return false, ErrRecoveryRequired
	}
	return true, err
}

// Raw output on refusal is for rehearsal diagnostics only.
func (l *installedLifetime) exchangeChild(binary *os.File, args []string, input []byte, serve func(context.Context, installedStagePeer) error) (raw string, result error) {
	l.mu.Lock()
	if l.started || !l.live() {
		l.mu.Unlock()
		return "", ErrRecoveryRequired
	}
	l.started, l.running = true, true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.running = false
		l.mu.Unlock()
	}()
	if serve == nil || len(args) == 0 || len(input) > 128<<10 || l.intact(l.forward) != nil {
		return "", ErrRecoveryRequired
	}
	stamp, err := upgradeLauncherStamp(binary)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	parent, child, err := newUpgradeSupervisor(l.ctx, l.scope.reviewed, l.scope.boot)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer func() {
		if parent.Close() != nil || !l.live() {
			result = ErrRecoveryRequired
		}
	}()
	defer child.Close()
	socket, stage, err := newStageSocketPair()
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer stage.Close()
	defer socket.Close()
	intact := func() bool {
		if l.intact(l.ctx) != nil {
			return false
		}
		current, e := upgradeLauncherStamp(binary)
		until, ok := supervisorDeadline(l.ctx, l.scope.reviewed, l.scope.boot)
		if !ok || !until.Equal(l.scope.until) || e != nil || current != stamp {
			l.cancel()
			return false
		}
		return l.live()
	}
	cmd := exec.CommandContext(l.ctx, "/proc/self/fd/3", args...)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{binary, child, stage}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	var out, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	if !intact() || upgradeReviewExpired(l.forward) || cmd.Start() != nil {
		return "", ErrRecoveryRequired
	}
	defer func() {
		if cmd.ProcessState == nil {
			socket.Close()
			cmd.Wait()
		}
	}()
	channelErr, stageErr := child.Close(), stage.Close()
	admitted := channelErr == nil && stageErr == nil && intact() && !upgradeReviewExpired(l.forward)
	if admitted {
		admitted = serve(l.forward, installedStagePeer{lifetime: l, socket: socket, binary: binary, pid: cmd.Process.Pid}) == nil
	}
	// Wake a child whose observer refused the exchange. Its supervision
	// remains valid through bounded thaw even after forward time runs out.
	socket.Close()
	beforeWait := intact()
	waitErr := cmd.Wait()
	afterWait := intact()

	if waitErr != nil || diagnostics.buf.Len() != 0 {
		return "", ErrRecoveryRequired
	}
	raw = out.buf.String()
	if !admitted || !beforeWait || !afterWait || l.intact(l.forward) != nil {
		return raw, ErrRecoveryRequired
	}
	return raw, nil
}

// The grant's first ownership check can run arbitrary owner code. Keep the
// borrowed socket, signer and directory handles, but detach public trust
// before that check. No issuer, catalog or service operation runs here.
type installedParent struct {
	life     *installedLifetime
	input    installedObservationInput
	listener UpgradeListener
}

func newInstalledParent(owner context.Context, scope upgradeLaunchScope, grant *upgradeLaunchGrant, observation string, input installedObservationInput, listener UpgradeListener) (*installedParent, error) {
	var evidence upgradePlanEvidence
	if upgradeReviewExpired(owner) || input.stages != nil || input.protected == nil || input.catalog.NodeID != scope.node ||
		len(observation) > 128<<10 || hash([]byte(observation)) != scope.observation || decode([]byte(observation), &evidence) != nil ||
		input.trustDigest(evidence.Installed.NodeCA.SHA256) == "" {
		return nil, ErrRecoveryRequired
	}
	input = input.cloneTrust()
	pinned, err := pinObservationListener(owner, listener, input.enrolled)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	life, err := newInstalledLifetime(owner, scope, grant)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return &installedParent{life: life, input: input, listener: pinned}, nil
}

// The independent owner retains the grant, listener and image through
// return. No command handler is registered until both sides are provisioned.
func launchInstalledUpgrade(owner context.Context, binary *os.File, grant *upgradeLaunchGrant, reviewed, plan, observation string, forward time.Time, input installedObservationInput, protect func(context.Context, bool) error, listener UpgradeListener, ready func(context.Context) error) (terminal upgradegrant.Terminal, result error) {
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	if err != nil || ready == nil || protect == nil {
		return terminal, ErrRecoveryRequired
	}
	parent, err := newInstalledParent(owner, scope, grant, observation, input, listener)
	if err != nil {
		return terminal, ErrRecoveryRequired
	}
	l := parent.life
	defer func() {
		if l.Close() != nil || upgradeReviewExpired(owner) || !time.Now().Before(scope.forward) {
			terminal, result = upgradegrant.Terminal{}, ErrRecoveryRequired
		}
	}()
	raw, err := l.exchangeChild(binary, []string{"installed-upgrade-child"}, scope.ticket(), func(ctx context.Context, peer installedStagePeer) error {
		return serveInstalledObservations(ctx, peer, reviewed, plan, observation, parent.input, protect, parent.listener, ready)
	})
	if err != nil {
		return terminal, ErrRecoveryRequired
	}
	terminal, err = scope.response(plan, raw)
	if err != nil || l.intact(l.forward) != nil {
		return upgradegrant.Terminal{}, ErrRecoveryRequired
	}
	return terminal, nil
}
