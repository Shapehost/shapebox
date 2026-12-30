package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Each process independently supplies the approval, empty-slot pins, observed
// source and authenticated history. None of these comes from argv or a pipe.
// This exchange has only one operation, a comparison on the probe channel.
// It cannot request a stage time or obtain an installed stage client.
const writerIntentChildCommand = "installed-writer-intent-check"

type writerIntentTransport struct {
	scope    upgradeLaunchScope
	pin      upgradeOwnerPin
	key      [ed25519.PublicKeySize]byte
	expected writerIntentCommitment
	review   writerIntentReview
	owner    context.Context
	lost     <-chan struct{}
	source   restoredFleetSource
	sample   func(context.Context) (restoredFleetSource, error)
}

// Use the probe framing with a distinct comparison digest. The supervisor
// still checks the original plan. A normal launcher probe cannot match both.
func (v writerIntentTransport) binding(ctx context.Context) string {
	s, next := v.scope, v.review.proposal
	p, a := s.intent, s.intent.approval
	if ctx == nil || v.owner == nil || upgradeReviewExpired(ctx) || p == (writerIntentPermit{}) || v.key != p.key ||
		p.slot != intentSlotDigest(v.pin.dir, v.pin.file, v.pin.empty) ||
		!v.expected.matches(v.owner, v.lost, time.Now().UTC(), a, v.review) {
		return ""
	}
	end, ok := ctx.Deadline()
	in := v.review.input
	roles := upgradeCurrentResponder{catalog: in.catalog, issuer: v.key[:]}
	if !ok || !end.Equal(s.forward) || bytes.Equal(in.witness.Key, v.key[:]) || !roles.independent(ctx) {
		return ""
	}
	derived, err := deriveInstalledScope(s.reviewed, next.Plan, next.Observation, s.forward, p)
	if err != nil || derived != s {
		return ""
	}
	src := v.source
	var e upgradePlanEvidence
	if decode([]byte(next.Observation), &e) != nil || e.Installed.Config.Runtime == nil ||
		src.capacity != e.Installed.Config.Runtime.Capacity || src.installation != s.installation ||
		src.reviewed != s.reviewed || src.boot != s.boot || src.generation != s.generation ||
		src.process.digest != a.sourceAgent {
		return ""
	}
	digest := src.boundDigest(next.Observation, a.trust)
	ticket := s.admissionTicket(a.trust)
	if digest == "" || len(ticket) == 0 || upgradeReviewExpired(ctx) {
		return ""
	}
	return hash([]byte("shapebox/installed-intent-observation/v1\x00" + hash(ticket) + digest))
}

// Probe handlers get no write continuation. The caller retains the pins and
// must signal a loss of exclusion even between the two guard calls.
func (v writerIntentTransport) intact(ctx context.Context, binding string) bool {
	in := v.review.input
	var e upgradePlanEvidence
	if binding == "" || v.sample == nil || in.protected == nil || v.binding(ctx) != binding || decode([]byte(v.review.proposal.Observation), &e) != nil {
		return false
	}
	local := func() bool {
		return in.roots.intact() && in.state.intact(upgradeHistoricalProof{upgradePlanEvidence: e}) &&
			!upgradeReviewExpired(ctx)
	}
	if !local() || in.protected(ctx) != nil || v.binding(ctx) != binding || !local() {
		return false
	}
	got, err := v.sample(ctx)
	return err == nil && got.captured >= v.source.captured && got.stageDigest() == v.source.stageDigest() &&
		local() && in.protected(ctx) == nil && v.binding(ctx) == binding && local()
}

// The pending slot must be the one synced by this lifetime. Never take
// scope, trust or the original empty inode from a pending file.
func (r writerIntentReservation) holds(ctx context.Context, v writerIntentTransport) bool {
	l := r.life
	if l == nil || l.lease == nil || ctx != l.forward || v.scope.intent == (writerIntentPermit{}) ||
		v.scope != l.scope || upgradeReviewExpired(ctx) || v.pin.occupied == nil || !v.pin.occupied.Load() {
		return false
	}
	p := l.lease
	raw := l.scope.ownerRecord(v.scope.intent.approval.trust, v.pin.dir, v.pin.file, v.pin.empty)
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(raw) != 0 && p.self == p && p.active == l && p.scope == l.scope &&
		p.occupied == v.pin.occupied && p.dir == v.pin.dir && p.file == v.pin.file &&
		p.attempt.raw == string(raw) && p.attempt.stamp.Ino == v.pin.empty.Ino &&
		p.attempt.stamp.Dev == v.pin.empty.Dev && p.intactLocked() && !upgradeReviewExpired(ctx)
}

func writerIntentReply(binding string, pid int) string {
	return "shapebox/installed-intent-checked/v1\n" + binding + "\n" + strconv.Itoa(pid) + "\n"
}

// A successful exchange confirms a single comparison. It never indicates
// publication, completion or authority to resume. The caller still owns Close.
func (r writerIntentReservation) exchange(binary *os.File, v writerIntentTransport) error {
	if r.life == nil {
		return ErrRecoveryRequired
	}
	_, err := r.life.exchangeProcess(binary, nil, nil, nil, &v)
	return err
}

type writerIntentChild struct {
	local writerIntentTransport
	used  atomic.Bool
}

// Independently provisioned in the child. No command handler is registered.
func (c *writerIntentChild) runInherited(ctx context.Context, args []string) (result error) {
	if c == nil || !c.used.CompareAndSwap(false, true) || len(args) != 1 || args[0] != writerIntentChildCommand ||
		os.Stdin.Fd() != 0 || os.Stdout.Fd() != 1 || !inheritedUpgradeFile(0, unix.S_IFIFO) || !inheritedUpgradeFile(1, unix.S_IFIFO) {
		return ErrRecoveryRequired
	}
	v := c.local
	s := v.scope
	binding := v.binding(ctx)
	if binding == "" {
		return ErrRecoveryRequired
	}
	image, control, stage, err := takeUpgradeChildFiles(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	pipes := installedChildPipes{input: os.Stdin, output: os.Stdout}
	if !pipes.separate(image, control, stage) {
		image.Close()
		control.Close()
		stage.Close()
		return ErrRecoveryRequired
	}
	defer pipes.input.Close()
	defer pipes.output.Close()
	supervisor, err := acceptUpgradeLauncher(ctx, image, control, s.reviewed, s.boot)
	if err != nil {
		stage.Close()
		return ErrRecoveryRequired
	}
	defer func() {
		if supervisor.Close() != nil || upgradeReviewExpired(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	client, err := newStageClient(ctx, stage, supervisor, binding, s.boot)
	if err != nil {
		return ErrRecoveryRequired
	}
	trust := s.intent.approval.trust
	ticket, err := readInstalledTicket(ctx, pipes.input, s, trust)
	if err != nil || !v.matches(ctx, binding, ticket) || !client.initialPeer(ctx) ||
		!v.intact(ctx, binding) || !client.initialPeer(ctx) {
		client.close()
		return ErrRecoveryRequired
	}
	_, err = client.exchange(ctx, "probe", 0)
	if client.close() != nil || err != nil || supervisor.check(ctx) != nil ||
		!v.intact(ctx, binding) || supervisor.check(ctx) != nil {
		return ErrRecoveryRequired
	}
	reply := writerIntentReply(binding, os.Getpid())
	err = installedPipeIO(ctx, pipes.output, s.forward, unix.O_WRONLY, func(out *os.File) error {
		n, err := out.WriteString(reply)
		if err != nil || n != len(reply) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || supervisor.check(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

func (v writerIntentTransport) matches(ctx context.Context, binding string, ticket []byte) bool {
	return binding != "" && len(ticket) > 0 && len(ticket) <= 128 &&
		bytes.Equal(ticket, v.scope.admissionTicket(v.scope.intent.approval.trust)) && v.binding(ctx) == binding
}
