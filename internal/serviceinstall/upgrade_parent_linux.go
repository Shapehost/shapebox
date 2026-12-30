package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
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
	return l.exchangeProcess(binary, args, input, serve, nil)
}

// An intent reservation takes no caller-selected arguments, input or stage
// handler. Both modes consume the same lifetime before any owner callback.
func (l *installedLifetime) exchangeProcess(binary *os.File, args []string, input []byte, serve func(context.Context, installedStagePeer) error, intent *writerIntentTransport) (raw string, result error) {
	l.mu.Lock()
	reserved := l.scope.intent != (writerIntentPermit{})
	if l.started || reserved != (intent != nil) || !l.live() {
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
	var match func(string) bool
	if intent != nil {
		if args != nil || input != nil || serve != nil {
			return "", ErrRecoveryRequired
		}
		check := writerIntentReservation{life: l}
		v := *intent
		binding := v.binding(l.forward)
		ok := func() bool {
			return check.holds(l.forward, v) && l.intact(l.forward) == nil &&
				v.intact(l.forward, binding) && l.intact(l.forward) == nil &&
				v.binding(l.forward) == binding && check.holds(l.forward, v)
		}
		if binding == "" || !ok() {
			return "", ErrRecoveryRequired
		}
		args = []string{writerIntentChildCommand}
		input = l.scope.admissionTicket(v.scope.intent.approval.trust)
		var reply string
		serve = func(step context.Context, peer installedStagePeer) error {
			image, err := upgradeLauncherStamp(peer.binary)
			if err != nil || peer.lifetime != l || step != l.forward || !ok() ||
				serveStageProbe(step, peer.socket, peer.pid, image, binding, l.scope.boot) != nil || !ok() {
				return ErrRecoveryRequired
			}
			reply = writerIntentReply(binding, peer.pid)
			return nil
		}
		match = func(raw string) bool { return reply != "" && raw == reply && ok() }
	}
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
	l.waitedAt = time.Now().UTC()
	afterWait := intact()

	if waitErr != nil || diagnostics.buf.Len() != 0 {
		return "", ErrRecoveryRequired
	}
	raw = out.buf.String()
	if match != nil {
		if !admitted || !beforeWait || !afterWait || !match(raw) {
			return "", ErrRecoveryRequired
		}
		return "", nil
	}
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
	trust    string
	listener UpgradeListener
}

func newInstalledParent(owner context.Context, scope upgradeLaunchScope, grant *upgradeLaunchGrant, observation string, input installedObservationInput, listener UpgradeListener) (*installedParent, error) {
	var evidence upgradePlanEvidence
	if upgradeReviewExpired(owner) || input.stages != nil || input.protected == nil || input.catalog.NodeID != scope.node ||
		len(observation) > 128<<10 || hash([]byte(observation)) != scope.observation || decode([]byte(observation), &evidence) != nil {
		return nil, ErrRecoveryRequired
	}
	trust := input.trustDigest(evidence.Installed.NodeCA.SHA256)
	if trust == "" {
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
	return &installedParent{life: life, input: input, trust: trust, listener: pinned}, nil
}

// The independent owner retains the pinned root, listener and image through
// return. No command handler is registered until both sides are provisioned.
func launchInstalledUpgrade(owner context.Context, binary, ownerRoot *os.File, pin upgradeOwnerPin, lost <-chan struct{}, ownerCheck func(context.Context) error, reviewed, plan, observation string, forward time.Time, input installedObservationInput, protect func(context.Context, bool) error, listener UpgradeListener, ready func(context.Context) error, intent upgradeIntentArchive) (terminal upgradegrant.Terminal, result error) {
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	if err != nil || ready == nil || protect == nil || !intent.provisioned(scope, ownerRoot) {
		return terminal, ErrRecoveryRequired
	}
	lease, err := acquireUpgradeOwnerLease(owner, ownerRoot, pin, scope, lost, ownerCheck)
	if err != nil {
		return terminal, ErrRecoveryRequired
	}
	// Retire the lifetime after Wait and the final receipt read. A clean
	// process exit alone cannot establish a safe handoff to another plan.
	attempted, confirmed := false, false
	defer func() {
		if lease.finishLaunch(!attempted || (confirmed && result == nil)) != nil {
			terminal, result = upgradegrant.Terminal{}, ErrRecoveryRequired
		}
	}()
	parent, err := newInstalledParent(owner, scope, lease.grant, observation, input, listener)
	if err != nil {
		return terminal, ErrRecoveryRequired
	}
	l := parent.life
	defer func() {
		if l.Close() != nil || upgradeReviewExpired(owner) || !time.Now().Before(scope.forward) {
			terminal, result = upgradegrant.Terminal{}, ErrRecoveryRequired
		}
	}()
	// Reserve before exec, including when a reply or the supervisor itself
	// will be lost. A forward receipt cannot clear the durable reservation.
	attempted = true
	if l.reserveLaunch(parent.trust) != nil {
		return terminal, ErrRecoveryRequired
	}
	var witnessed forwardWitness
	raw, err := l.exchangeChild(binary, []string{installedUpgradeChildCommand}, scope.admissionTicket(parent.trust), func(ctx context.Context, peer installedStagePeer) error {
		peer.forward = &witnessed
		peer.intent = intent
		return serveInstalledObservations(ctx, peer, reviewed, plan, observation, parent.input, protect, parent.listener, ready)
	})
	if err != nil {
		return terminal, ErrRecoveryRequired
	}
	terminal, err = scope.response(plan, raw)
	if err != nil || parent.verifyForwardReceipt(witnessed, plan, observation, terminal) != nil {
		return upgradegrant.Terminal{}, ErrRecoveryRequired
	}
	confirmed = true
	return terminal, nil
}

// The stage observer retires at helper_verified. Compare the later
// publication after Wait, while the independent owner still excludes a
// competing installation. Never take the child's DATA lock or retire a
// report here. This comparison does not establish health or settlement.
func (p *installedParent) verifyForwardReceipt(witnessed forwardWitness, plan, observation string, terminal upgradegrant.Terminal) error {
	var evidence upgradePlanEvidence
	if p == nil || p.life == nil || len(observation) > 128<<10 || hash([]byte(observation)) != p.life.scope.observation ||
		decode([]byte(observation), &evidence) != nil {
		return ErrRecoveryRequired
	}
	pinned := func() bool {
		return p.input.roots.intact() && p.input.state.intactForReport(upgradeHistoricalProof{upgradePlanEvidence: evidence}, true)
	}
	return readForwardReceipt(p.life, p.input.state.data, plan, terminal, evidence, witnessed, pinned)
}

func readForwardReceipt(l *installedLifetime, data *os.File, plan string, terminal upgradegrant.Terminal, evidence upgradePlanEvidence, witnessed forwardWitness, pinned func() bool) error {
	if l == nil || data == nil || pinned == nil || !l.scope.confirms(plan, terminal) {
		return ErrRecoveryRequired
	}
	report := upgradeReport(terminal)
	raw, err := json.Marshal(terminal)
	if err != nil {
		return ErrRecoveryRequired
	}
	intact := func() bool {
		return l.live() && !upgradeReviewExpired(l.forward) && pinned()
	}
	scan := func() (*upgradeJournalSnapshot, error) {
		if !intact() {
			return nil, ErrRecoveryRequired
		}
		marker, err := openUpgradeReportMarker(data)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		defer marker.close()
		s, err := scanUpgradeJournal(data, &report)
		if err != nil || !bytes.Equal(marker.raw, raw) || marker.fileStamp != s.stamps[upgradeReportMarkerName] ||
			marker.stateStamp != s.stamps[marker.state.Name()] || !cleanUpgradeStart(marker.state) || !intact() {
			return nil, ErrRecoveryRequired
		}
		return s, nil
	}
	var before *upgradeJournalSnapshot
	err = l.guard(l.forward, func(context.Context) error {
		var err error
		before, err = scan()
		if err != nil || !witnessed.matches(data.Name(), before, evidence) || !before.matchesForwardReceipt(plan, report, evidence, l.waitedAt) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	// The final owner check can itself change the installation. Repeat the
	// entire walk without another callback into the owner.
	after, err := scan()
	if err != nil || !reflect.DeepEqual(before, after) || !l.live() || upgradeReviewExpired(l.forward) {
		return ErrRecoveryRequired
	}
	return nil
}

func (s *upgradeJournalSnapshot) matchesForwardReceipt(plan string, report upgradeReport, evidence upgradePlanEvidence, observed time.Time) bool {
	if s == nil || len(s.attempts) == 0 {
		return false
	}
	last := len(s.attempts) - 1
	dir := s.attempts[last]
	records := s.records[dir]
	var receipt upgradeJournalReceipt
	if len(dir) != 69 || dir[5:] != report.Plan || records["plan.json"] != plan || !report.matchesReceipt(records["receipt.json"]) ||
		!canonicalUpgradeRecord(records["receipt.json"], &receipt) || !receipt.ValidCompletion() {
		return false
	}
	// ValidCompletion checks the timestamps are ordered. Bound the whole
	// sequence by the parent's first post-Wait observation, before an
	// owner callback could delay the read until a future stage appears due.
	times := receipt.Completion.StageTimes
	if observed.IsZero() || times[len(times)-1].After(observed) {
		return false
	}
	source := s.install["complete.json"]
	for _, prior := range s.attempts[:last] {
		source = s.records[prior]["receipt.json"]
		if prior[5:] == report.Plan || source == "" {
			return false
		}
	}
	if hash([]byte(source)) != evidence.HeadReceiptSHA256 {
		return false
	}
	// Only the first eight timestamps have an independent witness.
	proof := upgradeHistoricalProof{upgradePlanEvidence: evidence, IntentTime: receipt.Completion.StageTimes[0]}
	inv := upgradeInventory{NodeID: evidence.NodeID, History: map[string]upgradeHistoricalProof{evidence.HeadReceiptSHA256: proof}}
	_, err := inv.verifyLinkedRecords(records, receipt)
	return err == nil
}

// The retired observer no longer appends records. Its final snapshot ends
// at helper_verified, one stage beyond the last timestamp it issued.
type forwardWitness struct {
	journal *upgradeJournalSnapshot
	times   []time.Time
}

func (w forwardWitness) matches(root string, after *upgradeJournalSnapshot, evidence upgradePlanEvidence) bool {
	before := w.journal
	if before == nil || after == nil || len(w.times) != 8 || evidence.Consumed == nil ||
		len(before.attempts) != len(evidence.Consumed)+1 || !reflect.DeepEqual(before.attempts, after.attempts) || !reflect.DeepEqual(before.install, after.install) {
		return false
	}
	last := len(before.attempts) - 1
	dir := before.attempts[last]
	for _, prior := range before.attempts[:last] {
		if !reflect.DeepEqual(before.records[prior], after.records[prior]) {
			return false
		}
	}
	active := root + "/service-upgrade/" + dir
	for path, stamp := range before.stamps {
		got, ok := after.stamps[path]
		if !ok || got.Dev != stamp.Dev || got.Ino != stamp.Ino || (path != active && got != stamp) {
			return false
		}
	}
	records := after.records[dir]
	prefix := before.records[dir]
	if len(prefix) != 10 || prefix["helper_verified.json"] == "" || before.stamps[active].Ino == 0 {
		return false
	}
	for name, raw := range prefix {
		if records[name] != raw {
			return false
		}
	}
	var receipt upgradeJournalReceipt
	if !canonicalUpgradeRecord(records["receipt.json"], &receipt) || !receipt.ValidCompletion() || len(receipt.Completion.StageTimes) < len(w.times) {
		return false
	}
	for i, at := range w.times {
		if !at.Equal(receipt.Completion.StageTimes[i]) {
			return false
		}
	}
	return true
}
