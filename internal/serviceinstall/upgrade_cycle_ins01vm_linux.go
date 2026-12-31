//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"golang.org/x/sys/unix"
)

const (
	ins01R1 = "v0.0.0-ci.3"
	ins01R2 = "v0.0.0-ci.4"

	// Independently reviewed reproducible source and executable. Still
	// require the operator to identify this pair on each invocation.
	ins01CycleSource = "ccb432f35e7c42c5e101374680b88f927dd4a5a8"
	ins01CycleAgent  = "47950c65dea7380492229640e07ff6e204caf0240c22bf70134e3290da4a1cc0"
)

func (first ins01VMFirst) cycleApproved() bool {
	r := first.review
	return len(ins01CycleSource) == 40 && validHash(ins01CycleAgent) &&
		first.enrolled.CycleApproval == "inspect-v1,"+ins01CycleSource+","+ins01CycleAgent &&
		r.PreviousRelease == ins01R1 && r.CPRelease == ins01R2 && r.CPSchemaVersion == 118 && r.MinSecurityEpoch == 0 &&
		r.R1.Source == ins01CycleSource && r.R1.Agent == ins01CycleAgent && r.R2.Source != r.R1.Source && r.R2.Agent != r.R1.Agent &&
		first.plan.Agent.SHA256 == ins01CycleAgent && first.live.nodeProcess.digest == ins01CycleAgent &&
		first.live.process.digest == ins01CycleAgent
}

// The service sees a bind mount. Compare the object across namespaces and
// compare mount IDs only between observations in the same namespace.
func (first ins01VMFirst) cycleBind(want upgradeJournalStamp) (uint64, bool) {
	root, err := os.Open("/proc/" + strconv.Itoa(first.live.node.MainPID) + "/root")
	if err != nil {
		return 0, false
	}
	defer root.Close()
	bind, err := openDrainAt(root, "var/lib/shapebox-node", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return 0, false
	}
	defer bind.Close()
	st, mount, ok := upgradeAgentLockParent(bind)
	return mount, ok && st == want
}

// The original input was pinned by withINS01VMInstallation. Require the
// actual installed node.json and both unit files derived from this plan.
func (first ins01VMFirst) cycleFiles(expected string) ([3]upgradeJournalStamp, bool) {
	var stamps [3]upgradeJournalStamp
	if rootPath(configRoot, true) != nil || rootPath(TeardownUnitDir, true) != nil {
		return stamps, false
	}
	dir, err := os.Open(configRoot)
	if err != nil {
		return stamps, false
	}
	defer dir.Close()
	units, err := os.Open(TeardownUnitDir)
	if err != nil {
		return stamps, false
	}
	defer units.Close()
	for i, input := range [...]struct {
		dir        *os.File
		name, body string
		mode       uint32
	}{
		{dir, "node.json", expected, 0600},
		{units, nodeUnitName, first.plan.NodeUnit, 0644},
		{units, helperUnitName, first.plan.HelperUnit, 0644},
	} {
		file, stamp, err := readUpgradeForm(int(input.dir.Fd()), input.name, input.mode)
		if err != nil || file.body != input.body {
			return stamps, false
		}
		stamps[i] = stamp
	}
	return stamps, rollbackRootMatches(dir, configRoot) && rollbackRootMatches(units, TeardownUnitDir)
}

// Bind the observed files to their original identities in the pinned
// installation record, even when a replacement has the same contents.
func (first ins01VMFirst) cycleReceipt(done InstallCompletion, expected string, stamps [3]upgradeJournalStamp) bool {
	paths := [...]string{configRoot + "/node.json", unitPath(nodeUnitName), unitPath(helperUnitName)}
	bodies := [...]string{expected, first.plan.NodeUnit, first.plan.HelperUnit}
	for i, path := range paths {
		found := false
		for _, file := range done.Files {
			if file.Path != path {
				continue
			}
			if found || file.SHA256 != hash([]byte(bodies[i])) || file.Device != stamps[i].Dev ||
				file.Inode != stamps[i].Ino || verifyRecord(file, false) != nil {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

// Standalone genesis only. Observe the same watermark across more than
// two ordinary exec periods with both service lifetimes under observation.
// Inspect metadata only. The caller also checks progress outside this lock.
func (first ins01VMFirst) proveCycle(ctx context.Context) string {
	sample := func() (upgradeJournalStamp, bool) {
		var st unix.Stat_t
		if first.in.protected(ctx) != nil || !upgradeAgentRecordAbsent(first.in.state.agent, "exec-retention.json.pending") ||
			unix.Fstatat(int(first.in.state.agent.Fd()), "exec-retention.json", &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Mode != unix.S_IFREG|0600 || st.Uid != UID || st.Gid != GID || st.Nlink != 1 || st.Size <= 0 || st.Size > maxJSON {
			return upgradeJournalStamp{}, false
		}
		return interruptedStamp(st), true
	}
	before, ok := sample()
	if !ok {
		return "cycle-watermark"
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return "cycle-canceled"
	case <-timer.C:
	}
	if after, ok := sample(); !ok || before != after || upgradeReviewExpired(ctx) {
		return "cycle-watermark-changed"
	}
	return ""
}

// Called separately for standalone genesis, audit cancellation, the single
// issuance and receipt readback. Never share an open file description with
// DATA, the node's lifetime lock, the running agent or another inspection.
func (first ins01VMFirst) inspectCycle(ctx context.Context, initial upgradeInitialInstall, archive upgradeReleaseArchive, check ins01VMCheck) (why string) {
	p, r, state := first.plan, first.review, first.in.state
	var cfg nodeclient.Config
	if !first.cycleApproved() || upgradeReviewExpired(ctx) || p.Snapshot.DataDir != "/var/lib/shapebox" ||
		decode([]byte(initial.NodeConfig), &cfg) != nil || cfg.Validate() != nil || validateRuntimeNode(p, cfg) != nil ||
		!cfg.ExecReconciliation || cfg.AutoQualification != p.AutomaticQualification ||
		cfg.ServerCAFile != p.ServerCA.Path || cfg.NodeCAFile != p.NodeCA.Path ||
		cfg.ExpectedNodeID != first.enrolled.Node || validateRuntimeTrustNode(p, cfg) != nil {
		return "cycle-approval"
	}
	if _, _, err := r.verifyBoth(ctx, archive.Key, p); err != nil {
		return "cycle-releases"
	}
	expected := string(installedNodeConfig(p, cfg))
	config, ok := first.cycleFiles(expected)
	done, err := DecodeInstallCompletion(p, []byte(initial.Completion))
	if !ok || err != nil || !first.cycleReceipt(done, expected, config) ||
		first.in.protected(ctx) != nil || !state.intactInstallation(p, p.Snapshot, false) {
		return "cycle-install"
	}

	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	held, err := files.open(state.data, "service-agent", true)
	if err != nil {
		return "cycle-open"
	}
	defer func() {
		if held.Close() != nil {
			why = "cycle-close"
		}
	}()
	parent, mount, ok := upgradeAgentLockParent(held)
	bind, bound := first.cycleBind(parent)
	fd := int(held.Fd())
	var lock unix.Stat_t
	if !ok || !bound || parent.Dev != done.State.Device || parent.Ino != done.State.Inode ||
		unix.Fstatat(fd, "lock", &lock, unix.AT_SYMLINK_NOFOLLOW) != nil || !validUpgradeAgentLock(lock) ||
		upgradeReviewExpired(ctx) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return "cycle-lock"
	}
	// The separate observer in exercise may be deliberately canceled while
	// SQL is blocked. Keep this outer watch and descriptor until it joins.
	stop, reason := ins01WatchGrant(state.agent.Name(), [2]int{first.live.node.MainPID, first.live.helper.MainPID}, cancel)
	if reason != "" {
		return "cycle-watch"
	}
	outer, transition := ctx, reviewedINS01Stop(ctx)
	if transition != nil {
		ctx, stop = transition.cycle(ctx, first, bind, stop)
		if ctx == nil || stop == nil {
			return "cycle-watch"
		}
	}
	defer func() {
		loss := stop()
		if loss != "" || upgradeReviewExpired(outer) {
			trial := reviewedINS01Retention(ctx)
			if trial == nil || !trial.staged() {
				why = "cycle-loss"
				return
			}
			why = ins01StageLoss(ctx, loss, why)
		}
	}()

	intact := func() bool {
		current, currentMount, ok := upgradeAgentLockParent(state.agent)
		var serviceMount uint64
		var bound bool
		if transition != nil {
			serviceMount, bound = transition.mount(first, parent)
		} else {
			serviceMount, bound = first.cycleBind(parent)
		}
		stamp, same := first.cycleFiles(expected)
		var named unix.Stat_t
		return ok && current == parent && currentMount == mount && bound && serviceMount == bind &&
			same && stamp == config && state.intactInstallation(p, p.Snapshot, false) &&
			upgradeAgentRecordAbsent(state.agent, "exec-retention.json.pending") &&
			unix.Fstatat(fd, "lock", &named, unix.AT_SYMLINK_NOFOLLOW) == nil && validUpgradeAgentLock(named) &&
			interruptedStamp(named) == interruptedStamp(lock) && fsidentity.ExclusiveFlockHeld(fd, parent.Ino) &&
			!upgradeReviewExpired(ctx)
	}
	prior := first.in.protected
	if trial := reviewedINS01Retention(ctx); trial != nil {
		if !trial.watch(first.live, intact) {
			return "writer-watch"
		}
		// Full initial, signed-source and final reads bracket the worker
		// interval. Check the original live identities on every guard.
		prior = func(step context.Context) error {
			if transition != nil && transition.adopted() {
				// The lifetime callback may have the separate owner context.
				// Keep the binding on the original receipt and join the caller's
				// cancellation and earlier deadline for this observation.
				until, ok := step.Deadline()
				if !ok || upgradeReviewExpired(step) {
					return ErrRecoveryRequired
				}
				scoped, cancel := context.WithDeadline(ctx, until)
				defer cancel()
				stop := context.AfterFunc(step, cancel)
				err := transition.protected(scoped)
				if !stop() || err != nil || upgradeReviewExpired(step) || upgradeReviewExpired(scoped) {
					return ErrRecoveryRequired
				}
				return nil
			}
			now, err := trial.observe(step, p, p.Agent.SHA256)
			if err != nil || now != first.live || requireINS01Current(step, p, trial.staged()) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
	}
	first.in.protected = func(step context.Context) error {
		if !intact() || prior(step) != nil || !intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	if first.in.protected(ctx) != nil {
		return "cycle-prior"
	}
	if why := check(ctx, first, initial, archive); why != "" {
		return why
	}
	if first.in.protected(ctx) != nil {
		return "cycle-changed"
	}
	return ""
}

// Loss always refuses the operation. In a stage-only VM retain a
// bounded diagnostic even when an outer watch masks the original error.
// Never include arbitrary error text, service output or caller data.
func ins01StageLoss(ctx context.Context, loss, why string) string {
	switch loss {
	case "issue-agent-event", "issue-helper-exit", "issue-node-exit", "issue-poll":
		return "cycle-loss " + loss
	case "":
	default:
		return "cycle-loss"
	}
	prefix := "cycle-loss"
	if ctx.Err() == context.DeadlineExceeded {
		prefix = "cycle-deadline"
	}
	switch why {
	case "stage-copy", "stage-release", "stage-journal", "stage-observation", "stage-readback",
		"writer-recovery", "writer-close", "reservation-close", "reservation-occupied", "reservation-final",
		"reservation-continuity", "echo-final", "echo-changed", "echo-loss", "cycle-changed",
		"genesis-continuity", "genesis-final":
		return prefix + " " + why
	}
	return prefix
}

// The staged VM keeps each systemctl command and its own output bound.
// Overlap only the two reads within a single existing parser call. Start
// after its prechecks, join both before returning any bytes, and never
// share results across process, generation or manager checks.
func ins01PairShow(staged bool, p Plan, show func(context.Context, string) ([]byte, error)) func(context.Context, string) ([]byte, error) {
	if !INS01StageEnabled || !staged || p.Forwarding != nil || show == nil {
		return show
	}
	var next string
	var pending []byte
	return func(ctx context.Context, unit string) ([]byte, error) {
		if next != "" {
			raw := pending
			pending = nil
			if unit != next || len(raw) == 0 || upgradeReviewExpired(ctx) {
				return nil, ErrRecoveryRequired
			}
			return raw, nil
		}
		switch unit {
		case helperUnitName:
			next = nodeUnitName
		case nodeUnitName:
			next = helperUnitName
		default:
			return nil, ErrRecoveryRequired
		}
		pair, cancel := context.WithCancel(ctx)
		defer cancel()
		read := func(name string) []byte {
			if !upgradeReviewExpired(pair) {
				raw, err := show(pair, name)
				if err == nil && len(raw) != 0 && !upgradeReviewExpired(pair) {
					return raw
				}
			}
			cancel()
			return nil
		}
		var second []byte
		done := make(chan struct{})
		go func() {
			defer close(done)
			second = read(next)
		}()
		first := read(unit)
		<-done
		if first == nil || second == nil || upgradeReviewExpired(pair) {
			return nil, ErrRecoveryRequired
		}
		pending = second
		return first, nil
	}
}

func requireINS01Current(ctx context.Context, p Plan, staged bool) error {
	return requireCurrentUnits(ctx, p, ins01PairShow(staged, p, showUpgradeReload))
}
