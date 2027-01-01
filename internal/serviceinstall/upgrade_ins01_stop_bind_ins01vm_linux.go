//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// Synchronous owner only. Only the original descriptor monitor runs in
// parallel. The switch is never inferred from an exit or a journal record.
type ins01StopBinding struct {
	self        *ins01StopBinding
	metrics     *ins01StopTimer
	afterClose  ins01StopProbe
	probed      bool
	refs        *upgradeUnitRefs
	request     context.Context
	publication context.Context
	receipt     INS01VMReceipt
	used        atomic.Bool
	matched     bool
	first       ins01VMFirst
	initial     upgradeInitialInstall
	pair        [2]unix.PollFd
	writer      *ins01InstalledWriter
	watch       *ins01StopWatch
	claim       *writerJournalClaim

	cycleEnd, echoEnd func() string
	stopOwner         func() bool
	service, root     *os.File
	bind              uint64
	identity          upgradeJournalStamp
	fleet             *hostruntime.FleetHandoff
	controls          [7]hostruntime.ResourceCgroup
	groups            [7]uint64
	proof             upgradeHistoricalProof
	pins              upgradeStartPins
	confirmed         stoppedUpgradeUnits
	agent             stoppedAgent
	prepared, handed  bool
	echoOK, finished  bool
}

// INS01StopEnabled is available only on the opt-in disposable test build.
const INS01StopEnabled = true

// CheckINS01VMStopReceipt checks the separately approved decision before
// creating the owner or writer. Pin all four subjects again at this boundary.
func CheckINS01VMStopReceipt(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, e INS01VMReceipt, review, permit string) string {
	return checkINS01VMStopReceipt(ctx, p, path, pair, completion, enrolled, e, review, permit, nil)
}

// Only the tagged snapshot entry can supply this probe. Attach it to the
// original one-shot binding before exposing that binding to the writer.
type ins01StopProbe func(*ins01StopBinding, context.Context, *ins01StagedTarget, ins01StageBoundary, *ins01ClosedAdmission) error

func checkINS01VMStopReceipt(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, e INS01VMReceipt, review, permit string, probe ins01StopProbe) string {
	metrics := beginINS01StopMetrics(ctx)
	if metrics != nil {
		defer metrics.finish()
	}
	for _, pin := range []string{pair, completion, enrolled.Generation, review} {
		if !validHash(pin) || pin == strings.Repeat("0", 64) {
			return "stop-approval"
		}
	}
	domain := "shapebox/ins01-stop-admission-test/v1"
	if probe != nil {
		domain = "shapebox/ins01-thawed-snapshot-test/v1"
	}
	if permit != hash([]byte(domain+"\x00"+pair+completion+enrolled.Generation+review)) {
		return "stop-approval"
	}
	bound, err := withINS01StopBinding(ctx, e)
	if err != nil {
		return "stop-mode"
	}
	if x, _ := reviewedINS01Stop(bound).(*ins01StopBinding); x != nil {
		x.metrics, x.afterClose = metrics, probe
	}
	if why := CheckINS01VMReceipt(bound, p, path, pair, completion, enrolled, e); why != "" {
		return why
	}
	x, _ := reviewedINS01Stop(bound).(*ins01StopBinding)
	if x == nil || x.probed != (probe != nil) || !x.finished || !x.matched || !x.handed || !x.echoOK || x.watch == nil ||
		!validHash(x.watch.dispatchDigest) || upgradeReviewExpired(ctx) {
		return "stop-incomplete"
	}
	return ""
}

// This private constructor requires a separately approved test entry.
// A stage-only receipt cannot construct a binding by its own flags.
func withINS01StopBinding(ctx context.Context, e INS01VMReceipt) (context.Context, error) {
	if upgradeReviewExpired(ctx) || reviewedINS01Stop(ctx) != nil || reviewedINS01Retention(ctx) != nil ||
		ctx.Value(ins01StopWatchKey{}) != nil || e.owner != nil || e.Read == nil || !e.StageTarget ||
		!e.RetainIntent || !e.SpendJournal || !e.CompareJournal || !e.BindSource || !e.ReserveIntent ||
		upgradeReviewExpired(e.OwnerReview) || e.OwnerReview.Done() == nil || e.OwnerReview.Done() == ctx.Done() {
		return nil, ErrRecoveryRequired
	}
	end, ok := ctx.Deadline()
	ownerEnd, bounded := e.OwnerReview.Deadline()
	if !ok || !bounded || time.Until(end) > 25*time.Second || !ownerEnd.After(end) {
		return nil, ErrRecoveryRequired
	}
	x := &ins01StopBinding{request: ctx, receipt: e}
	x.self = x
	return context.WithValue(ctx, ins01StopBindingKey{}, x), nil
}

func (x *ins01StopBinding) matches(ctx context.Context, e INS01VMReceipt) bool {
	if x == nil || x.self != x || !x.used.CompareAndSwap(false, true) {
		return false
	}
	a := x.receipt
	x.matched = !upgradeReviewExpired(ctx) && ctx.Done() == x.request.Done() && !upgradeReviewExpired(e.OwnerReview) &&
		e.OwnerReview.Done() == a.OwnerReview.Done() && e.StageTarget && e.RetainIntent && e.SpendJournal &&
		e.CompareJournal && e.BindSource && e.ReserveIntent && e.owner == nil && e.Read != nil &&
		e.Actor == a.Actor && e.KeySHA256 == a.KeySHA256 && reflect.DeepEqual(e.Proposal, a.Proposal) && e.Prior == a.Prior && e.Reply == a.Reply
	return x.matched
}

// A Go callback cannot be compared for identity. Keep the one supplied
// at selection even if the caller changed the receipt's Read function.
func (x *ins01StopBinding) originalRead(ctx context.Context) ([]string, error) {
	if !x.matched || upgradeReviewExpired(x.request) || upgradeReviewExpired(x.receipt.OwnerReview) || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return x.receipt.Read(ctx)
}

// The outer process interval starts before the cycle lock. Retain the
// very first pidfds to the end. The inner watch arbitrates exit timing.
func (x *ins01StopBinding) processes(exited bool) bool {
	pair := x.pair
	n, err := unix.Poll(pair[:], 0)
	for err == unix.EINTR && !upgradeReviewExpired(x.request) {
		n, err = unix.Poll(pair[:], 0)
	}
	if err != nil || pair[1].Revents != 0 {
		return false
	}
	node := pair[0].Revents
	if !exited {
		return n == 0 && node == 0
	}
	return n == 1 && (node == unix.POLLIN || node == unix.POLLIN|unix.POLLHUP)
}

func (x *ins01StopBinding) installation(ctx context.Context, first ins01VMFirst, initial upgradeInitialInstall, archive upgradeReleaseArchive, check ins01VMCheck, final func() bool) (why string) {
	x.metrics.enter("install")
	w, _ := reviewedINS01Retention(ctx).(*ins01InstalledWriter)
	live := first.live
	if x.self != x || !x.matched || x.writer != nil || reviewedINS01Stop(ctx) != x || w == nil || !w.staged() || check == nil || final == nil ||
		!first.cycleApproved() || live.node.MainPID == live.helper.MainPID || !live.nodeProcess.pinned() || !live.process.pinned() ||
		live.nodeProcess.pid != live.node.MainPID || live.process.pid != live.helper.MainPID || upgradeReviewExpired(ctx) {
		return "genesis-continuity"
	}
	x.first, x.initial, x.writer = first, initial, w
	for i, pid := range []int{live.node.MainPID, live.helper.MainPID} {
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			return "genesis-continuity"
		}
		defer func() {
			if unix.Close(fd) != nil {
				why = "genesis-continuity"
			}
		}()
		x.pair[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	}
	if !x.processes(false) {
		return "genesis-continuity"
	}
	why = first.inspectCycle(ctx, initial, archive, func(step context.Context, current ins01VMFirst, in upgradeInitialInstall, a upgradeReleaseArchive) string {
		if why := check(step, current, in, a); why != "" {
			return why
		}
		x.metrics.enter("final_recheck")
		if !x.echoOK || x.protected(step) != nil || !first.in.state.intactInstallation(first.plan, first.plan.Snapshot, false) ||
			checkINS01Ending(step, first.in.state.data) != nil {
			return "genesis-continuity"
		}
		if !final() || upgradeReviewExpired(step) {
			return "genesis-final"
		}
		return ""
	})
	if why == "" && (!x.finished || !x.processes(true) || upgradeReviewExpired(ctx)) {
		return "genesis-continuity"
	}
	return why
}

// The existing live-only monitors are still installed at their original
// points. Join both under the new, already active monitor before dispatch.
func (x *ins01StopBinding) cycle(ctx context.Context, first ins01VMFirst, bind uint64, end func() string) (context.Context, func() string) {
	if end == nil {
		return nil, nil
	}
	if x.cycleEnd != nil || x.watch != nil || first.live != x.first.live || first.in.state != x.first.in.state ||
		bind == 0 || !x.processes(false) || first.plan.Config.Runtime == nil {
		end()
		return nil, nil
	}
	x.metrics.enter("cycle")
	x.cycleEnd, x.bind = end, bind
	ok := false
	defer func() {
		if !ok {
			x.close()
		}
	}()
	var err error
	x.refs, err = holdUpgradeUnits(ctx, openUpgradeBus)
	if err != nil {
		return nil, nil
	}
	x.watch, err = newINS01StopWatch(ctx, first.in.state.agent.Name(), first.live)
	if err != nil {
		return nil, nil
	}
	// The owner deadline may outlast the receipt. Cancellation never may.
	x.stopOwner = context.AfterFunc(x.receipt.OwnerReview, x.watch.lose)
	x.identity, err = upgradeIdentityStamp(first.in.state.agent)
	if err != nil {
		return nil, nil
	}
	root, err := os.Open("/proc/" + strconv.Itoa(first.live.node.MainPID) + "/root")
	if err != nil {
		return nil, nil
	}
	x.service, err = openDrainAt(root, "var/lib/shapebox-node", unix.O_PATH|unix.O_DIRECTORY)
	if root.Close() != nil || err != nil {
		return nil, nil
	}
	x.root, err = os.Open("/sys/fs/cgroup")
	if err != nil || !stoppedUpgradeRoot(x.root) {
		return nil, nil
	}
	x.fleet, err = hostruntime.PinFleetHandoff(first.plan.Config.Runtime.Capacity)
	if err != nil || !first.live.process.holdsFleet(x.watch.window, x.fleet.HeldBy) {
		return nil, nil
	}
	if _, ok := x.mount(first, x.watch.parent); !ok {
		return nil, nil
	}
	ok = true
	return x.watch.window, x.close
}

func (x *ins01StopBinding) echo(ctx context.Context, first ins01VMFirst, end func() string) func() string {
	if end == nil {
		return nil
	}
	if x.watch == nil || ctx != x.watch.window || first.live != x.first.live || x.echoEnd != nil || x.handed || !x.processes(false) {
		end()
		return nil
	}
	x.metrics.enter("echo")
	x.echoEnd = end
	return func() string {
		if x.echoEnd != nil {
			x.echoEnd()
			x.echoEnd = nil
			return "echo-loss"
		}
		if x.echoOK || x.protected(ctx) != nil {
			return "echo-loss"
		}
		x.echoOK = true
		return ""
	}
}

func (x *ins01StopBinding) close() string {
	ok := x.echoOK && x.adopted() && x.handed && x.echoEnd == nil && x.cycleEnd == nil &&
		x.protected(x.watch.window) == nil
	for _, end := range []func() string{x.echoEnd, x.cycleEnd} {
		if end != nil {
			end()
		}
	}
	x.echoEnd, x.cycleEnd = nil, nil
	if x.stopOwner != nil && !x.stopOwner() {
		ok = false
	}
	if x.watch != nil && x.watch.close() != nil {
		ok = false
	}
	if x.refs != nil && x.refs.release() != nil {
		ok = false
	}
	if x.agent.identity != nil {
		x.agent.identity.close()
	}
	if x.agent.lock != nil && x.agent.lock.close() != nil {
		ok = false
	}
	if x.fleet != nil && x.fleet.Close() != nil {
		ok = false
	}
	for _, file := range []*os.File{x.root, x.service} {
		if file != nil && file.Close() != nil {
			ok = false
		}
	}
	if !ok || x.finished || upgradeReviewExpired(x.request) || upgradeReviewExpired(x.receipt.OwnerReview) {
		return "cycle-loss"
	}
	x.finished = true
	return ""
}
