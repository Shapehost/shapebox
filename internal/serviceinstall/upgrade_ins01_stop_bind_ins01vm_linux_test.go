//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Deliberately omit the real command's approvals. This tests selection
// and watch scoping only, never the installed writer or service actions.
func TestINS01StopBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	owner, retire := context.WithTimeout(t.Context(), time.Minute)
	defer retire()
	reads := 0
	e := INS01VMReceipt{
		StageTarget: true, RetainIntent: true, SpendJournal: true, CompareJournal: true, BindSource: true, ReserveIntent: true,
		OwnerReview: owner, Reply: "original", Read: func(context.Context) ([]string, error) {
			reads++
			return []string{"original"}, nil
		},
	}
	if reviewedINS01Stop(ctx) != nil {
		t.Fatal("implicit observer")
	}
	for i := 0; i < 9; i++ {
		r := e
		switch i {
		case 0:
			r.StageTarget = false
		case 1:
			r.RetainIntent = false
		case 2:
			r.SpendJournal = false
		case 3:
			r.CompareJournal = false
		case 4:
			r.BindSource = false
		case 5:
			r.ReserveIntent = false
		case 6:
			r.Read = nil
		case 7:
			r.OwnerReview = ctx
		case 8:
			r.OwnerReview = nil
		}
		if step, err := withINS01StopBinding(ctx, r); err != ErrRecoveryRequired || step != nil {
			t.Fatalf("accepted partial mode %d", i)
		}
	}
	if step, err := withINS01StopBinding(context.WithoutCancel(ctx), e); err != ErrRecoveryRequired || step != nil {
		t.Fatal("unbounded observer")
	}
	selected := func() (context.Context, ins01VMStop) {
		step, err := withINS01StopBinding(ctx, e)
		if err != nil || step == nil || reviewedINS01Stop(step) == nil {
			t.Fatal("could not select explicit observer")
		}
		if again, err := withINS01StopBinding(step, e); err != ErrRecoveryRequired || again != nil {
			t.Fatal("nested observer")
		}
		return step, reviewedINS01Stop(step)
	}
	step, s := selected()
	changed := e
	changed.Reply = "different"
	if s.matches(step, changed) || s.matches(step, e) || s.adopted() {
		t.Fatal("changed or repeated receipt")
	}
	if _, err := s.originalRead(step); err != ErrRecoveryRequired || reads != 0 {
		t.Fatal("rejected observer consulted owner")
	}
	step, s = selected()
	changed = e
	changed.Read = func(context.Context) ([]string, error) {
		t.Fatal("substituted reader")
		return nil, nil
	}
	if !s.matches(step, changed) || s.matches(step, e) || s.adopted() {
		t.Fatal("observer authorization was not single use")
	}
	if _, err := s.originalRead(step); err != nil || reads != 1 {
		t.Fatal("original reader not retained")
	}
	next, candidate := selected()
	retire()
	if candidate.matches(next, e) {
		t.Fatal("accepted retired owner")
	}
	if _, err := s.originalRead(step); err != ErrRecoveryRequired || reads != 1 {
		t.Fatal("read after owner retirement")
	}
}

// An installed writer may narrow its deadline internally. The journal
// must carry the nonce-bearing receipt from the original watch throughout.
type ins01ChangedDeadline struct {
	context.Context
	end time.Time
}

func (c ins01ChangedDeadline) Deadline() (time.Time, bool) { return c.end, true }

func TestINS01StopReceiptWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := new(ins01StopWatch)
	x := &ins01StopBinding{watch: w}
	x.self, w.self = x, w
	step := context.WithValue(ctx, ins01StopBindingKey{}, x)
	w.window = context.WithValue(step, ins01StopWatchKey{}, w)
	nonce := ins01StagedNonce(func(context.Context, byte, [32]byte) bool {
		t.Fatal("checking the watch must not spend a nonce")
		return false
	})
	receipt := context.WithValue(w.window, ins01StagedNonceKey{}, nonce)
	until, _ := receipt.Deadline()
	child, retire := context.WithCancel(receipt)
	defer retire()
	other := &ins01StopBinding{watch: w}
	other.self = other
	if !w.receiptMatches(receipt, x) || w.receiptMatches(receipt, other) ||
		w.receiptMatches(nil, x) || w.receiptMatches(w.window, x) ||
		w.receiptMatches(context.WithoutCancel(receipt), x) ||
		w.receiptMatches(child, x) ||
		w.receiptMatches(ins01ChangedDeadline{receipt, until.Add(time.Second)}, x) ||
		w.receiptMatches(ins01ChangedDeadline{receipt, until.Add(-time.Second)}, x) ||
		w.receiptMatches(context.WithValue(receipt, ins01StopWatchKey{}, new(ins01StopWatch)), x) ||
		w.receiptMatches(context.WithValue(receipt, ins01StopBindingKey{}, other), x) {
		t.Fatal("receipt lost the original nonce, watch, binding or deadline")
	}
	x.publication = receipt
	if !w.receiptMatches(receipt, x) || w.receiptMatches(context.WithValue(w.window, ins01StagedNonceKey{}, nonce), x) {
		t.Fatal("changed the publication context")
	}
	cancel()
	if w.receiptMatches(receipt, x) {
		t.Fatal("accepted a retired receipt")
	}
}

func TestINS01StopPermitScope(t *testing.T) {
	pair, install, generation, review := hash([]byte("pair")), hash([]byte("install")), hash([]byte("generation")), hash([]byte("review"))
	permit := hash([]byte("shapebox/ins01-stop-admission-test/v1\x00" + pair + install + generation + review))
	stage := hash([]byte("shapebox/ins01-stage-target-test/v1\x00" + pair + install + generation + review))
	check := func(a, b, c, d, p string) string {
		return CheckINS01VMStopReceipt(t.Context(), Plan{}, "", a, b, INS01VMEnrollment{Generation: c}, INS01VMReceipt{}, d, p)
	}
	zero := strings.Repeat("0", 64)
	empty := hash([]byte("shapebox/ins01-stop-admission-test/v1\x00" + pair + install + zero + review))
	if check(pair, install, zero, review, empty) != "stop-approval" {
		t.Fatal("empty generation must not be approved")
	}
	if check(pair, install, generation, review, permit) != "stop-mode" {
		t.Fatal("separate receipt is required after stop approval")
	}
	for i, subject := range [][5]string{
		{review, install, generation, review, permit},
		{pair, review, generation, review, permit},
		{pair, install, review, review, permit},
		{pair, install, generation, generation, permit},
		{pair[:63], pair[63:] + install, generation, review, permit},
		{pair, install, generation, review, stage},
		{pair, install, generation, review, ""},
	} {
		if check(subject[0], subject[1], subject[2], subject[3], subject[4]) != "stop-approval" {
			t.Fatalf("changed approval subject %d", i)
		}
	}
}

func TestINS01StopTransferRefusesUnverified(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := &ins01StopWatch{}
	w.self = w
	x := &ins01StopBinding{watch: w}
	x.self = x
	step, lose := context.WithCancel(context.WithValue(ctx, ins01StopBindingKey{}, x))
	defer lose()
	w.lose = lose
	w.window = context.WithValue(step, ins01StopWatchKey{}, w)
	agent := stoppedAgent{identity: &upgradeReportMarker{}, lock: &upgradeAgentLock{}}
	before := agent
	err := w.adopt(w.window, &agent, upgradeStartPins{}, stoppedUpgradeUnits{})
	if err != ErrRecoveryRequired || agent != before || x.adopted() || w.window.Err() != context.Canceled ||
		w.heldAfterStop(w.window, nil) || x.protected(w.window) != ErrRecoveryRequired {
		t.Fatal("unverified handoff acquired custody or left a usable watch")
	}
}

func TestINS01StopBindingOuterPidfds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	x := &ins01StopBinding{request: ctx}
	child := func(i int) func() {
		cmd := exec.CommandContext(ctx, "/bin/cat")
		in, err := cmd.StdinPipe()
		journalOK(t, err)
		journalOK(t, cmd.Start())
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				in.Close()
				_ = cmd.Wait()
			}
		})
		fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, unix.Close(fd)) })
		x.pair[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
		return func() {
			journalOK(t, in.Close())
			journalOK(t, cmd.Wait())
		}
	}
	node, helper := child(0), child(1)
	if !x.processes(false) || x.processes(true) {
		t.Fatal("expected two live services")
	}
	node()
	if x.processes(false) || !x.processes(true) {
		t.Fatal("expected complete exit of the original node only")
	}
	helper()
	if x.processes(false) || x.processes(true) {
		t.Fatal("accepted loss of the original helper")
	}
}
