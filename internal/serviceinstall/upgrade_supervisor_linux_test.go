package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const upgradeSupervisorChild = "SHAPEBOX_TEST_UPGRADE_SUPERVISOR"

func TestUpgradeSupervisor(t *testing.T) {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	reviewed := strings.Repeat("a", 64)
	if mode := os.Getenv(upgradeSupervisorChild); mode != "" {
		testUpgradeSupervisorChild(t, mode, reviewed, boot)
		return
	}

	t.Run("rejected_attempt", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		parent, child, err := newUpgradeSupervisor(ctx, reviewed, boot)
		journalOK(t, err)
		defer parent.Close()
		defer child.Close()
		image, err := os.Open("/proc/self/exe")
		journalOK(t, err)
		defer image.Close()
		socket, stage, err := newStageSocketPair()
		journalOK(t, err)
		defer socket.Close()
		defer stage.Close()
		a := installedUpgradeAttempt{supervision: child, launcherImage: image, stageSocket: stage}
		result, err := a.run(ctx, "", upgradeIssuerWitness{}, upgradeCurrentSource{}, upgradeIssuerHead{}, nil, upgradeProposal{}, reviewed, upgradeProjectionApproval{})
		if !errors.Is(err, ErrRecoveryRequired) || result.Valid() {
			t.Fatal("malformed proposal reached installer")
		}
		if _, err := child.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("malformed proposal retained channel", err)
		}
		if _, err := stage.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("malformed proposal retained stage socket", err)
		}
		if _, err := image.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("malformed proposal retained launcher image", err)
		}
	})
	t.Run("unbounded", func(t *testing.T) {
		if parent, child, err := newUpgradeSupervisor(context.Background(), reviewed, boot); err == nil || parent != nil || child != nil {
			t.Fatal("created an unbounded supervisor")
		}
	})
	for _, name := range []string{"live", "eof", "launcher_cancel", "unexpected_data", "canceled", "wrong_plan", "wrong_boot", "expired", "non_parent", "extended_deadline", "short_margin", "thaw_eof", "thaw_data", "thaw_overrun", "image_drift", "thaw_image_drift", "owner_loss", "owner_loss_at_cancel", "owner_canceled", "owner_cancel_after_success", "cleanup_limit", "late_cleanup"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			lifetime, revoke := context.WithCancel(ctx)
			defer revoke()
			parent, child, err := newUpgradeSupervisor(lifetime, reviewed, boot)
			journalOK(t, err)
			defer parent.Close()
			defer child.Close()
			exe, err := os.Executable()
			journalOK(t, err)
			forward := time.Now().Add(10 * time.Second)
			if name == "late_cleanup" {
				forward = time.Now().Add(2 * time.Second)
			}
			lifetime, finish := upgradeChildLifetime(ctx, forward)
			defer finish()
			if end, ok := lifetime.Deadline(); !ok || !end.Equal(forward.Add(30*time.Second)) {
				t.Fatal("missing reserved cleanup interval")
			}
			cmd := exec.CommandContext(lifetime, exe, "-test.run=^TestUpgradeSupervisor$")
			cmd.Env = []string{upgradeSupervisorChild + "=" + name, "TEST_UPGRADE_FORWARD=" + forward.UTC().Format(time.RFC3339Nano)}
			cmd.ExtraFiles = []*os.File{child}
			var log bytes.Buffer
			cmd.Stdout, cmd.Stderr = &log, &log
			// Pause the child after its first successful authority check.
			// The separate pipes leave the supervisor channel idle.
			ready, signal, err := os.Pipe()
			journalOK(t, err)
			defer ready.Close()
			defer signal.Close()
			resume, release, err := os.Pipe()
			journalOK(t, err)
			defer resume.Close()
			defer release.Close()
			cmd.ExtraFiles = append(cmd.ExtraFiles, signal, resume)
			journalOK(t, cmd.Start())
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
				if t.Failed() {
					t.Log(log.String())
				}
			}()
			journalOK(t, child.Close())
			journalOK(t, signal.Close())
			journalOK(t, resume.Close())
			switch name {
			case "live", "eof", "launcher_cancel", "unexpected_data", "canceled", "expired", "thaw_eof", "thaw_data", "thaw_overrun", "image_drift", "thaw_image_drift", "owner_loss", "owner_loss_at_cancel", "owner_canceled", "owner_cancel_after_success", "cleanup_limit", "late_cleanup":
				var b [1]byte
				if _, err := io.ReadFull(ready, b[:]); err != nil || b[0] != 'R' {
					t.Fatal("child did not accept supervisor", err)
				}
				switch name {
				case "late_cleanup":
					// Keep the real child blocked until forward time is gone.
					// Its final check must still be able to authorize thaw.
					expired, stop := context.WithDeadline(ctx, forward)
					defer stop()
					<-expired.Done()
					journalOK(t, lifetime.Err())
				case "launcher_cancel":
					revoke()
					select {
					case <-parent.done:
					case <-ctx.Done():
						t.Fatal("supervisor channel remained open")
					}
				case "eof", "thaw_eof":
					journalOK(t, parent.Close())
				case "unexpected_data", "thaw_data":
					_, err := parent.socket.Write([]byte{1})
					journalOK(t, err)
				}
				_, err := release.Write([]byte{'G'})
				journalOK(t, err)
			}
			journalOK(t, cmd.Wait())
			journalOK(t, ctx.Err())
		})
	}
}

func testUpgradeSupervisorChild(t *testing.T, mode, reviewed, boot string) {
	t.Helper()
	child := os.NewFile(3, "supervisor")
	if mode == "non_parent" {
		// Pass the original descriptor through an intermediate process.
		// Its authentic message cannot authorize a different parent.
		defer child.Close()
		exe, err := os.Executable()
		journalOK(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeSupervisor$")
		cmd.Env = []string{upgradeSupervisorChild + "=grandchild", "TEST_UPGRADE_FORWARD=" + os.Getenv("TEST_UPGRADE_FORWARD")}
		cmd.ExtraFiles = []*os.File{child}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("non-parent refusal: %v\n%s", err, out)
		}
		return
	}
	forward, err := time.Parse(time.RFC3339Nano, os.Getenv("TEST_UPGRADE_FORWARD"))
	journalOK(t, err)
	switch mode {
	case "wrong_plan":
		reviewed = strings.Repeat("b", 64)
	case "wrong_boot":
		boot = "11111111-2222-4333-8444-555555555555"
	case "extended_deadline":
		forward = time.Now().Add(2 * time.Minute)
	case "short_margin":
		forward = time.Now().Add(40 * time.Second)
	}
	ctx, cancel := context.WithDeadline(t.Context(), forward)
	defer cancel()
	supervisor, err := acceptUpgradeSupervisor(ctx, child, reviewed, boot)
	switch mode {
	case "wrong_plan", "wrong_boot", "grandchild", "extended_deadline", "short_margin":
		if err == nil || supervisor != nil {
			t.Fatal("unbound supervisor accepted")
		}
		if _, err := child.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("rejected descriptor not consumed", err)
		}
		return
	}
	journalOK(t, err)
	if mode == "image_drift" || mode == "thaw_image_drift" {
		var st unix.Stat_t
		journalOK(t, unix.Stat("/proc/self/exe", &st))
		supervisor.image = interruptedStamp(st)
	}
	journalOK(t, supervisor.check(ctx))
	ready, resume := os.NewFile(4, "ready"), os.NewFile(5, "resume")
	defer ready.Close()
	defer resume.Close()
	if mode == "thaw_eof" || mode == "thaw_data" || mode == "thaw_image_drift" {
		cancel()
		cleanup, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		journalOK(t, supervisor.checkThaw(cleanup))
	}
	_, err = ready.Write([]byte{'R'})
	journalOK(t, err)
	var b [1]byte
	if _, err := io.ReadFull(resume, b[:]); err != nil || b[0] != 'G' {
		t.Fatal("missing parent transition", err)
	}
	switch mode {
	case "live":
		journalOK(t, supervisor.check(ctx))
		journalOK(t, supervisor.Close())
		if supervisor.check(ctx) == nil {
			t.Fatal("closed supervisor still valid")
		}
		return
	case "canceled":
		cancel()
	case "cleanup_limit":
		atLimit, stop := context.WithDeadline(t.Context(), forward.Add(30*time.Second))
		defer stop()
		journalOK(t, supervisor.checkThaw(atLimit))
		beyond, end := context.WithDeadline(t.Context(), forward.Add(31*time.Second))
		defer end()
		if supervisor.checkThaw(beyond) == nil {
			t.Fatal("cleanup exceeded child lifetime inside owner lease")
		}
		journalOK(t, supervisor.Close())
		return
	case "late_cleanup":
		<-ctx.Done()
	case "expired":
		expired, done := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer done()
		ctx = expired
	}
	fresh, done := context.WithTimeout(t.Context(), time.Second)
	defer done()
	switch mode {
	case "owner_loss", "owner_loss_at_cancel", "owner_canceled", "owner_cancel_after_success":
		calls := 0
		a := installedUpgradeAttempt{exclusive: func(step context.Context) error {
			calls++
			if calls == 1 {
				switch mode {
				case "owner_loss":
					return ErrRecoveryRequired
				case "owner_loss_at_cancel":
					cancel()
					return errors.Join(step.Err(), ErrRecoveryRequired)
				case "owner_canceled":
					cancel()
					return step.Err()
				case "owner_cancel_after_success":
					cancel()
				}
			}
			return nil
		}}
		if a.checkOwner(ctx, supervisor) == nil || calls != 1 {
			t.Fatal("continued after owner check failed or expired")
		}
		cleanup := context.WithValue(fresh, upgradeThawOnly{}, true)
		err := a.checkOwner(cleanup, supervisor)
		if mode == "owner_loss" || mode == "owner_loss_at_cancel" {
			if err == nil || calls != 1 || supervisor.checkThaw(cleanup) == nil {
				t.Fatal("reacquired ownership revived a lost attempt")
			}
		} else if err != nil || calls != 2 {
			t.Fatal("forward cancellation prevented bounded owner recheck")
		}
	case "image_drift", "thaw_image_drift":
		check := supervisor.check
		if mode == "thaw_image_drift" {
			check = supervisor.checkThaw
		}
		original := supervisor.image
		supervisor.image.Ino++
		if check(fresh) == nil {
			t.Fatal("accepted a changed launcher image")
		}
		supervisor.image = original
		if supervisor.checkThaw(fresh) == nil {
			t.Fatal("restoring the image revived thaw authority")
		}
	case "canceled", "expired", "late_cleanup":
		if supervisor.check(ctx) == nil {
			t.Fatal("expired forward step accepted")
		}
		journalOK(t, supervisor.checkThaw(fresh))
	case "thaw_eof", "thaw_data":
		// Check cleanup first so the forward check cannot mask channel loss.
		if supervisor.checkThaw(fresh) == nil {
			t.Fatal("continued thaw after losing supervisor")
		}
	case "thaw_overrun":
		cancel()
		long, stop := context.WithTimeout(t.Context(), 2*time.Minute)
		defer stop()
		if supervisor.checkThaw(long) == nil {
			t.Fatal("cleanup extended supervisor deadline")
		}
	default:
		if supervisor.check(ctx) == nil || supervisor.checkThaw(fresh) == nil {
			t.Fatal("supervisor loss permitted forward or cleanup")
		}
	}
	if supervisor.check(fresh) == nil || supervisor.Close() == nil {
		t.Fatal("supervisor loss was not permanent")
	}
}

func TestStagePacketIO(t *testing.T) {
	if os.Getuid() != 0 || os.Getgid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	for _, name := range []string{
		"pair", "roundtrip", "maximum", "reply_close", "empty_send", "oversize_send",
		"empty_receive", "oversize_receive", "wrong_pid", "invalid_pid", "rights", "many_rights",
		"passcred", "stream", "closed", "nil_socket", "peer_closed", "unbounded", "nil_context",
		"expired", "canceled", "cancel_wait", "deadline", "backpressure",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a, b, err := newStageSocketPair()
			journalOK(t, err)
			defer a.Close()
			defer b.Close()
			pid := os.Getpid()
			packet := []byte{1}
			reject := func(step context.Context, socket *os.File) {
				t.Helper()
				if stageSend(step, socket, packet) != ErrRecoveryRequired {
					t.Fatal("sent on invalid channel")
				}
				if got, err := stageReceive(step, socket, pid); err != ErrRecoveryRequired || got != nil {
					t.Fatal("received on invalid channel", got, err)
				}
			}
			switch name {
			case "pair":
				for _, socket := range []*os.File{a, b} {
					fd, ok := stageSocketFD(ctx, socket)
					flags, err := unix.FcntlInt(socket.Fd(), unix.F_GETFD, 0)
					if !ok || fd < 0 || err != nil || flags&unix.FD_CLOEXEC == 0 {
						t.Fatal("unsafe stage socket")
					}
				}
				return
			case "roundtrip", "maximum", "reply_close":
				if name == "maximum" {
					packet = bytes.Repeat(packet, 512)
				}
				journalOK(t, stageSend(ctx, a, packet))
				got, err := stageReceive(ctx, b, pid)
				if err != nil || !bytes.Equal(got, packet) {
					t.Fatal("lost request", err)
				}
				journalOK(t, stageSend(ctx, b, []byte("reply")))
				if name == "reply_close" {
					journalOK(t, b.Close())
				}
				reply, err := stageReceive(ctx, a, pid)
				if err != nil || string(reply) != "reply" {
					t.Fatal("lost reply", err)
				}
				return
			case "empty_send", "oversize_send", "empty_receive", "oversize_receive":
				size := 0
				if strings.HasPrefix(name, "oversize") {
					size = 513
				}
				body := make([]byte, size)
				if strings.HasSuffix(name, "send") {
					if stageSend(ctx, a, body) != ErrRecoveryRequired {
						t.Fatal("sent invalid length")
					}
					return
				}
				journalOK(t, unix.Send(int(a.Fd()), body, unix.MSG_DONTWAIT))
			case "wrong_pid", "invalid_pid":
				journalOK(t, stageSend(ctx, a, packet))
				pid++
				if name == "invalid_pid" {
					pid = 0
				}
			case "rights", "many_rights":
				pipe := make([]int, 2)
				journalOK(t, unix.Pipe2(pipe, unix.O_CLOEXEC|unix.O_NONBLOCK))
				defer unix.Close(pipe[0])
				rights := []int{pipe[1]}
				if name == "many_rights" {
					rights = append(rights, pipe[1], pipe[1], pipe[1])
				}
				err := unix.Sendmsg(int(a.Fd()), packet, unix.UnixRights(rights...), nil, unix.MSG_DONTWAIT)
				journalOK(t, unix.Close(pipe[1]))
				journalOK(t, err)
				defer func() {
					if n, err := unix.Read(pipe[0], make([]byte, 1)); n != 0 || err != nil {
						t.Fatal("received descriptor leaked", n, err)
					}
				}()
			case "passcred":
				journalOK(t, unix.SetsockoptInt(int(b.Fd()), unix.SOL_SOCKET, unix.SO_PASSCRED, 0))
				reject(ctx, b)
				return
			case "stream":
				pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				journalOK(t, err)
				defer unix.Close(pair[0])
				stream := os.NewFile(uintptr(pair[1]), "stream")
				defer stream.Close()
				journalOK(t, unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 1))
				reject(ctx, stream)
				return
			case "closed":
				journalOK(t, b.Close())
				reject(ctx, b)
				return
			case "nil_socket":
				reject(ctx, nil)
				return
			case "peer_closed":
				journalOK(t, a.Close())
				reject(ctx, b)
				return
			case "unbounded":
				reject(context.Background(), b)
				return
			case "nil_context":
				reject(nil, b)
				return
			case "expired":
				expired, stop := context.WithTimeout(ctx, -time.Second)
				defer stop()
				reject(expired, b)
				return
			case "canceled":
				cancel()
				reject(ctx, b)
				return
			case "cancel_wait":
				timer := time.AfterFunc(20*time.Millisecond, cancel)
				defer timer.Stop()
			case "deadline":
				step, stop := context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
				ctx = step
			case "backpressure":
				journalOK(t, unix.SetsockoptInt(int(a.Fd()), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096))
				for i := 0; i < 1024; i++ {
					if stageSend(ctx, a, packet) == ErrRecoveryRequired {
						journalOK(t, ctx.Err())
						return
					}
				}
				t.Fatal("unbounded send queue")
			}
			got, err := stageReceive(ctx, b, pid)
			if err != ErrRecoveryRequired || got != nil {
				t.Fatal("invalid packet released", got, err)
			}
			until, _ := ctx.Deadline()
			if name == "cancel_wait" && ctx.Err() != context.Canceled || name == "deadline" && time.Now().Before(until) {
				t.Fatal("returned before cancellation or deadline")
			}
		})
	}
}

func TestStageDescriptors(t *testing.T) {
	for _, name := range []string{"cloexec", "same_file", "duplicate_socket", "reopened_image", "closed", "nil"} {
		t.Run(name, func(t *testing.T) {
			image, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer image.Close()
			control, stage, err := newStageSocketPair()
			journalOK(t, err)
			defer control.Close()
			defer stage.Close()
			files := []*os.File{image, control, stage}
			switch name {
			case "cloexec":
				// Model inherited descriptors using private fixture files only.
				for _, file := range files {
					_, err := unix.FcntlInt(file.Fd(), unix.F_SETFD, 0)
					journalOK(t, err)
					flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
					if err != nil || flags&unix.FD_CLOEXEC != 0 {
						t.Fatal("expected an inherited descriptor", err)
					}
				}
			case "same_file":
				files[2] = control
			case "duplicate_socket":
				fd, err := unix.FcntlInt(control.Fd(), unix.F_DUPFD_CLOEXEC, 3)
				journalOK(t, err)
				files[2] = os.NewFile(uintptr(fd), "duplicated control")
				defer files[2].Close()
			case "reopened_image":
				files[2], err = os.Open("/proc/self/exe")
				journalOK(t, err)
				defer files[2].Close()
			case "closed":
				journalOK(t, stage.Close())
			case "nil":
				files[2] = nil
			}
			if separateStageFiles(files...) != (name == "cloexec") {
				t.Fatal("incorrect descriptor separation")
			}
			if name == "cloexec" {
				for _, file := range files {
					flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
					if err != nil || flags&unix.FD_CLOEXEC == 0 {
						t.Fatal("missing close-on-exec protection", err)
					}
				}
			}
		})
	}
}

func TestSupervisorPoll(t *testing.T) {
	for _, tc := range []struct {
		name               string
		interrupts, events int
		err                error
	}{
		{"immediate", 0, 0, nil}, {"last_retry", 8, 0, nil}, {"readable", 2, 1, nil}, {"persistent", 9, 0, unix.EINTR}, {"other_error", 0, 0, unix.EBADF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			fds := []unix.PollFd{{Fd: 42, Events: unix.POLLIN}}
			n, err := supervisorPoll(fds, func(got []unix.PollFd, timeout int) (int, error) {
				calls++
				if calls > 9 || timeout != 0 || len(got) != 1 || got[0] != fds[0] {
					t.Fatal("changed poll scope or retry bound")
				}
				if calls <= tc.interrupts {
					return 0, unix.EINTR
				}
				return tc.events, tc.err
			})
			if calls != min(tc.interrupts+1, 9) || n != tc.events || err != tc.err {
				t.Fatal("wrong poll result", calls, n, err)
			}
		})
	}
}
