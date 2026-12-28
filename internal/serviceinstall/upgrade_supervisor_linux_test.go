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
		a := installedUpgradeAttempt{supervision: child, launcherImage: image}
		result, err := a.run(ctx, "", upgradeIssuerWitness{}, upgradeCurrentSource{}, upgradeIssuerHead{}, nil, upgradeProposal{}, reviewed, upgradeProjectionApproval{})
		if !errors.Is(err, ErrRecoveryRequired) || result.Valid() {
			t.Fatal("malformed proposal reached installer")
		}
		if _, err := child.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("malformed proposal retained channel", err)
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
	for _, name := range []string{"live", "eof", "launcher_cancel", "unexpected_data", "canceled", "wrong_plan", "wrong_boot", "expired", "non_parent", "extended_deadline", "short_margin", "thaw_eof", "thaw_data", "thaw_overrun", "image_drift", "thaw_image_drift", "late_cleanup"} {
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
			forward := time.Now().Add(25 * time.Second)
			if name == "late_cleanup" {
				forward = time.Now().Add(100 * time.Millisecond)
			}
			lifetime, finish := upgradeChildLifetime(ctx, forward)
			defer finish()
			if end, ok := lifetime.Deadline(); !ok || !end.Equal(forward.Add(30*time.Second)) {
				t.Fatal("missing reserved cleanup interval")
			}
			cmd := exec.CommandContext(lifetime, exe, "-test.run=^TestUpgradeSupervisor$")
			cmd.Env = []string{upgradeSupervisorChild + "=" + name}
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
			case "live", "eof", "launcher_cancel", "unexpected_data", "canceled", "expired", "thaw_eof", "thaw_data", "thaw_overrun", "image_drift", "thaw_image_drift", "late_cleanup":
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
		cmd.Env = []string{upgradeSupervisorChild + "=grandchild"}
		cmd.ExtraFiles = []*os.File{child}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("non-parent refusal: %v\n%s", err, out)
		}
		return
	}
	budget := 10 * time.Second
	switch mode {
	case "wrong_plan":
		reviewed = strings.Repeat("b", 64)
	case "wrong_boot":
		boot = "11111111-2222-4333-8444-555555555555"
	case "extended_deadline":
		budget = 2 * time.Minute
	case "short_margin":
		budget = 40 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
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
	case "expired", "late_cleanup":
		expired, done := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer done()
		ctx = expired
	}
	fresh, done := context.WithTimeout(t.Context(), time.Second)
	defer done()
	switch mode {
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
