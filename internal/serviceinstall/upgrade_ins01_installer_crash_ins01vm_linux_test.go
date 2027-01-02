//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet && (ins01crash || ins01reboot)

package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01InterruptCrashStatus(t *testing.T) {
	text := "36 (go ) child) Z 20 " + strings.Repeat("0 ", 47) + "9\n"
	if !ins01CrashStatus(text, 36, 20) {
		t.Fatal("missing signal")
	}
	for _, bad := range []string{"", text + " 0", strings.Replace(text, "36 ", "37 ", 1), strings.Replace(text, " 20 ", " 22 ", 1), strings.Replace(text, ") Z ", ") S ", 1), strings.TrimSuffix(text, "9\n") + "0", strings.TrimSuffix(text, "9\n") + "15"} {
		if ins01CrashStatus(bad, 36, 20) {
			t.Fatal("changed status")
		}
	}
	if ins01StopTestInstaller(t.Context(), nil) || ins01StopTestInstaller(t.Context(), &ins01LaunchSession{}) {
		t.Fatal("unreviewed installer")
	}
	v := INS01Interrupted{Stage: "swapped", Count: 7, Plan: hash([]byte("plan")), Generation: hash([]byte("gen")), Authorization: hash([]byte("auth")), LastStage: hash([]byte("stage"))}
	tr := &ins01SwappedTrial{observation: v}
	if !tr.validObservation() {
		t.Fatal("ordinary refusal")
	}
	tr.crash = ins01StopTestInstaller
	if tr.validObservation() {
		t.Fatal("refusal substituted for crash")
	}
	tr.observation.Signal = int(syscall.SIGKILL)
	if tr.validObservation() {
		t.Fatal("no attempt")
	}
	tr.attempted = true
	if !tr.validObservation() {
		t.Fatal("missing crash")
	}
	tr.crash = nil
	if tr.validObservation() {
		t.Fatal("crash substituted for refusal")
	}
}

// Use only a newly launched copy of this test, never a service. Check
// kernel status before reaping, then compare against the parent's Wait.
func TestINS01InterruptCrashWait(t *testing.T) {
	if os.Getenv("INS01_OWN_WAIT_FIXTURE") == "1" {
		var buf [1]byte
		os.Stdin.Read(buf[:])
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestINS01InterruptCrashWait$")
		cmd.Env = []string{"INS01_OWN_WAIT_FIXTURE=1", "GORACE=atexit_sleep_ms=0"}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			stdin.Close()
			if cmd.ProcessState == nil {
				cancel()
				cmd.Wait()
			}
		})
		pid := cmd.Process.Pid
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		if !ins01DirectChild(fd, pid) || ins01DirectChild(fd, pid+1) || ins01DirectChild(-1, pid) || ins01DirectChild(fd, os.Getpid()) {
			t.Fatal("pidfd mismatch")
		}
		if force {
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
		} else if stdin.Close() != nil {
			t.Fatal("fixture stdin")
		}
		if ins01ObserveInstallerExit(fd, pid) != force || ins01DirectChild(fd, pid) {
			t.Fatal("ambiguous exit")
		}
		err = cmd.Wait()
		if (err != nil) != force || cmd.ProcessState == nil || ctx.Err() != nil {
			t.Fatal("wait changed")
		}
		if force && cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("different exit signal")
		}
		if ins01ObserveInstallerExit(fd, pid) {
			t.Fatal("reaped process accepted")
		}
		cancel()
	}
}
