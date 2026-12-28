//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUpgradeLauncher(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires the disposable Linux node probe fixture")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("run the fixture as root under a container init or shell")
	}
	cli, err := os.OpenFile("/tmp/shapebox", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	journalOK(t, err)
	defer cli.Close()
	var st syscall.Stat_t
	journalOK(t, syscall.Fstat(int(cli.Fd()), &st))
	if st.Mode != syscall.S_IFREG|0555 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		t.Fatal("expected a root-owned 0555 CLI")
	}
	self, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer self.Close()
	_, err = upgradeLauncherStamp(self)
	journalOK(t, err)
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	reviewed := strings.Repeat("ab", 32)
	run := func(t *testing.T, files []*os.File, success bool, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, cli.Name(), args...)
		cmd.Dir = "/"
		cmd.Env = []string{}
		cmd.ExtraFiles = files
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{}}}
		cmd.WaitDelay = time.Second
		var out, diagnostics bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diagnostics
		err := cmd.Run()
		journalOK(t, ctx.Err())
		if success {
			if err != nil || out.String() != "supervisor_channel_verified\n" || diagnostics.Len() != 0 {
				t.Fatalf("launcher failed: %v, stdout %q, stderr %q", err, out.String(), diagnostics.String())
			}
			return
		}
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 1 || out.Len() != 0 ||
			strings.Contains(strings.ToLower(diagnostics.String()), reviewed) || strings.Contains(diagnostics.String(), boot) {
			t.Fatalf("expected a clean refusal: %v, stdout %q, stderr %q", err, out.String(), diagnostics.String())
		}
	}
	const command = "upgrade-supervisor-check"
	const flag = "--plan-sha256"
	t.Run("live", func(t *testing.T) {
		run(t, nil, true, "node", command, flag, reviewed)
	})
	t.Run("bad_digest", func(t *testing.T) {
		run(t, nil, false, "node", command, flag, strings.ToUpper(reviewed))
	})
	t.Run("extra_argument", func(t *testing.T) {
		run(t, nil, false, "node", command, flag, reviewed, "extra")
	})
	t.Run("malformed_order", func(t *testing.T) {
		run(t, nil, false, "node", command, reviewed, flag)
	})
	for _, name := range []string{"direct_child", "lost_channel", "wrong_parent"} {
		t.Run(name, func(t *testing.T) {
			var files []*os.File
			if name != "direct_child" {
				// Even a real packet cannot authorize a different launcher
				// executable or survive revocation before the child starts.
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				parent, child, err := newUpgradeSupervisor(ctx, reviewed, boot)
				journalOK(t, err)
				defer child.Close()
				defer parent.Close()
				if name == "lost_channel" {
					journalOK(t, parent.Close())
				}
				files = []*os.File{cli, child}
			}
			deadline := time.Now().UTC().Add(10 * time.Second).Format(time.RFC3339Nano)
			run(t, files, false, "__upgrade-supervisor-child", reviewed, boot, deadline)
		})
	}
	for _, name := range []string{"other_binary", "wrong_boot", "short_deadline", "canceled"} {
		t.Run(name, func(t *testing.T) {
			binary, current, timeout := self, boot, time.Minute
			switch name {
			case "other_binary":
				binary = cli
				if _, err := upgradeLauncherStamp(binary); err != ErrRecoveryRequired {
					t.Fatal("accepted a different executable", err)
				}
			case "wrong_boot":
				current = "11111111-2222-4333-8444-555555555555"
			case "short_deadline":
				timeout = 10 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			if err := checkUpgradeLauncher(ctx, binary, reviewed, current); err != ErrRecoveryRequired {
				t.Fatal("expected launcher refusal", err)
			}
		})
	}
}
