//go:build linux && integration && ins01vm

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// The production probes re-exec the current image with a sterile environment.
// Dispatch before testing parses flags or writes anything to the response pipe.
// Never fall through to the test runner or general CLI from an inherited exec.
func TestMain(m *testing.M) {
	if len(os.Args) > 0 && os.Args[0] == "/proc/self/fd/3" {
		dir, err := os.Getwd()
		if err != nil || dir != "/" || len(os.Environ()) != 0 || len(os.Args) < 2 {
			os.Exit(1)
		}
		switch os.Args[1] {
		case serviceinstall.UpgradeSupervisorChildCommand, string(serviceinstall.UpgradeProbeGeneration):
			if run(os.Args[1:], os.Stdout) == nil {
				os.Exit(0)
			}
		case "installed-upgrade-child":
			if ins01InstallerEnabled && dispatchINS01Installer(os.Args[1:]) {
				os.Exit(0)
			}
		case string(serviceinstall.UpgradeProbeStoppedStack):
			if ins01InstallerEnabled && len(os.Args) == 3 && runUpgradeProbeChild(os.Args[2:], os.Stdout, serviceinstall.UpgradeProbeStoppedStack) == nil {
				os.Exit(0)
			}
		case string(serviceinstall.UpgradeProbeSnapshot):
			if (serviceinstall.INS01SnapshotEnabled || ins01InstallerEnabled) && len(os.Args) == 3 &&
				runUpgradeProbeChild(os.Args[2:], os.Stdout, serviceinstall.UpgradeProbeSnapshot) == nil {
				os.Exit(0)
			}
		}
		os.Exit(1)
	}
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestINS01VMDispatchRefusals(t *testing.T) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal("cannot open test image")
	}
	defer self.Close()
	for _, args := range [][]string{
		{"installed-upgrade-child"},
		{"installed-upgrade-child", "extra"},
		{"installed-upgrade-child-untrusted"},
		{"-test.list=."},
		{serviceinstall.UpgradeSupervisorChildCommand},
		{string(serviceinstall.UpgradeProbeGeneration), "02"},
		{string(serviceinstall.UpgradeProbeSnapshot)},
		{string(serviceinstall.UpgradeProbeSnapshot), "1"},
		{string(serviceinstall.UpgradeProbeSnapshot), "02"},
		{string(serviceinstall.UpgradeProbeSnapshot), "2", "extra"},
		{string(serviceinstall.UpgradeProbeSnapshot) + "-other", "2"},
		{string(serviceinstall.UpgradeProbeStoppedStack), "02"},
		{string(serviceinstall.UpgradeProbeCandidateLimits), "02"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
		cmd.ExtraFiles = []*os.File{self}
		cmd.Dir = "/"
		cmd.Env = []string{}
		output, err := cmd.CombinedOutput()
		cancel()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || len(output) != 0 {
			t.Fatalf("expected a silent refusal for %q", args[0])
		}
	}
}

// Exercise the exact test executable and descriptor dispatch before sending
// the binary to the guest. The synthetic review only labels this channel.
func TestINS01VMSupervisorTransport(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"node", "upgrade-supervisor-check", "--plan-sha256", strings.Repeat("ab", 32)}, &out); err != nil ||
		out.String() != "supervisor_channel_verified\n" {
		t.Fatal("supervisor channel failed in the tagged test binary")
	}
}

func ins01VMServicePins(t *testing.T) (context.Context, serviceinstall.Plan, string, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	t.Cleanup(cancel)
	if os.Getenv("SHAPEBOX_INS01_VM") != "1" || runtime.GOARCH != "amd64" ||
		os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires explicit disposable Linux amd64 VM opt-in and root")
	}
	comm, err := os.ReadFile("/proc/1/comm")
	vm := exec.CommandContext(ctx, "/usr/bin/systemd-detect-virt", "--vm", "--quiet")
	vm.Env = []string{}
	if err != nil || string(comm) != "systemd\n" || vm.Run() != nil {
		t.Fatal("requires a systemd virtual machine")
	}
	path := os.Getenv("SHAPEBOX_INS01_R1_PLAN")
	p, err := serviceinstall.LoadPlan(path)
	agent := os.Getenv("SHAPEBOX_INS01_R1_AGENT_SHA256")
	generation := os.Getenv("SHAPEBOX_INS01_CP_GENERATION_SHA256")
	if err != nil || p.Digest != os.Getenv("SHAPEBOX_INS01_R1_PLAN_SHA256") ||
		p.Agent.SHA256 != agent || len(generation) != 64 {
		t.Fatal("missing or inconsistent independent pins")
	}
	return ctx, p, path, agent, generation
}

// Run only in the disposable systemd VM after a verified R1 install. The
// caller supplies the installation digest, signed manifest's agent digest and
// current authenticated inventory generation independently of the helper.
func TestINS01VMInstalledHelper(t *testing.T) {
	ctx, p, _, agent, generation := ins01VMServicePins(t)

	// The installation digest labels this transport check only.
	var out bytes.Buffer
	if run([]string{"node", "upgrade-supervisor-check", "--plan-sha256", p.Digest}, &out) != nil ||
		out.String() != "supervisor_channel_verified\n" {
		t.Fatal("same-image supervision failed")
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("installed R1 helper observation failed at %s", step)
	}
	changed := func(pin string) string {
		if pin[0] == '0' {
			return "1" + pin[1:]
		}
		return "0" + pin[1:]
	}
	for _, tc := range []struct{ agent, generation, want string }{
		{changed(agent), generation, "agent-pin"},
		{agent, changed(generation), "generation-pin"},
	} {
		step, err := serviceinstall.CheckINS01VMHelper(ctx, p, tc.agent, tc.generation)
		if err != serviceinstall.ErrRecoveryRequired || step != tc.want || ctx.Err() != nil {
			t.Fatalf("changed pin refused at %s, expected %s", step, tc.want)
		}
	}
	// Bracket the refusals with a successful live read, so a stopped helper
	// cannot satisfy the negative cases on its own.
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("installed R1 helper observation changed at %s", step)
	}
}
