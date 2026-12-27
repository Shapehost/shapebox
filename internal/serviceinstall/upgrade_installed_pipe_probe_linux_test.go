package serviceinstall

import (
	"context"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func pipeProbeTerminal(t *testing.T, plan string) upgradegrant.Terminal {
	t.Helper()
	var p upgradeJournalPlan
	journalOK(t, decode([]byte(plan), &p))
	return upgradegrant.Terminal{
		Authorization: p.Binding.AuthorizationSHA256, Plan: hash([]byte(plan)),
		Receipt: hash([]byte("synthetic pipe probe")), Outcome: "completed",
	}
}

// Only the test binary receives the public synthetic fixture in argv.
// Never provision an installed attempt or request any service operation.
func runInstalledPipeProbe(t *testing.T, args []string) {
	t.Helper()
	if len(args) != 5 || args[0] != "pipe-child" || (args[1] != "success" && args[1] != "wrong_reply") || len(os.Environ()) != 0 {
		t.Fatal("invalid pipe probe")
	}
	forward, ok := stageInstant(args[2])
	if !ok || time.Until(forward) > 15*time.Second {
		t.Fatal("invalid probe deadline")
	}
	plan, observation := args[3], args[4]
	scope, err := installedLaunchScope(hash([]byte(plan)), plan, observation, forward)
	journalOK(t, err)
	ctx, cancel := context.WithDeadline(t.Context(), forward)
	defer cancel()
	image, control, stage := os.NewFile(3, "image"), os.NewFile(4, "control"), os.NewFile(5, "stage")
	pipes := installedChildPipes{input: os.Stdin, output: os.Stdout}
	if !separateStageFiles(image, control, stage) || !pipes.separate(image, control, stage) {
		t.Fatal("invalid probe descriptors")
	}
	_, err = readInstalledTicket(ctx, pipes.input, scope)
	journalOK(t, err)
	supervisor, err := acceptUpgradeLauncher(ctx, image, control, scope.reviewed, scope.boot)
	journalOK(t, err)
	client, err := newStageClient(ctx, stage, supervisor, scope.reviewed, scope.boot)
	journalOK(t, err)
	_, err = client.exchange(ctx, "probe", 0)
	journalOK(t, err)
	journalOK(t, client.close())
	journalOK(t, supervisor.check(ctx))
	journalOK(t, writeInstalledResponse(ctx, pipes.output, scope, plan, pipeProbeTerminal(t, plan)))
	if args[1] == "wrong_reply" {
		_, err = pipes.output.WriteString("\n")
		journalOK(t, err)
	}
	journalOK(t, supervisor.check(ctx))
	journalOK(t, supervisor.Close())
	journalOK(t, pipes.input.Close())
	journalOK(t, pipes.output.Close())
}

func TestInstalledPipeProbe(t *testing.T) {
	if flag.NArg() == 0 && os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires disposable executable fixture")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	if flag.NArg() != 0 {
		runInstalledPipeProbe(t, flag.Args())
		os.Exit(0) // keep the test runner's PASS line off the response pipe
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	stamp, err := upgradeLauncherStamp(binary)
	journalOK(t, err)
	for _, name := range []string{"success", "wrong_reply"} {
		t.Run(name, func(t *testing.T) {
			reviewed, plan, observation, _ := launchScopeBootFixture(t, false, boot)
			forward := time.Now().UTC().Add(15 * time.Second)
			scope, err := installedLaunchScope(reviewed, plan, observation, forward)
			journalOK(t, err)
			owner, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			grant := &upgradeLaunchGrant{scope: scope, lost: make(chan struct{}), check: func(ctx context.Context) error {
				return ctx.Err()
			}}
			life, err := newInstalledLifetime(owner, scope, grant)
			journalOK(t, err)
			defer func() { journalOK(t, life.Close()) }()
			served := false
			serve := func(ctx context.Context, peer installedStagePeer) error {
				defer peer.socket.Close()
				if peer.lifetime != life || !life.acceptsObservation(ctx, reviewed, plan, observation) {
					return ErrRecoveryRequired
				}
				err := serveStageProbe(ctx, peer.socket, peer.pid, stamp, reviewed, boot)
				served = err == nil
				return err
			}
			args := []string{"-test.run=^TestInstalledPipeProbe$", "--", "pipe-child", name, forward.Format(time.RFC3339Nano), plan, observation}
			raw, err := life.exchangeChild(binary, args, scope.ticket(), serve)
			journalOK(t, err)
			if !served {
				t.Fatal("child did not complete the supervised probe")
			}
			want := pipeProbeTerminal(t, plan)
			got, err := scope.response(plan, raw)
			if name == "wrong_reply" {
				if raw != string(upgradeJSON(t, want))+"\n" || err != ErrRecoveryRequired || got != (upgradegrant.Terminal{}) {
					t.Fatal("launcher failed to reject the extra byte")
				}
			} else if err != nil || got != want {
				t.Fatal("launcher did not accept the exact terminal", err)
			}
			journalOK(t, life.intact(life.forward))
		})
	}
}
