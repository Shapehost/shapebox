package serviceinstall

import (
	"context"
	"flag"
	"io"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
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

// The injected identities and refusing owner are local to the test process.
// The real adapter must never reach an issuer, DATA or a service operation.
func runInstalledAdmissionProbe(t *testing.T, ctx context.Context, name string, scope upgradeLaunchScope, plan, observation string) {
	t.Helper()
	c, probe := installedAdmissionFixture(t, name, scope, plan, observation)
	args := []string{installedUpgradeChildCommand}
	wantReads, wantChecks, consumed := 0, 0, true
	reused := -1
	switch name {
	case "owner_refused":
		wantReads, wantChecks = 1, 1
	case "shared_peer":
		wantReads = 1
	case "ticket_suffix", "bare_scope", "other_trust", "other_issuer", "other_enrollment", "ca_drift", "missing_ca",
		"unrelated_enrollment", "history_drift", "writer_drift", "channel_drift", "missing_pin", "preloaded_trust":
		// The parent or the synthetic provisioning fixture supplied a mismatch.
	case "bad_control":
		journalOK(t, unix.SetsockoptInt(4, unix.SOL_SOCKET, unix.SO_PASSCRED, 0))
	case "wrong_stage_peer":
		peer, stage, err := newStageSocketPair()
		journalOK(t, err)
		defer peer.Close()
		defer stage.Close()
		journalOK(t, unix.Dup3(int(stage.Fd()), 5, 0))
	case "closed_stage":
		journalOK(t, unix.Shutdown(5, unix.SHUT_RD))
	case "stage_lost_during_signer", "stage_lost_during_owner":
		fd, err := unix.FcntlInt(5, unix.F_DUPFD_CLOEXEC, 6)
		journalOK(t, err)
		defer unix.Close(fd)
		drop := func() { journalOK(t, unix.Shutdown(fd, unix.SHUT_RDWR)) }
		wantReads = 1
		if name == "stage_lost_during_signer" {
			probe.onRead = drop
		} else {
			c.attempt.exclusive = func(context.Context) error {
				probe.checks++
				drop()
				return nil
			}
			wantChecks = 1
		}
	case "reused_slot", "reused_input":
		reused = 5
		if name == "reused_input" {
			reused = 0
		}
		unix.CloseOnExec(reused)
		consumed = false
	case "extra_argument":
		args = append(args, "extra")
		consumed = false
	case "environment":
		t.Setenv("UNEXPECTED", "present")
		consumed = false
	default:
		t.Fatal("unknown admission probe")
	}
	if err := c.runInherited(ctx, args); err != ErrRecoveryRequired || ctx.Err() != nil ||
		probe.reads != wantReads || probe.checks != wantChecks || c.used.Load() != consumed {
		t.Fatal("unexpected authenticated admission boundary", err, probe.reads, probe.checks, c.used.Load())
	}
	if reused >= 0 {
		var st unix.Stat_t
		journalOK(t, unix.Fstat(reused, &st))
	}
	for _, pin := range probe.pins {
		_, err := pin.Stat()
		journalOK(t, err)
	}
}

// Only the test binary receives the public synthetic fixture in argv.
func runInstalledPipeProbe(t *testing.T, args []string) {
	t.Helper()
	if len(args) != 5 || args[0] != "pipe-child" || len(os.Environ()) != 0 {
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
	if args[1] != "success" && args[1] != "wrong_reply" {
		runInstalledAdmissionProbe(t, ctx, args[1], scope, plan, observation)
		return
	}
	image, control, stage := os.NewFile(3, "image"), os.NewFile(4, "control"), os.NewFile(5, "stage")
	pipes := installedChildPipes{input: os.Stdin, output: os.Stdout}
	if !separateStageFiles(image, control, stage) || !pipes.separate(image, control, stage) {
		t.Fatal("invalid probe descriptors")
	}
	trust := admissionInputFixture(t, scope, plan).trustDigest(hash([]byte(admissionFixtureCA)))
	_, err = readInstalledTicket(ctx, pipes.input, scope, trust)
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
	for _, name := range []string{"success", "wrong_reply", "owner_refused", "shared_peer", "unrelated_enrollment",
		"ticket_suffix", "bare_scope", "other_trust", "other_issuer", "other_enrollment", "ca_drift", "missing_ca",
		"history_drift", "writer_drift", "channel_drift", "missing_pin", "preloaded_trust", "bad_control", "wrong_stage_peer",
		"closed_stage", "stage_lost_during_signer", "stage_lost_during_owner", "reused_slot", "reused_input",
		"extra_argument", "environment"} {
		t.Run(name, func(t *testing.T) {
			reviewed, plan, observation, _ := launchScopeBootFixture(t, false, boot)
			forward := time.Now().UTC().Add(15 * time.Second)
			scope, err := installedLaunchScope(reviewed, plan, observation, forward)
			journalOK(t, err)
			owner, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			grant := newUpgradeLaunchGrant(scope, make(chan struct{}), func(ctx context.Context) error {
				return ctx.Err()
			})
			_, listener := witnessExchangeFixture(t)
			parent, err := newInstalledParent(owner, scope, grant, observation, admissionInputFixture(t, scope, plan), listener)
			journalOK(t, err)
			life := parent.life
			defer func() { journalOK(t, life.Close()) }()
			served := false
			refusal := name != "success" && name != "wrong_reply"
			serve := func(ctx context.Context, peer installedStagePeer) error {
				defer peer.socket.Close()
				if peer.lifetime != life || !life.acceptsObservation(ctx, reviewed, plan, observation) {
					return ErrRecoveryRequired
				}
				if refusal {
					// The refusing child closes the stage socket without claiming a stage.
					raw, err := io.ReadAll(io.LimitReader(peer.socket, 1))
					if err != nil || len(raw) != 0 || ctx.Err() != nil {
						return ErrRecoveryRequired
					}
					served = true
					return nil
				}
				err := serveStageProbe(ctx, peer.socket, peer.pid, stamp, reviewed, boot)
				served = err == nil
				return err
			}
			args := []string{"-test.run=^TestInstalledPipeProbe$", "--", "pipe-child", name, forward.Format(time.RFC3339Nano), plan, observation}
			ticket := scope.admissionTicket(parent.trust)
			switch name {
			case "bare_scope":
				ticket = scope.ticket()
			case "other_trust":
				ticket = scope.admissionTicket(hash(nil))
			case "ticket_suffix":
				ticket = append(ticket, '\n')
			}
			raw, err := life.exchangeChild(binary, args, ticket, serve)
			journalOK(t, err)
			if !served {
				t.Fatal("child did not complete the supervised probe")
			}
			if refusal {
				if raw != "" {
					t.Fatal("refusal emitted a response")
				}
				journalOK(t, life.intact(life.forward))
				return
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
