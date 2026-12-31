//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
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
	t.Run("installed_child_refused", func(t *testing.T) {
		run(t, nil, false, installedUpgradeChildCommand)
	})
	for _, name := range []string{"direct_child", "lost_channel", "wrong_parent", "missing_stage", "aliased_stage", "stage_file"} {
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
				switch name {
				case "missing_stage":
				case "aliased_stage":
					files = append(files, child)
				case "stage_file":
					files = append(files, cli)
				default:
					socket, stage, err := newStageSocketPair()
					journalOK(t, err)
					defer socket.Close()
					defer stage.Close()
					files = append(files, stage)
				}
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

// Only the transport and process credentials are real here. Supply a
// synthetic stopped mirror while checking the live stage socket, then
// detach it before the next packet. No service is dispatched.
func checkStageDispatchPeer(t *testing.T, ctx context.Context, c *stageClient, op, name string, from uint64) bool {
	t.Helper()
	o := &stageObserver{lastTick: from, clock: func() (uint64, error) { return from, nil }}
	o.admissionClosed.Store(true)
	o.journal = &upgradeJournalSnapshot{}
	o.times = make([]time.Time, 7)
	if op == "candidate" {
		o.candidateFrom = from
	} else {
		o.complete, o.helperFrom = true, from
	}
	c.local = o
	defer func() { c.local = nil }()
	want := false
	switch name {
	case "candidate_closed", "boundary_closed":
		journalOK(t, syscall.Shutdown(int(c.socket.Fd()), syscall.SHUT_RDWR))
	case "candidate_late_close":
		o.clock = func() (uint64, error) {
			journalOK(t, syscall.Shutdown(int(c.socket.Fd()), syscall.SHUT_RDWR))
			return from, nil
		}
	case "candidate_elapsed", "boundary_elapsed":
		o.clock = func() (uint64, error) { return from + helperBudgetUsec, nil }
	case "candidate_wrong_phase":
		op = "boundary"
	case "candidate_missing_mirror":
		c.local = nil
	case "candidate_retired":
		o.retire()
	case "candidate_overlap":
		c.mu.Lock()
		defer c.mu.Unlock()
	default:
		want = true
	}
	if c.dispatchLive(ctx, op) != want || c.failed.Load() == want {
		t.Fatal("incorrect supervision after the dispatch boundary", op)
	}
	return want
}

// Exercise credentials on packets sent after exec. The launcher creates
// both sockets, but only the direct child may request a stage observation.
func TestUpgradeStageExec(t *testing.T) {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	const childMode = "SHAPEBOX_TEST_UPGRADE_STAGE_EXEC"
	const stamp = "2026-12-27T00:01:02.123456789Z"
	const boundary = 1234567
	// Drive the two rollback prefixes and the forward terminal over real
	// authenticated sockets. The fixture supplies no installed authority.
	operations := func(name string) []string {
		ops := append([]string{"begin", "plan"}, upgradegrant.CompletedStages()[:6]...)
		if strings.HasPrefix(name, "candidate_") {
			ops = append(ops, "swapped", "candidate", "helper_started")
			if name == "candidate_forward" {
				return append(ops, "forward")
			}
		}
		return append(ops, "rollback_intent", "boundary", "release")
	}
	reviewed := strings.Repeat("ab", 32)
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	if name := os.Getenv(childMode); name != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		binary, channel, stage := os.NewFile(3, "image"), os.NewFile(4, "supervisor"), os.NewFile(5, "stage")
		supervisor, err := acceptUpgradeLauncher(ctx, binary, channel, reviewed, boot)
		journalOK(t, err)
		defer supervisor.Close()
		c, err := newStageClient(ctx, stage, supervisor, reviewed, boot)
		journalOK(t, err)
		defer func() {
			if err := c.close(); (name == "success" || name == "probe" || name == "candidate_forward" || name == "candidate_rollback") && err != nil {
				t.Fatal("stage close", err)
			}
			journalOK(t, ctx.Err())
		}()
		if name == "probe" || name == "probe_to_installer" {
			_, err = c.exchange(ctx, "probe", 0)
			if (err == nil) != (name == "probe") {
				t.Fatal("probe protocol confusion", err)
			}
			return
		}
		if strings.HasPrefix(name, "observer_") {
			// A mismatched digest could make begin fail even with a reply.
			// Require the observer to withhold the source digest entirely.
			if value, err := c.exchange(ctx, "begin", 0); err != ErrRecoveryRequired || value != "" {
				t.Fatal("observer acknowledged an unsafe begin", err)
			}
			return
		}
		if name == "wrong_trust" {
			want := testStageSource().boundDigest("observation", hash([]byte("installer trust")))
			if !validHash(want) || c.begin(ctx, want) != ErrRecoveryRequired || !c.failed.Load() {
				t.Fatal("accepted different observation trust")
			}
			return
		}
		err = c.begin(ctx, hash([]byte("source")))
		if name == "installer_to_probe" || name == "wrong_plan" || name == "wrong_image" || name == "wrong_source" {
			if err != ErrRecoveryRequired {
				t.Fatal("accepted mismatched peer or plan", err)
			}
			return
		}
		journalOK(t, err)
		at, err := c.sample(ctx, "plan")
		if name == "wrong_reply" {
			if err != ErrRecoveryRequired || !at.IsZero() {
				t.Fatal("accepted invalid stage time", err)
			}
			return
		}
		journalOK(t, err)
		if at.Location() != time.UTC || at.Format(time.RFC3339Nano) != stamp {
			t.Fatal("changed stage time")
		}
		for _, op := range operations(name)[2:] {
			switch op {
			case "candidate", "boundary":
				read, want := c.boundary, uint64(boundary)
				if op == "candidate" {
					read, want = c.candidate, boundary-1
				}
				from, err := read(ctx)
				if name == "refused_boundary" || name == "candidate_refused" {
					if err != ErrRecoveryRequired || from != 0 {
						t.Fatal("returned refused dispatch boundary", err)
					}
					return
				}
				if err != nil || from != want {
					t.Fatal("changed dispatch boundary", op, from, err)
				}
				if !checkStageDispatchPeer(t, ctx, c, op, name, from) {
					return
				}
			case "release":
				journalOK(t, c.release(ctx, boundary))
			case "forward":
				_, err := c.exchange(ctx, op, 0)
				journalOK(t, err)
			default:
				if got, err := c.sample(ctx, op); err != nil || got != at {
					t.Fatal("unconfirmed stage", op, got, err)
				}
			}
		}
		return
	}

	for _, name := range []string{
		"success", "candidate_forward", "candidate_rollback", "candidate_refused", "candidate_closed",
		"candidate_late_close", "candidate_elapsed", "candidate_wrong_phase", "candidate_missing_mirror",
		"candidate_retired", "candidate_overlap", "boundary_closed", "boundary_elapsed",
		"probe", "probe_to_installer", "installer_to_probe", "wrong_plan", "wrong_image", "wrong_source",
		"wrong_trust", "refused_boundary", "wrong_reply", "observer_unbound", "observer_dead_guard", "observer_missing_roots",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			binary, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer binary.Close()
			image, err := upgradeLauncherStamp(binary)
			journalOK(t, err)
			parent, channel, err := newUpgradeSupervisor(ctx, reviewed, boot)
			journalOK(t, err)
			defer parent.Close()
			defer channel.Close()
			socket, stage, err := newStageSocketPair()
			journalOK(t, err)
			defer socket.Close()
			defer stage.Close()
			cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "-test.run=^TestUpgradeStageExec$")
			cmd.Env = []string{childMode + "=" + name, "GORACE=atexit_sleep_ms=0"}
			cmd.ExtraFiles = []*os.File{binary, channel, stage}
			cmd.Dir = "/"
			cmd.WaitDelay = time.Second
			var log bytes.Buffer
			cmd.Stdout, cmd.Stderr = &log, &log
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
			journalOK(t, channel.Close())
			journalOK(t, stage.Close())
			ops := operations(name)
			plan, want := reviewed, len(ops)
			switch name {
			case "probe", "probe_to_installer", "installer_to_probe":
				want = 0
			case "wrong_plan":
				plan, want = strings.Repeat("cd", 32), 0
			case "wrong_image":
				image.Ino++
				want = 0
			case "wrong_source", "wrong_trust":
				want = 1
			case "refused_boundary", "candidate_refused", "candidate_closed", "candidate_late_close", "candidate_elapsed",
				"candidate_wrong_phase", "candidate_missing_mirror", "candidate_retired", "candidate_overlap",
				"boundary_closed", "boundary_elapsed":
				want = 10
			case "wrong_reply":
				want = 2
			}
			calls := 0
			handle := func(step context.Context, op string, value uint64) (string, error) {
				if step.Err() != nil || calls >= want || op != ops[calls] {
					t.Fatal("unexpected stage request", calls, op)
				}
				calls++
				if op == "release" && value != boundary || op != "release" && value != 0 {
					t.Fatal("wrong request value", op, value)
				}
				switch op {
				case "begin":
					if name == "wrong_trust" {
						return testStageSource().boundDigest("observation", hash([]byte("supervisor trust"))), nil
					}
					if name == "wrong_source" {
						return hash(nil), nil
					}
					return hash([]byte("source")), nil
				case "plan":
					if name == "wrong_reply" {
						return "not-a-time", nil
					}
					return stamp, nil
				case "candidate":
					if name == "candidate_refused" {
						return "", ErrRecoveryRequired
					}
					return "1234566", nil
				case "boundary":
					if name == "refused_boundary" {
						return "", ErrRecoveryRequired
					}
					return "1234567", nil
				case "release", "forward":
					return "ok", nil
				default:
					return stamp, nil
				}
			}
			if strings.HasPrefix(name, "observer_") {
				want = 0
				o := &stageObserver{
					reviewed: reviewed, done: make(chan struct{}), now: time.Now, clock: nodeHealthUsec,
					protected: func(context.Context, bool) error {
						t.Fatal("accessed installed state before source and root checks")
						return ErrRecoveryRequired
					},
				}
				o.evidence.Generation.BootID = boot
				if name != "observer_unbound" {
					want = 1
					o.readySource.Store(&stageReadiness{digest: hash([]byte("source")), live: func(step context.Context) bool {
						if step.Value(stagePeerKey{}) == nil || !stagePeerLive(step) {
							t.Fatal("missing authenticated child")
						}
						calls++
						return name != "observer_dead_guard"
					}})
				}
				err = o.serveStages(ctx, socket, cmd.Process.Pid, image, nil)
				if err != ErrRecoveryRequired || !o.serving.Load() || !o.failed.Load() || o.retired.Load() {
					t.Fatal("observer did not fail permanently on begin", err)
				}
				select {
				case <-o.done:
				default:
					t.Fatal("observer left rollback readers blocked")
				}
				if got, e := o.wait(ctx, reviewed); e != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
					t.Fatal("refused begin released rollback evidence", e)
				}
			} else if name == "probe" || name == "installer_to_probe" {
				err = serveStageProbe(ctx, socket, cmd.Process.Pid, image, plan, boot)
			} else {
				err = serveStagePackets(ctx, socket, cmd.Process.Pid, image, plan, boot, handle)
			}
			journalOK(t, socket.Close())
			if childErr := cmd.Wait(); childErr != nil {
				t.Fatalf("stage child failed after %d requests (server error %v): %v", calls, err, childErr)
			}
			journalOK(t, ctx.Err())
			if calls != want || (err == nil) != (name == "success" || name == "probe" || name == "candidate_forward" || name == "candidate_rollback") {
				t.Fatal("unexpected stage exchange result", calls, err)
			}
		})
	}
}

func TestInstalledObservationPreflight(t *testing.T) {
	for _, name := range []string{"canceled", "unbounded", "self", "injected", "no_state", "image_alias"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			socket, stage, err := newStageSocketPair()
			journalOK(t, err)
			defer socket.Close()
			defer stage.Close()
			binary, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer binary.Close()
			peer := installedStagePeer{socket: socket, binary: binary, pid: os.Getpid() + 1}
			input := installedObservationInput{}
			switch name {
			case "canceled":
				cancel()
			case "unbounded":
				ctx = context.Background()
			case "self":
				peer.pid = os.Getpid()
			case "injected":
				input.stages = &stageObserver{}
			case "image_alias":
				peer.socket = binary
			}
			err = serveInstalledObservations(ctx, peer, hash(nil), "{}", "{}", input, func(context.Context, bool) error {
				t.Fatal("guard before admission")
				return ErrRecoveryRequired
			}, UpgradeListener{}, func(context.Context) error {
				t.Fatal("dispatch before admission")
				return ErrRecoveryRequired
			})
			if err != ErrRecoveryRequired || (socket.Fd() == ^uintptr(0)) != (name != "image_alias") {
				t.Fatal("incorrect stage endpoint ownership", err)
			}
			if _, err := binary.Stat(); err != nil {
				t.Fatal("lost launcher image", err)
			}
			if _, err := stage.Stat(); err != nil {
				t.Fatal("closed installer endpoint", err)
			}
		})
	}
}
