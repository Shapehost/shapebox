package serviceinstall

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Keep real procfs, pidfds and peer credentials. Only the disposable tmpfs
// roots below may contain synthetic DATA, inputs and service files.
func TestInstalledStageTransport(t *testing.T) {
	var name string
	if args := flag.Args(); len(args) == 2 && args[0] == "stage-transport-child" {
		name = args[1]
	}
	const checked = "checked interrupted stage transport "
	if name == "" && os.Getenv("SHAPEBOX_TEST_STAGE_TRANSPORT") != "1" {
		t.Skip("requires isolated stage transport container")
	}
	var fs unix.Statfs_t
	if os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 || unix.Statfs("/", &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		t.Fatal("expected root under init with read-only root filesystem")
	}
	for _, path := range []string{"/tmp", "/opt", TeardownUnitDir, configRoot} {
		if unix.Statfs(path, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
			t.Fatal("expected disposable mount", path)
		}
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	if name == testPublishCommand || name == testReadCommand {
		runTestPin(t, name == testPublishCommand)
		return
	}
	if name == writerWireCommand {
		runWriterWireChild(t, boot)
		return
	}
	if name == writerIntentChildCommand {
		runWriterComparisonChild(t, boot)
		return
	}
	if strings.HasPrefix(name, "signed_") {
		runStageBridgeChild(t, boot, name)
		fmt.Println(checked + name)
		return
	}
	reviewed := hash([]byte("transport plan"))
	if name != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		image, control, stage := os.NewFile(3, "image"), os.NewFile(4, "supervisor"), os.NewFile(5, "stage")
		if !separateStageFiles(image, control, stage) {
			t.Fatal("aliased stage descriptors")
		}
		supervisor, err := acceptUpgradeLauncher(ctx, image, control, reviewed, boot)
		journalOK(t, err)
		client, err := newStageClient(ctx, stage, supervisor, reviewed, boot)
		journalOK(t, err)
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, (128<<10)+1))
		journalOK(t, err)
		var checks int
		client.local = transportObserver(t, ctx, raw, reviewed, boot, name, &checks, nil)
		digest := client.local.readySource.Load().digest
		if name == "overlap" {
			// Reenter while the first reply is being confirmed locally.
			// This forces TryLock refusal without a scheduling race.
			guard := client.local.protected
			client.local.protected = func(step context.Context, stopped bool) error {
				if err := guard(step, stopped); err != nil {
					return err
				}
				if client.begin(step, digest) != ErrRecoveryRequired || !client.failed.Load() {
					t.Fatal("overlapping begin was not refused")
				}
				return nil
			}
		}
		err = client.begin(ctx, digest)
		switch name {
		case "success":
			if err != nil || checks != 1 || !client.local.pending(reviewed) || client.failed.Load() {
				t.Fatal("missing authenticated begin")
			}
		case "overlap":
			if err != ErrRecoveryRequired || checks != 1 || client.seq != 1 || !client.failed.Load() || !client.local.pending(reviewed) {
				t.Fatal("expected overlap to invalidate the first acknowledgement after local confirmation")
			}
		case "source_mismatch", "node_restarted":
			// A refused or lost transport reply alone cannot trip the mirror.
			if err != ErrRecoveryRequired || checks != 0 || !client.failed.Load() || !client.local.failed.Load() {
				t.Fatal("expected the local observer to refuse the source digest")
			}
		default:
			t.Fatal("unknown child mode")
		}
		if client.close() != ErrRecoveryRequired {
			t.Fatal("begin alone completed the stage protocol")
		}
		journalOK(t, supervisor.check(ctx))
		journalOK(t, supervisor.Close())
		fmt.Println(checked + name)
		return
	}
	for _, name := range []string{
		"signed_intent", "signed_invalid", "signed_trust", "signed_source_drift", "signed_parent_loss", "signed_mirror_loss", "signed_replaced_plan", "signed_replaced_backup",
		"signed_staged", "signed_stage_sync_failure", "signed_stage_parent_loss", "signed_reservation_reply_loss",
	} {
		t.Run(name, func(t *testing.T) {
			checkStageBridge(t, boot, name, checked+name+"\nPASS\n")
		})
	}
	for _, name := range []string{"success", "source_mismatch", "node_restarted", "overlap"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			data, err := os.MkdirTemp("/tmp", "transport-")
			journalOK(t, err)
			t.Cleanup(func() { journalOK(t, os.RemoveAll(data)) })
			journalOK(t, os.Mkdir(data+"/service-agent", 0700))
			journalOK(t, os.Chown(data+"/service-agent", int(UID), int(GID)))
			var st unix.Stat_t
			journalOK(t, unix.Stat(data, &st))
			e := newUpgradeFixture(t).e
			e.Generation.BootID, e.Host.BootID = boot, boot
			e.Host.DataDir, e.Installed.Config.Installer.DataDir = data, data
			e.Host.DataDevice, e.Host.DataInode = uint64(st.Dev), st.Ino
			e.Installed.Snapshot = e.Host
			e.Installed.Digest = planHash(e.Installed)
			raw := upgradeJSON(t, e)
			var checks int
			peer := transportObserver(t, ctx, raw, reviewed, boot, "success", &checks, nil)
			binary, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer binary.Close()
			image, err := upgradeLauncherStamp(binary)
			journalOK(t, err)
			forward := time.Now().Add(20 * time.Second)
			scope := upgradeLaunchScope{forward: forward, until: forward.Add(upgradeCleanupGrace), reviewed: reviewed, boot: boot}
			grant := newUpgradeLaunchGrant(scope, make(chan struct{}), func(step context.Context) error { return step.Err() })
			life, err := newInstalledLifetime(ctx, scope, grant)
			journalOK(t, err)
			defer life.Close()
			serve := func(step context.Context, child installedStagePeer) error {
				defer child.socket.Close()
				return peer.serveStages(step, child.socket, child.pid, image, nil)
			}
			args := []string{"-test.run=^TestInstalledStageTransport$", "--", "stage-transport-child", name}
			confirmed, err := life.runChild(binary, args, raw, serve, checked+name+"\nPASS\n")
			if !confirmed || life.intact(life.forward) != nil {
				t.Fatal("missing clean child exit under continuing supervision")
			}
			if err != ErrRecoveryRequired || checks != 1 || !peer.failed.Load() || peer.retired.Load() || ctx.Err() != nil {
				t.Fatal("interrupted begin was not rejected by the supervisor")
			}
			select {
			case <-peer.done:
			default:
				t.Fatal("interrupted transport left readers waiting")
			}
			if got, err := peer.wait(ctx, reviewed); err != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
				t.Fatal("interrupted transport released rollback evidence")
			}
		})
	}
	t.Run("signed_supervisor_exit", func(t *testing.T) { checkStagedSupervisorExit(t, boot, checked, "signed_supervisor_exit") })
	// The separate owner drill requires a private disk-backed /root.
	if os.Getenv("SHAPEBOX_TEST_STAGE_OWNER") == "1" {
		if os.Getenv("SHAPEBOX_TEST_WRITER_JOURNAL") == "1" {
			t.Run("signed_writer_journal", func(t *testing.T) { checkWriterWire(t, boot, "write") })
			t.Run("signed_writer_journal_cancel", func(t *testing.T) { checkWriterWire(t, boot, "cancel") })
			for _, mode := range []string{"claim_cancel", "claim_loss", "claim_peer", "claim_signature", "claim_probe"} {
				t.Run("signed_writer_journal_"+mode, func(t *testing.T) { checkWriterWire(t, boot, mode) })
			}
		}
		for _, mode := range []string{"writer_process_ok", "writer_process_drift", "writer_process_loss"} {
			t.Run(mode, func(t *testing.T) { checkWriterComparison(t, boot, mode) })
		}
		for _, mode := range []string{"signed_owner_exit", "signed_owner_rollback", "signed_owner_unverified"} {
			t.Run(mode, func(t *testing.T) { checkStagedSupervisorExit(t, boot, checked, mode) })
		}
	}
}

func transportObserver(t *testing.T, ctx context.Context, raw []byte, reviewed, boot, mode string, checks *int, input *installedObservationInput) *stageObserver {
	t.Helper()
	var e upgradePlanEvidence
	if len(raw) > 128<<10 || decode(raw, &e) != nil || e.Generation.BootID != boot {
		t.Fatal("invalid transport fixture")
	}
	open := func(path string) *os.File {
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { f.Close() })
		return f
	}
	state := restoredObserverState{open(e.Host.DataDir), open(e.Host.DataDir + "/service-agent")}
	roots := observationRoots{open("/opt"), open(TeardownUnitDir), open(configRoot)}
	guard := func(step context.Context, stopped bool) error {
		if stopped || step.Value(stagePeerKey{}) == nil || !stagePeerLive(step) {
			t.Fatal("missing live stage peer")
		}
		*checks++
		return nil
	}
	var initial upgradeInitialInstall
	trust := hash([]byte("transport trust"))
	if input != nil {
		initial = input.catalog.Initial
		trust = input.trustDigest(e.Installed.NodeCA.SHA256)
	}
	o, err := newInstalledStageObserver(state, reviewed, string(raw), guard, roots, initial)
	journalOK(t, err)
	source := testStageSource()
	source.installation, source.reviewed = e.Installed.Digest, reviewed
	source.generation, source.boot = e.Generation.SHA256(), boot
	source.capacity, source.process.digest = e.Installed.Config.Runtime.Capacity, e.Installed.Agent.SHA256
	if stagesBridgeRelease(mode) {
		// The processes are simulated, but both observers independently
		// bind the actual installed fixture inode into the begin exchange.
		next, ok := upgradedPlan(e.Installed, e.Manifest)
		if !ok {
			t.Fatal("invalid fixture target")
		}
		pins, err := upgradeDestination(ctx, roots.opt, e.Installed, next.Agent.SHA256, true)
		journalOK(t, err)
		source.process.executable = pins.installed[1]
	}
	u := stageUnitsFixture()
	u.bootID = boot
	u.process = source.process
	u.cgroupDevice, u.cgroupInode = e.Generation.CgroupDevice, e.Generation.CgroupInode
	source.captured = u.node.changed + 1
	u.helper.MainPID, source.invocation = source.process.pid, u.helper.invocation
	if e.Installed.Forwarding == nil {
		u.forwarding = upgradeUnitObservation{}
	}
	u.nodeProcess.digest, u.nodeProcess.executable = u.process.digest, u.process.executable
	switch mode {
	case "source_mismatch":
		source.process.start++
		u.process = source.process
	case "node_restarted":
		u.nodeProcess.start++
	}
	source.units = u.stageUnitsDigest()
	journalOK(t, o.sourceReady(ctx, source, func(step context.Context) error {
		return o.bindSource(step, source, trust, stagePeerLive)
	}))
	return o
}
