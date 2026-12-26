package serviceinstall

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Keep real procfs, pidfds and peer credentials. The only writable state
// this test creates is synthetic DATA under a disposable tmpfs.
func TestInstalledStageTransport(t *testing.T) {
	const child = "SHAPEBOX_TEST_STAGE_TRANSPORT_CHILD"
	const checked = "checked interrupted stage transport "
	if os.Getenv("SHAPEBOX_TEST_STAGE_TRANSPORT") != "1" {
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
	reviewed := hash([]byte("transport plan"))
	if name := os.Getenv(child); name != "" {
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
		client.local = transportObserver(t, ctx, raw, reviewed, boot, name, &checks)
		err = client.begin(ctx, client.local.readySource.Load().digest)
		switch name {
		case "success":
			if err != nil || checks != 1 || !client.local.pending(reviewed) || client.failed.Load() {
				t.Fatal("missing authenticated begin")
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
	for _, name := range []string{"success", "source_mismatch", "node_restarted"} {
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
			peer := transportObserver(t, ctx, raw, reviewed, boot, "success", &checks)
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
			cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "-test.run=^TestInstalledStageTransport$")
			cmd.Dir = "/"
			cmd.Env = []string{"SHAPEBOX_TEST_STAGE_TRANSPORT=1", child + "=" + name, "GORACE=atexit_sleep_ms=0"}
			cmd.ExtraFiles = []*os.File{binary, channel, stage}
			cmd.Stdin = bytes.NewReader(raw)
			var log bytes.Buffer
			cmd.Stdout, cmd.Stderr = &log, &log
			journalOK(t, cmd.Start())
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			journalOK(t, channel.Close())
			journalOK(t, stage.Close())
			err = peer.serveStages(ctx, socket, cmd.Process.Pid, image)
			journalOK(t, socket.Close())
			if childErr := cmd.Wait(); childErr != nil || !bytes.Contains(log.Bytes(), []byte(checked+name+"\n")) {
				t.Fatalf("stage child failed: %v\n%s", childErr, log.String())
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
}

func transportObserver(t *testing.T, ctx context.Context, raw []byte, reviewed, boot, mode string, checks *int) *stageObserver {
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
	o, err := newInstalledStageObserver(state, reviewed, string(raw), guard, roots)
	journalOK(t, err)
	source := testStageSource()
	source.installation, source.reviewed = e.Installed.Digest, reviewed
	source.generation, source.boot = e.Generation.SHA256(), boot
	source.capacity, source.process.digest = e.Installed.Config.Runtime.Capacity, e.Installed.Agent.SHA256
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
		return o.bindSource(step, source, hash([]byte("transport trust")), stagePeerLive)
	}))
	return o
}
