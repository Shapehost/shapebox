package serviceinstall

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run only in the disposable root probe job. The parent owns cleanup and
// never changes its root. Only the re-executed child uses installed names.
func TestInstalledStageBegin(t *testing.T) {
	const child = "SHAPEBOX_TEST_STAGE_BEGIN"
	const sentinel = "checked installed stage begin "
	if os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires disposable Linux root probe")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires root ownership")
	}
	if name := os.Getenv(child); name != "" {
		root, err := os.MkdirTemp(".", "isolated-")
		journalOK(t, err)
		journalOK(t, os.Chdir(root))
		journalOK(t, unix.Chroot("."))
		journalOK(t, os.Chdir("/"))
		checkInstalledStageBegin(t, name)
		fmt.Println(sentinel + name)
		return
	}
	binary, err := os.Executable()
	journalOK(t, err)
	for _, name := range []string{"success", "mismatched_digest", "marker", "replaced_root", "source_lost", "peer_lost", "late_marker"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestInstalledStageBegin$")
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"SHAPEBOX_TEST_NODE_PROBE=1", child + "=" + name}
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte(sentinel+name+"\n")) {
				t.Fatalf("stage child failed: %v\n%s", err, out)
			}
		})
	}
}

func checkInstalledStageBegin(t *testing.T, name string) {
	const data = "/data"
	const agent = data + "/service-agent"
	for _, dir := range []string{"/opt", TeardownUnitDir, configRoot, agent} {
		journalOK(t, os.MkdirAll(dir, 0700))
	}
	journalOK(t, os.Chown(agent, int(UID), int(GID)))
	var st unix.Stat_t
	journalOK(t, unix.Stat(data, &st))
	e := newUpgradeFixture(t).e
	e.Host.DataDir, e.Installed.Config.Installer.DataDir = data, data
	e.Host.DataDevice, e.Host.DataInode = uint64(st.Dev), st.Ino
	e.Installed.Snapshot = e.Host
	e.Installed.Digest = planHash(e.Installed)
	raw := string(upgradeJSON(t, e))
	source := restoredFleetSource{
		units: hash([]byte("units")), installation: e.Installed.Digest, reviewed: hash([]byte("plan")),
		generation: e.Generation.SHA256(), boot: e.Generation.BootID,
		capacity: e.Installed.Config.Runtime.Capacity,
		process: upgradeHelperProcess{
			pid: 42, start: 17, digest: e.Installed.Agent.SHA256,
			executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3},
		},
		invocation: strings.Repeat("a", 32), captured: 97,
	}
	open := func(path string) *os.File {
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { f.Close() })
		return f
	}
	ctx := t.Context()
	var localChecks, peerChecks int
	addMarker := func() {
		marker := agent + "/" + upgradeReportMarkerName
		journalOK(t, os.WriteFile(marker, []byte("pending"), 0600))
		journalOK(t, os.Chown(marker, int(UID), int(GID)))
	}
	bind := func(trust string, checks *int) *stageObserver {
		state := restoredObserverState{data: open(data), agent: open(agent)}
		roots := observationRoots{opt: open("/opt"), units: open(TeardownUnitDir), config: open(configRoot)}
		guard := func(_ context.Context, stopped bool) error {
			if stopped {
				t.Fatal("begin required a stopped agent")
			}
			*checks++
			return nil
		}
		o, err := newInstalledStageObserver(state, source.reviewed, raw, guard, roots, upgradeInitialInstall{})
		journalOK(t, err)
		sample := source
		source.captured++
		journalOK(t, o.sourceReady(ctx, sample, func(step context.Context) error {
			return o.bindSource(step, sample, trust, func(context.Context) bool {
				if *checks == 0 {
					return true
				}
				if name == "late_marker" {
					addMarker()
				}
				return name != "source_lost"
			})
		}))
		return o
	}
	trust := hash([]byte("shared trust"))
	local := bind(trust, &localChecks)
	switch name {
	case "success", "marker", "source_lost", "peer_lost", "late_marker":
	case "mismatched_digest":
		trust = hash([]byte("other trust"))
	case "replaced_root":
		// The peer will pin the new directory. The local observer still
		// holds the old one and must refuse the otherwise matching reply.
		journalOK(t, os.Rename(configRoot, configRoot+".old"))
		journalOK(t, os.Mkdir(configRoot, 0700))
	default:
		t.Fatal("unknown fixture")
	}
	peer := bind(trust, &peerChecks)
	step := func(checks *int) context.Context {
		return context.WithValue(ctx, stagePeerKey{}, func() bool {
			return name != "peer_lost" || *checks == 0
		})
	}
	late := name == "source_lost" || name == "peer_lost" || name == "late_marker"
	if peer.beginStages(step(&peerChecks)) == late || peerChecks != 1 {
		t.Fatal("unexpected independent observer decision")
	}
	if name == "late_marker" {
		journalOK(t, os.Remove(agent+"/"+upgradeReportMarkerName))
	}
	reply := peer.readySource.Load().digest
	if (reply == local.readySource.Load().digest) != (name != "mismatched_digest") {
		t.Fatal("incorrect source agreement")
	}
	if name == "marker" {
		addMarker()
	}
	got := local.confirmPacket(step(&localChecks), "begin", 0, reply)
	wantChecks := 0
	if name == "success" || name == "marker" || late {
		wantChecks = 1
	}
	if got != (name == "success") || localChecks != wantChecks {
		t.Fatalf("begin accepted=%t guard calls=%d", got, localChecks)
	}
}
