package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const terminalExitChild = "SHAPEBOX_TEST_TERMINAL_EXIT"

type terminalExitEvidence struct {
	Data                            string
	Pending, Terminal, Ack, Receipt []byte
}

// The same process must sync the receipt and publish the terminal marker.
// Keep all of its fixture directories under the supervisor's temporary root.
func TestUpgradeTerminalProcessDeath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create agent-owned state")
	}
	if boundary := os.Getenv(terminalExitChild); boundary != "" {
		runTerminalExitWriter(t, boundary)
		return
	}
	for _, boundary := range []string{
		"receipt_sync", "written", "file_sync", "stage_sync",
		"exchanged", "exchange_state_sync", "exchange_stage_sync",
		"retired", "retire_state_sync", "retire_stage_sync", "cleaned", "cleanup_sync",
	} {
		t.Run(boundary, func(t *testing.T) {
			killTerminalWriter(t, boundary)
		})
	}
}

func killTerminalWriter(t *testing.T, boundary string) {
	t.Helper()
	root := t.TempDir()
	exe, err := os.Executable()
	journalOK(t, err)
	ready, signal, err := os.Pipe()
	journalOK(t, err)
	defer ready.Close()
	defer signal.Close()
	block, release, err := os.Pipe()
	journalOK(t, err)
	defer block.Close()
	defer release.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeTerminalProcessDeath$")
	cmd.Env = []string{terminalExitChild + "=" + boundary, "TMPDIR=" + root}
	cmd.ExtraFiles = []*os.File{signal, block}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	journalOK(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	journalOK(t, signal.Close())
	journalOK(t, block.Close())
	var ev terminalExitEvidence
	journalOK(t, json.NewDecoder(io.LimitReader(ready, 128<<10)).Decode(&ev))
	if !filepath.IsLocal(ev.Data) || ev.Data == "." || filepath.Clean(ev.Data) != ev.Data {
		t.Fatal("invalid fixture DATA path")
	}
	parent, err := os.Open(root)
	journalOK(t, err)
	defer parent.Close()
	fd, err := interruptedOpen(int(parent.Fd()), ev.Data, unix.O_DIRECTORY)
	journalOK(t, err)
	dir := os.NewFile(uintptr(fd), filepath.Join(root, ev.Data))
	defer dir.Close()
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
		t.Fatal("child did not retain exclusive DATA lock")
	}
	journalOK(t, cmd.Process.Kill())
	err = cmd.Wait()
	if exit, ok := err.(*exec.ExitError); !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected writer exit: %v, context %v", err, ctx.Err())
	}
	data, err := lockData(dir.Name())
	journalOK(t, err)
	defer data.Close()
	before, err := dir.Stat()
	journalOK(t, err)
	after, err := data.Stat()
	journalOK(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("DATA replaced after writer death")
	}
	checkTerminalExit(t, data, ev, boundary)
}

func runTerminalExitWriter(t *testing.T, boundary string) {
	t.Helper()
	ready := os.NewFile(3, "ready")
	wait := os.NewFile(4, "wait")
	for _, pipe := range []*os.File{ready, wait} {
		info, err := pipe.Stat()
		journalOK(t, err)
		if info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatal("expected supervisor pipes")
		}
		defer pipe.Close()
	}
	r, e := completionFixture(t)
	rel, err := filepath.Rel(os.TempDir(), r.data.Name())
	journalOK(t, err)
	dir, err := os.Open(filepath.Join(r.data.Name(), terminalStageName))
	journalOK(t, err)
	defer dir.Close()
	stage, err := pinTerminalStage(r.data, dir)
	journalOK(t, err)
	ev := terminalExitEvidence{Data: rel, Pending: bytes.Clone(r.marker.raw)}
	pair, ok := upgradegrant.ParsePending(ev.Pending)
	if !ok {
		t.Fatal("invalid pending marker")
	}
	ack := upgradegrant.HeartbeatAck{Version: 1, Node: e.proof.NodeID, Invocation: strings.Repeat("a", 32), Sequence: 17, Generation: e.generation, Pending: pair}
	ev.Ack = upgradeJSON(t, ack)
	state := r.marker.state.Name()
	path := filepath.Join(state, nodeHealthAckName)
	journalOK(t, exclusive(path, ev.Ack, 0400))
	journalOK(t, os.Chown(path, int(UID), int(GID)))
	var st unix.Stat_t
	journalOK(t, unix.Lstat(path, &st))
	pub := upgradegrant.Publication{Ack: ack, Device: uint64(st.Dev), Inode: st.Ino, ChangedSec: int64(st.Ctim.Sec), ChangedNsec: int64(st.Ctim.Nsec), Size: st.Size}
	check := func(ctx context.Context) error { return r.verify(ctx) }
	terminal, err := r.complete(t.Context(), e, pub, check, (*os.File).Sync)
	journalOK(t, err)
	ev.Terminal = upgradeJSON(t, terminal)
	ev.Receipt = []byte(r.journal.records[r.attempt]["receipt.json"])
	pause := func(at string) {
		if at != boundary {
			return
		}
		_, err := lockedUpgradeDataStamp(r.data)
		journalOK(t, err)
		journalOK(t, json.NewEncoder(ready).Encode(ev))
		var b [1]byte
		_, err = wait.Read(b[:])
		t.Fatalf("supervisor released writer at %s (%v)", boundary, err)
	}
	pause("receipt_sync")
	steps := []struct{ path, before, after string }{
		{filepath.Join(dir.Name(), "marker"), "written", "file_sync"},
		{dir.Name(), "", "stage_sync"},
		{state, "exchanged", "exchange_state_sync"},
		{dir.Name(), "", "exchange_stage_sync"},
		{state, "retired", "retire_state_sync"},
		{dir.Name(), "", "retire_stage_sync"},
		{dir.Name(), "cleaned", "cleanup_sync"},
	}
	syncFile := func(f *os.File) error {
		if len(steps) == 0 || f.Name() != steps[0].path {
			t.Fatal("unexpected terminal sync order")
		}
		step := steps[0]
		steps = steps[1:]
		pause(step.before)
		journalOK(t, f.Sync())
		pause(step.after)
		return nil
	}
	err = r.publishTerminal(t.Context(), stage, pub, terminal, check, syncFile)
	t.Fatalf("terminal publication returned before process death (%v)", err)
}
