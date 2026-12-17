//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"golang.org/x/sys/unix"
)

// Test-only counterpart of the host callback in scripts/lab/m3_pending_write.py.
// Only the disposable test owns the manager. Do not export profiles or input.
type writeProbe struct {
	id, hash, boot string
	done           chan guestpty.Result
}

func beginWriteProbe(t *testing.T, ctx context.Context, m *PTYManager, q guestpty.Request) *writeProbe {
	t.Helper()
	q.Data = bytes.Clone(q.Data)
	hash, err := q.SHA256()
	if err != nil || q.Op != "input" {
		t.Fatal("expected a valid input")
	}
	id, err := ptyToken()
	if err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	p := &writeProbe{id, hash, strings.TrimSpace(string(boot)), make(chan guestpty.Result, 1)}
	go pprof.Do(ctx, pprof.Labels("write_id", id), func(ctx context.Context) {
		p.done <- m.Handle(ctx, q)
		close(p.done)
	})
	return p
}

func (p *writeProbe) stack() []byte {
	var profile bytes.Buffer
	if pprof.Lookup("goroutine").WriteTo(&profile, 1) != nil {
		return nil
	}
	label := []byte(`"write_id":"` + p.id + `"`)
	for _, stack := range bytes.Split(profile.Bytes(), []byte("\n\n")) {
		if bytes.Contains(stack, label) && bytes.Contains(stack, []byte("(*PTYManager).Handle")) {
			return stack
		}
	}
	return nil
}

// Each challenge triggers a fresh observation. Look for all frames on
// the same labelled stack, never a different writer in the same process.
func (p *writeProbe) sample(challenge string) map[string]string {
	if b, err := hex.DecodeString(challenge); err != nil || len(b) != 32 || hex.EncodeToString(b) != challenge {
		return nil
	}
	stack := p.stack()
	if !bytes.Contains(stack, []byte("os.(*File).Write")) || !bytes.Contains(stack, []byte("runtime_pollWait")) {
		return nil
	}
	return map[string]string{"challenge": challenge, "guest_boot_id": p.boot, "request_sha256": p.hash,
		"write_id": p.id, "state": "pty_write_pending"}
}

func TestPTYWriteProbe(t *testing.T) {
	probeMode := os.Getenv("SHAPEBOX_TEST_PTY_WRITE_PROBE")
	if probeMode != "1" && probeMode != "pipe" {
		t.Skip("opt in to disposable PTY write observation")
	}
	flags := unix.O_RDWR | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open("/dev/ptmx", flags, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "probe-master")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER, uintptr(flags))
	if errno != 0 {
		t.Fatal(errno)
	}
	slave := os.NewFile(peer, "probe-slave")
	defer slave.Close()
	mode, err := unix.IoctlGetTermios(int(peer), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	mode.Iflag, mode.Oflag, mode.Lflag = 0, 0, 0
	mode.Cc[unix.VMIN], mode.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(int(peer), unix.TCSETS, mode); err != nil {
		t.Fatal(err)
	}
	if err := master.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := master.Write(bytes.Repeat([]byte("p"), 1<<20)); n == 0 || !os.IsTimeout(err) {
		t.Fatal("could not fill raw PTY")
	}
	id := guestpty.Identity{
		SessionID: strings.Repeat("a", 32), OpenID: strings.Repeat("b", 32),
		ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32),
		AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32),
		StartCommandSHA256: strings.Repeat("5", 64), NodeID: "synthetic", NodeGenerationSHA256: strings.Repeat("6", 64),
		AgentEpoch: strings.Repeat("7", 32), MachineGeneration: 1, AssignmentEpoch: 1,
	}
	s := &ptySession{identity: id, spec: ptySpec(), created: time.Now(), timeUsed: time.Now(), master: master,
		lease: strings.Repeat("f", 32), rows: 24, cols: 80}
	m := &PTYManager{epoch: id.AgentEpoch, ctx: t.Context(), sessions: map[string]*ptySession{id.SessionID: s}}
	q := guestpty.Request{Version: 1, Identity: id, Op: "input", WriterLease: s.lease, Sequence: 1, Data: bytes.Repeat([]byte("x"), guestpty.MaxInputBytes)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	hash, err := q.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	write := beginWriteProbe(t, ctx, m, q)
	first, second := strings.Repeat("8", 64), strings.Repeat("9", 64)
	end := time.Now().Add(750 * time.Millisecond)
	for write.sample(first) == nil {
		if time.Now().After(end) {
			t.Fatal("did not observe blocked PTY input")
		}
		time.Sleep(time.Millisecond)
	}
	retry := beginWriteProbe(t, t.Context(), m, q)
	for !bytes.Contains(retry.stack(), []byte("(*Mutex).Lock")) {
		if time.Now().After(end) {
			t.Fatal("did not observe queued exact retry")
		}
		time.Sleep(time.Millisecond)
	}
	if retry.id == write.id || retry.hash != write.hash || retry.sample(second) != nil {
		t.Fatal("credited an identical request behind the blocked writer")
	}
	reply := write.sample(second)
	want := map[string]string{"challenge": second, "guest_boot_id": write.boot, "write_id": write.id, "request_sha256": hash, "state": "pty_write_pending"}
	raw, _ := json.Marshal(reply)
	expected, _ := json.Marshal(want)
	if !bytes.Equal(raw, expected) || write.sample("invalid") != nil {
		t.Fatal("wrong probe binding")
	}
	if probeMode == "pipe" {
		checkProbePipe(t, write.boot, hash, write.id, write.sample)
	}
	if time.Now().After(end) {
		t.Fatal("probe missed the write interval")
	}
	cancel()
	for _, p := range []*writeProbe{write, retry} {
		result := <-p.done
		if result.Status != "unknown" || result.ErrorCode != "outcome_unknown" || result.ValidateFor(q) != nil || p.sample(second) != nil {
			t.Fatal("wrong outcome or stale probe after cancellation")
		}
	}
}
