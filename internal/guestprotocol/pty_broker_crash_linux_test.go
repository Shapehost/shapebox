//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"golang.org/x/sys/unix"
)

// SHAPEBOX_TEST_PTY_BROKER_CRASH=1 runs this disposable BRW-25 drill.
// The broker, relay protocol and PTYManager write/replay paths are real.
// The node bridge is synthetic. Use "pty" for a private Linux PTY instead
// of the anonymous pipe. Neither case starts a shell or guest or qualifies
// an installed gateway restart.
func TestPTYBrokerCrashDuringBlockedWrite(t *testing.T) {
	switch os.Getenv("SHAPEBOX_TEST_PTY_BROKER_CRASH") {
	case "child":
		servePTYCrashBroker(t)
		return
	case "1", "pty":
	default:
		t.Skip("opt in to disposable terminal broker crash")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	if os.Getenv("SHAPEBOX_TEST_PTY_BROKER_CRASH") == "pty" {
		crashWithRawPTY(t, ctx)
		return
	}

	// Fill exactly one anonymous pipe. Nothing can read it until after
	// the manager has recorded the outcome of the first call.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	size, err := unix.FcntlInt(reader.Fd(), unix.F_SETPIPE_SZ, 4096)
	if err != nil {
		t.Fatal(err)
	}
	padding := make([]byte, size)
	if _, err := writer.Write(padding); err != nil {
		t.Fatal(err)
	}
	runPTYCrash(t, ctx, writer, func() {
		if _, err := io.ReadFull(reader, padding); err != nil || !bytes.Equal(padding, make([]byte, size)) {
			t.Fatal("bad pipe contents", err)
		}
	}, false)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := reader.Read(padding); n != 0 || err != io.EOF {
		t.Fatal("input repeated on a writable terminal", n, err)
	}
}

func runPTYCrash(t *testing.T, ctx context.Context, writer *os.File, drain func(), cancelOnDisconnect bool) {
	t.Helper()
	ident := guestpty.Identity{
		SessionID: strings.Repeat("a", 32), OpenID: strings.Repeat("b", 32),
		ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32),
		AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32),
		StartCommandSHA256: strings.Repeat("5", 64), NodeID: "synthetic",
		NodeGenerationSHA256: strings.Repeat("6", 64), AgentEpoch: strings.Repeat("e", 32),
		MachineGeneration: 1, AssignmentEpoch: 1,
	}
	s := &ptySession{
		identity: ident, spec: ptySpec(), created: time.Now(), timeUsed: time.Now(),
		master: writer, lease: strings.Repeat("f", 32), rows: 24, cols: 80,
	}
	m := &PTYManager{epoch: ident.AgentEpoch, ctx: ctx, sessions: map[string]*ptySession{ident.SessionID: s}}
	input := guestpty.Request{
		Version: 1, Identity: ident, Op: "input", WriterLease: s.lease,
		Sequence: 1, Data: bytes.Repeat([]byte("x"), guestpty.MaxInputBytes),
	}
	config, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var original guestpty.Result
	for attempt := 1; attempt <= 2; attempt++ {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPTYBrokerCrashDuringBlockedWrite$")
		cmd.Env = []string{"SHAPEBOX_TEST_PTY_BROKER_CRASH=child"}
		cmd.Stdin = bytes.NewReader(config)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		dec := json.NewDecoder(stdout)
		var url string
		if err := dec.Decode(&url); err != nil {
			t.Fatal("broker did not start", err)
		}
		conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseNow()
		inspect, err := terminalrelay.ReadRequest(ctx, conn)
		if err != nil || inspect.PTY == nil || inspect.PTY.Op != "inspect" || inspect.PTY.Identity != ident {
			t.Fatal("missing session inspection", err)
		}
		state := m.Handle(ctx, *inspect.PTY)
		if state.Status != "running" || state.NextSequence != uint64(attempt) || state.ValidateFor(*inspect.PTY) != nil {
			t.Fatal("session or sequence changed")
		}
		if err := terminalrelay.WriteResponse(ctx, conn, terminalrelay.Response{Version: 1, ID: inspect.ID, PTY: &state}); err != nil {
			t.Fatal(err)
		}
		call, err := terminalrelay.ReadRequest(ctx, conn)
		if err != nil || !reflect.DeepEqual(call.PTY, &input) {
			t.Fatal("missing exact input", err)
		}
		if attempt == 1 {
			result := make(chan guestpty.Result, 1)
			writeCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			start := time.Now()
			go func() { result <- m.Handle(writeCtx, *call.PTY) }()
			// A queued request or an unanswered frame alone does not establish
			// the write is pending. Require the actual writer in the kernel poll
			// wait on both sides of the confirmed broker process exit.
			awaitBlockedPTYWrite(t, ctx, result)
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if cmd.Wait() == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("broker did not exit by SIGKILL")
			}
			awaitBlockedPTYWrite(t, ctx, result)
			t.Log("PTYManager write blocked before and after broker SIGKILL")
			if cancelOnDisconnect {
				// Model node-side cancellation only after observing relay loss.
				// The separate pipe test lets the manager timeout fire instead.
				_, _, err := conn.Read(ctx)
				if err == nil || ctx.Err() != nil {
					t.Fatal("expected relay disconnect")
				}
				awaitBlockedPTYWrite(t, ctx, result)
				cancel()
			}
			select {
			case original = <-result:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if cancelOnDisconnect && time.Since(start) >= time.Second {
				t.Fatal("cannot distinguish cancellation from manager timeout")
			}
			if original.ValidateFor(input) != nil || original.Status != "unknown" || original.ErrorCode != "outcome_unknown" {
				t.Fatal("wrong interrupted input outcome")
			}
			drain()
			// Reset the expired deadline too. Otherwise a duplicate raw
			// write could fail silently even with room in the pipe.
			if err := writer.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		retry := m.Handle(ctx, *call.PTY)
		if !reflect.DeepEqual(retry, original) {
			t.Fatal("exact retry lost unknown outcome")
		}
		if err := terminalrelay.WriteResponse(ctx, conn, terminalrelay.Response{Version: 1, ID: call.ID, PTY: &retry}); err != nil {
			t.Fatal(err)
		}
		var observed guestpty.Result
		if err := dec.Decode(&observed); err != nil || !reflect.DeepEqual(observed, original) {
			t.Fatal("replacement broker did not receive unknown result", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("replacement broker inspected sequence 2 and received unknown/outcome_unknown on exact retry, checking for duplicate input")
}

func awaitBlockedPTYWrite(t *testing.T, ctx context.Context, result <-chan guestpty.Result) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		for _, stack := range bytes.Split(buf[:n], []byte("\n\n")) {
			if bytes.Contains(stack, []byte("(*PTYManager).Handle(")) &&
				bytes.Contains(stack, []byte("os.(*File).Write(")) &&
				bytes.Contains(stack, []byte("runtime_pollWait(")) {
				return
			}
		}
		select {
		case <-result:
			t.Fatal("write completed outside the required crash window")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
}

// The disposable child runs the production broker with one synthetic node.
// Standard I/O is private to the test process and carries only fixture data.
func servePTYCrashBroker(t *testing.T) {
	var input guestpty.Request
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil || input.Validate() != nil {
		t.Fatal("invalid fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	node := input.Identity.NodeID
	broker := terminalrelay.New(ctx)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if err != nil {
			return
		}
		_ = broker.ServeNode(ctx, node, conn, func(context.Context) error { return nil })
	}))
	defer server.Close()
	defer broker.Close()
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode("ws" + strings.TrimPrefix(server.URL, "http")); err != nil {
		t.Fatal(err)
	}
	for {
		if live, _ := broker.Live(node); live {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []guestpty.Request{{Version: 1, Op: "inspect", Identity: input.Identity}, input} {
		h, err := request.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		id := request.Identity
		grant, err := signer.SignPTY(h, node, id.NodeGenerationSHA256, id.StartOperationID, id.SessionID, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		answer, err := broker.Call(ctx, node, terminalrelay.Request{PTY: &request, Grant: grant})
		if err != nil || answer.PTY == nil {
			t.Fatal("broker call", err)
		}
		if request.Op == "input" {
			if err := enc.Encode(answer.PTY); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A raw slave with no reader gives the master backpressure without starting
// a shell. Only this test owns either end. Keep the slave open across both
// broker processes and prove the same terminal still delivers fresh bytes.
func crashWithRawPTY(t *testing.T, ctx context.Context) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "crash-test-master")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER,
		unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK)
	if errno != 0 {
		t.Fatal(errno)
	}
	slave := os.NewFile(peer, "crash-test-slave")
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
	padding := bytes.Repeat([]byte("p"), 1<<20)
	n, err := master.Write(padding)
	if !os.IsTimeout(err) || n == 0 || n >= len(padding) {
		t.Fatal("failed to fill raw PTY", n, err)
	}

	// Each marker follows every byte already submitted to the master.
	// An ambiguous first write may be partial. A retry must send nothing.
	marker := func() {
		t.Helper()
		if err := master.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := master.Write([]byte("!")); err != nil {
			t.Fatal(err)
		}
	}
	runPTYCrash(t, ctx, master, func() {
		if err := slave.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(slave, data); err != nil || !bytes.Equal(data, padding[:n]) {
			t.Fatal("raw PTY lost padding", err)
		}
		marker()
		var b [1]byte
		for i := 0; i < guestpty.MaxInputBytes; i++ {
			if _, err := io.ReadFull(slave, b[:]); err != nil {
				t.Fatal(err)
			}
			if b[0] == '!' {
				t.Logf("raw PTY received %d bytes of interrupted input", i)
				return
			}
			if b[0] != 'x' {
				t.Fatal("unexpected PTY data")
			}
		}
		t.Fatal("first input was not partial")
	}, true)
	marker()
	if err := slave.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(slave, b[:]); err != nil || b[0] != '!' {
		t.Fatal("retry wrote duplicate bytes or PTY unavailable", err)
	}
}
