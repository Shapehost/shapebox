//go:build linux

package localhelper

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"golang.org/x/sys/unix"
)

const notifyChildEnv = "AGENTS_CLOUD_BRW11_NOTIFY_CHILD"

// TestHelperNotifyChildProcess is the child the helper test starts. It acts
// like a systemd tool (systemctl, systemd-run, ...): when NOTIFY_SOCKET is set
// it sends EXIT_STATUS=0 there on exit. It prints whether it saw the variable.
func TestHelperNotifyChildProcess(t *testing.T) {
	if os.Getenv(notifyChildEnv) != "1" {
		t.Skip("child process of TestHelperChildrenDoNotInheritNotifySocket")
	}
	endpoint, ok := os.LookupEnv("NOTIFY_SOCKET")
	if !ok {
		os.Stdout.WriteString("notify-socket=unset\n")
		return
	}
	os.Stdout.WriteString("notify-socket=set\n")
	conn, err := net.Dial("unixgram", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("EXIT_STATUS=0")); err != nil {
		t.Fatal(err)
	}
}

type notifyDatagram struct {
	payload string
	pid     int32
}

// readNotify reads one datagram and its sender credentials, as systemd does
// (SO_PASSCRED), or returns ok=false at the deadline.
func readNotify(t *testing.T, conn *net.UnixConn, wait time.Duration) (notifyDatagram, bool) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(wait))
	data := make([]byte, 256)
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, oobn, _, _, err := conn.ReadMsgUnix(data, oob)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return notifyDatagram{}, false
		}
		t.Fatal(err)
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(messages) != 1 {
		t.Fatalf("notification without sender credentials: %v", err)
	}
	cred, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil {
		t.Fatal(err)
	}
	return notifyDatagram{payload: string(data[:n]), pid: cred.Pid}, true
}

// BRW-11: systemd gives NOTIFY_SOCKET to the helper (Type=notify,
// NotifyAccess=main). A child started by the helper must not see it, and the
// only message on the socket is the helper's own READY=1 from its main PID.
func TestHelperChildrenDoNotInheritNotifySocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership required")
	}
	dir := shortSocketDir(t)
	notifyPath := filepath.Join(dir, "notify.sock")
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer notify.Close()
	raw, err := notify.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sockErr error
	if err = raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }); err != nil || sockErr != nil {
		t.Fatal(err, sockErr)
	}
	t.Cleanup(func() {
		serviceNotification.Lock()
		serviceNotification.endpoint = ""
		serviceNotification.Unlock()
	})
	t.Setenv("NOTIFY_SOCKET", notifyPath)
	t.Setenv(notifyChildEnv, "1")

	// The observation starts a child with the helper's own environment
	// (exec.Cmd.Env nil), like any helper exec path that sets no Env.
	var mu sync.Mutex
	var childOutputs []string
	observe := func(ctx context.Context) (installer.Snapshot, error) {
		out, e := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperNotifyChildProcess$", "-test.count=1").Output()
		mu.Lock()
		childOutputs = append(childOutputs, string(out))
		mu.Unlock()
		return installer.Snapshot{Status: "Blocked"}, e
	}
	uid := uint32(os.Getuid())
	socket := filepath.Join(dir, "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWithSmoke(ctx, Config{SocketPath: socket, AllowedUID: &uid, SocketGID: uint32(os.Getgid())}, observe, func(context.Context, string) (hostruntime.Receipt, error) {
			return hostruntime.Receipt{}, nil
		})
	}()

	ready, ok := readNotify(t, notify, 5*time.Second)
	if !ok {
		t.Fatal("helper sent no readiness notification")
	}
	if ready.payload != "READY=1" || ready.pid != int32(os.Getpid()) {
		t.Fatalf("first notification %q from PID %d, want READY=1 from helper PID %d", ready.payload, ready.pid, os.Getpid())
	}
	if value, set := os.LookupEnv("NOTIFY_SOCKET"); set {
		t.Fatalf("helper environment still carries NOTIFY_SOCKET=%q", value)
	}
	for i := 0; i < 2; i++ {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, e := probeWithUID(probeCtx, socket, uid)
		probeCancel()
		if e != nil {
			t.Fatal(e)
		}
	}
	mu.Lock()
	outputs := append([]string{}, childOutputs...)
	mu.Unlock()
	if len(outputs) < 2 {
		t.Fatalf("observation started %d children, want at least 2", len(outputs))
	}
	for _, out := range outputs {
		if !strings.Contains(out, "notify-socket=unset") {
			t.Fatalf("helper child saw NOTIFY_SOCKET: %q", out)
		}
	}
	if extra, got := readNotify(t, notify, 300*time.Millisecond); got {
		t.Fatalf("extra notification %q from PID %d (helper PID %d)", extra.payload, extra.pid, os.Getpid())
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("helper did not stop")
	}
}
