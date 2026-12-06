package localhelper

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// detachNotifySocketForTest sets NOTIFY_SOCKET as systemd would, detaches it
// as the helper does, and forgets the taken endpoint when the test ends.
func detachNotifySocketForTest(t *testing.T, endpoint string) {
	t.Helper()
	t.Cleanup(func() {
		serviceNotification.Lock()
		serviceNotification.endpoint = ""
		serviceNotification.Unlock()
	})
	t.Setenv("NOTIFY_SOCKET", endpoint)
	if err := DetachServiceNotification(); err != nil {
		t.Fatal(err)
	}
	if value, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
		t.Fatalf("NOTIFY_SOCKET still in the helper environment: %q", value)
	}
}

func TestHelperReadinessNotification(t *testing.T) {
	// Unix socket paths are limited to 104 bytes on macOS; t.TempDir() can exceed that.
	path := filepath.Join(shortSocketDir(t), "ready.sock")
	listener, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	detachNotifySocketForTest(t, path)
	// A second detach with the variable gone keeps the endpoint.
	if err = DetachServiceNotification(); err != nil {
		t.Fatal(err)
	}
	if err = notifyReady(); err != nil {
		t.Fatal(err)
	}
	listener.SetReadDeadline(time.Now().Add(time.Second))
	var data [32]byte
	n, _, err := listener.ReadFrom(data[:])
	if err != nil || string(data[:n]) != "READY=1" {
		t.Fatal("missing readiness signal", err)
	}
	if _, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
		t.Fatal("readiness notification restored NOTIFY_SOCKET")
	}
}

func TestHelperNotificationFailsClosed(t *testing.T) {
	detachNotifySocketForTest(t, "relative.sock")
	if notifyReady() == nil {
		t.Fatal("accepted relative notification destination")
	}
	// A short directory makes the failure come from the missing socket rather
	// than from an over-long macOS temporary path.
	detachNotifySocketForTest(t, filepath.Join(shortSocketDir(t), "missing.sock"))
	if notifyReady() == nil {
		t.Fatal("ignored failed notification")
	}
	detachNotifySocketForTest(t, "")
	if err := notifyReady(); err != nil {
		t.Fatal(err)
	}
}

// Without DetachServiceNotification the helper sends nothing: notifyReady
// reads only the detached endpoint, never the live environment.
func TestHelperNotificationNeedsDetachedEndpoint(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "ready.sock")
	listener, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err = notifyReady(); err != nil {
		t.Fatal(err)
	}
	listener.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var data [32]byte
	if n, _, e := listener.ReadFrom(data[:]); e == nil {
		t.Fatalf("notification %q sent from the live environment", data[:n])
	}
}
