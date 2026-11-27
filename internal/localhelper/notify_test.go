package localhelper

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestHelperReadinessNotification(t *testing.T) {
	// Unix socket paths are limited to 104 bytes on macOS; t.TempDir() can exceed that.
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
	listener.SetReadDeadline(time.Now().Add(time.Second))
	var data [32]byte
	n, _, err := listener.ReadFrom(data[:])
	if err != nil || string(data[:n]) != "READY=1" {
		t.Fatal("missing readiness signal", err)
	}
}
func TestHelperNotificationFailsClosed(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "relative.sock")
	if notifyReady() == nil {
		t.Fatal("accepted relative notification destination")
	}
	// A short directory makes the failure come from the missing socket rather
	// than from an over-long macOS temporary path.
	t.Setenv("NOTIFY_SOCKET", filepath.Join(shortSocketDir(t), "missing.sock"))
	if notifyReady() == nil {
		t.Fatal("ignored failed notification")
	}
	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifyReady(); err != nil {
		t.Fatal(err)
	}
}
