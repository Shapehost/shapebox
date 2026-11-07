package localhelper

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// systemd waits for this signal only when it supplied a notification socket.
// Standalone helper processes retain their existing behavior.
func notifyReady() error {
	endpoint := os.Getenv("NOTIFY_SOCKET")
	if endpoint == "" {
		return nil
	}
	if !strings.HasPrefix(endpoint, "@") && (!filepath.IsAbs(endpoint) || filepath.Clean(endpoint) != endpoint) {
		return errors.New("invalid service notification endpoint")
	}
	conn, err := net.DialTimeout("unixgram", endpoint, time.Second)
	if err != nil {
		return errors.New("service readiness notification failed")
	}
	defer conn.Close()
	if err = conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if _, err = conn.Write([]byte("READY=1")); err != nil {
		return errors.New("service readiness notification failed")
	}
	return nil
}
