package localhelper

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// serviceNotification holds the systemd notification endpoint after
// DetachServiceNotification has taken it out of the process environment.
var serviceNotification struct {
	sync.Mutex
	endpoint string
}

// DetachServiceNotification moves NOTIFY_SOCKET from the process environment
// into the helper, as sd_notify(unset_environment=1) does (BRW-11). The helper
// unit is Type=notify with NotifyAccess=main. A child that inherited the
// variable could notify systemd, and systemd rejects every such message. One
// example is systemd's own tools, which send EXIT_STATUS= when they exit.
// Every helper mode calls this before it starts any child process. A later
// call with the variable no longer set keeps the endpoint already taken.
func DetachServiceNotification() error {
	serviceNotification.Lock()
	defer serviceNotification.Unlock()
	endpoint, ok := os.LookupEnv("NOTIFY_SOCKET")
	if !ok {
		return nil
	}
	if err := os.Unsetenv("NOTIFY_SOCKET"); err != nil {
		return errors.New("service notification endpoint could not be detached")
	}
	serviceNotification.endpoint = endpoint
	return nil
}

// systemd waits for this signal only when it supplied a notification socket.
// Standalone helper processes retain their existing behavior.
func notifyReady() error {
	serviceNotification.Lock()
	endpoint := serviceNotification.endpoint
	serviceNotification.Unlock()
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
