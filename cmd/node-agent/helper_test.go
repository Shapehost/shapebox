package main

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/ccycv/agents-cloud/internal/localhelper"
)

func TestHelperCLIRejectsMixedCredentialModes(t *testing.T) {
	for _, args := range [][]string{{"helper"}, {"doctor"}, {"helper", "--helper-socket", "/unused"}, {"doctor", "--config", "/unused"}, {"doctor", "--helper-socket", "/unused", "--command", "id"}} {
		var out bytes.Buffer
		if err := helperCommand(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
		if out.Len() != 0 {
			t.Fatal("invalid command produced output")
		}
	}
}

// BRW-11: both helper modes take NOTIFY_SOCKET out of the environment before
// anything else, so no child (systemctl in PrepareDelegatedCgroups included)
// inherits it.
func TestHelperModesDetachNotifySocket(t *testing.T) {
	for _, mode := range []string{"helper", "helper-recovery"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("NOTIFY_SOCKET", "/run/systemd/notify")
			t.Cleanup(func() {
				// Forget the taken endpoint for later tests.
				os.Setenv("NOTIFY_SOCKET", "")
				localhelper.DetachServiceNotification()
			})
			if err := helperCommand([]string{mode}, io.Discard); err == nil {
				t.Fatal("accepted helper mode without --config")
			}
			if value, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
				t.Fatalf("%s left NOTIFY_SOCKET=%q for its children", mode, value)
			}
		})
	}
}
