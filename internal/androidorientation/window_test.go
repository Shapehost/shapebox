package androidorientation

import (
	"context"
	"strings"
	"testing"
)

func TestWindowPolicyFixedCommandsAndFailClosed(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, orientation := range []string{"portrait", "landscape"} {
		t.Run(orientation, func(t *testing.T) {
			r, _ := rotation(orientation)
			calls := []string{}
			run := func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if binary != "/usr/bin/docker" || strings.Join(args[:5], " ") != "exec --user 0 "+id+" /system/bin/wm" {
					t.Fatal(binary, args)
				}
				command := strings.Join(args[5:], " ")
				calls = append(calls, command)
				switch command {
				case "user-rotation":
					return []byte("lock " + r + "\n"), nil
				case "get-ignore-orientation-request":
					return []byte("ignoreOrientationRequest true for displayId=0\n"), nil
				}
				return nil, nil
			}
			if e := Configure(context.Background(), run, id, orientation); e != nil {
				t.Fatal(e)
			}
			if strings.Join(calls, ";") != "set-ignore-orientation-request true;user-rotation lock "+r+";user-rotation;get-ignore-orientation-request" {
				t.Fatal(calls)
			}
		})
	}
	for _, bad := range []string{"free", "lock 2", "lock 0\nlock 1", strings.Repeat("x", 129)} {
		run := func(context.Context, string, ...string) ([]byte, error) { return []byte(bad), nil }
		if Verify(context.Background(), run, id, "portrait") == nil {
			t.Fatal("accepted", bad)
		}
	}
	called := false
	run := func(context.Context, string, ...string) ([]byte, error) { called = true; return nil, nil }
	if Configure(context.Background(), run, id, "upside-down") == nil || called {
		t.Fatal("invalid target reached runner")
	}
}
