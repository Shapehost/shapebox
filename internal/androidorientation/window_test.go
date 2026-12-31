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
				case "fixed-to-user-rotation":
					return []byte("enabled\n"), nil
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
			if strings.Join(calls, ";") != "set-ignore-orientation-request true;fixed-to-user-rotation enabled;user-rotation lock "+r+";user-rotation;get-ignore-orientation-request;fixed-to-user-rotation" {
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

func TestFixedRotationRequiresExplicitConfirmation(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, bad := range []string{"", "default", "disabled", "enabled\ndisabled", strings.Repeat(" ", 128) + "enabled"} {
		var got []string
		run := func(_ context.Context, binary string, args ...string) ([]byte, error) {
			if binary != "/usr/bin/docker" || len(args) != 6 || strings.Join(args[:5], " ") != "exec --user 0 "+id+" /system/bin/wm" {
				t.Fatal(binary, args)
			}
			got = append(got, args[5])
			switch args[5] {
			case "user-rotation":
				return []byte("lock 1"), nil
			case "get-ignore-orientation-request":
				return []byte("ignoreOrientationRequest true for displayId=0"), nil
			case "fixed-to-user-rotation":
				return []byte(bad), nil
			default:
				t.Fatal("unexpected write or query", args)
				return nil, ErrWindow
			}
		}
		if err := Verify(t.Context(), run, id, "landscape"); err != ErrWindow || len(got) != 3 {
			t.Fatalf("fixed policy %q: err=%v queries=%v", bad, err, got)
		}
	}
}

func TestWindowPolicyCancellationStopsAtEachCommand(t *testing.T) {
	id := strings.Repeat("b", 64)
	for at := 0; at <= 6; at++ {
		ctx, cancel := context.WithCancel(t.Context())
		if at == 0 {
			cancel()
		}
		calls := 0
		run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			calls++
			if calls == at {
				cancel()
			}
			switch strings.Join(args[5:], " ") {
			case "user-rotation":
				return []byte("lock 0"), nil
			case "get-ignore-orientation-request":
				return []byte("ignoreOrientationRequest true for displayId=0"), nil
			case "fixed-to-user-rotation":
				return []byte("enabled"), nil
			}
			return nil, nil
		}
		err := Configure(ctx, run, id, "portrait")
		cancel()
		if err != ErrWindow || calls != at {
			t.Fatalf("canceled at command %d: calls=%d err=%v", at, calls, err)
		}
	}
}
