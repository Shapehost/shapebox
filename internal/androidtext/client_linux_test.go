//go:build linux

package androidtext

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestTextTransportStdinBindingAndUnknownOutcome(t *testing.T) {
	for _, failure := range []string{"", "before", "after", "client", "ack", "replacement", "cancel"} {
		t.Run(failure, func(t *testing.T) {
			calls, checks := 0, 0
			op := strings.Repeat("a", 32)
			text := "literal %s 中文 😀"
			id := strings.Repeat("c", 64)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			run := helperRunner("")
			wrapped := func(c context.Context, b string, a ...string) ([]byte, error) {
				if failure == "replacement" && calls > 0 {
					return helperRunner("newuid")(c, b, a...)
				}
				return run(c, b, a...)
			}
			client := func(c context.Context, args []string, raw []byte) (string, error) {
				calls++
				if strings.Contains(strings.Join(args, " "), text) || strings.Join(args, " ") != "exec --user 0 -i -e CLASSPATH="+ContainerAPK+" "+id+" /system/bin/app_process /system/bin com.agentscloud.textime.Client 10123" {
					t.Fatal("unsafe argv", args)
				}
				expected, _ := Frame(op, text)
				if !bytes.Equal(raw, expected) {
					t.Fatal("changed stdin")
				}
				d, ok := c.Deadline()
				if !ok || time.Until(d) > 8*time.Second {
					t.Fatal("unbounded")
				}
				if failure == "client" {
					return "", ErrUnconfirmed
				}
				if failure == "ack" {
					return "other", nil
				}
				if failure == "cancel" {
					cancel()
				}
				return "AC_TEXT_COMMITTED\n", nil
			}
			check := func() error {
				checks++
				if failure == "before" || failure == "after" && checks >= 3 {
					return ErrUnconfirmed
				}
				return nil
			}
			err := send(ctx, wrapped, client, id, op, text, check)
			if (err == nil) != (failure == "") {
				t.Fatal(err)
			}
			if calls > 1 || failure == "before" && calls != 0 {
				t.Fatal("unexpected injection", calls)
			}
		})
	}
}

func TestManagedSetupRefusesForeignPathsBeforeInstall(t *testing.T) {
	for _, failure := range []string{"directory", "symlink", "hardlink", "hash"} {
		t.Run(failure, func(t *testing.T) {
			mutations := 0
			run := func(ctx context.Context, bin string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				if strings.Contains(joined, "mkdir") || strings.Contains(joined, " install ") || len(args) > 0 && args[0] == "cp" {
					mutations++
					return nil, ErrUnconfirmed
				}
				if strings.Contains(joined, "%F:%u:%a") {
					if failure == "directory" {
						return []byte("symbolic link:0:777"), nil
					}
					return []byte("directory:0:700"), nil
				}
				if strings.Contains(joined, "%F:%u:%h") {
					if failure == "symlink" {
						return []byte("symbolic link:0:1"), nil
					}
					if failure == "hardlink" {
						return []byte("regular file:0:2"), nil
					}
					return []byte("regular file:0:1"), nil
				}
				return helperRunner("staged")(ctx, bin, args...)
			}
			if setup(context.Background(), run, strings.Repeat("c", 64)) == nil || mutations != 0 {
				t.Fatal("foreign path changed", mutations)
			}
		})
	}
}

func TestNoEditorRequiresVerifiedClientReply(t *testing.T) {
	for _, name := range []string{"refused", "no newline", "extra", "nonzero", "lost reply", "late", "replacement", "changed container"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, checks := 0, 0
			run := func(ctx context.Context, bin string, args ...string) ([]byte, error) {
				mode := ""
				if calls > 0 && name == "replacement" {
					mode = "newuid"
				}
				return helperRunner(mode)(ctx, bin, args...)
			}
			client := func(context.Context, []string, []byte) (string, error) {
				calls++
				switch name {
				case "no newline":
					return "AC_TEXT_NO_EDITOR", nil
				case "extra":
					return "AC_TEXT_NO_EDITOR\nAC_TEXT_COMMITTED\n", nil
				case "nonzero":
					return "AC_TEXT_NO_EDITOR\n", ErrUnconfirmed
				case "lost reply":
					return "", nil
				case "late":
					cancel()
				}
				return "AC_TEXT_NO_EDITOR\n", nil
			}
			check := func() error {
				checks++
				if name == "changed container" && checks == 3 {
					return ErrUnconfirmed
				}
				return nil
			}
			err := send(ctx, run, client, strings.Repeat("c", 64), strings.Repeat("a", 32), "literal", check)
			want := ErrUnconfirmed
			if name == "refused" {
				want = ErrNoEditor
			}
			if err != want || calls != 1 {
				t.Fatal("unconfirmed editor state", err, calls)
			}
		})
	}
}
