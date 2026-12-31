//go:build linux

package androidtext

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The client call is bounded more tightly than the signed action. Even a
// timely refusal is uncertain until a second complete verification succeeds.
func TestClientDeadlineIsIndependentOfPostVerification(t *testing.T) {
	for _, name := range []string{"commit", "no editor", "late client", "late verification", "canceled before client", "canceled verification"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				before, after, attempts, checks := 0, 0, 0, 0
				run := func(step context.Context, binary string, args ...string) ([]byte, error) {
					if attempts == 0 {
						before++
					} else {
						after++
						if after == 1 {
							switch name {
							case "late verification":
								time.Sleep(24 * time.Second)
							case "canceled verification":
								cancel()
							default:
								time.Sleep(2 * time.Second)
							}
						}
					}
					if step.Err() != nil {
						return nil, ErrUnconfirmed
					}
					return helperRunner("")(step, binary, args...)
				}
				client := func(step context.Context, _ []string, _ []byte) (string, error) {
					attempts++
					until, ok := step.Deadline()
					if !ok || time.Until(until) != 8*time.Second {
						t.Fatal("wrong client budget")
					}
					time.Sleep(7 * time.Second)
					if name == "late client" {
						time.Sleep(2 * time.Second)
					}
					if name == "commit" {
						return "AC_TEXT_COMMITTED\n", nil
					}
					return "AC_TEXT_NO_EDITOR\n", nil
				}
				check := func() error {
					checks++
					if name == "canceled before client" && checks == 2 {
						cancel()
					}
					return nil
				}
				got := send(ctx, run, client, strings.Repeat("c", 64), strings.Repeat("a", 32), "literal", check)
				want, clients := ErrUnconfirmed, 1
				switch name {
				case "commit":
					want = nil
				case "no editor":
					want = ErrNoEditor
				case "canceled before client":
					clients = 0
				}
				if got != want || attempts != clients || before != 8 || (want != ErrUnconfirmed && (after != 8 || checks != 3)) ||
					(name == "late client" || clients == 0) && after != 0 {
					t.Fatalf("unexpected result %v, client calls %d, checks %d/%d/%d", got, attempts, before, after, checks)
				}
			})
		})
	}
}

func TestClientReplyLimit(t *testing.T) {
	// Hide WriteTo, as in the OS pipe read by os/exec. An embedded
	// bytes.Buffer would let io.Copy use ReadFrom and bypass Write.
	for _, size := range []int{64, 65, 65536} {
		var out smallOutput
		raw := strings.Repeat("x", size)
		n, err := io.Copy(&out, struct{ io.Reader }{strings.NewReader(raw)})
		if size == 64 {
			if err != nil || n != 64 || out.String() != raw {
				t.Fatal("lost a bounded reply")
			}
		} else if err != ErrUnconfirmed || n != 0 || out.String() != "" {
			t.Fatal("accepted oversized client output")
		}
	}
	var out smallOutput
	if _, err := out.Write([]byte("AC_TEXT_NO_EDITOR\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write(make([]byte, 64)); err != ErrUnconfirmed || out.String() != "" {
		t.Fatal("retained valid prefix after overflow")
	}
	if _, err := out.Write([]byte("x")); err != ErrUnconfirmed {
		t.Fatal("reopened overflowed output")
	}
}

func TestPinnedAndroidRuntimePaths(t *testing.T) {
	for _, key := range []string{"ANDROID_DATA", "ANDROID_ART_ROOT", "BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH", "CLASSPATH"} {
		t.Setenv(key, "untrusted")
	}
	// Digests derived independently from the 21 bootclasspath.pb fragments
	// in the reviewed SDK 34 archive. Order is part of each digest.
	for _, want := range []struct {
		value string
		count int
		pin   string
	}{
		{bootClassPath, 35, "2d9002c565e378b8c87548b569f9c9345c1e07bad4887df4d9e00f62fba1f878"},
		{bootImageJars, 12, "9eeda76e70d0d299a4408bc0bfce2177d63d1223074fdec241525a7167859acf"},
	} {
		if strings.Count(want.value, ":")+1 != want.count || fmt.Sprintf("%x", sha256.Sum256([]byte(want.value))) != want.pin {
			t.Fatal("boot class path differs from the reviewed image")
		}
	}
	container := strings.Repeat("a", 64)
	want := []string{
		"exec", "--user", "0", "-i",
		"-e", "ANDROID_ROOT=/system", "-e", "ANDROID_DATA=/data", "-e", "ANDROID_STORAGE=/storage",
		"-e", "ANDROID_ART_ROOT=/apex/com.android.art", "-e", "ANDROID_I18N_ROOT=/apex/com.android.i18n",
		"-e", "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
		"-e", "BOOTCLASSPATH=" + bootClassPath, "-e", "DEX2OATBOOTCLASSPATH=" + bootImageJars,
		"-e", "CLASSPATH=/data/agents-cloud-managed/text-ime.apk",
		container, "/system/bin/app_process", "/system/bin", "com.agentscloud.textime.Client", "10056",
	}
	if !slices.Equal(clientArgs(container, "10056"), want) {
		t.Fatal("unexpected Android Java launch")
	}
}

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
				if strings.Contains(strings.Join(args, " "), text) || !slices.Equal(args, clientArgs(id, "10123")) {
					t.Fatal("unexpected text client arguments")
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
