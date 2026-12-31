//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func upgradeAuthorizationArgs(t *testing.T) []string {
	t.Helper()
	args := upgradeOperatorArgs(t)
	args[4] = "--target-artifacts"
	return append(args, "--node", strings.Repeat("a", 32), "--class", "ii", "--request", "original-request")
}

func TestUserUpgradeAuthorizeFlags(t *testing.T) {
	args := upgradeAuthorizationArgs(t)
	reject := func(flags []string) {
		t.Helper()
		var out bytes.Buffer
		err := userCommandInput(append([]string{"node-upgrade-authorize"}, flags...), nil, &out)
		if err != errUpgradeAuthorizeUsage || out.Len() != 0 {
			t.Fatal("wanted a fixed usage error and empty output")
		}
	}
	for i := 0; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i]+"="+args[i+1]))
	}
	for i, bad := range map[int]string{1: "http://127.0.0.1", 3: "/", 5: "../artifacts", 7: strings.Repeat("0", 64), 9: "../node", 11: "i", 13: strings.Repeat("x", 257)} {
		v := slices.Clone(args)
		v[i] = bad
		reject(v)
	}
	for _, bad := range []string{"--dev-loopback", "--password-stdin", "--force", "--cookie=private", "extra"} {
		reject(append(slices.Clone(args), bad))
	}
}

type shortUpgradeOutput struct{}

func (shortUpgradeOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestUserUpgradeAuthorizeOnlyOneAttempt(t *testing.T) {
	for _, fault := range []string{"success", "denied", "lost", "short", "output", "canceled", "cancel_during"} {
		t.Run(fault, func(t *testing.T) {
			args := upgradeAuthorizationArgs(t)
			var out bytes.Buffer
			var w io.Writer = &out
			if fault == "output" {
				w = upgradeOperatorFailedOutput{}
			}
			if fault == "short" {
				w = shortUpgradeOutput{}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			const reply = `{"exact":"bytes"}`
			calls := 0
			err := runUserUpgradeAuthorize(ctx, args, w, func(c *userclient.Client, step context.Context, n, k, f, p string) ([]byte, error) {
				calls++
				until, ok := step.Deadline()
				if c == nil || !ok || step.Err() != nil || time.Until(until) > 30*time.Second || n != args[9] || k != args[13] || f != args[5] || p != args[7] {
					t.Fatal("changed input or deadline")
				}
				switch fault {
				case "denied":
					return []byte(reply), errors.New("private refusal")
				case "lost":
					return nil, nil
				case "cancel_during":
					cancel()
				}
				return []byte(reply), nil
			})
			if fault == "canceled" && calls != 0 || fault != "canceled" && calls != 1 {
				t.Fatal("incorrect number of submissions", calls)
			}
			switch fault {
			case "success":
				if err != nil || out.String() != reply {
					t.Fatal("altered response")
				}
			case "short", "output":
				if err != errUpgradeAuthorizeOutput {
					t.Fatal("lost output was accepted")
				}
			default:
				if err != errUpgradeAuthorizeFailed || out.Len() != 0 {
					t.Fatal("unexpected output after refusal")
				}
			}
		})
	}
}
