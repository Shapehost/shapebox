//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func upgradeOperatorArgs(t *testing.T) []string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "private-profile")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	return []string{"--origin", "https://private.example.test", "--state-dir", state, "--review-dir", filepath.Join(root, "private-review"), "--review-sha256", strings.Repeat("ab", 32)}
}

func TestUserUpgradeOperatorFlags(t *testing.T) {
	args := upgradeOperatorArgs(t)
	reject := func(flags []string) {
		t.Helper()
		var out bytes.Buffer
		err := userCommandInput(append([]string{"upgrade-coordinate"}, flags...), nil, &out)
		if err != errUpgradeOperatorUsage || out.Len() != 0 {
			t.Fatal("expected fixed usage error and empty output", err)
		}
	}
	for i := 0; i < len(args); i += 2 {
		reject(append(append([]string{}, args[:i]...), args[i+2:]...))
		reject(append(args, args[i]+"="+args[i+1]))
	}
	for _, extra := range [][]string{
		{"--dev-loopback"}, {"--password-stdin"}, {"--cookie=private-secret"}, {"--email", "private@example.test"},
		{"--ca-file", "private-ca", "--ca-file=private-ca"}, {"--ca-file="}, {"--timeout", "1h"}, {"private-value"}, {"--", "private-value"},
	} {
		reject(append(args, extra...))
	}
	for _, bad := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("g", 64), args[7][:63], args[7] + "0"} {
		reject(append(args[:7:7], bad))
	}
	for index, value := range map[int]string{1: "http://127.0.0.1", 3: "relative", 5: "/review/../private"} {
		bad := append([]string{}, args...)
		bad[index] = value
		reject(bad)
	}
}

func TestUserUpgradeOperatorProfile(t *testing.T) {
	args := upgradeOperatorArgs(t)
	// Exercise the real route with no standard input and no active session.
	for _, fault := range []string{"no_session", "no_profile", "origin_credentials", "missing_ca"} {
		t.Run(fault, func(t *testing.T) {
			flags := append([]string{}, args...)
			switch fault {
			case "no_profile":
				flags[3] += "-missing"
			case "origin_credentials":
				flags[1] = "https://private-secret@private.example.test"
			case "missing_ca":
				flags = append(flags, "--ca-file", filepath.Join(args[3], "private.pem"))
			}
			var out bytes.Buffer
			err := userCommandInput(append([]string{"upgrade-coordinate"}, flags...), nil, &out)
			if err != errUpgradeOperatorFailed || out.Len() != 0 {
				t.Fatal("unexpected profile failure", err)
			}
			if fault == "no_profile" {
				if _, err := os.Lstat(flags[3]); !os.IsNotExist(err) {
					t.Fatal("created a profile")
				}
			}
		})
	}
}

type upgradeOperatorFailedOutput struct{}

func (upgradeOperatorFailedOutput) Write([]byte) (int, error) {
	return 0, errors.New("private output path")
}

func TestUserUpgradeOperatorCoordination(t *testing.T) {
	args := upgradeOperatorArgs(t)
	for _, fault := range []string{"success", "failure", "canceled", "cancel_during", "output"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			var out bytes.Buffer
			var writer io.Writer = &out
			if fault == "output" {
				writer = upgradeOperatorFailedOutput{}
			}
			calls := 0
			err := runUserUpgradeOperator(ctx, args, writer, func(client *userclient.Client, step context.Context, dir, pin string) error {
				calls++
				until, bounded := step.Deadline()
				if client == nil || !bounded || time.Until(until) > 180*time.Second || step.Err() != nil || dir != args[5] || pin != args[7] {
					t.Fatal("incorrect coordination inputs or deadline")
				}
				if fault == "failure" {
					return errors.New("private client error")
				}
				if fault == "cancel_during" {
					cancel()
				}
				return nil
			})
			if fault == "canceled" {
				if calls != 0 {
					t.Fatal("started canceled attempt")
				}
			} else if calls != 1 {
				t.Fatal("expected exactly one attempt", calls)
			}
			switch fault {
			case "success":
				if err != nil || out.String() != "{\"upgrade_coordination\":\"completed\"}\n" {
					t.Fatal("unexpected coordination output", err)
				}
			case "output":
				if err != errUpgradeOperatorOutput {
					t.Fatal("incorrect output failure", err)
				}
			default:
				if err != errUpgradeOperatorFailed || out.Len() != 0 {
					t.Fatal("unexpected failure", err)
				}
			}
		})
	}
}
