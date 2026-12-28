package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupManifestPinArguments(t *testing.T) {
	const flag = "--backup-manifest-sha256"
	pin := strings.Repeat("0123456789abcdef", 4)
	for _, command := range []string{"verify-backup", "decrypt-backup", "verify-restore", "verify-key-bundle", "restore"} {
		t.Run(command, func(t *testing.T) {
			for _, args := range [][]string{
				{flag + "="}, {flag, ""}, {flag, pin[:63]}, {flag, pin + "0"},
				{flag, strings.ToUpper(pin)}, {flag, pin[:63] + "g"}, {flag, " " + pin[1:]},
				{flag, pin, flag + "=" + pin}, {flag + "=", flag, pin},
			} {
				out, err := run(context.Background(), command, args)
				if out != nil || err == nil || !strings.HasPrefix(err.Error(), flag+" requires") || strings.Contains(err.Error(), pin) {
					t.Fatalf("%q: output %v, error %v", args, out, err)
				}
			}
			// A well-formed pin must reach the same missing-input check as
			// an invocation without the optional flag.
			_, missing := run(context.Background(), command, nil)
			_, pinned := run(context.Background(), command, []string{flag + "=" + pin})
			if missing == nil || pinned == nil || missing.Error() != pinned.Error() {
				t.Fatalf("without pin: %v, with pin: %v", missing, pinned)
			}
		})
	}
	for _, command := range []string{"generate-wrapping-key", "export-keys", "backup", "upgrade-check", "scheduled-backup"} {
		out, err := run(context.Background(), command, []string{flag, pin})
		if out != nil || err == nil || !strings.HasPrefix(err.Error(), flag+" is only for") {
			t.Fatalf("%s: output %v, error %v", command, out, err)
		}
	}
}

func TestBackupManifestPinForwardedBeforeDecode(t *testing.T) {
	dir := privateTemp(t)
	raw := []byte("{}\n")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command string
		extra   []string
	}{
		{"verify-backup", nil},
		{"verify-restore", nil},
		{"verify-key-bundle", []string{"--keys", "unused", "--wrapping-key", "unused"}},
		{"restore", []string{"--mode", "fenced", "--source-execution-key", "retained"}},
		{"restore", []string{"--mode", "takeover", "--keys", "unused", "--wrapping-key", "unused"}},
	} {
		// The same JSON value without the final newline has a different pin.
		for _, check := range []struct {
			data []byte
			want string
		}{
			{raw[:len(raw)-1], "manifest changed from the expected digest"},
			{raw, "manifest is malformed"},
		} {
			pin := fmt.Sprintf("%x", sha256.Sum256(check.data))
			args := append([]string{"--backup", dir, "--backup-manifest-sha256", pin}, tc.extra...)
			out, err := run(context.Background(), tc.command, args)
			if tc.command == "verify-key-bundle" && out != nil {
				t.Fatal("unexpected custody evidence on refusal")
			}
			if err == nil || !strings.Contains(err.Error(), check.want) {
				t.Fatalf("%s %v: got %v, want %s", tc.command, tc.extra, err, check.want)
			}
		}
	}
}
