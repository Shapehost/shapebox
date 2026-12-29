//go:build linux

package androidruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func receiptFixture(t *testing.T) (startupReceipt, int, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	run, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { run.Close() })
	r := sizedInspectRunner{fakeRunner: &fakeRunner{}, before: 65536, after: 8192}
	var sample startupInspection
	if err := startWithInspection(t.Context(), r, &sample); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("c", 32)
	rec := sample.receipt("6018b34e-42af-4217-85b3-b939cb71d212", id, 712)
	return rec, int(run.Fd()), filepath.Join(root, receiptDirectory, id+".json")
}

func TestStartupReceiptIsPrivateAndSingleUse(t *testing.T) {
	rec, run, path := receiptFixture(t)
	uid := uint32(os.Geteuid())
	if err := rec.publishAt(t.Context(), run, uid); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	want := `{"version":1,"guest_boot_id":"6018b34e-42af-4217-85b3-b939cb71d212","invocation_id":"` + strings.Repeat("c", 32) +
		`","startup_pid":712,"container_epoch":"` + rec.ContainerEpoch + `","before_bytes":65536,"after_bytes":8192}` + "\n"
	if err != nil || len(raw) > 512 || string(raw) != want || bytes.Contains(raw, []byte("private")) || !json.Valid(raw) {
		t.Fatal("unexpected startup receipt")
	}
	for name, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
		st, err := os.Lstat(name)
		if err != nil || st.Mode().Perm() != mode || st.Mode()&os.ModeSymlink != 0 {
			t.Fatal("unexpected receipt permissions")
		}
	}
	rec.StartupPID++
	if !errors.Is(rec.publishAt(t.Context(), run, uid), ErrUnconfirmed) {
		t.Fatal("overwrote a previous invocation")
	}
	after, err := os.ReadFile(path)
	entries, listErr := os.ReadDir(filepath.Dir(path))
	if err != nil || listErr != nil || !bytes.Equal(raw, after) || len(entries) != 1 {
		t.Fatal("duplicate publication changed the original or leaked a partial record")
	}
}

func TestStartupReceiptRequiresCurrentIdentityAndCounts(t *testing.T) {
	rec, run, path := receiptFixture(t)
	for _, change := range []string{"boot", "boot_zero", "unit", "unit_zero", "path", "pid", "epoch", "before", "after", "large_before", "large_after", "canceled", "owner"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r, uid := rec, uint32(os.Geteuid())
			switch change {
			case "boot":
				r.GuestBootID += "\n"
			case "boot_zero":
				r.GuestBootID = "00000000-0000-0000-0000-000000000000"
			case "unit":
				r.InvocationID = ""
			case "unit_zero":
				r.InvocationID = strings.Repeat("0", 32)
			case "path":
				r.InvocationID = "../" + strings.Repeat("a", 29)
			case "pid":
				r.StartupPID = 1
			case "epoch":
				r.ContainerEpoch = strings.Repeat("A", 64)
			case "before":
				r.BeforeBytes = 0
			case "after":
				r.AfterBytes = 0
			case "large_before":
				r.BeforeBytes = maxCommandOutput + 1
			case "large_after":
				r.AfterBytes = maxCommandOutput + 1
			case "canceled":
				cancel()
			case "owner":
				uid++
			}
			if !errors.Is(r.publishAt(ctx, run, uid), ErrUnconfirmed) {
				t.Fatal("published incomplete evidence")
			}
			if _, err := os.Lstat(filepath.Dir(path)); !os.IsNotExist(err) {
				t.Fatal("touched receipt storage on rejection")
			}
		})
	}
}

func TestStartupReceiptRejectsUntrustedDirectory(t *testing.T) {
	for _, change := range []string{"writable", "symlink"} {
		t.Run(change, func(t *testing.T) {
			rec, run, path := receiptFixture(t)
			parent := filepath.Dir(path)
			if change == "symlink" {
				if err := os.Symlink(t.TempDir(), parent); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(parent, 0777); err != nil {
					t.Fatal(err)
				}
			}
			if !errors.Is(rec.publishAt(t.Context(), run, uint32(os.Geteuid())), ErrUnconfirmed) {
				t.Fatal("published in an untrusted directory")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("receipt escaped storage boundary")
			}
		})
	}
}
