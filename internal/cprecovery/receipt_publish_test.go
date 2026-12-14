package cprecovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Reuse the valid legacy receipt from the startup gate fixture. Use real
// writes and links so the filesystem determines startup eligibility.
func testReceiptPublication(t *testing.T, good Receipt) {
	for _, fault := range []string{"write", "link-sync", "unlink", "cleanup-sync", "occupied", "replaced", "success"} {
		t.Run(fault, func(t *testing.T) {
			dir := privateDir(t)
			path := filepath.Join(dir, "receipt.json")
			if fault == "occupied" {
				writeSecret(t, path, []byte("existing"))
			}
			injected := errors.New("publication fault")
			var staged string
			write := func(name string, v any) error {
				staged = name
				if err := createPrivateJSON(name, v); err != nil {
					t.Fatal(err)
				}
				// Return an error even though all bytes are already visible,
				// as can happen on a late write, sync or close error.
				if fault == "write" {
					return injected
				}
				return nil
			}
			barriers := 0
			barrier := func(dir string) error {
				barriers++
				if barriers == 1 {
					if _, err := LoadReceipt(path); !errors.Is(err, errStartup) {
						t.Fatal("startup accepted before commit", err)
					}
					if fault == "replaced" {
						if err := os.Rename(staged, staged+".moved"); err != nil {
							t.Fatal(err)
						}
						writeSecret(t, staged, []byte("unrelated"))
					}
					if fault == "link-sync" {
						return injected
					}
				} else if fault == "cleanup-sync" {
					return injected
				}
				return syncDir(dir)
			}
			unlink := func(name string) error {
				if name != staged || barriers != 1 {
					t.Fatal("unexpected staging unlink", barriers)
				}
				if fault == "unlink" {
					return injected
				}
				return os.Remove(name)
			}
			warning, err := publishReceipt(path, good, write, barrier, unlink)
			_, loadErr := LoadReceipt(path)
			switch fault {
			case "success", "cleanup-sync":
				if err != nil || loadErr != nil || warning != (fault == "cleanup-sync") || barriers != 2 || !absent(staged) {
					t.Fatal("unexpected committed result", warning, err, loadErr, barriers)
				}
				if fault == "cleanup-sync" {
					// Model a reboot that recovers the last synced directory.
					if err := os.Link(path, staged); err != nil {
						t.Fatal(err)
					}
					if _, err := LoadReceipt(path); !errors.Is(err, errStartup) {
						t.Fatal("accepted after staging link returned")
					}
				}
			case "replaced":
				raw, readErr := os.ReadFile(staged)
				if err == nil || !errors.Is(loadErr, errStartup) || readErr != nil || string(raw) != "unrelated" {
					t.Fatal("staging replacement mishandled", err, loadErr, readErr)
				}
			case "occupied":
				raw, readErr := os.ReadFile(path)
				if !errors.Is(err, os.ErrExist) || readErr != nil || string(raw) != "existing" {
					t.Fatal("existing output changed", err, readErr)
				}
			default:
				if !errors.Is(err, injected) || warning || !errors.Is(loadErr, errStartup) {
					t.Fatal("failed publication accepted", warning, err, loadErr)
				}
				if fault == "write" {
					if !absent(path) {
						t.Fatal("failed staging write exposed the final name")
					}
					return
				}
				first, e1 := os.Lstat(staged)
				second, e2 := os.Lstat(path)
				if e1 != nil || e2 != nil || !os.SameFile(first, second) {
					t.Fatal("lost the blocking link", e1, e2)
				}
			}
		})
	}
}
