//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTransitionAmbiguousOwnedProcessInventory(t *testing.T) {
	for _, kind := range []string{"absent", "real", "effective", "saved", "filesystem", "malformed", "duplicate", "oversized", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "123")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			status := "Uid:\t0\t0\t0\t0\n"
			switch kind {
			case "real":
				status = "Uid: 61001 0 0 0\n"
			case "effective":
				status = "Uid: 0 61001 0 0\n"
			case "saved":
				status = "Uid: 0 0 61001 0\n"
			case "filesystem":
				status = "Uid: 0 0 0 61001\n"
			case "malformed":
				status = "Uid: 0 0\n"
			case "duplicate":
				status += status
			case "oversized":
				status += string(make([]byte, 65537))
			}
			if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancel" {
				cancel()
			}
			hash, err := transitionOwnedProcessesAbsent(ctx, root, 61001)
			if kind == "absent" {
				if err != nil || !digestPattern.MatchString(hash) {
					t.Fatal("absence", err)
				}
			} else if err == nil {
				t.Fatal("unsafe inventory accepted")
			}
		})
	}
}
