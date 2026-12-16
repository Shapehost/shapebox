package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestLaunchDirectorySync(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	jail := filepath.Join(workspace, "persistent-disks", "machine", "jails", "firecracker", "instance", "root")
	if err := os.MkdirAll(jail, 0700); err != nil {
		t.Fatal(err)
	}
	order := []string{"dir:root", "dir:instance", "dir:firecracker", "dir:jails", "dir:machine", "dir:persistent-disks", "dir:workspace"}
	for _, tc := range []struct {
		name  string
		count int
		want  error
	}{
		{"already canceled", 0, context.Canceled},
		{"after jail", 1, context.Canceled},
		{"after intermediate", 4, context.Canceled},
		{"after workspace", len(order), context.Canceled},
		{"sync failure", 3, syscall.EIO},
		{"complete", len(order), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.count == 0 {
				cancel()
			}
			var observed []string
			setDurableHook(t, func(op durableOp) error {
				if op.Kind != "dirfsync" {
					t.Fatalf("unexpected operation %s", op.Kind)
				}
				if !op.Done {
					observed = append(observed, op.Label)
					if len(observed) == tc.count && tc.want == syscall.EIO {
						return syscall.EIO
					}
				} else if op.Err == nil && len(observed) == tc.count && tc.want == context.Canceled {
					cancel()
				}
				return nil
			})
			err := syncLaunchDirectories(ctx, jail, workspace)
			if !errors.Is(err, tc.want) || !slices.Equal(observed, order[:tc.count]) {
				t.Fatalf("syncs %v error %v, want %v error %v", observed, err, order[:tc.count], tc.want)
			}
		})
	}
	t.Run("invalid boundary", func(t *testing.T) {
		setDurableHook(t, func(op durableOp) error { t.Fatalf("unexpected sync %s", op.Label); return syscall.EIO })
		for _, boundary := range []string{"", workspace + "/", workspace + "-other", jail, filepath.Join(jail, "child")} {
			if err := syncLaunchDirectories(t.Context(), jail, boundary); !errors.Is(err, ErrInvalid) {
				t.Errorf("workspace %q: %v", boundary, err)
			}
		}
	})
}
