package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointLifecycleFence(t *testing.T) {
	for _, kind := range []string{"absent", "empty", "intent", "unknown", "symlink", "file", "unsafe"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "persistent-checkpoints")
			switch kind {
			case "file":
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(root, path); err != nil {
					t.Fatal(err)
				}
			case "absent":
			default:
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "unsafe" {
					if err := os.Chmod(path, 0755); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "intent" || kind == "unknown" {
					if err := os.WriteFile(filepath.Join(path, kind), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			err := checkpointLifecycleFence(root)
			if (err == nil) != (kind == "absent" || kind == "empty") {
				t.Fatalf("unexpected fence result: %v", err)
			}
		})
	}
}

func TestCheckpointLifecycleEntryPointsFenceBeforeMutation(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "persistent-checkpoints")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "intent.json"), []byte("unknown"), 0600); err != nil {
		t.Fatal(err)
	}
	m := &PersistentManager{p: Profile{Workspace: root}}
	checks := []func() error{
		func() error { _, e := m.Start(context.Background(), "", ""); return e },
		func() error { _, e := m.Stop(context.Background(), ""); return e },
		func() error { _, e := m.StopAuthorized(context.Background(), "", "", ""); return e },
		func() error { _, e := m.Restart(context.Background(), RestartSpec{}); return e },
		func() error { _, e := m.Delete(context.Background(), "", "", ""); return e },
	}
	for i, check := range checks {
		if e := check(); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("entry %d: %v", i, e)
		}
	}
	b, e := os.ReadFile(filepath.Join(dir, "intent.json"))
	if e != nil || string(b) != "unknown" {
		t.Fatal("fence altered evidence")
	}
}
