//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// Rename each input after its checked open. Reading the replacement would
// fail the hash. Reopening the disk paths for the combined size check would
// also fail, as the replacements are empty.
func TestSEC82ProfileUsesCheckedFilesThroughHashAndBudget(t *testing.T) {
	for name, paired := range map[string]bool{"serial": false, "paired": true} {
		t.Run(name, func(t *testing.T) {
			p, _, _, artifacts := syntheticArtifactProfile(t)
			var held []*os.File
			open := func(path string) (*os.File, error) {
				f, err := openProfileArtifact(path)
				if err != nil {
					return nil, err
				}
				held = append(held, f)
				if err := os.Rename(path, path+".held"); err != nil {
					f.Close()
					t.Fatal(err)
				}
				if err := os.WriteFile(path, nil, 0600); err != nil {
					f.Close()
					t.Fatal(err)
				}
				return f, nil
			}
			// The synthetic files pass their own hashes but cannot match
			// the release pins. Pin validation follows the budget check.
			err := verifyProfileInputs(t.Context(), p, paired, open)
			if err == nil || err.Error() != "Firecracker/jailer v1.16.0 pins required" || len(held) != len(artifacts) {
				t.Fatalf("checked %d inputs: %v", len(held), err)
			}
			for _, f := range held {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatal("checked input left open", err)
				}
			}
		})
	}
}

func TestSEC82RunWithPolicyProtectedInputs(t *testing.T) {
	p, _, _, artifacts := syntheticArtifactProfile(t)
	observe := func(context.Context, string) (string, error) {
		t.Fatal("observer reached with synthetic release inputs")
		return "", ErrInvalid
	}
	run := func(p Profile) error {
		r, err := RunWithPolicy(t.Context(), p, testID, observe)
		if !reflect.DeepEqual(r, Receipt{}) {
			t.Fatal("received a receipt for synthetic inputs")
		}
		return err
	}
	for i, mode := range []os.FileMode{0755, 0555, 0644, 0444, 0640, 0600} {
		if err := os.Chmod(artifacts[i].Path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(p); err == nil || err.Error() != "Firecracker/jailer v1.16.0 pins required" {
		t.Fatal("protected file permissions refused before release check", err)
	}

	layout := hostpathtest.NewLayout(t)
	defer layout.Close()
	if err := os.Symlink(filepath.Join(layout.Outside, "secret"), filepath.Join(layout.Root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(layout.Root, "link"), filepath.Join(layout.Root, "escape", "secret")} {
		q := p
		q.RootFS.Path = path
		layout.Arm(t)
		if err := run(q); !errors.Is(err, errUntrustedNamespace) {
			t.Fatal("expected a protected-namespace refusal", err)
		}
		layout.Check(t, "policy input")
	}
}
