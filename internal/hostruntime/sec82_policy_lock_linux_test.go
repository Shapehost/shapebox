package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// Supply the release-pinned firecracker and jailer as non-executable files
// under protected ancestry. Both calls hold the workspace lock throughout.
// The valid profile must reach the lock after validation, before observation.
func TestSEC82RunWithPolicyWorkspaceBusy(t *testing.T) {
	inputs := os.Getenv("SHAPEBOX_TEST_POLICY_ARTIFACTS")
	if inputs == "" {
		t.Skip("set SHAPEBOX_TEST_POLICY_ARTIFACTS to protected offline release inputs")
	}
	requireRoot(t, "RunWithPolicy verifies protected scratch and inputs")
	pinned := func(name, digest string) Artifact {
		t.Helper()
		path := filepath.Join(inputs, name)
		if err := trusted(path, false); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0111 != 0 {
			t.Fatalf("%s must be non-executable test data", name)
		}
		return Artifact{Path: path, SHA256: digest}
	}
	scratch := t.TempDir()
	synthetic := func(name string) Artifact {
		t.Helper()
		path := filepath.Join(scratch, name)
		data := []byte(name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return Artifact{Path: path, SHA256: generationDigest(data)}
	}
	p := Profile{
		Version: 1, Workspace: t.TempDir(), UID: 61001, GID: 61001,
		Firecracker: pinned("firecracker", firecrackerSHA),
		Jailer:      pinned("jailer", jailerSHA),
		Kernel:      synthetic("kernel"), RootFS: synthetic("root"), DataDisk: synthetic("data"),
	}
	if err := os.Chmod(p.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	observe := func(context.Context, string) (string, error) {
		t.Error("policy observer reached despite held workspace lock")
		return "", ErrInvalid
	}
	check := func(profile Profile) error {
		t.Helper()
		got, err := RunWithPolicy(t.Context(), profile, testID, observe)
		if !reflect.DeepEqual(got, Receipt{}) {
			t.Fatal("refusal returned a receipt")
		}
		entries, readErr := os.ReadDir(p.Workspace)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("workspace after refusal: %v, %v", entries, readErr)
		}
		return err
	}
	// A lock refusal alone would also pass if validation moved after locking.
	unpinned := p
	unpinned.Jailer = synthetic("unqualified-jailer")
	if err := check(unpinned); err == nil || err.Error() != "Firecracker/jailer v1.16.0 pins required" {
		t.Fatalf("expected release pin refusal before locking, got %v", err)
	}
	if err := check(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected workspace contention after validation, got %v", err)
	}
}
