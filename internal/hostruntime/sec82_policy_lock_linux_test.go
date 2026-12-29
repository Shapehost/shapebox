package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

func sec82SyntheticArtifact(t *testing.T, name string) Artifact {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	data := []byte(name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return Artifact{Path: path, SHA256: generationDigest(data)}
}

// Supply the release-pinned firecracker and jailer as non-executable files
// under protected ancestry. All guest artifacts are synthetic.
func sec82PolicyProfile(t *testing.T, inputs string) Profile {
	t.Helper()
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
	p := Profile{
		Version: 1, Workspace: t.TempDir(), UID: 61001, GID: 61001,
		Firecracker: pinned("firecracker", firecrackerSHA),
		Jailer:      pinned("jailer", jailerSHA),
		Kernel:      sec82SyntheticArtifact(t, "kernel"),
		RootFS:      sec82SyntheticArtifact(t, "root"),
		DataDisk:    sec82SyntheticArtifact(t, "data"),
	}
	if err := os.Chmod(p.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

// The valid profile must reach the workspace lock after validation and the
// recovery fence after locking, before observation.
func TestSEC82RunWithPolicyWorkspaceBusy(t *testing.T) {
	inputs := os.Getenv("SHAPEBOX_TEST_POLICY_ARTIFACTS")
	if inputs == "" {
		t.Skip("set SHAPEBOX_TEST_POLICY_ARTIFACTS to protected offline release inputs")
	}
	p := sec82PolicyProfile(t, inputs)
	lock, err := os.Open(p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	observe := func(context.Context, string) (string, error) {
		t.Error("policy observer reached despite admission refusal")
		return "", ErrInvalid
	}
	check := func(t *testing.T, profile Profile) error {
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
	unpinned.Jailer = sec82SyntheticArtifact(t, "unqualified-jailer")
	if err := check(t, unpinned); err == nil || err.Error() != "Firecracker/jailer v1.16.0 pins required" {
		t.Fatalf("expected release pin refusal before locking, got %v", err)
	}
	if err := check(t, p); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected workspace contention after validation, got %v", err)
	}

	if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	t.Run("protected recovery fence after locking", func(t *testing.T) {
		layout := hostpathtest.NewLayout(t)
		defer layout.Close()
		identity, err := RecoveryRegistryIdentity(layout.Root)
		if err != nil {
			t.Fatal(err)
		}
		bound := WithRecoveryState(p, layout.Root, identity)
		if err := recoveryAdmissionFence(bound); err != nil {
			t.Fatal("fresh registry", err)
		}
		if err := os.Symlink(layout.Outside, filepath.Join(layout.Root, rebootRootKey(p.Workspace))); err != nil {
			t.Fatal(err)
		}
		layout.Arm(t)
		if err := check(t, bound); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("expected recovery refusal after locking, got %v", err)
		}
		layout.Check(t, "release-pinned policy admission")
	})

	// Exercise the operations scan separately, with the same input checks
	// and a fixture generation in place of host cgroups. No guest runs.
	t.Run("operations journal with fixture generation", func(t *testing.T) {
		layout := hostpathtest.NewLayout(t)
		defer layout.Close()
		q := p
		q.Workspace = layout.Root
		dir := filepath.Join(q.Workspace, operationsJournalName)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(layout.Outside, "secret"), filepath.Join(dir, testID+".intent.json")); err != nil {
			t.Fatal(err)
		}
		layout.Arm(t)
		if err := validateProfileArtifacts(t.Context(), q, profileWorkspace, true); err != nil {
			t.Fatal(err)
		}
		observed := false
		generation := policyGenerationFrom(fixedGeneration, func(context.Context, string) (string, error) {
			observed = true
			return sec16Hash, nil
		})
		runner := new(fakeRunner)
		got, err := run(t.Context(), q, testID, runner, generation)
		if !observed || runner.calls != 0 || !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, Receipt{}) {
			t.Fatalf("observed=%v runs=%d refusal=%v", observed, runner.calls, err)
		}
		layout.Check(t, "verified policy operations")
	})
}
