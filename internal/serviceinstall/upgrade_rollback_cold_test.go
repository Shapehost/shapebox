//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

const rollbackObservationChild = "SHAPEBOX_TEST_ROLLBACK_OBSERVATION"

// Only synthetic observations cross the pipe. The child has neither the
// installation lock nor the snapshot signing key. Exit without running
// cleanup at the requested write boundary or after returning the digest.
func TestRollbackObservationWriter(t *testing.T) {
	if os.Getenv(rollbackObservationChild) != "1" {
		t.Skip("child of the signed rollback replay")
	}
	node, plan := os.Getenv("TEST_NODE"), os.Getenv("TEST_PLAN")
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, int64(rollbackObservationLimit)+1))
	if err != nil || len(raw) > int(rollbackObservationLimit) {
		t.Fatal("invalid observation input")
	}
	e, err := decodeRollbackObservation(node, plan, raw)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	store := rollbackObservationStore{dir: dir, node: node, plan: plan, syncFile: (*os.File).Sync}
	if boundary := os.Getenv("TEST_OBSERVATION_EXIT"); boundary != "" {
		fileSynced := false
		store.syncFile = func(f *os.File) error {
			if f == dir {
				if !fileSynced || boundary != "directory_sync" {
					t.Fatal("unexpected observation directory sync")
				}
				if err := f.Sync(); err != nil {
					t.Fatal(err)
				}
				os.Exit(76)
			}
			if fileSynced {
				t.Fatal("repeated observation file sync")
			}
			if boundary == "written" {
				os.Exit(74)
			}
			if err := f.Sync(); err != nil {
				t.Fatal(err)
			}
			fileSynced = true
			if boundary == "file_sync" {
				os.Exit(75)
			}
			return nil
		}
	}
	digest, err := store.store(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	if digest != hash(raw) {
		t.Fatal("unexpected observation digest")
	}
	n, err := os.Stdout.WriteString(digest)
	if err != nil || n != len(digest) {
		t.Fatal("failed to return observation digest")
	}
	os.Exit(73)
}

type coldObservationPin struct {
	Root, Node, Plan, Digest string
}

func (p coldObservationPin) load(step context.Context) (rollbackWitnessEvidence, error) {
	dir, err := os.Open(p.Root)
	if err != nil {
		return rollbackWitnessEvidence{}, ErrRecoveryRequired
	}
	store := rollbackObservationStore{dir: dir, node: p.Node, plan: p.Plan, syncFile: (*os.File).Sync}
	got, err := store.load(step, p.Digest)
	if dir.Close() != nil || err != nil {
		return rollbackWitnessEvidence{}, ErrRecoveryRequired
	}
	return got, nil
}

// Wait for process exit before accepting the stored record. Each challenge
// reopens the observer directory and reads the externally pinned bytes.
func coldRollbackObserver(t *testing.T, parent context.Context, node string, e rollbackWitnessEvidence) coldObservationPin {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	digest := runObservationWriter(t, parent, root, node, e, "")
	pin := coldObservationPin{root, node, e.baseline.plan, digest}
	if got, err := pin.load(parent); err != nil || got != e {
		t.Fatal("lost original restart observation after writer exit")
	}
	return pin
}

func runObservationWriter(t *testing.T, parent context.Context, root, node string, e rollbackWitnessEvidence, boundary string) string {
	t.Helper()
	plan := e.baseline.plan
	raw, err := encodeRollbackObservation(node, plan, e)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRollbackObservationWriter$")
	cmd.Dir = root
	cmd.Env = []string{rollbackObservationChild + "=1", "TEST_NODE=" + node, "TEST_PLAN=" + plan, "TEST_OBSERVATION_EXIT=" + boundary}
	cmd.Stdin = bytes.NewReader(raw)
	var output bytes.Buffer
	cmd.Stdout = &output
	err = cmd.Run()
	exit, ok := err.(*exec.ExitError)
	digest := output.String()
	want, known := map[string]int{"": 73, "written": 74, "file_sync": 75, "directory_sync": 76}[boundary]
	if !known || !ok || exit.ExitCode() != want || ctx.Err() != nil {
		t.Fatal("observer missed requested exit", boundary, err)
	}
	if boundary == "" && digest != hash(raw) || boundary != "" && digest != "" {
		t.Fatal("unexpected observer output at exit", boundary)
	}
	return digest
}
