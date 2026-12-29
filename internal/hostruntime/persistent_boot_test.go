package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPersistentBootInodeMinima(t *testing.T) {
	for _, tc := range []struct {
		name            string
		profile         Profile
		fresh, prepared uint64
	}{
		{"kernel", Profile{}, 10, 3},
		{"kernel and initrd", Profile{Initrd: &Artifact{}}, 11, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := persistentBootInodes(tc.profile, false); got != tc.fresh {
				t.Fatalf("fresh boot needs %d inodes, got %d", tc.fresh, got)
			}
			if got := persistentBootInodes(tc.profile, true); got != tc.prepared {
				t.Fatalf("prepared boot needs %d inodes, got %d", tc.prepared, got)
			}
			if got := restartInodes(tc.profile, restartPhase{}); got != 7 {
				t.Fatalf("new restart jail needs 7 inodes, got %d", got)
			}
			// A crash can leave just the intent record, with no staging
			// directory or partial disks to reclaim before rebuilding.
			intent := restartPhase{Record: restartRecord{Spec: RestartSpec{Generation: 2}}}
			if got := restartInodes(tc.profile, intent); got != 7 {
				t.Fatalf("intent-only restart needs 7 inodes, got %d", got)
			}
			if got := restartInodes(tc.profile, restartPhase{Prepared: true}); got != tc.prepared {
				t.Fatalf("prepared restart needs %d inodes, got %d", tc.prepared, got)
			}
		})
	}
}

func restartTestRecord() restartRecord {
	previous, id := strings.Repeat("a", 32), strings.Repeat("b", 32)
	digest := strings.Repeat("c", 64)
	return restartRecord{
		Version: 1, Scope: "persistent_linux_restart", ProfileSHA256: digest,
		Spec: RestartSpec{OperationID: id, CommandSHA256: digest, PreviousOperationID: previous, PreviousCommandSHA256: digest, DiskOwnerOperationID: previous, Generation: 2},
		Root: retainedDiskSeal{SHA256: digest, Bytes: 1, Device: 1, Inode: 1},
		Data: retainedDiskSeal{SHA256: digest, Bytes: 1, Device: 1, Inode: 2}, PreparedAt: time.Now().UTC(),
	}
}

// Exercise the restart reader across durable boundaries. An intent already
// carries PreparedAt, even before either successor disk exists.
func TestRestartInodesFromDurableLineage(t *testing.T) {
	workspace := t.TempDir()
	r := restartTestRecord()
	previous, id := r.Spec.PreviousOperationID, r.Spec.OperationID
	for _, step := range []struct {
		name string
		need uint64
	}{
		{id + ".intent.json", 7},
		{id + ".prepared.json", 4},
		{previous + ".successor.json", 4},
		{previous + ".retired.json", 4},
		{id + ".launch.json", 4},
	} {
		if err := writeRestartPhase(workspace, step.name, r); err != nil {
			t.Fatal(err)
		}
		lineage, err := readRestartLineage(workspace)
		if err != nil {
			t.Fatal(err)
		}
		phase, ok := lineage.Records[id]
		if phase.Launch != (step.name == id+".launch.json") || lineage.Successors[previous] != id {
			t.Fatalf("%s lost restart lineage or launch state", step.name)
		}
		if !ok || phase.Record.PreparedAt.IsZero() || restartInodes(Profile{Initrd: &Artifact{}}, phase) != step.need {
			t.Fatalf("%s expected %d payload inodes from persisted phase", step.name, step.need)
		}
	}
	if err := os.Remove(filepath.Join(workspace, "persistent-lineage", id+".prepared.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readRestartLineage(workspace); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("lost preparation marker did not block restart", err)
	}
}
