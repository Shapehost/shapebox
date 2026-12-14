package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func exportFixture(t *testing.T) (*Store, string, Manifest, ExportHold) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	if _, err := s.Publish(t.Context(), m, src); err != nil {
		t.Fatal(err)
	}
	h := fixtureExportHold(m)
	if err := s.BeginExportHold(t.Context(), h); !errors.Is(err, ErrConflict) {
		t.Fatal("before source exit", err)
	}
	if _, err := s.RecordSourceExit(t.Context(), h.CheckpointID, h.ManifestSHA256, sourceProof(m)); err != nil {
		t.Fatal(err)
	}
	return s, root, m, h
}

func TestExportHoldExclusion(t *testing.T) {
	ctx := t.Context()
	s, root, m, h := exportFixture(t)
	if err := s.BeginExportHold(ReadOnlyContext(ctx), h); err == nil {
		t.Fatal("read-only begin")
	}
	if err := s.BeginExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = other.BeginExportHold(ctx, h); err != nil {
		t.Fatal("replay", err)
	}
	id, pin := h.CheckpointID, h.ManifestSHA256
	if _, _, err := other.InspectDiskRecovery(ctx, id, pin); err == nil {
		t.Fatal("disk recovery allowed")
	}
	if _, fresh, err := other.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); err == nil || fresh {
		t.Fatal("claim allowed")
	}
	if _, err := other.Retire(ctx, id, pin); err == nil {
		t.Fatal("retirement allowed")
	}
	if _, err := other.Collect(ctx, id, pin); err == nil {
		t.Fatal("collection allowed")
	}
	if err := other.ReleaseExportHold(ReadOnlyContext(ctx), h); err == nil {
		t.Fatal("read-only release")
	}
	for _, bad := range []ExportHold{{id, pin, strings.Repeat("b", 32), h.CommandSHA256}, {id, pin, h.OperationID, strings.Repeat("c", 64)}, {id, strings.Repeat("d", 64), h.OperationID, h.CommandSHA256}, {id, pin, "../", h.CommandSHA256}} {
		if other.BeginExportHold(ctx, bad) == nil || other.ReleaseExportHold(ctx, bad) == nil {
			t.Fatal("foreign hold accepted")
		}
	}
	if err := other.ReleaseExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseExportHold(ctx, h); err != nil {
		t.Fatal("release replay", err)
	}
	if _, err = s.Retire(ctx, id, pin); err != nil {
		t.Fatal(err)
	}
	if err = s.BeginExportHold(ctx, h); !errors.Is(err, ErrConflict) {
		t.Fatal("late begin", err)
	}
	if _, err = s.Collect(ctx, id, pin); err != nil {
		t.Fatal(err)
	}
}

func TestExportHoldRefusesForeignEntries(t *testing.T) {
	ctx := t.Context()
	s, root, _, h := exportFixture(t)
	path := filepath.Join(root, exportName(h.CheckpointID))
	refuse := func() {
		t.Helper()
		if s.BeginExportHold(ctx, h) == nil || s.ReleaseExportHold(ctx, h) == nil {
			t.Fatal("accepted foreign object")
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("lost foreign object", err)
		}
	}
	if err := os.Symlink(root, path); err != nil {
		t.Fatal(err)
	}
	refuse()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.BeginExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse()
}

func TestExportHoldInterrupted(t *testing.T) {
	ctx := t.Context()
	s, root, _, h := exportFixture(t)
	fail := func(kind, label string, done bool, op func() error) {
		t.Helper()
		defer func() { durableHook = nil }()
		durableHook = func(e durableOp) error {
			if e.Kind == kind && e.Label == label && e.Done == done {
				return unix.EIO
			}
			return nil
		}
		if err := op(); !errors.Is(err, unix.EIO) {
			t.Fatalf("fault %s %s: %v", kind, label, err)
		}
	}
	name := exportName(h.CheckpointID)
	for _, test := range []struct {
		kind, label   string
		done, release bool
	}{
		{"fsync", "metadata-temp:" + name, false, false},
		{"link", "metadata-record:" + name, true, false},
		{"dirfsync", "metadata-root:" + name, true, false},
		{"unlink", "export-release", false, true},
		{"unlink", "export-release", true, true},
		{"dirfsync", "export-root", false, true},
	} {
		if err := s.ReleaseExportHold(ctx, h); err != nil {
			t.Fatal(err)
		}
		op := (*Store).BeginExportHold
		if test.release {
			if err := s.BeginExportHold(ctx, h); err != nil {
				t.Fatal(err)
			}
			op = (*Store).ReleaseExportHold
		}
		fail(test.kind, test.label, test.done, func() error { return op(s, ctx, h) })
		other, err := Open(root, testOwner())
		if err != nil {
			t.Fatal(err)
		}
		err = op(other, ctx, h)
		other.Close()
		if err != nil {
			t.Fatal("reopen", err)
		}
	}
}

func TestExportHoldDiagnosisAndDamage(t *testing.T) {
	ctx := t.Context()
	s, root, m, h := exportFixture(t)

	if err := s.BeginExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	checkDiagnosis := func() {
		if _, err := s.DiagnoseDamage(ctx, m, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches); !errors.Is(err, ErrBusy) {
			t.Fatal("diagnosis under hold", err)
		}
	}
	checkDiagnosis()
	if _, o, err := s.ReadOwnershipMetadata(ctx, h.CheckpointID, h.ManifestSHA256); err != nil || o.Phase != "source_exited" {
		t.Fatal("lost accounting metadata", err)
	}
	f, err := os.OpenFile(filepath.Join(root, h.CheckpointID, StateFileName), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	checkDiagnosis()
	if s.BeginExportHold(ctx, h) == nil {
		t.Fatal("replayed damaged payload")
	}
	if _, _, err = s.InspectDiskRecovery(ctx, h.CheckpointID, h.ManifestSHA256); !errors.Is(err, ErrBusy) {
		t.Fatal("recovery while held", err)
	}
	if err = s.ReleaseExportHold(ctx, h); err != nil {
		t.Fatal("damaged release", err)
	}
	if _, ev, err := s.InspectDiskRecovery(ctx, h.CheckpointID, h.ManifestSHA256); err != nil || !ev.ValidFor(m) {
		t.Fatal("lost damage evidence", err)
	}
}

func TestExportHoldRacesRetirement(t *testing.T) {
	ctx := t.Context()
	s, root, _, h := exportFixture(t)
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	result := make(chan error, 1)
	go func() { result <- s.BeginExportHold(ctx, h) }()
	_, retire := other.Retire(ctx, h.CheckpointID, h.ManifestSHA256)
	begin := <-result
	if (begin == nil) == (retire == nil) {
		t.Fatalf("begin %v, retirement %v", begin, retire)
	}
	if begin == nil {
		if err = s.ReleaseExportHold(ctx, h); err != nil {
			t.Fatal(err)
		}
		if _, err = other.Retire(ctx, h.CheckpointID, h.ManifestSHA256); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = other.Collect(ctx, h.CheckpointID, h.ManifestSHA256); err != nil {
		t.Fatal(err)
	}
}

func TestExportHoldConflictingHistory(t *testing.T) {
	s, root, _, h := exportFixture(t)
	for _, suffix := range []string{".collection-intent.json", ".collected.json", ".ordinary-collection-intent.json", ".ordinary-collected.json"} {
		path := filepath.Join(root, h.CheckpointID+suffix)
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.BeginExportHold(t.Context(), h); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("%s: %v", suffix, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	foreign := strings.Repeat("c", 32)
	if err := os.WriteFile(filepath.Join(root, exportName(foreign)), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublicationTrace(t.Context(), foreign); !errors.Is(err, ErrBusy) {
		t.Fatal("hold mistaken for absent publication", err)
	}
}

func fixtureExportHold(m Manifest) ExportHold {
	return ExportHold{m.CheckpointID, m.SHA256(), strings.Repeat("3", 32), strings.Repeat("4", 64)}
}

func TestExportHoldProcessDeath(t *testing.T) {
	ctx := t.Context()
	s, root, m, h := exportFixture(t)
	for _, prefix := range []string{"metadata-temp-synced:", "metadata-linked:", "metadata-temp-unlinked:"} {
		runFaultChild(t, faultChildSpec{root, m, "begin-export", prefix + exportName(m.CheckpointID)})
		if err := s.BeginExportHold(ctx, h); err != nil {
			t.Fatal(prefix, err)
		}
		if temps := faultTemps(t, root); len(temps) > 0 {
			t.Fatal("orphan temporary", temps)
		}
		if _, err := s.Retire(ctx, h.CheckpointID, h.ManifestSHA256); !errors.Is(err, ErrBusy) {
			t.Fatal("not held", err)
		}
		runFaultChild(t, faultChildSpec{root, m, "release-export", "export-unlinked"})
		if err := s.ReleaseExportHold(ctx, h); err != nil {
			t.Fatal("release replay", err)
		}
		if _, err := s.Verify(ctx, h.CheckpointID, h.ManifestSHA256); err != nil {
			t.Fatal(err)
		}
	}
}
