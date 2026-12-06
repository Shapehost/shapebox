package checkpoint

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// CKP-10 S0: the test-only damage injector on a real store and the held
// corpus (docs/design/checkpoint-damaged-recovery.md §7.3, §7.4). Each kind
// damages one published, source-exited checkpoint the way its class
// describes, names the per-object states a read-only diagnosis must observe
// (S1's reader, TestDamageReaderDiagnosesEveryCorpusKind, reports them), and the class those states derive. The corpus
// then pins today's behaviour: every damaged kind is held by every strict
// store path, nothing is removed, and only D1 is accepted by the existing
// integrity inspector. Later slices turn rows from held into recovered and
// keep the rest asserting held.
//
// Not built here: D5 (persistent EIO). It needs a device-mapper or FUSE error
// target on a lab root (the C4 tooling of the M5 exit-gate audit); a plain
// test cannot make a regular file return EIO. Chown needs root and is skipped
// without it.

type damageKind struct {
	name  string
	class string
	// strictAccepts marks the one kind the strict verifier accepts: the
	// intact control. Since CKP-110 the provenance record must exist, be
	// valid and name the exact directory and object identities, so a
	// content-identical substitution, an invalid record and a missing record
	// (owner decision 2026-12-04) are refused (see
	// TestDamageCorpusHeldByEveryStrictPath).
	strictAccepts bool
	states        map[string]string // object name -> state; absent means intact
	dirSub        bool
	extra         bool
	root          bool
	inject        func(t *testing.T, root string, m Manifest)
}

func objectPath(root string, m Manifest, name string) string {
	switch name {
	case ProvenanceObjectName, OwnershipObjectName:
		return filepath.Join(root, m.CheckpointID+name)
	}
	return filepath.Join(root, m.CheckpointID, name)
}

func flipByte(name string) func(*testing.T, string, Manifest) {
	return func(t *testing.T, root string, m Manifest) { damageOriginal(t, root, m, name) }
}

func unlinkObject(name string) func(*testing.T, string, Manifest) {
	return func(t *testing.T, root string, m Manifest) {
		if e := os.Remove(objectPath(root, m, name)); e != nil {
			t.Fatal(e)
		}
	}
}

// replaceInode puts the same bytes under the same name in a new inode.
func replaceInode(name string) func(*testing.T, string, Manifest) {
	return func(t *testing.T, root string, m Manifest) {
		path := objectPath(root, m, name)
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path+".new", raw, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Rename(path+".new", path); e != nil {
			t.Fatal(e)
		}
	}
}

func damageKinds() []damageKind {
	mm := func(pairs ...string) map[string]string {
		out := map[string]string{}
		for i := 0; i < len(pairs); i += 2 {
			out[pairs[i]] = pairs[i+1]
		}
		return out
	}
	kinds := []damageKind{
		{name: "intact", strictAccepts: true, class: DamageIntact, inject: func(*testing.T, string, Manifest) {}},
		{name: "flip-memory", class: DamageD1, states: mm(MemoryFileName, ObjectDigestMismatch), inject: flipByte(MemoryFileName)},
		{name: "flip-state", class: DamageD1, states: mm(StateFileName, ObjectDigestMismatch), inject: flipByte(StateFileName)},
		{name: "flip-memory-and-state", class: DamageD1, states: mm(MemoryFileName, ObjectDigestMismatch, StateFileName, ObjectDigestMismatch), inject: func(t *testing.T, root string, m Manifest) {
			damageOriginal(t, root, m, MemoryFileName)
			damageOriginal(t, root, m, StateFileName)
		}},
		{name: "flip-root", class: DamageD2, states: mm(RootFileName, ObjectDigestMismatch), inject: flipByte(RootFileName)},
		{name: "flip-data", class: DamageD2, states: mm(DataFileName, ObjectDigestMismatch), inject: flipByte(DataFileName)},
		{name: "flip-manifest", class: DamageD2, states: mm(manifestFileName, ObjectDigestMismatch), inject: flipByte(manifestFileName)},
		{name: "flip-data-and-memory", class: DamageD2, states: mm(DataFileName, ObjectDigestMismatch, MemoryFileName, ObjectDigestMismatch), inject: func(t *testing.T, root string, m Manifest) {
			damageOriginal(t, root, m, DataFileName)
			damageOriginal(t, root, m, MemoryFileName)
		}},
		{name: "extra-entry", class: DamageD3, extra: true, inject: func(t *testing.T, root string, m Manifest) {
			if e := os.WriteFile(filepath.Join(root, m.CheckpointID, "unexpected.bin"), []byte("x"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{name: "replace-state-inode", class: DamageD4, states: mm(StateFileName, ObjectSubstituted), inject: replaceInode(StateFileName)},
		{name: "replace-root-inode", class: DamageD4, states: mm(RootFileName, ObjectSubstituted), inject: replaceInode(RootFileName)},
		{name: "replace-directory", class: DamageD4, dirSub: true, inject: func(t *testing.T, root string, m Manifest) {
			dir := filepath.Join(root, m.CheckpointID)
			if e := os.Rename(dir, dir+".old"); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			for _, n := range collectionNames {
				if e := os.Rename(filepath.Join(dir+".old", n), filepath.Join(dir, n)); e != nil {
					t.Fatal(e)
				}
			}
			if e := os.Remove(dir + ".old"); e != nil {
				t.Fatal(e)
			}
		}},
		{name: "replace-manifest-inode", class: DamageD4, states: mm(manifestFileName, ObjectSubstituted), inject: replaceInode(manifestFileName)},
		{name: "replace-memory-inode", class: DamageD4, states: mm(MemoryFileName, ObjectSubstituted), inject: replaceInode(MemoryFileName)},
		{name: "chmod-state", class: DamageD4, states: mm(StateFileName, ObjectMetadataChanged), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.Chmod(objectPath(root, m, StateFileName), 0400); e != nil {
				t.Fatal(e)
			}
		}},
		{name: "truncate-state", class: DamageD4, states: mm(StateFileName, ObjectMetadataChanged), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.Truncate(objectPath(root, m, StateFileName), 1); e != nil {
				t.Fatal(e)
			}
		}},
		{name: "hardlink-memory", class: DamageD4, states: mm(MemoryFileName, ObjectMetadataChanged), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.Link(objectPath(root, m, MemoryFileName), filepath.Join(root, "extra-link")); e != nil {
				t.Fatal(e)
			}
		}},
		{name: "chown-state", class: DamageD4, root: true, states: mm(StateFileName, ObjectMetadataChanged), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.Chown(objectPath(root, m, StateFileName), os.Geteuid()+1, os.Getegid()); e != nil {
				t.Fatal(e)
			}
		}},
		// Same uid, other group: only provenance identity notices it.
		{name: "chgrp-state", class: DamageD4, root: true, states: mm(StateFileName, ObjectMetadataChanged), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.Chown(objectPath(root, m, StateFileName), os.Geteuid(), os.Getegid()+1); e != nil {
				t.Fatal(e)
			}
		}},
		// A deleted record, or a legacy checkpoint published before records
		// existed: the strict paths cannot tell them apart, so both are held
		// (CKP-110; checkpoint-damaged-recovery.md §6 Q9, owner decision
		// 2026-12-04).
		{name: "delete-provenance", class: DamageD6, states: mm(ProvenanceObjectName, ObjectMissing), inject: unlinkObject(ProvenanceObjectName)},
		{name: "delete-provenance-and-flip-memory", class: DamageD6, states: mm(ProvenanceObjectName, ObjectMissing, MemoryFileName, ObjectDigestMismatch), inject: func(t *testing.T, root string, m Manifest) {
			unlinkObject(ProvenanceObjectName)(t, root, m)
			damageOriginal(t, root, m, MemoryFileName)
		}},
		{name: "corrupt-provenance", class: DamageD7, states: mm(ProvenanceObjectName, ObjectDigestMismatch), inject: func(t *testing.T, root string, m Manifest) {
			if e := os.WriteFile(objectPath(root, m, ProvenanceObjectName), []byte("{}\n"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		// Without a usable record the reader cannot see that the state
		// file's inode changed: the content and the store's metadata are
		// intact (S1, damage_reader.go). D7 wins either way.
		{name: "corrupt-provenance-and-replace-state", class: DamageD7, states: mm(ProvenanceObjectName, ObjectDigestMismatch), inject: func(t *testing.T, root string, m Manifest) {
			replaceInode(StateFileName)(t, root, m)
			if e := os.WriteFile(objectPath(root, m, ProvenanceObjectName), []byte("{}\n"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, n := range collectionNames {
		kinds = append(kinds, damageKind{name: "unlink-" + n, class: DamageD3, states: mm(n, ObjectMissing), inject: unlinkObject(n)})
	}
	return kinds
}

// expectedObservations is what a diagnosis of the kind must report.
func (k damageKind) expectedObservations() ([7]ObjectObservation, DirectoryObservation) {
	var out [7]ObjectObservation
	for i, n := range DamageObjectNames {
		state := ObjectIntact
		if s, ok := k.states[n]; ok {
			state = s
		}
		out[i] = ObjectObservation{Name: n, State: state}
	}
	dir := DirectoryObservation{Substituted: k.dirSub}
	if k.extra {
		dir.Foreign = []string{strings.Repeat("f", 64)}
	}
	return out, dir
}

type treeEntry struct {
	path  string
	ino   uint64
	size  int64
	mode  fs.FileMode
	links uint64
}

// storeTree is every path under root with its identity, so a held kind can
// prove nothing was removed, replaced or added by the refused operations.
func storeTree(t *testing.T, root string) []treeEntry {
	t.Helper()
	var out []treeEntry
	e := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("no stat")
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, treeEntry{rel, uint64(st.Ino), info.Size(), info.Mode(), uint64(st.Nlink)})
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// Every kind's named states derive exactly its class, and the class the
// design gives it.
func TestDamageCorpusExpectedObservationsDeriveTheirClass(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range damageKinds() {
		objects, dir := k.expectedObservations()
		if got := DeriveDamageClass(objects, dir); got != k.class {
			t.Errorf("%s: derived %s, want %s", k.name, got, k.class)
		}
		seen[k.class] = true
	}
	// D5 is the one class without an injector (needs an error target).
	for _, c := range []string{DamageIntact, DamageD1, DamageD2, DamageD3, DamageD4, DamageD6, DamageD7} {
		if !seen[c] {
			t.Errorf("no corpus kind for %s", c)
		}
	}
}

// The held corpus: each kind injected into a real published, source-exited
// checkpoint. A damaged kind is refused by every strict store path, the
// integrity inspector accepts only D1, and the store tree is unchanged by the
// refusals. The strictAccepts kind (the intact control) is accepted by Verify
// and ClaimResume; the integrity inspector still gives it no evidence. Since
// CKP-110 a content-identical substituted inode or directory, a changed group,
// an invalid provenance record and a missing one (legacy included) are
// refused like every other damaged kind.
func TestDamageCorpusHeldByEveryStrictPath(t *testing.T) {
	for _, k := range damageKinds() {
		t.Run(k.name, func(t *testing.T) {
			if k.root && os.Geteuid() != 0 {
				t.Skip("chown needs root")
			}
			s, root, m, src := storeFixture(t)
			ctx := context.Background()
			if _, e := s.Publish(ctx, m, src); e != nil {
				t.Fatal(e)
			}
			if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
				t.Fatal(e)
			}
			k.inject(t, root, m)
			before := storeTree(t, root)
			pin := m.SHA256()
			_, verifyErr := s.Verify(ctx, m.CheckpointID, pin)
			_, ev, inspectErr := s.InspectDiskRecovery(ctx, m.CheckpointID, pin)
			if k.strictAccepts {
				if verifyErr != nil {
					t.Fatal("content-intact kind refused by Verify", verifyErr)
				}
				// The inspector proves same-inode damage only: these have none.
				if inspectErr == nil {
					t.Fatal("content-intact kind produced integrity evidence")
				}
				if _, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); e != nil || !fresh {
					t.Fatal("content-intact kind refused by ClaimResume", e)
				}
				return
			}
			if verifyErr == nil {
				t.Fatal("Verify accepted damage")
			}
			if k.class == DamageD1 {
				if inspectErr != nil || !ev.ValidFor(m) {
					t.Fatal("D1 not accepted by the integrity inspector", inspectErr)
				}
			} else if inspectErr == nil {
				t.Fatalf("integrity inspector accepted %s", k.class)
			}
			if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); e == nil {
				t.Fatal("ClaimResume accepted damage")
			}
			if _, e := s.Retire(ctx, m.CheckpointID, pin); e == nil {
				t.Fatal("Retire accepted damage")
			}
			if _, e := s.Collect(ctx, m.CheckpointID, pin); e == nil {
				t.Fatal("Collect accepted damage")
			}
			if after := storeTree(t, root); !equalTrees(before, after) {
				t.Fatalf("a refused path changed the store:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func equalTrees(a, b []treeEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
