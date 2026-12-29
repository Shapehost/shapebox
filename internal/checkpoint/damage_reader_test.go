package checkpoint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// CKP-10 slice S1: the read-only diagnosis on a real store. Every corpus kind
// of damage_corpus_test.go is diagnosed with exactly the per-object states it
// names and the class they derive, the diagnosis is a canonical v1 value, and
// the store tree is unchanged by the diagnosis.

var damageSourceMatches = SourceDiskObservation{Status: SourceDiskMatches}

// publishedDamageFixture publishes m and records its source exit.
func publishedDamageFixture(t *testing.T) (*Store, string, Manifest) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	return s, root, m
}

func diagnose(t *testing.T, s *Store, m Manifest) DamageDiagnosis {
	t.Helper()
	d, e := s.DiagnoseDamage(context.Background(), m, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches)
	if e != nil {
		t.Fatal("diagnosis", e)
	}
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	back, e := DecodeDamageDiagnosis(raw)
	if e != nil || back.SHA256() != d.SHA256() {
		t.Fatal("diagnosis is not a canonical v1 value", e)
	}
	return d
}

func TestDamageReaderDiagnosesEveryCorpusKind(t *testing.T) {
	for _, k := range damageKinds() {
		t.Run(k.name, func(t *testing.T) {
			if k.root && os.Geteuid() != 0 {
				t.Skip("chown needs root")
			}
			s, root, m := publishedDamageFixture(t)
			k.inject(t, root, m)
			before := storeTree(t, root)
			d := diagnose(t, s, m)
			if after := storeTree(t, root); !equalTrees(before, after) {
				t.Fatalf("the diagnosis changed the store:\nbefore %v\nafter  %v", before, after)
			}
			if d.Class != k.class {
				t.Fatalf("class %s, want %s", d.Class, k.class)
			}
			want, dir := k.expectedObservations()
			for i, o := range d.Objects {
				if o.Name != want[i].Name || o.State != want[i].State {
					t.Errorf("%s: %s, want %s", o.Name, o.State, want[i].State)
				}
			}
			if d.Directory.Substituted != dir.Substituted || (len(d.Directory.Foreign) > 0) != (len(dir.Foreign) > 0) {
				t.Errorf("directory %+v, want %+v", d.Directory, dir)
			}
			if d.OwnershipPhase != "source_exited" || d.OwnershipRevision != 1 {
				t.Errorf("ownership %s/%d", d.OwnershipPhase, d.OwnershipRevision)
			}
			if d.SourceRoot != damageSourceMatches || d.SourceData != damageSourceMatches || d.Trigger != DamageTriggerResumePreclaim || d.CheckpointID != m.CheckpointID || d.ManifestSHA256 != m.SHA256() {
				t.Error("context not carried", d.SourceRoot, d.SourceData, d.Trigger)
			}
			// Expected identities come from provenance only when it is intact.
			published := want[5].State == ObjectIntact
			for i := 0; i < 5; i++ {
				if (d.Objects[i].Expected.Inode != 0) != published || d.Objects[i].Expected.SHA256 == "" {
					t.Errorf("%s expected identity %+v (provenance intact %v)", d.Objects[i].Name, d.Objects[i].Expected, published)
				}
			}
		})
	}
}

// A name that is not a regular file is substituted with its identity and no
// digest: a symbolic link (never followed), a FIFO (never read) and a
// directory replaced by a symbolic link.
func TestDamageReaderNonRegularNames(t *testing.T) {
	cases := []struct {
		name  string
		class string
		check func(t *testing.T, d DamageDiagnosis)
		do    func(t *testing.T, root string, m Manifest)
	}{
		{"symlink-state", DamageD4, func(t *testing.T, d DamageDiagnosis) {
			o := d.Objects[3]
			if o.State != ObjectSubstituted || o.Observed == nil || o.Observed.SHA256 != "" || o.Observed.Mode&damageModeType == damageModeRegular {
				t.Fatalf("%+v", o)
			}
		}, func(t *testing.T, root string, m Manifest) {
			p := objectPath(root, m, StateFileName)
			if e := os.Remove(p); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(objectPath(root, m, MemoryFileName), p); e != nil {
				t.Fatal(e)
			}
		}},
		{"fifo-memory", DamageD4, func(t *testing.T, d DamageDiagnosis) {
			if o := d.Objects[2]; o.State != ObjectSubstituted || o.Observed == nil || o.Observed.SHA256 != "" {
				t.Fatalf("%+v", o)
			}
		}, func(t *testing.T, root string, m Manifest) {
			p := objectPath(root, m, MemoryFileName)
			if e := os.Remove(p); e != nil {
				t.Fatal(e)
			}
			if e := syscall.Mkfifo(p, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"symlink-directory", DamageD4, func(t *testing.T, d DamageDiagnosis) {
			if !d.Directory.Substituted {
				t.Fatal("directory link not substituted")
			}
			for _, o := range d.Objects[:5] {
				if o.State != ObjectUnreadable || o.Observed != nil {
					t.Fatalf("read below a replaced directory: %+v", o)
				}
			}
		}, func(t *testing.T, root string, m Manifest) {
			dir := filepath.Join(root, m.CheckpointID)
			if e := os.Rename(dir, dir+".moved"); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(dir+".moved", dir); e != nil {
				t.Fatal(e)
			}
		}},
		{"directory-missing", DamageD3, func(t *testing.T, d DamageDiagnosis) {
			for _, o := range d.Objects[:5] {
				if o.State != ObjectMissing {
					t.Fatalf("%+v", o)
				}
			}
		}, func(t *testing.T, root string, m Manifest) {
			if e := os.RemoveAll(filepath.Join(root, m.CheckpointID)); e != nil {
				t.Fatal(e)
			}
		}},
		{"ownership-damaged", DamageUnclassified, func(t *testing.T, d DamageDiagnosis) {
			if o := d.Objects[6]; o.State != ObjectDigestMismatch || d.OwnershipPhase != "" || d.OwnershipRevision != 0 {
				t.Fatalf("%+v", o)
			}
		}, func(t *testing.T, root string, m Manifest) {
			if e := os.WriteFile(objectPath(root, m, OwnershipObjectName), []byte("{}\n"), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"provenance-mode", DamageD7, func(t *testing.T, d DamageDiagnosis) {
			if o := d.Objects[5]; o.State != ObjectMetadataChanged {
				t.Fatalf("%+v", o)
			}
		}, func(t *testing.T, root string, m Manifest) {
			if e := os.Chmod(objectPath(root, m, ProvenanceObjectName), 0644); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			c.do(t, root, m)
			before := storeTree(t, root)
			d := diagnose(t, s, m)
			if d.Class != c.class {
				t.Fatalf("class %s, want %s", d.Class, c.class)
			}
			c.check(t, d)
			if after := storeTree(t, root); !equalTrees(before, after) {
				t.Fatal("the diagnosis changed the store")
			}
		})
	}
}

// Extra names are hashed, never echoed, sorted, and capped at
// MaxForeignNames with the truncation flag.
func TestDamageReaderForeignNamesBounded(t *testing.T) {
	for _, n := range []int{1, MaxForeignNames, MaxForeignNames + 4} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			for i := 0; i < n; i++ {
				if e := os.WriteFile(filepath.Join(root, m.CheckpointID, "extra-"+strconv.Itoa(i)), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			d := diagnose(t, s, m)
			want := n
			if want > MaxForeignNames {
				want = MaxForeignNames
			}
			if d.Class != DamageD3 || len(d.Directory.Foreign) != want || d.Directory.ForeignTruncated != (n > MaxForeignNames) {
				t.Fatalf("%s %d %v", d.Class, len(d.Directory.Foreign), d.Directory.ForeignTruncated)
			}
			raw, _ := json.Marshal(d)
			if json.Valid(raw) && containsBytes(raw, "extra-") {
				t.Fatal("a foreign name was echoed")
			}
		})
	}
}

func containsBytes(raw []byte, s string) bool {
	for i := 0; i+len(s) <= len(raw); i++ {
		if string(raw[i:i+len(s)]) == s {
			return true
		}
	}
	return false
}

// The reader refuses a request it cannot bind: another manifest's pin, an
// unknown trigger or source status. A manifest the store never published is
// diagnosed (everything missing, the ownership journal too, so it has no
// class), not an error.
func TestDamageReaderRefusesInvalidRequests(t *testing.T) {
	s, _, m := publishedDamageFixture(t)
	ctx := context.Background()
	if _, e := s.DiagnoseDamage(ctx, m, "delete", damageSourceMatches, damageSourceMatches); e != ErrInvalid {
		t.Fatal("unknown trigger", e)
	}
	if _, e := s.DiagnoseDamage(ctx, m, DamageTriggerResumePreclaim, SourceDiskObservation{Status: SourceDiskUnreadable}, damageSourceMatches); e != ErrInvalid {
		t.Fatal("unreadable source without errno", e)
	}
	bad := m
	bad.CheckpointID = "not-an-id"
	if _, e := s.DiagnoseDamage(ctx, bad, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches); e != ErrInvalid {
		t.Fatal("invalid manifest", e)
	}
	other := m
	other.CheckpointID = "0123456789abcdef0123456789abcdef"
	d, e := s.DiagnoseDamage(ctx, other, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches)
	if e != nil || d.Class != DamageUnclassified || d.Objects[5].State != ObjectMissing || d.Objects[6].State != ObjectMissing {
		t.Fatal("unpublished checkpoint", d.Class, e)
	}
}

// A cancelled context returns the cancellation, never a diagnosis.
func TestDamageReaderCancelled(t *testing.T) {
	s, _, m := publishedDamageFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := s.DiagnoseDamage(ctx, m, DamageTriggerResumePreclaim, damageSourceMatches, damageSourceMatches); e == nil {
		t.Fatal("cancelled diagnosis returned")
	}
}

// The diagnosis leaves a dead writer's orphan temporary in place: unlike the
// other readers it does not sweep, so it changes nothing in the store.
func TestDamageReaderLeavesOrphanTemporaries(t *testing.T) {
	s, root, m := publishedDamageFixture(t)
	orphan := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("a", 32))
	if e := os.WriteFile(orphan, []byte("partial"), 0600); e != nil {
		t.Fatal(e)
	}
	d := diagnose(t, s, m)
	if d.Class != DamageIntact {
		t.Fatal("class", d.Class)
	}
	if e := s.VerifyDamageSourceExit(t.Context(), m, d, sourceProof(m)); e != nil {
		t.Fatal("journal recheck", e)
	}
	if _, e := os.Lstat(orphan); e != nil {
		t.Fatal("the diagnosis swept an orphan temporary", e)
	}
	// An ordinary reader still sweeps it.
	if _, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(orphan); !os.IsNotExist(e) {
		t.Fatal("Verify no longer sweeps", e)
	}
}

// Review rv988: a provenance record is intact only for the pinned manifest,
// and without provenance the store's one-link rule stands in for identity.
func TestDamageReaderProvenancePinAndLegacyLinks(t *testing.T) {
	t.Run("provenance-of-another-pin", func(t *testing.T) {
		s, _, m := publishedDamageFixture(t)
		other := m
		other.Artifacts.Root.SHA256 = strings.Repeat("e", 64)
		if !other.Valid() || other.SHA256() == m.SHA256() {
			t.Fatal("fixture manifest")
		}
		d := diagnose(t, s, other)
		if o := d.Objects[5]; o.State != ObjectDigestMismatch {
			t.Fatalf("a record for another manifest pin is %s", o.State)
		}
		for i := 0; i < 5; i++ {
			if d.Objects[i].Expected.Inode != 0 {
				t.Fatalf("%s took its expected identity from another pin's record", d.Objects[i].Name)
			}
		}
	})
	t.Run("legacy-extra-link", func(t *testing.T) {
		s, root, m := publishedDamageFixture(t)
		if e := os.Remove(objectPath(root, m, ProvenanceObjectName)); e != nil {
			t.Fatal(e)
		}
		// The second link lives beside the store (same filesystem), in a
		// directory of its own that the test removes.
		dir, e := os.MkdirTemp(filepath.Dir(root), "damage-extra-link-")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		if e := os.Link(objectPath(root, m, StateFileName), filepath.Join(dir, "state")); e != nil {
			t.Fatal(e)
		}
		d := diagnose(t, s, m)
		if o := d.Objects[3]; o.State != ObjectMetadataChanged || o.Observed == nil || o.Observed.Links != 2 {
			t.Fatalf("a legacy object with a second link: %+v", o)
		}
	})
}

func TestDamageRecoverySourceForManifest(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("production checkpoint files belong to root")
	}
	cases := map[string]string{
		"flip-memory": DamageSourceCheckpointDisks, "flip-manifest": DamageSourceCheckpointDisks,
		"extra-entry": DamageSourceCheckpointDisks, "delete-provenance": DamageSourceCheckpointDisks,
		"flip-data-and-memory": "", "replace-state-inode": "", "corrupt-provenance": "",
	}
	for _, k := range damageKinds() {
		want, ok := cases[k.name]
		if !ok {
			continue
		}
		delete(cases, k.name)
		t.Run(k.name, func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			k.inject(t, root, m)
			d := diagnose(t, s, m)
			exit := sourceProof(m)
			if !DamageSourceExitMatches(d, m, exit) {
				t.Fatal("original source exit")
			}
			exit.ReceiptSHA256 = strings.Repeat("b", 64)
			if DamageSourceExitMatches(d, m, exit) {
				t.Fatal("substituted source exit")
			}
			if got, ok := DamageRecoverySourceForManifest(d, m); !ok || got != DamageSourceOwnerDisks {
				t.Fatal("owner pair", got, ok)
			}
			d.SourceRoot = SourceDiskObservation{Status: SourceDiskDiffers}
			if got, ok := DamageRecoverySourceForManifest(d, m); !ok || got != want {
				t.Fatal("checkpoint fallback", got, ok)
			}
			if want == "" {
				return
			}
			reject := func(name string, x DamageDiagnosis) {
				t.Helper()
				if !x.Valid() {
					t.Fatal("invalid fixture", name)
				}
				if got, ok := DamageRecoverySourceForManifest(x, m); ok || got != "" {
					t.Fatal("accepted", name, got)
				}
			}
			wrong := d
			wrong.ManifestSHA256 = strings.Repeat("a", 64)
			reject("manifest", wrong)
			for i := 0; i < 2; i++ {
				for name, change := range map[string]func(*ObjectIdentity){
					"digest":    func(id *ObjectIdentity) { id.SHA256 = strings.Repeat("b", 64) },
					"size":      func(id *ObjectIdentity) { id.Bytes++ },
					"owner":     func(id *ObjectIdentity) { id.UID++ },
					"mode":      func(id *ObjectIdentity) { id.Mode |= 0040 },
					"links":     func(id *ObjectIdentity) { id.Links++ },
					"device":    func(id *ObjectIdentity) { id.Device = 0 },
					"duplicate": func(id *ObjectIdentity) { id.Inode = d.Objects[1-i].Observed.Inode },
				} {
					x := d
					id := *x.Objects[i].Observed
					change(&id)
					x.Objects[i].Observed = &id
					if d.Class != DamageD6 {
						x.Objects[i].Expected = id
						x.Objects[i].Expected.MTimeNS = 0
					}
					reject(name, x)
				}
				x := d
				x.Objects[i].Expected.Inode++
				reject("incorrect or invented provenance", x)
			}
		})
	}
	if len(cases) != 0 {
		t.Fatal("missing corpus cases", cases)
	}
}

func TestDamageSourceExitRefusesIdenticalJournalReplacement(t *testing.T) {
	s, root, m := publishedDamageFixture(t)
	d := diagnose(t, s, m)
	name := filepath.Join(root, m.CheckpointID+OwnershipObjectName)
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(name, name+".saved"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.VerifyDamageSourceExit(t.Context(), m, d, sourceProof(m)); err != ErrRecoveryRequired {
		t.Fatal("replaced journal", err)
	}
}

func TestVerifyMissingManifestHold(t *testing.T) {
	for _, kind := range []string{"missing", "returned", "foreign", "directory", "payload", "ownership", "provenance", "export", "original"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			manifest := objectPath(root, m, manifestFileName)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.WriteFile(filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("a", 32)), []byte("partial"), 0600))
			if kind != "original" {
				must(os.Remove(manifest))
			}
			d := diagnose(t, s, m)
			dir := filepath.Dir(manifest)
			want := ErrRecoveryRequired
			switch kind {
			case "missing":
				want = nil
			case "original":
				must(os.Remove(manifest))
				want = ErrInvalid
			case "returned":
				must(os.WriteFile(manifest, nil, 0600))
			case "foreign":
				must(os.WriteFile(filepath.Join(dir, "extra"), nil, 0600))
			case "directory":
				must(os.Rename(dir, dir+".held"))
				must(os.Mkdir(dir, 0700))
				for _, name := range collectionNames[:4] {
					must(os.Rename(filepath.Join(dir+".held", name), filepath.Join(dir, name)))
				}
			case "payload":
				replaceInode(DataFileName)(t, root, m)
			case "ownership":
				replaceInode(OwnershipObjectName)(t, root, m)
			case "provenance":
				replaceInode(ProvenanceObjectName)(t, root, m)
			case "export":
				must(os.WriteFile(filepath.Join(root, exportName(m.CheckpointID)), nil, 0600))
				want = ErrBusy
			}
			before := storeTree(t, root)
			if err := s.VerifyMissingManifestHold(t.Context(), m, d, sourceProof(m)); err != want {
				t.Fatalf("got %v, want %v", err, want)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("accounting changed the store")
			}
		})
	}
}
