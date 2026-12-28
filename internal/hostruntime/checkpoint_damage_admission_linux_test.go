//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CKP-117: the damage probe through the real fleet route. The fixture is a
// real published, source-exited checkpoint of a fleet owner with the warm
// alias Resume reserves before verification, and the probe enters through
// PersistentFleet.ProbeCheckpointDamage, the helper's RuntimeCapacity path.

type damageFleetFixture struct {
	fleet  *PersistentFleet
	resume ResumeCommand
	root   string // fleet workspace
	owner  string
}

func newDamageFleetFixture(t *testing.T, claim bool) damageFleetFixture {
	t.Helper()
	inventoryFixtureMachineCommandSHA256 = strings.Repeat("9", 64)
	t.Cleanup(func() { inventoryFixtureMachineCommandSHA256 = "" })
	q, _, claimed, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, claim)
	root := q.FleetProfile.Workspace
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	return damageFleetFixture{fleet: fleet, resume: claimed.Command, root: root, owner: q.Owners[0].OwnerOperationID}
}

func (f damageFleetFixture) store() string {
	return filepath.Join(f.root, "fleet", f.owner, "checkpoint-artifacts")
}
func (f damageFleetFixture) dir() string {
	return filepath.Join(f.store(), f.resume.Manifest.CheckpointID)
}

// strictAdmits reports whether the refusal probe's admission (the one the
// damage probe used before CKP-117) admits the resume.
func (f damageFleetFixture) strictAdmits(t *testing.T) error {
	t.Helper()
	m, done, _, e := f.fleet.checkpointPrelaunchManager(context.Background(), f.resume)
	if e != nil {
		return e
	}
	done()
	m.releasePrelaunchBorrowedLock(f.fleet)
	return nil
}

func damageFleetCases() []struct {
	name   string
	class  string
	strict bool // the refusal probe's admission still admits it
	damage func(t *testing.T, f damageFleetFixture)
} {
	write := func(name string, raw []byte) func(*testing.T, damageFleetFixture) {
		return func(t *testing.T, f damageFleetFixture) {
			if e := os.WriteFile(name, raw, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	remove := func(t *testing.T, name string) {
		if e := os.Remove(name); e != nil {
			t.Fatal(e)
		}
	}
	return []struct {
		name   string
		class  string
		strict bool
		damage func(t *testing.T, f damageFleetFixture)
	}{
		{"intact", checkpoint.DamageIntact, true, func(*testing.T, damageFleetFixture) {}},
		{"flip-memory", checkpoint.DamageD1, true, func(t *testing.T, f damageFleetFixture) {
			changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.MemoryFileName))
		}},
		{"flip-root", checkpoint.DamageD2, true, func(t *testing.T, f damageFleetFixture) {
			changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.RootFileName))
		}},
		{"flip-manifest", checkpoint.DamageD2, false, func(t *testing.T, f damageFleetFixture) {
			changeIntegrityByte(t, filepath.Join(f.dir(), "manifest.json"))
		}},
		{"missing-manifest", checkpoint.DamageD3, false, func(t *testing.T, f damageFleetFixture) {
			remove(t, filepath.Join(f.dir(), "manifest.json"))
		}},
		{"missing-state", checkpoint.DamageD3, true, func(t *testing.T, f damageFleetFixture) {
			remove(t, filepath.Join(f.dir(), checkpoint.StateFileName))
		}},
		{"foreign-entry", checkpoint.DamageD3, false, func(t *testing.T, f damageFleetFixture) {
			write(filepath.Join(f.dir(), "unexpected.bin"), []byte("x"))(t, f)
		}},
		{"missing-directory", checkpoint.DamageD3, false, func(t *testing.T, f damageFleetFixture) {
			if e := os.RemoveAll(f.dir()); e != nil {
				t.Fatal(e)
			}
		}},
		{"replace-manifest-inode", checkpoint.DamageD4, true, func(t *testing.T, f damageFleetFixture) {
			p := filepath.Join(f.dir(), "manifest.json")
			raw, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			write(p+".new", raw)(t, f)
			if e = os.Rename(p+".new", p); e != nil {
				t.Fatal(e)
			}
		}},
		{"delete-provenance", checkpoint.DamageD6, true, func(t *testing.T, f damageFleetFixture) {
			remove(t, f.dir()+".provenance.json")
		}},
		{"corrupt-provenance", checkpoint.DamageD7, true, func(t *testing.T, f damageFleetFixture) {
			write(f.dir()+".provenance.json", []byte("{}\n"))(t, f)
		}},
		// §6 Q10: journal damage stays on operator hold; the probe
		// still reaches the diagnosis, which reports it.
		{"ownership-damaged", checkpoint.DamageUnclassified, false, func(t *testing.T, f damageFleetFixture) {
			write(f.dir()+".ownership.json", []byte("{}\n"))(t, f)
		}},
	}
}

func TestCheckpointDamageProbeFleetRouteDiagnosesEveryClass(t *testing.T) {
	for _, c := range damageFleetCases() {
		t.Run(c.name, func(t *testing.T) {
			f := newDamageFleetFixture(t, false)
			c.damage(t, f)
			// The CKP-117 gap: the refusal probe's admission refuses the
			// metadata cases before any diagnosis.
			if e := f.strictAdmits(t); (e == nil) != c.strict {
				t.Fatal("refusal probe admission", e)
			}
			// A dead writer's orphan temporary in the store root: a sweep
			// would remove it, and the probe must not.
			orphan := filepath.Join(f.store(), ".checkpoint-owner-"+strings.Repeat("e", 32))
			if e := os.WriteFile(orphan, []byte("orphan"), 0600); e != nil {
				t.Fatal(e)
			}
			before := damageWorkspaceTree(t, f.root)
			strictBefore := strictDamageTree(t, f.root)
			q := damageProbeFor(f.resume)
			o, e := f.fleet.ProbeCheckpointDamage(context.Background(), q)
			if e != nil || !o.ValidFor(q) || o.SHA256() == "" {
				t.Fatal("fleet damage probe", e)
			}
			if o.Diagnosis.Class != c.class {
				t.Fatalf("class %s, want %s", o.Diagnosis.Class, c.class)
			}
			after := damageWorkspaceTree(t, f.root)
			if len(after) != len(before) {
				t.Fatalf("the probe changed the workspace:\n%v\n%v", before, after)
			}
			for i := range before {
				if before[i] != after[i] && !strings.HasSuffix(before[i].path, ".lock") {
					t.Fatalf("the probe changed %s", before[i].path)
				}
			}
			// The strict view: every inode, directory mtime, ctime, link
			// count, owner and byte of the whole fleet workspace, with no
			// lock-file or directory exemption.
			if strictAfter := strictDamageTree(t, f.root); len(strictAfter) != len(strictBefore) {
				t.Fatalf("the probe changed the workspace:\n%v\n%v", strictBefore, strictAfter)
			} else {
				for i := range strictBefore {
					if strictBefore[i] != strictAfter[i] {
						t.Fatalf("the probe changed %s:\n%+v\n%+v", strictBefore[i].path, strictBefore[i], strictAfter[i])
					}
				}
			}
			if f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("the probe left its activity")
			}
		})
	}
}

// The damage admission keeps every other part of the prelaunch admission.
// Each case damages the manifest, so only the tolerant projection could
// admit it, and shows that a different rule still refuses.
func TestCheckpointDamageProbeFleetAdmissionKeepsLocks(t *testing.T) {
	ctx := context.Background()
	damage := func(t *testing.T, f damageFleetFixture) {
		t.Helper()
		if e := os.Remove(filepath.Join(f.dir(), "manifest.json")); e != nil {
			t.Fatal(e)
		}
	}
	t.Run("busy", func(t *testing.T) {
		f := newDamageFleetFixture(t, false)
		damage(t, f)
		f.fleet.checkpointActivities = map[string]*fleetCheckpointActivity{f.owner: {done: make(chan struct{})}}
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); !errors.Is(e, ErrBusy) {
			t.Fatal("busy owner probed", e)
		}
	})
	t.Run("route binding", func(t *testing.T) {
		f := newDamageFleetFixture(t, false)
		damage(t, f)
		other := f.resume
		other.MachineCommandSHA256 = strings.Repeat("8", 64)
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(other)); !errors.Is(e, ErrProfileConflict) {
			t.Fatal("unrouted command probed", e)
		}
	})
	t.Run("other alias pending", func(t *testing.T) {
		f := newDamageFleetFixture(t, false)
		damage(t, f)
		var source fleetEntry
		raw, e := os.ReadFile(filepath.Join(f.root, "fleet", f.owner+".json"))
		if e != nil || decode(raw, &source) != nil {
			t.Fatal("source route", e)
		}
		alias := source
		alias.OperationID = strings.Repeat("6", 32)
		alias.CommandSHA256 = strings.Repeat("6", 64)
		inventoryJSON(t, f.root, "fleet/"+alias.OperationID+".json", alias)
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("probed beside another pending alias", e)
		}
	})
	t.Run("another record damaged", func(t *testing.T) {
		// Only the probed capture's store metadata is tolerated: a
		// malformed journal record beside it still refuses.
		f := newDamageFleetFixture(t, false)
		damage(t, f)
		inventoryJSON(t, f.root, "fleet/"+f.owner+"/persistent-checkpoints/"+strings.Repeat("5", 32)+".suspend-intent.json", map[string]string{})
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("probed beside a malformed record", e)
		}
	})
	t.Run("claimed resume", func(t *testing.T) {
		// A resume record names the capture: it is past pre-claim, so its
		// unreadable metadata is not tolerated.
		f := newDamageFleetFixture(t, true)
		damage(t, f)
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("claimed capture probed", e)
		}
	})
	t.Run("another manifest", func(t *testing.T) {
		// The probe names a manifest this owner never published, routed
		// as its own alias: the published capture's pin differs, so it is
		// refused even though the store reads cleanly.
		f := newDamageFleetFixture(t, false)
		other := f.resume
		other.Manifest.Artifacts.Memory.SHA256 = strings.Repeat("0", 64)
		other.ManifestSHA256 = other.Manifest.SHA256()
		if !other.Valid() {
			t.Fatal("fixture")
		}
		var source fleetEntry
		raw, e := os.ReadFile(filepath.Join(f.root, "fleet", f.owner+".json"))
		if e != nil || decode(raw, &source) != nil {
			t.Fatal("source route", e)
		}
		inventoryJSON(t, f.root, "fleet/"+other.Identity.OperationID+".json", warmResumeRoute(source, other))
		if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(other)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("unpublished manifest probed", e)
		}
	})
}

// damageTolerated admits exactly the named capture, at its pin, with no
// resume or transition record naming it.
func TestCheckpointDamageToleranceIsExact(t *testing.T) {
	_, manifest, resume := checkpointCommandFixture()
	id := manifest.Source.SuspendOperationID
	if manifest.SHA256() == "" || resume.Manifest.Source.SuspendOperationID != id {
		t.Fatal("fixture")
	}
	r := SuspendResult{Manifest: manifest}
	tol := &checkpointDamageTolerance{suspendID: id, checkpointID: manifest.CheckpointID, pin: manifest.SHA256()}
	empty := func() checkpointProjection {
		return checkpointProjection{resumes: map[string]ResumeCommand{}, transitionAuthorizations: map[string]TransitionExecutionAuthorization{}, transitionResumes: map[string]TransitionResumeCommand{}}
	}
	if !tol.damageTolerated(empty(), id, r) {
		t.Fatal("the named capture is not tolerated")
	}
	var none *checkpointDamageTolerance
	if none.damageTolerated(empty(), id, r) {
		t.Fatal("a strict projection tolerated")
	}
	if tol.damageTolerated(empty(), strings.Repeat("e", 32), r) {
		t.Fatal("another suspend tolerated")
	}
	other := r
	other.Manifest.CheckpointID = strings.Repeat("e", 32)
	if tol.damageTolerated(empty(), id, other) {
		t.Fatal("another checkpoint tolerated")
	}
	other = r
	other.Manifest.Artifacts.Memory.SHA256 = strings.Repeat("0", 64)
	if tol.damageTolerated(empty(), id, other) {
		t.Fatal("another pin tolerated")
	}
	g := empty()
	g.resumes[resume.Identity.OperationID] = resume
	if tol.damageTolerated(g, id, r) {
		t.Fatal("a resumed capture tolerated")
	}
	g = empty()
	var a TransitionExecutionAuthorization
	a.Execution.Request.Command.Manifest = manifest
	g.transitionAuthorizations[strings.Repeat("7", 32)] = a
	if tol.damageTolerated(g, id, r) {
		t.Fatal("a transition-authorized capture tolerated")
	}
	g = empty()
	g.transitionResumes[strings.Repeat("7", 32)] = TransitionResumeCommand{Manifest: manifest}
	if tol.damageTolerated(g, id, r) {
		t.Fatal("a transition-resumed capture tolerated")
	}
}

type strictDamageEntry struct {
	path            string
	dev, ino, nlink uint64
	mode, uid, gid  uint32
	size            int64
	mtime, ctime    syscall.Timespec
	content         [sha256.Size]byte
	link            string
}

// strictDamageTree is damageWorkspaceTree without its exemptions: it also
// records directory mtimes, ctimes, link counts, owners and every regular
// file's bytes, so a transient create-and-remove, a chmod, a link or a
// same-size rewrite all show.
func strictDamageTree(t *testing.T, root string) []strictDamageEntry {
	t.Helper()
	var out []strictDamageEntry
	if e := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st syscall.Stat_t
		if err = syscall.Lstat(path, &st); err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		x := strictDamageEntry{path: rel, dev: st.Dev, ino: st.Ino, nlink: uint64(st.Nlink), mode: st.Mode, uid: st.Uid, gid: st.Gid, size: st.Size, mtime: st.Mtim, ctime: st.Ctim}
		switch {
		case d.Type().IsRegular():
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, err = io.Copy(h, file)
			file.Close()
			if err != nil {
				return err
			}
			copy(x.content[:], h.Sum(nil))
		case d.Type()&fs.ModeSymlink != 0:
			if x.link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		out = append(out, x)
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	return out
}
