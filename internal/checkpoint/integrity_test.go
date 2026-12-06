package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func damageOriginal(t *testing.T, root string, m Manifest, name string) {
	t.Helper()
	f, e := os.OpenFile(filepath.Join(root, m.CheckpointID, name), os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteAt([]byte{0x71}, 0); e != nil {
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		t.Fatal(e)
	}
}
func integrityFixture(t *testing.T, name string) (*Store, string, Manifest, DiskRecoveryEvidence) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	damageOriginal(t, root, m, name)
	got, ev, e := s.InspectDiskRecovery(ctx, m.CheckpointID, m.SHA256())
	if e != nil || got.SHA256() != m.SHA256() || !ev.ValidFor(m) {
		t.Fatal("integrity fixture", e)
	}
	return s, root, m, ev
}
func TestDiskRecoverySameInodeAndStrictWarmVerification(t *testing.T) {
	for _, name := range []string{MemoryFileName, StateFileName} {
		t.Run(name, func(t *testing.T) {
			s, _, m, ev := integrityFixture(t, name)
			ctx := context.Background()
			if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("warm Verify accepted")
			}
			if _, _, e := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); e == nil {
				t.Fatal("warm claim accepted")
			}
			if _, e := s.Retire(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("normal retirement accepted")
			}
			o, e := s.OwnershipDiskRecovery(ctx, m.CheckpointID, m.SHA256(), ev)
			if e != nil || o.Phase != "source_exited" || o.Revision != 1 {
				t.Fatal(e)
			}
			if _, e = s.VerifyDiskRecovery(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestDiskRecoveryRefusesUnknownDamageAndLegacyAdoption(t *testing.T) {
	for _, kind := range []string{"intact", "legacy", "replacement", "missing", "size", "mode", "hardlink", "disk-corrupt", "manifest-corrupt", "ledger-corrupt", "changed-evidence", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, src := storeFixture(t)
			ctx := context.Background()
			if _, e := s.Publish(ctx, m, src); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(root, m.CheckpointID, StateFileName)
			if kind != "intact" {
				damageOriginal(t, root, m, StateFileName)
			}
			switch kind {
			case "legacy":
				os.Remove(filepath.Join(root, m.CheckpointID+".provenance.json"))
			case "replacement":
				raw, _ := os.ReadFile(path)
				os.Rename(path, path+".old")
				os.WriteFile(path, raw, 0600)
				os.Remove(path + ".old")
			case "missing":
				os.Remove(path)
			case "size":
				os.Truncate(path, 1)
			case "mode":
				os.Chmod(path, 0644)
			case "hardlink":
				os.Link(path, filepath.Join(root, "extra-link"))
			case "disk-corrupt":
				damageOriginal(t, root, m, RootFileName)
			case "manifest-corrupt":
				damageOriginal(t, root, m, manifestFileName)
			case "ledger-corrupt":
				os.WriteFile(filepath.Join(root, m.CheckpointID+".provenance.json"), []byte("{}\n"), 0600)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "changed-evidence":
				_, ev, e := s.InspectDiskRecovery(ctx, m.CheckpointID, m.SHA256())
				if e != nil {
					t.Fatal(e)
				}
				f, _ := os.OpenFile(path, os.O_WRONLY, 0)
				f.WriteAt([]byte{0x72}, 0)
				f.Close()
				if _, e = s.VerifyDiskRecovery(ctx, m.CheckpointID, m.SHA256(), ev); e == nil {
					t.Fatal("changed evidence accepted")
				}
				return
			}
			if _, _, e := s.InspectDiskRecovery(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("unproven damage accepted")
			}
			if kind == "legacy" {
				if _, e := s.Publish(ctx, m, Sources{}); e == nil {
					t.Fatal("damaged legacy adopted")
				}
				if _, e := os.Stat(filepath.Join(root, m.CheckpointID+".provenance.json")); !os.IsNotExist(e) {
					t.Fatal("ledger backfilled")
				}
			}
		})
	}
}
func TestDamagedCollectionAllBoundariesReplay(t *testing.T) {
	boundaries := []string{"intent-durable", "before-rmdir", "directory-absent"}
	for _, n := range collectionNames {
		boundaries = append(boundaries, "before-unlink-"+n, "after-unlink-"+n)
	}
	for _, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			s, root, m, ev := integrityFixture(t, StateFileName)
			ctx := context.Background()
			if _, e := s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
				t.Fatal(e)
			}
			stop := errors.New("interrupted")
			if _, e := s.collectWithIntegrity(ctx, m.CheckpointID, m.SHA256(), &ev, func(b string) error {
				if b == boundary {
					return stop
				}
				return nil
			}); !errors.Is(e, stop) {
				t.Fatal(e)
			}
			if _, done, e := s.ReadCollectionMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || done {
				t.Fatal("premature", e)
			}
			s.Close()
			reopened, e := Open(root, testOwner())
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			if _, e = reopened.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
				t.Fatal("retire replay", e)
			}
			r, e := reopened.CollectDamaged(ctx, m.CheckpointID, m.SHA256(), ev)
			if e != nil || r.Integrity == nil || *r.Integrity != ev {
				t.Fatal("collect replay", e)
			}
			again, e := reopened.CollectDamaged(ctx, m.CheckpointID, m.SHA256(), ev)
			if e != nil || again.CollectedAt != r.CollectedAt {
				t.Fatal("receipt changed", e)
			}
			if _, e = reopened.Collect(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("normal collection erased integrity")
			}
			if ok, e := reopened.ReadPublicationMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || !ok {
				t.Fatal("provenance lost", e)
			}
			if _, e = os.Stat(filepath.Join(root, m.CheckpointID)); !os.IsNotExist(e) {
				t.Fatal("payload remains")
			}
		})
	}
}
func TestDamagedCollectionChangedSurvivorRetainsHold(t *testing.T) {
	for _, kind := range []string{"bytes", "inode", "provenance"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, ev := integrityFixture(t, StateFileName)
			ctx := context.Background()
			s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev)
			stop := errors.New("stop")
			_, e := s.collectWithIntegrity(ctx, m.CheckpointID, m.SHA256(), &ev, func(b string) error {
				if b == "after-unlink-root.ext4" {
					return stop
				}
				return nil
			})
			if !errors.Is(e, stop) {
				t.Fatal(e)
			}
			path := filepath.Join(root, m.CheckpointID, StateFileName)
			switch kind {
			case "bytes":
				f, _ := os.OpenFile(path, os.O_WRONLY, 0)
				f.WriteAt([]byte{0x74}, 0)
				f.Close()
			case "inode":
				b, _ := os.ReadFile(path)
				os.Rename(path, filepath.Join(root, "retained"))
				os.WriteFile(path, b, 0600)
			case "provenance":
				raw, _ := os.ReadFile(filepath.Join(root, m.CheckpointID+".provenance.json"))
				var p publicationProvenance
				json.Unmarshal(raw, &p)
				p.Files[3].Inode++
				b, _ := json.Marshal(p)
				os.WriteFile(filepath.Join(root, m.CheckpointID+".provenance.json"), append(b, '\n'), 0600)
			}
			if _, e = s.CollectDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e == nil {
				t.Fatal("changed survivor accepted")
			}
			if _, e = os.Stat(path); e != nil {
				t.Fatal("survivor removed", e)
			}
		})
	}
}
func TestPublicationProvenanceNoOrphanAdoption(t *testing.T) {
	s, root, m, src := storeFixture(t)
	if _, e := s.Publish(context.Background(), m, src); e != nil {
		t.Fatal(e)
	}
	if e := os.RemoveAll(filepath.Join(root, m.CheckpointID)); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Publish(context.Background(), m, Sources{}); e == nil {
		t.Fatal("orphan provenance adopted")
	}
	if _, _, e := s.InspectDiskRecovery(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("orphan proof accepted")
	}
}

// Cancel deterministically during bounded payload reads, rather than before the
// store lock. Interrupted I/O must never produce a corruption observation.
type integrityReadCancellation struct {
	context.Context
	calls int
}

func (c *integrityReadCancellation) Err() error {
	c.calls++
	if c.calls > 20 {
		return context.Canceled
	}
	return nil
}
func TestDiskRecoveryInterruptedReadIsNotCorruption(t *testing.T) {
	s, _, m, _ := integrityFixture(t, StateFileName)
	ctx := &integrityReadCancellation{Context: context.Background()}
	_, ev, e := s.InspectDiskRecovery(ctx, m.CheckpointID, m.SHA256())
	if !errors.Is(e, context.Canceled) || ev != (DiskRecoveryEvidence{}) {
		t.Fatal("interrupted read classified", ev, e)
	}
}
func TestPublicationLegacyReplayDoesNotCreateProvenance(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	ledger := filepath.Join(root, m.CheckpointID+".provenance.json")
	if e := os.Remove(ledger); e != nil {
		t.Fatal(e)
	}
	// CKP-110 (owner decision 2026-12-04): a checkpoint without a record is
	// refused, not replayed, and the record is never backfilled.
	blocked := forbiddenReader{t}
	if _, e := s.Publish(ctx, m, Sources{blocked, blocked, blocked, blocked}); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("legacy replay accepted", e)
	}
	if found, e := s.ReadPublicationMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || found {
		t.Fatal("legacy adopted", e)
	}
	if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("legacy full verification accepted", e)
	}
	if _, e := os.Lstat(ledger); !os.IsNotExist(e) {
		t.Fatal("ledger backfilled", e)
	}
}

func TestDiskRecoveryForeignOwnershipRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership mutation requires root")
	}
	for _, kind := range []string{"uid", "gid"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, _ := integrityFixture(t, StateFileName)
			uid, gid := 0, os.Getegid()
			if kind == "uid" {
				uid = 61003
			} else {
				gid++
			}
			path := filepath.Join(root, m.CheckpointID, StateFileName)
			if e := os.Chown(path, uid, gid); e != nil {
				t.Fatal(e)
			}
			if _, _, e := s.InspectDiskRecovery(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("foreign ownership accepted")
			}
		})
	}
}
