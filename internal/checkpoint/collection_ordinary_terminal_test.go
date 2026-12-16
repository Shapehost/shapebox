package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ordinaryTerminalCollectionFixture(t *testing.T) (*Store, string, Manifest, OrdinaryTerminalCollectionAuthority) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, err := s.Publish(ctx, m, src); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); err != nil {
		t.Fatal(err)
	}
	_, o, err := s.ReadOwnershipMetadata(ctx, m.CheckpointID, m.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	a := OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: strings.Repeat("8", 32), OwnershipSHA256: OwnershipSHA256(o), RecoverySHA256: strings.Repeat("d", 64), DisposalSHA256: strings.Repeat("e", 64), TerminalAt: time.Now().UTC()}
	if !a.ValidFor(m, o) {
		t.Fatal("fixture authority")
	}
	return s, root, m, a
}
func TestOrdinaryTerminalCollectionReplay(t *testing.T) {
	boundaries := []string{"intent-durable", "before-rmdir", "directory-absent"}
	for _, n := range collectionNames {
		boundaries = append(boundaries, "before-unlink-"+n, "after-unlink-"+n)
	}
	for _, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			s, root, m, a := ordinaryTerminalCollectionFixture(t)
			ctx := context.Background()
			ownerPath := filepath.Join(root, m.CheckpointID+".ownership.json")
			before, err := os.ReadFile(ownerPath)
			if err != nil {
				t.Fatal(err)
			}
			stop := errors.New("interrupted")
			_, err = s.collectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a, func(stage string) error {
				if stage == boundary {
					return stop
				}
				return nil
			})
			if !errors.Is(err, stop) {
				t.Fatal(err)
			}
			_, owner, err := s.ReadOwnershipMetadata(ctx, m.CheckpointID, m.SHA256())
			if err != nil || owner.Phase != "resume_claimed" {
				t.Fatal("lost claimed history", err)
			}
			if _, err = s.Verify(ctx, m.CheckpointID, m.SHA256()); err == nil {
				t.Fatal("collection intent admitted readiness")
			}
			altered := a
			altered.DisposalSHA256 = strings.Repeat("f", 64)
			if _, err = s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), altered); err == nil {
				t.Fatal("substituted authority")
			}
			s.Close()
			s, err = Open(root, testOwner())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			r, err := s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a)
			if err != nil || !r.Valid() {
				t.Fatal(err)
			}
			replay, err := s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a)
			if err != nil || replay.CollectedAt != r.CollectedAt {
				t.Fatal("changed replay", err)
			}
			after, err := os.ReadFile(ownerPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("owner rewritten", err)
			}
			if _, err = s.Collect(ctx, m.CheckpointID, m.SHA256()); err == nil {
				t.Fatal("generic collector accepted claimed ownership")
			}
			if _, err = s.Publish(ctx, m, Sources{}); err == nil {
				t.Fatal("republished collected ID")
			}
		})
	}
}
func TestOrdinaryTerminalCollectionRefusesFutureAuthority(t *testing.T) {
	s, root, m, a := ordinaryTerminalCollectionFixture(t)
	defer s.Close()
	a.TerminalAt = time.Now().UTC().Add(time.Hour)
	if _, err := s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a); err == nil {
		t.Fatal("future authority accepted")
	}
	if _, err := os.Stat(filepath.Join(root, m.CheckpointID, "root.ext4")); err != nil {
		t.Fatal("mutated before authority validation", err)
	}
}

func TestOrdinaryTerminalCollectionRejectsChangedSurvivor(t *testing.T) {
	s, root, m, a := ordinaryTerminalCollectionFixture(t)
	defer s.Close()
	ctx := context.Background()
	stop := errors.New("interruption")
	if _, err := s.collectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a, func(stage string) error {
		if stage == "after-unlink-root.ext4" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	path := filepath.Join(root, m.CheckpointID, DataFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".replaced"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path + ".replaced"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a); err == nil {
		t.Fatal("replacement accepted")
	}
	if _, err = os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); err != nil {
		t.Fatal("deleted sibling after changed survivor", err)
	}
}

// TestValidateOrdinaryTerminalCollectionSnapshot pins the pure validator the
// reboot inventory applies to completed ordinary terminal collection history:
// the exact published intent and receipt, the caller's reconstructed
// authority, the retained resume_claimed ownership and provenance. Each
// substitution refuses.
func TestValidateOrdinaryTerminalCollectionSnapshot(t *testing.T) {
	s, root, m, a := ordinaryTerminalCollectionFixture(t)
	defer s.Close()
	ctx := context.Background()
	if _, err := s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a); err != nil {
		t.Fatal(err)
	}
	read := func(suffix string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, m.CheckpointID+suffix))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	intent, receipt, provenance := read(".ordinary-collection-intent.json"), read(".ordinary-collected.json"), read(".provenance.json")
	_, o, err := s.ReadOwnershipMetadata(ctx, m.CheckpointID, m.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	gid := uint32(os.Getegid())
	r, err := ValidateOrdinaryTerminalCollectionSnapshot(intent, receipt, provenance, a, o, gid)
	if err != nil || !r.Valid() || r.Manifest.SHA256() != m.SHA256() || r.Authority != a {
		t.Fatal("exact history refused", err)
	}
	otherAuthority := a
	otherAuthority.OperationID = strings.Repeat("9", 32)
	claimed := o
	claimed.Revision++
	for name, tc := range map[string]struct {
		intent, receipt, provenance []byte
		authority                   OrdinaryTerminalCollectionAuthority
		ownership                   Ownership
		gid                         uint32
	}{
		"receipt-not-canonical":    {intent, bytes.TrimSuffix(receipt, []byte("\n")), provenance, a, o, gid},
		"intent-not-canonical":     {append(append([]byte{}, intent...), '\n'), receipt, provenance, a, o, gid},
		"receipt-as-intent":        {receipt, receipt, provenance, a, o, gid},
		"intent-as-receipt":        {intent, intent, provenance, a, o, gid},
		"authority-substituted":    {intent, receipt, provenance, otherAuthority, o, gid},
		"ownership-changed":        {intent, receipt, provenance, a, claimed, gid},
		"provenance-missing":       {intent, receipt, nil, a, o, gid},
		"provenance-substituted":   {intent, receipt, bytes.Replace(provenance, []byte(`"inode":`), []byte(`"inode":1`), 1), a, o, gid},
		"historical-group-differs": {intent, receipt, provenance, a, o, gid + 1},
		"intent-directory-changed": {bytes.Replace(intent, []byte(`"directory":{"device":`), []byte(`"directory":{"device":9`), 1), receipt, provenance, a, o, gid},
	} {
		if _, err := ValidateOrdinaryTerminalCollectionSnapshot(tc.intent, tc.receipt, tc.provenance, tc.authority, tc.ownership, tc.gid); err == nil {
			t.Error("accepted", name)
		}
	}
}

// Keep the old descriptor usable while replacing the checkpoint name.
// A replacement must survive even if the receipt has already been staged.
func TestOrdinaryTerminalCollectionDirectoryReplacement(t *testing.T) {
	stages := []string{"before-rmdir", "directory-absent", "publish-receipt-synced"}
	for _, name := range collectionNames {
		stages = append(stages, "before-unlink-"+name)
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			s, root, m, a := ordinaryTerminalCollectionFixture(t)
			id, pin := m.CheckpointID, m.SHA256()
			dir := filepath.Join(root, id)
			var before []treeEntry
			got, err := s.collectOrdinaryTerminal(t.Context(), id, pin, a, func(at string) error {
				if at != stage {
					return nil
				}
				if at != "directory-absent" && at != "publish-receipt-synced" {
					if err := os.Rename(dir, dir+".original"); err != nil {
						return err
					}
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					return err
				}
				before = storeTree(t, root)
				return nil
			})
			if before == nil || !errors.Is(err, ErrRecoveryRequired) || got.Valid() {
				t.Fatal("expected refusal after directory replacement", err)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("collection modified the store after directory replacement")
			}
			got, err = s.CollectOrdinaryTerminal(t.Context(), id, pin, a)
			if !errors.Is(err, ErrRecoveryRequired) || got.Valid() || !equalTrees(before, storeTree(t, root)) {
				t.Fatal("replay accepted or modified replacement", err)
			}
		})
	}
}
