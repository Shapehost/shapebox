package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInventoryCurrentLocked(t *testing.T) {
	for _, name := range []string{"initial", "after_rollback", "deleted_suffix", "wrong_latest", "missing_archive", "malformed_archive", "observer", "scanner", "pin_exchange", "pin_rewrite", "archive_exchange", "archive_rewrite", "unlock", "journal_exchange", "compete", "wrong_key", "wrong_node", "same_directory", "data_archive", "data_pins", "sync_drift"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			c := newLockedCatalogFixture(t, name)
			data := c.j.data
			source, r, envelope := lockedCurrentResponder(t, c)
			head, err := r.observe(ctx)
			journalOK(t, err)
			observe := r.observe
			r.observe = nil

			open := func(path string) *os.File {
				f, err := os.Open(path)
				journalOK(t, err)
				return f
			}
			pinRoot, archiveRoot := t.TempDir(), t.TempDir()
			journalOK(t, os.Chmod(pinRoot, 0700))
			journalOK(t, os.Chmod(archiveRoot, 0700))
			archive := inventoryArchive{dir: open(archiveRoot), node: source.NodeID, witness: source.Witness, syncFile: (*os.File).Sync}
			latest, err := archive.store(ctx, head)
			journalOK(t, err)
			if latest != r.latest {
				t.Fatal("different retained digest")
			}
			pins := inventoryPins{dir: open(pinRoot), anchor: latest, syncFile: (*os.File).Sync}
			if name != "initial" {
				var signed signedUpgradeSnapshot
				if !canonicalUpgradeRecord(envelope, &signed) {
					t.Fatal("invalid current fixture")
				}
				first := signed.Snapshot
				first.HeadSHA256 = first.InstallReceiptSHA256
				sig, err := r.sign(ctx, append([]byte(upgradeSnapshotDomain), upgradeJSON(t, first)...))
				journalOK(t, err)
				prior := upgradeCurrentReply{Envelope: string(upgradeJSON(t, signedUpgradeSnapshot{first, base64.RawURLEncoding.EncodeToString(sig)})), Proofs: []string{}}
				pins.anchor, err = archive.store(ctx, prior)
				journalOK(t, err)
				journalOK(t, pins.advance(ctx, pins.anchor, latest))
			}
			// No writer descriptors survive the reopen. The expected digest
			// remains independent of the archive and on-disk selector.
			journalOK(t, pins.dir.Close())
			journalOK(t, archive.dir.Close())
			pins.dir, archive.dir = open(pinRoot), open(archiveRoot)
			defer pins.dir.Close()
			defer archive.dir.Close()
			pinPath := filepath.Join(pinRoot, "0001.pin")
			archivePath := filepath.Join(archiveRoot, latest+".snapshot")
			switch name {
			case "deleted_suffix":
				// Restore a consistent older journal and a valid earlier signed
				// observation. Only the separately retained digest exposes the loss.
				journalOK(t, os.Remove(pinPath))
				journalOK(t, os.Rename(filepath.Join(data.Name(), "service-upgrade"), filepath.Join(data.Name(), "service-upgrade.saved")))
				old, err := archive.load(ctx, pins.anchor)
				journalOK(t, err)
				if _, err := source.verifySnapshotHistory(ctx, old, upgradeJournalScanner(data)); err != nil {
					t.Fatal("old state did not replay", err)
				}
			case "wrong_latest":
				r.latest = pins.anchor
			case "missing_archive":
				journalOK(t, os.Remove(archivePath))
			case "malformed_archive":
				journalOK(t, os.Truncate(archivePath, 1))
			case "observer":
				r.observe = observe
			case "scanner":
				r.scan = upgradeJournalScanner(data)
			case "same_directory":
				archive.dir = pins.dir
			case "data_archive":
				archive.dir = data
			case "data_pins":
				pins.dir = data
			case "sync_drift":
				archive.syncFile = func(f *os.File) error {
					if f == archive.dir {
						journalOK(t, os.WriteFile(pinPath, []byte(pins.anchor+hash(nil)), 0600))
					}
					return f.Sync()
				}
			case "wrong_key":
				archive.witness, _, err = ed25519.GenerateKey(nil)
				journalOK(t, err)
			case "wrong_node":
				archive.node = strings.Repeat("b", 32)
				if archive.node == source.NodeID {
					archive.node = strings.Repeat("c", 32)
				}
			}
			rewrite := func(path string) {
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				if strings.HasSuffix(name, "_exchange") {
					journalOK(t, os.WriteFile(path+".new", raw, 0600))
					journalOK(t, os.Rename(path+".new", path))
				} else {
					journalOK(t, os.WriteFile(path, raw, 0600))
				}
			}
			signs := 0
			sign := r.sign
			r.sign = func(step context.Context, msg []byte) ([]byte, error) {
				signs++
				switch name {
				case "pin_exchange", "pin_rewrite":
					rewrite(pinPath)
				case "archive_exchange", "archive_rewrite":
					rewrite(archivePath)
				case "unlock":
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
				case "journal_exchange":
					replaceCurrentCompletion(t, data)
				case "compete":
					if err := pins.advance(step, latest, hash(nil)); err != ErrRecoveryRequired {
						t.Fatal("concurrent promotion accepted", err)
					}
				}
				return sign(step, msg)
			}
			source.Fetch = func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				return r.replyStoredLocked(step, data, pins, archive, node, nonce)
			}
			if name == "initial" || name == "after_rollback" || name == "compete" {
				got, digest, err := source.current(ctx)
				if err != nil || digest != latest || got.Envelope != envelope || signs != 1 {
					t.Fatal("missing cold challenge", err, signs)
				}
				if current, err := pins.current(ctx); err != nil || current != latest {
					t.Fatal("pin changed or lock leaked", err)
				}
				return
			}
			got, err := source.Fetch(ctx, source.NodeID, [32]byte{3})
			if err != ErrRecoveryRequired || got.Envelope != "" || got.Proofs != nil || got.Signature != nil {
				t.Fatal("released uncertain response", err)
			}
			want := 0
			switch name {
			case "pin_exchange", "pin_rewrite", "archive_exchange", "archive_rewrite", "unlock", "journal_exchange":
				want = 1
			}
			if signs != want {
				t.Fatal("unexpected signing count", signs, want)
			}
		})
	}
}
