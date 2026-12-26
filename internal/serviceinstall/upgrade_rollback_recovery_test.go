//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lose the reply after the exclusive append. Recovery must obtain the
// predecessor and successor from reopened stores, with no second write.
func testRollbackRecovery(t *testing.T, original rollbackSnapshotSigner, signed upgradeCurrentReply) {
	t.Helper()
	previous, next := original.prior.latest, signed.digest()
	prior, err := original.prior.observe(t.Context())
	if err != nil || prior.digest() != previous {
		t.Fatal("missing predecessor", err)
	}
	for _, fault := range []string{"lost_reply", "pin_exit_written", "pin_exit_file_sync", "pin_exit_directory_sync", "stale_latest", "wrong_predecessor", "intervening", "missing_previous", "missing_next", "uncommitted", "competing_head", "observer", "no_approval", "no_issuer", "health", "late_health", "late_issuer", "late_previous", "late_next", "late_pin", "late_cancel", "pin_sync", "archive_sync", "compete"} {
		t.Run("recover_"+fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			open := func(path string) *os.File {
				t.Helper()
				d, err := os.Open(path)
				must(err)
				return d
			}
			archiveRoot, pinRoot := t.TempDir(), t.TempDir()
			must(os.Chmod(archiveRoot, 0700))
			must(os.Chmod(pinRoot, 0700))
			catalog := original.prior.catalog
			a := inventoryArchive{dir: open(archiveRoot), node: catalog.NodeID, witness: catalog.Witness, syncFile: (*os.File).Sync}
			pins := inventoryPins{dir: open(pinRoot), anchor: hash([]byte("anchor")), syncFile: (*os.File).Sync}
			for _, r := range []upgradeCurrentReply{prior, signed} {
				digest, err := a.store(ctx, r)
				must(err)
				if digest != r.digest() {
					t.Fatal("wrong stored digest")
				}
			}
			must(pins.advance(ctx, pins.anchor, previous))
			other := hash([]byte("competing"))
			wantHead := next
			switch fault {
			case "intervening":
				must(pins.advance(ctx, previous, other))
				must(pins.advance(ctx, other, next))
			case "uncommitted":
				wantHead = previous
			case "lost_reply", "pin_exit_written", "pin_exit_file_sync", "pin_exit_directory_sync":
				advances := 0
				lost := func(c context.Context, from, to string) error {
					advances++
					if fault == "lost_reply" {
						must(pins.advance(c, from, to))
					} else {
						exitDuringPinAdvance(t, c, pins, from, to, strings.TrimPrefix(fault, "pin_exit_"))
					}
					return ErrRecoveryRequired
				}
				got, err := original.promoteRollback(ctx, func(c context.Context) (upgradeCurrentReply, error) { return a.load(c, next) }, pins.current, lost)
				if got != "" || err != ErrRecoveryRequired || advances != 1 {
					t.Fatal("expected uncertain promotion", got, err, advances)
				}
			default:
				must(pins.advance(ctx, previous, next))
				if fault == "competing_head" {
					must(pins.advance(ctx, next, other))
					wantHead = other
				}
			}
			must(a.dir.Close())
			must(pins.dir.Close())
			a.dir, pins.dir = open(archiveRoot), open(pinRoot)
			defer a.dir.Close()
			defer pins.dir.Close()
			prevPath := filepath.Join(archiveRoot, previous+".snapshot")
			nextPath := filepath.Join(archiveRoot, next+".snapshot")
			pinPath := filepath.Join(pinRoot, "0002.pin")
			signer := original
			signer.prior.observe = nil
			signer.prior.sign = func(context.Context, []byte) ([]byte, error) {
				t.Fatal("recovery signed a new snapshot")
				return nil, ErrRecoveryRequired
			}
			latest := next
			failSync := func(*os.File) error { return ErrRecoveryRequired }
			switch fault {
			case "stale_latest":
				latest = previous
			case "wrong_predecessor":
				signer.prior.latest = other
			case "missing_previous":
				must(os.Remove(prevPath))
			case "missing_next":
				must(os.Remove(nextPath))
			case "observer":
				signer.prior.observe = original.prior.observe
			case "no_approval":
				signer.prior.catalog.rollbackSource = legacyNodeSource{}
			case "pin_sync":
				pins.syncFile = failSync
			case "archive_sync":
				a.syncFile = failSync
			case "compete":
				held, err := pins.lock(ctx)
				must(err)
				defer held.Close()
			}
			exchange := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				must(err)
				must(os.WriteFile(path+".new", raw, 0600))
				must(os.Rename(path+".new", path))
			}
			reads, calls := 0, 0
			signer.observe = func(c context.Context) (rollbackWitnessEvidence, error) {
				reads++
				e, err := original.observe(c)
				if fault == "health" {
					e.generation = other
				}
				if fault == "late_health" && reads == 2 {
					changed := strings.Replace(e.journal, "62000000", "61000000", 1)
					if changed == e.journal || e.window.verifyLegacy([]byte(changed)) != nil {
						t.Fatal("invalid health variant")
					}
					e.journal = changed
				}
				return e, err
			}
			signer.fetchIssuer = func(c context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				if held, err := pins.lock(c); err == nil {
					held.Close()
					t.Fatal("recovery released prefix lock during review")
				}
				if fault == "no_issuer" {
					return upgradeIssuerHead{}, nil, ErrRecoveryRequired
				}
				h, sig, err := original.fetchIssuer(c, node, install, nonce)
				must(err)
				if calls == 2 {
					switch fault {
					case "late_issuer":
						sig[0] ^= 1
					case "late_previous":
						exchange(prevPath)
					case "late_next":
						exchange(nextPath)
					case "late_pin":
						exchange(pinPath)
					case "late_cancel":
						cancel()
					}
				}
				return h, sig, nil
			}
			committed := fault == "lost_reply" || strings.HasPrefix(fault, "pin_exit_")
			var stamp retirementStamp
			resynced := 0
			if committed {
				stamp = checkPromotionRow(t, pins, previous, next)
				pins.syncFile = func(f *os.File) error {
					if resynced >= 2 || f.Name() != [2]string{"0002.pin", "inventory"}[resynced] || calls != 0 || reads != 0 {
						t.Fatal("expected current row and directory sync before review")
					}
					resynced++
					return f.Sync()
				}
			}
			got, err := signer.recoverPromotion(ctx, pins, a, latest)
			if committed {
				if resynced != 2 || checkPromotionRow(t, pins, previous, next) != stamp {
					t.Fatal("promotion row changed during recovery")
				}
				if err != nil || got != next || calls != 2 || reads != 2 {
					t.Fatal("missing committed promotion", got, err, calls, reads)
				}
			} else if err != ErrRecoveryRequired || got != "" {
				t.Fatal("accepted uncertain recovery", got, err)
			}
			if strings.HasPrefix(fault, "late_") && reads != 2 {
				t.Fatal("did not reach second review", reads)
			}
			if fault == "compete" {
				return
			}
			pins.syncFile = (*os.File).Sync
			current, err := pins.current(t.Context())
			if err != nil || current != wantHead {
				t.Fatal("recovery changed the current head or retained its lock", current, err)
			}
			a.syncFile = (*os.File).Sync
			for _, digest := range []string{previous, next} {
				if fault == "missing_previous" && digest == previous || fault == "missing_next" && digest == next {
					continue
				}
				r, err := a.load(t.Context(), digest)
				if err != nil || r.digest() != digest {
					t.Fatal("lost signed observation", err)
				}
			}
		})
	}
}
