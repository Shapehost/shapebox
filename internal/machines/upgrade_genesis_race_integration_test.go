//go:build integration

package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

func TestUpgradeIssueReviewedReleaseGenesisRace(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		lifetime  int
	}{
		{"matching retry", "winner", 600},
		{"different key", "other", 600},
		{"changed inputs", "winner", 601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, ctx, actor, prior, signer, p := upgradeInstallationFixture(t, false)
			s := NewStoreWithSigner(db, signer)
			f := signedUpgradeRelease(t, "node-agent", "new helper", 0755, 2)
			f.pins.CPSchemaVersion = int(migrations.Version)
			source := *restartReceiptFixture(t).HostGeneration
			a := p.Artifacts
			a.Helper = strings.Repeat("1", 64)
			source.Artifacts = &a
			source.HelperSHA256 = a.Helper
			source.CgroupDevice, source.CgroupInode = 1, 2
			req := upgradeIssueRequest{NodeID: p.NodeID, InstallSHA256: prior.InstallSHA256, GenerationSHA256: source.SHA256(), ManifestSHA256: f.pins.ManifestSHA256, PolicyID: p.PolicyID, ValiditySeconds: 600}
			if _, err := db.ExecContext(ctx, "UPDATE nodes SET reported_generation=$1 WHERE id=$2", req.GenerationSHA256, p.NodeID); err != nil {
				t.Fatal(err)
			}
			before := auditCount(t, ctx, db)
			winner := upgradeIssueEvidence{Head: prior, Source: source, Pins: f.pins, Manifest: f.manifest, Signature: f.signature, Archive: f.archive}
			winner.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
				return &fixtureGenesisLease{ctx: ctx, proof: fixtureGenesisProof(req, prior)}, nil
			}
			// The waiter saw no row, then waited for the installation lock.
			// Finish the winner inside that gap, before the waiter challenges
			// the witness. Holding SQL locks across this callback would block it.
			waiter := winner
			var committed []byte
			reviews, refreshes := 0, 0
			waiter.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
				reviews++
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				raw, err := s.issueUpgrade(ctx, actor, "winner", req, winner)
				if err != nil || len(raw) == 0 {
					t.Fatal("winner could not commit during genesis review", err)
				}
				committed = raw
				return nil, errUpgradeHeadChanged
			}
			waiter.Refresh = func(_ context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
				refreshes++
				if old != prior || len(committed) == 0 {
					t.Fatal("refresh must extend the original checkpoint after commit")
				}
				// Derive the witness reply from the winner's response, without
				// reading the database under review.
				entry, err := json.Marshal(upgradeHistoryEntry{1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte("winner")), committed})
				if err != nil {
					t.Fatal(err)
				}
				old.Sequence, old.CanonicalBytes, old.HeadSHA256 = 1, len(entry), upgradeHistoryHash(entry)
				return old, nil
			}
			retry := req
			retry.ValiditySeconds = tc.lifetime
			raw, err := s.issueUpgrade(ctx, actor, tc.key, retry, waiter)
			if reviews != 1 || refreshes != 1 {
				t.Fatalf("want one genesis review and one refresh, got %d and %d (%v)", reviews, refreshes, err)
			}
			if tc.key == "winner" && retry == req {
				if err != nil || !bytes.Equal(raw, committed) {
					t.Fatal("lost original response", err)
				}
			} else if !errors.Is(err, ErrConflict) || raw != nil {
				t.Fatal("refresh permitted a different request", err)
			}
			unchanged(t, ctx, db, before+1, "genesis race")
		})
	}
}
