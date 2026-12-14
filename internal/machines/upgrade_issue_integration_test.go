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

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

func TestUpgradeIssueReviewedRelease(t *testing.T) {
	t.Run("registered", func(t *testing.T) { checkUpgradeIssue(t, true) })
	t.Run("first authorization", func(t *testing.T) { checkUpgradeIssue(t, false) })
}

func checkUpgradeIssue(t *testing.T, registered bool) {
	db, ctx, actor, prior, signer, p := upgradeInstallationFixture(t, registered)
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
	e := upgradeIssueEvidence{Head: prior, Source: source, Pins: f.pins, Manifest: f.manifest, Signature: f.signature, Archive: f.archive}
	issue := func() ([]byte, error) { return s.issueUpgrade(ctx, actor, "key", req, e) }
	{
		if raw, err := issue(); !errors.Is(err, ErrConflict) || raw != nil {
			t.Fatal("missing proof", err)
		}
		valid := fixtureGenesisProof(req, prior)
		for _, at := range []int{1, 2} {
			parent, cancel := context.WithCancel(ctx)
			l := &fixtureGenesisLease{proof: valid, onRead: func(n int) {
				if n == at {
					cancel()
				}
			}}
			var stop context.CancelFunc
			e.VerifyGenesis = func(c context.Context) (upgradegrant.GenesisLease, error) {
				end, _ := c.Deadline()
				l.ctx, stop = context.WithDeadline(context.WithoutCancel(c), end)
				return l, nil
			}
			raw, err := s.issueUpgrade(parent, actor, "key", req, e)
			cancel()
			if stop != nil {
				stop()
			}
			if raw != nil || !errors.Is(err, ErrConflict) || l.closed != 1 || l.reads != at {
				t.Fatal("detached cancellation", err, l.closed, l.reads)
			}
		}
		for _, lost := range []bool{false, true} {
			l := &fixtureGenesisLease{proof: valid, drift: true}
			e.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
				l.ctx = ctx
				if lost {
					l.ctx = context.Background()
				}
				return l, nil
			}
			if raw, err := issue(); !errors.Is(err, ErrConflict) || raw != nil || l.closed != 1 {
				t.Fatal("unprotected or changed evidence", err, l.closed)
			}
		}
		for _, change := range []func(*upgradegrant.GenesisEvidence){
			func(g *upgradegrant.GenesisEvidence) { g.ObservedAt = time.Time{} },
			func(g *upgradegrant.GenesisEvidence) { g.ObservedAt = g.CheckedAt.Add(-time.Hour) },
			func(g *upgradegrant.GenesisEvidence) { g.CheckedAt = g.ObservedAt.Add(-time.Second) },
			func(g *upgradegrant.GenesisEvidence) { g.CheckedAt = g.ObservedAt.Add(time.Minute) },
			func(g *upgradegrant.GenesisEvidence) { g.CertificateExpires = g.CheckedAt.Add(30 * time.Minute) },
			func(g *upgradegrant.GenesisEvidence) { g.NodeID = actor },
			func(g *upgradegrant.GenesisEvidence) { g.GenerationSHA256 = req.ManifestSHA256 },
			func(g *upgradegrant.GenesisEvidence) { g.InstallReceiptSHA256 = req.ManifestSHA256 },
			func(g *upgradegrant.GenesisEvidence) { g.KeyID = req.ManifestSHA256 },
			func(g *upgradegrant.GenesisEvidence) { g.ExecutionPublicKey = "" },
			func(g *upgradegrant.GenesisEvidence) { g.HeadSHA256 = req.ManifestSHA256 },
			func(g *upgradegrant.GenesisEvidence) { g.Sequence++ },
			func(g *upgradegrant.GenesisEvidence) { g.CanonicalBytes++ },
		} {
			bad := valid
			change(&bad)
			e.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
				return &fixtureGenesisLease{ctx: ctx, proof: bad}, nil
			}
			if raw, err := issue(); !errors.Is(err, ErrConflict) || raw != nil {
				t.Fatal("substituted proof", err)
			}
		}
		e.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) { return nil, context.Canceled }
		if raw, err := issue(); !errors.Is(err, context.Canceled) || raw != nil {
			t.Fatal("lost witness", err)
		}
		e.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
			return &fixtureGenesisLease{ctx: ctx, proof: fixtureGenesisProof(req, prior)}, nil
		}
	}
	operator := strings.Repeat("f", 32)
	if _, err := db.ExecContext(ctx, "INSERT INTO auth_users(id,email,password_hash) VALUES($1,'ordinary@example.test','unused')", operator); err != nil {
		t.Fatal(err)
	}
	before := auditCount(t, ctx, db)
	if raw, err := s.issueUpgrade(ctx, operator, "key", req, e); !errors.Is(err, ErrUnauthorized) || raw != nil {
		t.Fatal("operator", err)
	}
	e.Pins.CPSchemaVersion--
	if raw, err := issue(); !errors.Is(err, ErrConflict) || raw != nil {
		t.Fatal("schema", err)
	}
	e.Pins.CPSchemaVersion++
	if err := withHeldHead(t, ctx, db, func() error {
		raw, err := issue()
		if raw != nil {
			t.Fatal("uncommitted envelope escaped")
		}
		return err
	}); !errors.Is(err, audit.ErrHeadBusy) {
		t.Fatal("audit rollback", err)
	}
	unchanged(t, ctx, db, before, "failed upgrade")
	if !registered {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM node_upgrade_heads WHERE node_id=$1", req.NodeID).Scan(&n); err != nil || n != 0 {
			t.Fatal("genesis survived failed issuance", n, err)
		}
	}
	type result struct {
		raw []byte
		err error
	}
	results := make(chan result, 2)
	observed := make(chan upgradeAppendHead, 1)
	// The simulated witness learns the committed bytes from the winner.
	// A waiter cannot derive the refreshed checkpoint from its database.
	concurrent := e
	concurrent.Refresh = func(ctx context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
		select {
		case next := <-observed:
			return next, nil
		case <-ctx.Done():
			return upgradeAppendHead{}, ctx.Err()
		}
	}
	for range 2 {
		go func() { b, err := s.issueUpgrade(ctx, actor, "key", req, concurrent); results <- result{b, err} }()
	}
	winner := <-results
	if winner.err != nil {
		t.Fatal(winner.err)
	}
	raw := winner.raw
	var signed upgradegrant.Envelope
	if json.Unmarshal(raw, &signed) != nil || !verifyAppendEnvelope(signed, signer.PublicKey()) || signed.Payload.ManifestSHA256 != req.ManifestSHA256 || signed.Payload.Artifacts != p.Artifacts || signed.Payload.GenerationSHA256 != source.SHA256() {
		t.Fatal("wrong signed release or generation")
	}
	if raw, err := issue(); !errors.Is(err, ErrConflict) || raw != nil {
		t.Fatal("stale pin", err)
	}
	// Reproduce the newly witnessed checkpoint independently of the stored row.
	entry, err := json.Marshal(upgradeHistoryEntry{1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte("key")), raw})
	if err != nil {
		t.Fatal(err)
	}
	e.Head.Sequence, e.Head.CanonicalBytes, e.Head.HeadSHA256 = 1, len(entry), upgradeHistoryHash(entry)
	observed <- e.Head
	waiter := <-results
	if waiter.err != nil || !bytes.Equal(raw, waiter.raw) {
		t.Fatal("concurrent retry", waiter.err)
	}
	e.VerifyGenesis = nil
	e.Archive = ""
	retry, err := issue()
	if err != nil || !bytes.Equal(raw, retry) {
		t.Fatal("original committed response", err)
	}
	req.ValiditySeconds++
	if changed, err := issue(); !errors.Is(err, ErrConflict) || changed != nil {
		t.Fatal("changed input", err)
	}
	unchanged(t, ctx, db, before+1, "upgrade replay")
}
