//go:build integration

package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Simulate losing the response after a grant commits, before an independent
// witness publishes its next checkpoint. No replay has the release archive.
func TestUpgradeIssueRefreshAfterOutage(t *testing.T) {
	db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
	const key = "lost-response"
	req := upgradeIssueRequest{NodeID: p.NodeID, InstallSHA256: prior.InstallSHA256, GenerationSHA256: p.GenerationSHA256, ManifestSHA256: p.ManifestSHA256, PolicyID: p.PolicyID, ValiditySeconds: int(p.ExpiresAt.Sub(p.IssuedAt) / time.Second)}
	digest, err := req.digest()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.SignUpgrade(p)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := lock.appendUpgrade(ctx, prior, key, digest, signed, p.ExpiresAt)
	if err != nil || len(retained) == 0 {
		t.Fatal("seed committed grant", err)
	}
	// Build the expected independent reply from the original response.
	entry, err := json.Marshal(upgradeHistoryEntry{1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte(key)), retained})
	if err != nil {
		t.Fatal(err)
	}
	next := prior
	next.Sequence, next.CanonicalBytes, next.HeadSHA256 = 1, len(entry), upgradeHistoryHash(entry)
	checkUnchanged := func(t *testing.T) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT sequence=1 AND canonical_bytes=$1 AND head_sha256=decode($2,'hex')
            AND (SELECT count(*) FROM node_service_upgrades)=1
            AND (SELECT count(*) FROM node_upgrade_outcomes)=1
            AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=1
            FROM node_upgrade_heads WHERE node_id=$3`, len(entry), next.HeadSHA256, p.NodeID).Scan(&ok); err != nil || !ok {
			t.Fatal("replay changed committed history", err)
		}
	}
	unavailable := errors.New("witness unavailable")
	for _, tc := range []struct {
		name   string
		modify func(*upgradeAppendHead)
		outage bool
		want   error
	}{
		{"outage despite supplied head", nil, true, unavailable},
		{"unadvanced checkpoint", func(h *upgradeAppendHead) { *h = prior }, false, ErrConflict},
		{"changed installation", func(h *upgradeAppendHead) { h.InstallSHA256 = upgradeHistoryHash([]byte("other")) }, false, ErrConflict},
		{"changed execution key", func(h *upgradeAppendHead) { h.PublicKey = "" }, false, ErrConflict},
		{"changed key ID", func(h *upgradeAppendHead) { h.KeyID = prior.HeadSHA256 }, false, ErrConflict},
		{"wrong byte count", func(h *upgradeAppendHead) { h.CanonicalBytes++ }, false, ErrConflict},
		{"wrong digest", func(h *upgradeAppendHead) { h.HeadSHA256 = prior.HeadSHA256 }, false, ErrConflict},
		{"unknown future head", func(h *upgradeAppendHead) { h.Sequence++ }, false, ErrConflict},
		{"restored witness", nil, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			e := upgradeIssueEvidence{Head: prior, Refresh: func(_ context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
				calls++
				if old != prior {
					t.Fatal("unexpected predecessor")
				}
				if tc.outage {
					return next, unavailable
				}
				head := next
				if tc.modify != nil {
					tc.modify(&head)
				}
				return head, nil
			}}
			raw, err := NewStoreWithSigner(db, signer).issueUpgrade(ctx, actor, key, req, e)
			if calls != 1 || !errors.Is(err, tc.want) {
				t.Fatal("unexpected refresh count or outcome", calls, err)
			}
			if tc.want != nil && raw != nil || tc.want == nil && !bytes.Equal(raw, retained) {
				t.Fatal("unexpected response bytes")
			}
			checkUnchanged(t)
		})
	}

	// An approved administrator can lose authority during the remote call.
	// Reacquiring the user lock must reevaluate access even for an exact retry.
	for _, change := range []string{"demoted", "disabled"} {
		t.Run(change, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true, disabled_at=NULL WHERE id=$1", actor); err != nil {
				t.Fatal(err)
			}
			calls := 0
			e := upgradeIssueEvidence{Head: prior, Refresh: func(parent context.Context, _ upgradeAppendHead) (upgradeAppendHead, error) {
				calls++
				q := "UPDATE auth_users SET platform_admin=false WHERE id=$1"
				if change == "disabled" {
					q = "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1"
				}
				c, cancel := context.WithTimeout(parent, 3*time.Second)
				defer cancel()
				if _, err := db.ExecContext(c, q, actor); err != nil {
					t.Fatal("administrator row locked during refresh", err)
				}
				return next, nil
			}}
			for range 2 {
				raw, err := NewStoreWithSigner(db, signer).issueUpgrade(ctx, actor, key, req, e)
				if !errors.Is(err, ErrUnauthorized) || raw != nil || calls != 1 {
					t.Fatal("lost authority during refresh", calls, err)
				}
			}
			checkUnchanged(t)
		})
	}
}
