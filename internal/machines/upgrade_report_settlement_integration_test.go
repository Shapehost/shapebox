//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type upgradeSettlementCase struct {
	db     *sql.DB
	ctx    context.Context
	node   string
	pin    upgradeAppendHead
	leaf   *x509.Certificate
	review upgradeCompletionReview
	issue  func(*testing.T) []byte
}

func (f *upgradeSettlementCase) settle() error {
	return settleCompletedUpgrade(f.ctx, f.db, f.leaf, f.review)
}

func settlementCapabilities(t *testing.T, generation string, report upgradeReportRetry) []byte {
	t.Helper()
	caps, err := json.Marshal(map[string]any{
		"host_generation_sha256": generation,
		"service_upgrade":        upgradegrant.Terminal(report),
		"other":                  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return caps
}

func (f *upgradeSettlementCase) heartbeat(t *testing.T, generation string) {
	t.Helper()
	f.review.Generation = generation
	f.postHeartbeat(t, settlementCapabilities(t, generation, f.review.Report))
}

func (f *upgradeSettlementCase) postHeartbeat(t *testing.T, caps []byte) {
	t.Helper()
	n, err := enrollment.NewStore(f.db, nil).Heartbeat(f.ctx, f.leaf, f.review.LastSequence+1, caps)
	if err != nil || n.ID != f.node || n.LastHeartbeat == nil {
		t.Fatal("heartbeat", err)
	}
	f.review.LastSequence, f.review.HeartbeatAt = n.Sequence, *n.LastHeartbeat
	// Keep the request bytes. The returned jsonb inventory loses duplicate names.
	f.review.Capabilities = caps
}

func upgradeSettlementFixture(t *testing.T) *upgradeSettlementCase {
	t.Helper()
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	f.heartbeat(t, f.review.Generation)
	return f
}

// Exercise the real issuer and enrollment tables. The reviewed installation
// and its completion evidence are supplied by the fixture.
func upgradeSettlementWithValidity(t *testing.T, validity time.Duration) *upgradeSettlementCase {
	t.Helper()
	return upgradeSettlementWithCert(t, validity, deliveryCert)
}

func upgradeSettlementWithCert(t *testing.T, validity time.Duration, enroll func(*testing.T, *sql.DB, context.Context, string) *x509.Certificate) *upgradeSettlementCase {
	t.Helper()
	db, ctx, actor, pin, signer, p := upgradeAppendFixture(t)
	f := &upgradeSettlementCase{db: db, ctx: ctx, node: p.NodeID, pin: pin, leaf: enroll(t, db, ctx, p.NodeID)}
	f.issue = func(t *testing.T) []byte {
		t.Helper()
		lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, f.node)
		if err != nil {
			t.Fatal(err)
		}
		p.ID = fmt.Sprintf("%032x", f.pin.Sequence+1)
		p.IssuedAt, err = lock.issueTime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p.ExpiresAt = p.IssuedAt.Add(validity)
		signed, err := signer.SignUpgrade(p)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := lock.appendUpgrade(ctx, f.pin, "report-"+p.ID, upgradeRetryDigest(t, pin.InstallSHA256, p), signed, p.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT sequence,canonical_bytes,encode(head_sha256,'hex') FROM node_upgrade_heads WHERE node_id=$1`, f.node).Scan(&f.pin.Sequence, &f.pin.CanonicalBytes, &f.pin.HeadSHA256); err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wire := f.issue(t)
	auth, plan := upgradeHistoryHash(wire), upgradeHistoryHash([]byte("reviewed plan"))
	stages := upgradegrant.CompletedStages()
	times := make([]time.Time, len(stages))
	for i := range times {
		times[i] = p.IssuedAt.Add(time.Duration(i) * time.Microsecond)
	}
	generation := upgradeHistoryHash([]byte("replacement generation"))
	raw, err := json.Marshal(upgradegrant.JournalReceipt{
		Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: pin.InstallSHA256, PlanSHA256: plan, AuthorizationSHA256: auth},
		Stages:  stages, LastStageSHA256: upgradeHistoryHash([]byte("last stage")), Outcome: "completed",
		Completion: &upgradegrant.Completion{
			Version: 1, Class: "ii", Ready: "not_claimed",
			FromManifestSHA256: upgradeHistoryHash([]byte("prior manifest")), ToManifestSHA256: p.ManifestSHA256,
			FromGenerationSHA256: p.GenerationSHA256, ToGenerationSHA256: generation, StageTimes: times,
			Files: []upgradegrant.ReceiptFile{
				{Path: "/etc/shapebox-services/preflight.json", SHA256: upgradeHistoryHash([]byte("preflight")), Device: 1, Inode: 1, Mode: 0600},
				{Path: "/etc/systemd/system/shapebox-helper.service", SHA256: upgradeHistoryHash([]byte("helper unit")), Device: 1, Inode: 2, Mode: 0644},
				{Path: "/etc/systemd/system/shapebox-node.service", SHA256: upgradeHistoryHash([]byte("node unit")), Device: 1, Inode: 3, Mode: 0644},
				{Path: "/opt/shapebox-services/releases/" + p.Artifacts.Helper + "/node-agent", SHA256: p.Artifacts.Helper, Device: 1, Inode: 4, Mode: 0555},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.review = upgradeCompletionReview{
		Node: f.node, Generation: generation, Fingerprint: upgradeHistoryHash(f.leaf.Raw), LastSequence: 1, Head: f.pin, Envelope: wire, Receipt: raw,
		Report:      upgradeReportRetry{Authorization: auth, Plan: plan, Receipt: upgradeHistoryHash(raw), Outcome: "completed"},
		ReviewUntil: time.Now().UTC().Add(25 * time.Second),
	}
	return f
}

// A lost response must leave the exact original receipt and one attributable
// event. The separate retry matcher needs no live installation marker.
func (f *upgradeSettlementCase) check(t *testing.T, state string) {
	t.Helper()
	r := f.review
	if err := f.settle(); err != nil {
		t.Fatal("repeat settlement", err)
	}
	if err := matchCompletedUpgradeRetry(f.ctx, f.db, f.node, f.leaf, r.Head.InstallSHA256, r.Head.PublicKey, r.Report); err != nil {
		t.Fatal("retry after lost response", err)
	}
	f.checkRetainedReport(t, state)
}

func (f *upgradeSettlementCase) checkRetainedReport(t *testing.T, state string) {
	t.Helper()
	r := f.review
	var ok bool
	err := f.db.QueryRowContext(f.ctx, `SELECT reported_at IS NOT NULL AND receipt=$1 AND report_sha256=sha256($1::bytea)
 AND authorization_state=$2 FROM node_upgrade_outcomes WHERE node_id=$3 AND sequence=1`, r.Receipt, state, f.node).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("retained outcome", err)
	}
	err = f.db.QueryRowContext(f.ctx, `SELECT count(*)=1 AND bool_and(actor_kind='node' AND actor_id=$1 AND target_id=$1
 AND authn_method='node_mtls' AND node_cert_fingerprint=decode($2,'hex') AND outcome='succeeded'
 AND details->>'authorization_sha256'=$3 AND details->>'receipt_sha256'=$4 AND details->>'generation_sha256'=$5
 AND details->>'outcome'='completed' AND details->>'authorization_state'=$6)
 FROM audit_events WHERE action='node.upgrade.reported'`, f.node, r.Fingerprint, r.Report.Authorization, r.Report.Receipt, r.Generation, state).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("expected exactly one matching report event", err)
	}
	auditChainVerifies(t, f.ctx, f.db)
}

func TestUpgradeReportSettlement(t *testing.T) {
	t.Run("reported_before_completion", func(t *testing.T) {
		f := upgradeSettlementWithValidity(t, 20*time.Minute)
		// Seed a retained report at issuance, before the final stage.
		_, err := f.db.ExecContext(f.ctx, `UPDATE node_upgrade_outcomes SET
 reported_at=(SELECT issued_at FROM node_service_upgrades),receipt=$1,report_sha256=sha256($1::bytea),
 authorization_state='open'`, f.review.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		f.heartbeat(t, f.review.Generation)
		r := f.review
		if err := f.settle(); !errors.Is(err, ErrConflict) {
			t.Fatal("later heartbeat masked early report", err)
		}
		if err := matchCompletedUpgradeRetry(f.ctx, f.db, f.node, f.leaf, r.Head.InstallSHA256, r.Head.PublicKey, r.Report); !errors.Is(err, ErrConflict) {
			t.Fatal("retry accepted early report", err)
		}
	})
	for _, name := range []string{"duplicate", "conflicting_receipts", "conflicting_review"} {
		t.Run(name, func(t *testing.T) {
			f := upgradeSettlementFixture(t)
			other := f.review
			if name != "duplicate" {
				var receipt upgradegrant.JournalReceipt
				if err := json.Unmarshal(other.Receipt, &receipt); err != nil {
					t.Fatal(err)
				}
				receipt.LastStageSHA256 = upgradeHistoryHash([]byte("different final stage"))
				raw, err := json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				other.Receipt, other.Report.Receipt = raw, upgradeHistoryHash(raw)
				// A different reviewed receipt must fail both with matching
				// request bytes but stale inventory and with the original request.
				if name == "conflicting_receipts" {
					other.Capabilities = settlementCapabilities(t, other.Generation, other.Report)
				}
			}
			start := make(chan struct{})
			run := func(r upgradeCompletionReview) <-chan error {
				done := make(chan error, 1)
				go func() {
					<-start
					done <- settleCompletedUpgrade(f.ctx, f.db, f.leaf, r)
				}()
				return done
			}
			a, b := run(f.review), run(other)
			close(start)
			first, second := <-a, <-b
			if name == "duplicate" {
				if first != nil || second != nil {
					t.Fatal("duplicate completion", first, second)
				}
			} else if first != nil || !errors.Is(second, ErrConflict) {
				t.Fatal("only the receipt matching inventory may win", first, second)
			}
			f.check(t, "voided")
		})
	}
	for _, name := range []string{"uncordoned", "expired"} {
		t.Run(name, func(t *testing.T) {
			validity, state := 20*time.Minute, "voided"
			if name == "expired" {
				validity, state = 2*time.Second, "open"
			}
			f := upgradeSettlementWithValidity(t, validity)
			s := NewStore(f.db)
			if name == "expired" {
				if _, err := f.db.ExecContext(f.ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM expires_at-clock_timestamp()))) FROM node_service_upgrades`); err != nil {
					t.Fatal(err)
				}
				if n, err := s.ExpireUpgrades(f.ctx); err != nil || n != 1 {
					t.Fatal("expected one expiry", n, err)
				}
			} else if err := s.ConfigureCapacity(f.ctx, "admin", f.node, Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); err != nil {
				t.Fatal(err)
			}
			f.heartbeat(t, f.review.Generation)
			var observed time.Time
			if err := f.db.QueryRowContext(f.ctx, `SELECT COALESCE(voided_at,expired_at) FROM node_upgrade_outcomes`).Scan(&observed); err != nil {
				t.Fatal(err)
			}
			if err := f.settle(); err != nil {
				t.Fatal(err)
			}
			f.check(t, state)
			var preserved bool
			if err := f.db.QueryRowContext(f.ctx, `SELECT reported_at>=$1 AND CASE WHEN $2='expired' THEN
 expired_at=$1 AND voided_at IS NULL ELSE voided_at=$1 AND void_reason='uncordoned' AND expired_at IS NULL END
 FROM node_upgrade_outcomes`, observed, name).Scan(&preserved); err != nil || !preserved {
				t.Fatal("earlier observation changed", err)
			}
		})
	}
	t.Run("generation_changed", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		stale := f.review
		f.heartbeat(t, f.review.Generation)
		if err := settleCompletedUpgrade(f.ctx, f.db, f.leaf, stale); !errors.Is(err, ErrConflict) {
			t.Fatal("review from previous generation", err)
		}
		var nodeBefore string
		if err := f.db.QueryRowContext(f.ctx, `SELECT to_jsonb(n)::text FROM nodes n WHERE id=$1`, f.node).Scan(&nodeBefore); err != nil {
			t.Fatal(err)
		}
		if err := f.settle(); err != nil {
			t.Fatal(err)
		}
		f.check(t, "voided")
		var changed bool
		err := f.db.QueryRowContext(f.ctx, `SELECT to_jsonb(n)::text=$4 AND n.reported_generation=$2 AND n.qualification_epoch=2
 AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL
 AND o.void_reason='generation_changed' AND o.voided_at<=o.reported_at
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.voided' AND target_id=$1
 AND reason_code='generation_changed' AND details->>'authorization_sha256'=$3)=1
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id WHERE n.id=$1`,
			f.node, f.review.Generation, f.review.Report.Authorization, nodeBefore).Scan(&changed)
		if err != nil || !changed {
			t.Fatal("generation or qualification did not settle once", err)
		}
	})
}
