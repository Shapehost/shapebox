//go:build integration

package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"testing"
	"time"
)

func provenanceTestReceipt(g hostruntime.HostGeneration, qid string, now time.Time) hostruntime.Receipt {
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: qid, ProfileSHA256: g.ProfileSHA256, HostGeneration: &g, GenerationSHA256: transitionTestHash(g), StartedAt: now.Add(time.Millisecond), CompletedAt: now.Add(2 * time.Millisecond), Success: true, Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: g.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}}}
}
func TestQualificationProvenanceAuthorityBindsCurrentAcceptedReceipt(t *testing.T) {
	s, db, ctx, cert, _, _, ev, _ := transitionPreparationFixture(t)
	// The receipt names its challenge, so the node's next accepted
	// challenge gets that ID.
	qid := strings.Repeat("c", 32)
	now := time.Now().UTC().Add(-time.Second)
	receipt := provenanceTestReceipt(ev.Target.Qualification, qid, now)
	p := hostruntime.QualificationProvenance{Version: 1, Root: ev.Target.Root, Lane: ev.Target.Qualification, RootCompatibility: ev.Target.Compatibility, LaneCompatibility: ev.Target.Compatibility, Receipt: receipt, ReceiptSHA256: transitionTestHash(receipt), StartedAt: now, CompletedAt: now.Add(time.Millisecond * 3)}
	if !p.Valid() {
		t.Fatal("capture fixture")
	}
	raw, _ := json.Marshal(receipt)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: qid, Receipt: `$2::jsonb`, ReceiptSHA256: `$3`, Args: []any{string(raw), p.ReceiptSHA256}})

	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		result, err := fault.AuthorizeQualificationProvenance(ctx, cert, p)
		checkRecoveryError(t, "accepted qualification", err, result)
	}
	authorization, e := s.AuthorizeQualificationProvenance(ctx, cert, p)
	if e != nil {
		t.Fatal("authorize exact accepted receipt", e)
	}
	c, g := authorization.Acceptance, authorization.Grant
	if !c.ValidFor(p) || c.NodeID != "node-a" || c.Epoch != 2 {
		t.Fatal("acceptance binding")
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, time.Now().UTC()); e != nil {
		t.Fatal("signature", e)
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointResumeScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, time.Now().UTC()); e == nil {
		t.Fatal("acceptance authorizes resume")
	}
	changed := p
	changed.Receipt.Evidence.GuestBootID = "11234567-89ab-cdef-0123-456789abcdef"
	changed.ReceiptSHA256 = transitionTestHash(changed.Receipt)
	if !changed.Valid() {
		t.Fatal("changed valid capture fixture")
	}
	if _, e = s.AuthorizeQualificationProvenance(ctx, cert, changed); e == nil {
		t.Fatal("unaccepted receipt attested")
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_epoch=qualification_epoch+1 WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeQualificationProvenance(ctx, cert, p); e == nil {
		t.Fatal("old accepted epoch attested")
	}
}
