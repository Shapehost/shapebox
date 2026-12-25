//go:build integration

package enrollment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"sync"
	"testing"
	"time"
)

func qualificationReceipt(q QualificationChallenge) hostruntime.Receipt {
	g := qualificationGeneration()
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: q.ID, ProfileSHA256: g.ProfileSHA256, HostGeneration: &g, GenerationSHA256: q.GenerationSHA256, StartedAt: q.IssuedAt.Add(time.Millisecond), CompletedAt: q.IssuedAt.Add(2 * time.Millisecond), Success: true, Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: g.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}}}
}
func qualificationGeneration() hostruntime.HostGeneration {
	return hostruntime.HostGeneration{Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("c", 64), Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}, PreflightPolicySHA256: strings.Repeat("e", 64), Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
}
func qualificationDigest() string {
	b, _ := json.Marshal(qualificationGeneration())
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func qualificationCaps(g string) []byte {
	b, _ := json.Marshal(map[string]string{"host_generation_sha256": g})
	return b
}

func TestQualificationRejectsFutureHeartbeat(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	generation := qualificationDigest()
	key := strings.Repeat("1", 32)
	heartbeat := func(seq int64) {
		t.Helper()
		if _, err := s.Heartbeat(ctx, cert, seq, qualificationCaps(generation)); err != nil {
			t.Fatal(err)
		}
	}
	future := func() {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, identity.NodeID); err != nil {
			t.Fatal(err)
		}
		if q, err := s.Challenge(ctx, cert, key, generation); !errors.Is(err, ErrUnavailable) || q != (QualificationChallenge{}) {
			t.Fatal("future heartbeat allowed challenge issuance or replay", q, err)
		}
	}
	heartbeat(1)
	future()
	if status, err := s.QualificationStatus(ctx, cert, key); err != nil || status.Found {
		t.Fatal("refused challenge persisted", status, err)
	}

	heartbeat(2)
	q, err := s.Challenge(ctx, cert, key, generation)
	if err != nil {
		t.Fatal(err)
	}
	r := qualificationReceipt(q)
	refuseReceipt := func() {
		t.Helper()
		if result, err := s.AcceptQualification(ctx, cert, r); !errors.Is(err, ErrUnavailable) || result != (QualificationResult{}) {
			t.Fatal("future heartbeat allowed receipt acceptance or replay", result, err)
		}
	}
	future()
	refuseReceipt()
	if status, err := s.QualificationStatus(ctx, cert, key); err != nil || status.Challenge == nil || *status.Challenge != q || status.Accepted != nil {
		t.Fatal("refusal changed pending challenge", status, err)
	}

	heartbeat(3)
	accepted, err := s.AcceptQualification(ctx, cert, r)
	if err != nil {
		t.Fatal(err)
	}
	future()
	refuseReceipt()
	if status, err := s.QualificationStatus(ctx, cert, key); err != nil || status.Accepted == nil || *status.Accepted != accepted {
		t.Fatal("refusal changed accepted history", status, err)
	}
	heartbeat(4)
	if replay, err := s.AcceptQualification(ctx, cert, r); err != nil || replay != accepted {
		t.Fatal("fresh heartbeat failed to recover the original receipt", replay, err)
	}
}

func TestQualificationEpochReplayExpiryAndRevocation(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	generation := qualificationDigest()
	key := strings.Repeat("1", 32)
	if _, e := s.Challenge(ctx, cert, key, generation); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing heartbeat accepted", e)
	}
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, key, generation)
	if e != nil || q.Epoch != 1 {
		t.Fatal(q, e)
	}
	again, e := s.Challenge(ctx, cert, key, generation)
	if e != nil || again != q {
		t.Fatal("challenge replay changed", again, e)
	}
	if _, e = s.Challenge(ctx, cert, strings.Repeat("2", 32), generation); !errors.Is(e, ErrUnavailable) {
		t.Fatal("parallel challenge admitted", e)
	}
	r := qualificationReceipt(q)
	if !r.ValidQualificationEvidence() {
		t.Fatal("bad fixture")
	}
	accepted, e := s.AcceptQualification(ctx, cert, r)
	if e != nil || accepted.Ready || accepted.Scope != "linux_smoke_only" {
		t.Fatal(accepted, e)
	}
	replay, e := s.AcceptQualification(ctx, cert, r)
	if e != nil || replay != accepted {
		t.Fatal("accept replay changed", replay, e)
	}
	changed := r
	changed.CompletedAt = changed.CompletedAt.Add(time.Millisecond)
	if _, e = s.AcceptQualification(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("conflicting receipt accepted", e)
	}
	list, e := s.List(ctx, "admin")
	if e != nil || len(list) != 1 || !list[0].LinuxSmokeCurrent || list[0].State != "Validating" {
		t.Fatal(list, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes' WHERE id=$1`, identity.NodeID); e != nil {
		t.Fatal(e)
	}
	list, e = s.List(ctx, "admin")
	if e != nil || list[0].LinuxSmokeCurrent {
		t.Fatal("stale heartbeat remained current", e)
	}
	if _, e = s.AcceptQualification(ctx, cert, r); !errors.Is(e, ErrUnavailable) {
		t.Fatal("stale heartbeat accepted result", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, identity.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second' WHERE id=$1`, identity.NodeID); e != nil {
		t.Fatal(e)
	}
	list, e = s.List(ctx, "admin")
	if e != nil || list[0].LinuxSmokeCurrent {
		t.Fatal("expiry not effective", e)
	}
	if _, e = s.AcceptQualification(ctx, cert, r); e != nil {
		t.Fatal(e)
	}
	list, _ = s.List(ctx, "admin")
	if list[0].LinuxSmokeCurrent {
		t.Fatal("replay refreshed expiry")
	}
	if _, e = s.Heartbeat(ctx, cert, 2, qualificationCaps(strings.Repeat("e", 64))); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Heartbeat(ctx, cert, 3, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, cert, r); !errors.Is(e, ErrConflict) {
		t.Fatal("A-B-A revived prior epoch", e)
	}
	if _, e = s.Challenge(ctx, cert, key, generation); !errors.Is(e, ErrConflict) {
		t.Fatal("old request key revived", e)
	}
	q, e = s.Challenge(ctx, cert, strings.Repeat("3", 32), generation)
	if e != nil || q.Epoch != 3 {
		t.Fatal(q, e)
	}
	if _, e = s.Heartbeat(ctx, cert, 4, []byte(`{}`)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing generation did not invalidate", e)
	}
	if e = s.Revoke(ctx, "admin", identity.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Challenge(ctx, cert, strings.Repeat("4", 32), generation); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked challenge", e)
	}
	if _, e = s.AcceptQualification(ctx, cert, r); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked acceptance", e)
	}
}
func TestQualificationRejectsIncompleteAndWrongNode(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	g := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(g)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), g)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"network", "cleanup", "resource", "legacy", "generation", "guestboot", "future", "beforechallenge"} {
		r := qualificationReceipt(q)
		switch name {
		case "network":
			r.Evidence.Network = nil
		case "cleanup":
			r.Evidence.CleanupVerified = false
		case "resource":
			r.Evidence.CgroupLimits["pids.max"] = "max"
		case "legacy":
			r.Version = 1
		case "generation":
			r.HostGeneration.Kernel += "changed"
		case "guestboot":
			r.Evidence.GuestBootID = ""
		case "future":
			r.CompletedAt = time.Now().Add(time.Minute)
		case "beforechallenge":
			r.StartedAt = q.IssuedAt.Add(-time.Second)
		}
		if _, e = s.AcceptQualification(ctx, cert, r); e == nil {
			t.Fatal("accepted", name)
		}
	}
	ticket, e := s.Issue(ctx, "admin", "pool", "other-node", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	other, e := s.Redeem(ctx, ticket.Token, csr(t))
	if e != nil {
		t.Fatal(e)
	}
	otherCert := leaf(t, other)
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=clock_timestamp()+interval '1 minute' WHERE id=$1`, other.NodeID, q.ID); e == nil {
		t.Fatal("database allowed cross-node qualification pointer")
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET receipt='{}',receipt_sha256=repeat('a',64),accepted_at=clock_timestamp() WHERE id=$1`, q.ID); e == nil {
		t.Fatal("database allowed accepted receipt without expiry")
	}

	if _, e = s.Heartbeat(ctx, otherCert, 1, qualificationCaps(g)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, otherCert, qualificationReceipt(q)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("cross-node receipt", e)
	}
	// Six minutes pass: the pending challenge has expired.
	ageQualifications(t, ctx, db, 6*time.Minute, `id=$2`, q.ID)
	if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("expired challenge accepted", e)
	}
	if _, e = s.Challenge(ctx, cert, strings.Repeat("1", 32), g); !errors.Is(e, ErrUnavailable) {
		t.Fatal("expired request renewed", e)
	}
	if _, e = s.Challenge(ctx, cert, strings.Repeat("2", 32), g); e != nil {
		t.Fatal("fresh challenge after expiry", e)
	}
}
func TestConcurrentQualificationHasOneReceipt(t *testing.T) {
	s, _, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	g := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(g)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), g)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan QualificationResult, 3)
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := s.AcceptQualification(ctx, cert, qualificationReceipt(q))
			results <- r
			errs <- e
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var first *QualificationResult
	for r := range results {
		if first == nil {
			copy := r
			first = &copy
		} else if r != *first {
			t.Fatal("concurrent result differs")
		}
	}
}

func TestLegacyQualificationIsNotCurrentAfterPolicyUpgrade(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	g := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(g)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), g)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); e != nil {
		t.Fatal(e)
	}
	// A historical receipt accepted before the preflight policy binding.
	requalify(t, ctx, db, identity.NodeID, qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,preflight_policy_sha256}'`})
	nodes, e := s.List(ctx, "admin")
	if e != nil || nodes[0].LinuxSmokeCurrent {
		t.Fatal("historical unbound receipt remained current", e)
	}
	n, e := s.Heartbeat(ctx, cert, 2, qualificationCaps(g))
	if e != nil || n.LinuxSmokeCurrent {
		t.Fatal("heartbeat revived unbound evidence", e)
	}
}

func TestUnqualifiedStorageCannotRemainCurrent(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	g := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(g)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), g)
	if e != nil {
		t.Fatal(e)
	}
	r := qualificationReceipt(q)
	r.Evidence.Storage = nil
	if _, e = s.AcceptQualification(ctx, cert, r); !errors.Is(e, ErrInvalid) {
		t.Fatal("missing storage accepted", e)
	}
	if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); e != nil {
		t.Fatal(e)
	}
	// A historical receipt accepted before storage evidence was required.
	requalify(t, ctx, db, identity.NodeID, qualificationtest.Requalification{Receipt: `q.receipt #- '{evidence,storage}'`})

	nodes, e := s.List(ctx, "admin")
	if e != nil || nodes[0].LinuxSmokeCurrent {
		t.Fatal("legacy storage remained current", e)
	}
	n, e := s.Heartbeat(ctx, cert, 2, qualificationCaps(g))
	if e != nil || n.LinuxSmokeCurrent {
		t.Fatal("heartbeat revived legacy storage", e)
	}
}
