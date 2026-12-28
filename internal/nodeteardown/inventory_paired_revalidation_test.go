package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestPairedInventoryRevalidation(t *testing.T) {
	raw, err := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Registration hostruntime.RecoveryRootRegistration
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	g := fixture.Registration.OldGeneration
	marshal := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	digest := func(v string) string { return FileSHA256([]byte(v)) }
	id := func(v string) string { return digest(v)[:32] }
	key := func(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
	issuer, signer := key(1), key(2)
	encode := base64.RawURLEncoding.EncodeToString
	public := signer.Public().(ed25519.PublicKey)
	execution := encode(key(3).Public().(ed25519.PublicKey))
	owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: id("operation"), ProjectID: id("project"), MachineID: id("source")}
	evidence := inventoryOwnerEvidence{Owner: owner, HeadOperationID: owner.OwnerOperationID, GenerationSHA256: g.SHA256(), StopSHA256: digest("stop"), DeleteSHA256: digest("delete")}
	decision := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "host", MachineIDHash: g.MachineIDHash, InstallPlanDigest: digest("plan"), Enrollment: EnrollmentEnrolled, NodeID: "node", WorkloadTeardown: WorkloadTeardownCompleted, Reason: "drill", DecidedBy: "reviewer", Reference: "test"}
	local := inventoryObservation{NodeID: "node", Hostname: "host", MachineIDHash: g.MachineIDHash, InstallPlanSHA256: digest("plan"), AcceptedGenerationSHA256: g.SHA256(), Decision: marshal(decision), Owners: []inventoryOwnerEvidence{evidence}}
	pair := inventorySnapshotProof{Binding: hostruntime.RecoverySnapshotBinding{SnapshotID: id("snapshot"), SourceMachineID: owner.MachineID, ProjectID: owner.ProjectID, ManifestSHA256: digest("manifest"), State: hostruntime.RecoverySnapshotDeleted, DiskMiB: 64}, CaptureSHA256: digest("capture"), DeleteSHA256: digest("deleted")}
	claims := inventoryClaims{Kind: inventoryExportKind, Actor: "admin", NodeID: "node", InstallPlanSHA256: digest("plan"), Challenge: digest("challenge"), Snapshot: 7, Generation: g, QualificationChallengeID: id("qualification"), QualificationReceiptSHA256: digest("receipt"), IssuedAt: time.Now().Unix()}
	claims.ExpiresAt = claims.IssuedAt + 120
	claims.Machines = []inventoryMachine{{NodeID: "node", InstallPlanSHA256: digest("plan"), Deleted: true, ReservationReleased: true, Evidence: evidence}}
	claims.Paired = &inventoryPairedProofs{Version: 1, Snapshots: []inventorySnapshotProof{pair}}
	body := marshal(claims)
	signed := inventoryExport{Body: body, Signature: ed25519.Sign(issuer, body)}
	for name, want := range map[string]int{"valid": 3, "direct": 3, "direct outage": 2, "direct replay": 2, "direct changed successor": 2, "direct wrong qualification": 0, "direct shared key": 0, "direct missing issuer": 0, "direct ambiguous": 0, "second replay": 1, "final replay": 2, "changed audit tip": 2, "changed approval": 2, "changed admin": 2, "demotion": 1, "final authority outage": 2, "final signed error": 2, "canceled": 2, "failed fetch": 1, "wrong key": 0, "missing fetch": 0, "assignment witness": 0, "ordinary refresh": 0, "ordinary head": 0, "same admin": 0, "execution key": 0, "inventory key": 0, "different receipt": 0, "different generation": 0, "expiry extension": 0} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			current := inventoryAuthority{Actor: claims.Actor, NodeID: claims.NodeID, InstallPlanSHA256: claims.InstallPlanSHA256, Challenge: claims.Challenge, Snapshot: claims.Snapshot, PlatformAdmin: true, PublicKey: issuer.Public().(ed25519.PublicKey), ExportSHA256: FileSHA256(body), Qualification: inventoryQualification{claims.QualificationChallengeID, execution}}
			anchor := teardownproof.AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest("plan"), GenerationSHA256: g.SHA256(), Seq: 9, Hash: [32]byte{1}}
			expected := teardownproof.PairedRevalidation{Actor: current.Actor, SecondAdmin: "second", NodeID: current.NodeID, InstallPlanSHA256: current.InstallPlanSHA256, GenerationSHA256: g.SHA256(),
				Challenge: current.Challenge, ExportSHA256: current.ExportSHA256, ApprovalSHA256: digest("approval"), QualificationChallengeID: claims.QualificationChallengeID, QualificationReceiptSHA256: claims.QualificationReceiptSHA256,
				Snapshot: claims.Snapshot, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, InventoryKey: [32]byte(current.PublicKey), Successor: anchor}
			v := &pairedInventoryRevalidation{expected: expected, key: bytes.Clone(public)}
			walks, observations := 0, 0
			seen := map[[32]byte]bool{}
			var first []byte
			review := inventoryReview{pairedRefresh: v, observe: func(context.Context) (inventoryAuthority, error) {
				observations++
				if name == "final authority outage" && observations == 3 {
					// Even an unchanged response is unusable when the authority times out.
					return current, context.DeadlineExceeded
				}
				if name == "demotion" && observations == 2 {
					current.PlatformAdmin = false
				}
				if name == "valid" {
					clear(v.key)
					v.expected.Actor = "changed"
				}
				return current, nil
			}}
			if strings.HasPrefix(name, "direct") {
				if name != "direct ambiguous" {
					review.observe = nil
				}
				if name == "direct missing issuer" {
					review.pairedRefresh = nil
				}
				review.pairedQualification = func(context.Context) (inventoryQualification, error) {
					observations++
					q := current.Qualification
					switch name {
					case "direct outage":
						if observations == 3 {
							return q, context.DeadlineExceeded
						}
					case "direct wrong qualification":
						q.QualificationChallengeID = id("other")
					case "direct shared key":
						q.ExecutionPublicKey = encode(public)
					}
					return q, nil
				}
			}
			v.fetch = func(request context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
				if request != ctx || seen[nonce] || nonce == [32]byte{} || len(seen) != walks || observations != walks+1 {
					t.Fatal("unexpected paired refresh")
				}
				seen[nonce] = true
				reply := expected
				switch {
				case name == "second replay" && walks == 1, (name == "final replay" || name == "direct replay") && walks == 2:
					return reply, first, nil
				case (name == "changed audit tip" || name == "direct changed successor") && walks == 2:
					reply.Successor.Seq++
				case name == "changed approval" && walks == 2:
					reply.ApprovalSHA256 = digest("other")
				case name == "changed admin" && walks == 2:
					reply.SecondAdmin = "third"
				case name == "failed fetch" && walks == 1:
					return reply, nil, errInventoryPreview
				case name == "canceled" && walks == 2:
					cancel()
				}
				msg, e := reply.Message(nonce)
				if e != nil {
					t.Fatal(e)
				}
				sig := ed25519.Sign(signer, msg)
				if name == "final signed error" && walks == 2 {
					return reply, sig, context.DeadlineExceeded
				}
				if walks == 0 {
					first = sig
				}
				return reply, sig, nil
			}
			switch name {
			case "wrong key":
				v.key = key(4).Public().(ed25519.PublicKey)
			case "missing fetch":
				v.fetch = nil
			case "assignment witness":
				review.witness = &inventoryWitness{}
			case "ordinary refresh":
				review.revalidation = &inventoryRevalidation{}
			case "ordinary head":
				current.OrdinaryAssignments.Anchor = anchor
			case "same admin":
				v.expected.SecondAdmin = current.Actor
			case "execution key":
				v.key = key(3).Public().(ed25519.PublicKey)
			case "inventory key":
				v.key = current.PublicKey
			case "different receipt":
				v.expected.QualificationReceiptSHA256 = digest("other")
			case "different generation":
				v.expected.GenerationSHA256 = digest("other")
				v.expected.Successor.GenerationSHA256 = v.expected.GenerationSHA256
			case "expiry extension":
				v.expected.ExpiresAt++
			}
			if name == "direct" {
				challenge := teardownproof.PairedChallenge{Expected: expected}
				adapter, _, err := newPairedExchange(expected, public, review.pairedQualification, func(step context.Context, raw []byte) ([]byte, error) {
					nonce, err := challenge.Match(raw)
					if err != nil {
						t.Fatal(err)
					}
					_, signature, err := v.fetch(step, nonce)
					return signature, err
				})
				if err != nil {
					t.Fatal(err)
				}
				review = adapter
			}
			result, err := review.verify(ctx, signed, local, func(p inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, k inventoryWalkKeys, pin string) (inventoryPairedIndex, bool) {
				walks++
				if len(seen) != walks || len(journal) != 1 || journal[0] != owner || pin != "" || k.witnessKey != "" || k.revalidationKey != "" || k.pairedRefreshKey != encode(public) {
					t.Fatal("incorrect paired walk")
				}
				trust := func(active, retired string) bool {
					return k.trustedBy(marshal(map[string]any{"node_id": "node", "public_key": active, "retired_public_keys": []string{retired}}), "node")
				}
				if !trust(execution, encode(key(5).Public().(ed25519.PublicKey))) || trust(execution, encode(public)) || trust(encode(public), execution) {
					t.Fatal("paired refresh key must stay independent of all installed execution keys")
				}
				return pairedIndex(*claims.Paired, p.Owners)
			}, func() bool { return true })
			if name == "final authority outage" && (observations != 3 || len(seen) != 2 || ctx.Err() != nil) {
				t.Fatal("expected final observation failure before refresh", observations, len(seen), ctx.Err())
			}
			if name == "final signed error" && (observations != 3 || len(seen) != 3 || ctx.Err() != nil) {
				t.Fatal("expected a signed failure on the third fresh challenge", observations, len(seen), ctx.Err())
			}
			if walks != want {
				t.Fatalf("walks = %d, want %d, error %v", walks, want, err)
			}
			if (name == "direct ambiguous" || name == "direct missing issuer") && observations != 0 ||
				strings.HasPrefix(name, "direct") && want == 0 && len(seen) != 0 {
				t.Fatal("invalid source reached authority", observations, len(seen))
			}
			if name == "valid" || name == "direct" {
				if observations != 3 || !reflect.DeepEqual(result.pairedObservation, current) {
					t.Fatal("missing verified paired authority", observations)
				}
				if err != nil || !result.paired || result.checkpointSHA256 != "" || result.preview.ExportSHA256 != current.ExportSHA256 {
					t.Fatal("paired-only observation refused", err)
				}
			} else if err != errInventoryPreview || !reflect.DeepEqual(result, verifiedInventory{}) {
				t.Fatal("unexpected paired preview", err)
			}
		})
	}
}

func TestPairedReviewWindow(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	expiry := start.Add(3 * time.Minute)
	r := pairedInventoryRevalidation{expected: teardownproof.PairedRevalidation{IssuedAt: start.Unix(), ExpiresAt: expiry.Unix()}}
	for _, tc := range []struct {
		name          string
		deadline, now time.Time
		want          bool
	}{
		{"clock before issuance", expiry, start.Add(-time.Nanosecond), false},
		{"issued", expiry, start, true},
		{"last instant", expiry, expiry.Add(-time.Nanosecond), true},
		{"expired", expiry, expiry, false},
		{"earlier deadline", start.Add(time.Minute), start.Add(time.Minute), false},
		{"extended deadline", expiry.Add(time.Nanosecond), start, false},
	} {
		ctx, cancel := context.WithDeadline(context.Background(), tc.deadline)
		got := r.liveAt(ctx, tc.now)
		cancel()
		if got != tc.want || r.liveAt(ctx, tc.now) {
			t.Errorf("%s: got %t before cancellation or accepted after cancellation", tc.name, got)
		}
	}
	if r.liveAt(nil, start) || r.liveAt(context.Background(), start) {
		t.Fatal("missing deadline accepted")
	}
}

func TestPairedInventoryQualifiedPlanResponse(t *testing.T) {
	checkQualifiedResponse(t, false)
	t.Run("pre apply", func(t *testing.T) { checkQualifiedResponse(t, true) })
}

func checkQualifiedResponse(t *testing.T, preApply bool) {
	key := func(seed byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	}
	signer := key(1)
	public := signer.Public().(ed25519.PublicKey)
	digest := func(label string) string { return FileSHA256([]byte(label)) }
	start := time.Now().UTC().Truncate(time.Second)
	issued := start.Add(-time.Minute).UnixMicro()
	client := teardownproof.QualifiedClient{
		NodeID: digest("node")[:32], ChallengeID: digest("qualification")[:32],
		GenerationSHA256: digest("generation"), ReceiptSHA256: digest("receipt"),
		Certificate: [32]byte{1}, CSR: [32]byte{2}, RequestKeySHA256: [32]byte{3}, Sequence: 2, Epoch: 3,
		IssuedMicros: issued, ExpiresMicros: issued + 300_000_000,
		AcceptedMicros: issued + 1_000_000, ValidUntilMicros: issued + 901_000_000,
	}
	current := inventoryAuthority{
		Actor: "admin", PlatformAdmin: true, NodeID: client.NodeID, InstallPlanSHA256: digest("install"),
		Challenge: digest("challenge"), Snapshot: 7, ExportSHA256: digest("export"),
		PublicKey:     key(2).Public().(ed25519.PublicKey),
		Qualification: inventoryQualification{client.ChallengeID, base64.RawURLEncoding.EncodeToString(key(3).Public().(ed25519.PublicKey))},
	}
	expected := teardownproof.PairedRevalidation{
		Actor: current.Actor, SecondAdmin: "second", NodeID: current.NodeID, InstallPlanSHA256: current.InstallPlanSHA256,
		GenerationSHA256: client.GenerationSHA256, Challenge: current.Challenge, ExportSHA256: current.ExportSHA256,
		ApprovalSHA256: digest("approval"), QualificationChallengeID: client.ChallengeID, QualificationReceiptSHA256: client.ReceiptSHA256,
		Snapshot: current.Snapshot, IssuedAt: start.Unix(), ExpiresAt: start.Unix() + 120, InventoryKey: [32]byte(current.PublicKey),
		Successor: teardownproof.AssignmentAnchor{NodeID: current.NodeID, InstallPlanSHA256: current.InstallPlanSHA256,
			GenerationSHA256: client.GenerationSHA256, Seq: 9, Hash: [32]byte{1}},
	}
	plan := teardownproof.PairedPlan{
		Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4},
		Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte(public),
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	t.Run("exchange", func(t *testing.T) {
		checkPairedExchange(t, signer, current, expected, plan, client, preApply)
	})
	names := []string{
		"fresh", "replayed response", "wrong purpose", "v1 response", "different certificate", "different sequence",
		"different challenge", "non-plan refresh", "signed error",
		"different plan", "different signature", "different plan file", "different intent", "different complete",
		"different data identity", "different request", "different graph", "different response key",
	}
	if preApply {
		names = append(names, "unqualified")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			pin := client
			r := pairedInventoryRevalidation{expected: expected, key: public, qualified: &pin, preApply: preApply}
			if name == "unqualified" {
				r.qualified = nil
			}
			var first [32]byte
			var saved []byte
			replayed := false
			r.fetch = func(request context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
				if request != ctx || nonce == [32]byte{} || nonce == first {
					t.Fatal("expected a fresh plan challenge")
				}
				if name == "non-plan refresh" || name == "different challenge" || name == "unqualified" {
					t.Fatal("unbound client reached responder")
				}
				if saved != nil {
					replayed = true
					return expected, saved, nil
				}
				first = nonce
				// Keep the trusted signer and fresh challenge fixed while
				// substituting one field in the signed response.
				signedPlan := plan
				other := client
				switch name {
				case "different certificate":
					other.Certificate[0] ^= 0x80
				case "different sequence":
					other.Sequence++
				case "different plan":
					signedPlan.Plan[0] ^= 0x80
				case "different signature":
					signedPlan.Signature[0] ^= 0x80
				case "different plan file":
					signedPlan.PlanFile[0] ^= 0x80
				case "different intent":
					signedPlan.Intent[0] ^= 0x80
				case "different complete":
					signedPlan.Complete[0] ^= 0x80
				case "different data identity":
					signedPlan.DataIdentity[0] ^= 0x80
				case "different request":
					signedPlan.Request[0] ^= 0x80
				case "different graph":
					signedPlan.Graph[0] ^= 0x80
				case "different response key":
					signedPlan.ResponseKey = [32]byte(key(4).Public().(ed25519.PublicKey))
				}
				message := expected.QualifiedPlanMessage
				if preApply != (name == "wrong purpose") {
					message = expected.QualifiedPreApplyMessage
				}
				msg, err := message(signedPlan, other, nonce)
				if name == "v1 response" {
					msg, err = expected.PlanMessage(plan, nonce)
				}
				if err != nil {
					t.Fatal(err)
				}
				saved = ed25519.Sign(signer, msg)
				if name == "signed error" {
					return expected, saved, context.DeadlineExceeded
				}
				return expected, saved, nil
			}
			if name == "different challenge" {
				pin.ChallengeID = digest("other")[:32]
			}
			var got inventoryAuthority
			var err error
			if name == "non-plan refresh" {
				got, err = r.refresh(ctx, current)
			} else {
				got, err = r.refreshBound(ctx, current, &plan)
				if name != "different challenge" && name != "unqualified" && saved == nil {
					t.Fatal("missing response")
				}
			}
			if name == "fresh" || name == "replayed response" {
				if err != nil || !reflect.DeepEqual(got, current) {
					t.Fatal("qualified plan response refused", err)
				}
				if name == "fresh" {
					return
				}
				got, err = r.refreshBound(ctx, current, &plan)
				if !replayed {
					t.Fatal("previous signature was never presented")
				}
			}
			if ctx.Err() != nil || err != errInventoryPreview || !reflect.DeepEqual(got, inventoryAuthority{}) {
				t.Fatal("expected refusal without authority", err)
			}
		})
	}
}

func checkPairedExchange(t *testing.T, signer ed25519.PrivateKey, current inventoryAuthority, expected teardownproof.PairedRevalidation, plan teardownproof.PairedPlan, client teardownproof.QualifiedClient, preApply bool) {
	purpose := teardownproof.QualifiedReview
	if preApply {
		purpose = teardownproof.QualifiedPreApply
	}
	challenge := teardownproof.PairedChallenge{Expected: expected, Purpose: purpose, Plan: plan, Client: client}
	qualification := func(context.Context) (inventoryQualification, error) { return current.Qualification, nil }
	for _, fault := range []string{"exact", "short", "trailing", "signed error", "changed request", "wrong key", "canceled", "wrong pin", "empty purpose", "unbounded"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			key := signer.Public().(ed25519.PublicKey)
			var reply []byte
			exchange := func(step context.Context, raw []byte) ([]byte, error) {
				if step != ctx || len(raw) > teardownproof.MaxPairedChallengeBytes {
					t.Fatal("unbounded exchange")
				}
				if _, err := challenge.Match(raw); err != nil {
					t.Fatal(err)
				}
				if fault == "changed request" {
					raw[len(raw)-1] ^= 1
				}
				reply = ed25519.Sign(signer, raw)
				switch fault {
				case "short":
					return reply[:len(reply)-1], nil
				case "trailing":
					return append(reply, 0), nil
				case "signed error":
					return reply, context.DeadlineExceeded
				case "wrong key":
					return ed25519.Sign(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), raw), nil
				case "canceled":
					cancel()
				}
				return reply, nil
			}
			review, fetch, err := newPairedExchange(expected, key, qualification, exchange)
			if err != nil || !review.hasSource() {
				t.Fatal("missing paired exchange", err)
			}
			clear(key)
			if fault == "exact" {
				refresh := *review.pairedRefresh
				refresh.qualified, refresh.preApply = &client, preApply
				refresh.fetch = func(step context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
					observed, signature, err := fetch(step, purpose, nonce, plan, client)
					clear(reply)
					return observed, signature, err
				}
				got, err := refresh.refreshBound(ctx, current, &plan)
				if err != nil || !reflect.DeepEqual(got, current) {
					t.Fatal("outer verification failed", err)
				}
				return
			}
			// Check the adapter alone so outer verification cannot mask
			// acceptance of a bad reply or a peer-mutated challenge.
			step, use, binding := ctx, purpose, plan
			switch fault {
			case "wrong pin":
				binding.ResponseKey[0] ^= 1
			case "empty purpose":
				use = ""
			case "unbounded":
				step = context.Background()
			}
			got, signature, err := fetch(step, use, [32]byte{1}, binding, client)
			if err != errInventoryPreview || got != (teardownproof.PairedRevalidation{}) || signature != nil {
				t.Fatal("returned unverified observation")
			}
			if (reply == nil) != (fault == "wrong pin" || fault == "empty purpose" || fault == "unbounded") {
				t.Fatal("unexpected transport invocation")
			}
		})
	}
}
