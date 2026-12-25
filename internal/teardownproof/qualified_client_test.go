package teardownproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func qualifiedClientFixture() QualifiedClient {
	const issued = 1_798_000_000_123_456
	return QualifiedClient{
		NodeID: strings.Repeat("a", 32), ChallengeID: strings.Repeat("b", 32),
		GenerationSHA256: strings.Repeat("c", 64), ReceiptSHA256: strings.Repeat("d", 64),
		Certificate: [32]byte{1}, CSR: [32]byte{2}, RequestKeySHA256: [32]byte{3}, Sequence: 2, Epoch: 3,
		IssuedMicros: issued, ExpiresMicros: issued + 300_000_000,
		AcceptedMicros: issued + 1_000_000, ValidUntilMicros: issued + 901_000_000,
	}
}

func TestQualifiedClient(t *testing.T) {
	q := qualifiedClientFixture()
	q.AcceptedMicros = q.IssuedMicros
	q.ExpiresMicros = q.IssuedMicros + (6 * time.Minute).Microseconds()
	q.ValidUntilMicros = q.AcceptedMicros + (16 * time.Minute).Microseconds()
	if !q.Valid() {
		t.Fatal("refused acceptance at issuance or maximum permitted lifetimes")
	}
	q.AcceptedMicros = q.ExpiresMicros - 1
	if !q.Valid() {
		t.Fatal("refused last microsecond before challenge expiry")
	}
	for name, change := range map[string]func(*QualifiedClient){
		"short node":        func(c *QualifiedClient) { c.NodeID = c.NodeID[1:] },
		"uppercase node":    func(c *QualifiedClient) { c.NodeID = strings.ToUpper(c.NodeID) },
		"long challenge":    func(c *QualifiedClient) { c.ChallengeID += "0" },
		"nonhex challenge":  func(c *QualifiedClient) { c.ChallengeID = "g" + c.ChallengeID[1:] },
		"short generation":  func(c *QualifiedClient) { c.GenerationSHA256 = c.GenerationSHA256[:63] },
		"nonhex generation": func(c *QualifiedClient) { c.GenerationSHA256 = strings.Repeat("z", 64) },
		"long receipt":      func(c *QualifiedClient) { c.ReceiptSHA256 += "0" },
		"uppercase receipt": func(c *QualifiedClient) { c.ReceiptSHA256 = strings.ToUpper(c.ReceiptSHA256) },
		"empty certificate": func(c *QualifiedClient) { c.Certificate = [32]byte{} },
		"empty request":     func(c *QualifiedClient) { c.RequestKeySHA256 = [32]byte{} },
		"empty CSR":         func(c *QualifiedClient) { c.CSR = [32]byte{} },
		"zero sequence":     func(c *QualifiedClient) { c.Sequence = 0 },
		"negative sequence": func(c *QualifiedClient) { c.Sequence = -1 },
		"zero epoch":        func(c *QualifiedClient) { c.Epoch = 0 },
		"negative epoch":    func(c *QualifiedClient) { c.Epoch = -1 },
		"zero issue": func(c *QualifiedClient) {
			c.IssuedMicros, c.AcceptedMicros, c.ExpiresMicros, c.ValidUntilMicros = 0, 1, 2, 3
		},
		"negative issue": func(c *QualifiedClient) {
			c.IssuedMicros, c.AcceptedMicros, c.ExpiresMicros, c.ValidUntilMicros = -1, 1, 2, 3
		},
		"empty challenge interval": func(c *QualifiedClient) { c.ExpiresMicros = c.IssuedMicros },
		"early acceptance":         func(c *QualifiedClient) { c.AcceptedMicros = c.IssuedMicros - 1 },
		"expired challenge":        func(c *QualifiedClient) { c.AcceptedMicros = c.ExpiresMicros },
		"long challenge interval":  func(c *QualifiedClient) { c.ExpiresMicros = c.IssuedMicros + (6 * time.Minute).Microseconds() + 1 },
		"empty grant":              func(c *QualifiedClient) { c.ValidUntilMicros = c.AcceptedMicros },
		"reversed grant":           func(c *QualifiedClient) { c.ValidUntilMicros = c.AcceptedMicros - 1 },
		"long grant": func(c *QualifiedClient) {
			c.ValidUntilMicros = c.AcceptedMicros + (16 * time.Minute).Microseconds() + 1
		},
		"extreme expiry": func(c *QualifiedClient) { c.ExpiresMicros = math.MaxInt64 },
		"extreme grant":  func(c *QualifiedClient) { c.ValidUntilMicros = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			c := qualifiedClientFixture()
			change(&c)
			if c.Valid() {
				t.Fatal("invalid qualified client accepted")
			}
		})
	}
}

func TestQualifiedPlanMessage(t *testing.T) {
	c := qualifiedClientFixture()
	digest := strings.Repeat("e", 64)
	anchor := AssignmentAnchor{NodeID: c.NodeID, InstallPlanSHA256: digest, GenerationSHA256: c.GenerationSHA256, Seq: 2, Hash: [32]byte{1}}
	r := PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: c.NodeID, InstallPlanSHA256: digest, GenerationSHA256: c.GenerationSHA256,
		Challenge: digest, ExportSHA256: strings.Repeat("f", 64), ApprovalSHA256: digest, QualificationChallengeID: c.ChallengeID, QualificationReceiptSHA256: c.ReceiptSHA256,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{20}, Successor: anchor}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := PairedPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4}, Complete: [32]byte{5},
		DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte(public)}
	nonce := [32]byte{9}
	msg, err := r.QualifiedPlanMessage(p, c, nonce)
	if err != nil || len(msg) == 0 {
		t.Fatal("missing qualified message", err)
	}
	commit, err := r.QualifiedPlanCommitment(p, c)
	if err != nil || commit == [32]byte{} {
		t.Fatal("missing qualified commitment", err)
	}
	sig := ed25519.Sign(private, msg)
	pre, err := r.QualifiedPreApplyMessage(p, c, nonce)
	wantPre := append([]byte("shapebox/teardown-qualified-pre-apply/v1\x00"), commit[:]...)
	if err != nil || !bytes.Equal(pre, append(wantPre, nonce[:]...)) {
		t.Fatal("wrong pre-apply message", err)
	}
	preSig := ed25519.Sign(private, pre)
	if ed25519.Verify(public, pre, sig) || ed25519.Verify(public, msg, preSig) {
		t.Fatal("review and pre-apply signatures were interchangeable")
	}
	if b, err := r.QualifiedPreApplyMessage(p, c, [32]byte{}); err == nil || b != nil {
		t.Fatal("accepted empty pre-apply nonce")
	}
	if b, err := r.QualifiedPreApplyMessage(p, c, [32]byte{10}); err != nil || ed25519.Verify(public, b, preSig) {
		t.Fatal("replayed pre-apply nonce", err)
	}
	v1, err := r.PlanMessage(p, nonce)
	if err != nil || ed25519.Verify(public, v1, sig) || ed25519.Verify(public, msg, ed25519.Sign(private, v1)) {
		t.Fatal("v1 signature crossed domains", err)
	}
	old, err := r.PlanCommitment(p)
	if err != nil || old == commit {
		t.Fatal("reused v1 commitment", err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	storage := append([]byte("shapebox/teardown-qualified-commitment/v1\x00"), old[:]...)
	if commit != sha256.Sum256(append(storage, raw...)) {
		t.Fatal("wrong qualified commitment bytes")
	}
	prefix := append([]byte("shapebox/teardown-qualified-plan/v1\x00"), commit[:]...)
	if !bytes.Equal(msg, append(prefix, nonce[:]...)) {
		t.Fatal("wrong qualified challenge bytes")
	}
	if b, err := r.QualifiedPlanMessage(p, c, [32]byte{}); err == nil || b != nil {
		t.Fatal("accepted zero nonce")
	}
	if b, err := r.QualifiedPlanMessage(p, c, [32]byte{10}); err != nil || ed25519.Verify(public, b, sig) {
		t.Fatal("replayed nonce", err)
	}
	if b, err := r.QualifiedPlanMessage(p, c, nonce); err != nil || !bytes.Equal(b, msg) {
		t.Fatal("unstable signing bytes", err)
	}
	if got, err := r.QualifiedPlanCommitment(p, c); err != nil || got != commit {
		t.Fatal("unstable commitment", err)
	}

	refuse := func(t *testing.T, obs PairedRevalidation, plan PairedPlan, client QualifiedClient) {
		t.Helper()
		if b, err := obs.QualifiedPreApplyMessage(plan, client, nonce); err == nil || b != nil {
			t.Fatal("invalid input emitted pre-apply signing bytes")
		}
		if b, err := obs.QualifiedPlanMessage(plan, client, nonce); err == nil || b != nil {
			t.Fatal("invalid input emitted signing bytes")
		}
		if got, err := obs.QualifiedPlanCommitment(plan, client); err == nil || got != [32]byte{} {
			t.Fatal("invalid input emitted commitment")
		}
	}
	distinct := func(t *testing.T, obs PairedRevalidation, plan PairedPlan, client QualifiedClient) {
		t.Helper()
		if b, err := obs.QualifiedPreApplyMessage(plan, client, nonce); err != nil || len(b) == 0 || ed25519.Verify(public, b, preSig) {
			t.Fatal("changed input retained pre-apply signature", err)
		}
		if b, err := obs.QualifiedPlanMessage(plan, client, nonce); err != nil || len(b) == 0 || ed25519.Verify(public, b, sig) {
			t.Fatal("changed input did not produce distinct signing bytes", err)
		}
		if got, err := obs.QualifiedPlanCommitment(plan, client); err != nil || got == [32]byte{} || got == commit {
			t.Fatal("changed input did not produce distinct commitment", err)
		}
	}
	for name, change := range map[string]func(*QualifiedClient){
		"node":       func(q *QualifiedClient) { q.NodeID = strings.Repeat("1", 32) },
		"challenge":  func(q *QualifiedClient) { q.ChallengeID = strings.Repeat("2", 32) },
		"generation": func(q *QualifiedClient) { q.GenerationSHA256 = strings.Repeat("3", 64) },
		"receipt":    func(q *QualifiedClient) { q.ReceiptSHA256 = strings.Repeat("4", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			change(&q)
			if !q.Valid() {
				t.Fatal("expected independently valid client")
			}
			refuse(t, r, p, q)
			obs := r
			obs.NodeID, obs.Successor.NodeID = q.NodeID, q.NodeID
			obs.GenerationSHA256, obs.Successor.GenerationSHA256 = q.GenerationSHA256, q.GenerationSHA256
			obs.QualificationChallengeID, obs.QualificationReceiptSHA256 = q.ChallengeID, q.ReceiptSHA256
			refuse(t, obs, p, c)
			distinct(t, obs, p, q)
		})
	}
	for name, change := range map[string]func(*QualifiedClient){
		"certificate": func(q *QualifiedClient) { q.Certificate[31]++ },
		"request key": func(q *QualifiedClient) { q.RequestKeySHA256[0]++ },
		"CSR":         func(q *QualifiedClient) { q.CSR[31]++ },
		"sequence":    func(q *QualifiedClient) { q.Sequence++ },
		"epoch":       func(q *QualifiedClient) { q.Epoch++ },
		"issued":      func(q *QualifiedClient) { q.IssuedMicros++ },
		"expires":     func(q *QualifiedClient) { q.ExpiresMicros++ },
		"accepted":    func(q *QualifiedClient) { q.AcceptedMicros++ },
		"valid until": func(q *QualifiedClient) { q.ValidUntilMicros++ },
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			change(&q)
			distinct(t, r, p, q)
		})
	}
	bad := c
	bad.Sequence = 0
	refuse(t, r, p, bad)
	obs := r
	obs.SecondAdmin = obs.Actor
	refuse(t, obs, p, c)
	obs.SecondAdmin = "third"
	distinct(t, obs, p, c)
	obs = r
	obs.Successor.Hash[31]++
	distinct(t, obs, p, c)
	plan := p
	plan.ResponseKey = r.InventoryKey
	refuse(t, r, plan, c)
	for _, pin := range []*[32]byte{&plan.Plan, &plan.Signature, &plan.PlanFile, &plan.Intent, &plan.Complete, &plan.DataIdentity, &plan.Request, &plan.Graph, &plan.ResponseKey} {
		plan = p
		pin[31]++
		distinct(t, r, plan, c)
		*pin = [32]byte{}
		refuse(t, r, plan, c)
	}
}
