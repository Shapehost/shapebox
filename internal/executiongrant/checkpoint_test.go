package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestCheckpointGrantsFenceOperationScopeIdentityAndExpiry(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h, gen, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	scopes := []string{RebootCollectionScope, RebootRetirementScope, RebootPreparedRetirementScope, OrdinaryResumeCleanupPrepareScope, OrdinaryResumeCleanupScope, OrdinaryResumeDisposalPrepareScope, OrdinaryResumeDisposalScope, OrdinaryResumeRecoveryRepairPrepareScope, OrdinaryResumeRecoveryRepairScope, OrdinaryResumeRecoveryPrepareScope, OrdinaryResumeRecoveryScope, CheckpointResumeDisposalScope, CheckpointResumeDisposalPrepareScope, CheckpointCollectScope, CheckpointDiscoveryScope, CheckpointSuspendScope, CheckpointResumeScope, CheckpointCleanupScope, CheckpointRecoveryProbeScope, CheckpointResumeRefusalProbeScope, CheckpointSuspendRecoveryProbeScope, CheckpointDamageProbeScope, CheckpointDamageFenceScope, CheckpointDamageEvidenceScope, CheckpointCleanupInspectionScope, CheckpointDamageRecoveryScope, CheckpointSuspendAbortScope, CheckpointSuspendResidueDisposalScope, CheckpointAbortScope, CheckpointResumeRetirementScope, CheckpointResumeRetirementPrepareScope, CheckpointColdRecoveryScope, CheckpointColdDisposalScope, CheckpointColdLaunchRecoveryScope, CheckpointColdContainedRecoveryScope}
	for _, scope := range scopes {
		g, err := signer.SignCheckpoint(scope, h, "node", gen, op, now, now.Add(checkpointLifetime(scope)))
		if err != nil {
			t.Fatal(err)
		}
		if VerifyCheckpointFor(signer.PublicKey(), g, scope, h, "node", gen, op, now) != nil {
			t.Fatal("valid grant refused")
		}
		for _, other := range append(scopes, Scope, SnapshotCreateScope, StopScope) {
			if other != scope && VerifyCheckpointFor(signer.PublicKey(), g, other, h, "node", gen, op, now) == nil {
				t.Fatal("cross-scope grant")
			}
		}
		if VerifyFor(signer.PublicKey(), g, h, "node", gen, op, now) == nil {
			t.Fatal("checkpoint grant authorized cold start")
		}
		for _, v := range [][4]string{{strings.Repeat("d", 64), "node", gen, op}, {h, "other", gen, op}, {h, "node", strings.Repeat("d", 64), op}, {h, "node", gen, strings.Repeat("d", 32)}} {
			if VerifyCheckpointFor(signer.PublicKey(), g, scope, v[0], v[1], v[2], v[3], now) == nil {
				t.Fatal("foreign identity accepted")
			}
		}
		if VerifyCheckpointFor(signer.PublicKey(), g, scope, h, "node", gen, op, g.Payload.ExpiresAt) == nil {
			t.Fatal("expired grant")
		}
		// Even correctly signed oversized or mixed capabilities must fail policy.
		for _, change := range []func(*Payload){func(p *Payload) { p.ExpiresAt = now.Add(checkpointLifetime(scope) + time.Second) }, func(p *Payload) { p.ExecOperationID = op }, func(p *Payload) { p.PreviewRouteID = op }} {
			bad := g
			change(&bad.Payload)
			bad.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.key, signingBytes(bad.Payload)))
			if VerifyCheckpointFor(signer.PublicKey(), bad, scope, h, "node", gen, op, now) == nil {
				t.Fatal("invalid signed capability")
			}
		}
	}
	if _, err = signer.SignCheckpoint(Scope, h, "node", gen, op, now, now.Add(time.Second)); err == nil {
		t.Fatal("non-checkpoint scope signed")
	}
	if _, err = signer.SignCheckpoint(CheckpointDiscoveryScope, h, "node", gen, op, now, now.Add(31*time.Second)); err == nil {
		t.Fatal("oversized lifetime signed")
	}
}

func TestCheckpointDisposalAuthorityWindows(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		scope string
		limit time.Duration
	}{
		{CheckpointResumeDisposalPrepareScope, 10 * time.Minute},
		{CheckpointResumeDisposalScope, 30 * time.Second},
	} {
		for _, delta := range []time.Duration{0, time.Nanosecond} {
			_, err := signer.SignCheckpoint(tc.scope, strings.Repeat("a", 64), "node", strings.Repeat("b", 64), strings.Repeat("c", 32), now, now.Add(tc.limit+delta))
			if (err != nil) != (delta > 0) {
				t.Fatal("wrong disposal authority window", tc.scope, delta, err)
			}
		}
	}
}

func TestDamageEvidenceGrantWindowAndChallenge(t *testing.T) {
	s := testSigner(t)
	now := time.Now().UTC()
	hash, generation, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	until := now.Add(30 * time.Second)
	for _, scope := range []string{CheckpointDamageEvidenceScope, CheckpointCleanupInspectionScope} {
		g, err := s.SignCheckpoint(scope, hash, "node", generation, op, now, until)
		if err != nil || VerifyCheckpointFor(s.PublicKey(), g, scope, hash, "node", generation, op, now) != nil {
			t.Fatal("evidence grant refused", err)
		}
		if _, err := s.SignCheckpoint(scope, hash, "node", generation, op, now, until.Add(time.Nanosecond)); err == nil {
			t.Fatal("oversized evidence lifetime signed")
		}
		g.Payload.DamageChallenge = "prepare:" + op
		g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
		if Verify(s.PublicKey(), g, now) == nil {
			t.Fatal("evidence grant accepted a recovery challenge")
		}
	}
}

func TestDamageRecoverySignedChallenge(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash, generation, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	sign := func(challenge string) (Grant, error) {
		return s.SignDamageRecovery(hash, "node", generation, op, challenge, now, now.Add(CheckpointMaxLifetime))
	}
	for _, bad := range []string{"", "prepare", "boot:", "other:" + op, "boot:" + op + "0", "boot:" + strings.ToUpper(op)} {
		if _, err := sign(bad); err == nil {
			t.Fatal("invalid challenge accepted", bad)
		}
	}
	g, err := sign("prepare:" + op)
	if err != nil || VerifyCheckpointFor(s.PublicKey(), g, CheckpointDamageRecoveryScope, hash, "node", generation, op, now) != nil {
		t.Fatal("signed challenge", err)
	}
	for _, change := range []string{"", "boot:" + op, "prepare:" + strings.Repeat("d", 32)} {
		v := g
		v.Payload.DamageChallenge = change
		if Verify(s.PublicKey(), v, now) == nil {
			t.Fatal("changed challenge accepted")
		}
	}
	p := g.Payload
	p.Scope = CheckpointDamageFenceScope
	if validPayload(p) {
		t.Fatal("challenge allowed outside recovery")
	}
}
