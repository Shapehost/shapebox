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
	scopes := []string{RebootCollectionScope, RebootRetirementScope, RebootPreparedRetirementScope, OrdinaryResumeCleanupPrepareScope, OrdinaryResumeCleanupScope, OrdinaryResumeDisposalPrepareScope, OrdinaryResumeDisposalScope, OrdinaryResumeRecoveryRepairPrepareScope, OrdinaryResumeRecoveryRepairScope, OrdinaryResumeRecoveryPrepareScope, OrdinaryResumeRecoveryScope, CheckpointResumeDisposalScope, CheckpointResumeDisposalPrepareScope, CheckpointCollectScope, CheckpointDiscoveryScope, CheckpointSuspendScope, CheckpointResumeScope, CheckpointCleanupScope, CheckpointRecoveryProbeScope, CheckpointResumeRefusalProbeScope, CheckpointSuspendRecoveryProbeScope, CheckpointDamageProbeScope, CheckpointDamageFenceScope, CheckpointDamageRecoveryScope, CheckpointSuspendAbortScope, CheckpointSuspendResidueDisposalScope, CheckpointAbortScope, CheckpointResumeRetirementScope, CheckpointResumeRetirementPrepareScope, CheckpointColdRecoveryScope, CheckpointColdDisposalScope, CheckpointColdLaunchRecoveryScope, CheckpointColdContainedRecoveryScope}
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
