package cprecovery

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

// A was compromised. B must carry that exclusion when C restores B,
// even if B has no other verification history to export.
func TestInheritedSignerExclusion(t *testing.T) {
	_, _, a := sourceKeys(t)
	cfg, _, b := sourceKeys(t)
	_, _, c := sourceKeys(t)
	cfg.ExternalOrigin = "https://restored.example"
	cfg.RecoveryReceiptFile = writeReceipt(t, v2Receipt(b, a, SourceExecutionKeyCompromised))
	dir := privateDir(t)
	wrap, bundle, custody := filepath.Join(dir, "wrap"), filepath.Join(dir, "bundle"), filepath.Join(dir, "identity")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	id, err := ExportKeysWithIdentity(cfg, wrap, bundle, custody)
	if err != nil {
		t.Fatal(err)
	}
	listed := []string{a.ExecutionSigningPublicKey}
	for _, disposition := range []string{SourceExecutionKeyRetained, SourceExecutionKeyCompromised} {
		r := v2Receipt(c, id, disposition)
		if _, err := r.ExecutionRetiredKeys(listed); err == nil {
			t.Errorf("fenced restart reintroduced excluded signer (%s)", disposition)
		}
		path := targetConfigFile(t, func(target *config.Config) {
			target.ExternalOrigin = "https://third.example"
			target.ExecutionRetiredPublicKeys = listed
		})
		v, err := VerifyBackup(sealedBackup(t, cfg.ExternalOrigin, id, nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (RestoreOptions{Mode: ModeFenced, TargetConfigPath: path, SourceExecutionKey: disposition}).targetConfig(v); err == nil {
			t.Error("fenced preflight allowed excluded signer")
		}
	}
	takeover := Receipt{Mode: ModeTakeover, Keys: id}
	if _, err := takeover.ExecutionRetiredKeys(listed); err == nil {
		t.Error("takeover restart reintroduced excluded signer")
	}
	if _, err := takeover.ExecutionRetiredKeys(nil); err != nil {
		t.Error("refused clean takeover", err)
	}
	if _, _, err := openKeyBundle(bundle, wrap, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openKeyBundle(bundle, wrap, b); err == nil {
		t.Error("bundle accepted stripped exclusion")
	}
	if checkKeyIdentity(custody, b).Result != KeyIdentityUnexported {
		t.Error("custody accepted stripped exclusion")
	}
}

func TestExcludedSignerBoundsAndAliases(t *testing.T) {
	_, sourceMaterial, source := sourceKeys(t)
	extra, m, other := sourceKeys(t)
	active := executionSPKI(source.ExecutionSigningPublicKey)
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, list := range []string{"bad", a + ",", b + "," + a, a + "," + a, strings.ToUpper(a), active, source.NodeCASPKISHA256} {
		id := source
		id.ExcludedSignerSPKIs = list
		if id.validVerification() {
			t.Error("accepted invalid or contradictory exclusion")
		}
	}
	if (KeyIdentity{VerificationIdentity: VerificationIdentity{ExcludedSignerSPKIs: a}}).validVerification() {
		t.Fatal("exclusion alone supplied an authority")
	}
	source.ExcludedSignerSPKIs = other.NodeCASPKISHA256
	if !source.validVerification() {
		t.Fatal("unrelated exclusion invalid")
	}
	r := Receipt{Keys: source, Mode: ModeTakeover}
	ca := []byte(sourceMaterial.NodeCACertPEM)
	bad := []byte(m.NodeCACertPEM)
	if r.CheckKeySet(ca, nil, source.ExecutionSigningPublicKey) != nil {
		t.Fatal("clean issuer refused")
	}
	if r.CheckKeySet(ca, [][]byte{bad}, source.ExecutionSigningPublicKey) == nil || r.CheckKeySet(bad, [][]byte{ca}, source.ExecutionSigningPublicKey) == nil {
		t.Fatal("excluded issuer accepted")
	}
	if checkTargetVerification(ModeFenced, config.Config{NodeCACertFile: "target", NodeCAVerifyCertFiles: []string{extra.NodeCACertFile}}, source) == nil {
		t.Fatal("excluded verification-only CA accepted")
	}
	values := make([]string, maxExcludedSigners)
	for i := range values {
		values[i] = fmt.Sprintf("%064x", i)
	}
	source.ExcludedSignerSPKIs = strings.Join(values, ",")
	full := v2Receipt(other, source, SourceExecutionKeyCompromised)
	if !source.validVerification() {
		t.Fatal("full history refused")
	}
	if _, err := full.excludedSigners(); err == nil {
		t.Fatal("discarded prior exclusion at capacity")
	}
	source.ExcludedSignerSPKIs = strings.Join(values[:len(values)-1], ",")
	list, err := v2Receipt(other, source, SourceExecutionKeyCompromised).excludedSigners()
	if err != nil || !validExclusions(list) || !excludesSPKI(list, active) || !excludesSPKI(list, values[0]) {
		t.Fatal("failed to merge history")
	}
}
