package cprecovery

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

func TestOverlapCustodyAndRestore(t *testing.T) {
	cfg, m, active := sourceKeys(t)
	extra, other, otherID := sourceKeys(t)
	cfg.NodeCAVerifyCertFiles = []string{extra.NodeCACertFile}
	cfg.ExecutionRetiredPublicKeys = otherPublicKeys(t, 2)
	d := privateDir(t)
	wrap, bundle, custody := filepath.Join(d, "wrap"), filepath.Join(d, "bundle"), filepath.Join(d, "custody")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	id, err := ExportKeysWithIdentity(cfg, wrap, bundle, custody)
	if err != nil || id.VerifyCACertSHA256 != otherID.NodeCACertSHA256 || id.RetiredExecutionKeys == "" {
		t.Fatal("export overlap", err)
	}
	got, h, err := openKeyBundle(bundle, wrap, id)
	if err != nil || got != m || h.Format != "shapebox/control-plane-keys/v2" {
		t.Fatal("active material or format", err)
	}
	ci, err := LoadCustodyIdentity(custody)
	if err != nil || ci.Format != "shapebox/control-plane-custody-identity/v2" || !ci.Covers(id) {
		t.Fatal("custody", err)
	}
	changed := id
	changed.RetiredExecutionKeys = otherPublicKeys(t, 1)[0]
	noCA := id
	noCA.VerifyCACertSHA256, noCA.VerifyCASPKISHA256 = "", ""
	for _, wrong := range []KeyIdentity{active, changed, noCA} {
		if ci.Covers(wrong) || checkKeyIdentity(custody, wrong).Result != KeyIdentityUnexported {
			t.Fatal("stale custody covers changed trust")
		}
		if _, _, err := openKeyBundle(bundle, wrap, wrong); err == nil {
			t.Fatal("changed backup trust accepted")
		}
	}
	if _, _, err := openKeyBundle(sealBundle(t, wrap, h, m), wrap, id); err == nil {
		t.Fatal("authenticated v1 header with overlap accepted")
	}
	ci.Format = custodyIdentityFormat
	raw, _ := json.Marshal(ci)
	bad := filepath.Join(d, "bad")
	writeSecret(t, bad, raw)
	if _, err := LoadCustodyIdentity(bad); err == nil {
		t.Fatal("downgraded custody")
	}
	v, err := VerifyBackup(sealedBackup(t, cfg.ExternalOrigin, id, nil))
	if err != nil || v.Manifest.Keys != id {
		t.Fatal("manifest", err)
	}
	target := func(files, retired []string) error {
		path := targetConfigFile(t, func(c *config.Config) {
			c.ExternalOrigin = cfg.ExternalOrigin
			c.NodeCAVerifyCertFiles = files
			c.ExecutionRetiredPublicKeys = retired
		})
		_, err := (RestoreOptions{Mode: ModeTakeover, TargetConfigPath: path}).targetConfig(v)
		return err
	}
	keys := cfg.ExecutionRetiredPublicKeys
	if err := target(cfg.NodeCAVerifyCertFiles, []string{keys[1], keys[0]}); err != nil {
		t.Fatal(err)
	}
	if target(nil, keys) == nil || target(cfg.NodeCAVerifyCertFiles, nil) == nil {
		t.Fatal("missing verification material accepted")
	}
	a, b := []byte(m.NodeCACertPEM), []byte(other.NodeCACertPEM)
	r := Receipt{Mode: ModeTakeover, Keys: id}
	if r.CheckKeySet(a, [][]byte{b}, id.ExecutionSigningPublicKey) != nil || r.CheckKeySet(b, [][]byte{a}, id.ExecutionSigningPublicKey) != nil {
		t.Fatal("pinned overlap refused")
	}
	alias := resignSourceCA(t, b, []byte(other.NodeCAKeyPEM))
	if r.CheckKeySet(a, nil, id.ExecutionSigningPublicKey) == nil || r.CheckKeySet(a, [][]byte{alias}, id.ExecutionSigningPublicKey) == nil {
		t.Fatal("lost takeover trust pin")
	}
	if _, err := r.ExecutionRetiredKeys(keys[:1]); err == nil {
		t.Fatal("lost takeover history")
	}
	_, fresh, freshID := sourceKeys(t)
	fenced := v2Receipt(freshID, id, SourceExecutionKeyRetained)
	for _, cert := range [][]byte{b, alias} {
		if fenced.CheckKeySet([]byte(fresh.NodeCACertPEM), [][]byte{cert}, freshID.ExecutionSigningPublicKey) == nil {
			t.Fatal("source CA trust after fencing")
		}
	}
	if checkTargetVerification(ModeFenced, cfg, id) == nil {
		t.Fatal("source verify CA allowed on fenced target")
	}
}
