package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K1: a fenced restore's target gets fresh authority keys of its own.

func sourceKeys(t *testing.T) (config.Config, keyMaterial, KeyIdentity) {
	t.Helper()
	cfg := installation(t, privateDir(t), "https://original.example")
	m, id, err := loadInstallationKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, m, id
}

func TestFreshAuthorityReplacesEverySourceKey(t *testing.T) {
	_, src, id := sourceKeys(t)
	for name, source := range map[string]KeyIdentity{
		"both keys":          id,
		"node CA only":       {NodeCACertSHA256: id.NodeCACertSHA256, NodeCANotAfter: id.NodeCANotAfter},
		"execution key only": {ExecutionSigningPublicKey: id.ExecutionSigningPublicKey},
	} {
		m, fresh, err := freshAuthority(source)
		if err != nil {
			t.Fatal(name, err)
		}
		if !fresh.sameComponents(source) || fresh.sharesKey(source) {
			t.Fatal(name, "fresh identity", fresh, "source", source)
		}
		if fresh.NodeCACertSHA256 != "" && fresh.NodeCACertSHA256 == id.NodeCACertSHA256 || fresh.ExecutionSigningPublicKey != "" && fresh.ExecutionSigningPublicKey == id.ExecutionSigningPublicKey {
			t.Fatal(name, "fresh key equals the source key")
		}
		if got, err := m.identity(); err != nil || got != fresh {
			t.Fatal(name, "material does not match its identity", err)
		}
		all := m.NodeCACertPEM + m.NodeCAKeyPEM + m.ExecutionSigningKeyPEM
		for _, secret := range [][]byte{[]byte(src.NodeCAKeyPEM), []byte(src.ExecutionSigningKeyPEM)} {
			if bytes.Contains([]byte(all), secret) {
				t.Fatal(name, "fresh material contains a source private key")
			}
		}
	}
	a, _, _ := freshAuthority(id)
	b, _, _ := freshAuthority(id)
	if a.NodeCAKeyPEM == b.NodeCAKeyPEM || a.ExecutionSigningKeyPEM == b.ExecutionSigningKeyPEM {
		t.Fatal("fresh authority is not fresh")
	}
}

func TestRestoreKeyOptionsByMode(t *testing.T) {
	for name, c := range map[string]struct {
		o    RestoreOptions
		want string
		ok   bool
	}{
		"fenced without disposition":    {RestoreOptions{Mode: ModeFenced}, "", false},
		"fenced retained":               {RestoreOptions{Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained}, SourceExecutionKeyRetained, true},
		"fenced compromised":            {RestoreOptions{Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyCompromised}, SourceExecutionKeyCompromised, true},
		"fenced unknown disposition":    {RestoreOptions{Mode: ModeFenced, SourceExecutionKey: "revoked"}, "", false},
		"fenced with key bundle":        {RestoreOptions{Mode: ModeFenced, KeyBundle: "/custody/keys.bundle"}, "", false},
		"fenced with wrapping key":      {RestoreOptions{Mode: ModeFenced, WrappingKey: "/custody/wrapping.key"}, "", false},
		"takeover keeps bundle":         {RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k", WrappingKey: "/w"}, "", true},
		"takeover without bundle":       {RestoreOptions{Mode: ModeTakeover, WrappingKey: "/w"}, "", false},
		"takeover without wrapping key": {RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k"}, "", false},
		"takeover with disposition":     {RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k", WrappingKey: "/w", SourceExecutionKey: SourceExecutionKeyCompromised}, "", false},
		"unknown mode":                  {RestoreOptions{Mode: "both", KeyBundle: "/k", WrappingKey: "/w"}, "", false},
	} {
		got, err := c.o.keyOptions()
		if (err == nil) != c.ok || got != c.want {
			t.Fatal(name, got, err)
		}
	}
}

// A fenced restore given the source key bundle refuses at once: the bundle is
// never opened (a wrong wrapping key is not even read) and nothing is written.
func TestFencedRestoreRefusesKeyBundleBeforeTarget(t *testing.T) {
	_, _, id := sourceKeys(t)
	dir := sealedBackup(t, "https://original.example", id, nil)
	absentTarget := filepath.Join(privateDir(t), "server.json")
	_, err := Restore(context.Background(), RestoreOptions{Backup: dir, Mode: ModeFenced, KeyBundle: filepath.Join(privateDir(t), "keys.bundle"), WrappingKey: "/nonexistent/wrapping.key", TargetConfigPath: absentTarget})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "keys: fenced restore generates fresh authority keys") {
		t.Fatal("fenced restore accepted a key bundle", err)
	}
	if !absent(absentTarget) {
		t.Fatal("refusal touched the target")
	}
	// The key inputs are refused before the backup is read at all.
	for _, o := range []RestoreOptions{{KeyBundle: "/nonexistent/keys.bundle"}, {WrappingKey: "/nonexistent/wrapping.key"}} {
		o.Backup, o.Mode, o.TargetConfigPath = filepath.Join(privateDir(t), "absent-backup"), ModeFenced, absentTarget
		r, err := Restore(context.Background(), o)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "keys: fenced restore generates fresh authority keys") || r.BackupManifestSHA256 != "" || !r.Keys.empty() {
			t.Fatal("fenced restore read the backup before refusing its key inputs", r, err)
		}
	}
}

func targetConfigFile(t *testing.T, edit func(*config.Config)) string {
	t.Helper()
	target := privateDir(t)
	c := config.Config{Listen: "127.0.0.1:9443", ExternalOrigin: "https://restored.example", DatabaseURLFile: filepath.Join(target, "database-url"), TLSCertFile: filepath.Join(target, "tls.crt"), TLSKeyFile: filepath.Join(target, "tls.key"),
		NodeCACertFile: filepath.Join(target, "node-ca.crt"), NodeCAKeyFile: filepath.Join(target, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(target, "execution.key"), RecoveryReceiptFile: filepath.Join(target, "restore-receipt.json")}
	edit(&c)
	raw, _ := json.Marshal(c)
	p := filepath.Join(privateDir(t), "server.json")
	writeSecret(t, p, raw)
	return p
}

func otherPublicKeys(t *testing.T, n int) []string {
	t.Helper()
	var out []string
	for range n {
		raw, _ := executiongrant.GenerateKey()
		s, _ := executiongrant.NewSigner(raw)
		out = append(out, s.PublicKey())
	}
	return out
}

func TestFencedTargetRetiredKeysFollowDisposition(t *testing.T) {
	_, _, id := sourceKeys(t)
	v, err := VerifyBackup(sealedBackup(t, "https://original.example", id, nil))
	if err != nil {
		t.Fatal(err)
	}
	src := id.ExecutionSigningPublicKey
	for name, c := range map[string]struct {
		disposition string
		retired     []string
		ok          bool
	}{
		"no disposition":                 {"", nil, false},
		"retained, none listed":          {SourceExecutionKeyRetained, nil, true},
		"retained, source listed":        {SourceExecutionKeyRetained, []string{src}, true},
		"retained, three others":         {SourceExecutionKeyRetained, otherPublicKeys(t, 3), true},
		"retained, four others":          {SourceExecutionKeyRetained, otherPublicKeys(t, 4), false},
		"retained, source and three":     {SourceExecutionKeyRetained, append(otherPublicKeys(t, 3), src), true},
		"compromised, none listed":       {SourceExecutionKeyCompromised, nil, true},
		"compromised, four others":       {SourceExecutionKeyCompromised, otherPublicKeys(t, 4), true},
		"compromised, source listed":     {SourceExecutionKeyCompromised, []string{src}, false},
		"compromised, source among more": {SourceExecutionKeyCompromised, append(otherPublicKeys(t, 2), src), false},
	} {
		path := targetConfigFile(t, func(cfg *config.Config) { cfg.ExecutionRetiredPublicKeys = c.retired })
		_, err := (RestoreOptions{Mode: ModeFenced, SourceExecutionKey: c.disposition, TargetConfigPath: path}).targetConfig(v)
		if (err == nil) != c.ok {
			t.Fatal(name, err)
		}
	}
	// Takeover keeps today's behaviour: the configured list is not checked
	// against the source key, which stays the current signing key.
	path := targetConfigFile(t, func(cfg *config.Config) {
		cfg.ExternalOrigin = "https://original.example"
		cfg.ExecutionRetiredPublicKeys = otherPublicKeys(t, 4)
	})
	if _, err = (RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k", WrappingKey: "/w", TargetConfigPath: path}).targetConfig(v); err != nil {
		t.Fatal("takeover target refused", err)
	}
}

func v2Receipt(target, source KeyIdentity, disposition string) Receipt {
	return Receipt{Format: receiptFormatV2, Completed: true, Mode: ModeFenced, Schema: "cp", SourceOrigin: "https://original.example", TargetOrigin: "https://restored.example",
		BackupManifestSHA256: strings.Repeat("c", 64), SourceSnapshotAt: time.Unix(100, 0).UTC(), RestoredAt: time.Unix(200, 0).UTC(),
		Migrations: MigrationSummary{57, strings.Repeat("a", 64)}, Keys: target, SourceKeys: &source, SourceExecutionKey: disposition, Artifacts: &ArtifactVerification{References: 1, Verified: 1}, Fencing: &FencingResult{}}
}

func writeReceipt(t *testing.T, r Receipt) string {
	t.Helper()
	p := filepath.Join(privateDir(t), "receipt.json")
	raw, _ := json.Marshal(r)
	writeSecret(t, p, raw)
	return p
}

// The startup gate after a fenced restore: the target's own keys pass, and
// the source's keys are refused, alone or mixed with a target key.
func TestReceiptV2RefusesSourceKeysAtStartup(t *testing.T) {
	_, srcM, srcID := sourceKeys(t)
	tgtM, tgtID, err := freshAuthority(srcID)
	if err != nil {
		t.Fatal(err)
	}
	srcSigner, _ := executiongrant.NewSigner([]byte(srcM.ExecutionSigningKeyPEM))
	tgtSigner, _ := executiongrant.NewSigner([]byte(tgtM.ExecutionSigningKeyPEM))
	r, err := LoadReceipt(writeReceipt(t, v2Receipt(tgtID, srcID, SourceExecutionKeyRetained)))
	if err != nil {
		t.Fatal("valid v2 receipt refused", err)
	}
	if r.CheckKeys([]byte(tgtM.NodeCACertPEM), tgtSigner.PublicKey()) != nil {
		t.Fatal("target keys refused")
	}
	for name, loaded := range map[string]struct {
		ca  string
		pub string
	}{
		"both source keys":     {srcM.NodeCACertPEM, srcSigner.PublicKey()},
		"source CA":            {srcM.NodeCACertPEM, tgtSigner.PublicKey()},
		"source execution key": {tgtM.NodeCACertPEM, srcSigner.PublicKey()},
		"no keys":              {"", ""},
	} {
		if r.CheckKeys([]byte(loaded.ca), loaded.pub) == nil {
			t.Fatal(name, "accepted at startup")
		}
	}
	// A receipt that names the source keys as its target keys (forged, or
	// written by a restore that copied them) is refused even before the keys
	// are compared; and the comparison alone would refuse them too.
	copied := v2Receipt(srcID, srcID, SourceExecutionKeyRetained)
	if _, err := LoadReceipt(writeReceipt(t, copied)); err == nil {
		t.Fatal("v2 receipt whose target keys are the source keys accepted")
	}
	if copied.CheckKeys([]byte(srcM.NodeCACertPEM), srcSigner.PublicKey()) == nil {
		t.Fatal("source keys accepted by a receipt that names them")
	}
	// The comparison alone refuses a source key mixed with a target key, even
	// when a (forged) receipt names that mix as its target keys.
	for name, mixed := range map[string]struct {
		keys KeyIdentity
		ca   string
		pub  string
	}{
		"source CA":            {KeyIdentity{NodeCACertSHA256: srcID.NodeCACertSHA256, ExecutionSigningPublicKey: tgtID.ExecutionSigningPublicKey}, srcM.NodeCACertPEM, tgtSigner.PublicKey()},
		"source execution key": {KeyIdentity{NodeCACertSHA256: tgtID.NodeCACertSHA256, ExecutionSigningPublicKey: srcID.ExecutionSigningPublicKey}, tgtM.NodeCACertPEM, srcSigner.PublicKey()},
	} {
		if v2Receipt(mixed.keys, srcID, SourceExecutionKeyRetained).CheckKeys([]byte(mixed.ca), mixed.pub) == nil {
			t.Fatal(name, "mixed with a target key accepted by a receipt that names the mix")
		}
	}
	partial := v2Receipt(KeyIdentity{NodeCACertSHA256: tgtID.NodeCACertSHA256, ExecutionSigningPublicKey: srcID.ExecutionSigningPublicKey}, srcID, SourceExecutionKeyRetained)
	if _, err := LoadReceipt(writeReceipt(t, partial)); err == nil {
		t.Fatal("v2 receipt keeping the source execution key accepted")
	}
	for name, edit := range map[string]func(*Receipt){
		"no source keys":         func(r *Receipt) { r.SourceKeys = nil },
		"empty source keys":      func(r *Receipt) { r.SourceKeys = &KeyIdentity{} },
		"takeover":               func(r *Receipt) { r.Mode, r.AttestationSHA256 = ModeTakeover, strings.Repeat("b", 64) },
		"missing disposition":    func(r *Receipt) { r.SourceExecutionKey = "" },
		"unknown disposition":    func(r *Receipt) { r.SourceExecutionKey = "kept" },
		"missing target CA":      func(r *Receipt) { r.Keys.NodeCACertSHA256 = "" },
		"missing target exec":    func(r *Receipt) { r.Keys.ExecutionSigningPublicKey = "" },
		"v1 with source keys":    func(r *Receipt) { r.Format = receiptFormat },
		"v1 with disposition":    func(r *Receipt) { r.Format, r.SourceKeys = receiptFormat, nil },
		"source shares exec key": func(r *Receipt) { r.Keys.ExecutionSigningPublicKey = srcID.ExecutionSigningPublicKey },
		"source shares CA":       func(r *Receipt) { r.Keys.NodeCACertSHA256 = srcID.NodeCACertSHA256 },
		"unknown format":         func(r *Receipt) { r.Format = "agents-cloud-control-plane-restore-receipt-v3" },
	} {
		bad := v2Receipt(tgtID, srcID, SourceExecutionKeyRetained)
		edit(&bad)
		if _, err := LoadReceipt(writeReceipt(t, bad)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	// v1 receipts (takeover, or fenced by an older release) keep today's check.
	v1 := v2Receipt(srcID, srcID, "")
	v1.Format, v1.SourceKeys = receiptFormat, nil
	r1, err := LoadReceipt(writeReceipt(t, v1))
	if err != nil || r1.CheckKeys([]byte(srcM.NodeCACertPEM), srcSigner.PublicKey()) != nil {
		t.Fatal("v1 receipt behaviour changed", err)
	}
}

func TestReceiptExecutionRetiredKeys(t *testing.T) {
	_, _, srcID := sourceKeys(t)
	_, tgtID, _ := freshAuthority(srcID)
	src := srcID.ExecutionSigningPublicKey
	others := otherPublicKeys(t, 4)
	retained, compromised := v2Receipt(tgtID, srcID, SourceExecutionKeyRetained), v2Receipt(tgtID, srcID, SourceExecutionKeyCompromised)
	check := func(name string, r Receipt, in, want []string, ok bool) {
		t.Helper()
		got, err := r.ExecutionRetiredKeys(in)
		if (err == nil) != ok || ok && !reflect.DeepEqual(got, want) {
			t.Fatal(name, got, err)
		}
	}
	check("retained adds the source key", retained, nil, []string{src}, true)
	check("retained keeps configured keys", retained, others[:2], append(append([]string(nil), others[:2]...), src), true)
	check("retained does not duplicate", retained, []string{src, others[0]}, []string{src, others[0]}, true)
	check("retained beyond the bound", retained, others, nil, false)
	check("compromised never adds it", compromised, others[:1], others[:1], true)
	check("compromised refuses a listed source key", compromised, []string{others[0], src}, nil, false)
	unknown := retained
	unknown.SourceExecutionKey = ""
	check("unknown disposition", unknown, nil, nil, false)
	v1 := retained
	v1.SourceKeys, v1.SourceExecutionKey = nil, ""
	check("v1 unchanged", v1, others, others, true)
	caOnly := v2Receipt(KeyIdentity{NodeCACertSHA256: tgtID.NodeCACertSHA256}, KeyIdentity{NodeCACertSHA256: srcID.NodeCACertSHA256}, SourceExecutionKeyCompromised)
	check("no source execution key", caOnly, nil, nil, true)
	in := []string{others[0]}
	if _, err := retained.ExecutionRetiredKeys(in); err != nil || len(in) != 1 || in[0] != others[0] {
		t.Fatal("configured list modified in place")
	}
}

func TestVerifyKeyBundleInCustody(t *testing.T) {
	cfg, _, id := sourceKeys(t)
	custody := privateDir(t)
	wrap, bundle := filepath.Join(custody, "wrapping.key"), filepath.Join(custody, "keys.bundle")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportKeys(cfg, wrap, bundle); err != nil {
		t.Fatal(err)
	}
	backup := sealedBackup(t, "https://original.example", id, nil)
	got, err := VerifyKeyBundle(backup, bundle, wrap)
	if err != nil || got != id {
		t.Fatal("matching bundle refused", got, err)
	}
	other := filepath.Join(privateDir(t), "other.key")
	if err := GenerateWrappingKey(other); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKeyBundle(backup, bundle, other); !errors.Is(err, ErrRefused) {
		t.Fatal("wrong wrapping key accepted", err)
	}
	_, _, otherID := sourceKeys(t)
	if _, err := VerifyKeyBundle(sealedBackup(t, "https://original.example", otherID, nil), bundle, wrap); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "recorded by the backup") {
		t.Fatal("bundle of another backup accepted", err)
	}
	if _, err := VerifyKeyBundle(sealedBackup(t, "https://original.example", KeyIdentity{}, nil), bundle, wrap); !errors.Is(err, ErrRefused) {
		t.Fatal("key-less backup accepted", err)
	}
}

// OPS-05 K5 Q5a: a fenced restore has no default source execution key
// disposition. Without one it refuses before it reads the backup or touches
// the target, and the refusal names both choices. An unknown value gives the
// same list.
func TestFencedRestoreRequiresSourceExecutionKey(t *testing.T) {
	_, _, id := sourceKeys(t)
	dir := sealedBackup(t, "https://original.example", id, nil)
	absentTarget := filepath.Join(privateDir(t), "server.json")
	for _, c := range []struct{ value, prefix string }{
		{"", "keys: fenced restore requires --source-execution-key"},
		{"kept", "keys: unknown --source-execution-key value; fenced restore requires --source-execution-key"},
		{"Retained", "keys: unknown --source-execution-key value"},
	} {
		for _, backup := range []string{dir, filepath.Join(privateDir(t), "absent-backup")} {
			r, err := Restore(context.Background(), RestoreOptions{Backup: backup, Mode: ModeFenced, SourceExecutionKey: c.value, TargetConfigPath: absentTarget})
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.prefix) {
				t.Fatalf("%q: %v", c.value, err)
			}
			if !strings.Contains(err.Error(), "retained (") || !strings.Contains(err.Error(), "compromised (") {
				t.Fatalf("%q: refusal does not list both choices: %v", c.value, err)
			}
			if r.BackupManifestSHA256 != "" || !r.Keys.empty() || r.SourceKeys != nil || r.SourceExecutionKey != "" {
				t.Fatalf("%q: read the backup before refusing: %+v", c.value, r)
			}
			if !absent(absentTarget) {
				t.Fatal("refusal touched the target")
			}
		}
		if err := (RestoreOptions{Mode: ModeFenced, SourceExecutionKey: c.value}).CheckKeyInputs(); err == nil || !strings.Contains(err.Error(), "retained (") {
			t.Fatalf("CheckKeyInputs %q: %v", c.value, err)
		}
	}
	for _, v := range []string{SourceExecutionKeyRetained, SourceExecutionKeyCompromised} {
		if err := (RestoreOptions{Mode: ModeFenced, SourceExecutionKey: v}).CheckKeyInputs(); err != nil {
			t.Fatal(v, err)
		}
	}
	if err := (RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k", WrappingKey: "/w"}).CheckKeyInputs(); err != nil {
		t.Fatal("takeover needs no disposition", err)
	}
	if err := (RestoreOptions{Mode: ModeTakeover, KeyBundle: "/k", WrappingKey: "/w", SourceExecutionKey: SourceExecutionKeyRetained}).CheckKeyInputs(); err == nil {
		t.Fatal("takeover accepted a disposition")
	}
}

// OPS-05 K3: the fresh node CA a fenced restore makes has the new default
// validity (three years), whatever the source CA had.
func TestFreshAuthorityCAUsesDefaultValidity(t *testing.T) {
	_, _, id := sourceKeys(t)
	before := time.Now()
	m, _, err := freshAuthority(id)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	issuer, err := nodepki.LoadIssuer([]byte(m.NodeCACertPEM), []byte(m.NodeCAKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if issuer.NotAfter().Before(before.AddDate(3, 0, 0).Truncate(time.Second)) || issuer.NotAfter().After(after.AddDate(3, 0, 0)) {
		t.Fatalf("fresh CA NotAfter %s, want three years from now", issuer.NotAfter())
	}
}
