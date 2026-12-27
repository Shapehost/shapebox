package cprecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/migrations"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeSecret(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// installation writes a protected source configuration with fresh authority keys.
func installation(t *testing.T, dir, origin string) config.Config {
	t.Helper()
	caCert, caKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: origin, DatabaseURLFile: filepath.Join(dir, "database-url"),
		TLSCertFile: filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(dir, "node-ca.crt"), NodeCAKeyFile: filepath.Join(dir, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(dir, "execution.key")}
	writeSecret(t, cfg.NodeCACertFile, caCert)
	writeSecret(t, cfg.NodeCAKeyFile, caKey)
	writeSecret(t, cfg.ExecutionSigningKeyFile, signer)
	return cfg
}

func TestOutputGuardsRefuseUnsafeLocations(t *testing.T) {
	dir := privateDir(t)
	if err := createPrivateFile("relative/out", []byte("x")); err == nil {
		t.Fatal("relative output accepted")
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateFile(filepath.Join(open, "out"), []byte("x")); err == nil {
		t.Fatal("world-writable parent accepted")
	}
	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(repo, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateFile(filepath.Join(repo, "nested", "keys"), []byte("x")); err == nil || !strings.Contains(err.Error(), "Git") {
		t.Fatal("output inside Git work tree accepted", err)
	}
	// A symlinked ancestor must not hide an enclosing Git work tree.
	if err := os.Mkdir(filepath.Join(repo, "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "deep"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(repo, "deep", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateFile(filepath.Join(dir, "alias", "sub", "keys"), []byte("x")); err == nil || !strings.Contains(err.Error(), "Git") {
		t.Fatal("output inside Git work tree through symlinked ancestor accepted", err)
	}
	out := filepath.Join(dir, "out")
	if err := createPrivateFile(out, []byte("x")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(out)
	if st.Mode().Perm() != 0o600 {
		t.Fatal("output not private", st.Mode())
	}
	if err := createPrivateFile(out, []byte("y")); err == nil {
		t.Fatal("existing output replaced")
	}
	if err := os.Chmod(out, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtected(out, 16); err == nil {
		t.Fatal("world-readable protected input accepted")
	}
}

func TestKeyBundleManifestPin(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://original.example")
	dir := privateDir(t)
	wrap, bundle := filepath.Join(dir, "wrap.key"), filepath.Join(dir, "keys.bundle")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	id, err := ExportKeys(cfg, wrap, bundle)
	if err != nil {
		t.Fatal(err)
	}
	backup := sealedBackup(t, cfg.ExternalOrigin, id, nil)
	path := filepath.Join(backup, manifestFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256Hex(raw)
	if got, digest, err := VerifyKeyBundlePinned(backup, bundle, wrap, pin); err != nil || got != id || digest != pin {
		t.Fatal("expected pinned custody verification", err)
	}
	if got, digest, err := VerifyKeyBundlePinned(backup, bundle, filepath.Join(dir, "absent"), pin); !errors.Is(err, ErrRefused) || !got.empty() || digest != "" {
		t.Fatal("partial result after failed custody check", err)
	}
	// The same decoded keys still match but these are no longer the pinned bytes.
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyKeyBundle(backup, bundle, wrap); err != nil || got != id {
		t.Fatal("legacy verification", err)
	}
	if got, digest, err := VerifyKeyBundlePinned(backup, "unused", "unused", pin); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "manifest changed") || !got.empty() || digest != "" {
		t.Fatal("changed manifest must fail before reading bundle", err)
	}
}

func TestKeyBundleRoundTripAndRefusals(t *testing.T) {
	src, keysDir := privateDir(t), privateDir(t)
	cfg := installation(t, src, "https://original.example")
	wrap := filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(keysDir, "keys.bundle")
	id, err := ExportKeys(cfg, wrap, bundle)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(bundle)
	caKey, _ := os.ReadFile(cfg.NodeCAKeyFile)
	execKey, _ := os.ReadFile(cfg.ExecutionSigningKeyFile)
	if bytes.Contains(raw, caKey) || bytes.Contains(raw, execKey) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("bundle contains plaintext key material")
	}
	m, _, err := openKeyBundle(bundle, wrap, id)
	if err != nil || m.NodeCAKeyPEM != string(caKey) || m.ExecutionSigningKeyPEM != string(execKey) {
		t.Fatal("round trip", err)
	}
	if _, err = ExportKeys(cfg, wrap, bundle); err == nil {
		t.Fatal("bundle overwritten")
	}

	t.Run("wrong wrapping key", func(t *testing.T) {
		other := filepath.Join(privateDir(t), "other.key")
		if err := GenerateWrappingKey(other); err != nil {
			t.Fatal(err)
		}
		if _, _, err := openKeyBundle(bundle, other, id); err == nil {
			t.Fatal("wrong wrapping key accepted")
		}
	})
	t.Run("keys of another installation", func(t *testing.T) {
		otherCfg := installation(t, privateDir(t), "https://other.example")
		_, otherID, err := loadInstallationKeys(otherCfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := openKeyBundle(bundle, wrap, otherID); err == nil || !strings.Contains(err.Error(), "recorded by the backup") {
			t.Fatal("mismatched identity accepted", err)
		}
		missingCA := id
		missingCA.NodeCACertSHA256 = ""
		if _, _, err := openKeyBundle(bundle, wrap, missingCA); err == nil {
			t.Fatal("unexpected CA accepted")
		}
	})
	tamper := func(t *testing.T, edit func(*bundleFile)) error {
		var f bundleFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		edit(&f)
		out, _ := json.Marshal(f)
		p := filepath.Join(privateDir(t), "tampered")
		writeSecret(t, p, out)
		_, _, err := openKeyBundle(p, wrap, id)
		return err
	}
	t.Run("tampered header", func(t *testing.T) {
		if err := tamper(t, func(f *bundleFile) {
			h, _ := base64.StdEncoding.DecodeString(f.Header)
			f.Header = base64.StdEncoding.EncodeToString(bytes.Replace(h, []byte("original.example"), []byte("attacker.example"), 1))
		}); err == nil || !strings.Contains(err.Error(), "authentication") {
			t.Fatal("tampered header accepted", err)
		}
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		if err := tamper(t, func(f *bundleFile) {
			c, _ := base64.StdEncoding.DecodeString(f.Ciphertext)
			c[0] ^= 1
			f.Ciphertext = base64.StdEncoding.EncodeToString(c)
		}); err == nil {
			t.Fatal("tampered ciphertext accepted")
		}
	})
	t.Run("world readable bundle", func(t *testing.T) {
		if err := os.Chmod(bundle, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(bundle, 0o600)
		if _, _, err := openKeyBundle(bundle, wrap, id); err == nil {
			t.Fatal("world-readable bundle accepted")
		}
	})
	t.Run("unprotected source key", func(t *testing.T) {
		if err := os.Chmod(cfg.NodeCAKeyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(cfg.NodeCAKeyFile, 0o600)
		if _, err := ExportKeys(cfg, wrap, filepath.Join(keysDir, "again")); err == nil {
			t.Fatal("unprotected CA key exported")
		}
	})
	t.Run("reused signing key", func(t *testing.T) {
		reuse := cfg
		reuse.ExecutionSigningKeyFile = filepath.Join(src, "reuse.key")
		writeSecret(t, reuse.ExecutionSigningKeyFile, caKey)
		if _, err := ExportKeys(reuse, wrap, filepath.Join(keysDir, "reuse")); err == nil {
			t.Fatal("CA key reused as execution signer")
		}
	})
	t.Run("no keys configured", func(t *testing.T) {
		if _, err := ExportKeys(config.Config{ExternalOrigin: "https://x.example"}, wrap, filepath.Join(keysDir, "none")); err == nil {
			t.Fatal("empty export accepted")
		}
	})
}

// Exercise both real command construction paths without invoking PostgreSQL.
// The static helper guard sees cmd.Env = env but cannot establish its origin.
func TestRecoveryToolEnvironment(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "/test/notify")
	t.Setenv("CREDENTIALS_DIRECTORY", "/test/credentials")
	t.Setenv("PGPASSWORD", "parent-only")
	t.Setenv("PGSERVICE", "parent-only")
	c := connection{host: "fixture", port: "5432", user: "test", database: "test", password: "connection-only"}
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"version", nil, ""},
		{"connection", c.environment(), "connection-only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const probe = `[ -z "${NOTIFY_SOCKET+x}${CREDENTIALS_DIRECTORY+x}${PGSERVICE+x}" ] &&
 [ "$PGPASSWORD" = "$1" ] && [ "$LANG" = C ] && [ "$LC_ALL" = C ]`
			if _, _, err := runTool(t.Context(), "/bin/sh", []string{"-c", probe, "probe", tc.want}, tc.env, 5*time.Second); err != nil {
				t.Fatal("child did not receive the isolated environment", err)
			}
		})
	}
}

func TestConnectionParsing(t *testing.T) {
	c, err := parseConnection("postgres://app:p%40ss@db.internal:5433/cp?sslmode=verify-full&search_path=cp_schema")
	if err != nil || c.host != "db.internal" || c.port != "5433" || c.password != "p@ss" || c.database != "cp" || c.searchPath != "cp_schema" {
		t.Fatal("parse", c, err)
	}
	env := strings.Join(c.environment(), "\n")
	if !strings.Contains(env, "PGPASSWORD=p@ss") || !strings.Contains(env, "PGSSLMODE=verify-full") || !strings.Contains(env, "PGPASSFILE=/dev/null") {
		t.Fatal("environment")
	}
	for _, bad := range []string{"host=db user=app dbname=cp", "postgres://app@a:1,b:2/cp", "postgres://app@db/cp?options=-c%20x", "postgres://db/cp", "postgres://app@db/cp?sslmode=bogus", "postgres://app@db/?sslmode=disable", "postgres://app@/cp?host=relative"} {
		if _, err := parseConnection(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if c, err = parseConnection("postgres://app@/cp?host=/var/run/postgresql"); err != nil || c.host != "/var/run/postgresql" {
		t.Fatal("socket", err)
	}
}

type memoryBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (b *memoryBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) != size {
		return errors.New("short body")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.objects[key]; !ok {
		b.objects[key] = raw
	}
	return nil
}
func (b *memoryBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(raw))), nil
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func publishedReference(t *testing.T, b *memoryBackend) ArtifactReference {
	t.Helper()
	root := bytes.Repeat([]byte("root-disk"), 4096)
	data := append(make([]byte, 9<<20), []byte("tail")...)
	spec := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64),
		Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
	engine, err := snapshotpublication.New(b)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("3", 32)
	p, err := engine.Publish(context.Background(), spec, id, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return ArtifactReference{PublicationID: id, ProjectID: "project", SnapshotID: spec.SnapshotID, State: "released", BackendID: "lab-store", BackendConfigSHA256: strings.Repeat("a", 64), BackendScope: "local", ManifestVersion: 1, ManifestFormat: "raw-zero-v1", ManifestSHA256: p.ManifestSHA256, Source: spec}
}

func TestArtifactVerificationDetectsMissingAndMismatchedObjects(t *testing.T) {
	ctx := context.Background()
	key := BackendKey{"lab-store", strings.Repeat("a", 64)}
	fresh := func(t *testing.T) (*memoryBackend, ArtifactSet) {
		b := &memoryBackend{objects: map[string][]byte{}}
		return b, ArtifactSet{Version: 1, References: []ArtifactReference{publishedReference(t, b)}, Excluded: map[string]int{}}
	}
	b, set := fresh(t)
	got, err := VerifyArtifacts(ctx, set, map[BackendKey]snapshotpublication.Backend{key: b})
	if err != nil || got.Verified != 1 || len(got.Failures) != 0 {
		t.Fatal("valid artifact", got, err)
	}
	if got, _ = VerifyArtifacts(ctx, set, nil); got.Verified != 0 || len(got.Failures) != 1 || got.Failures[0].Reason != "backend identity not supplied" {
		t.Fatal("missing backend not refused", got)
	}
	other := map[BackendKey]snapshotpublication.Backend{{"lab-store", strings.Repeat("b", 64)}: b}
	if got, _ = VerifyArtifacts(ctx, set, other); len(got.Failures) != 1 {
		t.Fatal("different backend revision accepted", got)
	}
	pinned := set
	pinned.References = []ArtifactReference{set.References[0]}
	pinned.References[0].ManifestSHA256 = strings.Repeat("f", 64)
	if got, _ = VerifyArtifacts(ctx, pinned, map[BackendKey]snapshotpublication.Backend{key: b}); len(got.Failures) != 1 {
		t.Fatal("manifest digest mismatch accepted", got)
	}
	for _, kind := range []string{"missing chunk", "corrupt chunk", "missing manifest"} {
		t.Run(kind, func(t *testing.T) {
			b, set := fresh(t)
			for k, v := range b.objects {
				isManifest := strings.HasSuffix(k, ".json")
				if kind == "missing manifest" && isManifest {
					delete(b.objects, k)
				} else if kind == "missing chunk" && !isManifest {
					delete(b.objects, k)
					break
				} else if kind == "corrupt chunk" && !isManifest {
					v[len(v)-1] ^= 1
					break
				}
			}
			got, err := VerifyArtifacts(ctx, set, map[BackendKey]snapshotpublication.Backend{key: b})
			if err != nil || got.Verified != 0 || len(got.Failures) != 1 {
				t.Fatal("damaged artifact accepted", got, err)
			}
		})
	}
	bad := set
	bad.References = append([]ArtifactReference{}, set.References[0], set.References[0])
	if _, err = VerifyArtifacts(ctx, bad, nil); err == nil {
		t.Fatal("duplicate reference accepted")
	}
}

// sealedBackup writes a structurally valid backup directory without a database.
func sealedBackup(t *testing.T, origin string, keys KeyIdentity, refs []ArtifactReference) string {
	t.Helper()
	dir := filepath.Join(privateDir(t), "backup")
	if err := createPrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	writeSecret(t, filepath.Join(dir, dumpFile), []byte("PGDMP synthetic"))
	inv := Inventory{Catalog: json.RawMessage(`{}`), Tables: []TableDigest{{"t", 1, strings.Repeat("0", 64)}}, Database: DatabaseDescription{"UTF8", "C", "C"}}
	if refs == nil {
		refs = []ArtifactReference{}
	}
	if err := createPrivateJSON(filepath.Join(dir, inventoryFile), inv); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateJSON(filepath.Join(dir, artifactsFile), ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}); err != nil {
		t.Fatal(err)
	}
	m := BackupManifest{Format: backupFormat, CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(), Source: SourceIdentity{Schema: "cp", Database: "agents", ExternalOrigin: origin},
		Migrations: migrationState(migrations.Embedded()), Keys: keys, Files: map[string]FileDigest{}, Inventory: InventorySummary{Tables: 1, Rows: 1}, Artifacts: ArtifactSummary{References: len(refs)}}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile} {
		sum, n, err := hashProtected(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		m.Files[name] = FileDigest{sum, n}
	}
	if err := createPrivateJSON(filepath.Join(dir, manifestFile), m); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestManifestPinBindsExactBackupBytes(t *testing.T) {
	dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
	path := filepath.Join(dir, manifestFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256Hex(raw)
	if v, err := VerifyBackupPinned(dir, pin); err != nil || v.ManifestSHA256 != pin {
		t.Fatal("matching pin", err)
	}
	for _, bad := range []string{strings.Repeat("A", 64), pin[:63], pin + " ", " "} {
		if _, err := VerifyBackupPinned(dir, bad); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "invalid backup manifest") {
			t.Fatal("malformed pin", err)
		}
	}
	// The same decoded manifest is still valid, but its bytes have changed.
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyBackup(dir); err != nil || v.ManifestSHA256 == pin {
		t.Fatal("unpinned verification", err)
	}
	mismatch := func(err error) bool {
		return errors.Is(err, ErrRefused) && strings.Contains(err.Error(), "manifest changed")
	}
	if v, err := VerifyBackupPinned(dir, pin); !mismatch(err) || v.ManifestSHA256 != "" {
		t.Fatal("verify backup", err)
	}
	if check, err := VerifyRestore(t.Context(), RestoreCheckOptions{Backup: dir, BackupManifestSHA256: pin}); !mismatch(err) || check.Database != "" {
		t.Fatal("verify restore", err)
	}
	opts := RestoreOptions{Backup: dir, BackupManifestSHA256: pin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained}
	if r, err := Restore(t.Context(), opts); !mismatch(err) || r.Completed || r.BackupManifestSHA256 != "" {
		t.Fatal("restore", err)
	}
}

func TestVerifyBackupRefusesTamperedOrIncompleteBackups(t *testing.T) {
	dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
	v, err := VerifyBackup(dir)
	if err != nil || v.Manifest.Source.Schema != "cp" {
		t.Fatal(err)
	}
	cases := map[string]func(string){
		"tampered dump": func(d string) {
			os.WriteFile(filepath.Join(d, dumpFile), []byte("PGDMP changed!!"), 0o600)
		},
		"missing manifest": func(d string) { os.Remove(filepath.Join(d, manifestFile)) },
		"open directory":   func(d string) { os.Chmod(d, 0o755) },
		"truncated inventory": func(d string) {
			os.WriteFile(filepath.Join(d, inventoryFile), []byte("{}"), 0o600)
		},
		"migration drift": func(d string) {
			p := filepath.Join(d, manifestFile)
			raw, _ := os.ReadFile(p)
			var m BackupManifest
			json.Unmarshal(raw, &m)
			m.Migrations.Rows[0].SHA256 = strings.Repeat("0", 64)
			m.Migrations = migrationState(m.Migrations.Rows)
			raw, _ = json.Marshal(m)
			os.WriteFile(p, raw, 0o600)
		},
		"older release": func(d string) {
			p := filepath.Join(d, manifestFile)
			raw, _ := os.ReadFile(p)
			var m BackupManifest
			json.Unmarshal(raw, &m)
			m.Migrations = migrationState(m.Migrations.Rows[:len(m.Migrations.Rows)-1])
			raw, _ = json.Marshal(m)
			os.WriteFile(p, raw, 0o600)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			d := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
			damage(d)
			if _, err := VerifyBackup(d); err == nil || !errors.Is(err, ErrRefused) {
				t.Fatal("damaged backup accepted", err)
			}
		})
	}
}

func TestVerifyBackupRequiresRecoveryPoint(t *testing.T) {
	dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
	v, err := VerifyBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, damage := range map[string]func(*BackupManifest){
		"missing origin":   func(m *BackupManifest) { m.Source.ExternalOrigin = "" },
		"missing snapshot": func(m *BackupManifest) { m.SnapshotAt = time.Time{} },
		"future snapshot":  func(m *BackupManifest) { m.SnapshotAt = time.Now().Add(maxSnapshotSkew + time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			m := v.Manifest
			damage(&m)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, filepath.Join(dir, manifestFile), raw)
			if _, err := VerifyBackup(dir); !errors.Is(err, ErrRefused) {
				t.Fatal("invalid recovery point accepted", err)
			}
		})
	}
}

func TestTakeoverRequiresMatchingAttestation(t *testing.T) {
	dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
	v, err := VerifyBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	good := Attestation{Version: 1, BackupManifestSHA256: v.ManifestSHA256, OriginalOrigin: "https://original.example", OriginalFencedBy: "provider console power-off of original host, DB role disabled", OriginalFencedAt: time.Now().Add(-time.Minute), NoWritesAfterBackup: true}
	write := func(a Attestation, mode os.FileMode) string {
		p := filepath.Join(privateDir(t), "attest.json")
		raw, _ := json.Marshal(a)
		if err := os.WriteFile(p, raw, mode); err != nil {
			t.Fatal(err)
		}
		// A restrictive umask can turn the intended 0644 refusal into 0600.
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if sum, err := (RestoreOptions{Mode: ModeTakeover, AttestationPath: write(good, 0o600)}).attestation(v); err != nil || !hex64.MatchString(sum) {
		t.Fatal("valid attestation refused", err)
	}
	t.Run("case-only attestation field", func(t *testing.T) {
		raw, err := json.Marshal(good)
		field := []byte(`"no_writes_after_backup"`)
		if err != nil || bytes.Count(raw, field) != 1 {
			t.Fatal("invalid attestation fixture", err)
		}
		p := filepath.Join(privateDir(t), "attestation.json")
		writeSecret(t, p, bytes.Replace(raw, field, []byte(`"NO_WRITES_AFTER_BACKUP"`), 1))
		if _, err := (RestoreOptions{Mode: ModeTakeover, AttestationPath: p}).attestation(v); err == nil {
			t.Error("accepted case-only attestation field")
		}
	})
	// The conflicting statement precedes the valid member, so a decoder
	// that keeps the last value would authorize takeover.
	for _, field := range []string{
		`"no_writes_after_backup":false`,
		`"NO_WRITES_AFTER_BACKUP":false`,
		`"original_external_origin":"https://other.example"`,
	} {
		raw, err := json.Marshal(good)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(privateDir(t), "conflicting.json")
		writeSecret(t, p, append([]byte("{"+field+","), raw[1:]...))
		if _, err := (RestoreOptions{Mode: ModeTakeover, AttestationPath: p}).attestation(v); err == nil {
			t.Errorf("accepted conflicting attestation with %s", field)
		}
	}
	if _, err := (RestoreOptions{Mode: ModeTakeover}).attestation(v); err == nil {
		t.Fatal("takeover without attestation")
	}
	if _, err := (RestoreOptions{Mode: ModeFenced, AttestationPath: write(good, 0o600)}).attestation(v); err == nil {
		t.Fatal("attestation accepted for fenced")
	}
	if _, err := (RestoreOptions{Mode: "both"}).attestation(v); err == nil {
		t.Fatal("unknown mode")
	}
	for name, edit := range map[string]func(*Attestation){
		"other backup":        func(a *Attestation) { a.BackupManifestSHA256 = strings.Repeat("0", 64) },
		"other original":      func(a *Attestation) { a.OriginalOrigin = "https://other.example" },
		"no evidence":         func(a *Attestation) { a.OriginalFencedBy = "ok" },
		"future fencing":      func(a *Attestation) { a.OriginalFencedAt = time.Now().Add(time.Hour) },
		"writes after backup": func(a *Attestation) { a.NoWritesAfterBackup = false },
	} {
		a := good
		edit(&a)
		if _, err := (RestoreOptions{Mode: ModeTakeover, AttestationPath: write(a, 0o600)}).attestation(v); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, err := (RestoreOptions{Mode: ModeTakeover, AttestationPath: write(good, 0o644)}).attestation(v); err == nil {
		t.Fatal("world-readable attestation accepted")
	}
}

func TestTargetConfigurationSeparation(t *testing.T) {
	srcCfg := installation(t, privateDir(t), "https://original.example")
	_, keys, err := loadInstallationKeys(srcCfg)
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyBackup(sealedBackup(t, "https://original.example", keys, nil))
	if err != nil {
		t.Fatal(err)
	}
	target := privateDir(t)
	write := func(edit func(*config.Config)) string {
		c := config.Config{Listen: "127.0.0.1:9443", ExternalOrigin: "https://restored.example", DatabaseURLFile: filepath.Join(target, "database-url"), TLSCertFile: filepath.Join(target, "tls.crt"), TLSKeyFile: filepath.Join(target, "tls.key"),
			NodeCACertFile: filepath.Join(target, "node-ca.crt"), NodeCAKeyFile: filepath.Join(target, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(target, "execution.key"), RecoveryReceiptFile: filepath.Join(target, "restore-receipt.json")}
		edit(&c)
		raw, _ := json.Marshal(c)
		p := filepath.Join(privateDir(t), "server.json")
		writeSecret(t, p, raw)
		return p
	}
	if _, err = (RestoreOptions{Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, TargetConfigPath: write(func(*config.Config) {})}).targetConfig(v); err != nil {
		t.Fatal("valid target refused", err)
	}
	for name, edit := range map[string]func(*config.Config){
		"premature pin":      func(c *config.Config) { c.RecoveryReceiptSHA256 = strings.Repeat("a", 64) },
		"no receipt":         func(c *config.Config) { c.RecoveryReceiptFile = "" },
		"same origin fenced": func(c *config.Config) { c.ExternalOrigin = "https://original.example" },
		"missing CA":         func(c *config.Config) { c.NodeCACertFile, c.NodeCAKeyFile, c.ExecutionSigningKeyFile = "", "", "" },
		"existing key file":  func(c *config.Config) { c.NodeCAKeyFile = srcCfg.NodeCAKeyFile },
	} {
		if _, err = (RestoreOptions{Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, TargetConfigPath: write(edit)}).targetConfig(v); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	for _, tc := range []struct {
		source, target string
		allow          bool
	}{
		{"https://original.example", "https://ORIGINAL.example", false},
		{"https://original.example", "https://original.example.", false},
		{"https://original.example", "https://original.example:00443", false},
		{"https://[2001:db8::1]:8443", "https://[2001:0db8:0::1]:08443", false},
		{"https://original.example", "https://original.example:8443", true},
	} {
		backup := v
		backup.Manifest.Source.ExternalOrigin = tc.source
		path := write(func(c *config.Config) { c.ExternalOrigin = tc.target })
		if _, err := config.Load(path); err != nil {
			t.Fatalf("invalid target configuration for %q: %v", tc.target, err)
		}
		opts := RestoreOptions{Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, TargetConfigPath: path}
		if _, err := opts.targetConfig(backup); (err == nil) != tc.allow {
			t.Errorf("fenced target %q from %q: %v", tc.target, tc.source, err)
		}
	}
	if _, err = (RestoreOptions{Mode: ModeTakeover, TargetConfigPath: write(func(c *config.Config) { c.ExternalOrigin = "https://original.example" })}).targetConfig(v); err != nil {
		t.Fatal("takeover may keep the original origin", err)
	}
}

func TestReceiptGatesStartup(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://restored.example")
	m, keys, err := loadInstallationKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := executiongrant.NewSigner([]byte(m.ExecutionSigningKeyPEM))
	good := Receipt{Format: receiptFormat, Completed: true, Mode: ModeFenced, Schema: "cp", SourceOrigin: "https://original.example", TargetOrigin: "https://restored.example",
		BackupManifestSHA256: strings.Repeat("c", 64), SourceSnapshotAt: time.Unix(100, 0).UTC(), RestoredAt: time.Unix(200, 0).UTC(),
		Migrations: MigrationSummary{57, strings.Repeat("a", 64)}, Keys: keys, Artifacts: &ArtifactVerification{References: 1, Verified: 1}, Fencing: &FencingResult{}}
	write := func(r Receipt) string {
		p := filepath.Join(privateDir(t), "receipt.json")
		raw, _ := json.Marshal(r)
		writeSecret(t, p, raw)
		return p
	}
	t.Run("exact receipt pin", func(t *testing.T) {
		c := cfg
		c.RecoveryReceiptFile = filepath.Join(privateDir(t), "receipt.json")
		if err := createPrivateJSON(c.RecoveryReceiptFile, good); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(c.RecoveryReceiptFile)
		if err != nil {
			t.Fatal(err)
		}
		c.RecoveryReceiptSHA256 = sha256Hex(raw)
		if _, err := LoadConfiguredReceipt(c); err != nil {
			t.Fatal(err)
		}
		writeSecret(t, c.RecoveryReceiptFile, append(raw, ' '))
		if _, err := LoadConfiguredReceipt(c); !errors.Is(err, errStartup) {
			t.Fatal("accepted additional whitespace", err)
		}
		stale := good
		stale.RestoredAt = stale.RestoredAt.Add(-time.Second)
		c.RecoveryReceiptFile = write(stale)
		if _, err := LoadConfiguredReceipt(c); !errors.Is(err, errStartup) {
			t.Fatal("accepted older successful restore with identical authority", err)
		}
		c.RecoveryReceiptSHA256 = ""
		if _, err := LoadConfiguredReceipt(c); err != nil {
			t.Fatal("legacy configuration", err)
		}
		incomplete, wrongOrigin := good, good
		incomplete.Completed = false
		wrongOrigin.TargetOrigin = "https://other.example"
		for _, invalid := range []Receipt{incomplete, wrongOrigin} {
			data, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, c.RecoveryReceiptFile, data)
			c.RecoveryReceiptSHA256 = sha256Hex(data)
			if _, err := LoadConfiguredReceipt(c); !errors.Is(err, errStartup) {
				t.Fatal("pin bypassed receipt validation", err)
			}
		}
	})
	t.Run("artifact evidence", func(t *testing.T) {
		c := cfg
		c.RecoveryReceiptFile = filepath.Join(privateDir(t), "receipt.json")
		for _, fixture := range []Receipt{good, v2Receipt(keys, KeyIdentity{NodeCACertSHA256: strings.Repeat("a", 64), ExecutionSigningPublicKey: "source"}, SourceExecutionKeyRetained)} {
			fixture.Artifacts = &ArtifactVerification{}
			raw, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			zero, err := json.Marshal(fixture.Artifacts)
			if err != nil || bytes.Count(raw, zero) != 1 {
				t.Fatal("invalid artifact fixture", err)
			}
			check := func(counts map[string]any, valid bool) {
				t.Helper()
				edited, err := json.Marshal(counts)
				if err != nil {
					t.Fatal(err)
				}
				data := bytes.Replace(raw, zero, edited, 1)
				writeSecret(t, c.RecoveryReceiptFile, data)
				c.RecoveryReceiptSHA256 = sha256Hex(data)
				_, err = LoadConfiguredReceipt(c)
				if (valid && err != nil) || (!valid && !errors.Is(err, errStartup)) {
					t.Errorf("%s artifacts %s, want valid=%t, got %v", fixture.Format, edited, valid, err)
				}
			}
			check(map[string]any{}, false)
			counts := map[string]any{"references": 0, "verified": 0, "logical_mib": 0, "duration_ms": 0}
			check(counts, true)
			for _, name := range []string{"references", "verified", "logical_mib", "duration_ms"} {
				delete(counts, name)
				check(counts, false)
				counts[name] = nil
				check(counts, false)
				counts[name] = -1
				check(counts, false)
				counts[name] = 0
			}
			counts["logical_mib"] = 1
			check(counts, false)
			counts["references"], counts["verified"], counts["duration_ms"] = 1, 1, 2
			check(counts, true)
		}
	})
	t.Run("fencing evidence", func(t *testing.T) {
		bootstrap := []byte(`"expired_bootstrap_tokens":0,`)
		for _, fixture := range []Receipt{good, v2Receipt(keys, KeyIdentity{NodeCACertSHA256: strings.Repeat("a", 64), ExecutionSigningPublicKey: "source"}, SourceExecutionKeyRetained)} {
			path := write(fixture)
			raw, err := os.ReadFile(path)
			if err != nil || bytes.Count(raw, bootstrap) != 1 {
				t.Fatal("invalid bootstrap fixture", err)
			}
			if _, err := LoadReceipt(path); err != nil {
				t.Fatal("invalid base receipt", err)
			}
			writeSecret(t, path, bytes.Replace(raw, bootstrap, nil, 1))
			if _, err := LoadReceipt(path); (err == nil) != (fixture.Format == receiptFormat) {
				t.Errorf("missing bootstrap count in %s: %v", fixture.Format, err)
			}
		}
		takeover := good
		takeover.Mode, takeover.AttestationSHA256 = ModeTakeover, strings.Repeat("b", 64)
		takeover.Fencing = &FencingResult{RevokedSessions: 1, DiscardedOIDCFlows: 2}
		if _, err := LoadReceipt(write(takeover)); err != nil {
			t.Fatal("valid takeover session fencing", err)
		}
		for _, f := range []FencingResult{{RevokedNodes: 1}, {RetiredCertificates: 1}} {
			takeover.Fencing = &f
			if _, err := LoadReceipt(write(takeover)); !errors.Is(err, errStartup) {
				t.Errorf("accepted node fencing on takeover %+v", f)
			}
		}
		fenced := good
		fenced.AttestationSHA256 = takeover.AttestationSHA256
		if _, err := LoadReceipt(write(fenced)); !errors.Is(err, errStartup) {
			t.Error("accepted takeover proof on fenced restore")
		}
	})
	t.Run("publication", func(t *testing.T) { testReceiptPublication(t, good) })
	r, err := LoadReceipt(write(good))
	if err != nil || r.CheckConfig(cfg) != nil || r.CheckKeys([]byte(m.NodeCACertPEM), signer.PublicKey()) != nil {
		t.Fatal("valid receipt refused", err)
	}
	for name, edit := range map[string]func(*Receipt){
		"missing backup digest":  func(r *Receipt) { r.BackupManifestSHA256 = "" },
		"invalid backup digest":  func(r *Receipt) { r.BackupManifestSHA256 = strings.Repeat("z", 64) },
		"no source origin":       func(r *Receipt) { r.SourceOrigin = "" },
		"no snapshot time":       func(r *Receipt) { r.SourceSnapshotAt = time.Time{} },
		"no restore time":        func(r *Receipt) { r.RestoredAt = time.Time{} },
		"snapshot after restore": func(r *Receipt) { r.SourceSnapshotAt = r.RestoredAt.Add(maxSnapshotSkew + time.Second) },
		"negative counts":        func(r *Receipt) { r.Artifacts.References, r.Artifacts.Verified = -1, -1 },
		"too many references": func(r *Receipt) {
			r.Artifacts.References, r.Artifacts.Verified = maxArtifactReferences+1, maxArtifactReferences+1
		},
		"incomplete":        func(r *Receipt) { r.Completed = false },
		"failed stage":      func(r *Receipt) { r.FailedStage = "pg_restore" },
		"artifact failures": func(r *Receipt) { r.Artifacts.Verified = 0 },
		"no fencing":        func(r *Receipt) { r.Fencing = nil },
		"takeover no proof": func(r *Receipt) { r.Mode = ModeTakeover },
		"unknown format":    func(r *Receipt) { r.Format = "v0" },
	} {
		bad := good
		a := *good.Artifacts
		bad.Artifacts = &a
		edit(&bad)
		if _, err := LoadReceipt(write(bad)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	for name, edit := range map[string][2]string{
		"completion":             {`"completed":true`, `"completed":false,"completed":true`},
		"case-only completion":   {`"completed":true`, `"Completed":true`},
		"case alias":             {`"completed":true`, `"Completed":false,"completed":true`},
		"escaped alias":          {`"completed":true`, `"\u0063ompleted":false,"completed":true`},
		"missing fencing count":  {`"revoked_nodes":0,`, ``},
		"null fencing count":     {`"expired_bootstrap_tokens":0`, `"expired_bootstrap_tokens":null`},
		"negative fencing count": {`"expired_certificate_recoveries":0`, `"expired_certificate_recoveries":-1`},
		"nested artifact count":  {`"verified":1`, `"verified":0,"verified":1`},
		"merged migrations":      {`"migrations":{`, `"migrations":{"version":99},"migrations":{`},
	} {
		raw, err := json.Marshal(good)
		if err != nil || bytes.Count(raw, []byte(edit[0])) != 1 {
			t.Fatal("invalid receipt fixture", name, err)
		}
		p := filepath.Join(privateDir(t), "receipt.json")
		writeSecret(t, p, bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1))
		if _, err := LoadReceipt(p); !errors.Is(err, errStartup) {
			t.Errorf("accepted malformed receipt %s: %v", name, err)
		}
	}
	for _, extra := range []string{"}", "]", "null", `{"completed":false}`} {
		p := write(good)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		writeSecret(t, p, append(raw, extra...))
		if _, err := LoadReceipt(p); !errors.Is(err, errStartup) {
			t.Errorf("trailing %q accepted: %v", extra, err)
		}
	}
	if _, err := LoadReceipt(filepath.Join(privateDir(t), "missing")); !errors.Is(err, errStartup) {
		t.Fatal("absent receipt accepted", err)
	}
	other := installation(t, privateDir(t), "https://restored.example")
	om, _, _ := loadInstallationKeys(other)
	os, _ := executiongrant.NewSigner([]byte(om.ExecutionSigningKeyPEM))
	if r.CheckKeys([]byte(om.NodeCACertPEM), signer.PublicKey()) == nil || r.CheckKeys([]byte(m.NodeCACertPEM), os.PublicKey()) == nil || r.CheckKeys(nil, "") == nil {
		t.Fatal("mismatched or missing keys accepted")
	}
	alias := cfg
	alias.ExternalOrigin = "https://RESTORED.example:443"
	if good.CheckConfig(alias) == nil {
		t.Fatal("configured target must still match the exact receipt origin")
	}
	r.SourceOrigin = "https://RESTORED.example.:443"
	if r.CheckConfig(cfg) == nil {
		t.Fatal("accepted the original endpoint under a different spelling")
	}
	r.SourceOrigin = good.SourceOrigin
	same := cfg
	same.ExternalOrigin = "https://original.example"
	r.TargetOrigin = same.ExternalOrigin
	if r.CheckConfig(same) == nil {
		t.Fatal("fenced installation impersonates the original origin")
	}
	noKeys := cfg
	noKeys.NodeCACertFile, noKeys.NodeCAKeyFile, noKeys.ExecutionSigningKeyFile = "", "", ""
	if good.CheckConfig(noKeys) == nil {
		t.Fatal("restored installation without keys accepted")
	}
}

// OPS-15: restore always needs a key bundle whose identity equals the
// manifest's, and export-keys refuses a key-less installation, so a key-less
// backup must be refused before any output exists. An installation with keys
// passes the key check and proceeds to the client-tool preflight.
func TestBackupRefusesInstallationWithoutAuthorityKeys(t *testing.T) {
	dir := privateDir(t)
	keyed := installation(t, dir, "https://original.example")
	emptyBin := privateDir(t)
	for name, edit := range map[string]func(*config.Config){
		"no keys": func(c *config.Config) { c.NodeCACertFile, c.NodeCAKeyFile, c.ExecutionSigningKeyFile = "", "", "" },
	} {
		cfg := keyed
		edit(&cfg)
		out := filepath.Join(privateDir(t), "backup")
		_, err := Backup(context.Background(), BackupOptions{Config: cfg, Output: out, PostgresBin: emptyBin})
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "preflight: installation configures no authority keys") {
			t.Fatal(name, "key-less backup not refused", err)
		}
		if _, statErr := os.Lstat(out); !os.IsNotExist(statErr) {
			t.Fatal(name, "refused backup created output", statErr)
		}
	}
	for name, edit := range map[string]func(*config.Config){
		"all keys":           func(*config.Config) {},
		"execution key only": func(c *config.Config) { c.NodeCACertFile, c.NodeCAKeyFile = "", "" },
		"node CA only":       func(c *config.Config) { c.ExecutionSigningKeyFile = "" },
	} {
		cfg := keyed
		edit(&cfg)
		out := filepath.Join(privateDir(t), "backup")
		_, err := Backup(context.Background(), BackupOptions{Config: cfg, Output: out, PostgresBin: emptyBin})
		// Past the key check, the empty client-tool directory is the refusal.
		if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "authority keys") || !strings.Contains(err.Error(), "preflight") {
			t.Fatal(name, "keyed backup refused at the key check", err)
		}
	}
}

// OPS-15: a key-less backup sealed by an older release is refused at the key
// stage with an explicit reason, before attestation or target configuration.
func TestRestoreRefusesKeylessBackupBeforeTarget(t *testing.T) {
	_, err := Restore(context.Background(), RestoreOptions{Backup: sealedBackup(t, "https://original.example", KeyIdentity{}, nil), Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "keys: backup records no authority keys") {
		t.Fatal("key-less backup not refused at the key stage", err)
	}
	cfg := installation(t, privateDir(t), "https://original.example")
	_, keys, err := loadInstallationKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Restore(context.Background(), RestoreOptions{Backup: sealedBackup(t, "https://original.example", keys, nil), Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained})
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "backup records no authority keys") {
		t.Fatal("keyed backup refused at the key-less check", err)
	}
}
