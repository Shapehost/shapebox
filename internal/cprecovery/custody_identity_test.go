package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exportWithIdentity exports cfg's keys into a fresh custody directory and
// returns the bundle, wrapping key and custody identity paths.
func exportWithIdentity(t *testing.T, cfgDir, origin string) (bundle, wrap, identity string, id KeyIdentity) {
	t.Helper()
	cfg := installation(t, cfgDir, origin)
	keysDir := privateDir(t)
	wrap = filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle, identity = filepath.Join(keysDir, "keys.bundle"), filepath.Join(keysDir, "custody-identity.json")
	id, err := ExportKeysWithIdentity(cfg, wrap, bundle, identity)
	if err != nil {
		t.Fatal(err)
	}
	return bundle, wrap, identity, id
}

// export-keys --identity-output writes a public file that names exactly the
// bundle it wrote: same keys, creation time, origin, wrapping key and bytes.
func TestExportKeysWritesCustodyIdentity(t *testing.T) {
	bundle, wrap, identity, id := exportWithIdentity(t, privateDir(t), "https://cp.custody.test")
	fi, err := os.Lstat(identity)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("custody identity mode: %v %v", fi, err)
	}
	ci, err := LoadCustodyIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	_, h, err := openKeyBundle(bundle, wrap, id)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(bundle)
	_, keyID, _ := readWrappingKey(wrap)
	if ci.Format != custodyIdentityFormat || ci.Keys != id || ci.Keys != h.Keys || !ci.BundleCreatedAt.Equal(h.CreatedAt) ||
		ci.SourceOrigin != "https://cp.custody.test" || ci.WrappingKeyID != keyID || ci.BundleSHA256 != digest(raw) {
		t.Fatalf("custody identity does not describe its bundle: %+v header %+v", ci, h)
	}
	if id.NodeCACertSHA256 == "" || id.NodeCASPKISHA256 == "" || id.ExecutionSigningPublicKey == "" {
		t.Fatalf("incomplete identity %+v", id)
	}
	text, _ := os.ReadFile(identity)
	if bytes.Contains(text, []byte("PRIVATE KEY")) || bytes.Contains(text, []byte("ciphertext")) || bytes.Contains(text, []byte("nonce")) {
		t.Fatal("custody identity carries bundle material")
	}
	if !ci.Covers(id) {
		t.Fatal("custody identity does not cover its own keys")
	}
}

// Without --identity-output nothing beside the bundle is written, and the
// bundle keeps its private mode.
func TestExportKeysWithoutIdentityWritesOnlyTheBundle(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://cp.custody.test")
	keysDir := privateDir(t)
	wrap := filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(keysDir, "keys.bundle")
	id, err := ExportKeysWithIdentity(cfg, wrap, bundle, "")
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(keysDir)
	if len(entries) != 2 {
		t.Fatalf("export wrote %d files, want the wrapping key and the bundle", len(entries))
	}
	if fi, _ := os.Stat(bundle); fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode %v", fi.Mode())
	}
	if _, _, err = openKeyBundle(bundle, wrap, id); err != nil {
		t.Fatal(err)
	}
}

// The bundle bytes are the ones the release before --identity-output wrote:
// createPrivateJSON of the bundle file (indented JSON and a newline), for
// ExportKeys and for ExportKeysWithIdentity with or without an identity.
func TestExportKeysBundleBytesUnchanged(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://cp.custody.test")
	keysDir := privateDir(t)
	wrap := filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	exportKeys := func(out string) error {
		_, err := ExportKeys(cfg, wrap, out)
		return err
	}
	exportWith := func(identity bool) func(string) error {
		return func(out string) error {
			id := ""
			if identity {
				id = out + ".identity.json"
			}
			_, err := ExportKeysWithIdentity(cfg, wrap, out, id)
			return err
		}
	}
	for name, c := range map[string]struct {
		export func(string) error
		files  int
	}{
		"ExportKeys":       {exportKeys, 1},
		"without identity": {exportWith(false), 1},
		"with identity":    {exportWith(true), 2},
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			out := filepath.Join(dir, "keys.bundle")
			if err := c.export(out); err != nil {
				t.Fatal(err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != c.files {
				t.Fatalf("export wrote %d files, want %d", len(entries), c.files)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var f bundleFile
			if err = strictJSON(raw, &f); err != nil {
				t.Fatal(err)
			}
			again := out + ".again"
			if err = createPrivateJSON(again, f); err != nil {
				t.Fatal(err)
			}
			want, _ := os.ReadFile(again)
			if !bytes.Equal(raw, want) {
				t.Fatalf("bundle bytes differ from createPrivateJSON:\n%s\nwant\n%s", raw, want)
			}
		})
	}
}

// Every identity-output refusal happens before the bundle is written, so a
// refused export leaves nothing behind; an existing identity is never replaced.
func TestExportKeysIdentityOutputRefusals(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://cp.custody.test")
	keysDir := privateDir(t)
	wrap := filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	open := privateDir(t)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(keysDir, "existing.json")
	if err := os.WriteFile(existing, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(keysDir, "dangling.json")
	if err := os.Symlink(filepath.Join(keysDir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	for name, identity := range map[string]string{
		"same as bundle":          filepath.Join(keysDir, "b"),
		"relative":                "custody-identity.json",
		"world-writable parent":   filepath.Join(open, "custody-identity.json"),
		"missing parent":          filepath.Join(keysDir, "missing", "custody-identity.json"),
		"existing file":           existing,
		"dangling symlink":        dangling,
		"existing bundle as dest": wrap,
	} {
		t.Run(name, func(t *testing.T) {
			bundle := filepath.Join(keysDir, "b")
			_, err := ExportKeysWithIdentity(cfg, wrap, bundle, identity)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "export_keys") {
				t.Fatalf("export accepted identity output %q: %v", identity, err)
			}
			if _, err := os.Lstat(bundle); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("bundle written although the identity output was refused")
			}
		})
	}
	if raw, _ := os.ReadFile(existing); string(raw) != "keep" {
		t.Fatal("existing identity replaced")
	}
}

// A failure after the bundle is durable says so and leaves the bundle.
func TestExportKeysIdentityWriteFailureAfterBundle(t *testing.T) {
	cfg := installation(t, privateDir(t), "https://cp.custody.test")
	keysDir, idDir := privateDir(t), privateDir(t)
	wrap := filepath.Join(keysDir, "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle, identity := filepath.Join(keysDir, "keys.bundle"), filepath.Join(idDir, "custody-identity.json")
	// Another writer takes the identity name after the pre-check.
	beforeIdentityWrite = func() { os.WriteFile(identity, []byte("raced"), 0o644) }
	t.Cleanup(func() { beforeIdentityWrite = func() {} })
	id, err := ExportKeysWithIdentity(cfg, wrap, bundle, identity)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "bundle was written but its custody identity was not") {
		t.Fatalf("identity write failure: %v", err)
	}
	if _, _, err := openKeyBundle(bundle, wrap, id); err != nil {
		t.Fatal("bundle not kept", err)
	}
	if raw, _ := os.ReadFile(identity); string(raw) != "raced" {
		t.Fatal("raced identity replaced")
	}
}

func writeCustody(t *testing.T, dir string, v any, mode os.FileMode) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "custody-identity.json")
	os.Remove(p)
	if err = os.WriteFile(p, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadCustodyIdentityRefusals(t *testing.T) {
	_, _, identity, id := exportWithIdentity(t, privateDir(t), "https://cp.custody.test")
	good, err := LoadCustodyIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	dir := privateDir(t)
	if _, err := LoadCustodyIdentity(writeCustody(t, dir, good, 0o600)); err != nil {
		t.Fatal("a private custody identity is refused", err)
	}
	if _, err := LoadCustodyIdentity(writeCustody(t, dir, good, 0o644)); err != nil {
		t.Fatal(err)
	}
	wrongFormat := good
	wrongFormat.Format = "agents-cloud-control-plane-custody-identity-v2"
	noKeys := good
	noKeys.Keys = KeyIdentity{}
	unknown := map[string]any{"format": good.Format, "bundle_created_at": good.BundleCreatedAt, "source_external_origin": good.SourceOrigin,
		"wrapping_key_id": good.WrappingKeyID, "bundle_sha256": good.BundleSHA256, "keys": id, "node_ca_key_pem": "x"}
	for name, c := range map[string]struct {
		v    any
		mode os.FileMode
		want string
	}{
		"wrong format":   {wrongFormat, 0o644, "malformed"},
		"no keys":        {noKeys, 0o644, "names no authority keys"},
		"unknown field":  {unknown, 0o644, "malformed"},
		"not json":       {"x", 0o644, "malformed"},
		"group writable": {good, 0o664, "not group/world writable"},
		"world writable": {good, 0o646, "not group/world writable"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadCustodyIdentity(writeCustody(t, privateDir(t), c.v, c.mode))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s accepted or wrong reason: %v", name, err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(privateDir(t), "link.json")
		if err := os.Symlink(identity, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCustodyIdentity(link); err == nil {
			t.Fatal("symlinked custody identity accepted")
		}
	})
	t.Run("relative or missing", func(t *testing.T) {
		for _, p := range []string{"custody-identity.json", filepath.Join(dir, "missing.json")} {
			if _, err := LoadCustodyIdentity(p); err == nil || !strings.HasPrefix(err.Error(), "custody identity: ") {
				t.Fatalf("%s: %v", p, err)
			}
		}
	})
	t.Run("oversized", func(t *testing.T) {
		p := filepath.Join(privateDir(t), "big.json")
		if err := os.WriteFile(p, bytes.Repeat([]byte(" "), 64<<10+1), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCustodyIdentity(p); err == nil {
			t.Fatal("oversized custody identity accepted")
		}
	})
}

// Covers is the takeover's own bundle comparison: the node CA certificate
// and the execution public key. The derived fields cannot differ alone for a
// real certificate, so they do not decide it.
func TestCustodyIdentityCoversTheTakeoverComparison(t *testing.T) {
	bundle, wrap, identity, id := exportWithIdentity(t, privateDir(t), "https://cp.custody.test")
	ci, err := LoadCustodyIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	other := installation(t, privateDir(t), "https://cp.other.test")
	_, otherID, err := loadInstallationKeys(other)
	if err != nil {
		t.Fatal(err)
	}
	newCA, newExec := id, id
	newCA.NodeCACertSHA256 = otherID.NodeCACertSHA256
	newExec.ExecutionSigningPublicKey = otherID.ExecutionSigningPublicKey
	derived := id
	derived.NodeCASPKISHA256, derived.NodeCANotAfter = "", ""
	for name, c := range map[string]struct {
		backup KeyIdentity
		want   bool
	}{
		"same keys":              {id, true},
		"derived fields omitted": {derived, true},
		"other CA":               {newCA, false},
		"other execution key":    {newExec, false},
		"other installation":     {otherID, false},
		"no keys":                {KeyIdentity{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := ci.Covers(c.backup); got != c.want {
				t.Fatalf("Covers = %v, want %v", got, c.want)
			}
			// The check must agree with what a takeover would do.
			_, _, err := openKeyBundle(bundle, wrap, c.backup)
			if (err == nil) != c.want {
				t.Fatalf("takeover bundle open: %v, Covers %v", err, c.want)
			}
		})
	}
}

func TestCheckKeyIdentityResults(t *testing.T) {
	_, _, identity, id := exportWithIdentity(t, privateDir(t), "https://cp.custody.test")
	ci, _ := LoadCustodyIdentity(identity)
	st := checkKeyIdentity(identity, id)
	if st.Result != KeyIdentityExported || st.Reason != "" || st.BundleCreatedAt == nil || !st.BundleCreatedAt.Equal(ci.BundleCreatedAt) || st.BundleSHA256 != ci.BundleSHA256 {
		t.Fatalf("matching identity: %+v", st)
	}
	_, otherID, err := loadInstallationKeys(installation(t, privateDir(t), "https://cp.other.test"))
	if err != nil {
		t.Fatal(err)
	}
	st = checkKeyIdentity(identity, otherID)
	if st.Result != KeyIdentityUnexported || !strings.HasPrefix(st.Reason, "key_identity_unexported: ") || st.BundleSHA256 != ci.BundleSHA256 {
		t.Fatalf("different identity: %+v", st)
	}
	st = checkKeyIdentity(filepath.Join(privateDir(t), "missing.json"), id)
	if st.Result != KeyIdentityUnavailable || !strings.HasPrefix(st.Reason, "custody_identity_unavailable: custody identity") || st.BundleCreatedAt != nil || st.BundleSHA256 != "" {
		t.Fatalf("missing identity: %+v", st)
	}
}

func TestScheduleConfigCustodyIdentityPath(t *testing.T) {
	base := ScheduleConfig{Version: 1, ServerConfig: "/etc/s.json", BackupRoot: "/var/b", PostgresBin: "/usr/bin", VerifyDatabaseURLFile: "/etc/v.url",
		Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"custody.json", "/etc/../etc/custody.json", "/etc/custody.json/"} {
		c := base
		c.CustodyIdentityFile = p
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "custody_identity_file") {
			t.Fatalf("%q accepted: %v", p, err)
		}
	}
	c := base
	c.CustodyIdentityFile = "/etc/agents-cloud/custody-identity.json"
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	var parsed ScheduleConfig
	if err := strictJSON([]byte(`{"version":1,"custody_identity_file":"/x"}`), &parsed); err != nil || parsed.CustodyIdentityFile != "/x" {
		t.Fatal("custody_identity_file is not a schedule field", err)
	}
}

// A run that fails before it has a verified entry compares nothing: the
// check is skipped, reports no unexported keys, and the run's own failure is
// the error (AgentsCloudBackupFailed covers it).
func TestScheduledRunSkipsKeyIdentityWithoutVerifiedEntry(t *testing.T) {
	root, metricsDir, etc := privateDir(t), privateDir(t), privateDir(t)
	serverConfig := filepath.Join(etc, "server.json")
	writeSecret(t, serverConfig, []byte("{}"))
	textfile := filepath.Join(metricsDir, "agents_cloud_backup.prom")
	sc := ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: "/usr/bin", VerifyDatabaseURLFile: filepath.Join(etc, "v.url"),
		MetricsTextfile: textfile, CustodyIdentityFile: filepath.Join(etc, "missing.json"), Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
	st, err := ScheduleRun{Config: sc, Now: func() time.Time { return time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC) }}.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "run failed at configuration") || strings.Contains(err.Error(), "key identity") {
		t.Fatalf("run error: %v", err)
	}
	if st.Success || st.KeyIdentity == nil || *st.KeyIdentity != (KeyIdentityStatus{Result: KeyIdentitySkipped}) {
		t.Fatalf("status %+v key identity %+v", st, st.KeyIdentity)
	}
	for _, s := range st.Stages {
		if s.Name == "key_identity" {
			t.Fatal("skipped check recorded a stage")
		}
	}
	text, _ := os.ReadFile(textfile)
	for _, line := range []string{"agents_cloud_backup_key_identity_check_configured 1\n", "agents_cloud_backup_key_identity_unexported 0\n"} {
		if !bytes.Contains(text, []byte(line)) {
			t.Fatalf("textfile lacks %q:\n%s", line, text)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(root, statusFile))
	if !bytes.Contains(raw, []byte(`"key_identity": {`)) || !bytes.Contains(raw, []byte(`"result": "skipped"`)) {
		t.Fatalf("status.json lacks the skipped check:\n%s", raw)
	}
}

// Without custody_identity_file the status file carries no key_identity and
// both gauges read 0.
func TestBackupMetricsKeyIdentity(t *testing.T) {
	now := time.Now().UTC()
	line := func(st ScheduleStatus, name string) string {
		text, err := BackupTextfile(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(text), "\n") {
			if strings.HasPrefix(l, name+" ") {
				return strings.TrimPrefix(l, name+" ")
			}
		}
		t.Fatalf("%s missing", name)
		return ""
	}
	base := ScheduleStatus{StartedAt: now, FinishedAt: now, Success: true}
	raw, _ := json.Marshal(base)
	if bytes.Contains(raw, []byte("key_identity")) {
		t.Fatal("unconfigured status carries key_identity")
	}
	for name, c := range map[string]struct {
		ki                   *KeyIdentityStatus
		configured, unexport string
	}{
		"not configured": {nil, "0", "0"},
		"exported":       {&KeyIdentityStatus{Result: KeyIdentityExported}, "1", "0"},
		"skipped":        {&KeyIdentityStatus{Result: KeyIdentitySkipped}, "1", "0"},
		"unexported":     {&KeyIdentityStatus{Result: KeyIdentityUnexported}, "1", "1"},
		"unavailable":    {&KeyIdentityStatus{Result: KeyIdentityUnavailable}, "1", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			st := base
			st.KeyIdentity = c.ki
			if got := line(st, "agents_cloud_backup_key_identity_check_configured"); got != c.configured {
				t.Fatalf("configured = %s, want %s", got, c.configured)
			}
			if got := line(st, "agents_cloud_backup_key_identity_unexported"); got != c.unexport {
				t.Fatalf("unexported = %s, want %s", got, c.unexport)
			}
		})
	}
}
