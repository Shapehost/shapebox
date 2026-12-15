package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExposureValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/private/db", DevLoopback: true}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost:8080", "0.0.0.0:8080", "127.0.0.1:http"} {
		bad := c
		bad.Listen = host
		if bad.Validate() == nil {
			t.Fatal(host)
		}
	}
	for _, origin := range []string{"http://localhost:8080", "http://127.0.0.1:8080/path", "http://user@127.0.0.1:8080"} {
		bad := c
		bad.ExternalOrigin = origin
		if bad.Validate() == nil {
			t.Fatal(origin)
		}
	}
	c.DevLoopback = false
	if c.Validate() == nil {
		t.Fatal("plaintext exposed")
	}
	c.ExternalOrigin = "https://control.example"
	c.TLSCertFile = "/private/cert"
	c.TLSKeyFile = "/private/key"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestProtectedSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadSecret(p); err != nil || string(b) != "private" {
		t.Fatal(err)
	}
	link := p + "-link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(p, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(p); err == nil {
		t.Fatal("group access accepted")
	}
}
func TestInvalidOrigins(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8080", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	for _, origin := range []string{"https://example.com?", "https://example.com:", "https://example.com:0", "https://example.com:65536", "https:opaque"} {
		c.ExternalOrigin = origin
		if c.Validate() == nil {
			t.Fatal(origin)
		}
	}
}

func TestPublicationRequiresExplicitSignedBackend(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/ca", NodeCAKeyFile: "/private/ca-key", ExecutionSigningKeyFile: "/private/execution", PublicationBackendID: "lab", PublicationBackendSHA256: strings.Repeat("a", 64), PublicationBackendScope: "local"}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"unsigned", "partial", "scope", "digest"} {
		bad := c
		switch kind {
		case "unsigned":
			bad.ExecutionSigningKeyFile = ""
		case "partial":
			bad.PublicationBackendID = ""
		case "scope":
			bad.PublicationBackendScope = "durable"
		case "digest":
			bad.PublicationBackendSHA256 = "invalid"
		}
		if bad.Validate() == nil {
			t.Fatal(kind)
		}
	}
}

func TestRetiredExecutionKeysRequireSigningAndBoundedDistinctKeys(t *testing.T) {
	key := strings.Repeat("A", 43)
	other := strings.Repeat("B", 43)
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/ca", NodeCAKeyFile: "/private/ca-key", ExecutionSigningKeyFile: "/private/execution", ExecutionRetiredPublicKeys: []string{key, other}}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	for name, keys := range map[string][]string{"duplicate": {key, key}, "padded": {key + "="}, "short": {key[:42]}, "too_many": {key, other, strings.Repeat("C", 43), strings.Repeat("D", 43), strings.Repeat("E", 43)}} {
		bad := c
		bad.ExecutionRetiredPublicKeys = keys
		if bad.Validate() == nil {
			t.Fatal(name)
		}
	}
	unsigned := c
	unsigned.ExecutionSigningKeyFile = ""
	if unsigned.Validate() == nil {
		t.Fatal("retired keys without execution signing")
	}
}

func TestRecoveryReceiptPathValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://restored.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", RecoveryReceiptFile: "/private/restore-receipt.json"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"relative.json", "/private/../private/receipt.json", "/private/db", "/private/key"} {
		d := c
		d.RecoveryReceiptFile = bad
		if d.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// OPS-05 K2: at most one verify-only node CA, beside an issuer, at a clean
// absolute path of its own.
func TestNodeCAVerifyCertFilesValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/ca", NodeCAKeyFile: "/private/ca-key", ExecutionSigningKeyFile: "/private/execution", RecoveryReceiptFile: "/private/receipt.json", NodeCAVerifyCertFiles: []string{"/private/old-ca.pem"}}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	none := c
	none.NodeCAVerifyCertFiles = nil
	if e := none.Validate(); e != nil {
		t.Fatal("no verify-only CA", e)
	}
	for name, files := range map[string][]string{
		"two":       {"/private/old-ca.pem", "/private/older-ca.pem"},
		"relative":  {"old-ca.pem"},
		"unclean":   {"/private/../private/old-ca.pem"},
		"active":    {"/private/ca"},
		"ca_key":    {"/private/ca-key"},
		"execution": {"/private/execution"},
		"receipt":   {"/private/receipt.json"},
		"database":  {"/private/db"},
		"tls_cert":  {"/private/cert"},
		"tls_key":   {"/private/key"},
	} {
		bad := c
		bad.NodeCAVerifyCertFiles = files
		if bad.Validate() == nil {
			t.Fatal(name)
		}
	}
	noIssuer := c
	noIssuer.NodeCACertFile, noIssuer.NodeCAKeyFile, noIssuer.ExecutionSigningKeyFile = "", "", ""
	if noIssuer.Validate() == nil {
		t.Fatal("verify-only CA without an issuer")
	}
}

// SEC-07: the audit head lock timeout has no default (design Q11); an
// explicit value must lie in 100..60000 ms.
func TestAuditHeadLockTimeoutValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	for _, ok := range []int64{0, 100, 2000, 60000} {
		c.AuditHeadLockTimeoutMS = ok
		if err := c.Validate(); err != nil {
			t.Fatal(ok, err)
		}
	}
	for _, bad := range []int64{-1, 1, 99, 60001} {
		c.AuditHeadLockTimeoutMS = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// OPS-12 O2: outbox_alert_table_bytes has no default (design Q5); an
// explicit value must lie in 1 MiB..64 TiB, and the key round-trips through
// the strict loader.
func TestOutboxAlertTableBytesValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	if c.OutboxAlertTableBytes != 0 {
		t.Fatal("default threshold")
	}
	for _, ok := range []int64{0, 1 << 20, 10 << 30, 1 << 46} {
		c.OutboxAlertTableBytes = ok
		if err := c.Validate(); err != nil {
			t.Fatal(ok, err)
		}
	}
	for _, bad := range []int64{-1, 1, 1<<20 - 1, 1<<46 + 1} {
		c.OutboxAlertTableBytes = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	dir := t.TempDir()
	for value, want := range map[string]int64{"": 0, `,"outbox_alert_table_bytes":1073741824`: 1 << 30} {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key"`+value+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil || loaded.OutboxAlertTableBytes != want {
			t.Fatal(value, loaded.OutboxAlertTableBytes, err)
		}
	}
}

// BRW-05: session_record_retention_seconds is optional (zero keeps 30 days);
// an explicit value must lie in one day..one year, and the key round-trips
// through the strict loader.
func TestSessionRecordRetentionValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	for _, ok := range []int64{0, 86400, 30 * 86400, 365 * 86400} {
		c.SessionRecordRetentionSeconds = ok
		if err := c.Validate(); err != nil {
			t.Fatal(ok, err)
		}
	}
	for _, bad := range []int64{-1, 1, 86399, 365*86400 + 1} {
		c.SessionRecordRetentionSeconds = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	dir := t.TempDir()
	for value, want := range map[string]int64{"": 0, `,"session_record_retention_seconds":604800`: 604800} {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key"`+value+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil || loaded.SessionRecordRetentionSeconds != want {
			t.Fatal(value, loaded.SessionRecordRetentionSeconds, err)
		}
	}
}

// SNP-06/SNP-13 S3: publication_collector_holders is optional and opt-in.
// Only "off" (the default, also "") and "enforce" are accepted, and the key
// round-trips through the strict loader.
func TestPublicationCollectorHoldersValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	for _, ok := range []string{"", "off", "enforce"} {
		c.PublicationCollectorHolders = ok
		if err := c.Validate(); err != nil {
			t.Fatal(ok, err)
		}
	}
	for _, bad := range []string{"on", "Enforce", "enforce ", "true", "dry-run"} {
		c.PublicationCollectorHolders = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	dir := t.TempDir()
	for value, want := range map[string]string{"": "", `,"publication_collector_holders":"enforce"`: "enforce"} {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key"`+value+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil || loaded.PublicationCollectorHolders != want {
			t.Fatal(value, loaded.PublicationCollectorHolders, err)
		}
	}
}

// CKP-105 follow-up S4: checkpoint_suspend_abort is optional and off by
// default, and round-trips through the strict loader.
func TestCheckpointSuspendAbortDefaultOff(t *testing.T) {
	dir := t.TempDir()
	for value, want := range map[string]bool{"": false, `,"checkpoint_suspend_abort":false`: false, `,"checkpoint_suspend_abort":true`: true} {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key"`+value+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil || loaded.CheckpointSuspendAbort != want {
			t.Fatal(value, loaded.CheckpointSuspendAbort, err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key","checkpoint_suspend_abort":"true"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("accepted a string")
	}
}

// TestRoleSplitValidation pins the database role split fields (SEC-07):
// both or neither, a plain lower-case role name, and a separate clean
// absolute owner URL path.
func TestRoleSplitValidation(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://control.example", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/ca", NodeCAKeyFile: "/private/ca-key", RecoveryReceiptFile: "/private/receipt.json"}
	if err := base.Validate(); err != nil || base.RoleSplit() {
		t.Fatal("single-role configuration", err)
	}
	split := base
	split.DatabaseRuntimeRole, split.MigrationDatabaseURLFile = "shapebox_cp", "/root/shapebox/migration-url"
	if err := split.Validate(); err != nil || !split.RoleSplit() {
		t.Fatal("role split", err)
	}
	for name, mutate := range map[string]func(*Config){
		"role without owner URL": func(c *Config) { c.MigrationDatabaseURLFile = "" },
		"owner URL without role": func(c *Config) { c.DatabaseRuntimeRole = "" },
	} {
		c := split
		mutate(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must be set together") {
			t.Error(name, err)
		}
	}
	for name, mutate := range map[string]func(*Config){
		"upper-case role":          func(c *Config) { c.DatabaseRuntimeRole = "Agents_CP" },
		"quoted role":              func(c *Config) { c.DatabaseRuntimeRole = `cp"; DROP ROLE x; --` },
		"role starting with digit": func(c *Config) { c.DatabaseRuntimeRole = "1cp" },
		"role too long":            func(c *Config) { c.DatabaseRuntimeRole = strings.Repeat("a", 64) },
		"relative owner URL":       func(c *Config) { c.MigrationDatabaseURLFile = "migration-url" },
		"unclean owner URL":        func(c *Config) { c.MigrationDatabaseURLFile = "/root/../root/migration-url" },
		"owner URL is runtime URL": func(c *Config) { c.MigrationDatabaseURLFile = c.DatabaseURLFile },
		"owner URL is node CA key": func(c *Config) { c.MigrationDatabaseURLFile = c.NodeCAKeyFile },
		"owner URL is receipt":     func(c *Config) { c.MigrationDatabaseURLFile = c.RecoveryReceiptFile },
	} {
		c := split
		mutate(&c)
		if c.Validate() == nil {
			t.Error(name, "accepted")
		}
	}
	split.DatabaseRuntimeRole = strings.Repeat("a", 63)
	if err := split.Validate(); err != nil {
		t.Fatal("63-byte role", err)
	}
}

func TestOutboxRuntimeObservationRetention(t *testing.T) {
	const base = `{"listen":"127.0.0.1:8443","external_origin":"https://control.example","database_url_file":"/private/db","tls_cert_file":"/private/cert","tls_key_file":"/private/key"`
	path := filepath.Join(t.TempDir(), "server.json")
	for value, want := range map[string]int64{"": 0, "0": 0, "3600": 3600, "31536000": 31536000, "-1": -1, "3599": -1, "31536001": -1, "9223372036854775807": -1, "3600.5": -1, `"3600"`: -1} {
		body := base
		if value != "" {
			body += `,"outbox_runtime_observation_retention_seconds":` + value
		}
		if err := os.WriteFile(path, []byte(body+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if (err != nil) != (want < 0) || err == nil && c.OutboxRuntimeObservationRetentionSeconds != want {
			t.Errorf("%q: got %d, %v", value, c.OutboxRuntimeObservationRetentionSeconds, err)
		}
	}
}

func TestRecoveryReceiptPin(t *testing.T) {
	const base = `{"listen":"127.0.0.1:8080","external_origin":"http://127.0.0.1:8080","database_url_file":"/private/db","dev_loopback":true`
	const file = `,"recovery_receipt_file":"/private/receipt.json"`
	const field = `,"recovery_receipt_sha256":`
	pin := strings.Repeat("a", 64)
	value := `"` + pin + `"`
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(fields string) (Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(base+fields+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	for _, fields := range []string{"", file} {
		if c, err := load(fields); err != nil || c.RecoveryReceiptSHA256 != "" {
			t.Fatal("omitted pin", err)
		}
	}
	c, err := load(file + field + value)
	if err != nil || c.RecoveryReceiptSHA256 != pin {
		t.Fatal("valid pin", err)
	}
	if _, err := load(field + value); err == nil {
		t.Fatal("configured pin without receipt file")
	}
	for _, fields := range []string{
		field + `""`, field + "null", field + "false", field + `"abc"`, field + strings.ToUpper(value),
		field + `"` + strings.Repeat("g", 64) + `"`, strings.ToUpper(field) + value,
		field + value + field + value, field + value + field + `""`, field + "null" + field + value,
		field + value + strings.ToUpper(field) + "null", field + value + `,"recovery_receipt_sha\u003256":` + value,
	} {
		if _, err := load(file + fields); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}
