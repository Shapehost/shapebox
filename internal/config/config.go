// Package config loads strict control-plane settings and protected local secrets.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

type Config struct {
	OIDC *OIDCConfig `json:"oidc,omitempty"`
	// AuthenticationPolicy is the optional MFA/step-up policy (INS-02);
	// nil keeps authentication unchanged.
	AuthenticationPolicy     *AuthenticationPolicyConfig `json:"authentication_policy,omitempty"`
	Preview                  *PreviewConfig              `json:"preview,omitempty"`
	Metrics                  *MetricsConfig              `json:"metrics,omitempty"`
	Streams                  *StreamSharesConfig         `json:"stream_shares,omitempty"`
	Limits                   *RequestLimitsConfig        `json:"request_limits,omitempty"`
	PublicationBackendID     string                      `json:"publication_backend_id,omitempty"`
	PublicationBackendSHA256 string                      `json:"publication_backend_sha256,omitempty"`
	PublicationBackendScope  string                      `json:"publication_backend_scope,omitempty"`
	// PublicationRetentionGraceSeconds delays remote collection after a tombstone.
	// Zero selects the default; explicit values must stay within store bounds.
	PublicationRetentionGraceSeconds int64 `json:"publication_retention_grace_seconds,omitempty"`
	// PublicationCollectorHolders is the collector holder mode (SNP-06/SNP-13
	// S3, docs/design/publication-credential-holders.md §3.2): "off" (the
	// default, also selected by "") records holders and reports but changes
	// no selection; "enforce" hands out, keeps and reassigns collection only
	// to an eligible collector holder and never falls back to another node.
	PublicationCollectorHolders string `json:"publication_collector_holders,omitempty"`
	// CheckpointSuspendAbort enables the project-writer abort of a suspend
	// that failed after its durable intent (CKP-105 follow-up S4,
	// docs/design/checkpoint-post-pause-recovery.md §10.6). Off by default:
	// the helper's abort relies on Firecracker serving one API request at a
	// time, which the S0(a) real-Firecracker test must first pin in a lab
	// window. While off, no abort is admitted and no abort grant is signed.
	CheckpointSuspendAbort bool `json:"checkpoint_suspend_abort,omitempty"`
	// ExecJobMaxRuntimeSeconds caps the max_runtime_ms a long-running guest
	// exec job may request. Zero selects one hour; explicit values must lie in
	// 60..21600 (the guest protocol ceiling is six hours).
	ExecJobMaxRuntimeSeconds int64 `json:"exec_job_max_runtime_seconds,omitempty"`
	// SessionRecordRetentionSeconds is how long an ended terminal, desktop,
	// file-transfer or preview record is kept before it is pruned into a
	// tombstone (BRW-05, docs/session-record-retention.md). Zero selects 30
	// days; explicit values must lie in 86400..31536000 (one day to one year).
	SessionRecordRetentionSeconds int64 `json:"session_record_retention_seconds,omitempty"`
	// CheckpointDamage holds the CKP-10 damaged-checkpoint periods
	// (docs/design/checkpoint-damaged-recovery.md §6 Q4; owner decisions of
	// 2026-12-05 and 2026-12-06). Omitted fields keep the decided defaults:
	// 7 days before an operator disposal, a 30-day forensic hold, 15-minute
	// disposal plans, records kept at least one year, and a read failure
	// persistent after 3 diagnoses 10 minutes apart. The control plane
	// refuses to start with a value outside the bounds documented in
	// docs/operator/checkpoint-damage.md.
	CheckpointDamage        *CheckpointDamageConfig `json:"checkpoint_damage,omitempty"`
	ExecutionSigningKeyFile string                  `json:"execution_signing_key_file,omitempty"`
	// AuditHeadLockTimeoutMS bounds how long an audited action waits for the
	// audit chain head (SEC-07, docs/design/audit-log.md §4.1). On timeout
	// the action fails with a retryable 503 and rolls back. Zero (the
	// default) sets no timeout: the wait is bounded only by the request
	// deadline. The design proposes 2000, but the value belongs to the open
	// fail-closed question Q11, so there is no default. Explicit values must
	// lie in 100..60000.
	AuditHeadLockTimeoutMS int64 `json:"audit_head_lock_timeout_ms,omitempty"`
	// OutboxAlertTableBytes is the outbox_events size above which
	// ShapeboxOutboxTableLarge fires (OPS-12 O2,
	// docs/design/outbox-retention.md §4.2). Zero (the default) sets no
	// threshold and the alert stays off: the right size depends on the
	// installation (design Q5). Explicit values must lie in 1 MiB..64 TiB.
	OutboxAlertTableBytes int64 `json:"outbox_alert_table_bytes,omitempty"`
	// Zero disables pruning. This window only applies to superseded
	// machine.runtime_observed events in the transactional outbox.
	OutboxRuntimeObservationRetentionSeconds int64 `json:"outbox_runtime_observation_retention_seconds,omitempty"`
	// ExecutionRetiredPublicKeys are verification-only Ed25519 public keys
	// (base64url, unpadded) of execution signing keys replaced by a scheduled
	// rotation. They re-verify CP-retained grant records only.
	ExecutionRetiredPublicKeys []string `json:"execution_retired_public_keys,omitempty"`
	Listen                     string   `json:"listen"`
	ExternalOrigin             string   `json:"external_origin"`
	DatabaseURLFile            string   `json:"database_url_file"`
	// DatabaseRuntimeRole and MigrationDatabaseURLFile turn on the database
	// role split (SEC-07, docs/operator/audit.md#database-role-split). Both
	// or neither. With the split, database_url_file logs in as
	// DatabaseRuntimeRole, which may only append audit events; the control
	// plane does not migrate, and refuses to start unless the schema is
	// current and the role is safe. MigrationDatabaseURLFile holds the owner
	// (migration) role's URL for `shapebox db migrate` and
	// `control-plane-recovery restore`; it must be owned by another account,
	// and the control plane refuses to start if it can read it.
	DatabaseRuntimeRole      string `json:"database_runtime_role,omitempty"`
	MigrationDatabaseURLFile string `json:"migration_database_url_file,omitempty"`
	TLSCertFile              string `json:"tls_cert_file"`
	TLSKeyFile               string `json:"tls_key_file"`
	DevLoopback              bool   `json:"dev_loopback"`
	NodeCACertFile           string `json:"node_ca_cert_file"`
	NodeCAKeyFile            string `json:"node_ca_key_file"`
	// NodeCAVerifyCertFiles are verify-only node CA certificates (OPS-05 K2,
	// docs/design/authority-key-rotation.md §2.3): node client certificates
	// may chain to them, but the control plane never signs with them and
	// holds no key for them. node_ca_cert_file stays the only issuer. At most
	// one entry, because two live predecessors would mean a rotation started
	// before the last one finished. Empty (the default) keeps one trusted CA.
	NodeCAVerifyCertFiles []string `json:"node_ca_verify_cert_files,omitempty"`
	// RecoveryReceiptFile marks an installation created by a control-plane
	// restore. Startup refuses unless the protected receipt is complete and
	// matches the database, configuration and loaded authority keys.
	RecoveryReceiptFile string `json:"recovery_receipt_file,omitempty"`
	// RecoveryReceiptSHA256 optionally pins the exact protected file bytes.
	// Provision independently after a successful restore, before startup.
	RecoveryReceiptSHA256 string `json:"recovery_receipt_sha256,omitempty"`
	// TrustedProxyCIDRs lists the reverse proxies allowed to set
	// X-Forwarded-For (see TrustedProxies). Empty trusts no proxy.
	TrustedProxyCIDRs []string `json:"trusted_proxies,omitempty"`
}

// Bounds of an explicit outbox_alert_table_bytes.
const (
	MinOutboxAlertTableBytes int64 = 1 << 20
	MaxOutboxAlertTableBytes int64 = 1 << 46
)

func Load(path string) (Config, error) {
	var c Config
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return c, err
	}
	if len(data) > 65536 {
		return c, errors.New("configuration exceeds limit")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return c, errors.New("configuration has trailing data")
	}
	if err := checkReceiptPinField(data, c.RecoveryReceiptSHA256); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// Inspect top-level names in the same bounded configuration buffer. The
// legacy decoder folds case, merges duplicates and accepts null for strings.
// None may turn an explicit pin into an unpinned startup.
func checkReceiptPinField(data []byte, pin string) error {
	const field = "recovery_receipt_sha256"
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return errors.New("configuration must be an object")
	}
	seen := false
	var value json.RawMessage
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || d.Decode(&value) != nil {
			return errors.New("invalid configuration field")
		}
		if strings.EqualFold(name, field) {
			if seen || name != field || pin == "" {
				return errors.New("recovery_receipt_sha256 must appear once with a nonempty value when provided")
			}
			seen = true
		}
	}
	return nil
}

func (c Config) Validate() error {
	if e := c.validateOIDC(); e != nil {
		return e
	}
	if e := c.validateAuthenticationPolicy(); e != nil {
		return e
	}
	if e := c.validatePreview(); e != nil {
		return e
	}
	if e := c.validateMetrics(); e != nil {
		return e
	}
	if e := c.validateStreams(); e != nil {
		return e
	}
	if e := c.validateLimits(); e != nil {
		return e
	}
	if c.RecoveryReceiptSHA256 != "" && (c.RecoveryReceiptFile == "" || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(c.RecoveryReceiptSHA256)) {
		return errors.New("recovery_receipt_sha256 requires recovery_receipt_file and 64 lowercase hexadecimal digits")
	}
	if c.RecoveryReceiptFile != "" {
		if !filepath.IsAbs(c.RecoveryReceiptFile) || filepath.Clean(c.RecoveryReceiptFile) != c.RecoveryReceiptFile {
			return errors.New("recovery_receipt_file must be a clean absolute path")
		}
		for _, other := range []string{c.DatabaseURLFile, c.TLSCertFile, c.TLSKeyFile, c.NodeCACertFile, c.NodeCAKeyFile, c.ExecutionSigningKeyFile} {
			if other == c.RecoveryReceiptFile {
				return errors.New("recovery_receipt_file must be separate from other installation files")
			}
		}
	}
	if c.PublicationBackendID != "" || c.PublicationBackendSHA256 != "" || c.PublicationBackendScope != "" {
		if c.ExecutionSigningKeyFile == "" || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`).MatchString(c.PublicationBackendID) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(c.PublicationBackendSHA256) || (c.PublicationBackendScope != "local" && c.PublicationBackendScope != "independent_unqualified") {
			return errors.New("publication requires explicit backend identity and execution signing")
		}
	}
	if c.PublicationRetentionGraceSeconds != 0 && (c.PublicationRetentionGraceSeconds < 3600 || c.PublicationRetentionGraceSeconds > 365*24*3600) {
		return errors.New("publication retention grace must be between one hour and one year")
	}
	if c.PublicationCollectorHolders != "" && c.PublicationCollectorHolders != "off" && c.PublicationCollectorHolders != "enforce" {
		return errors.New(`publication collector holders must be "off" or "enforce"`)
	}
	if c.AuditHeadLockTimeoutMS != 0 && (c.AuditHeadLockTimeoutMS < 100 || c.AuditHeadLockTimeoutMS > 60000) {
		return errors.New("audit head lock timeout must be between 100 and 60000 ms")
	}
	if seconds := c.OutboxRuntimeObservationRetentionSeconds; seconds != 0 && (seconds < 3600 || seconds > 365*86400) {
		return errors.New("outbox runtime observation retention must be zero or between one hour and 365 days in seconds")
	}
	if c.OutboxAlertTableBytes != 0 && (c.OutboxAlertTableBytes < MinOutboxAlertTableBytes || c.OutboxAlertTableBytes > MaxOutboxAlertTableBytes) {
		return errors.New("outbox alert table bytes must be between 1 MiB and 64 TiB")
	}
	if c.ExecJobMaxRuntimeSeconds != 0 && (c.ExecJobMaxRuntimeSeconds < 60 || c.ExecJobMaxRuntimeSeconds > 21600) {
		return errors.New("exec job maximum runtime must be between 60 and 21600 seconds")
	}
	if c.SessionRecordRetentionSeconds != 0 && (c.SessionRecordRetentionSeconds < 86400 || c.SessionRecordRetentionSeconds > 365*86400) {
		return errors.New("session record retention must be between 86400 and 31536000 seconds")
	}
	if d := c.CheckpointDamage; d != nil && (d.OperatorDisposalMinAgeSeconds < 0 || d.ForensicHoldSeconds < 0 || d.OperatorPlanExpirySeconds < 0 || d.RecordRetentionSeconds < 0 || d.D5Diagnoses < 0 || d.D5SpacingSeconds < 0) {
		return errors.New("checkpoint damage periods must not be negative")
	}

	if len(c.ExecutionRetiredPublicKeys) > 0 {
		if c.ExecutionSigningKeyFile == "" || len(c.ExecutionRetiredPublicKeys) > 4 {
			return errors.New("retired execution keys require execution signing and at most four entries")
		}
		seen := map[string]bool{}
		for _, key := range c.ExecutionRetiredPublicKeys {
			if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(key) || seen[key] {
				return errors.New("retired execution keys must be distinct unpadded base64url Ed25519 public keys")
			}
			seen[key] = true
		}
	}
	if c.ExecutionSigningKeyFile != "" && (c.DevLoopback || c.NodeCACertFile == "" || c.NodeCAKeyFile == "" || !filepath.IsAbs(c.ExecutionSigningKeyFile) || filepath.Clean(c.ExecutionSigningKeyFile) != c.ExecutionSigningKeyFile || c.ExecutionSigningKeyFile == c.NodeCAKeyFile) {
		return errors.New("execution signing requires TLS node enrollment and a separate protected absolute key path")
	}

	if c.NodeCACertFile != "" || c.NodeCAKeyFile != "" {
		if c.DevLoopback || !filepath.IsAbs(c.NodeCACertFile) || !filepath.IsAbs(c.NodeCAKeyFile) {
			return errors.New("node enrollment requires TLS and both absolute issuer paths")
		}
	}
	if len(c.NodeCAVerifyCertFiles) > 0 {
		if c.NodeCACertFile == "" || len(c.NodeCAVerifyCertFiles) > 1 {
			return errors.New("verify-only node CAs require a node issuer and at most one entry")
		}
		for _, p := range c.NodeCAVerifyCertFiles {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return errors.New("verify-only node CA paths must be clean absolute paths")
			}
			for _, other := range []string{c.DatabaseURLFile, c.TLSCertFile, c.TLSKeyFile, c.NodeCACertFile, c.NodeCAKeyFile, c.ExecutionSigningKeyFile, c.RecoveryReceiptFile} {
				if other == p {
					return errors.New("verify-only node CA paths must be separate from other installation files")
				}
			}
		}
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || port == "" {
		return errors.New("listen must be host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("invalid listen port")
	}
	origin, err := url.Parse(c.ExternalOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.ForceQuery || origin.Opaque != "" || origin.Fragment != "" || origin.Path != "" {
		return errors.New("external_origin must be an absolute origin without path")
	}
	if strings.HasSuffix(origin.Host, ":") {
		return errors.New("empty origin port")
	}
	if port := origin.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("invalid origin port")
		}
	}
	if origin.Hostname() == "" {
		return errors.New("empty origin host")
	}
	if !filepath.IsAbs(c.DatabaseURLFile) {
		return errors.New("database_url_file must be absolute")
	}
	if e := c.validateRoleSplit(); e != nil {
		return e
	}
	if c.DevLoopback {
		ip := net.ParseIP(host)
		remote := net.ParseIP(origin.Hostname())
		if ip == nil || !ip.IsLoopback() || remote == nil || !remote.IsLoopback() || origin.Scheme != "http" || c.TLSCertFile != "" || c.TLSKeyFile != "" {
			return errors.New("dev_loopback requires literal loopback HTTP and no TLS files")
		}
	} else {
		if origin.Scheme != "https" || !filepath.IsAbs(c.TLSCertFile) || !filepath.IsAbs(c.TLSKeyFile) {
			return errors.New("TLS files and HTTPS origin required")
		}
	}
	return nil
}

// RoleSplit reports whether the database role split is configured.
func (c Config) RoleSplit() bool { return c.DatabaseRuntimeRole != "" }

var runtimeRoleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (c Config) validateRoleSplit() error {
	if c.DatabaseRuntimeRole == "" && c.MigrationDatabaseURLFile == "" {
		return nil
	}
	if c.DatabaseRuntimeRole == "" || c.MigrationDatabaseURLFile == "" {
		return errors.New("database_runtime_role and migration_database_url_file must be set together")
	}
	if !runtimeRoleName.MatchString(c.DatabaseRuntimeRole) {
		return errors.New("database_runtime_role must be a lower-case unquoted PostgreSQL identifier")
	}
	if !filepath.IsAbs(c.MigrationDatabaseURLFile) || filepath.Clean(c.MigrationDatabaseURLFile) != c.MigrationDatabaseURLFile {
		return errors.New("migration_database_url_file must be a clean absolute path")
	}
	for _, other := range []string{c.DatabaseURLFile, c.TLSCertFile, c.TLSKeyFile, c.NodeCACertFile, c.NodeCAKeyFile, c.ExecutionSigningKeyFile, c.RecoveryReceiptFile} {
		if other == c.MigrationDatabaseURLFile {
			return errors.New("migration_database_url_file must be separate from other installation files")
		}
	}
	return nil
}

// ReadSecret rejects symlinks, foreign owners and any group/other access.
// The lstat/open/fstat identity check rejects replacement races before reading.
func ReadSecret(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("secret path must be absolute")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("secret must be a private regular file")
	}
	owner, ok := before.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("secret must be owned by effective user")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("invalid secret descriptor")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	afterOwner, owned := after.Sys().(*syscall.Stat_t)
	if !after.Mode().IsRegular() || !owned || afterOwner.Uid != uint32(os.Geteuid()) || !os.SameFile(before, after) || after.Mode().Perm()&0077 != 0 {
		return nil, errors.New("secret changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > 16384 {
		return nil, fmt.Errorf("secret size outside bounds")
	}
	return data, nil
}

// CheckpointDamageConfig is the CKP-10 damaged-checkpoint periods in seconds
// (internal/checkpoint.DamagePolicy holds the defaults and bounds). Zero
// selects the default.
type CheckpointDamageConfig struct {
	OperatorDisposalMinAgeSeconds int64 `json:"operator_disposal_min_age_seconds,omitempty"`
	ForensicHoldSeconds           int64 `json:"forensic_hold_seconds,omitempty"`
	OperatorPlanExpirySeconds     int64 `json:"operator_plan_expiry_seconds,omitempty"`
	RecordRetentionSeconds        int64 `json:"record_retention_seconds,omitempty"`
	D5Diagnoses                   int   `json:"d5_diagnoses,omitempty"`
	D5SpacingSeconds              int64 `json:"d5_spacing_seconds,omitempty"`
}

// listenerPort compares bind ports by value even when an operator writes
// leading zeros or a plus sign. Zero denotes an invalid listener.
func listenerPort(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
