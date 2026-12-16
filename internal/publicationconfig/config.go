// Package publicationconfig loads an explicit, protected node storage destination.
// Credentials are separate from destination identity and never enter commands.
package publicationconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

type Destination struct {
	Version           int    `json:"version"`
	ID                string `json:"id"`
	Scope             string `json:"scope"`
	Endpoint          string `json:"endpoint"`
	Bucket            string `json:"bucket"`
	Prefix            string `json:"prefix"`
	Region            string `json:"region"`
	AllowLoopbackHTTP bool   `json:"allow_loopback_http"`
	Contract          string `json:"contract"`
}

// CAFile optionally pins the HTTPS trust anchors for the destination. Like
// credentials, it is trust material rather than destination identity: rotating a
// CA bundle preserves the canonical destination digest. It is refused for
// plaintext loopback destinations and replaces, never extends, system roots.
//
// Role optionally names the credential role ("publisher" or "collector",
// SNP-06/SNP-13 S2, docs/design/publication-credential-holders.md §3.1). It
// sits outside Destination, so it does not change the destination identity.
// It is evidence for the control plane, never a grant. Files are decoded
// strictly, so a binary older than this field refuses a file that sets it:
// upgrade control-plane-recovery and the node agent before setting it.
type File struct {
	Destination     Destination `json:"destination"`
	CredentialsFile string      `json:"credentials_file"`
	CAFile          string      `json:"ca_file,omitempty"`
	Role            string      `json:"role,omitempty"`
	// ReportAccessKeyIDSHA256 opts a named role into collection reporting.
	// Enable only after upgrading strict configuration readers and the control plane.
	ReportAccessKeyIDSHA256 bool `json:"report_access_key_id_sha256,omitempty"`
	// ManagedCASHA256 binds only the generated systemd CA credential.
	ManagedCASHA256 string `json:"managed_ca_sha256,omitempty"`
}
type credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid publication configuration")
	}
	return nil
}
func (d Destination) Identity() (machines.PublicationBackend, error) {
	if d.Version != 1 || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`).MatchString(d.ID) || (d.Scope != "local" && d.Scope != "independent_unqualified") || d.Contract != "s3-conditional-sha256-v1" || (d.AllowLoopbackHTTP && d.Scope != "local") {
		return machines.PublicationBackend{}, errors.New("invalid publication destination identity")
	}
	raw, _ := json.Marshal(d)
	sum := sha256.Sum256(raw)
	return machines.PublicationBackend{ID: d.ID, ConfigSHA256: hex.EncodeToString(sum[:]), Scope: d.Scope, Enabled: true}, nil
}

var errUnavailable = errors.New("protected publication backend configuration unavailable")

func storeConfig(d Destination) snapshotstore.Config {
	return snapshotstore.Config{Bucket: d.Bucket, Prefix: d.Prefix, Region: d.Region, Endpoint: d.Endpoint, AllowLoopbackHTTP: d.AllowLoopbackHTTP, RequestTimeout: 30 * time.Second}
}

// validCAFile checks only path policy. The bundle is read by Load, not by identity
// validation, so a missing CA cannot block historical receipt cleanup.
func validCAFile(f File, backend string) bool {
	if f.CAFile == "" {
		return f.ManagedCASHA256 == ""
	}
	if !strings.HasPrefix(f.Destination.Endpoint, "https://") {
		return false
	}
	// ParseFile has no backend path. readDestination subsequently binds all
	// three names to the same fixed systemd credential directory.
	if serviceNamespace(f.CredentialsFile) || serviceNamespace(f.CAFile) || serviceNamespace(backend) {
		digest, err := hex.DecodeString(f.ManagedCASHA256)
		return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == f.ManagedCASHA256 &&
			f.CredentialsFile == servicecredentials.PublicationCredentialsPath &&
			f.CAFile == servicecredentials.PublicationCAPath &&
			(backend == "" || backend == servicecredentials.PublicationBackendPath)
	}
	return f.ManagedCASHA256 == "" && filepath.IsAbs(f.CAFile) && filepath.Clean(f.CAFile) == f.CAFile && f.CAFile != f.CredentialsFile && f.CAFile != backend
}

// readDestination validates configuration without opening the credential file or
// contacting the destination. Cleanup of durable results needs only identity.
func readDestination(path string) (File, machines.PublicationBackend, error) {
	raw, err := readConfiguration(path, true)
	if err != nil {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	f, identity, err := ParseFile(raw)
	if err != nil || !validCredentialPair(path, f.CredentialsFile) || !validCAFile(f, path) {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	return f, identity, nil
}

// UnmarshalJSON checks the original field names even when File is embedded
// in a service installation plan. Re-encoding the decoded source before
// checking the option would erase duplicates, null and case aliases.
func (f *File) UnmarshalJSON(raw []byte) error {
	type plainFile File
	var parsed plainFile
	if strict(raw, &parsed) != nil || !validReportOption(raw) ||
		((parsed.Role != "" || parsed.ReportAccessKeyIDSHA256) && !machines.ValidPublicationCredentialRole(parsed.Role)) {
		return errUnavailable
	}
	*f = File(parsed)
	return nil
}

// Only the opt-in needs stricter treatment than legacy fields. encoding/json
// folds case, merges duplicates and silently accepts null for a bool.
func validReportOption(raw []byte) bool {
	const field = "report_access_key_id_sha256"
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	seen := false
	var value json.RawMessage
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		end := d.InputOffset()
		if err != nil || !ok || d.Decode(&value) != nil {
			return false
		}
		if strings.EqualFold(name, field) {
			// Require the literal field name, including for escaped aliases.
			if seen || !bytes.HasSuffix(raw[:end], []byte(`"`+field+`"`)) ||
				(string(value) != "true" && string(value) != "false") {
				return false
			}
			seen = true
		}
	}
	return true
}

// ParseFile validates bounded backend bytes without reading credentials or making network requests.
func ParseFile(raw []byte) (File, machines.PublicationBackend, error) {
	var f File
	if len(raw) == 0 || len(raw) > 16384 || f.UnmarshalJSON(raw) != nil {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	identity, err := f.Destination.Identity()
	if err != nil || !filepath.IsAbs(f.CredentialsFile) || filepath.Clean(f.CredentialsFile) != f.CredentialsFile || !validCAFile(f, "") {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, errors.New("identity validation cannot retrieve credentials")
	})
	probe, err := snapshotstore.New(storeConfig(f.Destination), provider)
	if err != nil {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	probe.Close()
	return f, identity, nil
}

// ReadIdentity validates the protected destination without requiring credentials.
func ReadIdentity(path string) (machines.PublicationBackend, error) {
	_, identity, err := readDestination(path)
	return identity, err
}

// ReadIdentityAndRole is ReadIdentity that also returns the optional
// credential role the file names ("" for none).
func ReadIdentityAndRole(path string) (machines.PublicationBackend, string, error) {
	f, identity, err := readDestination(path)
	return identity, f.Role, err
}

// ReadCollectionSettings binds the protected backend at startup without
// opening credentials. A nil reader preserves the original polling protocol.
// When enabled, observe the current key ID on each poll so credential rotation
// is visible. Changing backend settings requires restarting the agent.
func ReadCollectionSettings(path string) (machines.PublicationBackend, string, func() (string, error), error) {
	f, identity, err := readDestination(path)
	if err != nil || !f.ReportAccessKeyIDSHA256 {
		return identity, f.Role, nil, err
	}
	read := func() (string, error) {
		current, actual, err := readDestination(path)
		if err != nil || actual != identity || current != f {
			return "", errUnavailable
		}
		secret, err := readCredentials(current)
		if err != nil {
			return "", errUnavailable
		}
		sum := sha256.Sum256([]byte(secret.AccessKeyID))
		return hex.EncodeToString(sum[:]), nil
	}
	return identity, f.Role, read, nil
}

func readCredentials(f File) (credentials, error) {
	raw, err := readConfiguration(f.CredentialsFile, false)
	if err != nil {
		return credentials{}, errUnavailable
	}
	return parseCredentials(raw)
}

func Load(path string) (machines.PublicationBackend, *snapshotstore.Store, error) {
	return LoadWith(path, LoadOptions{})
}

// LoadOptions tunes the client, never the destination identity.
type LoadOptions struct {
	// MaxConnections is snapshotstore.Config.MaxConns (0: the default 2).
	MaxConnections int
}

// LoadWith is Load with client options.
func LoadWith(path string, o LoadOptions) (machines.PublicationBackend, *snapshotstore.Store, error) {
	fail := func() (machines.PublicationBackend, *snapshotstore.Store, error) {
		return machines.PublicationBackend{}, nil, errUnavailable
	}
	f, identity, e := readDestination(path)
	if e != nil {
		return fail()
	}
	secret, e := readCredentials(f)
	if e != nil {
		return fail()
	}
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: secret.AccessKeyID, SecretAccessKey: secret.SecretAccessKey, SessionToken: secret.SessionToken, Source: "protected-publication-file"}, nil
	})
	c := storeConfig(f.Destination)
	c.MaxConns = o.MaxConnections
	if f.CAFile != "" {
		if f.CAFile == servicecredentials.PublicationCAPath {
			c.RootCAPEM, e = servicecredentials.ReadPublicationCA()
			if e != nil || !matchesManagedCA(c.RootCAPEM, f.ManagedCASHA256) {
				return fail()
			}
		} else {
			c.RootCAPEM, e = config.ReadSecret(f.CAFile)
		}
		if e != nil || len(c.RootCAPEM) == 0 {
			return fail()
		}
	}
	store, e := snapshotstore.New(c, provider)
	if e != nil {
		return fail()
	}
	return identity, store, nil
}

// ValidateCredentials checks only syntax and bounds; it does not authenticate to storage.
func ValidateCredentials(raw []byte) error {
	_, err := parseCredentials(raw)
	return err
}
func parseCredentials(raw []byte) (credentials, error) {
	var s credentials
	if len(raw) == 0 || len(raw) > 16384 || strict(raw, &s) != nil || len(s.AccessKeyID) < 1 || len(s.AccessKeyID) > 256 || len(s.SecretAccessKey) < 1 || len(s.SecretAccessKey) > 4096 || len(s.SessionToken) > 16384 {
		return credentials{}, errUnavailable
	}
	return s, nil
}
func serviceNamespace(path string) bool {
	return path == "/run/credentials" || strings.HasPrefix(path, "/run/credentials/")
}
func validCredentialPair(backend, secret string) bool {
	if serviceNamespace(backend) || serviceNamespace(secret) {
		return backend == servicecredentials.PublicationBackendPath && secret == servicecredentials.PublicationCredentialsPath
	}
	return backend != secret
}
func readConfiguration(path string, backend bool) ([]byte, error) {
	if serviceNamespace(path) {
		want := servicecredentials.PublicationCredentialsPath
		if backend {
			want = servicecredentials.PublicationBackendPath
		}
		if path != want {
			return nil, errUnavailable
		}
		return servicecredentials.Read(path)
	}
	return config.ReadSecret(path)
}

func matchesManagedCA(raw []byte, digest string) bool {
	sum := sha256.Sum256(raw)
	return len(raw) > 0 && hex.EncodeToString(sum[:]) == digest
}
