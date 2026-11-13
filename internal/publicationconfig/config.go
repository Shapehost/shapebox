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
	"io"
	"path/filepath"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/snapshotstore"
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
type File struct {
	Destination     Destination `json:"destination"`
	CredentialsFile string      `json:"credentials_file"`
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

// readDestination validates configuration without opening the credential file or
// contacting the destination. Cleanup of durable results needs only identity.
func readDestination(path string) (File, machines.PublicationBackend, error) {
	raw, err := config.ReadSecret(path)
	var f File
	if err != nil || strict(raw, &f) != nil {
		return File{}, machines.PublicationBackend{}, errUnavailable
	}
	identity, err := f.Destination.Identity()
	if err != nil || !filepath.IsAbs(f.CredentialsFile) || filepath.Clean(f.CredentialsFile) != f.CredentialsFile || f.CredentialsFile == path {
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

func Load(path string) (machines.PublicationBackend, *snapshotstore.Store, error) {
	fail := func() (machines.PublicationBackend, *snapshotstore.Store, error) {
		return machines.PublicationBackend{}, nil, errUnavailable
	}
	f, identity, e := readDestination(path)
	if e != nil {
		return fail()
	}
	raw, e := config.ReadSecret(f.CredentialsFile)
	if e != nil {
		return fail()
	}
	var secret credentials
	if strict(raw, &secret) != nil {
		return fail()
	}
	if len(secret.AccessKeyID) < 1 || len(secret.AccessKeyID) > 256 || len(secret.SecretAccessKey) < 1 || len(secret.SecretAccessKey) > 4096 || len(secret.SessionToken) > 16384 {
		return fail()
	}
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: secret.AccessKeyID, SecretAccessKey: secret.SecretAccessKey, SessionToken: secret.SessionToken, Source: "protected-publication-file"}, nil
	})
	store, e := snapshotstore.New(storeConfig(f.Destination), provider)
	if e != nil {
		return fail()
	}
	return identity, store, nil
}
