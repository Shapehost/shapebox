//go:build artifactscale

package cprecovery_test

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// publicationconfig imports machines, which itself imports cprecovery.
func TestArtifactVerificationScale(t *testing.T) {
	cprecovery.RunArtifactVerificationScale(t, scaleBackend)
}

func scaleBackend(t *testing.T, endpoint, bucket, prefix, credentials string) cprecovery.ScaleBackend {
	t.Helper()
	file := publicationconfig.File{
		Destination: publicationconfig.Destination{
			Version: 1, ID: "ops18-store", Scope: "local", Endpoint: endpoint,
			Bucket: bucket, Prefix: prefix, Region: "us-east-1",
			AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1",
		},
		CredentialsFile: credentials,
	}
	raw, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := file.Destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	return cprecovery.ScaleBackend{
		Config:   raw,
		Identity: cprecovery.BackendKey{ID: identity.ID, ConfigSHA256: identity.ConfigSHA256},
		Open: func(path string, maxConnections int) (*snapshotstore.Store, error) {
			_, store, err := publicationconfig.LoadWith(path, publicationconfig.LoadOptions{MaxConnections: maxConnections})
			return store, err
		},
	}
}
