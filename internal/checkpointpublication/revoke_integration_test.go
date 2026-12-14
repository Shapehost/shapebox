//go:build integration

package checkpointpublication_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cp "github.com/shapehost/shapebox/internal/checkpointpublication"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/internal/snapshotstore"
	"github.com/shapehost/shapebox/migrations"
)

// M5-06 S0. Control-plane revocation is not an independent provider fence.
func TestNodeRevocationLeavesBucketCredentialUsable(t *testing.T) {
	cp.WithContractBucket(t, func(endpoint, bucket string, creds aws.Credentials) {
		ctx := t.Context()
		f := rolesplittest.New(t)
		if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Owner.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true);
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('source','lab','src',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); err != nil {
			t.Fatal(err)
		}
		cfg := snapshotstore.Config{Bucket: bucket, Prefix: "synthetic", Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
		backend := machines.PublicationBackend{ID: bucket, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(endpoint+"/"+bucket+"/"+cfg.Prefix))), Scope: "local"}
		s := machines.NewStore(f.Runtime)
		if _, replay, err := s.GrantPublicationCredentialHolder(ctx, "admin", "source", backend, "publisher"); err != nil || replay {
			t.Fatal("grant holder", err)
		}
		// Use a new client per write. No signed request or connection survives revocation.
		write := func(id string) {
			t.Helper()
			provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil })
			store, err := snapshotstore.NewCheckpointContract(cfg, provider)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			key := "projects/" + strings.Repeat("a", 32) + "/checkpoints/" + strings.Repeat(id, 32) + "/local-manifest.json"
			if err := store.PutIfAbsent(ctx, key, strings.NewReader("one"), 3); err != nil {
				t.Fatal("independent bucket write", err)
			}
		}
		write("b")
		if err := enrollment.NewStore(f.Runtime, nil).Revoke(ctx, "admin", "source"); err != nil {
			t.Fatal(err)
		}
		var withdrawn bool
		if err := f.Owner.QueryRowContext(ctx, `SELECT n.state='Revoked' AND n.revoked_at IS NOT NULL AND h.revoked_by='admin' AND h.revoked_at IS NOT NULL AND h.rotated_at IS NULL
 FROM nodes n JOIN snapshot_publication_credential_holders h ON h.node_id=n.id WHERE n.id='source' AND h.backend_id=$1`, bucket).Scan(&withdrawn); err != nil || !withdrawn {
			t.Fatal("expected withdrawn, unrotated holder", err)
		}
		write("c")
	})
}
