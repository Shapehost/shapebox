//go:build integration

package checkpointpublication_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cp "github.com/shapehost/shapebox/internal/checkpointpublication"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

func TestCheckpointContractRequiresLoopback(t *testing.T) {
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		t.Fatal("unexpected credential lookup")
		return aws.Credentials{}, nil
	})
	for _, endpoint := range []string{"https://example.invalid", "http://192.0.2.1", "https://127.0.0.1", "http://localhost"} {
		cfg := snapshotstore.Config{Bucket: "fixture", Prefix: "synthetic", Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
		if b, err := snapshotstore.NewCheckpointContract(cfg, provider); b != nil || !errors.Is(err, snapshotstore.ErrInvalid) {
			t.Errorf("accepted %q: %v", endpoint, err)
		}
	}
}

type unreadCiphertext struct {
	*bytes.Reader
	read bool
}

func (r *unreadCiphertext) Read(p []byte) (int, error) {
	r.read = true
	return r.Reader.Read(p)
}

// This uses the real integration adapter without starting a server. An
// oversized object must fail before reading a byte or requesting credentials.
func TestCheckpointContractRefusesFullProtectedChunk(t *testing.T) {
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		t.Fatal("unexpected credential lookup")
		return aws.Credentials{}, nil
	})
	cfg := snapshotstore.Config{Bucket: "fixture", Prefix: "synthetic", Region: "us-east-1",
		Endpoint: "http://127.0.0.1:1", AllowLoopbackHTTP: true}
	store, err := snapshotstore.NewCheckpointContract(cfg, provider)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key, body := cp.SyntheticProtectedChunk(t, snapshotexport.ChunkBytes)
	input := &unreadCiphertext{Reader: bytes.NewReader(body)}
	if err := store.PutIfAbsent(t.Context(), key, input, int64(len(body))); !errors.Is(err, snapshotstore.ErrInvalid) || input.read || input.Len() != len(body) {
		t.Fatalf("oversized ciphertext: %v, read=%t, unread bytes %d of %d", err, input.read, input.Len(), len(body))
	}
}

func TestCheckpointStoreContract(t *testing.T) {
	cp.WithContractBucket(t, func(endpoint, bucket string, creds aws.Credentials) {
		cfg := snapshotstore.Config{Bucket: bucket, Prefix: "synthetic", Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
		provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil })
		normal, err := snapshotstore.New(cfg, provider)
		if err != nil {
			t.Fatal(err)
		}
		defer normal.Close()
		store, err := snapshotstore.NewCheckpointContract(cfg, provider)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		id := strings.Repeat("a", 32)
		prefix := "projects/" + id + "/checkpoints/" + id + "/"
		key := prefix + "local-manifest.json"
		snapshot := "projects/" + id + "/publications/" + id + "/manifest-v1.json"
		ctx := t.Context()
		for _, tc := range []struct {
			b   snapshotpublication.Backend
			key string
		}{{normal, key}, {store, snapshot}, {store, prefix + "../local-manifest.json"}, {store, prefix + "consumed.json"}} {
			if err := tc.b.PutIfAbsent(ctx, tc.key, strings.NewReader("x"), 1); !errors.Is(err, snapshotstore.ErrInvalid) {
				t.Fatalf("cross-namespace PUT: %v", err)
			}
			if r, err := tc.b.Open(ctx, tc.key); r != nil || !errors.Is(err, snapshotstore.ErrInvalid) {
				t.Fatalf("cross-namespace GET: %v", err)
			}
		}
		chunk := prefix + "chunks/memory/0-" + strings.Repeat("0", 64)
		if err := store.PutIfAbsent(ctx, chunk, strings.NewReader("x"), 1); !errors.Is(err, snapshotstore.ErrInvalid) {
			t.Fatal("mismatched hash", err)
		}
		if r, err := store.Open(ctx, chunk); r != nil || !errors.Is(err, snapshotpublication.ErrNotFound) {
			t.Fatal("unexpected object", err)
		}
		cp.ExerciseRoundTrip(t, store)
		cp.ExerciseRoundTrip(t, store)
	})
}
