package checkpointpublication

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Isolated test backend. Never accept an existing endpoint, bucket or credential.
type checkpointMinIO struct {
	api    *s3.Client
	bucket *string
}

func (b checkpointMinIO) PutIfAbsent(ctx context.Context, key string, r io.Reader, n int64) error {
	limit, digest, err := ObjectLimit(key)
	if err != nil || n <= 0 || n > limit {
		return ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil || int64(len(raw)) != n || (digest != "" && sumBytes(raw) != digest) {
		return ErrInvalid
	}
	_, err = b.api.PutObject(ctx, &s3.PutObjectInput{Bucket: b.bucket, Key: aws.String(key),
		Body: bytes.NewReader(raw), ContentLength: aws.Int64(n), IfNoneMatch: aws.String("*")})
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode() == "PreconditionFailed" {
		return snapshotpublication.ErrConflict
	}
	return err
}

func (b checkpointMinIO) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	limit, _, err := ObjectLimit(key)
	if err != nil {
		return nil, err
	}
	got, err := b.api.GetObject(ctx, &s3.GetObjectInput{Bucket: b.bucket, Key: aws.String(key)})
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchKey" {
		return nil, snapshotpublication.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if got.ContentLength == nil || *got.ContentLength <= 0 || *got.ContentLength > limit {
		got.Body.Close()
		return nil, ErrInvalid
	}
	return got.Body, nil
}

func TestCheckpointSyntheticMinIO(t *testing.T) {
	withSyntheticMinIO(t, func(b checkpointMinIO, _ string, _ aws.Credentials) {
		key := localKey(strings.Repeat("a", 32), strings.Repeat("f", 32))
		if err := b.PutIfAbsent(t.Context(), key, strings.NewReader("one"), 3); err != nil {
			t.Fatal(err)
		}
		if err := b.PutIfAbsent(t.Context(), key, strings.NewReader("two"), 3); err != snapshotpublication.ErrConflict {
			t.Fatalf("expected conditional write conflict, got %v", err)
		}
		if raw, err := readObject(t.Context(), b, key, 3); err != nil || string(raw) != "one" {
			t.Fatalf("first object changed, err=%v", err)
		}
		exerciseRoundTrip(t, b)
		// Repeat against the same immutable objects to exercise conflict recovery.
		exerciseRoundTrip(t, b)
		exerciseLockedBucket(t, b.api)
	})
}

func withSyntheticMinIO(t *testing.T, run func(checkpointMinIO, string, aws.Credentials)) {
	t.Helper()

	bin := os.Getenv("SHAPEBOX_CHECKPOINT_MINIO_BIN")
	if bin == "" {
		t.Skip("set SHAPEBOX_CHECKPOINT_MINIO_BIN to a local MinIO executable")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("expected absolute MinIO executable path")
	}
	dir := t.TempDir()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	creds := aws.Credentials{AccessKeyID: rand.Text()[:18], SecretAccessKey: rand.Text()}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "server", "--address", addr, "--console-address", "127.0.0.1:0", filepath.Join(dir, "data"))
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "MINIO_BROWSER=off", "MINIO_UPDATE=off", "MINIO_ROOT_USER=" + creds.AccessKeyID,
		"MINIO_ROOT_PASSWORD=" + creds.SecretAccessKey}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Error(err)
		}
		timer := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
		defer timer.Stop()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ExpectContinueTimeout: time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	endpoint := "http://" + addr
	deadline := time.Now().Add(20 * time.Second)
	// The health endpoint can return 200 while S3 still answers 503.
	// Wait for the anonymous request to be denied by the S3 service itself.
	for {
		resp, err := client.Get(endpoint + "/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusForbidden {
				break
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("anonymous root GET returned %d", resp.StatusCode)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("MinIO readiness timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	api := s3.New(s3.Options{Region: "us-east-1", Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil }),
		BaseEndpoint: aws.String(endpoint), UsePathStyle: true, HTTPClient: client, RetryMaxAttempts: 1})
	b := checkpointMinIO{api, aws.String("synthetic-checkpoint")}
	if _, err := api.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: b.bucket}); err != nil {
		t.Fatal(err)
	}
	run(b, endpoint, creds)
}
