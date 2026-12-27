//go:build integration

package machines

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Only the isolated Docker drill creates this bucket. Keep readiness
// retries outside the source seed and the measured recovery interval.
func TestRecoveryDrillBucket(t *testing.T) {
	if os.Getenv("SHAPEBOX_DR_BUCKET_PROBE") != "1" {
		t.Skip("requires disposable recovery fixture")
	}
	const endpoint = "http://127.0.0.1:8333"
	const bucket = "acdr"
	access, secret := os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY"), os.Getenv("SHAPEBOX_TEST_S3_SECRET_KEY")
	if os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT") != endpoint || os.Getenv("SHAPEBOX_TEST_S3_BUCKET") != bucket || access == "" || secret == "" {
		t.Fatal("invalid recovery fixture settings")
	}
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, Source: "fixture"}, nil
	})
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	raw := s3.New(s3.Options{Region: "us-east-1", Credentials: creds, BaseEndpoint: aws.String(endpoint), UsePathStyle: true, RetryMaxAttempts: 1, HTTPClient: client, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for {
		if _, err := raw.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); err == nil {
			break
		}
		_, _ = raw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
		select {
		case <-ctx.Done():
			t.Fatal("signed bucket readiness failed")
		case <-time.After(time.Second):
		}
	}
	if _, err := raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal("signed bucket listing failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/"+bucket+"?list-type=2", nil)
	if err != nil {
		t.Fatal("invalid bucket probe")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("anonymous bucket probe unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("expected anonymous listing refusal", resp.StatusCode)
	}
}
