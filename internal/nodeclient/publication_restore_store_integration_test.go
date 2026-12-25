//go:build integration && linux

package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// The hosted restore runner owns and removes the entire loopback store.
// Each case creates only new objects under a fresh prefix. The worker uses
// the production S3 reader, with simulated control-plane and helper replies.
func TestPublicationRestoreOnDisposableS3(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_DISKS") != "1" {
		t.Skip("requires disposable loopback recovery bucket")
	}
	endpoint, bucket := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT"), os.Getenv("SHAPEBOX_TEST_S3_BUCKET")
	access, secret := os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY"), os.Getenv("SHAPEBOX_TEST_S3_SECRET_KEY")
	if !regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}$`).MatchString(endpoint) ||
		!regexp.MustCompile(`^sb-dr-[0-9a-f]{16}$`).MatchString(bucket) || access == "" || secret == "" {
		t.Fatal("expected hosted recovery fixture")
	}
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret}, nil
	})
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		for _, class := range []PublicationRestoreFailureClass{PublicationRestoreStoreMissing, PublicationRestoreIntegrityMismatch, "control"} {
			t.Run(fmt.Sprintf("v%d/%s", version, class), func(t *testing.T) {
				ctx := t.Context()
				cfg := snapshotstore.Config{Bucket: bucket, Prefix: "restore-" + rand.Text(), Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
				command, fixture := publicationRestoreFixture(t, version == snapshotexport.VersionV2)
				spec := command.PublicationRestore.SourceSpec()
				engine, err := snapshotpublication.New(fixture)
				if err != nil {
					t.Fatal(err)
				}
				source := command.PublicationRestore
				publication, err := engine.LookupVersioned(ctx, spec, source.PublicationID, version)
				if err != nil || publication.ManifestSHA256 != source.PublicationManifestSHA256 {
					t.Fatal("unexpected manifest", err)
				}
				encoding, digest := "raw", spec.Data.SHA256
				if publication.V2 != nil {
					extent := publication.V2.Data.Extents[0]
					encoding, digest = extent.Encoding, extent.StoredSHA256
				}
				dataKey := "projects/" + spec.ProjectID + "/chunks/" + encoding + "/" + digest
				if len(fixture.objects) != 3 || publicationHash(fixture.objects[dataKey]) != digest {
					t.Fatal("expected two distinct chunks and a manifest")
				}
				stageRestorePair(t, cfg, creds, fixture, dataKey, class)
				clear(fixture.objects)

				store, err := snapshotstore.New(cfg, creds)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				if class == PublicationRestoreStoreMissing {
					// The store requires both HTTP 404 and the S3 NoSuchKey code.
					body, err := store.Open(ctx, dataKey)
					if body != nil {
						body.Close()
					}
					if !errors.Is(err, snapshotpublication.ErrNotFound) {
						t.Fatal("expected authenticated missing data chunk", err)
					}
				}
				c, h := newPublicationRestorePairHarness(t, store, command)
				h.cp = true
				id := command.OperationID
				if class == "control" {
					if err := c.ReconcilePublicationRestores(ctx); err != nil {
						t.Fatal(err)
					}
					pair := h.sealed[id]
					if ready, err := c.publicationRestorePrepared(command); err != nil || !ready || h.seals[id] != 1 || len(h.reports) != 0 ||
						len(pair) != 8 || publicationHash(pair[:4]) != spec.Root.SHA256 || publicationHash(pair[4:]) != spec.Data.SHA256 {
						t.Fatal("expected one verified pair", err)
					}
					return
				}
				seen := map[string]bool{}
				for attempt := 1; attempt <= machines.PublicationRestoreTerminalAttempts; attempt++ {
					failures := h.passUntilImport(c, id)
					if len(failures) != 1 || failures[0].Class != class || failures[0].Counted != attempt ||
						failures[0].Terminal != (attempt == machines.PublicationRestoreTerminalAttempts) || len(h.reports) != attempt {
						t.Fatalf("attempt %d: %+v", attempt, failures)
					}
					report := h.reports[attempt-1]
					if seen[report.AttemptID] || report.Class != string(class) || report.OperationID != id ||
						h.seals[id] != 0 || string(h.written[id]) != "root\x00\x00\x00\x00" {
						t.Fatal("expected distinct failure with only root in scratch")
					}
					seen[report.AttemptID] = true
				}
				// The synthetic controller refuses drain. The abort must be
				// journaled before that refusal, without a sixth import.
				opens := h.opens.Load()
				h.advance(publicationRestoreBackoffMax)
				failures := publicationRestoreFailuresOf(c.ReconcilePublicationRestores(ctx))
				state, found, err := c.readPublicationRestore(command)
				if err != nil || !found || state.Abort == nil || state.Prepared != nil || h.drains.Load() != 1 ||
					len(failures) != 1 || failures[0].Class != PublicationRestoreAbortFailed || h.seals[id] != 0 ||
					h.opens.Load() != opens || len(h.reports) != machines.PublicationRestoreTerminalAttempts {
					t.Fatal("terminal failure did not preserve the abort", err, failures)
				}
			})
		}
	}
}

func stageRestorePair(t *testing.T, cfg snapshotstore.Config, creds aws.CredentialsProvider, fixture *publicationTestBackend, dataKey string, class PublicationRestoreFailureClass) {
	t.Helper()
	ctx := t.Context()
	endpoint, bucket := cfg.Endpoint, cfg.Bucket
	writer, err := snapshotstore.New(cfg, creds)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	for key, body := range fixture.objects {
		if key == dataKey && class == PublicationRestoreStoreMissing {
			continue
		}
		if key == dataKey && class == PublicationRestoreIntegrityMismatch {
			// Only the fixture writer can stage a same-length mismatch.
			// Never replace an existing object, follow redirects or use a proxy.
			client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			defer client.CloseIdleConnections()
			raw := s3.New(s3.Options{Region: cfg.Region, Credentials: creds, BaseEndpoint: &endpoint,
				UsePathStyle: true, HTTPClient: client, RetryMaxAttempts: 1, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
			bad := bytes.Clone(body)
			bad[0] ^= 1
			if _, err := raw.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: aws.String(cfg.Prefix + "/" + key),
				Body: bytes.NewReader(bad), IfNoneMatch: aws.String("*")}); err != nil {
				t.Fatal("could not stage damaged data")
			}
			continue
		}
		if err := writer.PutIfAbsent(ctx, key, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatal(err)
		}
	}
}
