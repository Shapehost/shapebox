package snapshotstore

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// Maintenance calls are separate from the immutable publication interface so
// existing publication fakes need not implement deletion or listing.
type s3Maintenance interface {
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
	ListMultipartUploads(context.Context, *s3.ListMultipartUploadsInput, ...func(*s3.Options)) (*s3.ListMultipartUploadsOutput, error)
	AbortMultipartUpload(context.Context, *s3.AbortMultipartUploadInput, ...func(*s3.Options)) (*s3.AbortMultipartUploadOutput, error)
}

var _ snapshotpublication.Remover = (*Store)(nil)

// Delete removes exactly one owned publication object key under this store's
// installation prefix. Absence is success so an interrupted collection can be
// replayed. Callers own every reference decision; this adapter never lists or
// deletes a prefix.
func (s *Store) Delete(ctx context.Context, key string) error {
	if _, _, e := s.request(ctx, key); e != nil {
		return e
	}
	api, ok := s.api.(s3Maintenance)
	if !ok || nilValue(api) {
		return ErrInvalid
	}
	if _, e := api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)}); e != nil {
		e = cleanError(ctx, e)
		if errors.Is(e, snapshotpublication.ErrNotFound) {
			return ctx.Err()
		}
		return e
	}
	return ctx.Err()
}

// MultipartCleanup is a bounded, non-secret summary of one sweep.
type MultipartCleanup struct {
	Listed         int  `json:"listed"`
	Aborted        int  `json:"aborted"`
	AlreadyAbsent  int  `json:"already_absent"`
	SkippedRecent  int  `json:"skipped_recent"`
	SkippedForeign int  `json:"skipped_foreign"`
	Truncated      bool `json:"truncated"`
}

const (
	MinMultipartAge       = time.Hour
	maxMultipartPages     = 10
	maxMultipartPerPage   = 1000
	maxMultipartUploadID  = 1024
	maxListingResponseLen = 4 << 20
)

// AbortStaleMultipartUploads aborts incomplete multipart uploads that this
// installation owns: the key is under the configured installation prefix AND
// matches the publication object key schema, and the provider-reported
// initiation time is older than minAge. Uploads under other prefixes, unknown
// key shapes, or uploads without an initiation time are never aborted. The
// publication engine does not itself create multipart uploads; this sweep
// bounds orphaned uploads from interrupted or third-party tooling that wrote
// under owned keys. Listing is bounded; Truncated reports remaining work.
func (s *Store) AbortStaleMultipartUploads(ctx context.Context, minAge time.Duration) (MultipartCleanup, error) {
	var out MultipartCleanup
	if s == nil || nilValue(s.api) || ctx == nil || minAge < MinMultipartAge || minAge > 365*24*time.Hour {
		return out, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	api, ok := s.api.(s3Maintenance)
	if !ok || nilValue(api) {
		return out, ErrInvalid
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	cutoff := now().Add(-minAge)
	var keyMarker, uploadMarker *string
	for page := 0; ; page++ {
		if page >= maxMultipartPages {
			out.Truncated = true
			return out, nil
		}
		list, e := api.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(s.bucket), Prefix: aws.String(s.prefix), MaxUploads: aws.Int32(maxMultipartPerPage), KeyMarker: keyMarker, UploadIdMarker: uploadMarker})
		if e != nil {
			return out, cleanError(ctx, e)
		}
		if list == nil || len(list.Uploads) > maxMultipartPerPage {
			return out, ErrUnavailable
		}
		for _, upload := range list.Uploads {
			out.Listed++
			if !s.ownedMultipart(upload) {
				out.SkippedForeign++
				continue
			}
			if upload.Initiated == nil || !upload.Initiated.Before(cutoff) {
				out.SkippedRecent++
				continue
			}
			_, e := api.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(s.bucket), Key: upload.Key, UploadId: upload.UploadId})
			if e != nil {
				e = cleanError(ctx, e)
				if !errors.Is(e, snapshotpublication.ErrNotFound) {
					return out, e
				}
				out.AlreadyAbsent++
				continue
			}
			out.Aborted++
		}
		if list.IsTruncated == nil || !*list.IsTruncated {
			return out, ctx.Err()
		}
		next, nextUpload := list.NextKeyMarker, list.NextUploadIdMarker
		if next == nil || *next == "" || (keyMarker != nil && *next == *keyMarker && aws.ToString(nextUpload) == aws.ToString(uploadMarker)) {
			return out, ErrUnavailable // A provider that cannot advance must not loop.
		}
		keyMarker, uploadMarker = next, nextUpload
	}
}

func (s *Store) ownedMultipart(upload types.MultipartUpload) bool {
	key, id := aws.ToString(upload.Key), aws.ToString(upload.UploadId)
	if id == "" || len(id) > maxMultipartUploadID || !strings.HasPrefix(key, s.prefix) {
		return false
	}
	_, _, e := objectLimit(strings.TrimPrefix(key, s.prefix))
	return e == nil
}

// parseRootCAs accepts only bounded PEM CERTIFICATE blocks. The resulting pool
// REPLACES system roots: a pinned destination trusts nothing else.
func parseRootCAs(raw []byte) (*x509.CertPool, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return nil, ErrInvalid
	}
	pool := x509.NewCertPool()
	count := 0
	rest := raw
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrInvalid
		}
		certificate, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, ErrInvalid
		}
		pool.AddCert(certificate)
		count++
		if count > 16 {
			return nil, ErrInvalid
		}
		rest = next
	}
	if count == 0 {
		return nil, ErrInvalid
	}
	return pool, nil
}

// Multipart listing is a successful GET whose XML body the SDK buffers. Bound it
// like other control responses, at a larger listing-specific limit.
func listingRequest(request *http.Request) bool {
	return request.Method == http.MethodGet && request.URL != nil && request.URL.Query().Has("uploads")
}
