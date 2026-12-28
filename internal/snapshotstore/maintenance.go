package snapshotstore

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Maintenance calls are separate from the immutable publication interface so
// existing publication fakes need not implement deletion or listing.
type s3Maintenance interface {
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
	ListMultipartUploads(context.Context, *s3.ListMultipartUploadsInput, ...func(*s3.Options)) (*s3.ListMultipartUploadsOutput, error)
	AbortMultipartUpload(context.Context, *s3.AbortMultipartUploadInput, ...func(*s3.Options)) (*s3.AbortMultipartUploadOutput, error)
}

var _ snapshotpublication.Remover = (*Store)(nil)
var _ snapshotpublication.Lister = (*Store)(nil)

// s3Lister is separate from s3Maintenance so adapters that only delete need
// not implement listing.
type s3Lister interface {
	ListObjectsV2(context.Context, *s3.ListObjectsV2Input, ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

// listPrefixPattern admits only the two project-scoped prefixes a collection
// sweep needs. Nothing lists the installation root or another installation.
var listPrefixPattern = regexp.MustCompile(`^projects/[A-Za-z0-9_-]{1,128}/(?:chunks|publications)/$`)

// List returns at most limit keys (1..1000) under one project-scoped prefix,
// in ascending order and strictly after startAfter, relative to this store's
// installation prefix. Every returned key is checked to be under the requested
// prefix and after the cursor; a provider that violates either is unavailable.
func (s *Store) List(ctx context.Context, prefix, startAfter string, limit int) ([]string, bool, error) {
	if s == nil || nilValue(s.api) || ctx == nil || !listPrefixPattern.MatchString(prefix) || limit < 1 || limit > maxMultipartPerPage || (startAfter != "" && (!strings.HasPrefix(startAfter, prefix) || len(startAfter) > 1024)) {
		return nil, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, false, e
	}
	api, ok := s.api.(s3Lister)
	if !ok || nilValue(api) {
		return nil, false, ErrInvalid
	}
	in := &s3.ListObjectsV2Input{Bucket: aws.String(s.bucket), Prefix: aws.String(s.prefix + prefix), MaxKeys: aws.Int32(int32(limit))}
	if startAfter != "" {
		in.StartAfter = aws.String(s.prefix + startAfter)
	}
	out, e := api.ListObjectsV2(ctx, in)
	if e != nil {
		return nil, false, cleanError(ctx, e)
	}
	// An incomplete listing can hide the only manifest protecting a chunk.
	// No delimiter or continuation token is requested. Pagination uses StartAfter.
	if out == nil || out.IsTruncated == nil || len(out.Contents) > limit ||
		out.KeyCount == nil || int(*out.KeyCount) != len(out.Contents) || len(out.CommonPrefixes) != 0 ||
		(out.Name != nil && *out.Name != s.bucket) ||
		(out.Prefix != nil && *out.Prefix != s.prefix+prefix) ||
		(out.StartAfter != nil && *out.StartAfter != aws.ToString(in.StartAfter)) ||
		aws.ToString(out.ContinuationToken) != "" || aws.ToString(out.Delimiter) != "" ||
		(!*out.IsTruncated && aws.ToString(out.NextContinuationToken) != "") {
		return nil, false, ErrUnavailable
	}
	keys := make([]string, 0, len(out.Contents))
	last := s.prefix + startAfter
	for _, object := range out.Contents {
		key := aws.ToString(object.Key)
		if !strings.HasPrefix(key, s.prefix+prefix) || key <= last || len(key) > 1024 {
			return nil, false, ErrUnavailable
		}
		last = key
		keys = append(keys, strings.TrimPrefix(key, s.prefix))
	}
	more := *out.IsTruncated
	if more && len(keys) == 0 {
		return nil, false, ErrUnavailable // a provider that cannot advance must not loop
	}
	return keys, more, ctx.Err()
}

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
		e = cleanErrorFor(ctx, e, "NoSuchKey")
		if errors.Is(e, snapshotpublication.ErrNotFound) {
			return ctx.Err()
		}
		return e
	}
	return ctx.Err()
}

// MultipartCleanup is a bounded, non-secret summary of one sweep. Listed
// counts uploads under this installation's prefix; uploads outside it (seen
// only by a misbehaving provider or by the unprefixed fallback listing) count
// in SkippedOutside and are never aborted.
type MultipartCleanup struct {
	Listed         int  `json:"listed"`
	Aborted        int  `json:"aborted"`
	AlreadyAbsent  int  `json:"already_absent"`
	SkippedRecent  int  `json:"skipped_recent"`
	SkippedForeign int  `json:"skipped_foreign"`
	SkippedOutside int  `json:"skipped_outside_prefix"`
	Unprefixed     bool `json:"unprefixed_fallback"`
	Truncated      bool `json:"truncated"`
}

const (
	MinMultipartAge       = time.Hour
	maxMultipartPages     = 10
	maxMultipartPerPage   = 1000
	maxMultipartInspected = maxMultipartPages * maxMultipartPerPage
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
//
// The sweep first lists by the installation prefix (S3 semantics). Some
// providers do not implement prefix listing: MinIO treats a non-empty prefix
// as one exact object name, so the installation prefix lists nothing (SNP-55).
// Only when that listing completes empty does one unprefixed listing follow,
// filtered client-side by the same ownership rule. It starts at the prefix
// (key-marker) and stops once a key-ordered provider has passed the prefix
// range; a provider that ignores the marker and page size (MinIO returns its
// in-memory upload cache in one response) is bounded by maxMultipartInspected
// and the listing response cap.
func (s *Store) AbortStaleMultipartUploads(ctx context.Context, minAge time.Duration) (MultipartCleanup, error) {
	return s.SweepMultipart(ctx, minAge, nil)
}

// MultipartCursor is an opaque in-memory continuation for one collector.
// Never log it. It may contain provider object keys and upload identifiers.
type MultipartCursor struct {
	bucket, prefix, endpoint, region string
	key, id                          string
	fallback, sawUpload              bool
}

// SweepMultipart uses the same limits and ownership checks as
// AbortStaleMultipartUploads. Callers must serialize use of the cursor.
// A fresh pass follows completion, errors, or a destination change.
func (s *Store) SweepMultipart(ctx context.Context, minAge time.Duration, cursor *MultipartCursor) (MultipartCleanup, error) {
	var resume MultipartCursor
	if cursor != nil {
		resume = *cursor
		*cursor = MultipartCursor{}
	}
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
	if resume.key == "" || resume.bucket != s.bucket || resume.prefix != s.prefix || resume.endpoint != s.endpoint || resume.region != s.region {
		resume = MultipartCursor{}
	}
	out.Unprefixed = resume.fallback
	returned, e := s.sweepMultipart(ctx, api, cutoff, &out, resume, cursor)
	// Only the entire prefixed listing can establish emptiness. The last
	// window alone may be empty after uploads appeared on earlier pages.
	if e != nil || out.Truncated || resume.fallback || resume.sawUpload || returned != 0 {
		return out, e
	}
	out.Unprefixed = true
	_, e = s.sweepMultipart(ctx, api, cutoff, &out, MultipartCursor{}, cursor)
	return out, e
}

// sweepMultipart runs one bounded listing pass and returns how many uploads
// the provider returned in it.
func (s *Store) sweepMultipart(ctx context.Context, api s3Maintenance, cutoff time.Time, out *MultipartCleanup, resume MultipartCursor, cursor *MultipartCursor) (int, error) {
	unprefixed := out.Unprefixed
	in := &s3.ListMultipartUploadsInput{Bucket: aws.String(s.bucket), MaxUploads: aws.Int32(maxMultipartPerPage)}
	if unprefixed {
		// Keys sort after the marker on S3; every owned key is longer than,
		// so after, the prefix itself.
		in.KeyMarker = aws.String(s.prefix)
	} else {
		in.Prefix = aws.String(s.prefix)
	}
	if resume.key != "" {
		in.KeyMarker = aws.String(resume.key)
		if resume.id != "" {
			in.UploadIdMarker = aws.String(resume.id)
		}
	}
	// Validate the whole bounded window before sending any abort. A later
	// page can repeat an upload with a different age. Retain only bounded
	// owned identities, never entire listing responses or foreign names.
	type identity struct{ key, id string }
	type action uint8
	const (
		outside action = iota
		foreign
		recent
		abort
	)
	type decision struct {
		upload identity
		action action
	}
	seen := make(map[identity]bool)
	var decisions []decision
	returned := 0
	var continuation MultipartCursor
pages:
	for page := 0; ; page++ {
		if page >= maxMultipartPages {
			// A successful abort shrinks the backlog. Only carry a marker
			// across intervals when an unchanged leading range blocks progress.
			key, id := aws.ToString(in.KeyMarker), aws.ToString(in.UploadIdMarker)
			if cursor != nil && strings.HasPrefix(key, s.prefix) && len(key) <= 1024 && len(id) <= maxMultipartUploadID {
				continuation = MultipartCursor{bucket: s.bucket, prefix: s.prefix, endpoint: s.endpoint, region: s.region, key: key, id: id, fallback: unprefixed, sawUpload: resume.sawUpload || returned != 0}
			}
			out.Truncated = true
			break pages
		}
		list, e := api.ListMultipartUploads(ctx, in)
		if e != nil {
			return returned, cleanError(ctx, e)
		}
		// A prefixed page over the requested size is a misbehaving provider.
		// The unprefixed fallback expects one (MinIO ignores max-uploads) and
		// inspects at most maxMultipartInspected uploads in total.
		if list == nil || list.IsTruncated == nil || len(list.CommonPrefixes) != 0 ||
			(list.KeyMarker != nil && *list.KeyMarker != aws.ToString(in.KeyMarker)) ||
			(list.UploadIdMarker != nil && *list.UploadIdMarker != aws.ToString(in.UploadIdMarker)) ||
			(list.Bucket != nil && *list.Bucket != s.bucket) ||
			(list.Prefix != nil && *list.Prefix != aws.ToString(in.Prefix)) ||
			aws.ToString(list.Delimiter) != "" || (!unprefixed && len(list.Uploads) > maxMultipartPerPage) {
			return returned, ErrUnavailable
		}
		// A key before the requested marker is not evidence that the
		// listing passed the installation range. Upload IDs are opaque
		// and may advance within the same key without sorting by ID.
		next, nextUpload := list.NextKeyMarker, list.NextUploadIdMarker
		if *list.IsTruncated && (aws.ToString(next) == "" || len(*next) > 1024 ||
			aws.ToString(nextUpload) == "" || len(*nextUpload) > maxMultipartUploadID ||
			*next < aws.ToString(in.KeyMarker) ||
			(*next == aws.ToString(in.KeyMarker) && aws.ToString(nextUpload) == aws.ToString(in.UploadIdMarker))) {
			return returned, ErrUnavailable
		}
		// Some providers echo the final upload even on a terminal page.
		// A different next marker conflicts with the end of the listing.
		if !*list.IsTruncated && (aws.ToString(next) != "" || aws.ToString(nextUpload) != "") {
			if len(list.Uploads) == 0 {
				return returned, ErrUnavailable
			}
			last := list.Uploads[len(list.Uploads)-1]
			if aws.ToString(next) != aws.ToString(last.Key) || aws.ToString(nextUpload) != aws.ToString(last.UploadId) {
				return returned, ErrUnavailable
			}
		}
		for _, upload := range list.Uploads {
			if unprefixed && returned >= maxMultipartInspected {
				out.Truncated = true
				break pages
			}
			returned++
			switch {
			case !strings.HasPrefix(aws.ToString(upload.Key), s.prefix):
				decisions = append(decisions, decision{action: outside})
			case !s.ownedMultipart(upload):
				decisions = append(decisions, decision{action: foreign})
			default:
				u := identity{*upload.Key, *upload.UploadId}
				if seen[u] || (upload.Initiated != nil && upload.Initiated.IsZero()) {
					return returned, ErrUnavailable
				}
				seen[u] = true
				if upload.Initiated == nil || !upload.Initiated.Before(cutoff) {
					decisions = append(decisions, decision{action: recent})
				} else {
					decisions = append(decisions, decision{action: abort, upload: u})
				}
			}
		}
		if !*list.IsTruncated || (unprefixed && !strings.HasPrefix(*next, s.prefix)) {
			break
		}
		in.KeyMarker, in.UploadIdMarker = next, nextUpload
	}

	for _, d := range decisions {
		if err := ctx.Err(); err != nil {
			return returned, err
		}
		if d.action == outside {
			out.SkippedOutside++
			continue
		}
		out.Listed++
		switch d.action {
		case foreign:
			out.SkippedForeign++
		case recent:
			out.SkippedRecent++
		case abort:
			_, e := api.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(d.upload.key), UploadId: aws.String(d.upload.id)})
			if e != nil {
				e = cleanErrorFor(ctx, e, "NoSuchUpload")
				if !errors.Is(e, snapshotpublication.ErrNotFound) {
					return returned, e
				}
				out.AlreadyAbsent++
				continue
			}
			out.Aborted++
		}
	}
	if err := ctx.Err(); err != nil {
		return returned, err
	}
	if cursor != nil && out.Aborted == 0 {
		*cursor = continuation
	}
	return returned, nil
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

// Multipart and object listings are successful GETs whose XML bodies the SDK
// buffers. Bound them like other control responses, at a larger
// listing-specific limit.
func listingRequest(request *http.Request) bool {
	if request.Method != http.MethodGet || request.URL == nil {
		return false
	}
	query := request.URL.Query()
	return query.Has("uploads") || query.Get("list-type") == "2"
}
