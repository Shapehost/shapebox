package snapshotstore

import (
	"context"
	"errors"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Protection states reported per control. Unknown means the provider did not
// answer (no permission, unsupported operation, outage); it is never treated
// as enabled.
const (
	ProtectionEnabled    = "enabled"
	ProtectionNotEnabled = "not_enabled"
	ProtectionUnknown    = "unknown"
)

// BucketProtection is what the provider reports about the destination bucket
// (SEC-04). It is evidence for metrics and an optional startup requirement,
// not a change to how objects are written: publication PUTs carry no
// per-object retention, so object lock only protects them through a bucket
// default-retention rule.
type BucketProtection struct {
	// Versioning is enabled only for Status "Enabled". A suspended or never
	// enabled bucket is not_enabled.
	Versioning string `json:"versioning"`
	// ObjectLock is enabled only when object lock is on AND a default
	// retention rule with a positive period exists. Object lock without a
	// default rule protects nothing this engine writes, so it is not_enabled.
	ObjectLock string `json:"object_lock"`
	// ObjectLockMode is the default-retention mode (GOVERNANCE or COMPLIANCE)
	// when ObjectLock is enabled, otherwise empty.
	ObjectLockMode string `json:"object_lock_mode,omitempty"`
}

// VersioningEnabled reports whether the provider confirmed versioning.
func (p BucketProtection) VersioningEnabled() bool { return p.Versioning == ProtectionEnabled }

type s3Protection interface {
	GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetObjectLockConfiguration(context.Context, *s3.GetObjectLockConfigurationInput, ...func(*s3.Options)) (*s3.GetObjectLockConfigurationOutput, error)
}

// BucketProtection reads the bucket's versioning and object-lock
// configuration. It only reads bucket configuration (s3:GetBucketVersioning,
// s3:GetBucketObjectLockConfiguration), never changes it, and never lists or
// reads objects. A control the provider does not report is unknown. The error
// is non-nil only for an unusable store or a canceled context.
func (s *Store) BucketProtection(ctx context.Context) (BucketProtection, error) {
	out := BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionUnknown}
	if s == nil || nilValue(s.api) || ctx == nil {
		return out, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	api, ok := s.api.(s3Protection)
	if !ok || nilValue(api) {
		return out, ErrInvalid
	}
	versioning, e := api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(s.bucket)})
	if canceled := ctx.Err(); canceled != nil {
		return out, canceled
	}
	if e == nil && versioning != nil {
		if versioning.Status == types.BucketVersioningStatusEnabled {
			out.Versioning = ProtectionEnabled
		} else {
			out.Versioning = ProtectionNotEnabled
		}
	}
	lock, e := api.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(s.bucket)})
	if canceled := ctx.Err(); canceled != nil {
		return out, canceled
	}
	switch {
	case e != nil:
		// S3 answers 404 ObjectLockConfigurationNotFoundError for a bucket
		// created without object lock: a definite answer, not an outage.
		if errors.Is(cleanError(ctx, e), snapshotpublication.ErrNotFound) {
			out.ObjectLock = ProtectionNotEnabled
		}
	case lock == nil:
	case lock.ObjectLockConfiguration == nil || lock.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled:
		out.ObjectLock = ProtectionNotEnabled
	default:
		out.ObjectLock = ProtectionNotEnabled
		if rule := lock.ObjectLockConfiguration.Rule; rule != nil && rule.DefaultRetention != nil {
			r := rule.DefaultRetention
			period := aws.ToInt32(r.Days) > 0 || aws.ToInt32(r.Years) > 0
			if period && (r.Mode == types.ObjectLockRetentionModeGovernance || r.Mode == types.ObjectLockRetentionModeCompliance) {
				out.ObjectLock, out.ObjectLockMode = ProtectionEnabled, string(r.Mode)
			}
		}
	}
	return out, nil
}

// bucketConfigRequest matches the two bucket-configuration reads. Their XML
// bodies are small; bound them like other control responses.
func bucketConfigRequest(request *http.Request) bool {
	if request.Method != http.MethodGet || request.URL == nil {
		return false
	}
	query := request.URL.Query()
	return query.Has("versioning") || query.Has("object-lock")
}
