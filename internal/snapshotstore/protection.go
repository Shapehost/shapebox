package snapshotstore

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strconv"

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
		if errors.Is(cleanErrorFor(ctx, e, "ObjectLockConfigurationNotFoundError"), snapshotpublication.ErrNotFound) {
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

// The SDK discards extensions and can keep just the last occurrence of a
// field. Check the bounded response before decoding loses evidence of
// exclusions, conflicting policies or multiple retention periods.
func standardBucketResponse(raw []byte, root string) bool {
	d := xml.NewDecoder(bytes.NewReader(raw))
	seen := make(map[string]bool)
	var namespace, field string
	var stack []string
	var declaration bool
	for {
		token, err := d.Token()
		if err != nil {
			return err == io.EOF && seen[root] && len(stack) == 0
		}
		switch v := token.(type) {
		case xml.StartElement:
			for _, a := range v.Attr {
				if a.Name.Space != "xmlns" && a.Name != (xml.Name{Local: "xmlns"}) {
					return false
				}
			}
			name := v.Name.Local
			if seen[name] {
				return false
			}
			if len(stack) == 0 {
				if name != root || v.Name.Space != "" && v.Name.Space != "http://s3.amazonaws.com/doc/2006-03-01/" {
					return false
				}
				namespace = v.Name.Space
			} else {
				if v.Name.Space != namespace {
					return false
				}
				switch stack[len(stack)-1] {
				case "VersioningConfiguration":
					if name != "Status" && ((name != "MfaDelete" && name != "MFADelete") || seen["MfaDelete"] || seen["MFADelete"]) {
						return false
					}
				case "ObjectLockConfiguration":
					if name != "ObjectLockEnabled" && name != "Rule" {
						return false
					}
				case "Rule":
					if name != "DefaultRetention" {
						return false
					}
				case "DefaultRetention":
					if name != "Mode" && ((name != "Days" && name != "Years") || seen["Days"] || seen["Years"]) {
						return false
					}
				default:
					return false
				}
			}
			seen[name] = true
			stack = append(stack, name)
			field = ""
		case xml.EndElement:
			switch v.Name.Local {
			case "Status":
				if field != "Enabled" && field != "Suspended" {
					return false
				}
			case "MfaDelete", "MFADelete", "ObjectLockEnabled":
				if field != "Enabled" && field != "Disabled" {
					return false
				}
			case "Mode":
				if field != "GOVERNANCE" && field != "COMPLIANCE" {
					return false
				}
			case "Days", "Years":
				n, e := strconv.ParseUint(field, 10, 31)
				if e != nil || strconv.FormatUint(n, 10) != field {
					return false
				}
			}
			stack = stack[:len(stack)-1]
			field = ""
		case xml.CharData:
			if len(stack) > 0 && bucketScalar(stack[len(stack)-1]) {
				if field != "" {
					return false
				}
				field = string(v)
			} else if len(bytes.TrimSpace(v)) != 0 {
				return false
			}
		case xml.ProcInst:
			if declaration || seen[root] || v.Target != "xml" {
				return false
			}
			declaration = true
		case xml.Comment:
			if len(stack) > 0 && bucketScalar(stack[len(stack)-1]) {
				return false
			}
		default:
			return false
		}
	}
}

func bucketScalar(name string) bool {
	switch name {
	case "Status", "MfaDelete", "MFADelete", "ObjectLockEnabled", "Mode", "Days", "Years":
		return true
	}
	return false
}
