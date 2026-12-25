//go:build unix

package machines

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Called by the original issuer with private destinations supplied by the
// operator. Only a successful return permits retaining the independent pin.
// A failed write can leave partial files. Preserve them for inspection and
// never overwrite them or reconstruct the pin from disk.
func (r teardownRevalidation) publishAssignmentIssuer(ctx context.Context, plan teardownproof.AssignmentPlan, paths assignmentIssuerPaths) (pin [32]byte, err error) {
	var zero [32]byte
	live := func() bool {
		return ctx != nil && teardownRequesterMatches(ctx, r.pins.Scope.Actor) && teardownExportLive(ctx, r.expected.IssuedAt, r.expected.ExpiresAt, time.Now().Unix())
	}
	if !live() {
		return zero, ErrConflict
	}
	issuer, a, err := r.retainAssignmentIssuer(plan)
	if err != nil {
		return zero, ErrConflict
	}
	defer clear(issuer)
	record, err := r.expected.EncodeAssignmentRecord(plan)
	if err != nil || sha256.Sum256(record) != a.PlanSHA256 {
		return zero, ErrConflict
	}
	defer clear(record)
	anchor, digest, err := a.encode()
	if err != nil {
		return zero, ErrConflict
	}
	defer clear(anchor)
	items := [...]struct {
		path   string
		raw    []byte
		digest [32]byte
	}{{paths.Issuer, issuer, a.RecordSHA256}, {paths.Plan, record, a.PlanSHA256}, {paths.Anchor, anchor, digest}}
	// Preflight every destination before creating even the first file.
	var files [3]*assignmentDestination
	defer func() {
		for _, f := range files {
			if f != nil && f.close() != nil {
				pin, err = zero, ErrConflict
			}
		}
		if !live() {
			pin, err = zero, ErrConflict
		}
	}()
	for i, item := range items {
		f, openErr := openAssignmentDestination(ctx, item.path)
		if openErr != nil {
			return zero, ErrConflict
		}
		files[i] = f
		for _, prev := range files[:i] {
			if prev.parent.dev == f.parent.dev && prev.parent.ino == f.parent.ino {
				return zero, ErrConflict
			}
		}
	}
	// Publish the anchor last. Verify every earlier file again before each
	// subsequent write and hold all three descriptors until final readback.
	for i, item := range items {
		if !live() || files[i].write(ctx, item.raw) != nil {
			return zero, ErrConflict
		}
		for j, f := range files[:i+1] {
			if !f.matches(ctx, items[j].digest) {
				return zero, ErrConflict
			}
		}
	}
	// Hashing later records can block. Sample all identities once more
	// after readback. The operator must still exclude concurrent writers.
	for _, f := range files {
		if !f.canonical() {
			return zero, ErrConflict
		}
	}
	return digest, nil
}
