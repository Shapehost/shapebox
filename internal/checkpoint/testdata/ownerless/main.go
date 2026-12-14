// Package main must not compile: it is the negative fixture for
// TestOwnerlessMutationDoesNotCompile (CKP-16). Each statement reaches a
// checkpoint store mutation without an OwnerLock.
package main

import (
	"context"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func mutate(s *checkpoint.Store) { _, _ = s.Retire(context.Background(), "", "") }

func main() {
	ctx := context.Background()
	_, _ = checkpoint.Open("/owner/checkpoint-artifacts")
	r, _ := checkpoint.OpenReader("/owner/checkpoint-artifacts")
	_, _ = r.Publish(ctx, checkpoint.Manifest{}, checkpoint.Sources{})
	_, _, _ = r.ClaimResume(ctx, "", "", checkpoint.ResumeIdentity{}, checkpoint.Compatibility{})
	_, _ = r.Collect(ctx, "", "")
	_ = r.BeginExportHold(ctx, checkpoint.ExportHold{})
	_ = r.ReleaseExportHold(ctx, checkpoint.ExportHold{})
	_, _ = r.Relinquish(ctx, checkpoint.Relinquishment{})
	_, _ = r.CollectRelinquished(ctx, "", checkpoint.RelinquishedCollectionAuthority{})
	_, _, _ = r.LookupRelinquishedCollection(ctx, "", checkpoint.RelinquishedCollectionAuthority{})
	mutate(r)
}
