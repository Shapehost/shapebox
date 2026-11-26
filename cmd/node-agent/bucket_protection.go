package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/metrics"
	"github.com/ccycv/agents-cloud/internal/publicationconfig"
	"github.com/ccycv/agents-cloud/internal/snapshotstore"
)

// bucketControls is the closed label set of
// agents_cloud_node_publication_bucket_protection.
var bucketControls = []string{"versioning", "object_lock"}

// Hourly is enough: bucket configuration changes rarely, and each check is two
// small bucket-configuration reads.
const (
	bucketCheckInterval = time.Hour
	bucketCheckTimeout  = time.Minute
)

// errBucketVersioningRequired refuses startup when require_bucket_versioning
// is set and the provider did not confirm versioning (SEC-04).
var errBucketVersioningRequired = errors.New("require_bucket_versioning: the publication destination bucket does not report versioning enabled (or its configuration is not readable); refusing to start")

// bucketProtectionReader reads one destination's bucket protection. The
// production reader opens the protected destination afresh for each check so
// credential and CA rotation is honored, like every publication worker.
type bucketProtectionReader func(context.Context) (snapshotstore.BucketProtection, error)

// bucketProtectionFromFile is the production reader. Like the publication
// workers, it refuses a destination whose identity differs from the one read
// at start, so it never reports (or satisfies require_bucket_versioning with)
// a bucket the workers do not use.
func bucketProtectionFromFile(path string, pinned machines.PublicationBackend) bucketProtectionReader {
	return func(ctx context.Context) (snapshotstore.BucketProtection, error) {
		actual, store, err := publicationconfig.Load(path)
		if err != nil {
			return snapshotstore.BucketProtection{}, err
		}
		defer store.Close()
		if actual != pinned {
			return snapshotstore.BucketProtection{}, errors.New("publication destination identity changed")
		}
		return store.BucketProtection(ctx)
	}
}

func protectionValue(state string) float64 {
	switch state {
	case snapshotstore.ProtectionEnabled:
		return 1
	case snapshotstore.ProtectionNotEnabled:
		return 0
	}
	return -1
}

// observeBucketProtection exports one check result. A failed read exports
// unknown for both controls rather than keeping a stale enabled value.
func (m *nodeMetrics) observeBucketProtection(p snapshotstore.BucketProtection) {
	if m == nil {
		return
	}
	m.bucket.Replace([]metrics.Sample{
		{Labels: []string{"versioning"}, Value: protectionValue(p.Versioning)},
		{Labels: []string{"object_lock"}, Value: protectionValue(p.ObjectLock)},
	})
}

// checkBucketProtection runs one bounded check and records it. It returns
// errBucketVersioningRequired only when require is set and versioning is not
// confirmed; any other outcome is reported through the metric alone.
func checkBucketProtection(ctx context.Context, read bucketProtectionReader, require bool, m *nodeMetrics) (snapshotstore.BucketProtection, error) {
	call, cancel := context.WithTimeout(ctx, bucketCheckTimeout)
	defer cancel()
	p, err := read(call)
	if err != nil {
		if ctx.Err() != nil {
			return p, ctx.Err()
		}
		p = snapshotstore.BucketProtection{Versioning: snapshotstore.ProtectionUnknown, ObjectLock: snapshotstore.ProtectionUnknown}
	}
	m.observeBucketProtection(p)
	if require && !p.VersioningEnabled() {
		return p, fmt.Errorf("%w (versioning %s)", errBucketVersioningRequired, p.Versioning)
	}
	return p, nil
}

// runBucketProtectionChecks repeats the check until ctx ends. A requirement
// that stops holding after start is reported (metric, alert, stderr) but does
// not stop node work: refusing mid-run would strand in-flight publications.
func runBucketProtectionChecks(ctx context.Context, read bucketProtectionReader, require bool, m *nodeMetrics, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if _, err := checkBucketProtection(ctx, read, require, m); errors.Is(err, errBucketVersioningRequired) {
			fmt.Fprintln(os.Stderr, "Publication bucket versioning is no longer confirmed; require_bucket_versioning is unmet (node work continues)")
		}
	}
}
