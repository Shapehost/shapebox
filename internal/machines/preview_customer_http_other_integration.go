//go:build integration && !unix

package machines

import (
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerHTTPRecordLoader(t *testing.T, s *Store, ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, authority customerAuthority, review customerDNSReview, receipt [32]byte, expires int64, raw []byte, pin [32]byte, inputs *CustomerFixtureInputs) func() (*CustomerPreview, error) {
	t.Helper()
	return func() (*CustomerPreview, error) {
		return s.loadCustomerPreview(ctx, scope, dashboard, shared, authority, raw, pin)
	}
}
