//go:build integration

package machines

import (
	"context"
	"net/netip"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Older transaction fixtures supply a fixed assignment and synthetic
// observation. Keep those shortcuts out of the direct DNS reader.
func fixedCustomerReview(i [32]byte, project string, b customerReservation, a customerPreviewAssignment) customerDNSReview {
	var source customerReviewSource
	return source.publish(customerAuthoritySet{installation: i, project: project, binding: b, assignment: a, origin: a.Origin})
}

func (s *Store) verifyCustomerProof(ctx context.Context, p auth.Principal, i [32]byte, dashboard, shared, project string, b customerReservation, a customerPreviewAssignment, answer previeworigin.TXTObservation) ([32]byte, error) {
	record, err := s.verifyReviewedCustomerProof(ctx, p, dashboard, shared, fixedCustomerReview(i, project, b, a), answer)
	return record.receipt, err
}

func (s *Store) observeCustomerProof(ctx context.Context, p auth.Principal, i [32]byte, dashboard, shared, project string, b customerReservation, a customerPreviewAssignment, read func(context.Context, string) (string, error)) ([32]byte, error) {
	record, err := s.observeReviewedCustomerProof(ctx, p, dashboard, shared, fixedCustomerReview(i, project, b, a), func(c context.Context, origin string, _ []netip.Addr) (string, error) {
		return read(c, origin)
	})
	return record.receipt, err
}
