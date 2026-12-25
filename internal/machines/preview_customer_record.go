package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// This private record carries one operator assignment and its DNS receipt.
// It cannot select the authority, withdrawal floor or approved installation.
type customerPreviewRecord struct {
	Version    int
	Assignment customerPreviewAssignment
	BindingID  string
	Receipt    [32]byte
}

// Keep the bytes immutable until the verification transaction commits.
// The operator must deliver the pin separately from the record.
type customerProofRecord struct {
	raw          string
	pin, receipt [32]byte
	expires      int64
}

func makeCustomerProofRecord(scope previeworigin.CustomerScope, dashboard, shared string, a customerPreviewAssignment, binding string, digest [32]byte, expires int64) (customerProofRecord, error) {
	var zero customerProofRecord
	if expires <= 0 || expires > a.Expires.Unix() {
		return zero, ErrConflict
	}
	original := a.commitment(binding)
	a.Expires = a.Expires.UTC()
	raw, err := json.Marshal(customerPreviewRecord{Version: 1, Assignment: a, BindingID: binding, Receipt: digest})
	if err != nil {
		return zero, ErrConflict
	}
	pin := sha256.Sum256(raw)
	proof, err := decodeCustomerPreviewRecord(scope, dashboard, shared, raw, pin)
	if err != nil || proof.assignment.commitment(scope.Binding) != original {
		return zero, ErrConflict
	}
	return customerProofRecord{raw: string(raw), pin: pin, receipt: digest, expires: expires}, nil
}

func decodeCustomerPreviewRecord(scope previeworigin.CustomerScope, dashboard, shared string, raw []byte, pin [32]byte) (customerRouteProof, error) {
	var zero customerRouteProof
	if len(raw) == 0 || len(raw) > guestpreview.MaxEnvelopeBytes || pin == [32]byte{} ||
		scope.Installation == [32]byte{} || !commandID.MatchString(scope.Project) || !commandID.MatchString(scope.Binding) ||
		scope.Generation == 0 || scope.Generation > 1<<53-1 {
		return zero, ErrConflict
	}
	raw = bytes.Clone(raw)
	var record customerPreviewRecord
	if sha256.Sum256(raw) != pin || previewDecode(raw, &record) != nil || record.Version != 1 ||
		record.BindingID != scope.Binding || record.Receipt == [32]byte{} {
		return zero, ErrConflict
	}
	// A decoder alone accepts duplicate names and pads or truncates arrays.
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrConflict
	}
	registration, err := previeworigin.CustomerRegistration(dashboard, shared, scope.Origin)
	if err != nil || !record.Assignment.matches(scope.Installation, dashboard, shared, scope.Project, scope.Origin, registration, int64(scope.Generation)) {
		return zero, ErrConflict
	}
	b := customerReservation{BindingID: scope.Binding, Generation: int64(scope.Generation)}
	return customerRouteProof{record.Assignment, b, record.Receipt}, nil
}

// The scope, policy, authority and digest must be supplied independently
// of the record and restored database. A successful load never replaces
// the fresh checks on later requests.
func (s *Store) loadCustomerPreview(ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, authority customerAuthority, raw []byte, pin [32]byte) (*CustomerPreview, error) {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrConflict
	}
	proof, err := decodeCustomerPreviewRecord(scope, dashboard, shared, raw, pin)
	if err != nil || !s.customerProofCurrent(ctx, authority, proof.assignment, proof.reservation, proof.receipt, scope.Project, scope.Origin, proof.reservation.Generation) || ctx.Err() != nil {
		return nil, ErrConflict
	}
	return &CustomerPreview{store: s, authority: authority, proof: proof}, nil
}
