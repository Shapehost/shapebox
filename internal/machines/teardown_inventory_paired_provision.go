//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Provision before disclosure. The supervisor receives the digest and
// original reservation directory pin independently of the issuer files.
// A plan, selector and DATA lock belong to later admissions.
type pairedSupervisorProvision struct {
	path      string
	digest    [32]byte
	authority pairedReservationAuthority
}

// Reconstruct the entire record from the recovered issuer and locally
// selected identities. Never decode a key, path or scope from the file.
func (a pairedReservationAuthority) provisionBytes(state pairedRevalidation, review qualifiedPlanReview, key [32]byte) ([]byte, error) {
	h := pairedHistoryHandler{state: state, review: review, responseKey: key}
	p := review.pin
	if !h.authorized() || !state.pins.valid() || state.witness == [32]byte{} || !utf8.ValidString(state.pins.Scope.Schema) ||
		!reviewIdentity.MatchString(p.Issuer) || !commandID.MatchString(p.TicketID) || p.TTLSeconds < 60 || p.TTLSeconds > 3600 ||
		a.Export != state.expected.ExportSHA256 || !utf8.ValidString(a.Path) || !filepath.IsAbs(a.Path) || filepath.Clean(a.Path) != a.Path {
		return nil, ErrConflict
	}
	_, record, err := encodePairedRecord(state.expected, state.candidate.inventory, state.approvals)
	if err != nil {
		return nil, ErrConflict
	}
	body, err := json.Marshal(struct {
		Reservation                  pairedReservationAuthority
		Pins                         teardownExportPins
		Expected                     teardownproof.PairedRevalidation
		Enrollment                   teardownEnrollmentPin
		Client                       teardownproof.QualifiedClient
		Witness, ResponseKey, Record [32]byte
	}{a, state.pins, state.expected, p, review.client, state.witness, key, record})
	if err != nil || len(body) > 16<<10 {
		return nil, ErrConflict
	}
	return append([]byte("shapebox/teardown-supervisor-provision/v1\x00"), body...), nil
}

func (p pairedSupervisorProvision) open(ctx context.Context, state pairedRevalidation, review qualifiedPlanReview, key [32]byte) (*pairedServiceSession, error) {
	if !pairedCustodyLive(ctx) || p.digest == [32]byte{} {
		return nil, ErrConflict
	}
	want, err := p.authority.provisionBytes(state, review, key)
	if err != nil || sha256.Sum256(want) != p.digest {
		return nil, ErrConflict
	}
	n := int64(len(want))
	f, err := openPairedPrivate(ctx, p.path, n, n)
	if err != nil {
		return nil, ErrConflict
	}
	raw := make([]byte, n)
	if count, err := f.file.ReadAt(raw, 0); err != nil || count != len(raw) || !bytes.Equal(raw, want) ||
		(f.parent.dev == p.authority.Device && f.parent.ino == p.authority.Inode) || !f.intact() || !pairedCustodyLive(ctx) {
		f.close()
		return nil, ErrConflict
	}
	s, held, err := p.authority.reserveProvision(ctx, state.expected, review.client, key, f)
	if err != nil {
		f.close()
		return nil, ErrConflict
	}
	if !s.live() {
		held.close()
		f.close()
		return nil, ErrConflict
	}
	return s, nil
}

func (s *pairedServiceSession) closeProvision() {
	s.reservation.close()
	s.provision.close()
}
