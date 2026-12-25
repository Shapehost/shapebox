package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"golang.org/x/sys/unix"
)

// This review precedes proof consumption. It contains neither an operator
// signing key nor the assignment record that verification will produce.
type customerDNSConfig struct {
	Version        int
	Assignment     customerPreviewAssignment
	BindingID      string
	InvalidThrough int64
	Servers        []netip.Addr
}

// The scope, policy, pin and withdrawal floor come from trusted inputs
// independent of the file. Writers must take the exclusive review lock
// before replacing or withdrawing the file, including across processes.
func loadCustomerDNSReview(ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared, path string, pin [32]byte, minimumInvalidThrough int64) (customerDNSReview, func(), error) {
	var zero customerDNSReview
	if pin == [32]byte{} || scope.Installation == [32]byte{} || !commandID.MatchString(scope.Project) ||
		!commandID.MatchString(scope.Binding) || scope.Generation == 0 || scope.Generation > 1<<53-1 ||
		minimumInvalidThrough < 0 || minimumInvalidThrough >= int64(scope.Generation) {
		return zero, nil, ErrConflict
	}
	registration, err := previeworigin.CustomerRegistration(dashboard, shared, scope.Origin)
	if err != nil {
		return zero, nil, ErrConflict
	}
	file, err := openCustomerOperatorInput(ctx, path, 1, guestpreview.MaxEnvelopeBytes)
	if err != nil {
		return zero, nil, ErrConflict
	}
	loaded := false
	defer func() {
		if !loaded {
			file.close()
		}
	}()
	if unix.Flock(int(file.file.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		return zero, nil, ErrConflict
	}
	raw := make([]byte, file.record.size)
	defer clear(raw)
	if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) || sha256.Sum256(raw) != pin {
		return zero, nil, ErrConflict
	}
	var c customerDNSConfig
	generation := int64(scope.Generation)
	if previewDecode(raw, &c) != nil || c.Version != 1 || c.BindingID != scope.Binding ||
		c.InvalidThrough < minimumInvalidThrough || c.InvalidThrough >= generation ||
		!c.Assignment.matches(scope.Installation, dashboard, shared, scope.Project, scope.Origin, registration, generation) ||
		!previeworigin.ValidCustomerDNSServers(c.Servers) {
		return zero, nil, ErrConflict
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, nil, ErrConflict
	}
	expires := c.Assignment.Expires.Truncate(time.Microsecond)
	source := &customerReviewSource{intact: func() bool {
		return customerOperatorInputIntact(file) && time.Now().Before(expires)
	}}
	if !source.intact() || ctx.Err() != nil {
		return zero, nil, ErrConflict
	}
	review := source.publish(customerAuthoritySet{
		installation: scope.Installation, project: scope.Project, origin: scope.Origin,
		binding:    customerReservation{BindingID: scope.Binding, Generation: generation},
		assignment: c.Assignment, servers: c.Servers,
	})
	loaded = true
	return review, func() {
		source.withdraw()
		file.close()
	}, nil
}

// Verification returns the committed record only. It never enables traffic.
func (s *Store) verifyCustomerDNSFile(ctx context.Context, p auth.Principal, scope previeworigin.CustomerScope, dashboard, shared, path string, pin [32]byte, minimumInvalidThrough int64) (customerProofRecord, error) {
	if s == nil || s.db == nil {
		return customerProofRecord{}, ErrConflict
	}
	review, closeReview, err := loadCustomerDNSReview(ctx, scope, dashboard, shared, path, pin, minimumInvalidThrough)
	if err != nil {
		return customerProofRecord{}, err
	}
	defer closeReview()
	return s.checkCustomerDNS(ctx, p, dashboard, shared, review)
}
