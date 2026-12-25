//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Serve one nonce on an already accepted, protected operator socket.
// The operator supplies the review, proof receipt and expiry, signing
// service and withdrawal floor independently of the caller and database.
// Fetch must honor its deadline and never hold the publication lock.
func (r customerDNSReview) respondCustomerQuery(parent context.Context, conn *net.UnixConn, authority customerAuthority, receipt [32]byte, expires int64, intact func() bool) error {
	if conn == nil {
		return ErrConflict
	}
	defer conn.Close()
	if parent == nil || parent.Err() != nil || r.set == nil || r.source == nil || receipt == [32]byte{} ||
		authority.Key == [32]byte{} || authority.Fetch == nil || authority.MinimumInvalidThrough < 0 {
		return ErrConflict
	}
	set := r.set
	a, b := set.assignment, set.binding
	registration, err := previeworigin.CustomerRegistration(a.Dashboard, a.Shared, set.origin)
	if err != nil || !a.matches(set.installation, a.Dashboard, a.Shared, set.project, set.origin, registration, b.Generation) ||
		b.Generation <= authority.MinimumInvalidThrough || expires <= 0 || expires > a.Expires.Unix() {
		return ErrConflict
	}
	end := time.Unix(expires, 0)
	if limit := time.Now().Add(2 * time.Second); limit.Before(end) {
		end = limit
	}
	ctx, cancel := context.WithDeadline(parent, end)
	defer cancel()
	deadline, _ := ctx.Deadline()
	live := func() bool {
		now := time.Now()
		return ctx.Err() == nil && now.Before(deadline) && now.Unix() < expires
	}
	if !live() || conn.SetDeadline(deadline) != nil {
		return ErrConflict
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	const size = len(customerQueryDomain) + 32
	query, err := io.ReadAll(io.LimitReader(conn, int64(size)+1))
	if err != nil || len(query) != size || string(query[:len(customerQueryDomain)]) != customerQueryDomain || !live() {
		return ErrConflict
	}
	nonce := [32]byte(query[len(customerQueryDomain):])
	want := customerApproval{Installation: set.installation, Project: set.project, BindingID: b.BindingID,
		Generation: b.Generation, Assignment: a.commitment(b.BindingID), Receipt: receipt, InvalidThrough: authority.MinimumInvalidThrough}
	if _, err := want.message(nonce); err != nil {
		return ErrConflict
	}
	// The signer may block. Do not hold up withdrawal while it runs.
	got, signature, err := authority.Fetch(ctx, nonce)
	if err != nil || !live() || len(signature) != ed25519.SignatureSize || got.InvalidThrough < authority.MinimumInvalidThrough {
		return ErrConflict
	}
	want.InvalidThrough = got.InvalidThrough
	msg, err := want.message(nonce)
	if err != nil || got != want {
		return ErrConflict
	}
	sig := bytes.Clone(signature)
	if !ed25519.Verify(authority.Key[:], msg, sig) || !r.acquire() {
		return ErrConflict
	}
	defer r.release()
	// Serialize only the single bounded reply with withdrawal or replacement.
	reply := append(msg, sig...)
	if (intact != nil && !intact()) || !live() {
		return ErrConflict
	}
	if n, err := conn.Write(reply); err != nil || n != len(reply) {
		return ErrConflict
	}
	return nil
}
