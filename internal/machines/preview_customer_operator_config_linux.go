package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"golang.org/x/sys/unix"
)

// An operator supplies the SHA-256 of the exact json.Marshal encoding
// independently of the files and the caller. Expires is the receipt
// deadline in Unix seconds and cannot extend the assignment.
type customerOperatorConfig struct {
	Version                 int
	Scope                   previeworigin.CustomerScope
	Dashboard, Shared       string
	AssignmentFile          string
	AssignmentSHA256        [32]byte
	SeedFile                string
	PublicKey               [32]byte
	PeerUID                 uint32
	Expires, InvalidThrough int64
}

type customerOperatorFiles struct {
	review                   customerDNSReview
	receipt                  [32]byte
	expires, floor           int64
	key                      ed25519.PrivateKey
	peerUID                  uint32
	config, assignment, seed *pairedPrivateFile
}

func (f *customerOperatorFiles) close() {
	clear(f.key)
	// Release the shared review lock last.
	for _, file := range []*pairedPrivateFile{f.seed, f.assignment, f.config} {
		if file != nil {
			file.close()
		}
	}
}

func (f *customerOperatorFiles) intact() bool {
	return f != nil && customerOperatorInputIntact(f.config) &&
		customerOperatorInputIntact(f.assignment) && customerOperatorInputIntact(f.seed)
}

func customerOperatorInputIntact(file *pairedPrivateFile) bool {
	if file == nil || file.file == nil {
		return false
	}
	// The private file helper pins the parent and leaf. Recheck earlier
	// components too, even when a new symlink leads to the same parent.
	path := file.file.Name()
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path && file.intact()
}

func openCustomerOperatorInput(ctx context.Context, path string, min, max int64) (*pairedPrivateFile, error) {
	file, err := openPairedPrivate(ctx, path, min, max)
	if err != nil {
		return nil, ErrConflict
	}
	if !customerOperatorInputIntact(file) {
		file.close()
		return nil, ErrConflict
	}
	return file, nil
}

// openCustomerReview pins one regular review file through its caller's
// transaction. Cooperating writers hold the exclusive review lock across
// changes to the review and any files it names.
func openCustomerReview(ctx context.Context, path string, pin [32]byte) (*pairedPrivateFile, []byte, error) {
	if ctx == nil || ctx.Err() != nil || pin == ([32]byte{}) {
		return nil, nil, ErrConflict
	}
	config, err := openCustomerOperatorInput(ctx, path, 1, guestpreview.MaxEnvelopeBytes)
	if err != nil {
		return nil, nil, ErrConflict
	}
	if unix.Flock(int(config.file.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		config.close()
		return nil, nil, ErrConflict
	}
	raw := make([]byte, config.record.size)
	if n, err := config.file.ReadAt(raw, 0); err != nil || n != len(raw) || sha256.Sum256(raw) != pin || !customerOperatorInputIntact(config) || ctx.Err() != nil {
		clear(raw)
		config.close()
		return nil, nil, ErrConflict
	}
	return config, raw, nil
}

func loadCustomerOperator(ctx context.Context, path string, pin [32]byte, minimumInvalidThrough int64) (*customerOperatorFiles, error) {
	if pin == [32]byte{} || minimumInvalidThrough < 0 {
		return nil, ErrConflict
	}
	config, raw, err := openCustomerReview(ctx, path, pin)
	if err != nil {
		return nil, ErrConflict
	}
	defer clear(raw)
	f := &customerOperatorFiles{config: config}
	loaded := false
	defer func() {
		if !loaded {
			f.close()
		}
	}()
	// The caller must not run as the owner of the operator credentials.
	var c customerOperatorConfig
	if previewDecode(raw, &c) != nil || c.Version != 1 || c.PeerUID == 0 || c.PeerUID == ^uint32(0) || c.PeerUID == config.record.uid ||
		c.PublicKey == [32]byte{} || c.InvalidThrough < minimumInvalidThrough || c.Expires <= time.Now().Unix() {
		return nil, ErrConflict
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrConflict
	}
	f.assignment, err = openCustomerOperatorInput(ctx, c.AssignmentFile, 1, guestpreview.MaxEnvelopeBytes)
	if err != nil || f.assignment.record == config.record {
		return nil, ErrConflict
	}
	record := make([]byte, f.assignment.record.size)
	defer clear(record)
	if n, err := f.assignment.file.ReadAt(record, 0); err != nil || n != len(record) || !f.assignment.intact() {
		return nil, ErrConflict
	}
	proof, err := decodeCustomerPreviewRecord(c.Scope, c.Dashboard, c.Shared, record, c.AssignmentSHA256)
	if err != nil || c.InvalidThrough >= proof.reservation.Generation || c.Expires > proof.assignment.Expires.Unix() {
		return nil, ErrConflict
	}
	f.seed, err = openCustomerOperatorInput(ctx, c.SeedFile, ed25519.SeedSize, ed25519.SeedSize)
	if err != nil || f.seed.record == config.record || f.seed.record == f.assignment.record {
		return nil, ErrConflict
	}
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	if n, err := f.seed.file.ReadAt(seed[:], 0); err != nil || n != len(seed) || seed == [ed25519.SeedSize]byte{} {
		return nil, ErrConflict
	}
	f.key = ed25519.NewKeyFromSeed(seed[:])
	if !bytes.Equal(f.key.Public().(ed25519.PublicKey), c.PublicKey[:]) || !f.intact() || ctx.Err() != nil || time.Now().Unix() >= c.Expires {
		return nil, ErrConflict
	}
	var source customerReviewSource
	f.review = source.publish(customerAuthoritySet{installation: c.Scope.Installation, project: c.Scope.Project, origin: c.Scope.Origin,
		assignment: proof.assignment, binding: proof.reservation})
	f.receipt, f.expires, f.floor, f.peerUID = proof.receipt, c.Expires, c.InvalidThrough, c.PeerUID
	loaded = true
	return f, nil
}
