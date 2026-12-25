//go:build unix

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/shapehost/shapebox/internal/hostpath"
)

// Bound private storage per witness. Exhaustion stops signing. Never
// recycle records or initialize a new directory for the same key.
const maxAssignmentNonces = 256

func initAssignmentReplay(ctx context.Context, dir string, key [32]byte) (err error) {
	if !pairedCustodyLive(ctx) || key == [32]byte{} || !assignmentPinDirectory(dir) {
		return ErrConflict
	}
	path, err := hostpath.Join(dir, "witness")
	if err != nil {
		return ErrConflict
	}
	d, err := openAssignmentDestination(ctx, path)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if d.close() != nil || !pairedCustodyLive(ctx) {
			err = ErrConflict
		}
	}()
	if names, e := d.dir.Readdirnames(1); e != io.EOF || len(names) != 0 {
		return ErrConflict
	}
	return d.write(ctx, key[:])
}

// One exclusive reservation per nonce across both phases. File and
// directory sync must complete before calling the signer. No failure,
// including a lost reply, releases the reservation.
func withAssignmentNonce(ctx context.Context, dir string, key, nonce [32]byte, use func() error) (err error) {
	if !pairedCustodyLive(ctx) || key == [32]byte{} || nonce == [32]byte{} || use == nil || !assignmentPinDirectory(dir) {
		return ErrConflict
	}
	marker, err := hostpath.Join(dir, "witness")
	if err != nil {
		return ErrConflict
	}
	f, err := openPairedPrivate(ctx, marker, 32, 32)
	if err != nil {
		return ErrConflict
	}
	defer f.close()
	if !coldInputMatches(ctx, f, &key) {
		return ErrConflict
	}
	digest := sha256.Sum256(nonce[:])
	path, err := hostpath.Join(dir, hex.EncodeToString(digest[:]))
	if err != nil {
		return ErrConflict
	}
	d, err := openAssignmentDestination(ctx, path)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if d.close() != nil || !pairedCustodyLive(ctx) {
			err = ErrConflict
		}
	}()
	// Count the marker as well. A concurrent change invalidates the
	// destination's parent stamp before or after exclusive creation.
	names, e := d.dir.Readdirnames(maxAssignmentNonces + 1)
	if e != nil || len(names) < 1 || len(names) > maxAssignmentNonces || d.parent != f.parent || d.write(ctx, digest[:]) != nil {
		return ErrConflict
	}
	// The exclusive create verified parent identity across its ctime change.
	f.parent = d.parent
	intact := func() bool {
		return d.canonical() && coldInputMatches(ctx, f, &key) && coldInputMatches(ctx, &d.pairedPrivateFile, &digest)
	}
	if !intact() || use() != nil || !intact() {
		return ErrConflict
	}
	return nil
}

// Validate the input history first so malformed challenges cannot
// consume reservations. Recheck the snapshot and pins after signing.
func replyAssignmentOnce(ctx context.Context, snapshotPath, pinsPath, replayDir string, pin, key [32]byte, sign teardownReviewSigner, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	if sign == nil {
		return teardownAssignmentAnchor{}, nil, ErrConflict
	}
	once := func(step context.Context, msg []byte) ([]byte, error) {
		var sig []byte
		err := withAssignmentNonce(step, replayDir, key, nonce, func() error {
			var e error
			sig, e = sign(step, msg)
			return e
		})
		if err != nil {
			return nil, ErrConflict
		}
		return sig, nil
	}
	return replyAssignmentInputs(ctx, snapshotPath, pinsPath, pin, key, once, node, nonce)
}
