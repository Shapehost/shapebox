//go:build unix

package machines

import (
	"context"
	"crypto/subtle"
)

// Only the custodian selects these private files. Keep each descriptor
// and its parent open until the one-shot challenge has finished.
func readColdInput(ctx context.Context, f *pairedPrivateFile, dst *[32]byte) error {
	if !pairedCustodyLive(ctx) || !f.intact() {
		return ErrConflict
	}
	if n, err := f.file.ReadAt(dst[:], 0); err != nil || n != len(dst) || !f.intact() || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	return nil
}

func coldInputMatches(ctx context.Context, f *pairedPrivateFile, want *[32]byte) bool {
	var current [32]byte
	defer clear(current[:])
	return readColdInput(ctx, f, &current) == nil && subtle.ConstantTimeCompare(current[:], want[:]) == 1
}

// The signer and its public key are provisioned independently. No private
// signing material is loaded by the successor reader.
func openColdSuccessorInputs(ctx context.Context, successor, digest, witness string, key [32]byte, sign teardownReviewSigner) (retainedColdSuccessor, func(), error) {
	var zero retainedColdSuccessor
	if !pairedCustodyLive(ctx) || key == [32]byte{} || sign == nil || digest == witness || successor == digest || successor == witness {
		return zero, nil, ErrConflict
	}
	d, err := openPairedPrivate(ctx, digest, 32, 32)
	if err != nil {
		return zero, nil, ErrConflict
	}
	w, err := openPairedPrivate(ctx, witness, 32, 32)
	if err != nil {
		d.close()
		return zero, nil, ErrConflict
	}
	closeInputs := func() { w.close(); d.close() }
	var pin, pub [32]byte
	intact := func(step context.Context) bool {
		return coldInputMatches(step, d, &pin) && coldInputMatches(step, w, &pub)
	}
	if d.record.dev == w.record.dev && d.record.ino == w.record.ino || readColdInput(ctx, d, &pin) != nil || readColdInput(ctx, w, &pub) != nil || pin == [32]byte{} || pub == [32]byte{} || pub == key || !intact(ctx) {
		closeInputs()
		return zero, nil, ErrConflict
	}
	return retainedColdSuccessor{path: successor, pin: pin, key: key, witness: pub, sign: sign, inputs: intact}, closeInputs, nil
}
