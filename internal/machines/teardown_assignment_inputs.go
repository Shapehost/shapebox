//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
)

// The custodian authenticates this complete set separately from the snapshot.
// Neither the requester nor a restored snapshot directory selects the pin.
type assignmentWitnessPins struct {
	Retained, Latest                      teardownAssignmentAnchor
	Inventory, Execution, Witness, Digest [32]byte
}

func replyAssignmentInputs(ctx context.Context, snapshotPath, pinsPath string, pin, key [32]byte, sign teardownReviewSigner, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero teardownAssignmentAnchor
	if !pairedCustodyLive(ctx) || sign == nil || pin == [32]byte{} || snapshotPath == pinsPath {
		return zero, nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, pinsPath, 1, 4096)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()
	raw := make([]byte, file.record.size)
	intact := func() bool {
		resolved, err := filepath.EvalSymlinks(pinsPath)
		if err != nil || resolved != pinsPath || !file.intact() || !pairedCustodyLive(ctx) {
			return false
		}
		n, err := file.file.ReadAt(raw, 0)
		return err == nil && n == len(raw) && sha256.Sum256(raw) == pin && file.intact() && pairedCustodyLive(ctx)
	}
	var pins assignmentWitnessPins
	if !intact() || json.Unmarshal(raw, &pins) != nil {
		return zero, nil, ErrConflict
	}
	canonical, err := json.Marshal(pins)
	if err != nil || !bytes.Equal(canonical, raw) || pins.Witness != key || pins.Inventory == pins.Execution {
		return zero, nil, ErrConflict
	}
	w := teardownAssignmentWitness{retained: pins.Retained, witness: pins.Witness, inventory: pins.Inventory, execution: pins.Execution}
	w.sign = func(step context.Context, msg []byte) ([]byte, error) {
		if !intact() {
			return nil, ErrConflict
		}
		return sign(step, msg)
	}
	head, sig, err := w.replySnapshot(ctx, snapshotPath, pins.Digest, pins.Latest, node, nonce)
	if err != nil || !intact() {
		return zero, nil, ErrConflict
	}
	return head, sig, nil
}
