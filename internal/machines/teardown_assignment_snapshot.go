//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/audit"
)

const assignmentSnapshotTag = "shapebox/assignment-witness-snapshot/v1\n"
const assignmentSnapshotLimit = 4 << 20

// This private snapshot contains cross-project audit data. The custodian
// supplies the expected current head independently. Never infer it from
// the last row or truncate the chain to fit the private file limit.
func encodeAssignmentSnapshot(ctx context.Context, tip teardownAssignmentAnchor, rows []audit.Row) ([]byte, error) {
	if !pairedCustodyLive(ctx) || !reviewIdentity.MatchString(tip.NodeID) || !commandHash.MatchString(tip.GenerationSHA256) || !commandHash.MatchString(tip.InstallPlanSHA256) ||
		tip.Seq < 1 || tip.Seq > audit.MaxAssignmentRows || tip.Seq != int64(len(rows)) || tip.Hash == [32]byte{} {
		return nil, ErrConflict
	}
	if _, err := verifyAssignmentHistory(ctx, tip, rows); err != nil {
		return nil, ErrConflict
	}
	var buf bytes.Buffer
	buf.WriteString(assignmentSnapshotTag)
	enc := json.NewEncoder(&buf)
	if enc.Encode(tip) != nil {
		return nil, ErrConflict
	}
	for i := range rows {
		if assignmentReviewExpired(ctx) || enc.Encode(&rows[i]) != nil || buf.Len() > assignmentSnapshotLimit {
			return nil, ErrConflict
		}
	}
	if assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	return buf.Bytes(), nil
}

// Hold one inode and parent across both full reads. The file digest binds
// the serialization while the verifier checks both ends of the audit chain.
func (w teardownAssignmentWitness) replySnapshot(ctx context.Context, path string, digest [32]byte, latest teardownAssignmentAnchor, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero teardownAssignmentAnchor
	if !pairedCustodyLive(ctx) || w.observe != nil || digest == [32]byte{} || latest.Seq < 1 || latest.Seq > audit.MaxAssignmentRows {
		return zero, nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, path, int64(len(assignmentSnapshotTag)+1), assignmentSnapshotLimit)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()
	intact := func() bool {
		resolved, err := filepath.EvalSymlinks(path)
		return err == nil && resolved == path && file.intact() && pairedCustodyLive(ctx)
	}
	w.observe = func(step context.Context) (teardownAssignmentAnchor, []audit.Row, error) {
		if !intact() {
			return zero, nil, ErrConflict
		}
		raw := make([]byte, file.record.size)
		defer clear(raw)
		if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) || sha256.Sum256(raw) != digest || !bytes.HasPrefix(raw, []byte(assignmentSnapshotTag)) || !intact() {
			return zero, nil, ErrConflict
		}
		rest := raw[len(assignmentSnapshotTag):]
		take := func(dst any) bool {
			line, tail, ok := bytes.Cut(rest, []byte{'\n'})
			if !ok || assignmentReviewExpired(step) || json.Unmarshal(line, dst) != nil {
				return false
			}
			canonical, err := json.Marshal(dst)
			rest = tail
			return err == nil && bytes.Equal(canonical, line)
		}
		var tip teardownAssignmentAnchor
		if !take(&tip) || tip != latest {
			return zero, nil, ErrConflict
		}
		rows := make([]audit.Row, tip.Seq)
		for i := range rows {
			if !take(&rows[i]) {
				return zero, nil, ErrConflict
			}
		}
		if len(rest) != 0 || !intact() {
			return zero, nil, ErrConflict
		}
		return tip, rows, nil
	}
	tip, sig, err := w.reply(ctx, node, nonce)
	if err != nil || tip != latest || !intact() {
		return zero, nil, ErrConflict
	}
	return tip, sig, nil
}
