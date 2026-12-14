package teardownproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

// Private offline format. The compact AssignmentHead includes the projection
// digest that the v1 witness challenge does not cover. A checkpoint cannot
// establish freshness or replace the independent audit and witness reviews.
const maxAssignmentCheckpointBytes = 1024

var (
	checkpointNodeID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	errAssignmentCheckpoint = errors.New("invalid retained assignment checkpoint")
)

// Encode only a head from a completed review. This checks shape, not provenance.
func encodeAssignmentCheckpoint(head AssignmentHead) ([]byte, error) {
	a := head.Anchor
	if !checkpointNodeID.MatchString(a.NodeID) || !hexDigest.MatchString(a.InstallPlanSHA256) ||
		!hexDigest.MatchString(a.GenerationSHA256) || !a.WithinReviewLimit() || a.Hash == [32]byte{} ||
		!hexDigest.MatchString(head.AssignmentsSHA256) {
		return nil, errAssignmentCheckpoint
	}
	body, err := json.Marshal(head)
	if err != nil || len(body) > maxAssignmentCheckpointBytes {
		return nil, errAssignmentCheckpoint
	}
	return body, nil
}

// Both the file digest and expected installation must come from outside the
// checkpoint, inventory and database under review. Never advance either pin
// on successful decoding. The caller must bound the file read before decoding.
func decodeAssignmentCheckpoint(body []byte, fileSHA256, nodeID, planSHA256, generationSHA256 string) (AssignmentHead, error) {
	var zero, head AssignmentHead
	if len(body) == 0 || len(body) > maxAssignmentCheckpointBytes || !hexDigest.MatchString(fileSHA256) {
		return zero, errAssignmentCheckpoint
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != fileSHA256 || json.Unmarshal(body, &head) != nil ||
		head.Anchor.NodeID != nodeID || head.Anchor.InstallPlanSHA256 != planSHA256 || head.Anchor.GenerationSHA256 != generationSHA256 {
		return zero, errAssignmentCheckpoint
	}
	// Unmarshal accepts duplicate or case-folded names and pads or discards
	// array elements. Require the exact representation of the validated head.
	canonical, err := encodeAssignmentCheckpoint(head)
	if err != nil || !bytes.Equal(body, canonical) {
		return zero, errAssignmentCheckpoint
	}
	return head, nil
}

// ReadAssignmentCheckpoint reads a separately retained record in one bounded
// operation. The caller supplies a protected, context-aware read at offset
// zero with io.ReaderAt semantics, and independently authenticated pins.
// No write, pin advancement or freshness claim is implied.
func ReadAssignmentCheckpoint(ctx context.Context, read func(context.Context, []byte) (int, error), fileSHA256, nodeID, planSHA256, generationSHA256 string) (AssignmentHead, error) {
	var zero AssignmentHead
	if ctx == nil || ctx.Err() != nil || read == nil || !hexDigest.MatchString(fileSHA256) {
		return zero, errAssignmentCheckpoint
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !time.Now().Before(deadline) {
		return zero, errAssignmentCheckpoint
	}
	// The spare byte distinguishes exact EOF from a valid prefix followed
	// by unexamined bytes. A partial read with any other error is ambiguous.
	var buf [maxAssignmentCheckpointBytes + 1]byte
	n, err := read(ctx, buf[:])
	if err != io.EOF || n < 1 || n > maxAssignmentCheckpointBytes || ctx.Err() != nil || !time.Now().Before(deadline) {
		return zero, errAssignmentCheckpoint
	}
	return decodeAssignmentCheckpoint(buf[:n], fileSHA256, nodeID, planSHA256, generationSHA256)
}
