package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// authorizeRestartGeneration is called with the node admission lock held.
// Historical qualification is compatibility evidence only; the replacement
// command and all delivery grants remain bound to the current Ready generation.
func authorizeRestartGeneration(ctx context.Context, tx *sql.Tx, old Command, current string) error {
	if current == old.NodeGeneration {
		return nil
	}
	var priorRaw, nextRaw []byte
	var priorDigest, nextDigest, priorID, nextID string
	e := tx.QueryRowContext(ctx, `SELECT receipt,receipt_sha256,id FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL ORDER BY accepted_at DESC,id LIMIT 1`, old.NodeID, old.NodeGeneration).Scan(&priorRaw, &priorDigest, &priorID)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	e = tx.QueryRowContext(ctx, `SELECT q.receipt,q.receipt_sha256,q.id FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND n.reported_generation=$2 AND q.node_id=n.id AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL AND v.state='Ready' AND v.readiness_scope='linux_microvm'`, old.NodeID, current).Scan(&nextRaw, &nextDigest, &nextID)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	before, e := restartQualificationGeneration(priorRaw, priorDigest, old.NodeGeneration, priorID)
	if e != nil {
		return e
	}
	after, e := restartQualificationGeneration(nextRaw, nextDigest, current, nextID)
	if e != nil {
		return e
	}
	if !restartCgroupInodeCompatible(before, after) {
		return ErrNoCapacity
	}
	return nil
}
func restartQualificationGeneration(raw []byte, receiptSHA, generationSHA, qualificationID string) (hostruntime.HostGeneration, error) {
	var receipt hostruntime.Receipt
	if len(raw) == 0 || len(raw) > 65536 {
		return hostruntime.HostGeneration{}, ErrNoCapacity
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&receipt) != nil || d.Decode(&struct{}{}) != io.EOF || !receipt.ValidQualificationEvidence() || receipt.GenerationSHA256 != generationSHA || receipt.OperationID != qualificationID {
		return hostruntime.HostGeneration{}, ErrNoCapacity
	}
	canonical, e := json.Marshal(receipt)
	if e != nil {
		return hostruntime.HostGeneration{}, ErrNoCapacity
	}
	sum := sha256.Sum256(canonical)
	if hex.EncodeToString(sum[:]) != receiptSHA {
		return hostruntime.HostGeneration{}, ErrNoCapacity
	}
	return *receipt.HostGeneration, nil
}

// Only the delegated cgroup inode may change. A host reboot, changed helper,
// artifacts, policy, workspace, device, or explicit profile identity is refused.
// Comparing whole structs also makes future generation fields fail closed.
func restartCgroupInodeCompatible(before, after hostruntime.HostGeneration) bool {
	if before.CgroupDevice == 0 || before.CgroupDevice != after.CgroupDevice || before.CgroupInode == 0 || after.CgroupInode == 0 || before.CgroupInode == after.CgroupInode {
		return false
	}
	before.CgroupInode = 0
	after.CgroupInode = 0
	return reflect.DeepEqual(before, after)
}
