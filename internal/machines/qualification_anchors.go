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
	"strconv"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Historical qualification readers (docs/qualification-anchor-retention.md
// §2.4). Challenge compacts an accepted row that is the newest of its
// (generation_sha256, receipt->'host_generation') pair into the body-less
// node_qualification_anchors ledger once it is more than 24 h old (migration
// 0071), so every reader of an older generation reads the live rows and the
// ledger. Live rows come first, or both are read in one statement, never the
// ledger first: under READ COMMITTED each statement takes its own snapshot,
// and a prune that commits between two reads has already made its ledger row
// visible to the second one. TestHistoricalQualificationReadersReadTheLedger
// fails on a new historical reader of node_qualifications that skips the
// ledger.

// acceptedQualificationPairSQL is the pair-existence reader of reboot
// ownership (R2) and transition preparation and delivery (R3): an accepted
// live row of the pair, or its ledger row, in one statement and so one
// snapshot. The ledger is matched with jsonb equality on host_generation,
// exactly as the live rows are, never by its digest.
const acceptedQualificationPairSQL = `SELECT EXISTS(SELECT 1 FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL AND receipt->'host_generation'=$3::jsonb) OR EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)`

// acceptedQualificationPair reports whether node ever had an accepted
// qualification of generation with exactly hostGeneration. Retired and
// expired rows count: the answer is historical, never a Ready grant.
func acceptedQualificationPair(ctx context.Context, tx *sql.Tx, node, generation string, hostGeneration []byte) (bool, error) {
	var accepted bool
	e := tx.QueryRowContext(ctx, acceptedQualificationPairSQL, node, generation, string(hostGeneration)).Scan(&accepted)
	return accepted, e
}

// restartPriorLiveSQL and restartPriorLedgerSQL are restart's (R1) reads of a
// prior generation: the newest accepted live row first, and only if there is
// none, the newest ledger row.
const (
	restartPriorLiveSQL   = `SELECT receipt,receipt_sha256,id,receipt->'host_generation' FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL ORDER BY accepted_at DESC,id LIMIT 1`
	restartPriorLedgerSQL = `SELECT host_generation FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 ORDER BY accepted_at DESC,challenge_id LIMIT 1`
)

// restartReadHook, when set by a test, runs right after restart's first read
// (the live one), before the ledger read if there is one.
var restartReadHook func()

// restartPriorGeneration returns the host generation restart may compare
// with the current Ready row, by one rule for a live and a compacted prior
// row (§1.2): its stored host_generation decodes strictly, hashes to
// generation and passes today's host-generation predicate. The prior
// receipt's smoke evidence is not re-checked on either path, so compaction
// never changes restart's answer. A live row also keeps its integrity
// checks (strict receipt decode, receipt hash, operation ID); the ledger's
// insert trigger gives the same binding for a compacted row.
func restartPriorGeneration(ctx context.Context, tx *sql.Tx, node, generation string) (hostruntime.HostGeneration, error) {
	var receipt, raw []byte
	var digest, id string
	e := tx.QueryRowContext(ctx, restartPriorLiveSQL, node, generation).Scan(&receipt, &digest, &id, &raw)
	if restartReadHook != nil {
		restartReadHook()
	}
	switch {
	case e == nil:
		if e = restartReceiptIntegrity(receipt, digest, generation, id); e != nil {
			return hostruntime.HostGeneration{}, e
		}
	case errors.Is(e, sql.ErrNoRows):
		e = tx.QueryRowContext(ctx, restartPriorLedgerSQL, node, generation).Scan(&raw)
		if errors.Is(e, sql.ErrNoRows) {
			return hostruntime.HostGeneration{}, ErrNoCapacity
		}
		if e != nil {
			return hostruntime.HostGeneration{}, e
		}
	default:
		return hostruntime.HostGeneration{}, e
	}
	return restartPriorHostGeneration(raw, generation)
}

// restartReceiptIntegrity checks a stored live receipt against its row: a
// strict decode, its operation ID, its generation and its receipt hash. These
// are integrity checks, not policy: the smoke predicate is not applied.
func restartReceiptIntegrity(raw []byte, receiptSHA, generationSHA, qualificationID string) error {
	var receipt hostruntime.Receipt
	if len(raw) == 0 || len(raw) > 65536 {
		return ErrNoCapacity
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&receipt) != nil || d.Decode(&struct{}{}) != io.EOF || receipt.GenerationSHA256 != generationSHA || receipt.OperationID != qualificationID {
		return ErrNoCapacity
	}
	canonical, e := json.Marshal(receipt)
	if e != nil {
		return ErrNoCapacity
	}
	sum := sha256.Sum256(canonical)
	if hex.EncodeToString(sum[:]) != receiptSHA {
		return ErrNoCapacity
	}
	return nil
}

// restartPriorHostGeneration is the one rule for a prior generation's stored
// host_generation, live or compacted: a strict decode (no unknown field, one
// value, at most 65,536 bytes), its re-marshalled hash equal to generation,
// and today's host-generation predicate.
func restartPriorHostGeneration(raw []byte, generation string) (hostruntime.HostGeneration, error) {
	var g hostruntime.HostGeneration
	if len(raw) == 0 || len(raw) > 65536 {
		return g, ErrNoCapacity
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil || d.Decode(&struct{}{}) != io.EOF || g.SHA256() != generation || !g.ValidQualificationGeneration() {
		return hostruntime.HostGeneration{}, ErrNoCapacity
	}
	return g, nil
}

// rebootOldBootGenerationsSQL is the completeness reader of the
// multi-generation v3 registration (R4,
// docs/design/multi-generation-reboot-contract.md §4.1): the distinct
// generations of the node's accepted qualifications of one old boot and
// workspace, retired and expired rows included, over live rows and the
// ledger. The ledger is append-only, so the set of accepted pairs only grows.
// Version 3 is still refused (reboot_v3.go); step 7 calls this reader.
const rebootOldBootGenerationsSQL = `SELECT generation_sha256 FROM node_qualifications WHERE node_id=$1 AND accepted_at IS NOT NULL AND receipt->'host_generation'->>'boot_id'=$2 AND (receipt->'host_generation'->>'workspace_device')::numeric=$3::numeric AND (receipt->'host_generation'->>'workspace_inode')::numeric=$4::numeric
UNION SELECT generation_sha256 FROM node_qualification_anchors WHERE node_id=$1 AND host_generation->>'boot_id'=$2 AND (host_generation->>'workspace_device')::numeric=$3::numeric AND (host_generation->>'workspace_inode')::numeric=$4::numeric
ORDER BY 1`

// rebootOldBootGenerations returns the sorted generation set of node's
// accepted qualifications of boot on the workspace (device, inode).
func rebootOldBootGenerations(ctx context.Context, tx *sql.Tx, node, boot string, device, inode uint64) ([]string, error) {
	rows, e := tx.QueryContext(ctx, rebootOldBootGenerationsSQL, node, boot, strconv.FormatUint(device, 10), strconv.FormatUint(inode, 10))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if e = rows.Scan(&g); e != nil {
			return nil, e
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
