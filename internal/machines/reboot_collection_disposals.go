package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootTypedResumeDisposals reads, in ownership order, the immutable typed
// disposal receipt of every retired attempt of cp. It never reads intent rows.
// A retired attempt without a completed disposal contributes nothing (the
// binder then reports it missing). A transition predecessor disposal is a
// different typed family that the reboot inventory still refuses, so it is
// refused here too rather than substituted for the resume disposal receipt;
// so is a pending one, which still holds authority over the same copy.
func rebootTypedResumeDisposals(ctx context.Context, tx *sql.Tx, cp CheckpointOperation) ([]hostruntime.CheckpointResumeDisposalResult, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.result,d.result,t.operation_id IS NOT NULL FROM checkpoint_resume_retirements r LEFT JOIN checkpoint_resume_disposals d ON d.retirement_operation_id=r.operation_id LEFT JOIN checkpoint_transition_lifecycle t ON t.retired_resume_operation_id=r.resume_operation_id AND t.kind='predecessor_disposal' WHERE r.checkpoint_id=$1 AND r.refusal IS NULL LIMIT $2`, cp.ID, checkpoint.MaxRetiredResumeAttempts+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pair struct {
		generation int64
		disposal   *hostruntime.CheckpointResumeDisposalResult
	}
	var pairs []pair
	for rows.Next() {
		var r, d []byte
		var transition bool
		if err = rows.Scan(&r, &d, &transition); err != nil {
			return nil, err
		}
		if transition {
			return nil, ErrConflict
		}
		var retirement hostruntime.CheckpointResumeRetirementResult
		if json.Unmarshal(r, &retirement) != nil || !retirement.ValidFor(retirement.Command) {
			return nil, ErrConflict
		}
		p := pair{generation: retirement.Command.Resume.Identity.MachineGeneration}
		if len(d) > 0 {
			p.disposal = &hostruntime.CheckpointResumeDisposalResult{}
			if json.Unmarshal(d, p.disposal) != nil {
				return nil, ErrConflict
			}
		}
		pairs = append(pairs, p)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(pairs) > checkpoint.MaxRetiredResumeAttempts {
		return nil, ErrConflict
	}
	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].generation < pairs[j].generation })
	var out []hostruntime.CheckpointResumeDisposalResult
	for _, p := range pairs {
		if p.disposal != nil {
			out = append(out, *p.disposal)
		}
	}
	return out, nil
}

// rebootRecordSHA256 is the raw-content digest the reboot inventory records for
// a node-written JSON journal record (json.Marshal bytes, no trailing newline).
func rebootRecordSHA256(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// rebootCollectedDisposalsBound requires every version 2 checkpoint collection
// of machine to be bound, by digest, to the exact typed disposal receipts the
// control plane accepted for that checkpoint's retired attempts, and the
// registered graph to retain exactly those receipts and that collection
// receipt in the owner's directory. Version 1 collections are not changed.
func rebootCollectedDisposalsBound(ctx context.Context, tx *sql.Tx, machine string, nodes map[string]hostruntime.RecoveryGraphNode) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM machine_checkpoints WHERE machine_id=$1 AND collect_receipt IS NOT NULL ORDER BY id`, machine)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if cp.CollectCommand == nil || cp.CollectReceipt == nil || !cp.CollectReceipt.ValidFor(*cp.CollectCommand) {
			return ErrConflict
		}
		r := *cp.CollectReceipt
		if r.Command.Version == 1 {
			continue
		}
		receipts, err := rebootTypedResumeDisposals(ctx, tx, cp)
		if err != nil {
			return err
		}
		if hostruntime.BindCollectionResultResumeDisposals(r, receipts) != nil {
			return ErrConflict
		}
		base := "fleet/" + r.Command.DiskOwnerOperationID + "/"
		want := map[string]string{base + "checkpoint-collections/" + cp.ID + ".completed.json": rebootRecordSHA256(r)}
		kinds := map[string]string{base + "checkpoint-collections/" + cp.ID + ".completed.json": "collection"}
		for _, d := range receipts {
			path := base + "persistent-checkpoints/" + d.Command.Retirement.Command.Resume.Identity.OperationID + ".resume-disposed.json"
			want[path] = rebootRecordSHA256(d)
			kinds[path] = "result"
		}
		// An absent node is the zero node, which fails the kind check.
		for path, hash := range want {
			n := nodes[path]
			if n.Kind != kinds[path] || n.OwnerOperationID != r.Command.DiskOwnerOperationID || n.ContentSHA256 != hash {
				return ErrConflict
			}
		}
	}
	return nil
}

// rebootCollectionDisposedCopiesBound binds every resume copy the typed
// collection plan treats as already released by a disposal (result IS NOT
// NULL) to that exact typed receipt. scanResumeDisposal binds the row's
// operation, retirement, attempt, checkpoint and copy budget to its command
// and the result to that command; the command's retirement must be the
// retirement row's own receipt, pinned to the checkpoint's suspend manifest.
// Anything else refuses the plan rather than silently dropping a copy hold.
func rebootCollectionDisposedCopiesBound(ctx context.Context, tx *sql.Tx, machine string) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.operation_id FROM checkpoint_resume_disposals d JOIN checkpoint_resume_attempts a ON a.operation_id=d.resume_operation_id WHERE a.machine_id=$1 AND d.result IS NOT NULL ORDER BY d.operation_id`, machine)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		d, err := scanResumeDisposal(tx.QueryRowContext(ctx, `SELECT `+disposalColumns+` FROM checkpoint_resume_disposals WHERE operation_id=$1`, id))
		if err != nil {
			return err
		}
		if d.Result == nil {
			return ErrConflict
		}
		var retirementRaw, suspendRaw []byte
		if err = tx.QueryRowContext(ctx, `SELECT r.result,c.suspend_receipt FROM checkpoint_resume_retirements r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.operation_id=$1 AND c.id=$2`, d.RetirementOperationID, d.CheckpointID).Scan(&retirementRaw, &suspendRaw); err != nil {
			return err
		}
		var retirement hostruntime.CheckpointResumeRetirementResult
		var suspend hostruntime.SuspendResult
		if json.Unmarshal(retirementRaw, &retirement) != nil || retirement.SHA256() == "" || d.Command.Retirement.SHA256() != retirement.SHA256() {
			return ErrConflict
		}
		if json.Unmarshal(suspendRaw, &suspend) != nil || retirement.Command.Resume.ManifestSHA256 != suspend.Manifest.SHA256() {
			return ErrConflict
		}
	}
	return nil
}
